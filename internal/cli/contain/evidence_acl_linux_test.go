// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package contain

import (
	"context"
	"errors"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestStepGrantEvidenceACLs_RetainedInventory(t *testing.T) {
	for _, prior := range []string{containInstallOperatorUser, "previous"} {
		t.Run(prior, func(t *testing.T) {
			env, runner, _ := newFakeEnv(t)
			inv := evidenceACLInventory{Operator: prior, UID: "1000", Dirs: env.evidenceACLDirs()}
			if prior != containInstallOperatorUser {
				inv.UID = "1009" // this account no longer exists
			}
			if err := writeEvidenceACLInventory(env, inv); err != nil {
				t.Fatal(err)
			}
			// Normal removal retains the inventory but revokes access. A
			// different user or a default ACL is not a live traversal grant.
			runner.on(argvFor("getfacl", "-p", "-n", env.dataDir), "user::rwx\nuser:"+inv.UID+"2:--x\ngroup::---\nmask::--x\nother::---\ndefault:user:"+inv.UID+":--x\n", 0, nil)
			step := stepGrantEvidenceACLs()
			if applied, err := step.apply(t.Context(), env); err != nil || !applied {
				t.Fatalf("apply = (%t, %v)", applied, err)
			}
			runner.calls = nil
			if err := step.undo(t.Context(), env); err != nil {
				t.Fatal(err)
			}
			if !rollbackRunnerCalled(runner, testSetfaclCmd, "-n -x u:1000 "+env.dataDir) {
				t.Error("did not revoke traversal from this attempt")
			}
			for _, call := range runner.calls {
				if slices.Contains(call.args, "-m") {
					t.Errorf("unexpected grant after removal: %+v", call)
				}
			}
			current, err := loadEvidenceACLInventory(env)
			if err != nil || current.Operator != prior || !slices.Equal(current.Dirs, inv.Dirs) {
				t.Errorf("retained inventory changed: %+v, %v", current, err)
			}
		})
	}
}

func TestStepGrantEvidenceACLs_RollbackRestoresPartialPriorInventory(t *testing.T) {
	env, runner, _ := newFakeEnv(t)
	priorDir := filepath.Join(env.dataDir, "older-evidence")
	missingPriorDir := filepath.Join(env.dataDir, "removed-evidence")
	if err := os.MkdirAll(priorDir, modeDirPrivate); err != nil {
		t.Fatal(err)
	}
	priorEvidenceTraversal(env, runner, priorDir)
	prior := evidenceACLInventory{Operator: containInstallOperatorUser, Dirs: []string{env.logsDir(), priorDir, missingPriorDir}}
	if err := writeEvidenceACLInventory(env, prior); err != nil {
		t.Fatal(err)
	}
	priorBytes, err := os.ReadFile(env.evidenceACLInvPath)
	if err != nil {
		t.Fatal(err)
	}

	step := stepGrantEvidenceACLs()
	if applied, err := step.apply(context.Background(), env); err != nil || !applied {
		t.Fatalf("apply = (%t, %v)", applied, err)
	}
	current, err := loadEvidenceACLInventory(env)
	if err != nil || !slices.Contains(current.Dirs, priorDir) || !slices.Contains(current.Dirs, env.recorderDir()) {
		t.Fatalf("successful install discarded earlier inventory: %+v, %v", current, err)
	}
	if err := step.undo(context.Background(), env); err != nil {
		t.Fatalf("undo: %v", err)
	}
	restored, err := os.ReadFile(env.evidenceACLInvPath)
	if err != nil || string(restored) != string(priorBytes) {
		t.Fatalf("prior inventory after rollback = %q, %v; want %q", restored, err, priorBytes)
	}
	if !rollbackRunnerCalled(runner, "setfacl", "-k -n --set=user::rwx,user:1000:--x,group::---,mask::--x,other::--- "+env.dataDir) {
		t.Fatalf("rollback did not restore prior parent ACL: %+v", runner.calls)
	}
	for _, call := range runner.calls {
		if call.name == "setfacl" && containsArg(call.args, priorDir) {
			t.Fatalf("rollback unexpectedly mutated untouched historical dir %s: %+v", priorDir, call)
		}
	}
}

func TestStepGrantEvidenceACLs_OperatorRotationRestoresPriorOnRollback(t *testing.T) {
	env, runner, _ := newFakeEnv(t)
	older := filepath.Join(env.dataDir, "older-evidence")
	for _, dir := range []string{older, env.recorderDir()} {
		if err := os.MkdirAll(dir, modeDirPrivate); err != nil {
			t.Fatal(err)
		}
	}
	priorEvidenceTraversal(env, runner, older, env.recorderDir())
	prior := evidenceACLInventory{Operator: containInstallOperatorUser, Dirs: []string{older, env.recorderDir()}}
	if err := writeEvidenceACLInventory(env, prior); err != nil {
		t.Fatal(err)
	}
	env.operatorUser = "operator2"
	lookupUser := env.lookupUser
	env.lookupUser = func(name string) (*user.User, error) {
		if name == "operator2" {
			return &user.User{Username: name, Uid: "1001", Gid: "1001"}, nil
		}
		return lookupUser(name)
	}
	step := stepGrantEvidenceACLs()
	if applied, err := step.apply(context.Background(), env); err != nil || !applied {
		t.Fatalf("apply = (%t, %v)", applied, err)
	}
	current, err := loadEvidenceACLInventory(env)
	if err != nil || current.Operator != "operator2" {
		t.Fatalf("current inventory = %+v, %v", current, err)
	}
	for _, dir := range prior.Dirs {
		if !rollbackRunnerCalled(runner, "setfacl", "-n --set=user::rwx,group::---,mask::r-x,other::--- "+dir) {
			t.Fatalf("prior operator was not revoked on %s: %+v", dir, runner.calls)
		}
	}
	if err := step.undo(context.Background(), env); err != nil {
		t.Fatal(err)
	}
	restored, err := loadEvidenceACLInventory(env)
	if err != nil || restored.Operator != prior.Operator || !slices.Equal(restored.Dirs, prior.Dirs) {
		t.Fatalf("restored inventory = %+v, %v", restored, err)
	}
	for _, dir := range prior.Dirs {
		if !rollbackRunnerCalled(runner, "setfacl", "-k -n --set=user::rwx,user:1000:r-x,group::---,mask::r-x,other::--- "+dir) {
			t.Fatalf("prior operator was not restored on %s: %+v", dir, runner.calls)
		}
	}
}

func TestStepGrantEvidenceACLs_RevocationFailureStillRestoresPriorOperator(t *testing.T) {
	env, runner, _ := newFakeEnv(t)
	if err := os.MkdirAll(env.recorderDir(), modeDirPrivate); err != nil {
		t.Fatal(err)
	}
	priorEvidenceTraversal(env, runner, env.recorderDir())
	prior := evidenceACLInventory{Operator: containInstallOperatorUser, Dirs: []string{env.recorderDir()}}
	if err := writeEvidenceACLInventory(env, prior); err != nil {
		t.Fatal(err)
	}
	env.operatorUser = "operator2"
	lookupUser := env.lookupUser
	env.lookupUser = func(name string) (*user.User, error) {
		if name == "operator2" {
			return &user.User{Username: name, Uid: "1001", Gid: "1001"}, nil
		}
		return lookupUser(name)
	}
	step := stepGrantEvidenceACLs()
	if applied, err := step.apply(context.Background(), env); err != nil || !applied {
		t.Fatalf("apply = (%t, %v)", applied, err)
	}
	runner.calls = nil
	revoke := argvFor("setfacl", "-n", "-R", "-x", "u:1001", env.recorderDir())
	runner.on(revoke, "injected revoke failure", 1, nil)
	if err := step.undo(context.Background(), env); err == nil || !strings.Contains(err.Error(), "injected revoke failure") {
		t.Fatalf("undo error = %v; want revocation failure", err)
	}
	if !rollbackRunnerCalled(runner, "setfacl", "-k -n --set=user::rwx,user:1000:r-x,group::---,mask::r-x,other::--- "+env.recorderDir()) {
		t.Fatalf("prior operator was not restored after revocation failure: %+v", runner.calls)
	}
	current, err := loadEvidenceACLInventory(env)
	if err != nil || current.Operator != containInstallOperatorUser || !slices.Equal(current.Cleanup, []string{"1001"}) {
		t.Fatalf("inventory after incomplete rollback = %+v, %v; want both accounts listed", current, err)
	}
	runner.on(revoke, "", 0, nil)
	runner.calls = nil
	if err := revokeEvidenceACLs(context.Background(), env, false); err != nil {
		t.Fatalf("later full rollback: %v", err)
	}
	for _, operator := range []string{"1001", containInstallOperatorUser} {
		if !rollbackRunnerCalled(runner, "setfacl", "-n -R -x u:"+operator+" "+env.recorderDir()) {
			t.Fatalf("full rollback did not revoke %s: %+v", operator, runner.calls)
		}
	}
	for _, path := range []string{env.evidenceACLInvPath, env.evidenceACLInvPath + ".bak"} {
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("inventory %s remains after full rollback: %v", path, err)
		}
	}
}

func TestStepGrantEvidenceACLs_JoinsRevokeAndRestoreFailures(t *testing.T) {
	env, runner, _ := newFakeEnv(t)
	if err := os.MkdirAll(env.recorderDir(), modeDirPrivate); err != nil {
		t.Fatal(err)
	}
	priorEvidenceTraversal(env, runner, env.recorderDir())
	prior := evidenceACLInventory{Operator: containInstallOperatorUser, Dirs: []string{env.recorderDir()}}
	if err := writeEvidenceACLInventory(env, prior); err != nil {
		t.Fatal(err)
	}
	env.operatorUser = "operator2"
	lookupUser := env.lookupUser
	env.lookupUser = func(name string) (*user.User, error) {
		if name == "operator2" {
			return &user.User{Username: name, Uid: "1001", Gid: "1001"}, nil
		}
		return lookupUser(name)
	}
	step := stepGrantEvidenceACLs()
	if applied, err := step.apply(context.Background(), env); err != nil || !applied {
		t.Fatalf("apply = (%t, %v)", applied, err)
	}
	runner.on(argvFor("setfacl", "-n", "-R", "-x", "u:1001", env.recorderDir()), "revoke denied", 1, nil)
	runner.on(argvFor("setfacl", "-k", "-n", "--set=user::rwx,user:1000:r-x,group::---,mask::r-x,other::---", env.recorderDir()), "restore denied", 1, nil)
	err := step.undo(context.Background(), env)
	if err == nil || !strings.Contains(err.Error(), "revoke denied") || !strings.Contains(err.Error(), "restore denied") {
		t.Fatalf("undo error = %v; want both failures", err)
	}
}
