// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package contain

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// TestEvidenceACLCommands_OperatorOnly proves the evidence ACL plan grants the
// resolved operator user read+traverse on the logs and recorder dirs, grants
// only traverse on the data-dir parent, and NEVER references a group or the
// contained agent user.
func TestEvidenceACLCommands_OperatorOnly(t *testing.T) {
	dataDir := "/var/lib/pipelock"
	logs := filepath.Join(dataDir, "logs")
	recorder := filepath.Join(dataDir, "recorder")
	commands := evidenceACLCommands(containInstallOperatorUser, dataDir, []string{logs, recorder})

	if len(commands) == 0 {
		t.Fatal("evidenceACLCommands returned no commands")
	}

	joined := make([]string, 0, len(commands))
	for _, c := range commands {
		// Commands are either a direct setfacl, or a `find ... -exec setfacl`
		// that applies the default ACL to existing nested subdirs.
		if c.name != testSetfaclCmd && (c.name != "find" || !containsArg(c.args, testSetfaclCmd)) {
			t.Fatalf("unexpected command %q (want setfacl or find -exec setfacl); cmd=%+v", c.name, c)
		}
		joined = append(joined, strings.Join(c.args, " "))
	}
	all := strings.Join(joined, "\n")

	// SAFETY: no group ACL, no agent user, no world/other entry.
	for _, banned := range []string{
		"g:",             // group ACL
		"d:g:",           // default group ACL
		"pipelock-agent", // the policed agent
		"u::",            // would touch owner perms unexpectedly
		"o:",             // other/world
	} {
		if strings.Contains(all, banned) {
			t.Fatalf("evidence ACL plan contains banned entry %q:\n%s", banned, all)
		}
	}

	// Parent (data dir) must be traverse-only (--x), never read (r-x/rX).
	var sawParentTraverse bool
	for _, c := range commands {
		argv := strings.Join(c.args, " ")
		if containsArg(c.args, dataDir) && !containsArg(c.args, "-R") && strings.Contains(argv, "u:"+containInstallOperatorUser+":--x") {
			sawParentTraverse = true
		}
		// The parent dir must NOT be granted read in any command.
		if argTargetsDir(c.args, dataDir) && (strings.Contains(argv, ":r-x") || strings.Contains(argv, ":rX") || strings.Contains(argv, ":r--")) {
			t.Fatalf("data-dir parent must be traverse-only, got read grant: %s", argv)
		}
	}
	if !sawParentTraverse {
		t.Fatalf("missing traverse-only (--x) grant on data-dir parent:\n%s", all)
	}

	// Logs + recorder must each get a recursive read+traverse access ACL and a
	// default ACL for inheritance, scoped to the operator user.
	for _, dir := range []string{logs, recorder} {
		if !planHasAccessACL(commands, dir, containInstallOperatorUser) {
			t.Fatalf("missing recursive operator read+traverse access ACL for %s:\n%s", dir, all)
		}
		if !planHasDefaultACL(commands, dir, containInstallOperatorUser) {
			t.Fatalf("missing default (inheritance) operator ACL for %s:\n%s", dir, all)
		}
	}
}

// TestEvidenceACLCommands_NonOperatorIdentityNotGranted proves the plan is
// scoped strictly to the resolved operator user. A different (non-operator /
// agent) username must not appear anywhere in the plan.
func TestEvidenceACLCommands_NonOperatorIdentityNotGranted(t *testing.T) {
	dataDir := "/var/lib/pipelock"
	logs := filepath.Join(dataDir, "logs")
	recorder := filepath.Join(dataDir, "recorder")
	commands := evidenceACLCommands(containInstallOperatorUser, dataDir, []string{logs, recorder})

	all := joinCommands(commands)
	for _, identity := range []string{"pipelock-agent", "pipelock-proxy", "root", "nobody"} {
		if strings.Contains(all, "u:"+identity+":") || strings.Contains(all, "d:u:"+identity+":") {
			t.Fatalf("plan grants access to non-operator identity %q:\n%s", identity, all)
		}
	}
}

// TestStepGrantEvidenceACLs_Apply exercises the install step end-to-end against
// the fake env: it ensures the evidence dirs exist, runs the operator-only
// setfacl commands, and records the inventory.
func TestStepGrantEvidenceACLs_Apply(t *testing.T) {
	if _, err := os.Stat("/usr/bin/setfacl"); err != nil {
		// The step shells out via env.runCmd which is faked in tests, so we do
		// NOT need a real setfacl here. This guard only documents that the
		// production path requires it; the fake runner records argv regardless.
		_ = err
	}
	env, runner, _ := newFakeEnv(t)
	var chowned []string
	env.chown = func(path string, uid, gid int) error {
		if uid != 988 || gid != 988 {
			t.Fatalf("evidence dir chown = %d:%d, want pipelock-proxy 988:988", uid, gid)
		}
		chowned = append(chowned, filepath.Clean(path))
		return nil
	}

	applied, err := stepGrantEvidenceACLs().apply(context.Background(), env)
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	if !applied {
		t.Fatalf("expected step to apply on first run")
	}

	// Evidence dirs must now exist.
	for _, dir := range []string{env.logsDir(), env.recorderDir()} {
		info, statErr := os.Stat(dir)
		if statErr != nil {
			t.Fatalf("evidence dir %s not created: %v", dir, statErr)
		}
		if !info.IsDir() {
			t.Fatalf("%s is not a directory", dir)
		}
		if !containsString(chowned, filepath.Clean(dir)) {
			t.Fatalf("evidence dir %s was not chowned to pipelock-proxy; chowned=%v", dir, chowned)
		}
	}

	// setfacl must have been invoked for the operator user only.
	var sawSetfacl bool
	for _, call := range runner.calls {
		if call.name != testSetfaclCmd {
			continue
		}
		sawSetfacl = true
		argv := strings.Join(call.args, " ")
		if strings.Contains(argv, "pipelock-agent") || strings.Contains(argv, "g:") || strings.Contains(argv, "o:") {
			t.Fatalf("setfacl call leaked group/agent access: %s", argv)
		}
	}
	if !sawSetfacl {
		t.Fatal("no setfacl call recorded")
	}

	// Inventory must be recorded with the operator user.
	inv, loadErr := loadEvidenceACLInventory(env)
	if loadErr != nil {
		t.Fatalf("load evidence inventory: %v", loadErr)
	}
	if inv.Operator != containInstallOperatorUser {
		t.Fatalf("inventory operator = %q, want %q", inv.Operator, containInstallOperatorUser)
	}
	if !slices.Equal(inv.Dirs, []string{env.recorderDir()}) {
		t.Fatalf("inventory dirs = %v, want only the recorder", inv.Dirs)
	}
	info, err := os.Stat(env.evidenceACLInvPath)
	if err != nil {
		t.Fatalf("stat evidence ACL inventory: %v", err)
	}
	if got := info.Mode().Perm(); got != modePinSecret {
		t.Fatalf("inventory mode = %s, want %s", got, modePinSecret)
	}
	parentInfo, err := os.Stat(filepath.Dir(env.evidenceACLInvPath))
	if err != nil {
		t.Fatalf("stat evidence ACL inventory parent: %v", err)
	}
	if got := parentInfo.Mode().Perm(); got != modeDirTraversable {
		t.Fatalf("inventory parent mode = %s, want %s", got, modeDirTraversable)
	}
}

// TestStepGrantEvidenceACLs_Idempotent re-runs the step and confirms it does not
// error and does not duplicate inventory entries.
func TestStepGrantEvidenceACLs_Idempotent(t *testing.T) {
	env, _, _ := newFakeEnv(t)
	step := stepGrantEvidenceACLs()
	if _, err := step.apply(context.Background(), env); err != nil {
		t.Fatalf("first apply: %v", err)
	}
	if _, err := step.apply(context.Background(), env); err != nil {
		t.Fatalf("second apply: %v", err)
	}
	inv, err := loadEvidenceACLInventory(env)
	if err != nil {
		t.Fatalf("load inventory: %v", err)
	}
	seen := map[string]bool{}
	for _, d := range inv.Dirs {
		if seen[d] {
			t.Fatalf("duplicate dir in inventory after re-run: %s", d)
		}
		seen[d] = true
	}
}

func priorEvidenceTraversal(env *installEnv, runner *fakeRunner, dirs ...string) {
	uid := "1000"
	if u, err := env.lookupUser(containInstallOperatorUser); err == nil {
		uid = u.Uid
	}
	parentACL := "user::rwx\nuser:" + uid + ":--x\ngroup::---\nmask::--x\nother::---\n"
	runner.on(argvFor("getfacl", "-p", "-n", env.dataDir), parentACL, 0, nil)
	runner.on(argvFor("getfacl", "-cpEn", env.dataDir), parentACL, 0, nil)
	for _, dir := range dirs {
		dirACL := "user::rwx\nuser:" + uid + ":r-x\ngroup::---\nmask::r-x\nother::---\n"
		runner.on(argvFor("getfacl", "-p", "-n", dir), dirACL, 0, nil)
		runner.on(argvFor("getfacl", "-cpEn", dir), dirACL, 0, nil)
	}
}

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

func TestStepGrantEvidenceACLs_UnreadablePriorTraversal(t *testing.T) {
	env, runner, _ := newFakeEnv(t)
	if err := writeEvidenceACLInventory(env, evidenceACLInventory{Operator: env.operatorUser, Dirs: env.evidenceACLDirs()}); err != nil {
		t.Fatal(err)
	}
	runner.on(argvFor("getfacl", "-p", "-n", env.dataDir), "permission denied", 1, nil)
	applied, err := stepGrantEvidenceACLs().apply(t.Context(), env)
	if applied || err == nil || !strings.Contains(err.Error(), env.dataDir) {
		t.Errorf("apply = (%t, %v), want an error naming the directory", applied, err)
	}
	for _, call := range runner.calls {
		if call.name == testSetfaclCmd {
			t.Fatalf("changed ACL before reading the earlier grant: %+v", call)
		}
	}
}

// TestStepGrantEvidenceACLs_UndoKeepsPreexistingGrant proves that rolling back
// a reinstall leaves an operator grant the host already had, while rolling back
// a first grant still revokes it.
func TestStepGrantEvidenceACLs_UndoKeepsPreexistingGrant(t *testing.T) {
	revokes := func(runner *fakeRunner) int {
		n := 0
		for _, call := range runner.calls {
			if call.name == testSetfaclCmd && slices.Contains(call.args, "-x") {
				n++
			}
		}
		return n
	}

	t.Run("first grant is revoked", func(t *testing.T) {
		env, runner, _ := newFakeEnv(t)
		step := stepGrantEvidenceACLs()
		if _, err := step.apply(context.Background(), env); err != nil {
			t.Fatalf("apply: %v", err)
		}
		if env.evidenceACLPreexisting {
			t.Fatal("first grant recorded as preexisting")
		}
		if err := step.undo(context.Background(), env); err != nil {
			t.Fatalf("undo: %v", err)
		}
		if revokes(runner) == 0 {
			t.Fatal("undo of a first grant did not revoke the operator ACL")
		}
	})

	t.Run("reinstall keeps the earlier grant", func(t *testing.T) {
		env, runner, _ := newFakeEnv(t)
		if _, err := stepGrantEvidenceACLs().apply(context.Background(), env); err != nil {
			t.Fatalf("earlier install: %v", err)
		}
		if revokes(runner) != 0 {
			t.Fatal("precondition: earlier install revoked")
		}
		priorEvidenceTraversal(env, runner)
		step := stepGrantEvidenceACLs()
		if _, err := step.apply(context.Background(), env); err != nil {
			t.Fatalf("reinstall apply: %v", err)
		}
		if !env.evidenceACLPreexisting {
			t.Fatal("reinstall did not recognize the earlier grant")
		}
		if err := step.undo(context.Background(), env); err != nil {
			t.Fatalf("undo: %v", err)
		}
		if got := revokes(runner); got != 0 {
			t.Fatalf("rollback of a reinstall revoked the earlier operator grant (%d setfacl -x calls)", got)
		}
	})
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

// TestStepGrantEvidenceACLs_FailClosedOnUnresolvedOperator proves the ACL step
// is skipped (no setfacl, no group/world fallback) when the operator user
// cannot be resolved.
func TestStepGrantEvidenceACLs_FailClosedOnUnresolvedOperator(t *testing.T) {
	t.Run("empty operator user", func(t *testing.T) {
		env, runner, buf := newFakeEnv(t)
		env.operatorUser = ""
		applied, err := stepGrantEvidenceACLs().apply(context.Background(), env)
		if err != nil {
			t.Fatalf("apply must not error on unresolved operator, got %v", err)
		}
		if applied {
			t.Fatal("step must not report applied when operator unresolved")
		}
		for _, call := range runner.calls {
			if call.name == testSetfaclCmd {
				t.Fatalf("setfacl must not run when operator unresolved: %+v", call)
			}
		}
		if !strings.Contains(buf.String(), "operator") {
			t.Fatalf("expected a logged skip reason mentioning operator:\n%s", buf.String())
		}
	})

	t.Run("unknown operator user", func(t *testing.T) {
		env, runner, _ := newFakeEnv(t)
		env.operatorUser = "ghost"
		applied, err := stepGrantEvidenceACLs().apply(context.Background(), env)
		if err != nil {
			t.Fatalf("apply must not error on unknown operator, got %v", err)
		}
		if applied {
			t.Fatal("step must not report applied when operator unknown")
		}
		for _, call := range runner.calls {
			if call.name == testSetfaclCmd {
				t.Fatalf("setfacl must not run when operator unknown: %+v", call)
			}
		}
	})
}

// TestInstallSteps_IncludesEvidenceACLStep proves the install pipeline wires the
// evidence ACL step after the data-dir is created and chowned to the proxy.
func TestInstallSteps_IncludesEvidenceACLStep(t *testing.T) {
	steps := installSteps(installOpts{})
	dataChown, evidence := -1, -1
	for i, s := range steps {
		if s.name == "chown-data" {
			dataChown = i
		}
		if s.name == "grant-evidence-acls" {
			evidence = i
		}
	}
	if evidence == -1 {
		t.Fatal("install steps missing grant-evidence-acls")
	}
	if dataChown == -1 || evidence < dataChown {
		t.Fatalf("evidence ACL step (%d) must run after data chown (%d)", evidence, dataChown)
	}
}

// TestRollbackActions_RevokesEvidenceACLs proves rollback revokes the operator
// evidence ACLs and runs before the data dir removal / user deletion.
func TestRollbackActions_RevokesEvidenceACLs(t *testing.T) {
	env, runner, _ := newFakeEnv(t)
	// Seed an inventory as if install had granted the ACLs.
	if err := writeEvidenceACLInventory(env, evidenceACLInventory{
		Operator: containInstallOperatorUser,
		Dirs:     []string{env.logsDir(), env.recorderDir()},
	}); err != nil {
		t.Fatalf("seed evidence inventory: %v", err)
	}
	if err := os.MkdirAll(env.logsDir(), 0o750); err != nil {
		t.Fatalf("mkdir logs: %v", err)
	}
	if err := os.MkdirAll(env.recorderDir(), 0o750); err != nil {
		t.Fatalf("mkdir recorder: %v", err)
	}

	actions := rollbackActions(rollbackOpts{keepData: false})
	revokeIdx := stepIndex(actions, "revoke-evidence-acls")
	if revokeIdx == -1 {
		t.Fatal("rollback actions missing revoke-evidence-acls")
	}
	for _, blocker := range []string{"remove-dir-data", "delete-proxy-user", "delete-agent-user"} {
		blockerIdx := stepIndex(actions, blocker)
		if blockerIdx == -1 {
			t.Fatalf("rollback actions missing %s", blocker)
		}
		if revokeIdx <= blockerIdx {
			t.Fatalf("revoke-evidence-acls index %d must be greater than %s index %d so reverse rollback runs revoke first", revokeIdx, blocker, blockerIdx)
		}
	}

	for i := len(actions) - 1; i >= 0; i-- {
		if actions[i].undo == nil {
			continue
		}
		if err := actions[i].undo(context.Background(), env); err != nil {
			t.Fatalf("undo %s: %v", actions[i].name, err)
		}
	}

	var sawRevoke bool
	for _, call := range runner.calls {
		if call.name != testSetfaclCmd {
			continue
		}
		argv := strings.Join(call.args, " ")
		if strings.Contains(argv, "-x") && strings.Contains(argv, "u:"+containInstallOperatorUser) {
			sawRevoke = true
		}
	}
	if !sawRevoke {
		t.Fatalf("rollback did not revoke operator evidence ACLs; calls=%+v", runner.calls)
	}

	// Inventory removed when keepData=false.
	if _, err := os.Stat(env.evidenceACLInvPath); err == nil {
		t.Fatal("evidence ACL inventory must be removed with keep-data=false")
	}
}

func TestRollbackActions_KeepsEvidenceInventoryWithKeepData(t *testing.T) {
	env, _, _ := newFakeEnv(t)
	if err := writeEvidenceACLInventory(env, evidenceACLInventory{
		Operator: containInstallOperatorUser,
		Dirs:     []string{env.logsDir()},
	}); err != nil {
		t.Fatalf("seed evidence inventory: %v", err)
	}
	if err := os.MkdirAll(env.logsDir(), 0o750); err != nil {
		t.Fatalf("mkdir logs: %v", err)
	}
	env.lookupUser = func(name string) (*user.User, error) {
		return &user.User{Uid: "1000", Gid: "1000", Username: name}, nil
	}

	actions := rollbackActions(rollbackOpts{keepData: true})
	for i := len(actions) - 1; i >= 0; i-- {
		if actions[i].undo == nil {
			continue
		}
		if err := actions[i].undo(context.Background(), env); err != nil {
			t.Fatalf("undo %s: %v", actions[i].name, err)
		}
	}
	if _, err := os.Stat(env.evidenceACLInvPath); err != nil {
		t.Fatalf("evidence ACL inventory must be preserved with keep-data=true: %v", err)
	}
}

func stepIndex(actions []step, name string) int {
	for i, action := range actions {
		if action.name == name {
			return i
		}
	}
	return -1
}

// A default entry on the recorder is not proof of effective file access.
func TestEvidenceACL_DefaultInheritsToNewFile(t *testing.T) {
	if _, err := exec.LookPath("setfacl"); err != nil {
		t.Skip("setfacl not available; skipping real-ACL inheritance test")
	}
	if _, err := exec.LookPath("getfacl"); err != nil {
		t.Skip("getfacl not available; skipping real-ACL inheritance test")
	}

	root := t.TempDir()
	dataDir := filepath.Join(root, "var", "lib", "pipelock")
	recorder := filepath.Join(dataDir, "recorder")
	if err := os.MkdirAll(recorder, 0o750); err != nil {
		t.Fatalf("mkdir recorder: %v", err)
	}

	operator, err := user.Current()
	if err != nil {
		t.Fatalf("current user: %v", err)
	}

	// Probe: does this filesystem support ACLs at all?
	if _, _, perr := realRunCommand(context.Background(), "setfacl", "-m", "u:"+operator.Username+":rX", dataDir); perr != nil {
		t.Skipf("filesystem does not support ACLs: %v", perr)
	}

	commands := evidenceACLCommands(operator.Username, dataDir, []string{recorder})
	for _, c := range commands {
		out, code, runErr := realRunCommand(context.Background(), c.name, c.args...)
		if runErr != nil || code != 0 {
			t.Skipf("ACL command %s %v failed (likely unsupported FS): code=%d err=%v out=%s", c.name, c.args, code, runErr, out)
		}
	}

	// New file written into the recorder dir AFTER the default ACL was applied.
	newFile := filepath.Join(recorder, "receipts.jsonl")
	if err := os.WriteFile(newFile, []byte("entry\n"), 0o600); err != nil {
		t.Fatalf("write new receipt: %v", err)
	}

	facl, _, err := realRunCommand(context.Background(), "getfacl", "-p", newFile)
	if err != nil {
		t.Fatalf("getfacl: %v", err)
	}
	if !strings.Contains(facl, "user:"+operator.Username+":r") || !strings.Contains(facl, "mask::---") {
		t.Fatalf("expected the inherited entry to be masked by the writer's 0600 mode:\n%s", facl)
	}
	// Adversarial: our plan must not add a NAMED group ACL ("group:<name>:").
	// The owning-group entry ("group::...") is normal and not our doing.
	for _, line := range strings.Split(facl, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "group:") && !strings.HasPrefix(trimmed, "group::") {
			t.Fatalf("unexpected named-group ACL on inherited file: %q\nfull:\n%s", trimmed, facl)
		}
	}
}

// TestEnsureEvidenceDir_RejectsSymlink proves the dir-ensure step refuses to
// apply an ACL through a symlink standing in for the evidence dir.
func TestEnsureEvidenceDir_RejectsSymlink(t *testing.T) {
	env, _, _ := newFakeEnv(t)
	root := t.TempDir()
	target := filepath.Join(root, "real")
	if err := os.MkdirAll(target, 0o750); err != nil {
		t.Fatalf("mkdir target: %v", err)
	}
	link := filepath.Join(root, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if err := ensureEvidenceDir(env, link); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("err = %v, want symlink rejection", err)
	}
}

// TestEnsureEvidenceDir_RejectsNonDir proves a non-directory in the dir's place
// is rejected.
func TestEnsureEvidenceDir_RejectsNonDir(t *testing.T) {
	env, _, _ := newFakeEnv(t)
	root := t.TempDir()
	file := filepath.Join(root, "afile")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatalf("write file: %v", err)
	}
	if err := ensureEvidenceDir(env, file); err == nil || !strings.Contains(err.Error(), "not a directory") {
		t.Fatalf("err = %v, want non-directory rejection", err)
	}
}

// TestStepGrantEvidenceACLs_PropagatesSetfaclFailure proves a failing setfacl
// surfaces as an apply error, and that the step reports applied so rollback
// revokes the ACLs earlier commands already granted.
func TestStepGrantEvidenceACLs_PropagatesSetfaclFailure(t *testing.T) {
	env, runner, _ := newFakeEnv(t)
	dirs := []string{env.recorderDir()}
	parentGrant := argvFor("setfacl", "-m", "u:"+containInstallOperatorUser+":"+evidenceTraversePerms, env.dataDir)
	laterGrant := argvFor("setfacl", "-R", "-m", "u:"+containInstallOperatorUser+":"+evidenceReadPerms, dirs[0])
	runner.on(parentGrant, "", 0, nil)
	runner.on(laterGrant, "boom", 1, nil)
	step := stepGrantEvidenceACLs()
	applied, err := step.apply(context.Background(), env)
	if err == nil || !strings.Contains(err.Error(), "operator evidence ACL") {
		t.Fatalf("err = %v, want apply failure", err)
	}
	if !applied {
		t.Fatal("step must report applied once setfacl commands have started, so rollback revokes them")
	}
	if len(runner.calls) < 2 || runner.calls[len(runner.calls)-2].name != "setfacl" ||
		argvFor(runner.calls[len(runner.calls)-2].name, runner.calls[len(runner.calls)-2].args...) != parentGrant ||
		argvFor(runner.calls[len(runner.calls)-1].name, runner.calls[len(runner.calls)-1].args...) != laterGrant {
		t.Fatalf("positive control: successful parent grant must precede the failed directory grant: %+v", runner.calls)
	}
	if inv, err := loadEvidenceACLInventory(env); err != nil || inv.Operator != "" || !slices.Equal(inv.Cleanup, []string{"1000"}) {
		t.Fatalf("account not listed for cleanup after the failed grant: %+v, %v", inv, err)
	}
	runner.calls = nil
	if err := step.undo(context.Background(), env); err != nil {
		t.Fatalf("undo: %v", err)
	}
	if !rollbackRunnerCalled(runner, "setfacl", "-n -x u:1000 "+env.dataDir) {
		t.Fatalf("undo did not revoke the operator grant: %+v", runner.calls)
	}
	if !rollbackRunnerCalled(runner, "setfacl", "-n -R -x u:1000 "+dirs[0]) {
		t.Fatalf("undo did not revoke the directory grant after the later failure: %+v", runner.calls)
	}
	if _, err := os.Stat(env.evidenceACLInvPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("clean undo of a first setup left a record: %v", err)
	}
}

// TestLoadEvidenceACLInventory_Malformed proves a corrupt inventory is a clear
// parse error (not a silent empty).
func TestLoadEvidenceACLInventory_Malformed(t *testing.T) {
	env, _, _ := newFakeEnv(t)
	if err := os.MkdirAll(filepath.Dir(env.evidenceACLInvPath), 0o750); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(env.evidenceACLInvPath, []byte("{nope"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	if _, err := loadEvidenceACLInventory(env); err == nil || !strings.Contains(err.Error(), "evidence-acls.json") {
		t.Fatalf("err = %v, want parse error", err)
	}
}

func TestRevokeEvidenceACLs_MalformedBackupFailsClosed(t *testing.T) {
	env, runner, _ := newFakeEnv(t)
	dir := env.logsDir()
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := writeEvidenceACLInventory(env, evidenceACLInventory{Operator: "operator2", Dirs: []string{dir}}); err != nil {
		t.Fatal(err)
	}
	backupPath := env.evidenceACLInvPath + ".bak"
	if err := os.WriteFile(backupPath, []byte("{malformed"), 0o600); err != nil {
		t.Fatal(err)
	}
	err := revokeEvidenceACLs(context.Background(), env, false)
	if err == nil || !strings.Contains(err.Error(), backupPath) || !strings.Contains(err.Error(), "revoke residual ACLs manually") {
		t.Fatalf("revoke error = %v; want malformed backup reported", err)
	}
	if !rollbackRunnerCalled(runner, "setfacl", "-n -R -x u:operator2 "+dir) {
		t.Fatalf("valid current grant was not revoked: %+v", runner.calls)
	}
	for _, path := range []string{env.evidenceACLInvPath, backupPath} {
		if _, err := os.Stat(path); err != nil {
			t.Fatalf("inventory %s was removed despite incomplete cleanup: %v", path, err)
		}
	}
	backup, err := json.Marshal(evidenceACLInventory{Operator: containInstallOperatorUser, Dirs: []string{dir}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(backupPath, backup, 0o600); err != nil {
		t.Fatal(err)
	}
	runner.calls = nil
	if err := revokeEvidenceACLs(context.Background(), env, false); err != nil {
		t.Fatalf("revoke after backup repair: %v", err)
	}
	if !rollbackRunnerCalled(runner, "setfacl", "-n -R -x u:"+containInstallOperatorUser+" "+dir) {
		t.Fatalf("prior grant was not revoked after backup repair: %+v", runner.calls)
	}
}

// TestRevokeEvidenceACLs_SkipsRemovedDirs proves revoke tolerates a dir that no
// longer exists (half-removed install) and still revokes the surviving one.
func TestRevokeEvidenceACLs_SkipsRemovedDirs(t *testing.T) {
	env, runner, _ := newFakeEnv(t)
	gone := filepath.Join(env.dataDir, "recorder") // never created
	present := env.logsDir()
	if err := os.MkdirAll(present, 0o750); err != nil {
		t.Fatalf("mkdir present: %v", err)
	}
	if err := writeEvidenceACLInventory(env, evidenceACLInventory{
		Operator: containInstallOperatorUser,
		Dirs:     []string{gone, present},
	}); err != nil {
		t.Fatalf("seed inventory: %v", err)
	}
	if err := revokeEvidenceACLs(context.Background(), env, true); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	for _, call := range runner.calls {
		if call.name == testSetfaclCmd && containsArg(call.args, gone) {
			t.Fatalf("revoke touched a removed dir: %+v", call)
		}
	}
}

// TestWriteEvidenceACLInventory_DedupesAndSorts proves repeated/unsorted dirs
// are normalized on write.
func TestWriteEvidenceACLInventory_DedupesAndSorts(t *testing.T) {
	env, _, _ := newFakeEnv(t)
	if err := writeEvidenceACLInventory(env, evidenceACLInventory{
		Operator: containInstallOperatorUser,
		Dirs:     []string{env.recorderDir(), env.logsDir(), env.recorderDir()},
	}); err != nil {
		t.Fatalf("write: %v", err)
	}
	inv, err := loadEvidenceACLInventory(env)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if len(inv.Dirs) != 2 {
		t.Fatalf("dirs = %v, want 2 deduped", inv.Dirs)
	}
	if inv.Dirs[0] >= inv.Dirs[1] {
		t.Fatalf("dirs not sorted: %v", inv.Dirs)
	}
}

// --- test helpers -----------------------------------------------------------

func joinCommands(commands []workspaceCommand) string {
	parts := make([]string, 0, len(commands))
	for _, c := range commands {
		parts = append(parts, c.name+" "+strings.Join(c.args, " "))
	}
	return strings.Join(parts, "\n")
}

// argTargetsDir reports whether dir is the last (target) positional argument of
// the setfacl invocation, i.e. the command acts ON dir (not merely names it as
// an ancestor in a -R recursion rooted elsewhere).
func argTargetsDir(args []string, dir string) bool {
	if len(args) == 0 {
		return false
	}
	return args[len(args)-1] == dir
}

func planHasAccessACL(commands []workspaceCommand, dir, operator string) bool {
	for _, c := range commands {
		argv := strings.Join(c.args, " ")
		if containsArg(c.args, "-R") && containsArg(c.args, dir) &&
			(strings.Contains(argv, "u:"+operator+":rX") || strings.Contains(argv, "u:"+operator+":r-x")) {
			return true
		}
	}
	return false
}

func planHasDefaultACL(commands []workspaceCommand, dir, operator string) bool {
	for _, c := range commands {
		argv := strings.Join(c.args, " ")
		if containsArg(c.args, dir) &&
			(strings.Contains(argv, "d:u:"+operator+":rX") || strings.Contains(argv, "d:u:"+operator+":r-x")) {
			return true
		}
	}
	return false
}

// evidenceACLInventoryCovers reports whether the live inventory names operator
// and every dir.
func evidenceACLInventoryCovers(env *installEnv, operator string, dirs []string) bool {
	inv, err := loadEvidenceACLInventory(env)
	return err == nil && inv.Operator == operator && !slices.ContainsFunc(dirs, func(dir string) bool { return !slices.Contains(inv.Dirs, dir) })
}
