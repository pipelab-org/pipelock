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

var errEvidenceFault = errors.New("injected evidence access failure")

// failEvidenceSetup sets up an account, fails its recursive recorder grant, then
// fails every attempt to take the account's access away again.
func failEvidenceSetup(t *testing.T, env *installEnv, account string) {
	t.Helper()
	env.runCmd = func(ctx context.Context, name string, args ...string) (string, int, error) {
		if line := strings.Join(args, " "); name == testSetfaclCmd && (strings.HasPrefix(line, "-R -m") || strings.Contains(line, "-x u:")) {
			return "", 1, errEvidenceFault
		}
		return realRunCommand(ctx, name, args...)
	}
	env.operatorUser = account
	setup := stepGrantEvidenceACLs()
	if applied, err := setup.apply(t.Context(), env); !applied || !errors.Is(err, errEvidenceFault) {
		t.Fatalf("setup for %s = (%t, %v), want a failure after its first grant", account, applied, err)
	}
	if err := setup.undo(t.Context(), env); !errors.Is(err, errEvidenceFault) {
		t.Fatalf("undo for %s: %v", account, err)
	}
	env.runCmd = realRunCommand
	if !hasEvidenceEntry(t, env.dataDir, account) {
		t.Fatalf("expected leftover access for %s", account)
	}
}

func hasEvidenceEntry(t *testing.T, path, uid string) bool {
	t.Helper()
	return strings.Contains(currentLogACL(t, path), "user:"+uid+":")
}

func evidenceCleanupFixture(t *testing.T) *installEnv {
	t.Helper()
	env := logAccessFixture(t)
	env.runCmd = realRunCommand
	env.lookupUser = numericUsers(env.lookupUser, "60121", "60122", "60123")
	return env
}

// Setup and its undo can both fail, more than once and for different accounts.
// The next setup and removal must each clear every one of them.
func TestEvidenceCleanupAfterRepeatedFailures(t *testing.T) {
	const first, second, selected = "60121", "60122", "60123"
	for _, remove := range []bool{false, true} {
		name := "next setup"
		if remove {
			name = "removal"
		}
		t.Run(name, func(t *testing.T) {
			env := evidenceCleanupFixture(t)
			failEvidenceSetup(t, env, first)
			// The next attempt must clean up before it grants anything, so its
			// failure can't add a second account with access.
			env.runCmd = func(ctx context.Context, name string, args ...string) (string, int, error) {
				if name == testSetfaclCmd && slices.Contains(args, "-x") {
					return "", 1, errEvidenceFault
				}
				return realRunCommand(ctx, name, args...)
			}
			env.operatorUser = second
			if applied, err := stepGrantEvidenceACLs().apply(t.Context(), env); applied || !errors.Is(err, errEvidenceFault) {
				t.Fatalf("setup continued past failed cleanup: applied=%t, %v", applied, err)
			}
			env.runCmd = realRunCommand
			if hasEvidenceEntry(t, env.dataDir, second) {
				t.Fatal("granted access before finishing cleanup")
			}
			inv, err := loadEvidenceACLInventory(env)
			if err != nil || !slices.Equal(inv.Cleanup, []string{first, second}) {
				t.Fatalf("record lost an account: %+v, %v", inv, err)
			}

			if remove {
				if err := revokeEvidenceACLs(t.Context(), env, true); err != nil {
					t.Fatal(err)
				}
			} else {
				env.operatorUser = selected
				if _, err := stepGrantEvidenceACLs().apply(t.Context(), env); err != nil {
					t.Fatal(err)
				}
				confirmEvidenceACLInventory(env)
				inv, err := loadEvidenceACLInventory(env)
				if err != nil || inv.Operator != selected || len(inv.Cleanup) != 0 {
					t.Errorf("finished record: %+v, %v", inv, err)
				}
			}
			for _, path := range []string{env.dataDir, env.recorderDir()} {
				if hasEvidenceEntry(t, path, first) || hasEvidenceEntry(t, path, second) {
					t.Errorf("failed account kept access to %s: %s", path, currentLogACL(t, path))
				}
				if got := hasEvidenceEntry(t, path, selected); got == remove {
					t.Errorf("selected account on %s = %t", path, got)
				}
			}
		})
	}
}

// A failed change of operator must leave the earlier operator in charge, with
// the other account listed for cleanup.
func TestEvidenceCleanupAfterFailedOperatorChange(t *testing.T) {
	const first, second = "60121", "60122"
	env := evidenceCleanupFixture(t)
	env.operatorUser = first
	if _, err := stepGrantEvidenceACLs().apply(t.Context(), env); err != nil {
		t.Fatal(err)
	}
	confirmEvidenceACLInventory(env)
	failEvidenceSetup(t, env, second)
	inv, err := loadEvidenceACLInventory(env)
	if err != nil || inv.Operator != first || !slices.Equal(inv.Cleanup, []string{second}) {
		t.Fatalf("record after failed change: %+v, %v", inv, err)
	}
	env.operatorUser = first
	if _, err := stepGrantEvidenceACLs().apply(t.Context(), env); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{env.dataDir, env.recorderDir()} {
		if !hasEvidenceEntry(t, path, first) || hasEvidenceEntry(t, path, second) {
			t.Errorf("access to %s after repair: %s", path, currentLogACL(t, path))
		}
	}
}

// A crash can come right after any command. Whenever an account has access, the
// record on disk must name it.
func TestEvidenceAccessIsRecordedFirst(t *testing.T) {
	const first, second = "60121", "60122"
	env := evidenceCleanupFixture(t)
	check := func(when string) {
		t.Helper()
		inv, err := loadEvidenceACLInventory(env)
		if err != nil {
			t.Fatal(err)
		}
		for _, uid := range []string{first, second} {
			if hasEvidenceEntry(t, env.dataDir, uid) && inv.Operator != uid && !slices.Contains(inv.Cleanup, uid) {
				t.Errorf("%s has access but isn't recorded after %s: %+v", uid, when, inv)
			}
		}
	}
	env.runCmd = func(ctx context.Context, name string, args ...string) (string, int, error) {
		out, code, err := realRunCommand(ctx, name, args...)
		check(name + " " + strings.Join(args, " "))
		return out, code, err
	}
	for _, account := range []string{first, second} {
		env.operatorUser = account
		setup := stepGrantEvidenceACLs()
		if _, err := setup.apply(t.Context(), env); err != nil {
			t.Fatal(err)
		}
		if account == second {
			if err := setup.undo(t.Context(), env); err != nil {
				t.Fatal(err)
			}
		}
		check("setup for " + account)
	}
}

// Cleanup uses the numeric account, so deleting it can't block later setups.
func TestEvidenceCleanupOfDeletedAccount(t *testing.T) {
	const deleted, selected = "60121", "60122"
	env := evidenceCleanupFixture(t)
	failEvidenceSetup(t, env, deleted)
	lookup := env.lookupUser
	env.lookupUser = func(name string) (*user.User, error) {
		if name == deleted {
			return nil, user.UnknownUserError(name)
		}
		return lookup(name)
	}
	env.operatorUser = selected
	if _, err := stepGrantEvidenceACLs().apply(t.Context(), env); err != nil {
		t.Fatal(err)
	}
	if hasEvidenceEntry(t, env.dataDir, deleted) || !hasEvidenceEntry(t, env.dataDir, selected) {
		t.Errorf("access after cleanup: %s", currentLogACL(t, env.dataDir))
	}
}

// A new operator can take over after the previous one's account is deleted, and
// removal still works. Deleting an account leaves its numeric file permissions.
func TestEvidenceAccessAfterOperatorIsDeleted(t *testing.T) {
	const deleted, selected = "former-operator", "60122"
	for _, remove := range []bool{false, true} {
		t.Run(map[bool]string{false: "replace", true: "remove"}[remove], func(t *testing.T) {
			env := evidenceCleanupFixture(t)
			lookup := env.lookupUser
			env.lookupUser = func(name string) (*user.User, error) {
				if name == deleted {
					return &user.User{Username: name, Uid: "60121", Gid: "60121"}, nil
				}
				return lookup(name)
			}
			env.runCmd = func(ctx context.Context, name string, args ...string) (string, int, error) {
				args = slices.Clone(args)
				for i := range args {
					args[i] = strings.ReplaceAll(args[i], "u:"+deleted+":", "u:60121:") // no such host account
				}
				return realRunCommand(ctx, name, args...)
			}
			env.operatorUser = deleted
			if _, err := stepGrantEvidenceACLs().apply(t.Context(), env); err != nil {
				t.Fatal(err)
			}
			confirmEvidenceACLInventory(env)

			env.lookupUser, env.runCmd = lookup, realRunCommand
			if remove {
				if err := revokeEvidenceACLs(t.Context(), env, false); err != nil {
					t.Fatal(err)
				}
			} else {
				env.operatorUser = selected
				if _, err := stepGrantEvidenceACLs().apply(t.Context(), env); err != nil {
					t.Fatal(err)
				}
			}
			for _, path := range []string{env.dataDir, env.recorderDir()} {
				if hasEvidenceEntry(t, path, "60121") || hasEvidenceEntry(t, path, selected) == remove {
					t.Errorf("access to %s: %s", path, currentLogACL(t, path))
				}
			}
		})
	}
}

// Two names for one account are one operator. Switching between them must not
// revoke the access just granted.
func TestEvidenceAccessSurvivesAccountAlias(t *testing.T) {
	const uid, alias = "60121", "renamed-operator"
	env := evidenceCleanupFixture(t)
	env.operatorUser = uid
	if _, err := stepGrantEvidenceACLs().apply(t.Context(), env); err != nil {
		t.Fatal(err)
	}
	confirmEvidenceACLInventory(env)
	lookup := env.lookupUser
	env.lookupUser = func(name string) (*user.User, error) {
		if name == alias {
			return &user.User{Username: alias, Uid: uid, Gid: uid}, nil
		}
		return lookup(name)
	}
	env.runCmd = func(ctx context.Context, name string, args ...string) (string, int, error) {
		args = slices.Clone(args)
		for i := range args {
			args[i] = strings.ReplaceAll(args[i], "u:"+alias+":", "u:"+uid+":") // no such host account
		}
		return realRunCommand(ctx, name, args...)
	}
	env.operatorUser = alias
	if _, err := stepGrantEvidenceACLs().apply(t.Context(), env); err != nil {
		t.Fatal(err)
	}
	confirmEvidenceACLInventory(env)
	if !hasEvidenceEntry(t, env.dataDir, uid) || !hasEvidenceEntry(t, env.recorderDir(), uid) {
		t.Error("renaming the operator removed its access")
	}
	if inv, err := loadEvidenceACLInventory(env); err != nil || inv.Operator != alias || len(inv.Cleanup) != 0 {
		t.Errorf("record after rename: %+v, %v", inv, err)
	}
}

// An account deleted and created again under the same name is a different
// person's account. The old number must lose access, and undo must not give the
// new account anything.
func TestEvidenceAccessOfRecreatedAccount(t *testing.T) {
	const name, old, recreated = "shared-name", "60121", "60122"
	for _, undo := range []bool{false, true} {
		t.Run(map[bool]string{false: "setup", true: "undo"}[undo], func(t *testing.T) {
			env := evidenceCleanupFixture(t)
			lookup, uid := env.lookupUser, old
			env.lookupUser = func(account string) (*user.User, error) {
				if account == name {
					return &user.User{Username: name, Uid: uid, Gid: uid}, nil
				}
				return lookup(account)
			}
			env.runCmd = func(ctx context.Context, command string, args ...string) (string, int, error) {
				args = slices.Clone(args)
				for i := range args {
					args[i] = strings.ReplaceAll(args[i], "u:"+name+":", "u:"+uid+":") // no such host account
				}
				return realRunCommand(ctx, command, args...)
			}
			env.operatorUser = name
			if _, err := stepGrantEvidenceACLs().apply(t.Context(), env); err != nil {
				t.Fatal(err)
			}
			confirmEvidenceACLInventory(env)

			uid = recreated
			setup := stepGrantEvidenceACLs()
			if _, err := setup.apply(t.Context(), env); err != nil {
				t.Fatal(err)
			}
			if undo {
				if err := setup.undo(t.Context(), env); err != nil {
					t.Fatal(err)
				}
			}
			for _, path := range []string{env.dataDir, env.recorderDir()} {
				if hasEvidenceEntry(t, path, old) != undo || hasEvidenceEntry(t, path, recreated) == undo {
					t.Errorf("access to %s: %s", path, currentLogACL(t, path))
				}
			}
		})
	}
}

func TestEvidenceInventoryRejectsUntrustedRecords(t *testing.T) {
	for _, tc := range []struct{ name, body, want string }{
		{"account name", `{"operator":"60121","dirs":[],"cleanup":["someone"]}`, "not a numeric user ID"},
		{"option", `{"operator":"60121","dirs":[],"cleanup":["-R"]}`, "not a numeric user ID"},
		{"malformed", `{`, "parse"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := evidenceCleanupFixture(t)
			if err := os.MkdirAll(filepath.Dir(env.evidenceACLInvPath), modeDirTraversable); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(env.evidenceACLInvPath, []byte(tc.body), 0o600); err != nil {
				t.Fatal(err)
			}
			env.operatorUser = "60121"
			if applied, err := stepGrantEvidenceACLs().apply(t.Context(), env); applied || err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("setup = (%t, %v), want %q", applied, err, tc.want)
			}
			if err := revokeEvidenceACLs(t.Context(), env, false); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("removal = %v, want %q", err, tc.want)
			}
			if _, err := os.Lstat(env.evidenceACLInvPath); err != nil {
				t.Errorf("removal deleted a record it couldn't use: %v", err)
			}
		})
	}
}

// A failed rename must leave the live file in place.
func TestRestoreBackupKeepsLiveFileOnFailure(t *testing.T) {
	env, _, _ := newFakeEnv(t)
	path := filepath.Join(t.TempDir(), "managed.conf")
	for name, body := range map[string]string{path: "live", path + ".bak": "backup"} {
		if err := os.WriteFile(name, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	rename := env.rename
	env.rename = func(string, string) error { return errEvidenceFault }
	if err := restoreBackup(env, path); !errors.Is(err, errEvidenceFault) {
		t.Fatalf("restore: %v", err)
	}
	if got, err := os.ReadFile(filepath.Clean(path)); err != nil || string(got) != "live" {
		t.Fatalf("live file after failed restore: %q, %v", got, err)
	}
	env.rename = rename
	if err := restoreBackup(env, path); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(filepath.Clean(path)); err != nil || string(got) != "backup" {
		t.Errorf("restored file: %q, %v", got, err)
	}
}
