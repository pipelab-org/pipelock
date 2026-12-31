// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package contain

import (
	"bytes"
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
				confirmEvidenceACLInventory(t.Context(), env)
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
	confirmEvidenceACLInventory(t.Context(), env)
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
			confirmEvidenceACLInventory(t.Context(), env)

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
	confirmEvidenceACLInventory(t.Context(), env)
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
	confirmEvidenceACLInventory(t.Context(), env)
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
			confirmEvidenceACLInventory(t.Context(), env)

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

// A failed rename in restoreBackupIfPresent must also leave the live file intact.
func TestRestoreBackupIfPresentKeepsLiveFileOnFailure(t *testing.T) {
	env, _, _ := newFakeEnv(t)
	path := filepath.Join(t.TempDir(), "host-owned.conf")
	for name, body := range map[string]string{path: "live", path + ".bak": "backup"} {
		if err := os.WriteFile(name, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	rename := env.rename
	env.rename = func(string, string) error { return errEvidenceFault }
	if err := restoreBackupIfPresent(env, path); !errors.Is(err, errEvidenceFault) {
		t.Fatalf("restore: %v", err)
	}
	if got, err := os.ReadFile(filepath.Clean(path)); err != nil || string(got) != "live" {
		t.Fatalf("live file after failed restore: %q, %v", got, err)
	}
	env.rename = rename
	if err := restoreBackupIfPresent(env, path); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(filepath.Clean(path)); err != nil || string(got) != "backup" {
		t.Errorf("restored file: %q, %v", got, err)
	}
}

// On a real host, getfacl -p prints the current username for an existing UID.
// Renaming an account must not make loadPriorEvidenceAccess miss its traversal.
func TestEvidenceRenamedRealUserKeepsLogGrantAndCleansBackup(t *testing.T) {
	realUser, err := user.Lookup("nobody")
	if err != nil {
		realUser, err = user.Current()
		if err != nil {
			t.Fatal(err)
		}
	}
	if realUser.Username == realUser.Uid {
		t.Skip("real user name equals UID")
	}

	t.Run("repair preserves completed log grant for renamed user", func(t *testing.T) {
		env := evidenceCleanupFixture(t)
		lookup := env.lookupUser
		env.lookupUser = func(name string) (*user.User, error) {
			if name == realUser.Username {
				return realUser, nil
			}
			return lookup(name)
		}
		dir, log := env.logsDir(), env.serviceAuditLog
		if err := os.MkdirAll(env.recorderDir(), modeDirPrivate); err != nil {
			t.Fatal(err)
		}
		logFixtureACL(t, env.dataDir, "setfacl", "-m", "u:"+realUser.Uid+":--x")
		logFixtureACL(t, env.recorderDir(), "setfacl", "-m", "u:"+realUser.Uid+":rX")
		logFixtureACL(t, dir, "setfacl", "-m", "u:"+realUser.Uid+":r-x")
		logFixtureACL(t, log, "setfacl", "-m", "u:"+realUser.Uid+":r--")
		if err := writeEvidenceACLInventory(env, evidenceACLInventory{
			Operator: "former-name",
			UID:      realUser.Uid,
			Dirs:     env.evidenceACLDirs(),
		}); err != nil {
			t.Fatal(err)
		}

		env.operatorUser, env.grantOperatorLogRead = realUser.Username, false
		if _, err := stepGrantEvidenceACLs().apply(t.Context(), env); err != nil {
			t.Fatal(err)
		}
		if !env.evidenceACLPreexisting {
			t.Error("renamed user was not recognized as having preexisting access")
		}
		if !hasEvidenceEntry(t, log, realUser.Uid) {
			t.Errorf("repair revoked completed log grant of renamed user: %s", currentLogACL(t, log))
		}
	})

	t.Run("interrupted backup revokes renamed account", func(t *testing.T) {
		env := evidenceCleanupFixture(t)
		dir, log := env.logsDir(), env.serviceAuditLog
		if err := os.MkdirAll(env.recorderDir(), modeDirPrivate); err != nil {
			t.Fatal(err)
		}
		logFixtureACL(t, env.dataDir, "setfacl", "-m", "u:"+realUser.Uid+":--x")
		logFixtureACL(t, dir, "setfacl", "-m", "u:"+realUser.Uid+":r-x")
		logFixtureACL(t, log, "setfacl", "-m", "u:"+realUser.Uid+":r--")
		writeInventoryBackup(t, env, evidenceACLInventory{
			Operator: "former-name",
			UID:      realUser.Uid,
			Dirs:     env.evidenceACLDirs(),
		})
		if err := writeEvidenceACLInventory(env, evidenceACLInventory{
			Operator: "60122",
			UID:      "60122",
			Dirs:     env.evidenceACLDirs(),
		}); err != nil {
			t.Fatal(err)
		}

		env.operatorUser = "60123"
		if _, err := stepGrantEvidenceACLs().apply(t.Context(), env); err != nil {
			t.Fatal(err)
		}
		for _, path := range []string{env.dataDir, dir, log} {
			if hasEvidenceEntry(t, path, realUser.Uid) {
				t.Errorf("renamed backup account kept access to %s: %s", path, currentLogACL(t, path))
			}
		}
	})
}

// An earlier version can leave both the live and backup accounts with access
// after an interrupted change. Upgrading must revoke both, and a clean upgrade
// must retire the stale backup.
func TestEvidenceUpgradeFromLegacyFailedRevokeUndo(t *testing.T) {
	const first, second, third = "60121", "60122", "60123"

	t.Run("released dual traversal in live and backup", func(t *testing.T) {
		env := evidenceCleanupFixture(t)
		dir, log := env.logsDir(), env.serviceAuditLog
		for _, uid := range []string{first, second} {
			logFixtureACL(t, env.dataDir, "setfacl", "-m", "u:"+uid+":--x")
			logFixtureACL(t, dir, "setfacl", "-m", "u:"+uid+":r-x")
			logFixtureACL(t, log, "setfacl", "-m", "u:"+uid+":r--")
		}
		writeInventoryBackup(t, env, evidenceACLInventory{Operator: first, Dirs: env.evidenceACLDirs()})
		if err := writeEvidenceACLInventory(env, evidenceACLInventory{Operator: second, Dirs: env.evidenceACLDirs()}); err != nil {
			t.Fatal(err)
		}

		env.operatorUser = third
		if _, err := stepGrantEvidenceACLs().apply(t.Context(), env); err != nil {
			t.Fatal(err)
		}
		confirmEvidenceACLInventory(t.Context(), env)
		for _, path := range []string{env.dataDir, dir, log} {
			if hasEvidenceEntry(t, path, first) || hasEvidenceEntry(t, path, second) {
				t.Errorf("legacy account kept access to %s: %s", path, currentLogACL(t, path))
			}
		}
		if _, err := os.Lstat(env.evidenceACLInvPath + ".bak"); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("stale legacy backup remained after confirmed upgrade: %v", err)
		}
	})

	t.Run("replacing marker with failed parent restore", func(t *testing.T) {
		env := evidenceCleanupFixture(t)
		dir, log := env.logsDir(), env.serviceAuditLog
		// Replacement kept dataDir traversal; prior kept log entries without dataDir traversal.
		logFixtureACL(t, env.dataDir, "setfacl", "-m", "u:"+second+":--x")
		logFixtureACL(t, dir, "setfacl", "-m", "u:"+first+":r-x")
		logFixtureACL(t, log, "setfacl", "-m", "u:"+first+":r--")
		writeInventoryBackup(t, env, evidenceACLInventory{Operator: first, Dirs: env.evidenceACLDirs()})
		if err := os.MkdirAll(filepath.Dir(env.evidenceACLInvPath), modeDirTraversable); err != nil {
			t.Fatal(err)
		}
		legacyLive := `{"operator":"` + second + `","dirs":["` + dir + `","` + env.recorderDir() + `"],"pending_log_grant":true,"replacing":"` + first + `"}`
		if err := os.WriteFile(env.evidenceACLInvPath, []byte(legacyLive), 0o600); err != nil {
			t.Fatal(err)
		}

		env.operatorUser = third
		if _, err := stepGrantEvidenceACLs().apply(t.Context(), env); err != nil {
			t.Fatal(err)
		}
		confirmEvidenceACLInventory(t.Context(), env)
		for _, path := range []string{env.dataDir, dir, log} {
			if hasEvidenceEntry(t, path, first) || hasEvidenceEntry(t, path, second) {
				t.Errorf("legacy replacing account kept access to %s: %s", path, currentLogACL(t, path))
			}
		}
	})

	t.Run("clean legacy upgrade retires stale backup so later account deletion cannot block removal", func(t *testing.T) {
		env := evidenceCleanupFixture(t)
		logFixtureACL(t, env.dataDir, "setfacl", "-m", "u:"+second+":--x")
		writeInventoryBackup(t, env, evidenceACLInventory{Operator: "former-deleted-user", Dirs: env.evidenceACLDirs()})
		if err := writeEvidenceACLInventory(env, evidenceACLInventory{Operator: second, Dirs: []string{env.recorderDir()}}); err != nil {
			t.Fatal(err)
		}

		env.operatorUser = second
		if _, err := stepGrantEvidenceACLs().apply(t.Context(), env); err != nil {
			t.Fatal(err)
		}
		confirmEvidenceACLInventory(t.Context(), env)
		if err := revokeEvidenceACLs(t.Context(), env, false); err != nil {
			t.Fatalf("removal blocked by stale legacy backup: %v", err)
		}
	})
}

// An old backup can name an account that was deleted while it still had access.
// Its name no longer leads to that access, so the backup must survive as the
// reason removal reports incomplete cleanup.
func TestEvidenceUpgradeKeepsBackupWhileAnotherAccountHasAccess(t *testing.T) {
	const deleted, selected = "60121", "60122"
	env := evidenceCleanupFixture(t)
	for _, uid := range []string{deleted, selected} {
		logFixtureACL(t, env.dataDir, "setfacl", "-m", "u:"+uid+":--x")
	}
	writeInventoryBackup(t, env, evidenceACLInventory{Operator: "former-deleted-user", Dirs: env.evidenceACLDirs()})
	if err := writeEvidenceACLInventory(env, evidenceACLInventory{Operator: selected, Dirs: []string{env.recorderDir()}}); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	env.out = &out
	env.operatorUser = selected
	setup := func() {
		t.Helper()
		if _, err := stepGrantEvidenceACLs().apply(t.Context(), env); err != nil {
			t.Fatal(err)
		}
		confirmEvidenceACLInventory(t.Context(), env)
	}
	bak := env.evidenceACLInvPath + ".bak"
	setup()
	if _, err := os.Lstat(bak); err != nil {
		t.Fatalf("backup discarded while another account had access: %v", err)
	}
	if !strings.Contains(out.String(), "another account may still have access to "+env.dataDir) {
		t.Errorf("no warning about the remaining access: %s", out.String())
	}
	if err := revokeEvidenceACLs(t.Context(), env, true); err == nil {
		t.Error("removal reported success with another account's access in place")
	}

	// The backup has served its purpose once that access is gone.
	logFixtureACL(t, env.dataDir, "setfacl", "-x", "u:"+deleted)
	setup()
	if _, err := os.Lstat(bak); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("backup kept after the access was removed: %v", err)
	}
	if err := revokeEvidenceACLs(t.Context(), env, false); err != nil {
		t.Error(err)
	}
}

// confirmEvidenceACLInventory must never clear Cleanup or PendingLogGrant when
// no resolvable operator matches the recorded inventory.
func TestConfirmEvidenceACLInventorySkipsUnconfirmedRecords(t *testing.T) {
	t.Run("empty operator preserves cleanup list", func(t *testing.T) {
		env := evidenceCleanupFixture(t)
		if err := writeEvidenceACLInventory(env, evidenceACLInventory{Cleanup: []string{"60121"}}); err != nil {
			t.Fatal(err)
		}
		env.operatorUser = ""
		confirmEvidenceACLInventory(t.Context(), env)
		inv, err := loadEvidenceACLInventory(env)
		if err != nil || !slices.Equal(inv.Cleanup, []string{"60121"}) {
			t.Fatalf("cleanup list cleared without an operator: %+v, %v", inv, err)
		}
	})

	t.Run("unresolved operator preserves pending grant and cleanup", func(t *testing.T) {
		env := evidenceCleanupFixture(t)
		if err := writeEvidenceACLInventory(env, evidenceACLInventory{
			Operator:        "missing-operator",
			UID:             "60121",
			Dirs:            env.evidenceACLDirs(),
			PendingLogGrant: true,
			Cleanup:         []string{"60122"},
		}); err != nil {
			t.Fatal(err)
		}
		env.operatorUser = "missing-operator"
		confirmEvidenceACLInventory(t.Context(), env)
		inv, err := loadEvidenceACLInventory(env)
		if err != nil || !inv.PendingLogGrant || !slices.Equal(inv.Cleanup, []string{"60122"}) {
			t.Fatalf("markers cleared while operator was unresolved: %+v, %v", inv, err)
		}
	})
}

// When a same-operator partial inventory does not yet list the recorder dir,
// setup must record the recorder dir before granting so a failed grant+undo is
// still cleared by removal.
func TestEvidencePartialInventoryRecordsRecorderBeforeGrant(t *testing.T) {
	const op = "60121"
	env := evidenceCleanupFixture(t)
	logFixtureACL(t, env.dataDir, "setfacl", "-m", "u:"+op+":--x")
	if err := writeEvidenceACLInventory(env, evidenceACLInventory{
		Operator: op,
		UID:      op,
		Dirs:     []string{env.logsDir()},
	}); err != nil {
		t.Fatal(err)
	}
	env.runCmd = func(ctx context.Context, name string, args ...string) (string, int, error) {
		line := strings.Join(args, " ")
		if name == testSetfaclCmd && (strings.Contains(line, "d:u:") || strings.Contains(line, "-x u:")) {
			return "", 1, errEvidenceFault
		}
		return realRunCommand(ctx, name, args...)
	}
	env.operatorUser = op
	setup := stepGrantEvidenceACLs()
	if applied, err := setup.apply(t.Context(), env); !applied || !errors.Is(err, errEvidenceFault) {
		t.Fatalf("apply = (%t, %v), want failure after recursive recorder grant", applied, err)
	}
	if err := setup.undo(t.Context(), env); !errors.Is(err, errEvidenceFault) {
		t.Fatalf("undo = %v, want revoke failure", err)
	}
	env.runCmd = realRunCommand
	if !hasEvidenceEntry(t, env.recorderDir(), op) {
		t.Fatal("precondition: expected leftover recorder ACL")
	}
	if err := revokeEvidenceACLs(t.Context(), env, false); err != nil {
		t.Fatal(err)
	}
	if hasEvidenceEntry(t, env.recorderDir(), op) {
		t.Errorf("removal left recorder ACL behind: %s", currentLogACL(t, env.recorderDir()))
	}
}

func TestRevokeEvidenceACLs_SymlinkBackupFailsClosed(t *testing.T) {
	env := evidenceCleanupFixture(t)
	if err := writeEvidenceACLInventory(env, evidenceACLInventory{
		Operator: "60121",
		UID:      "60121",
		Dirs:     []string{env.recorderDir()},
	}); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "target.json")
	if err := os.WriteFile(target, []byte(`{"operator":"60122","dirs":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	bak := env.evidenceACLInvPath + ".bak"
	if err := os.Symlink(target, bak); err != nil {
		t.Fatal(err)
	}
	err := revokeEvidenceACLs(t.Context(), env, false)
	if err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("revoke with symlink backup = %v, want symlink refusal", err)
	}
	if _, lerr := os.Lstat(env.evidenceACLInvPath); lerr != nil {
		t.Errorf("live inventory deleted despite symlink backup refusal: %v", lerr)
	}
}

// Residual subdirectory or default ACLs (and malformed backups) must keep the
// old backup in place until every managed evidence path is clean.
func TestEvidenceBackupRetirementChecksSubdirsAndMalformedRecords(t *testing.T) {
	t.Run("residual recorder default and log ACLs keep backup after parent is cleared", func(t *testing.T) {
		const deleted, selected = "60121", "60122"
		env := evidenceCleanupFixture(t)
		if err := os.MkdirAll(env.recorderDir(), modeDirPrivate); err != nil {
			t.Fatal(err)
		}
		logFixtureACL(t, env.dataDir, "setfacl", "-m", "u:"+deleted+":--x")
		logFixtureACL(t, env.recorderDir(), "setfacl", "-R", "-m", "u:"+deleted+":rX")
		logFixtureACL(t, env.recorderDir(), "setfacl", "-m", "d:u:"+deleted+":rX")
		logFixtureACL(t, env.logsDir(), "setfacl", "-m", "u:"+deleted+":r-x")
		logFixtureACL(t, env.serviceAuditLog, "setfacl", "-m", "u:"+deleted+":r--")
		logFixtureACL(t, env.dataDir, "setfacl", "-m", "u:"+selected+":--x")
		writeInventoryBackup(t, env, evidenceACLInventory{Operator: "former-deleted-user", Dirs: env.evidenceACLDirs()})
		if err := writeEvidenceACLInventory(env, evidenceACLInventory{Operator: selected, Dirs: []string{env.recorderDir()}}); err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		env.out = &out
		env.operatorUser = selected
		setup := func() {
			t.Helper()
			out.Reset()
			if _, err := stepGrantEvidenceACLs().apply(t.Context(), env); err != nil {
				t.Fatal(err)
			}
			confirmEvidenceACLInventory(t.Context(), env)
		}
		bak := env.evidenceACLInvPath + ".bak"
		setup()
		for _, want := range []string{env.dataDir, env.recorderDir(), env.logsDir()} {
			if !strings.Contains(out.String(), want) {
				t.Errorf("warning omitted %s:\n%s", want, out.String())
			}
		}

		// Clearing only dataDir must not retire the backup while subdir ACLs remain.
		logFixtureACL(t, env.dataDir, "setfacl", "-x", "u:"+deleted)
		setup()
		if _, err := os.Lstat(bak); err != nil {
			t.Fatalf("backup retired while subdir ACLs remained: %v", err)
		}
		if err := revokeEvidenceACLs(t.Context(), env, true); err == nil {
			t.Fatal("removal succeeded while subdir ACLs remained")
		}

		// Clearing logsDir and access on recorderDir while leaving default:user on recorderDir must still keep backup.
		logFixtureACL(t, env.logsDir(), "setfacl", "-n", "-R", "-x", "u:"+deleted)
		logFixtureACL(t, env.recorderDir(), "setfacl", "-R", "-x", "u:"+deleted)
		setup()
		if _, err := os.Lstat(bak); err != nil {
			t.Fatalf("backup retired while default ACL remained on recorderDir: %v", err)
		}

		// Clearing the remaining default ACL retires the backup cleanly.
		logFixtureACL(t, env.recorderDir(), "setfacl", "-x", "d:u:"+deleted)
		setup()
		if _, err := os.Lstat(bak); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("backup kept after all residual ACLs were removed: %v (out=%s)", err, out.String())
		}
		if err := revokeEvidenceACLs(t.Context(), env, false); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("renamed legacy operator selected without log flag keeps backup while unrecorded log ACL remains", func(t *testing.T) {
		realUser, err := user.Lookup("nobody")
		if err != nil {
			realUser, err = user.Current()
			if err != nil {
				t.Fatal(err)
			}
		}
		if realUser.Username == realUser.Uid {
			t.Skip("real user name equals UID")
		}
		env := evidenceCleanupFixture(t)
		lookup := env.lookupUser
		env.lookupUser = func(name string) (*user.User, error) {
			if name == realUser.Username {
				return realUser, nil
			}
			return lookup(name)
		}
		if err := os.MkdirAll(env.recorderDir(), modeDirPrivate); err != nil {
			t.Fatal(err)
		}
		logFixtureACL(t, env.dataDir, "setfacl", "-m", "u:"+realUser.Uid+":--x")
		logFixtureACL(t, env.recorderDir(), "setfacl", "-R", "-m", "u:"+realUser.Uid+":rX")
		logFixtureACL(t, env.logsDir(), "setfacl", "-m", "u:"+realUser.Uid+":r-x")
		logFixtureACL(t, env.serviceAuditLog, "setfacl", "-m", "u:"+realUser.Uid+":r--")
		logFixtureACL(t, env.dataDir, "setfacl", "-m", "u:60122:--x")
		writeInventoryBackup(t, env, evidenceACLInventory{Operator: "former-name", Dirs: env.evidenceACLDirs()})
		if err := writeEvidenceACLInventory(env, evidenceACLInventory{Operator: "60122", Dirs: []string{env.recorderDir()}}); err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		env.out = &out
		env.operatorUser, env.grantOperatorLogRead = realUser.Username, false
		if _, err := stepGrantEvidenceACLs().apply(t.Context(), env); err != nil {
			t.Fatal(err)
		}
		confirmEvidenceACLInventory(t.Context(), env)
		bak := env.evidenceACLInvPath + ".bak"
		if _, err := os.Lstat(bak); err != nil {
			t.Fatalf("backup retired despite unrecorded log ACL: %v", err)
		}
		if !strings.Contains(out.String(), env.logsDir()) {
			t.Errorf("warning did not identify %s:\n%s", env.logsDir(), out.String())
		}

		// Removing the unrecorded log ACL allows the real user's setup to retire .bak cleanly
		// (also proving retireEvidenceBackup reads numeric UIDs rather than symbolic usernames).
		logFixtureACL(t, env.logsDir(), "setfacl", "-n", "-R", "-x", "u:"+realUser.Uid)
		out.Reset()
		if _, err := stepGrantEvidenceACLs().apply(t.Context(), env); err != nil {
			t.Fatal(err)
		}
		confirmEvidenceACLInventory(t.Context(), env)
		if _, err := os.Lstat(bak); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("backup not retired for real user after clearing unrecorded log ACL: %v (out=%s)", err, out.String())
		}
	})

	t.Run("malformed backup is kept with warning", func(t *testing.T) {
		env := evidenceCleanupFixture(t)
		var out bytes.Buffer
		env.out = &out
		env.operatorUser = "60122"
		if _, err := stepGrantEvidenceACLs().apply(t.Context(), env); err != nil {
			t.Fatal(err)
		}
		bak := env.evidenceACLInvPath + ".bak"
		if err := os.WriteFile(bak, []byte("{corrupt"), 0o600); err != nil {
			t.Fatal(err)
		}
		confirmEvidenceACLInventory(t.Context(), env)
		if _, err := os.Lstat(bak); err != nil {
			t.Fatalf("corrupt backup was deleted: %v", err)
		}
		if !strings.Contains(out.String(), "could not be read") {
			t.Errorf("expected warning for unreadable backup, got:\n%s", out.String())
		}
		if err := revokeEvidenceACLs(t.Context(), env, false); err == nil {
			t.Fatal("removal succeeded despite corrupt backup")
		}
	})
}

// A crash during an earlier version's backupAndWrite can leave only .bak with a
// legacy Replacing marker. Setup must still revoke the replaced operator.
func TestEvidenceUpgradeFromBackupOnlyWithReplacingMarker(t *testing.T) {
	const first, second, third = "60121", "60122", "60123"
	for _, parentGone := range []bool{false, true} {
		name := "with parent traversal"
		if parentGone {
			name = "without parent traversal"
		}
		t.Run(name, func(t *testing.T) {
			env := evidenceCleanupFixture(t)
			if err := os.MkdirAll(env.recorderDir(), modeDirPrivate); err != nil {
				t.Fatal(err)
			}
			if !parentGone {
				logFixtureACL(t, env.dataDir, "setfacl", "-m", "u:"+first+":--x")
			}
			logFixtureACL(t, env.recorderDir(), "setfacl", "-R", "-m", "u:"+first+":rX")
			logFixtureACL(t, env.logsDir(), "setfacl", "-m", "u:"+first+":r-x")
			logFixtureACL(t, env.serviceAuditLog, "setfacl", "-m", "u:"+first+":r--")
			logFixtureACL(t, env.dataDir, "setfacl", "-m", "u:"+second+":--x")
			if err := os.MkdirAll(filepath.Dir(env.evidenceACLInvPath), modeDirTraversable); err != nil {
				t.Fatal(err)
			}
			legacyBak := `{"operator":"` + second + `","dirs":["` + env.logsDir() + `","` + env.recorderDir() + `"],"replacing":"` + first + `"}`
			if err := os.WriteFile(env.evidenceACLInvPath+".bak", []byte(legacyBak), 0o600); err != nil {
				t.Fatal(err)
			}
			env.operatorUser = third
			if _, err := stepGrantEvidenceACLs().apply(t.Context(), env); err != nil {
				t.Fatal(err)
			}
			confirmEvidenceACLInventory(t.Context(), env)
			for _, path := range []string{env.dataDir, env.recorderDir(), env.logsDir(), env.serviceAuditLog} {
				if hasEvidenceEntry(t, path, first) || hasEvidenceEntry(t, path, second) {
					t.Errorf("prior account kept access to %s: %s", path, currentLogACL(t, path))
				}
			}
			if _, err := os.Lstat(env.evidenceACLInvPath + ".bak"); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("legacy backup remained after full cleanup: %v", err)
			}
			if err := revokeEvidenceACLs(t.Context(), env, false); err != nil {
				t.Fatal(err)
			}
		})
	}
}
