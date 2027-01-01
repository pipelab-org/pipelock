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
		{"empty cleanup name", `{"operator":"60121","dirs":[],"cleanup_names":[""]}`, "unresolved account name is empty"},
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
// after an interrupted change. Upgrading must revoke both.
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
		confirmEvidenceACLInventory(env)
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
		confirmEvidenceACLInventory(env)
		for _, path := range []string{env.dataDir, dir, log} {
			if hasEvidenceEntry(t, path, first) || hasEvidenceEntry(t, path, second) {
				t.Errorf("legacy replacing account kept access to %s: %s", path, currentLogACL(t, path))
			}
		}
	})
}

// An old backup can name an account that was deleted while it still had access.
// Setup can't find that access by name, so the backup must survive and removal
// must refuse to report success.
func TestEvidenceUpgradeKeepsBackupOfDeletedAccount(t *testing.T) {
	const deleted, selected, unrelated = "60121", "60122", "60199"
	env := evidenceCleanupFixture(t)
	grantEverything(t, env, deleted)
	logFixtureACL(t, env.dataDir, "setfacl", "-m", "u:"+selected+":--x")
	writeInventoryBackup(t, env, evidenceACLInventory{Operator: "former-deleted-user", Dirs: env.evidenceACLDirs()})
	if err := writeEvidenceACLInventory(env, evidenceACLInventory{Operator: selected, Dirs: []string{env.recorderDir()}}); err != nil {
		t.Fatal(err)
	}
	env.operatorUser = selected
	bak := env.evidenceACLInvPath + ".bak"
	// Clearing only some of the access must not discard the record either.
	for _, path := range []string{"", env.dataDir} {
		if path != "" {
			logFixtureACL(t, path, "setfacl", "-n", "-x", "u:"+deleted)
		}
		if _, err := stepGrantEvidenceACLs().apply(t.Context(), env); err != nil {
			t.Fatal(err)
		}
		confirmEvidenceACLInventory(env)
		if _, err := os.Lstat(bak); err != nil {
			t.Fatalf("backup discarded: %v", err)
		}
	}
	// Plant a private receipt file with a restrictive mask after setup so we
	// verify both manual numeric cleanup (-n) and the retry removal preserve it.
	maskedFile := filepath.Join(env.recorderDir(), "masked-manual.jsonl")
	if err := os.WriteFile(maskedFile, []byte("secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	logFixtureACL(t, maskedFile, "setfacl", "-n", "-m", "u:"+deleted+":r--,u:"+unrelated+":r--,m::---")
	err := revokeEvidenceACLs(t.Context(), env, false)
	if err == nil {
		t.Fatal("removal reported success with another account's access in place")
	}
	for _, want := range []string{"former-deleted-user", "getfacl -R -n " + env.dataDir, "setfacl", "delete " + bak} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error lacks %q: %v", want, err)
		}
	}
	// Follow the full documented manual remedy: inspect and remove the deleted
	// numeric UID with -n mask preservation, confirm all entries are gone, then
	// delete the backup and retry removal.
	manualNumericEvidenceACLCleanup(t, env, deleted)
	if got := currentLogACL(t, maskedFile); !strings.Contains(got, "mask::---") || !strings.Contains(got, "user:"+unrelated+":r--\t#effective:---") {
		t.Fatalf("manual numeric cleanup unmasked unrelated reader on %s:\n%s", maskedFile, got)
	}
	if err := os.Remove(bak); err != nil {
		t.Fatal(err)
	}
	if err := revokeEvidenceACLs(t.Context(), env, false); err != nil {
		t.Error(err)
	}
	assertNoEvidenceTreeACL(t, env, deleted)
	assertNoEvidenceTreeACL(t, env, selected)
	if got := currentLogACL(t, maskedFile); !strings.Contains(got, "mask::---") || !strings.Contains(got, "user:"+unrelated+":r--\t#effective:---") {
		t.Errorf("removal retry unmasked unrelated reader on %s:\n%s", maskedFile, got)
	}
}

// The usual reason to change operator is that someone leaves. Upgrading must
// clear the previous account even without parent access, and must not leave a
// backup that blocks removal after that account is deleted.
func TestEvidenceUpgradeClearsPreviousOperator(t *testing.T) {
	const previous, selected = "60121", "60122"
	env := evidenceCleanupFixture(t)
	grantEverything(t, env, previous)
	logFixtureACL(t, env.dataDir, "setfacl", "-x", "u:"+previous)
	logFixtureACL(t, env.dataDir, "setfacl", "-m", "u:"+selected+":--x")
	writeInventoryBackup(t, env, evidenceACLInventory{Operator: previous, Dirs: env.evidenceACLDirs()})
	if err := writeEvidenceACLInventory(env, evidenceACLInventory{Operator: selected, Dirs: []string{env.recorderDir()}}); err != nil {
		t.Fatal(err)
	}
	env.operatorUser = selected
	if _, err := stepGrantEvidenceACLs().apply(t.Context(), env); err != nil {
		t.Fatal(err)
	}
	bak := env.evidenceACLInvPath + ".bak"
	if _, err := os.Lstat(bak); err != nil {
		t.Fatalf("backup discarded before setup finished: %v", err)
	}
	confirmEvidenceACLInventory(env)
	assertNoEvidenceAccess(t, env, previous)
	if _, err := os.Lstat(bak); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("finished backup kept: %v", err)
	}
	lookup := env.lookupUser
	env.lookupUser = func(name string) (*user.User, error) {
		if name == previous {
			return nil, user.UnknownUserError(name)
		}
		return lookup(name)
	}
	if err := revokeEvidenceACLs(t.Context(), env, false); err != nil {
		t.Errorf("removal after the account was deleted: %v", err)
	}
}

// Some builds named a replaced operator in a separate field, and a crash could
// leave that record only in the backup.
func TestEvidenceUpgradeFromReplacingField(t *testing.T) {
	const first, second, third = "60121", "60122", "60123"
	for _, suffix := range []string{"", ".bak"} {
		for _, action := range []string{"setup", "removal"} {
			t.Run("record"+suffix+" "+action, func(t *testing.T) {
				env := evidenceCleanupFixture(t)
				grantEverything(t, env, first)
				grantEverything(t, env, second)
				record := `{"operator":"` + second + `","dirs":["` + env.logsDir() + `","` + env.recorderDir() + `"],"replacing":"` + first + `"}`
				if err := os.MkdirAll(filepath.Dir(env.evidenceACLInvPath), modeDirTraversable); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(env.evidenceACLInvPath+suffix, []byte(record), 0o600); err != nil {
					t.Fatal(err)
				}
				if action == "removal" {
					if err := revokeEvidenceACLs(t.Context(), env, false); err != nil {
						t.Fatal(err)
					}
				} else {
					env.operatorUser = third
					if _, err := stepGrantEvidenceACLs().apply(t.Context(), env); err != nil {
						t.Fatal(err)
					}
					confirmEvidenceACLInventory(env)
				}
				assertNoEvidenceAccess(t, env, first)
				assertNoEvidenceAccess(t, env, second)
			})
		}
	}
}

// grantEverything gives uid the entries a released version granted.
func grantEverything(t *testing.T, env *installEnv, uid string) {
	t.Helper()
	logFixtureACL(t, env.dataDir, "setfacl", "-m", "u:"+uid+":--x")
	for _, dir := range env.evidenceACLDirs() {
		if err := os.MkdirAll(dir, modeDirPrivate); err != nil {
			t.Fatal(err)
		}
		// Pass the real directory path rather than /proc/self/fd/3: older
		// setfacl releases treat /proc/self/fd/N as a symlink and skip recursion.
		if out, code, err := realRunCommand(t.Context(), testSetfaclCmd, "-R", "-m", "u:"+uid+":rX", dir); err != nil || code != 0 {
			t.Fatalf("setfacl -R %s: exit %d: %v: %s", dir, code, err, out)
		}
		logFixtureACL(t, dir, "setfacl", "-m", "d:u:"+uid+":rX")
	}
	if !hasEvidenceEntry(t, env.serviceAuditLog, uid) {
		t.Fatalf("grantEverything did not grant %s on %s", uid, env.serviceAuditLog)
	}
}

func assertNoEvidenceAccess(t *testing.T, env *installEnv, uid string) {
	t.Helper()
	for _, path := range []string{env.dataDir, env.recorderDir(), env.logsDir(), env.serviceAuditLog} {
		if hasEvidenceEntry(t, path, uid) {
			t.Errorf("account %s kept access to %s: %s", uid, path, currentLogACL(t, path))
		}
	}
}

func assertNoEvidenceTreeACL(t *testing.T, env *installEnv, uid string) {
	t.Helper()
	out, code, err := realRunCommand(t.Context(), "getfacl", "-R", "-p", "-n", env.dataDir)
	if err != nil || code != 0 {
		t.Fatalf("getfacl -R -p -n %s: exit %d: %v: %s", env.dataDir, code, err, out)
	}
	if strings.Contains(out, "user:"+uid+":") {
		t.Errorf("recursive getfacl still shows user %s under %s:\n%s", uid, env.dataDir, out)
	}
	assertNoEvidenceAccess(t, env, uid)
}

func manualNumericEvidenceACLCleanup(t *testing.T, env *installEnv, uid string) {
	t.Helper()
	before, code, err := realRunCommand(t.Context(), "getfacl", "-R", "-p", "-n", env.dataDir)
	if err != nil || code != 0 {
		t.Fatalf("pre-cleanup getfacl -R -p -n %s: exit %d: %v: %s", env.dataDir, code, err, before)
	}
	if !strings.Contains(before, "user:"+uid+":") {
		t.Fatalf("precondition: expected numeric UID %s in getfacl -R -p -n %s:\n%s", uid, env.dataDir, before)
	}
	if out, code, err := realRunCommand(t.Context(), testSetfaclCmd, "-n", "-R", "-x", "u:"+uid, env.dataDir); err != nil || code != 0 {
		t.Fatalf("setfacl -n -R -x u:%s %s: exit %d: %v: %s", uid, env.dataDir, code, err, out)
	}
	if out, code, err := realRunCommand(t.Context(), "find", env.dataDir, "-type", "d", "-exec", testSetfaclCmd, "-n", "-x", "d:u:"+uid, "{}", "+"); err != nil || code != 0 {
		t.Fatalf("find default ACL cleanup for %s under %s: exit %d: %v: %s", uid, env.dataDir, code, err, out)
	}
	assertNoEvidenceTreeACL(t, env, uid)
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
		confirmEvidenceACLInventory(env)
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
		confirmEvidenceACLInventory(env)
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

// A crash between writing the UID-tagged live record and deleting the backup,
// or a backup account that only later becomes resolvable, leaves .bak next to a
// modern live record. The next setup must still inspect, clean up, and retire
// that backup, and refuse a symlink in its place.
func TestEvidenceUpgradeRecoversBackupAlongsideUIDRecord(t *testing.T) {
	t.Run("killed upgrade retires backup and allows removal after leaver deletion", func(t *testing.T) {
		const leaver, leaverUID, current = "former-operator", "60121", "60122"
		env := evidenceCleanupFixture(t)
		origLookup := env.lookupUser
		env.lookupUser = func(name string) (*user.User, error) {
			if name == leaver {
				return &user.User{Username: leaver, Uid: leaverUID, Gid: leaverUID}, nil
			}
			return origLookup(name)
		}
		grantEverything(t, env, leaverUID)
		logFixtureACL(t, env.dataDir, "setfacl", "-x", "u:"+leaverUID)
		logFixtureACL(t, env.dataDir, "setfacl", "-m", "u:"+current+":--x")
		writeInventoryBackup(t, env, evidenceACLInventory{Operator: leaver, Dirs: env.evidenceACLDirs()})
		if err := writeEvidenceACLInventory(env, evidenceACLInventory{Operator: current, Dirs: []string{env.recorderDir()}}); err != nil {
			t.Fatal(err)
		}

		// Run 1 writes live.UID, then crashes before confirmEvidenceACLInventory unlinks .bak.
		env.operatorUser = current
		if _, err := stepGrantEvidenceACLs().apply(t.Context(), env); err != nil {
			t.Fatal(err)
		}
		bak := env.evidenceACLInvPath + ".bak"
		if _, err := os.Lstat(bak); err != nil {
			t.Fatalf("precondition: expected .bak still present before confirm: %v", err)
		}

		// Run 2 finishes cleanly and must retire the leftover .bak.
		if _, err := stepGrantEvidenceACLs().apply(t.Context(), env); err != nil {
			t.Fatal(err)
		}
		confirmEvidenceACLInventory(env)
		if _, err := os.Lstat(bak); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("backup remained after clean post-crash setup: %v", err)
		}

		// Deleting the leaver later must not block removal.
		env.lookupUser = origLookup
		if err := revokeEvidenceACLs(t.Context(), env, false); err != nil {
			t.Errorf("removal after leaver deletion: %v", err)
		}
	})

	t.Run("temporarily unresolvable backup account is cleaned up once resolvable again", func(t *testing.T) {
		for _, tc := range []struct {
			name, next string
			keepLogs   bool
		}{
			{name: "same operator repair", next: "60122", keepLogs: true},
			{name: "operator switch", next: "60123", keepLogs: false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				const former, current = "60121", "60122"
				env := evidenceCleanupFixture(t)
				grantEverything(t, env, former)
				grantEverything(t, env, current)
				writeInventoryBackup(t, env, evidenceACLInventory{Operator: former, Dirs: env.evidenceACLDirs()})
				if err := writeEvidenceACLInventory(env, evidenceACLInventory{Operator: current, Dirs: env.evidenceACLDirs()}); err != nil {
					t.Fatal(err)
				}

				// Run 1: former is unresolvable, so .bak stays while live upgrades to UID.
				origLookup := env.lookupUser
				env.lookupUser = func(name string) (*user.User, error) {
					if name == former {
						return nil, user.UnknownUserError(name)
					}
					return origLookup(name)
				}
				env.operatorUser = current
				if _, err := stepGrantEvidenceACLs().apply(t.Context(), env); err != nil {
					t.Fatal(err)
				}
				confirmEvidenceACLInventory(env)
				bak := env.evidenceACLInvPath + ".bak"
				if _, err := os.Lstat(bak); err != nil {
					t.Fatalf("precondition: expected unresolved .bak kept: %v", err)
				}

				// Run 2: former is resolvable again; setup must revoke former, retire .bak,
				// and preserve current's completed log grant on same-operator repair.
				env.lookupUser = origLookup
				env.operatorUser = tc.next
				if _, err := stepGrantEvidenceACLs().apply(t.Context(), env); err != nil {
					t.Fatal(err)
				}
				confirmEvidenceACLInventory(env)
				assertNoEvidenceAccess(t, env, former)
				if _, err := os.Lstat(bak); !errors.Is(err, os.ErrNotExist) {
					t.Errorf("backup remained after former account cleanup: %v", err)
				}
				if got := hasEvidenceEntry(t, env.serviceAuditLog, current); got != tc.keepLogs {
					t.Errorf("current operator log access = %t, want %t: %s", got, tc.keepLogs, currentLogACL(t, env.serviceAuditLog))
				}
			})
		}
	})

	t.Run("symlink backup next to UID-tagged live record fails closed on setup", func(t *testing.T) {
		const current = "60122"
		env := evidenceCleanupFixture(t)
		logFixtureACL(t, env.dataDir, "setfacl", "-m", "u:"+current+":--x")
		if err := writeEvidenceACLInventory(env, evidenceACLInventory{Operator: current, UID: current, Dirs: []string{env.recorderDir()}}); err != nil {
			t.Fatal(err)
		}
		target := filepath.Join(t.TempDir(), "target.json")
		if err := os.WriteFile(target, []byte(`{"operator":"60121","dirs":[]}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, env.evidenceACLInvPath+".bak"); err != nil {
			t.Fatal(err)
		}
		env.operatorUser = current
		applied, err := stepGrantEvidenceACLs().apply(t.Context(), env)
		if applied || err == nil || !strings.Contains(err.Error(), "symlink") {
			t.Errorf("apply = (%t, %v), want symlink refusal", applied, err)
		}
	})
}

// A deleted account named in a legacy replacing field must not block ordinary
// setup or silently disappear on confirmation/backup retirement. Removal must
// report incomplete cleanup with numeric-UID instructions, and if the account
// later resolves again, setup or removal must clean all of its recorded roots.
func TestEvidenceDeletedReplacingAccountSurvivesSetupAndBlocksRemoval(t *testing.T) {
	const deletedName, deletedUID, second, third = "former-deleted-user", "60121", "60122", "60123"

	setupOlderDir := func(t *testing.T, env *installEnv) (string, string) {
		t.Helper()
		olderDir := filepath.Join(env.dataDir, "older-evidence")
		if err := os.MkdirAll(olderDir, modeDirPrivate); err != nil {
			t.Fatal(err)
		}
		olderFile := filepath.Join(olderDir, "old.jsonl")
		if err := os.WriteFile(olderFile, []byte("old\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		return olderDir, olderFile
	}

	grantOlderDir := func(t *testing.T, olderDir, uid string) {
		t.Helper()
		if out, code, err := realRunCommand(t.Context(), testSetfaclCmd, "-R", "-m", "u:"+uid+":rX", olderDir); err != nil || code != 0 {
			t.Fatalf("setfacl -R %s: exit %d: %v: %s", olderDir, code, err, out)
		}
		logFixtureACL(t, olderDir, "setfacl", "-m", "d:u:"+uid+":rX")
	}

	t.Run("live replacing", func(t *testing.T) {
		env := evidenceCleanupFixture(t)
		olderDir, olderFile := setupOlderDir(t, env)
		grantEverything(t, env, deletedUID)
		grantOlderDir(t, olderDir, deletedUID)
		grantEverything(t, env, second)

		if err := os.MkdirAll(filepath.Dir(env.evidenceACLInvPath), modeDirTraversable); err != nil {
			t.Fatal(err)
		}
		legacyLive := `{"operator":"` + second + `","dirs":["` + olderDir + `","` + env.logsDir() + `","` + env.recorderDir() + `"],"replacing":"` + deletedName + `"}`
		if err := os.WriteFile(env.evidenceACLInvPath, []byte(legacyLive), 0o600); err != nil {
			t.Fatal(err)
		}

		// Ordinary setup, retry, and operator switch must succeed while retaining
		// the unresolved name and its historical root through confirmation.
		for _, next := range []string{second, third} {
			env.operatorUser = next
			if _, err := stepGrantEvidenceACLs().apply(t.Context(), env); err != nil {
				t.Fatalf("setup for %s failed on deleted replacing account: %v", next, err)
			}
			confirmEvidenceACLInventory(env)
			inv, err := loadEvidenceACLInventory(env)
			if err != nil {
				t.Fatalf("load inventory after %s: %v", next, err)
			}
			if !slices.Contains(inv.Dirs, olderDir) {
				t.Fatalf("historical dir %s dropped after %s: %+v", olderDir, next, inv)
			}
		}

		// Removal while still deleted must fail closed with numeric-UID instructions
		// and keep the live record, while still revoking the resolvable operator.
		err := revokeEvidenceACLs(t.Context(), env, false)
		if err == nil {
			t.Fatal("removal succeeded while deleted replacing account remained unresolved")
		}
		for _, want := range []string{deletedName, "getfacl -R -n " + env.dataDir, "setfacl", "delete " + env.evidenceACLInvPath} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("removal error lacks %q: %v", want, err)
			}
		}
		if _, lerr := os.Lstat(env.evidenceACLInvPath); lerr != nil {
			t.Fatalf("removal deleted live record despite unresolved replacing account: %v", lerr)
		}
		assertNoEvidenceAccess(t, env, third)

		// Returning the account between apply and confirm must not let
		// confirmEvidenceACLInventory silently drop the uncleaned obligation.
		origLookup := env.lookupUser
		env.lookupUser = func(name string) (*user.User, error) {
			if name == deletedName {
				return &user.User{Username: deletedName, Uid: deletedUID, Gid: deletedUID}, nil
			}
			return origLookup(name)
		}
		confirmEvidenceACLInventory(env)
		inv, err := loadEvidenceACLInventory(env)
		if err != nil || !slices.Contains(inv.CleanupNames, deletedName) {
			t.Fatalf("confirm dropped uncleaned name after account return: %+v, %v", inv, err)
		}

		// When setup runs after the account returns, it resolves and cleans all recorded roots.
		env.operatorUser = third
		if _, err := stepGrantEvidenceACLs().apply(t.Context(), env); err != nil {
			t.Fatalf("setup after account return: %v", err)
		}
		confirmEvidenceACLInventory(env)
		assertNoEvidenceAccess(t, env, deletedUID)
		for _, path := range []string{olderDir, olderFile} {
			if hasEvidenceEntry(t, path, deletedUID) {
				t.Errorf("returned account kept access to %s: %s", path, currentLogACL(t, path))
			}
		}
		if err := revokeEvidenceACLs(t.Context(), env, false); err != nil {
			t.Fatalf("removal after returned account cleanup: %v", err)
		}
	})

	t.Run("backup replacing survives retirement and resolves later", func(t *testing.T) {
		env := evidenceCleanupFixture(t)
		olderDir, olderFile := setupOlderDir(t, env)
		grantEverything(t, env, deletedUID)
		grantOlderDir(t, olderDir, deletedUID)
		grantEverything(t, env, second)
		grantEverything(t, env, third)

		if err := os.MkdirAll(filepath.Dir(env.evidenceACLInvPath), modeDirTraversable); err != nil {
			t.Fatal(err)
		}
		bak := env.evidenceACLInvPath + ".bak"
		legacyBak := `{"operator":"` + second + `","dirs":["` + olderDir + `","` + env.logsDir() + `","` + env.recorderDir() + `"],"replacing":"` + deletedName + `"}`
		if err := os.WriteFile(bak, []byte(legacyBak), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := writeEvidenceACLInventory(env, evidenceACLInventory{Operator: third, Dirs: []string{env.recorderDir()}}); err != nil {
			t.Fatal(err)
		}

		// Setup + confirmation retires .bak only after carrying the unresolved
		// obligation and olderDir durably into live, and cleaning second.
		for range 2 {
			env.operatorUser = third
			if _, err := stepGrantEvidenceACLs().apply(t.Context(), env); err != nil {
				t.Fatalf("setup with deleted backup replacing: %v", err)
			}
			confirmEvidenceACLInventory(env)
		}
		assertNoEvidenceAccess(t, env, second)
		for _, path := range []string{olderDir, olderFile} {
			if hasEvidenceEntry(t, path, second) {
				t.Errorf("backup operator kept access to %s: %s", path, currentLogACL(t, path))
			}
		}

		// Removal while still deleted must still report incomplete with instructions.
		err := revokeEvidenceACLs(t.Context(), env, false)
		if err == nil {
			t.Fatal("removal succeeded after backup retirement dropped unresolved replacing account")
		}
		for _, want := range []string{deletedName, "getfacl -R -n " + env.dataDir, "setfacl"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("removal error lacks %q: %v", want, err)
			}
		}

		// Returning the account resolves and cleans all of its recorded roots.
		origLookup := env.lookupUser
		env.lookupUser = func(name string) (*user.User, error) {
			if name == deletedName {
				return &user.User{Username: deletedName, Uid: deletedUID, Gid: deletedUID}, nil
			}
			return origLookup(name)
		}
		if err := revokeEvidenceACLs(t.Context(), env, false); err != nil {
			t.Fatalf("removal after backup replacing account returned: %v", err)
		}
		assertNoEvidenceAccess(t, env, deletedUID)
		for _, path := range []string{olderDir, olderFile} {
			if hasEvidenceEntry(t, path, deletedUID) {
				t.Errorf("returned account kept access to %s: %s", path, currentLogACL(t, path))
			}
		}
	})

	t.Run("backup replacing direct removal before setup", func(t *testing.T) {
		const unrelated = "60199"
		env := evidenceCleanupFixture(t)
		grantEverything(t, env, deletedUID)
		grantEverything(t, env, second)
		maskedFile := filepath.Join(env.recorderDir(), "masked-manual.jsonl")
		if err := os.WriteFile(maskedFile, []byte("secret\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		logFixtureACL(t, maskedFile, "setfacl", "-n", "-m", "u:"+deletedUID+":r--,u:"+unrelated+":r--,m::---")
		if err := os.MkdirAll(filepath.Dir(env.evidenceACLInvPath), modeDirTraversable); err != nil {
			t.Fatal(err)
		}
		bak := env.evidenceACLInvPath + ".bak"
		legacyBak := `{"operator":"` + second + `","dirs":["` + env.logsDir() + `","` + env.recorderDir() + `"],"replacing":"` + deletedName + `"}`
		if err := os.WriteFile(bak, []byte(legacyBak), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := writeEvidenceACLInventory(env, evidenceACLInventory{Operator: third, Dirs: []string{env.recorderDir()}}); err != nil {
			t.Fatal(err)
		}

		err := revokeEvidenceACLs(t.Context(), env, false)
		if err == nil {
			t.Fatal("direct removal succeeded with deleted backup replacing account")
		}
		for _, want := range []string{deletedName, "getfacl -R -n " + env.dataDir, "setfacl", "delete " + bak} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("removal error lacks %q: %v", want, err)
			}
		}
		assertNoEvidenceAccess(t, env, second)
		if _, lerr := os.Lstat(bak); lerr != nil {
			t.Fatalf("direct removal deleted .bak despite unresolved replacing: %v", lerr)
		}
		// Following the documented manual remedy: clear the deleted numeric UID
		// with -n mask preservation, confirm no evidence entries remain, then
		// delete the backup and retry removal.
		manualNumericEvidenceACLCleanup(t, env, deletedUID)
		if got := currentLogACL(t, maskedFile); !strings.Contains(got, "mask::---") || !strings.Contains(got, "user:"+unrelated+":r--\t#effective:---") {
			t.Fatalf("manual numeric cleanup unmasked unrelated reader on %s:\n%s", maskedFile, got)
		}
		if err := os.Remove(bak); err != nil {
			t.Fatal(err)
		}
		if err := revokeEvidenceACLs(t.Context(), env, false); err != nil {
			t.Fatalf("removal after deleting backup: %v", err)
		}
		assertNoEvidenceTreeACL(t, env, deletedUID)
		assertNoEvidenceTreeACL(t, env, second)
		assertNoEvidenceTreeACL(t, env, third)
		if got := currentLogACL(t, maskedFile); !strings.Contains(got, "mask::---") || !strings.Contains(got, "user:"+unrelated+":r--\t#effective:---") {
			t.Errorf("removal retry unmasked unrelated reader on %s:\n%s", maskedFile, got)
		}
	})
}

// Upgrading from a completed legacy A->B operator change must not mistake
// admin-restored traversal on A for an undone change and drop B's confirmed
// activity-log grant. Actual unfinished markers (pending_log_grant or
// replacing) must still treat the change as unfinished and clear B's
// unconfirmed logs.
func TestEvidenceUpgradeLegacyDualTraversalPreservesCompletedLogGrant(t *testing.T) {
	const first, second = "60121", "60122"

	t.Run("completed legacy operator change with manual prior traversal", func(t *testing.T) {
		env := evidenceCleanupFixture(t)
		grantEverything(t, env, second)
		// Admin manually restored traversal (and even stale entries) for A after A->B completed.
		logFixtureACL(t, env.dataDir, "setfacl", "-m", "u:"+first+":--x")
		writeInventoryBackup(t, env, evidenceACLInventory{Operator: first, Dirs: env.evidenceACLDirs()})
		if err := writeEvidenceACLInventory(env, evidenceACLInventory{Operator: second, Dirs: env.evidenceACLDirs()}); err != nil {
			t.Fatal(err)
		}

		env.operatorUser, env.grantOperatorLogRead = second, false
		if _, err := stepGrantEvidenceACLs().apply(t.Context(), env); err != nil {
			t.Fatal(err)
		}
		confirmEvidenceACLInventory(env)

		assertNoEvidenceAccess(t, env, first)
		for _, path := range []string{env.dataDir, env.recorderDir(), env.logsDir(), env.serviceAuditLog} {
			if !hasEvidenceEntry(t, path, second) {
				t.Errorf("completed operator %s lost access to %s: %s", second, path, currentLogACL(t, path))
			}
		}
		if _, err := os.Lstat(env.evidenceACLInvPath + ".bak"); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("backup remained after clean upgrade: %v", err)
		}
	})

	for _, tc := range []struct {
		name string
		live string
	}{
		{
			name: "unfinished pending log grant revokes unconfirmed logs",
			live: `{"operator":"` + second + `","dirs":["LOGS","RECORDER"],"pending_log_grant":true}`,
		},
		{
			name: "unfinished replacing marker revokes unconfirmed logs",
			live: `{"operator":"` + second + `","dirs":["LOGS","RECORDER"],"replacing":"` + first + `"}`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := evidenceCleanupFixture(t)
			grantEverything(t, env, first)
			grantEverything(t, env, second)
			writeInventoryBackup(t, env, evidenceACLInventory{Operator: first, Dirs: env.evidenceACLDirs()})
			body := strings.NewReplacer("LOGS", env.logsDir(), "RECORDER", env.recorderDir()).Replace(tc.live)
			if err := os.WriteFile(env.evidenceACLInvPath, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}

			env.operatorUser, env.grantOperatorLogRead = second, false
			if _, err := stepGrantEvidenceACLs().apply(t.Context(), env); err != nil {
				t.Fatal(err)
			}
			confirmEvidenceACLInventory(env)

			assertNoEvidenceAccess(t, env, first)
			for _, path := range []string{env.logsDir(), env.serviceAuditLog} {
				if hasEvidenceEntry(t, path, second) {
					t.Errorf("unconfirmed log access survived on %s: %s", path, currentLogACL(t, path))
				}
			}
			for _, path := range []string{env.dataDir, env.recorderDir()} {
				if !hasEvidenceEntry(t, path, second) {
					t.Errorf("selected operator missing recorder access on %s: %s", path, currentLogACL(t, path))
				}
			}
		})
	}
}

// A backup can name a historical evidence directory omitted from the live
// inventory. Setup must clean that backup-only directory (and retain the backup
// if cleanup is interrupted) before confirmation can delete the backup.
func TestEvidenceBackupDivergentRootsRevokedAndRetainedOnInterrupt(t *testing.T) {
	const first, second = "60121", "60122"
	env := evidenceCleanupFixture(t)
	olderDir := filepath.Join(env.dataDir, "older-evidence")
	if err := os.MkdirAll(olderDir, modeDirPrivate); err != nil {
		t.Fatal(err)
	}
	olderFile := filepath.Join(olderDir, "old.jsonl")
	if err := os.WriteFile(olderFile, []byte("old\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	grantEverything(t, env, first)
	if out, code, err := realRunCommand(t.Context(), testSetfaclCmd, "-R", "-m", "u:"+first+":rX", olderDir); err != nil || code != 0 {
		t.Fatalf("setfacl -R %s: exit %d: %v: %s", olderDir, code, err, out)
	}
	logFixtureACL(t, olderDir, "setfacl", "-m", "d:u:"+first+":rX")
	logFixtureACL(t, env.dataDir, "setfacl", "-m", "u:"+second+":--x")
	if out, code, err := realRunCommand(t.Context(), testSetfaclCmd, "-R", "-m", "u:"+second+":rX", env.recorderDir()); err != nil || code != 0 {
		t.Fatalf("setfacl -R %s: exit %d: %v: %s", env.recorderDir(), code, err, out)
	}

	writeInventoryBackup(t, env, evidenceACLInventory{Operator: first, Dirs: []string{olderDir, env.logsDir(), env.recorderDir()}})
	if err := writeEvidenceACLInventory(env, evidenceACLInventory{Operator: second, UID: second, Dirs: []string{env.recorderDir()}}); err != nil {
		t.Fatal(err)
	}

	// Interrupt cleanup of the backup-only older root: setup must fail closed
	// and must not mark the backup spent.
	env.runCmd = func(ctx context.Context, name string, args ...string) (string, int, error) {
		if name == testSetfaclCmd && slices.Contains(args, "-x") && slices.Contains(args, olderDir) {
			return "", 1, errEvidenceFault
		}
		return realRunCommand(ctx, name, args...)
	}
	env.operatorUser = second
	if applied, err := stepGrantEvidenceACLs().apply(t.Context(), env); applied || !errors.Is(err, errEvidenceFault) {
		t.Fatalf("interrupted older-root cleanup = (%t, %v), want (false, errEvidenceFault)", applied, err)
	}
	confirmEvidenceACLInventory(env)
	bak := env.evidenceACLInvPath + ".bak"
	if _, err := os.Lstat(bak); err != nil {
		t.Fatalf("backup deleted despite failed older-root cleanup: %v", err)
	}

	// Retry cleanly: older root must be revoked for first before backup is retired.
	env.runCmd = realRunCommand
	if _, err := stepGrantEvidenceACLs().apply(t.Context(), env); err != nil {
		t.Fatalf("retry after interrupted older-root cleanup: %v", err)
	}
	confirmEvidenceACLInventory(env)
	assertNoEvidenceAccess(t, env, first)
	for _, path := range []string{olderDir, olderFile} {
		if hasEvidenceEntry(t, path, first) {
			t.Errorf("backup account kept access to %s: %s", path, currentLogACL(t, path))
		}
		if hasEvidenceEntry(t, path, second) {
			t.Errorf("live operator unexpectedly gained access to %s: %s", path, currentLogACL(t, path))
		}
	}
	if _, err := os.Lstat(bak); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("backup remained after clean older-root cleanup: %v", err)
	}
}

// Historical cleanup roots kept in the inventory must never be newly granted
// to a later operator when a subsequent operator change rolls back.
func TestEvidenceRollbackDoesNotGrantHistoricalCleanupRoots(t *testing.T) {
	const first, second, third = "60121", "60122", "60123"
	env := evidenceCleanupFixture(t)
	olderDir := filepath.Join(env.dataDir, "older-evidence")
	if err := os.MkdirAll(olderDir, modeDirPrivate); err != nil {
		t.Fatal(err)
	}
	olderFile := filepath.Join(olderDir, "old.jsonl")
	if err := os.WriteFile(olderFile, []byte("old\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	grantEverything(t, env, first)
	if out, code, err := realRunCommand(t.Context(), testSetfaclCmd, "-R", "-m", "u:"+first+":rX", olderDir); err != nil || code != 0 {
		t.Fatalf("setfacl -R %s: exit %d: %v: %s", olderDir, code, err, out)
	}
	logFixtureACL(t, olderDir, "setfacl", "-m", "d:u:"+first+":rX")
	if err := writeEvidenceACLInventory(env, evidenceACLInventory{
		Operator: first,
		UID:      first,
		Dirs:     []string{olderDir, env.recorderDir()},
	}); err != nil {
		t.Fatal(err)
	}

	// Positive control: rolling back A->B restores A's actual access to olderDir.
	env.operatorUser = second
	failedFirstSwitch := stepGrantEvidenceACLs()
	if applied, err := failedFirstSwitch.apply(t.Context(), env); err != nil || !applied {
		t.Fatalf("first A->B apply = (%t, %v)", applied, err)
	}
	if err := failedFirstSwitch.undo(t.Context(), env); err != nil {
		t.Fatalf("first A->B undo: %v", err)
	}
	if !hasEvidenceEntry(t, olderDir, first) || !hasEvidenceEntry(t, olderFile, first) {
		t.Fatalf("undo failed to restore A's preexisting older-evidence access: %s", currentLogACL(t, olderDir))
	}

	// Complete A->B cleanly: A loses olderDir, B gets only recorder, and live
	// inventory retains olderDir for cleanup.
	if _, err := stepGrantEvidenceACLs().apply(t.Context(), env); err != nil {
		t.Fatalf("completed A->B apply: %v", err)
	}
	confirmEvidenceACLInventory(env)
	if hasEvidenceEntry(t, olderDir, first) || hasEvidenceEntry(t, olderFile, first) {
		t.Fatalf("A kept older-evidence access after A->B: %s", currentLogACL(t, olderDir))
	}
	if hasEvidenceEntry(t, olderDir, second) || hasEvidenceEntry(t, olderFile, second) {
		t.Fatalf("B gained older-evidence access on A->B: %s", currentLogACL(t, olderDir))
	}

	// Attempt B->C and roll back: B must keep recorder, C must have nothing,
	// and B must NOT acquire access to olderDir.
	env.operatorUser = third
	failedSecondSwitch := stepGrantEvidenceACLs()
	if applied, err := failedSecondSwitch.apply(t.Context(), env); err != nil || !applied {
		t.Fatalf("B->C apply = (%t, %v)", applied, err)
	}
	if err := failedSecondSwitch.undo(t.Context(), env); err != nil {
		t.Fatalf("B->C undo: %v", err)
	}
	assertNoEvidenceAccess(t, env, third)
	for _, path := range []string{env.dataDir, env.recorderDir()} {
		if !hasEvidenceEntry(t, path, second) {
			t.Errorf("B lost recorder access to %s after B->C undo: %s", path, currentLogACL(t, path))
		}
	}
	for _, path := range []string{olderDir, olderFile} {
		if hasEvidenceEntry(t, path, second) {
			t.Errorf("B acquired historical cleanup root %s during B->C undo: %s", path, currentLogACL(t, path))
		}
	}
	inv, err := loadEvidenceACLInventory(env)
	if err != nil || !slices.Contains(inv.Dirs, olderDir) {
		t.Errorf("inventory lost historical cleanup root %s after undo: %+v, %v", olderDir, inv, err)
	}

	// Masked (effective ---) entries on a historical root must keep their exact
	// prior mask on rollback and must never be escalated to recursive rX.
	logFixtureACL(t, olderDir, "setfacl", "-n", "-m", "u:"+second+":r-x,m::---")
	beforeMaskedDir := currentLogACL(t, olderDir)
	beforeMaskedFile := currentLogACL(t, olderFile)
	env.operatorUser = third
	maskedSwitch := stepGrantEvidenceACLs()
	if applied, err := maskedSwitch.apply(t.Context(), env); err != nil || !applied {
		t.Fatalf("masked B->C apply = (%t, %v)", applied, err)
	}
	if err := maskedSwitch.undo(t.Context(), env); err != nil {
		t.Fatalf("masked B->C undo: %v", err)
	}
	if got := currentLogACL(t, olderDir); got != beforeMaskedDir {
		t.Errorf("masked historical root ACL changed on undo:\ngot:\n%s\nwant:\n%s", got, beforeMaskedDir)
	}
	if got := currentLogACL(t, olderFile); got != beforeMaskedFile || hasEvidenceEntry(t, olderFile, second) {
		t.Errorf("masked historical child ACL widened on undo:\ngot:\n%s\nwant:\n%s", got, beforeMaskedFile)
	}
}

// Rolling back an operator change must restore the exact prior access ACL,
// default ACL, and masks on every affected directory and file — including
// private children without a named reader, masked or traverse-only roots,
// access-only vs default-only directories, and unrelated readers behind
// restrictive masks.
func TestEvidenceRollbackRestoresExactPriorACLsAndMasks(t *testing.T) {
	const first, second, unrelated = "60121", "60122", "60199"
	env := evidenceCleanupFixture(t)
	grantEverything(t, env, first)

	// Unrelated reader behind restrictive mask on dataDir (r-- masked by --x => ---).
	logFixtureACL(t, env.dataDir, "setfacl", "-n", "-m", "u:"+unrelated+":r--,m::--x")

	// Inside recorderDir: private 0600 child, masked unrelated child, and a
	// nested subdir with access-only ACL (no default ACL) that apply mutates
	// with a default ACL.
	recPrivate := filepath.Join(env.recorderDir(), "private.jsonl")
	recMaskedUnrelated := filepath.Join(env.recorderDir(), "masked-unrelated.jsonl")
	recNoDefaultSub := filepath.Join(env.recorderDir(), "no-default-sub")
	for _, f := range []string{recPrivate, recMaskedUnrelated} {
		if err := os.WriteFile(f, []byte("secret\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(recNoDefaultSub, modeDirPrivate); err != nil {
		t.Fatal(err)
	}
	logFixtureACL(t, recMaskedUnrelated, "setfacl", "-n", "-m", "u:"+unrelated+":r--,m::---")
	logFixtureACL(t, recNoDefaultSub, "setfacl", "-k")
	logFixtureACL(t, recNoDefaultSub, "setfacl", "-m", "u:"+first+":r-x")

	// Historical roots covering every ACL shape:
	// 1. traverse-only root (--x, no default ACL) + private 0600 child
	traverseRoot := filepath.Join(env.dataDir, "hist-traverse")
	traverseChild := filepath.Join(traverseRoot, "private.jsonl")
	// 2. masked root (u:first:r-x behind m::---, no default ACL) + child with
	//    both first and unrelated masked behind m::---
	maskedRoot := filepath.Join(env.dataDir, "hist-masked")
	maskedBothChild := filepath.Join(maskedRoot, "masked-both.jsonl")
	maskedOtherChild := filepath.Join(maskedRoot, "masked-other.jsonl")
	// 3. default-only root (d:u:first:r-x, no access entry for first)
	defaultOnlyRoot := filepath.Join(env.dataDir, "hist-default-only")
	// 4. masked-default root (access + default both masked m::--- / d:m::---)
	maskedDefaultRoot := filepath.Join(env.dataDir, "hist-masked-default")

	for _, dir := range []string{traverseRoot, maskedRoot, defaultOnlyRoot, maskedDefaultRoot} {
		if err := os.MkdirAll(dir, modeDirPrivate); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{traverseChild, maskedBothChild, maskedOtherChild} {
		if err := os.WriteFile(f, []byte("hist\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	logFixtureACL(t, traverseRoot, "setfacl", "-m", "u:"+first+":--x")
	logFixtureACL(t, maskedRoot, "setfacl", "-n", "-m", "u:"+first+":r-x,m::---")
	logFixtureACL(t, maskedBothChild, "setfacl", "-n", "-m", "u:"+first+":r--,u:"+unrelated+":r--,m::---")
	logFixtureACL(t, maskedOtherChild, "setfacl", "-n", "-m", "u:"+unrelated+":r--,m::---")
	logFixtureACL(t, defaultOnlyRoot, "setfacl", "-m", "d:u:"+first+":r-x")
	logFixtureACL(t, maskedDefaultRoot, "setfacl", "-n", "-m", "u:"+first+":r-x,u:"+unrelated+":r--,m::---,d:u::rwx,d:u:"+first+":r-x,d:u:"+unrelated+":r--,d:g::---,d:m::---,d:o::---")

	if err := writeEvidenceACLInventory(env, evidenceACLInventory{
		Operator: first,
		UID:      first,
		Dirs: []string{
			env.logsDir(),
			env.recorderDir(),
			traverseRoot,
			maskedRoot,
			defaultOnlyRoot,
			maskedDefaultRoot,
		},
	}); err != nil {
		t.Fatal(err)
	}

	watched := []string{
		env.dataDir,
		env.recorderDir(),
		recPrivate,
		recMaskedUnrelated,
		recNoDefaultSub,
		traverseRoot,
		traverseChild,
		maskedRoot,
		maskedBothChild,
		maskedOtherChild,
		defaultOnlyRoot,
		maskedDefaultRoot,
	}
	before := make(map[string]string, len(watched))
	for _, p := range watched {
		before[p] = currentLogACL(t, p)
	}

	env.operatorUser = second
	step := stepGrantEvidenceACLs()
	if applied, err := step.apply(t.Context(), env); err != nil || !applied {
		t.Fatalf("apply A->B = (%t, %v)", applied, err)
	}

	// Even while A->B is applied, revoking A from maskedBothChild must keep
	// unrelated reader masked (mask::---), never unmasking it.
	duringApply := currentLogACL(t, maskedBothChild)
	if hasEvidenceEntry(t, maskedBothChild, first) {
		t.Fatalf("first still had entry on %s after apply:\n%s", maskedBothChild, duringApply)
	}
	if !strings.Contains(duringApply, "user:"+unrelated+":r--\t#effective:---") || !strings.Contains(duringApply, "mask::---") {
		t.Fatalf("unrelated reader was unmasked during apply on %s:\n%s", maskedBothChild, duringApply)
	}
	// Simulate a new file created in recorderDir between apply and undo;
	// undo must still clear the new operator from it.
	newFile := filepath.Join(env.recorderDir(), "created-during-attempt.jsonl")
	if err := os.WriteFile(newFile, []byte("new\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := step.undo(t.Context(), env); err != nil {
		t.Fatalf("undo A->B: %v", err)
	}

	for _, p := range watched {
		if got := currentLogACL(t, p); got != before[p] {
			t.Errorf("ACL drift after undo on %s:\ngot:\n%s\nwant:\n%s", p, got, before[p])
		}
	}
	if hasEvidenceEntry(t, newFile, second) || hasEvidenceEntry(t, newFile, first) {
		t.Errorf("file created during rolled-back attempt retained operator ACL:\n%s", currentLogACL(t, newFile))
	}
}

// Empty live Operator must never bypass backup or symlink-backup inspection,
// and cleanup-only records in either live or backup must preserve all
// obligations and fail closed on deleted legacy live operators.
func TestEvidenceEmptyLiveOperatorAndBackupObligations(t *testing.T) {
	const first, second, third = "60121", "60122", "60123"

	t.Run("cleanup-only live rejects symlink backup", func(t *testing.T) {
		env := evidenceCleanupFixture(t)
		if err := writeEvidenceACLInventory(env, evidenceACLInventory{Cleanup: []string{first}}); err != nil {
			t.Fatal(err)
		}
		target := filepath.Join(t.TempDir(), "target.json")
		if err := os.WriteFile(target, []byte(`{"operator":"60122","dirs":[]}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, env.evidenceACLInvPath+".bak"); err != nil {
			t.Fatal(err)
		}
		env.operatorUser = third
		applied, err := stepGrantEvidenceACLs().apply(t.Context(), env)
		if applied || err == nil || !strings.Contains(err.Error(), "symlink") {
			t.Fatalf("apply with empty live operator + symlink .bak = (%t, %v), want symlink refusal", applied, err)
		}
	})

	t.Run("cleanup-only live preserves backup obligations and retires backup", func(t *testing.T) {
		env := evidenceCleanupFixture(t)
		olderDir := filepath.Join(env.dataDir, "older-evidence")
		if err := os.MkdirAll(olderDir, modeDirPrivate); err != nil {
			t.Fatal(err)
		}
		olderFile := filepath.Join(olderDir, "old.jsonl")
		if err := os.WriteFile(olderFile, []byte("old\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		grantEverything(t, env, first)
		grantEverything(t, env, second)
		if out, code, err := realRunCommand(t.Context(), testSetfaclCmd, "-R", "-m", "u:"+first+":rX", olderDir); err != nil || code != 0 {
			t.Fatalf("setfacl -R %s: exit %d: %v: %s", olderDir, code, err, out)
		}
		// Backup holds first + olderDir (without traversal on dataDir); live is cleanup-only for second.
		logFixtureACL(t, env.dataDir, "setfacl", "-x", "u:"+first)
		writeInventoryBackup(t, env, evidenceACLInventory{Operator: first, UID: first, Dirs: []string{olderDir, env.logsDir(), env.recorderDir()}})
		if err := writeEvidenceACLInventory(env, evidenceACLInventory{Cleanup: []string{second}, Dirs: []string{env.recorderDir()}}); err != nil {
			t.Fatal(err)
		}

		env.operatorUser = third
		if _, err := stepGrantEvidenceACLs().apply(t.Context(), env); err != nil {
			t.Fatalf("apply: %v", err)
		}
		confirmEvidenceACLInventory(env)
		assertNoEvidenceAccess(t, env, first)
		assertNoEvidenceAccess(t, env, second)
		if hasEvidenceEntry(t, olderDir, first) || hasEvidenceEntry(t, olderFile, first) {
			t.Errorf("backup operator kept older-evidence access: %s / %s", currentLogACL(t, olderDir), currentLogACL(t, olderFile))
		}
		if _, err := os.Lstat(env.evidenceACLInvPath + ".bak"); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("backup remained after cleanup: %v", err)
		}
	})

	t.Run("cleanup-only backup with missing live cleans obligations and retires backup", func(t *testing.T) {
		env := evidenceCleanupFixture(t)
		olderDir := filepath.Join(env.dataDir, "older-evidence")
		if err := os.MkdirAll(olderDir, modeDirPrivate); err != nil {
			t.Fatal(err)
		}
		grantEverything(t, env, first)
		if out, code, err := realRunCommand(t.Context(), testSetfaclCmd, "-R", "-m", "u:"+first+":rX", olderDir); err != nil || code != 0 {
			t.Fatalf("setfacl -R %s: exit %d: %v: %s", olderDir, code, err, out)
		}
		writeInventoryBackup(t, env, evidenceACLInventory{Cleanup: []string{first}, Dirs: []string{olderDir, env.recorderDir()}})

		env.operatorUser = second
		if _, err := stepGrantEvidenceACLs().apply(t.Context(), env); err != nil {
			t.Fatalf("apply: %v", err)
		}
		confirmEvidenceACLInventory(env)
		assertNoEvidenceAccess(t, env, first)
		if hasEvidenceEntry(t, olderDir, first) {
			t.Errorf("cleanup-only backup account kept older-evidence access: %s", currentLogACL(t, olderDir))
		}
		if _, err := os.Lstat(env.evidenceACLInvPath + ".bak"); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("cleanup-only backup remained after confirm: %v", err)
		}
	})

	t.Run("cleanup-only backup alongside active live cleans obligations and retires backup", func(t *testing.T) {
		env := evidenceCleanupFixture(t)
		olderDir := filepath.Join(env.dataDir, "older-evidence")
		if err := os.MkdirAll(olderDir, modeDirPrivate); err != nil {
			t.Fatal(err)
		}
		grantEverything(t, env, first)
		grantEverything(t, env, second)
		if out, code, err := realRunCommand(t.Context(), testSetfaclCmd, "-R", "-m", "u:"+first+":rX", olderDir); err != nil || code != 0 {
			t.Fatalf("setfacl -R %s: exit %d: %v: %s", olderDir, code, err, out)
		}
		writeInventoryBackup(t, env, evidenceACLInventory{Cleanup: []string{first}, Dirs: []string{olderDir}})
		if err := writeEvidenceACLInventory(env, evidenceACLInventory{Operator: second, UID: second, Dirs: env.evidenceACLDirs()}); err != nil {
			t.Fatal(err)
		}

		env.operatorUser = second
		if _, err := stepGrantEvidenceACLs().apply(t.Context(), env); err != nil {
			t.Fatalf("apply: %v", err)
		}
		confirmEvidenceACLInventory(env)
		assertNoEvidenceAccess(t, env, first)
		if hasEvidenceEntry(t, olderDir, first) {
			t.Errorf("cleanup-only backup account kept older-evidence access: %s", currentLogACL(t, olderDir))
		}
		if !hasEvidenceEntry(t, env.serviceAuditLog, second) {
			t.Errorf("active live operator lost confirmed log grant: %s", currentLogACL(t, env.serviceAuditLog))
		}
		if _, err := os.Lstat(env.evidenceACLInvPath + ".bak"); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("cleanup-only backup remained after confirm: %v", err)
		}
	})

	t.Run("deleted legacy live operator without UID fails closed without metadata loss", func(t *testing.T) {
		env := evidenceCleanupFixture(t)
		if err := writeEvidenceACLInventory(env, evidenceACLInventory{
			Operator: "deleted-legacy-operator",
			Dirs:     env.evidenceACLDirs(),
		}); err != nil {
			t.Fatal(err)
		}
		liveBefore, err := os.ReadFile(env.evidenceACLInvPath)
		if err != nil {
			t.Fatal(err)
		}
		env.operatorUser = second
		applied, err := stepGrantEvidenceACLs().apply(t.Context(), env)
		if applied || err == nil || !strings.Contains(err.Error(), "deleted-legacy-operator") {
			t.Fatalf("apply with deleted legacy live operator = (%t, %v), want fail-closed error", applied, err)
		}
		liveAfter, err := os.ReadFile(env.evidenceACLInvPath)
		if err != nil || string(liveAfter) != string(liveBefore) {
			t.Fatalf("live inventory mutated on fail-closed legacy operator error")
		}
	})
}

// When the selected UID is already listed in Cleanup, setup must retire its
// historical cleanup roots and unconfirmed log grants while granting only the
// current recorder directory, and rollback must not restore abandoned entries.
func TestEvidenceSelectedUIDInCleanupRetiresHistoricalRoots(t *testing.T) {
	const first, second = "60121", "60122"

	for _, tc := range []struct {
		name string
		seed func(t *testing.T, env *installEnv, olderDir string)
	}{
		{
			name: "selected in cleanup alongside active other operator",
			seed: func(t *testing.T, env *installEnv, olderDir string) {
				grantEverything(t, env, second)
				if err := writeEvidenceACLInventory(env, evidenceACLInventory{
					Operator: second,
					UID:      second,
					Dirs:     []string{olderDir, env.recorderDir()},
					Cleanup:  []string{first},
				}); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "selected in cleanup-only live inventory",
			seed: func(t *testing.T, env *installEnv, olderDir string) {
				if err := writeEvidenceACLInventory(env, evidenceACLInventory{
					Dirs:    []string{olderDir, env.recorderDir()},
					Cleanup: []string{first},
				}); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "selected in live cleanup as active same operator",
			seed: func(t *testing.T, env *installEnv, olderDir string) {
				if err := writeEvidenceACLInventory(env, evidenceACLInventory{
					Operator: first,
					UID:      first,
					Dirs:     []string{olderDir, env.recorderDir()},
					Cleanup:  []string{first},
				}); err != nil {
					t.Fatal(err)
				}
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := evidenceCleanupFixture(t)
			olderDir := filepath.Join(env.dataDir, "older-evidence")
			if err := os.MkdirAll(olderDir, modeDirPrivate); err != nil {
				t.Fatal(err)
			}
			olderFile := filepath.Join(olderDir, "old.jsonl")
			if err := os.WriteFile(olderFile, []byte("old\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			grantEverything(t, env, first)
			if out, code, err := realRunCommand(t.Context(), testSetfaclCmd, "-R", "-m", "u:"+first+":rX", olderDir); err != nil || code != 0 {
				t.Fatalf("setfacl -R %s: exit %d: %v: %s", olderDir, code, err, out)
			}
			logFixtureACL(t, olderDir, "setfacl", "-m", "d:u:"+first+":rX")
			tc.seed(t, env, olderDir)

			env.operatorUser = first
			step := stepGrantEvidenceACLs()
			if applied, err := step.apply(t.Context(), env); err != nil || !applied {
				t.Fatalf("apply = (%t, %v)", applied, err)
			}
			for _, path := range []string{olderDir, olderFile, env.logsDir(), env.serviceAuditLog} {
				if hasEvidenceEntry(t, path, first) {
					t.Errorf("selected account retained historical/log access to %s:\n%s", path, currentLogACL(t, path))
				}
			}
			for _, path := range []string{env.dataDir, env.recorderDir()} {
				if !hasEvidenceEntry(t, path, first) {
					t.Errorf("selected account missing current recorder/parent grant on %s:\n%s", path, currentLogACL(t, path))
				}
			}

			if tc.name != "selected in live cleanup as active same operator" {
				if err := step.undo(t.Context(), env); err != nil {
					t.Fatalf("undo: %v", err)
				}
				assertNoEvidenceAccess(t, env, first)
				if hasEvidenceEntry(t, olderDir, first) || hasEvidenceEntry(t, olderFile, first) {
					t.Errorf("undo restored abandoned historical access for %s", first)
				}
			}
		})
	}
}

// Revoking evidence access across recorder and historical non-log roots must
// preserve both access and default ACL masks on roots, nested subdirectories,
// and files during full removal and setup cleanup.
func TestEvidenceRevokePreservesAccessAndDefaultMasks(t *testing.T) {
	const selected, unrelated, next = "60121", "60122", "60123"

	seedMaskedRoot := func(t *testing.T, root string) (sub, child string) {
		t.Helper()
		sub = filepath.Join(root, "nested")
		if err := os.MkdirAll(sub, modeDirPrivate); err != nil {
			t.Fatal(err)
		}
		child = filepath.Join(root, "private.jsonl")
		if err := os.WriteFile(child, []byte("private\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		dirACL := "u:" + selected + ":r-x,u:" + unrelated + ":r--,m::---,d:u::rwx,d:u:" + selected + ":r-x,d:u:" + unrelated + ":r--,d:g::---,d:m::---,d:o::---"
		logFixtureACL(t, root, "setfacl", "-n", "-m", dirACL)
		logFixtureACL(t, sub, "setfacl", "-n", "-m", dirACL)
		logFixtureACL(t, child, "setfacl", "-n", "-m", "u:"+selected+":r--,u:"+unrelated+":r--,m::---")
		return sub, child
	}

	assertMasksPreserved := func(t *testing.T, removed string, dirs, files []string) {
		t.Helper()
		for _, path := range append(slices.Clone(dirs), files...) {
			acl := currentLogACL(t, path)
			if hasEvidenceEntry(t, path, removed) {
				t.Errorf("revoked user %s still present on %s:\n%s", removed, path, acl)
			}
			if !strings.Contains(acl, "mask::---") || !strings.Contains(acl, "user:"+unrelated+":r--\t#effective:---") {
				t.Errorf("access mask widened for unrelated reader on %s:\n%s", path, acl)
			}
		}
		for _, dir := range dirs {
			acl := currentLogACL(t, dir)
			if !strings.Contains(acl, "default:mask::---") || !strings.Contains(acl, "default:user:"+unrelated+":r--\t#effective:---") {
				t.Errorf("default mask widened for unrelated reader on %s:\n%s", dir, acl)
			}
		}
	}

	t.Run("full removal across recorder and historical non-log root", func(t *testing.T) {
		env := evidenceCleanupFixture(t)
		grantEverything(t, env, selected)
		olderDir := filepath.Join(env.dataDir, "older-evidence")
		recSub, recChild := seedMaskedRoot(t, env.recorderDir())
		olderSub, olderChild := seedMaskedRoot(t, olderDir)
		if err := writeEvidenceACLInventory(env, evidenceACLInventory{
			Operator: selected,
			UID:      selected,
			Dirs:     []string{olderDir, env.recorderDir()},
		}); err != nil {
			t.Fatal(err)
		}
		if err := revokeEvidenceACLs(t.Context(), env, false); err != nil {
			t.Fatalf("revokeEvidenceACLs: %v", err)
		}
		assertMasksPreserved(t, selected,
			[]string{env.recorderDir(), recSub, olderDir, olderSub},
			[]string{recChild, olderChild},
		)
	})

	t.Run("setup cleanup across recorder and historical non-log root", func(t *testing.T) {
		env := evidenceCleanupFixture(t)
		olderDir := filepath.Join(env.dataDir, "older-evidence")
		recSub, recChild := seedMaskedRoot(t, env.recorderDir())
		olderSub, olderChild := seedMaskedRoot(t, olderDir)
		if err := writeEvidenceACLInventory(env, evidenceACLInventory{
			Dirs:    []string{olderDir, env.recorderDir()},
			Cleanup: []string{selected},
		}); err != nil {
			t.Fatal(err)
		}
		// Fail the new grant on dataDir right after finishEvidenceCleanup so we
		// observe the exact post-cleanup ACLs on both recorderDir and olderDir
		// without the new operator's -m grant mutating recorderDir.
		env.runCmd = func(ctx context.Context, name string, args ...string) (string, int, error) {
			if name == testSetfaclCmd && slices.Contains(args, "-m") && slices.Contains(args, env.dataDir) {
				return "", 1, errEvidenceFault
			}
			return realRunCommand(ctx, name, args...)
		}
		env.operatorUser = next
		step := stepGrantEvidenceACLs()
		if applied, err := step.apply(t.Context(), env); !applied || !errors.Is(err, errEvidenceFault) {
			t.Fatalf("apply = (%t, %v), want injected dataDir grant failure", applied, err)
		}
		env.runCmd = realRunCommand
		assertMasksPreserved(t, selected,
			[]string{env.recorderDir(), recSub, olderDir, olderSub},
			[]string{recChild, olderChild},
		)
		// Undoing the failed attempt must also preserve masks on recorderDir.
		if err := step.undo(t.Context(), env); err != nil {
			t.Fatalf("undo: %v", err)
		}
		assertMasksPreserved(t, selected,
			[]string{env.recorderDir(), recSub, olderDir, olderSub},
			[]string{recChild, olderChild},
		)
	})
}

// Explicit cleanup obligations for the active or selected operator must be
// preserved across live-only, cleanup-only backup, both-with-operator,
// cleanup-only live + active backup, and backup-only paths. Confirmed current
// recorder and log grants survive historical-root cleanup, while unconfirmed
// logs from interrupted states are still revoked, and incomplete cleanup keeps
// the backup until a retry succeeds.
func TestEvidenceSelectedCleanupObligations(t *testing.T) {
	const first, second, third, unrelated = "60121", "60122", "60123", "60199"

	setupOlderEvidence := func(t *testing.T, env *installEnv, uid string) (string, string) {
		t.Helper()
		olderDir := filepath.Join(env.dataDir, "older-evidence")
		if err := os.MkdirAll(olderDir, modeDirPrivate); err != nil {
			t.Fatal(err)
		}
		olderFile := filepath.Join(olderDir, "old.jsonl")
		if err := os.WriteFile(olderFile, []byte("old\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if out, code, err := realRunCommand(t.Context(), testSetfaclCmd, "-R", "-m", "u:"+uid+":rX", olderDir); err != nil || code != 0 {
			t.Fatalf("setfacl -R %s: exit %d: %v: %s", olderDir, code, err, out)
		}
		logFixtureACL(t, olderDir, "setfacl", "-m", "d:u:"+uid+":rX")
		return olderDir, olderFile
	}

	t.Run("live active B with confirmed log grant and cleanup-only backup retries cleanly", func(t *testing.T) {
		env := evidenceCleanupFixture(t)
		grantEverything(t, env, second)
		olderDir, olderFile := setupOlderEvidence(t, env, second)
		logFixtureACL(t, olderFile, "setfacl", "-n", "-m", "u:"+second+":r--,u:"+unrelated+":r--,m::---")

		writeInventoryBackup(t, env, evidenceACLInventory{
			Cleanup: []string{second},
			Dirs:    []string{olderDir},
		})
		if err := writeEvidenceACLInventory(env, evidenceACLInventory{
			Operator: second,
			UID:      second,
			Dirs:     env.evidenceACLDirs(),
		}); err != nil {
			t.Fatal(err)
		}

		// Fault historical-root cleanup first: setup must fail closed, retain
		// .bak, record the merged obligation durably, and leave confirmed
		// current grants untouched.
		origViewerACL := env.runViewerACL
		env.runViewerACL = func(ctx context.Context, file *os.File, name string, args ...string) (string, int, error) {
			if name == testSetfaclCmd && file.Name() == olderFile {
				return "", 1, errEvidenceFault
			}
			return origViewerACL(ctx, file, name, args...)
		}
		env.operatorUser, env.grantOperatorLogRead = second, false
		if applied, err := stepGrantEvidenceACLs().apply(t.Context(), env); applied || !errors.Is(err, errEvidenceFault) {
			t.Fatalf("interrupted historical cleanup = (%t, %v), want (false, errEvidenceFault)", applied, err)
		}
		if env.evidenceBackupSpent {
			t.Fatal("backup marked spent despite incomplete historical cleanup")
		}
		bak := env.evidenceACLInvPath + ".bak"
		if _, err := os.Lstat(bak); err != nil {
			t.Fatalf("backup retired despite incomplete historical cleanup: %v", err)
		}
		inv, err := loadEvidenceACLInventory(env)
		if err != nil || !slices.Contains(inv.Cleanup, second) || !slices.Contains(inv.Dirs, olderDir) {
			t.Fatalf("live inventory lost pending obligation after failure: %+v, %v", inv, err)
		}
		for _, path := range []string{env.dataDir, env.recorderDir(), env.logsDir(), env.serviceAuditLog} {
			if !hasEvidenceEntry(t, path, second) {
				t.Errorf("failed historical cleanup damaged confirmed grant on %s:\n%s", path, currentLogACL(t, path))
			}
		}

		// Clear fault and retry: historical root must be revoked without
		// unmasking unrelated readers, confirmed grants must survive, and .bak
		// must be retired.
		env.runViewerACL = origViewerACL
		if _, err := stepGrantEvidenceACLs().apply(t.Context(), env); err != nil {
			t.Fatalf("retry apply: %v", err)
		}
		confirmEvidenceACLInventory(env)
		for _, path := range []string{olderDir, olderFile} {
			if hasEvidenceEntry(t, path, second) {
				t.Errorf("selected operator kept historical access on %s:\n%s", path, currentLogACL(t, path))
			}
		}
		olderFileACL := currentLogACL(t, olderFile)
		if !strings.Contains(olderFileACL, "mask::---") || !strings.Contains(olderFileACL, "user:"+unrelated+":r--\t#effective:---") {
			t.Errorf("historical cleanup unmasked unrelated reader on %s:\n%s", olderFile, olderFileACL)
		}
		for _, path := range []string{env.dataDir, env.recorderDir(), env.logsDir(), env.serviceAuditLog} {
			if !hasEvidenceEntry(t, path, second) {
				t.Errorf("repair dropped confirmed grant on %s:\n%s", path, currentLogACL(t, path))
			}
		}
		if _, err := os.Lstat(bak); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("backup remained after completed cleanup: %v", err)
		}
	})

	for _, tc := range []struct {
		name string
		live func(env *installEnv) evidenceACLInventory
	}{
		{
			name: "pending log grant revokes unconfirmed logs and historical root",
			live: func(env *installEnv) evidenceACLInventory {
				return evidenceACLInventory{
					Operator:        second,
					UID:             second,
					Dirs:            env.evidenceACLDirs(),
					PendingLogGrant: true,
				}
			},
		},
		{
			name: "unrecorded log ACL revokes unconfirmed logs and historical root",
			live: func(env *installEnv) evidenceACLInventory {
				return evidenceACLInventory{
					Operator: second,
					UID:      second,
					Dirs:     []string{env.recorderDir()},
				}
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := evidenceCleanupFixture(t)
			grantEverything(t, env, second)
			olderDir, olderFile := setupOlderEvidence(t, env, second)
			writeInventoryBackup(t, env, evidenceACLInventory{
				Cleanup: []string{second},
				Dirs:    []string{olderDir},
			})
			if err := writeEvidenceACLInventory(env, tc.live(env)); err != nil {
				t.Fatal(err)
			}

			env.operatorUser, env.grantOperatorLogRead = second, false
			if _, err := stepGrantEvidenceACLs().apply(t.Context(), env); err != nil {
				t.Fatalf("apply: %v", err)
			}
			confirmEvidenceACLInventory(env)
			for _, path := range []string{olderDir, olderFile, env.logsDir(), env.serviceAuditLog} {
				if hasEvidenceEntry(t, path, second) {
					t.Errorf("unconfirmed or historical access survived on %s:\n%s", path, currentLogACL(t, path))
				}
			}
			for _, path := range []string{env.dataDir, env.recorderDir()} {
				if !hasEvidenceEntry(t, path, second) {
					t.Errorf("selected operator missing recorder access on %s:\n%s", path, currentLogACL(t, path))
				}
			}
			if _, err := os.Lstat(env.evidenceACLInvPath + ".bak"); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("backup remained after confirm: %v", err)
			}
		})
	}

	t.Run("live-only active B with confirmed log grant and explicit cleanup", func(t *testing.T) {
		env := evidenceCleanupFixture(t)
		grantEverything(t, env, second)
		olderDir, olderFile := setupOlderEvidence(t, env, second)
		if err := writeEvidenceACLInventory(env, evidenceACLInventory{
			Operator: second,
			UID:      second,
			Dirs:     []string{olderDir, env.logsDir(), env.recorderDir()},
			Cleanup:  []string{second},
		}); err != nil {
			t.Fatal(err)
		}

		env.operatorUser, env.grantOperatorLogRead = second, false
		if _, err := stepGrantEvidenceACLs().apply(t.Context(), env); err != nil {
			t.Fatalf("apply: %v", err)
		}
		confirmEvidenceACLInventory(env)
		for _, path := range []string{olderDir, olderFile} {
			if hasEvidenceEntry(t, path, second) {
				t.Errorf("historical access survived on %s:\n%s", path, currentLogACL(t, path))
			}
		}
		for _, path := range []string{env.dataDir, env.recorderDir(), env.logsDir(), env.serviceAuditLog} {
			if !hasEvidenceEntry(t, path, second) {
				t.Errorf("confirmed grant lost on %s:\n%s", path, currentLogACL(t, path))
			}
		}
	})

	t.Run("both-with-operator live B and backup A carrying B cleanup obligation", func(t *testing.T) {
		env := evidenceCleanupFixture(t)
		grantEverything(t, env, first)
		grantEverything(t, env, second)
		olderDir, olderFile := setupOlderEvidence(t, env, first)
		if out, code, err := realRunCommand(t.Context(), testSetfaclCmd, "-R", "-m", "u:"+second+":rX", olderDir); err != nil || code != 0 {
			t.Fatalf("setfacl -R %s: exit %d: %v: %s", olderDir, code, err, out)
		}
		logFixtureACL(t, olderDir, "setfacl", "-m", "d:u:"+second+":rX")

		writeInventoryBackup(t, env, evidenceACLInventory{
			Operator: first,
			UID:      first,
			Dirs:     []string{olderDir, env.logsDir(), env.recorderDir()},
			Cleanup:  []string{second},
		})
		if err := writeEvidenceACLInventory(env, evidenceACLInventory{
			Operator: second,
			UID:      second,
			Dirs:     env.evidenceACLDirs(),
		}); err != nil {
			t.Fatal(err)
		}

		env.operatorUser, env.grantOperatorLogRead = second, false
		if _, err := stepGrantEvidenceACLs().apply(t.Context(), env); err != nil {
			t.Fatalf("apply: %v", err)
		}
		confirmEvidenceACLInventory(env)
		assertNoEvidenceAccess(t, env, first)
		for _, path := range []string{olderDir, olderFile} {
			if hasEvidenceEntry(t, path, first) || hasEvidenceEntry(t, path, second) {
				t.Errorf("historical access survived on %s:\n%s", path, currentLogACL(t, path))
			}
		}
		for _, path := range []string{env.dataDir, env.recorderDir(), env.logsDir(), env.serviceAuditLog} {
			if !hasEvidenceEntry(t, path, second) {
				t.Errorf("confirmed grant lost on %s:\n%s", path, currentLogACL(t, path))
			}
		}
		if _, err := os.Lstat(env.evidenceACLInvPath + ".bak"); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("backup remained after confirm: %v", err)
		}
	})

	t.Run("cleanup-only live carrying B obligation alongside active backup B", func(t *testing.T) {
		env := evidenceCleanupFixture(t)
		grantEverything(t, env, second)
		olderDir, olderFile := setupOlderEvidence(t, env, second)
		writeInventoryBackup(t, env, evidenceACLInventory{
			Operator: second,
			UID:      second,
			Dirs:     env.evidenceACLDirs(),
		})
		if err := writeEvidenceACLInventory(env, evidenceACLInventory{
			Cleanup: []string{second},
			Dirs:    []string{olderDir},
		}); err != nil {
			t.Fatal(err)
		}

		env.operatorUser, env.grantOperatorLogRead = second, false
		if _, err := stepGrantEvidenceACLs().apply(t.Context(), env); err != nil {
			t.Fatalf("apply: %v", err)
		}
		confirmEvidenceACLInventory(env)
		for _, path := range []string{olderDir, olderFile} {
			if hasEvidenceEntry(t, path, second) {
				t.Errorf("historical access survived on %s:\n%s", path, currentLogACL(t, path))
			}
		}
		for _, path := range []string{env.dataDir, env.recorderDir(), env.logsDir(), env.serviceAuditLog} {
			if !hasEvidenceEntry(t, path, second) {
				t.Errorf("confirmed grant lost on %s:\n%s", path, currentLogACL(t, path))
			}
		}
		if _, err := os.Lstat(env.evidenceACLInvPath + ".bak"); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("backup remained after confirm: %v", err)
		}
	})

	t.Run("backup-only cleanup record for B revokes abandoned logs and historical root", func(t *testing.T) {
		env := evidenceCleanupFixture(t)
		grantEverything(t, env, second)
		olderDir, olderFile := setupOlderEvidence(t, env, second)
		writeInventoryBackup(t, env, evidenceACLInventory{
			Cleanup: []string{second},
			Dirs:    []string{olderDir, env.recorderDir()},
		})

		env.operatorUser, env.grantOperatorLogRead = second, false
		if _, err := stepGrantEvidenceACLs().apply(t.Context(), env); err != nil {
			t.Fatalf("apply: %v", err)
		}
		confirmEvidenceACLInventory(env)
		for _, path := range []string{olderDir, olderFile, env.logsDir(), env.serviceAuditLog} {
			if hasEvidenceEntry(t, path, second) {
				t.Errorf("abandoned access survived on %s:\n%s", path, currentLogACL(t, path))
			}
		}
		for _, path := range []string{env.dataDir, env.recorderDir()} {
			if !hasEvidenceEntry(t, path, second) {
				t.Errorf("selected operator missing recorder access on %s:\n%s", path, currentLogACL(t, path))
			}
		}
		if _, err := os.Lstat(env.evidenceACLInvPath + ".bak"); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("backup remained after confirm: %v", err)
		}
	})

	t.Run("operator switch B to C with cleanup-only backup for B preserves B confirmed grants on undo", func(t *testing.T) {
		env := evidenceCleanupFixture(t)
		grantEverything(t, env, second)
		olderDir, olderFile := setupOlderEvidence(t, env, second)
		writeInventoryBackup(t, env, evidenceACLInventory{
			Cleanup: []string{second},
			Dirs:    []string{olderDir},
		})
		if err := writeEvidenceACLInventory(env, evidenceACLInventory{
			Operator: second,
			UID:      second,
			Dirs:     env.evidenceACLDirs(),
		}); err != nil {
			t.Fatal(err)
		}

		env.operatorUser, env.grantOperatorLogRead = third, false
		step := stepGrantEvidenceACLs()
		if applied, err := step.apply(t.Context(), env); err != nil || !applied {
			t.Fatalf("apply B->C = (%t, %v)", applied, err)
		}
		if err := step.undo(t.Context(), env); err != nil {
			t.Fatalf("undo B->C: %v", err)
		}
		assertNoEvidenceAccess(t, env, third)
		for _, path := range []string{olderDir, olderFile} {
			if hasEvidenceEntry(t, path, second) || hasEvidenceEntry(t, path, third) {
				t.Errorf("abandoned historical access survived undo on %s:\n%s", path, currentLogACL(t, path))
			}
		}
		for _, path := range []string{env.dataDir, env.recorderDir(), env.logsDir(), env.serviceAuditLog} {
			if !hasEvidenceEntry(t, path, second) {
				t.Errorf("undo lost B confirmed grant on %s:\n%s", path, currentLogACL(t, path))
			}
		}
		if _, err := os.Lstat(env.evidenceACLInvPath + ".bak"); err != nil {
			t.Errorf("backup deleted during rolled-back switch: %v", err)
		}
	})
}
