// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package contain

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

const testLogReader = "60120"

// Use a real, private log and a numeric reader distinct from the file owner.
// The non-root test process stands in for the service. No system users change.
func logAccessFixture(t *testing.T) *installEnv {
	t.Helper()
	for _, tool := range []string{"setfacl", "getfacl"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("missing %s: %v", tool, err)
		}
	}
	env, _, _ := newFakeEnv(t)
	if err := os.MkdirAll(env.logsDir(), modeDirPrivate); err != nil {
		t.Fatal(err)
	}
	env.serviceAuditLog = filepath.Join(env.logsDir(), "requests.log")
	if err := os.WriteFile(env.serviceAuditLog, []byte("event\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	env.runViewerACL = runViewerACLCommand
	lookup := env.lookupUser
	env.lookupUser = func(name string) (*user.User, error) {
		switch name {
		case env.proxyUserName:
			return &user.User{Username: name, Uid: strconv.Itoa(os.Getuid()), Gid: strconv.Itoa(os.Getgid())}, nil
		case containInstallOperatorUser:
			return &user.User{Username: name, Uid: testLogReader, Gid: testLogReader}, nil
		default:
			return lookup(name)
		}
	}
	return env
}

func logFixtureACL(t *testing.T, path, command string, args ...string) string {
	t.Helper()
	f, err := os.OpenInRoot(filepath.Dir(path), filepath.Base(path))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	out, code, err := runViewerACLCommand(t.Context(), f, command, append(args, path)...)
	if err != nil || code != 0 {
		t.Fatalf("%s %s: exit %d: %v: %s", command, path, code, err, out)
	}
	return out
}

func currentLogACL(t *testing.T, path string) string {
	t.Helper()
	return logFixtureACL(t, path, "getfacl", "-cpn")
}

func TestOperatorLogCurrentFileOnly(t *testing.T) {
	env := logAccessFixture(t)
	sibling := filepath.Join(env.logsDir(), "previous.log")
	if err := os.WriteFile(sibling, []byte("previous\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	before := currentLogACL(t, sibling)
	for range 2 {
		if err := finishOperatorLogGrant(t.Context(), env); err != nil {
			t.Fatal(err)
		}
		file := currentLogACL(t, env.serviceAuditLog)
		if !strings.Contains(file, "user:"+testLogReader+":r--\n") || !strings.Contains(file, "mask::r--\n") {
			t.Fatalf("no effective read grant: %s", file)
		}
		dir := currentLogACL(t, env.logsDir())
		if !strings.Contains(dir, "user:"+testLogReader+":r-x\n") || strings.Contains(dir, "default:") {
			t.Fatalf("the event reader needs to open the final directory without granting inherited access: %s", dir)
		}
		if currentLogACL(t, sibling) != before {
			t.Fatal("granted access to another file")
		}
	}
}

func TestOperatorLogFailedSetupRestoresExistingACLs(t *testing.T) {
	env := logAccessFixture(t)
	log := env.serviceAuditLog
	// A legacy inherited reader and another account are present but masked.
	logFixtureACL(t, log, "setfacl", "-n", "-m", "u:"+testLogReader+":r-x,u:60121:r--,g::r-x,m::---")
	logFixtureACL(t, env.logsDir(), "setfacl", "-m", "u:"+testLogReader+":r-x")
	before, dir := currentLogACL(t, log), currentLogACL(t, env.logsDir())
	pending := pendingServiceInstallPath(env)
	if err := os.MkdirAll(filepath.Dir(pending), modeDirPrivate); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pending, []byte(pendingServiceInstallRecord), 0o600); err != nil {
		t.Fatal(err)
	}
	env.removeFile = func(path string) error {
		if path != pending {
			t.Fatalf("unrelated removal %s", path)
		}
		got := currentLogACL(t, log)
		if !strings.Contains(got, "mask::r--") || !strings.Contains(got, "user:60121:---") || !strings.Contains(got, "group::--x") {
			t.Fatalf("another account gained access: %s", got)
		}
		return os.ErrPermission
	}
	if err := finishOperatorLogGrant(t.Context(), env); !errors.Is(err, os.ErrPermission) {
		t.Fatalf("pending marker failure: %v", err)
	}
	if got := currentLogACL(t, log); got != before || currentLogACL(t, env.logsDir()) != dir {
		t.Fatalf("log permissions changed after rollback, before %s, after %s", before, got)
	}
}

func TestOperatorLogRotationUndoPreservesMask(t *testing.T) {
	env := logAccessFixture(t)
	dir, log := env.logsDir(), env.serviceAuditLog
	logFixtureACL(t, dir, "setfacl", "-m", "u:"+testLogReader+":r-x,d:u:"+testLogReader+":r-x")
	logFixtureACL(t, log, "setfacl", "-n", "-m", "u:"+testLogReader+":r-x,m::---")
	before, parent := currentLogACL(t, log), currentLogACL(t, dir)
	runner := newFakeRunner()
	env.runCmd = runner.run
	priorEvidenceTraversal(env, runner)
	prior := evidenceACLInventory{Operator: env.operatorUser, Dirs: []string{dir}}
	if err := writeEvidenceACLInventory(env, prior); err != nil {
		t.Fatal(err)
	}
	env.operatorUser = "second-operator"
	priorLookup := env.lookupUser
	env.lookupUser = func(name string) (*user.User, error) {
		if name == env.operatorUser {
			return &user.User{Username: name, Uid: "60121", Gid: "60121"}, nil
		}
		return priorLookup(name)
	}
	grant := stepGrantEvidenceACLs()
	if applied, err := grant.apply(t.Context(), env); err != nil || !applied {
		t.Fatalf("change operator: applied=%t, %v", applied, err)
	}
	if strings.Contains(currentLogACL(t, log)+currentLogACL(t, dir), "user:"+testLogReader+":") {
		t.Fatal("previous operator retained a log grant")
	}
	if !rollbackRunnerCalled(runner, testSetfaclCmd, "-n -x u:"+prior.Operator+" "+env.dataDir) {
		t.Error("previous operator retained parent traversal")
	}
	if err := grant.undo(t.Context(), env); err != nil {
		t.Fatal(err)
	}
	if !evidenceACLInventoryCovers(env, prior.Operator, []string{dir}) {
		t.Error("lost previous operator's removal record")
	}
	if got := currentLogACL(t, log); got != before || currentLogACL(t, dir) != parent {
		t.Fatalf("prior operator's ACL changed after undo: %s", got)
	}
}

func TestOperatorLogFileFailureRollsBackTraversal(t *testing.T) {
	env := logAccessFixture(t)
	before := currentLogACL(t, env.logsDir())
	writeErr := errors.New("cannot update log permissions")
	env.runViewerACL = func(ctx context.Context, f *os.File, name string, args ...string) (string, int, error) {
		if name == "setfacl" && f.Name() == env.serviceAuditLog {
			return "", 1, writeErr
		}
		return runViewerACLCommand(ctx, f, name, args...)
	}
	if err := finishOperatorLogGrant(t.Context(), env); !errors.Is(err, writeErr) {
		t.Fatalf("log permission failure: %v", err)
	}
	if got := currentLogACL(t, env.logsDir()); got != before {
		t.Fatalf("traversal survived failure: %s", got)
	}
}

func TestOperatorLogGrantChecksBothPaths(t *testing.T) {
	for _, target := range []string{"file", "directory"} {
		t.Run(target, func(t *testing.T) {
			env := logAccessFixture(t)
			dir, log := env.logsDir(), env.serviceAuditLog
			before, parent := currentLogACL(t, log), currentLogACL(t, dir)
			path := log
			if target == "directory" {
				path = dir
			}
			runner := newFakeRunner()
			mode := "-r"
			if target == "directory" {
				mode = "-rx"
			}
			runner.on(argvFor("sudo", "-n", "-u", env.operatorUser, "--", "env", "-i", "/bin/bash", "--noprofile", "--norc", "-c", agentPathScript, "pipelock-access", mode, path), "", agentPathDenied, nil)
			env.runCmd = runner.run
			err := finishOperatorLogGrant(t.Context(), env)
			if err == nil || !strings.Contains(err.Error(), path) || !strings.Contains(err.Error(), env.operatorUser) {
				t.Fatalf("missing reader check failure: %v", err)
			}
			if got := currentLogACL(t, log); got != before || currentLogACL(t, dir) != parent {
				t.Fatal("grant not rolled back after effective access check failed")
			}
		})
	}
}

func TestOperatorLogRetryLeavesUnrelatedBackupsAlone(t *testing.T) {
	env := logAccessFixture(t)
	backup := filepath.Join(env.logsDir(), "archived.log")
	other := filepath.Join(env.logsDir(), "previous.log")
	if err := os.WriteFile(backup, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(backup, other); err != nil {
		t.Fatal(err)
	}
	before := currentLogACL(t, backup)
	var changes logACLChanges
	if err := changes.remove(t.Context(), env, env.operatorUser); err != nil {
		t.Fatalf("unrelated backup blocked cleanup: %v", err)
	}
	if got := currentLogACL(t, backup); got != before || len(changes) != 0 {
		t.Errorf("unrelated backup changed: %s", got)
	}
	logFixtureACL(t, backup, "setfacl", "-m", "u:"+testLogReader+":r--")
	before = currentLogACL(t, backup)
	if err := changes.remove(t.Context(), env, env.operatorUser); err == nil {
		t.Fatal("attempted to change permissions on a linked file")
	}
	if got := currentLogACL(t, backup); got != before {
		t.Errorf("linked file changed: %s", got)
	}
}

func TestOperatorLogGrantRejectsAmbiguousPaths(t *testing.T) {
	for _, tc := range []string{"missing", "symlink", "hard link", "directory"} {
		t.Run(tc, func(t *testing.T) {
			env := logAccessFixture(t)
			before := currentLogACL(t, env.serviceAuditLog)
			dir := currentLogACL(t, env.logsDir())
			realPath := env.serviceAuditLog
			env.serviceAuditLog = filepath.Join(env.logsDir(), "selected.log")
			var err error
			switch tc {
			case "symlink":
				err = os.Symlink(realPath, env.serviceAuditLog)
			case "hard link":
				err = os.Link(realPath, env.serviceAuditLog)
			case "directory":
				err = os.Mkdir(env.serviceAuditLog, modeDirPrivate)
			}
			if err != nil {
				t.Fatal(err)
			}
			if tc != "missing" {
				if err = checkOperatorLogPath(env, true); err == nil {
					t.Errorf("preview accepted %s", tc)
				}
			}
			if err = finishOperatorLogGrant(t.Context(), env); err == nil {
				t.Fatalf("accepted %s as a single current log file", tc)
			}
			if currentLogACL(t, realPath) != before || currentLogACL(t, env.logsDir()) != dir {
				t.Fatal("failed request changed log access")
			}
		})
	}
}

func TestOperatorLogRevokeDoesNotUnmaskAnotherReader(t *testing.T) {
	env := logAccessFixture(t)
	env.runCmd = realRunCommand
	dir, log := env.logsDir(), env.serviceAuditLog
	logFixtureACL(t, env.dataDir, "setfacl", "-n", "-m", "u:"+testLogReader+":--x,u:60121:r--,m::--x")
	logFixtureACL(t, dir, "setfacl", "-m", "u:"+testLogReader+":r-x,d:u:"+testLogReader+":r-x")
	logFixtureACL(t, log, "setfacl", "-n", "-m", "u:"+testLogReader+":r--,u:60121:r--,m::---")
	inv := evidenceACLInventory{Operator: testLogReader, Dirs: []string{dir}}
	if err := revokeEvidenceACLDirs(t.Context(), env, inv); err != nil {
		t.Fatal(err)
	}
	got := currentLogACL(t, log)
	if !strings.Contains(got, "mask::---") || !strings.Contains(got, "user:60121:r--") {
		t.Fatalf("removing one reader changed another reader's access: %s", got)
	}
	if parent := currentLogACL(t, env.dataDir); !strings.Contains(parent, "mask::--x") || !strings.Contains(parent, "user:60121:r--") {
		t.Errorf("removal changed another reader's parent permissions: %s", parent)
	}
	if strings.Contains(got+currentLogACL(t, dir)+currentLogACL(t, env.dataDir), "user:"+testLogReader+":") {
		t.Error("log reader remains after removal")
	}
}

func TestOperatorLogIncompleteUndoRetainsCleanupRecord(t *testing.T) {
	env := logAccessFixture(t)
	env.grantOperatorLogRead = true
	grant := stepGrantEvidenceACLs()
	if applied, err := grant.apply(t.Context(), env); err != nil || !applied {
		t.Fatalf("prepare: applied=%t, error=%v", applied, err)
	}
	setupErr := errors.New("file grant failed")
	restoreErr := errors.New("directory restore failed")
	changed := false
	env.runViewerACL = func(ctx context.Context, f *os.File, name string, args ...string) (string, int, error) {
		if name == "setfacl" {
			if f.Name() == env.serviceAuditLog {
				return "", 1, setupErr
			}
			if changed {
				return "", 1, restoreErr
			}
			changed = true
		}
		return runViewerACLCommand(ctx, f, name, args...)
	}
	if err := finishOperatorLogGrant(t.Context(), env); !errors.Is(err, setupErr) || !errors.Is(err, restoreErr) {
		t.Fatalf("expected both the original and cleanup errors: %v", err)
	}
	if err := grant.undo(t.Context(), env); err != nil {
		t.Fatal(err)
	}
	if !evidenceACLInventoryCovers(env, env.operatorUser, []string{env.logsDir()}) {
		t.Fatal("remaining log permission lost its removal record")
	}
}

// A failed grant can leave log entries behind even when undo successfully
// removed access to the parent. Regranting traversal must not revive them.
func TestOperatorLogRetryAfterIncompleteUndo(t *testing.T) {
	for _, tc := range []struct {
		name, next string
		blocked    bool
	}{
		{"same operator", testLogReader, false},
		{"replacement operator", "60121", false},
		{"cleanup still unavailable", testLogReader, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := logAccessFixture(t)
			lookup := env.lookupUser
			env.lookupUser = func(name string) (*user.User, error) {
				if name == testLogReader || name == "60121" {
					return &user.User{Username: name, Uid: name, Gid: name}, nil
				}
				return lookup(name)
			}
			dir, log := env.logsDir(), env.serviceAuditLog
			prior := evidenceACLInventory{Operator: testLogReader, Dirs: env.evidenceACLDirs()}
			if err := writeEvidenceACLInventory(env, prior); err != nil {
				t.Fatal(err)
			}
			logFixtureACL(t, dir, "setfacl", "-m", "u:"+testLogReader+":r-x,d:u:"+testLogReader+":r-x")
			logFixtureACL(t, log, "setfacl", "-m", "u:"+testLogReader+":r--")
			env.operatorUser = tc.next
			entry := "user:" + testLogReader + ":"
			stale := func() bool {
				return strings.Contains(currentLogACL(t, dir)+currentLogACL(t, log), entry)
			}
			if !stale() || strings.Contains(currentLogACL(t, env.dataDir), entry) {
				t.Fatal("expected residual log entries without parent access")
			}
			readErr := errors.New("log permissions unavailable")
			if tc.blocked {
				env.runViewerACL = func(ctx context.Context, f *os.File, name string, args ...string) (string, int, error) {
					if f.Name() == log && name == "getfacl" {
						return "", 1, readErr
					}
					return runViewerACLCommand(ctx, f, name, args...)
				}
			}
			env.runCmd = func(ctx context.Context, name string, args ...string) (string, int, error) {
				if name == "setfacl" && args[len(args)-1] == env.dataDir && strings.Contains(strings.Join(args, " "), "-m ") && stale() {
					t.Error("restored parent access before clearing the failed log grant")
				}
				return realRunCommand(ctx, name, args...)
			}
			grant := stepGrantEvidenceACLs()
			applied, err := grant.apply(t.Context(), env)
			if tc.blocked {
				if !errors.Is(err, readErr) || applied || strings.Contains(currentLogACL(t, env.dataDir), entry) || !evidenceACLInventoryCovers(env, prior.Operator, prior.Dirs) {
					t.Fatalf("incomplete cleanup changed the grant or inventory: applied=%t err=%v", applied, err)
				}
				return
			}
			if err != nil || !applied {
				t.Fatalf("retry applied=%t: %v", applied, err)
			}
			if stale() || !strings.Contains(currentLogACL(t, env.dataDir), "user:"+tc.next+":--x") {
				t.Fatalf("retry did not clear old permissions before restoring access: %s %s", currentLogACL(t, dir), currentLogACL(t, log))
			}
			if err := grant.undo(t.Context(), env); err != nil {
				t.Fatal(err)
			}
			if stale() {
				t.Error("undo of the retry restored an abandoned grant")
			}
		})
	}
}

// An interrupted change of operator restores the first operator but keeps the
// replacement's cleanup record. Whoever setup is repeated for, only that
// account can end up with access, and removal must account for the first one.
func TestOperatorLogRetryAfterInterruptedOperatorChange(t *testing.T) {
	const first, replacement, third = testLogReader, "60121", "60122"
	for _, tc := range []struct {
		name, next string
		undo       bool
	}{
		{"first operator", first, false},
		{"replacement operator", replacement, false},
		{"third operator", third, false},
		{"replacement fails again", replacement, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := logAccessFixture(t)
			env.runCmd = realRunCommand
			lookup := env.lookupUser
			env.lookupUser = func(name string) (*user.User, error) {
				if slices.Contains([]string{first, replacement, third}, name) {
					return &user.User{Username: name, Uid: name, Gid: name}, nil
				}
				return lookup(name)
			}
			dir, log := env.logsDir(), env.serviceAuditLog
			has := func(uid string) (parent, logs bool) {
				entry := "user:" + uid + ":"
				return strings.Contains(currentLogACL(t, env.dataDir), entry), strings.Contains(currentLogACL(t, dir)+currentLogACL(t, log), entry)
			}
			logFixtureACL(t, env.dataDir, "setfacl", "-m", "u:"+first+":--x")
			logFixtureACL(t, dir, "setfacl", "-m", "u:"+first+":r-x")
			logFixtureACL(t, log, "setfacl", "-m", "u:"+first+":r--")
			if err := writeEvidenceACLInventory(env, evidenceACLInventory{Operator: first, Dirs: env.evidenceACLDirs()}); err != nil {
				t.Fatal(err)
			}

			env.operatorUser, env.grantOperatorLogRead = replacement, true
			change := stepGrantEvidenceACLs()
			if applied, err := change.apply(t.Context(), env); err != nil || !applied {
				t.Fatalf("change operator: applied=%t: %v", applied, err)
			}
			unavailable, sets := errors.New("log permissions unavailable"), 0
			env.runViewerACL = func(ctx context.Context, f *os.File, name string, args ...string) (string, int, error) {
				if name == "setfacl" {
					if sets++; sets > 1 {
						return "", 1, unavailable
					}
				}
				return runViewerACLCommand(ctx, f, name, args...)
			}
			if err := finishOperatorLogGrant(t.Context(), env); !errors.Is(err, unavailable) || !env.logRestoreFailed {
				t.Fatalf("expected an incomplete grant rollback: %v", err)
			}
			env.runViewerACL = runViewerACLCommand
			if err := change.undo(t.Context(), env); err != nil {
				t.Fatal(err)
			}
			if parent, logs := has(first); !parent || !logs {
				t.Fatal("undo did not restore the first operator")
			}

			env.operatorUser, env.grantOperatorLogRead = tc.next, false
			retry := stepGrantEvidenceACLs()
			if applied, err := retry.apply(t.Context(), env); err != nil || !applied {
				t.Fatalf("retry: applied=%t: %v", applied, err)
			}
			if tc.undo {
				if err := retry.undo(t.Context(), env); err != nil {
					t.Fatal(err)
				}
				if !evidenceACLInventoryCovers(env, first, env.evidenceACLDirs()) {
					t.Error("second undo lost the first operator's removal record")
				}
			}
			for _, uid := range []string{first, replacement, third} {
				kept := uid == first && (tc.next == first || tc.undo)
				parent, logs := has(uid)
				if want := kept || (uid == tc.next && !tc.undo); parent != want || logs != kept {
					t.Errorf("%s after retry: parent=%t logs=%t", uid, parent, logs)
				}
			}
			if err := revokeEvidenceACLs(t.Context(), env, true); err != nil {
				t.Fatal(err)
			}
			for _, uid := range []string{first, replacement, third} {
				if parent, logs := has(uid); parent || logs {
					t.Errorf("%s after removal: parent=%t logs=%t", uid, parent, logs)
				}
			}
		})
	}
}

// Same-operator setup that fails during --grant-operator-log-read and cannot
// roll back the log ACL keeps parent traversal for the recorder. A subsequent
// no-flag retry must clear those unconfirmed log ACLs instead of treating them
// as a surviving prior grant; once a grant completes, repair keeps it.
func TestOperatorLogSameOperatorIncompleteUndoClearsPendingGrant(t *testing.T) {
	for _, tc := range []struct {
		name      string
		confirmed bool
	}{
		{name: "incomplete grant cleared on no-flag retry", confirmed: false},
		{name: "completed grant survives no-flag repair", confirmed: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := logAccessFixture(t)
			env.runCmd = realRunCommand
			lookup := env.lookupUser
			env.lookupUser = func(name string) (*user.User, error) {
				if name == testLogReader {
					return &user.User{Username: name, Uid: name, Gid: name}, nil
				}
				return lookup(name)
			}
			dir, log := env.logsDir(), env.serviceAuditLog
			hasLogs := func() bool {
				entry := "user:" + testLogReader + ":"
				return strings.Contains(currentLogACL(t, dir)+currentLogACL(t, log), entry)
			}

			// Initial install without log access.
			env.operatorUser, env.grantOperatorLogRead = testLogReader, false
			if applied, err := stepGrantEvidenceACLs().apply(t.Context(), env); err != nil || !applied {
				t.Fatalf("initial install: applied=%t err=%v", applied, err)
			}
			confirmEvidenceACLInventory(env)

			// Upgrade with --grant-operator-log-read.
			env.grantOperatorLogRead = true
			upgrade := stepGrantEvidenceACLs()
			if applied, err := upgrade.apply(t.Context(), env); err != nil || !applied {
				t.Fatalf("upgrade apply: applied=%t err=%v", applied, err)
			}
			env.runCmd = func(ctx context.Context, name string, args ...string) (string, int, error) {
				if name == "sudo" {
					return "", 0, nil
				}
				return realRunCommand(ctx, name, args...)
			}
			if tc.confirmed {
				if err := finishOperatorLogGrant(t.Context(), env); err != nil {
					t.Fatalf("finishOperatorLogGrant: %v", err)
				}
			} else {
				pending := pendingServiceInstallPath(env)
				if err := os.MkdirAll(filepath.Dir(pending), modeDirTraversable); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(pending, []byte(pendingServiceInstallRecord), 0o600); err != nil {
					t.Fatal(err)
				}
				origRemove := env.removeFile
				env.removeFile = func(path string) error {
					if path == pending {
						return os.ErrPermission
					}
					return origRemove(path)
				}
				sets := 0
				restoreErr := errors.New("log restore failed")
				env.runViewerACL = func(ctx context.Context, f *os.File, name string, args ...string) (string, int, error) {
					if name == "setfacl" {
						if sets++; sets > 2 {
							return "", 1, restoreErr
						}
					}
					return runViewerACLCommand(ctx, f, name, args...)
				}
				err := finishOperatorLogGrant(t.Context(), env)
				if !errors.Is(err, os.ErrPermission) || !errors.Is(err, restoreErr) || !env.logRestoreFailed {
					t.Fatalf("expected incomplete log rollback, got err=%v logRestoreFailed=%t", err, env.logRestoreFailed)
				}
				env.runViewerACL = runViewerACLCommand
				env.removeFile = origRemove
				if err := upgrade.undo(t.Context(), env); err != nil {
					t.Fatalf("upgrade undo: %v", err)
				}
			}
			env.runCmd = realRunCommand

			// Retry without --grant-operator-log-read.
			env.grantOperatorLogRead = false
			if applied, err := stepGrantEvidenceACLs().apply(t.Context(), env); err != nil || !applied {
				t.Fatalf("no-flag retry: applied=%t err=%v", applied, err)
			}
			confirmEvidenceACLInventory(env)
			inv, err := loadEvidenceACLInventory(env)
			if err != nil {
				t.Fatal(err)
			}
			if inv.PendingLogGrant || inv.Replacing != "" {
				t.Errorf("confirmed inventory retained transient markers: %+v", inv)
			}
			if gotLogs := hasLogs(); gotLogs != tc.confirmed {
				t.Errorf("log ACLs after no-flag retry = %t, want %t (inv=%+v)", gotLogs, tc.confirmed, inv)
			}
			if gotDir := slices.Contains(inv.Dirs, dir); gotDir != tc.confirmed {
				t.Errorf("inventory logsDir = %t, want %t (inv=%+v)", gotDir, tc.confirmed, inv)
			}
		})
	}
}

// When undo of an operator change restores the earlier operator but fails to
// revoke the replacement (leaving both on dataDir), a retry for any operator
// must finish the interrupted undo and leave only the selected operator active.
// After a completed operator change, a manual administrator grant on the backup
// operator stays untouched.
func TestOperatorLogRetryAfterFailedRevokeInOperatorChangeUndo(t *testing.T) {
	const first, replacement, third = testLogReader, "60121", "60122"
	for _, tc := range []struct {
		name             string
		next             string
		grantOnFailedRun bool
		failFirstParent  bool
	}{
		{name: "retry first operator", next: first},
		{name: "retry replacement operator", next: replacement, grantOnFailedRun: true},
		{name: "retry third operator", next: third},
		{name: "first parent restore failed retry first", next: first, failFirstParent: true},
		{name: "first parent restore failed retry third", next: third, failFirstParent: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := logAccessFixture(t)
			env.runCmd = realRunCommand
			lookup := env.lookupUser
			env.lookupUser = func(name string) (*user.User, error) {
				if slices.Contains([]string{first, replacement, third}, name) {
					return &user.User{Username: name, Uid: name, Gid: name}, nil
				}
				return lookup(name)
			}
			dir, log := env.logsDir(), env.serviceAuditLog
			has := func(uid string) (parent, logs bool) {
				entry := "user:" + uid + ":"
				return strings.Contains(currentLogACL(t, env.dataDir), entry), strings.Contains(currentLogACL(t, dir)+currentLogACL(t, log), entry)
			}
			logFixtureACL(t, env.dataDir, "setfacl", "-m", "u:"+first+":--x")
			logFixtureACL(t, dir, "setfacl", "-m", "u:"+first+":r-x")
			logFixtureACL(t, log, "setfacl", "-m", "u:"+first+":r--")
			if err := writeEvidenceACLInventory(env, evidenceACLInventory{Operator: first, Dirs: env.evidenceACLDirs()}); err != nil {
				t.Fatal(err)
			}

			env.operatorUser, env.grantOperatorLogRead = replacement, tc.grantOnFailedRun
			change := stepGrantEvidenceACLs()
			if applied, err := change.apply(t.Context(), env); err != nil || !applied {
				t.Fatalf("change apply: applied=%t err=%v", applied, err)
			}
			if tc.grantOnFailedRun {
				sets := 0
				unavailable := errors.New("log grant unavailable")
				env.runViewerACL = func(ctx context.Context, f *os.File, name string, args ...string) (string, int, error) {
					if name == "setfacl" {
						if sets++; sets > 1 {
							return "", 1, unavailable
						}
					}
					return runViewerACLCommand(ctx, f, name, args...)
				}
				if err := finishOperatorLogGrant(t.Context(), env); !errors.Is(err, unavailable) || !env.logRestoreFailed {
					t.Fatalf("expected failed log grant with logRestoreFailed: %v", err)
				}
				env.runViewerACL = runViewerACLCommand
			}
			revokeErr := errors.New("revoke replacement failed")
			restoreParentErr := errors.New("restore first parent failed")
			env.runCmd = func(ctx context.Context, name string, args ...string) (string, int, error) {
				joined := strings.Join(args, " ")
				if name == "setfacl" && strings.Contains(joined, "-x u:"+replacement) {
					return "injected", 1, revokeErr
				}
				if tc.failFirstParent && name == "setfacl" && strings.Contains(joined, "-m u:"+first+":--x") {
					return "injected", 1, restoreParentErr
				}
				return realRunCommand(ctx, name, args...)
			}
			if err := change.undo(t.Context(), env); !errors.Is(err, revokeErr) {
				t.Fatalf("expected revoke failure on undo: %v", err)
			}
			env.runCmd = realRunCommand

			// Retry without --grant-operator-log-read.
			env.operatorUser, env.grantOperatorLogRead = tc.next, false
			retry := stepGrantEvidenceACLs()
			if applied, err := retry.apply(t.Context(), env); err != nil || !applied {
				t.Fatalf("retry apply: applied=%t err=%v", applied, err)
			}
			confirmEvidenceACLInventory(env)
			for _, uid := range []string{first, replacement, third} {
				parent, logs := has(uid)
				wantParent := uid == tc.next
				wantLogs := uid == first && tc.next == first && !tc.failFirstParent
				if parent != wantParent || logs != wantLogs {
					t.Errorf("%s after retry: parent=%t (want %t) logs=%t (want %t)", uid, parent, wantParent, logs, wantLogs)
				}
			}
			if err := revokeEvidenceACLs(t.Context(), env, true); err != nil {
				t.Fatalf("rollback: %v", err)
			}
			for _, uid := range []string{first, replacement, third} {
				if parent, logs := has(uid); parent || logs {
					t.Errorf("%s after rollback: parent=%t logs=%t", uid, parent, logs)
				}
			}
		})
	}

	t.Run("completed change preserves manual grant on backup operator", func(t *testing.T) {
		env := logAccessFixture(t)
		env.runCmd = realRunCommand
		lookup := env.lookupUser
		env.lookupUser = func(name string) (*user.User, error) {
			if slices.Contains([]string{first, replacement}, name) {
				return &user.User{Username: name, Uid: name, Gid: name}, nil
			}
			return lookup(name)
		}
		logFixtureACL(t, env.dataDir, "setfacl", "-m", "u:"+first+":--x")
		if err := writeEvidenceACLInventory(env, evidenceACLInventory{Operator: first, Dirs: []string{env.recorderDir()}}); err != nil {
			t.Fatal(err)
		}
		env.operatorUser, env.grantOperatorLogRead = replacement, false
		if applied, err := stepGrantEvidenceACLs().apply(t.Context(), env); err != nil || !applied {
			t.Fatalf("change apply: applied=%t err=%v", applied, err)
		}
		confirmEvidenceACLInventory(env)
		// Administrator manually re-grants first after completed change.
		logFixtureACL(t, env.dataDir, "setfacl", "-m", "u:"+first+":--x")
		if applied, err := stepGrantEvidenceACLs().apply(t.Context(), env); err != nil || !applied {
			t.Fatalf("repair apply: applied=%t err=%v", applied, err)
		}
		if !strings.Contains(currentLogACL(t, env.dataDir), "user:"+first+":") {
			t.Fatal("repair revoked a manual grant on the backup operator after a completed change")
		}
	})
}

// An earlier grant doesn't extend to the file that log rotation creates. If
// granting access to the new file fails and can't be undone, a repair without
// the flag must not leave it readable.
func TestOperatorLogFailedRegrantAfterRotation(t *testing.T) {
	env := logAccessFixture(t)
	runCmd := func(ctx context.Context, name string, args ...string) (string, int, error) {
		if name == "sudo" {
			return "", 0, nil // effective access is checked separately
		}
		return realRunCommand(ctx, name, args...)
	}
	env.runCmd = runCmd
	env.lookupUser = numericUsers(env.lookupUser, testLogReader)
	env.operatorUser, env.grantOperatorLogRead = testLogReader, true
	if _, err := stepGrantEvidenceACLs().apply(t.Context(), env); err != nil {
		t.Fatal(err)
	}
	if err := finishOperatorLogGrant(t.Context(), env); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(env.serviceAuditLog, env.serviceAuditLog+".1"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(env.serviceAuditLog, nil, 0o600); err != nil {
		t.Fatal(err)
	}

	regrant := stepGrantEvidenceACLs()
	if _, err := regrant.apply(t.Context(), env); err != nil {
		t.Fatal(err)
	}
	probeErr, restoreErr := errors.New("access check failed"), errors.New("log restore failed")
	env.runCmd = func(ctx context.Context, name string, args ...string) (string, int, error) {
		if name == "sudo" {
			env.runViewerACL = func(context.Context, *os.File, string, ...string) (string, int, error) { return "", 1, restoreErr }
			return "", 1, probeErr
		}
		return realRunCommand(ctx, name, args...)
	}
	if err := finishOperatorLogGrant(t.Context(), env); !errors.Is(err, probeErr) || !errors.Is(err, restoreErr) {
		t.Fatalf("expected an incomplete grant rollback: %v", err)
	}
	env.runCmd, env.runViewerACL = runCmd, runViewerACLCommand
	if err := regrant.undo(t.Context(), env); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(currentLogACL(t, env.serviceAuditLog), "user:"+testLogReader+":") {
		t.Fatal("expected a leftover entry on the new file")
	}

	env.grantOperatorLogRead = false
	if _, err := stepGrantEvidenceACLs().apply(t.Context(), env); err != nil {
		t.Fatal(err)
	}
	if got := currentLogACL(t, env.serviceAuditLog); strings.Contains(got, "user:"+testLogReader+":") {
		t.Errorf("repair left the rotated log readable: %s", got)
	}
	if got := currentLogACL(t, env.dataDir); !strings.Contains(got, "user:"+testLogReader+":--x") {
		t.Errorf("repair removed access to the recorder: %s", got)
	}
}

// Clearing the markers is the last write of a setup that already succeeded. An
// error there, before or after the file is replaced, must leave that setup in
// place and leave a later repair safe.
func TestOperatorLogUnfinishedRecordKeepsSetup(t *testing.T) {
	const first, selected = "60121", testLogReader
	for _, committed := range []bool{false, true} {
		t.Run(fmt.Sprintf("write committed %t", committed), func(t *testing.T) {
			env := logAccessFixture(t)
			var out bytes.Buffer
			env.out = &out
			env.runCmd = func(ctx context.Context, name string, args ...string) (string, int, error) {
				if name == "sudo" {
					return "", 0, nil // effective access is checked separately
				}
				return realRunCommand(ctx, name, args...)
			}
			env.lookupUser = numericUsers(env.lookupUser, first, selected)
			paths := []string{env.dataDir, env.logsDir(), env.serviceAuditLog}
			logFixtureACL(t, env.dataDir, "setfacl", "-m", "u:"+first+":--x")
			logFixtureACL(t, env.logsDir(), "setfacl", "-m", "u:"+first+":r-x")
			logFixtureACL(t, env.serviceAuditLog, "setfacl", "-m", "u:"+first+":r--")
			if err := writeEvidenceACLInventory(env, evidenceACLInventory{Operator: first, Dirs: env.evidenceACLDirs()}); err != nil {
				t.Fatal(err)
			}
			env.operatorUser, env.grantOperatorLogRead = selected, true
			if _, err := stepGrantEvidenceACLs().apply(t.Context(), env); err != nil {
				t.Fatal(err)
			}
			writeFile, writeErr := env.writeFile, errors.New("inventory write failed")
			env.writeFile = func(path string, data []byte, mode os.FileMode) error {
				if committed {
					return errors.Join(writeFile(path, data, mode), writeErr)
				}
				return writeErr
			}
			if err := finishOperatorLogGrant(t.Context(), env); err != nil {
				t.Fatalf("a successful setup was undone: %v", err)
			}
			env.writeFile = writeFile
			for _, want := range []string{"[WARN]", writeErr.Error(), "--grant-operator-log-read"} {
				if !strings.Contains(out.String(), want) {
					t.Errorf("missing %q in %s", want, out.String())
				}
			}
			check := func(when string, logs bool) {
				t.Helper()
				for _, path := range paths {
					got := currentLogACL(t, path)
					if strings.Contains(got, "user:"+first+":") {
						t.Errorf("%s: replaced operator has access to %s: %s", when, path, got)
					}
					if want := path == env.dataDir || logs; strings.Contains(got, "user:"+selected+":") != want {
						t.Errorf("%s: selected operator on %s, want %t: %s", when, path, want, got)
					}
				}
			}
			check("after setup", true)
			env.grantOperatorLogRead = false
			if _, err := stepGrantEvidenceACLs().apply(t.Context(), env); err != nil {
				t.Fatal(err)
			}
			check("after repair", committed)
		})
	}

	t.Run("transient read error during grant confirmation still warns about log removal", func(t *testing.T) {
		env := logAccessFixture(t)
		var out bytes.Buffer
		env.out = &out
		env.runCmd = func(ctx context.Context, name string, args ...string) (string, int, error) {
			if name == "sudo" {
				return "", 0, nil
			}
			return realRunCommand(ctx, name, args...)
		}
		env.lookupUser = numericUsers(env.lookupUser, selected)
		env.operatorUser, env.grantOperatorLogRead = selected, true
		if _, err := stepGrantEvidenceACLs().apply(t.Context(), env); err != nil {
			t.Fatal(err)
		}
		readFile, readErr := env.readFile, errors.New("transient read error")
		env.readFile = func(path string) ([]byte, error) {
			if path == env.evidenceACLInvPath {
				return nil, readErr
			}
			return readFile(path)
		}
		if err := finishOperatorLogGrant(t.Context(), env); err != nil {
			t.Fatalf("a successful setup was undone: %v", err)
		}
		env.readFile = readFile
		for _, want := range []string{"[WARN]", readErr.Error(), "A later repair may remove activity log access", "--grant-operator-log-read"} {
			if !strings.Contains(out.String(), want) {
				t.Errorf("missing %q in %s", want, out.String())
			}
		}
	})

	t.Run("operator change without log flag warns with working remedy", func(t *testing.T) {
		env := logAccessFixture(t)
		var out bytes.Buffer
		env.out = &out
		env.runCmd = realRunCommand
		lookup := numericUsers(env.lookupUser, first, selected)
		env.lookupUser = lookup
		logFixtureACL(t, env.dataDir, "setfacl", "-m", "u:"+first+":--x")
		logFixtureACL(t, env.logsDir(), "setfacl", "-m", "u:"+first+":r-x")
		logFixtureACL(t, env.serviceAuditLog, "setfacl", "-m", "u:"+first+":r--")
		if err := writeEvidenceACLInventory(env, evidenceACLInventory{Operator: first, Dirs: env.evidenceACLDirs()}); err != nil {
			t.Fatal(err)
		}
		env.operatorUser, env.grantOperatorLogRead = selected, false
		if _, err := stepGrantEvidenceACLs().apply(t.Context(), env); err != nil {
			t.Fatal(err)
		}
		writeFile, writeErr := env.writeFile, errors.New("inventory write failed")
		env.writeFile = func(string, []byte, os.FileMode) error { return writeErr }
		confirmEvidenceACLInventory(env)
		env.writeFile = writeFile
		for _, want := range []string{"[WARN]", writeErr.Error(), "contain install"} {
			if !strings.Contains(out.String(), want) {
				t.Errorf("missing %q in %s", want, out.String())
			}
		}
		// Running the warned remedy clears Replacing so later repairs do not
		// depend on the replaced account still existing.
		if _, err := stepGrantEvidenceACLs().apply(t.Context(), env); err != nil {
			t.Fatal(err)
		}
		confirmEvidenceACLInventory(env)
		env.lookupUser = func(name string) (*user.User, error) {
			if name == first {
				return nil, user.UnknownUserError(first)
			}
			return lookup(name)
		}
		if _, err := stepGrantEvidenceACLs().apply(t.Context(), env); err != nil {
			t.Fatalf("repair after deleting replaced account failed: %v", err)
		}
	})
}

// A crash or failed restore inside backupAndWrite can leave evidence-acls.json
// missing while evidence-acls.json.bak still records the active operator. The
// next setup must recover .bak before granting a different operator, and fail
// closed if .bak is a symlink or malformed.
func TestOperatorLogRecoversBackupWhenLiveInventoryMissing(t *testing.T) {
	const first, second, third = "60121", testLogReader, "60122"

	t.Run("failed backupAndWrite write and restore leaves bak recovered on next setup", func(t *testing.T) {
		env := logAccessFixture(t)
		env.runCmd = realRunCommand
		env.lookupUser = numericUsers(env.lookupUser, first, second, third)
		env.preservePriorBackups = true
		logFixtureACL(t, env.dataDir, "setfacl", "-m", "u:"+first+":--x")
		logFixtureACL(t, env.logsDir(), "setfacl", "-m", "u:"+first+":r-x")
		logFixtureACL(t, env.serviceAuditLog, "setfacl", "-m", "u:"+first+":r--")
		if err := writeEvidenceACLInventory(env, evidenceACLInventory{Operator: first, Dirs: env.evidenceACLDirs()}); err != nil {
			t.Fatal(err)
		}

		env.operatorUser, env.grantOperatorLogRead = second, true
		origWrite, origRename := env.writeFile, env.rename
		syncErr, renameErr := errors.New("sync dir failed"), errors.New("restore rename failed")
		env.writeFile = func(path string, data []byte, mode os.FileMode) error {
			if path == env.evidenceACLInvPath {
				env.rename = func(oldp, newp string) error {
					if newp == env.evidenceACLInvPath {
						return renameErr
					}
					return origRename(oldp, newp)
				}
				return errors.Join(origWrite(path, data, mode), syncErr)
			}
			return origWrite(path, data, mode)
		}
		st := stepGrantEvidenceACLs()
		applied, err := st.apply(t.Context(), env)
		if !applied || !errors.Is(err, syncErr) {
			t.Fatalf("apply = (%t, %v), want (true, syncErr)", applied, err)
		}
		env.writeFile = origWrite
		if rbErr := rollbackApplied(t.Context(), env, env.out, []step{st}); !errors.Is(rbErr, renameErr) {
			t.Fatalf("rollbackApplied = %v, want renameErr", rbErr)
		}
		env.rename = origRename
		if _, err := os.Lstat(env.evidenceACLInvPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected live inventory absent after failed restore: %v", err)
		}

		env.operatorUser, env.grantOperatorLogRead = third, false
		if _, err := stepGrantEvidenceACLs().apply(t.Context(), env); err != nil {
			t.Fatalf("next setup apply: %v", err)
		}
		confirmEvidenceACLInventory(env)
		for _, path := range []string{env.dataDir, env.logsDir(), env.serviceAuditLog} {
			got := currentLogACL(t, path)
			if strings.Contains(got, "user:"+first+":") {
				t.Errorf("replaced operator %s kept access on %s: %s", first, path, got)
			}
			if want := path == env.dataDir; strings.Contains(got, "user:"+third+":") != want {
				t.Errorf("third operator %s on %s, want %t: %s", third, path, want, got)
			}
		}
	})

	t.Run("missing live inventory with symlink or malformed backup fails closed", func(t *testing.T) {
		for _, kind := range []string{"symlink", "malformed"} {
			t.Run(kind, func(t *testing.T) {
				env := logAccessFixture(t)
				env.runCmd = realRunCommand
				env.lookupUser = numericUsers(env.lookupUser, third)
				if err := os.MkdirAll(filepath.Dir(env.evidenceACLInvPath), modeDirTraversable); err != nil {
					t.Fatal(err)
				}
				bak := env.evidenceACLInvPath + ".bak"
				if kind == "symlink" {
					target := filepath.Join(t.TempDir(), "other")
					if err := os.WriteFile(target, []byte(`{}`), 0o600); err != nil {
						t.Fatal(err)
					}
					if err := os.Symlink(target, bak); err != nil {
						t.Fatal(err)
					}
				} else if err := os.WriteFile(bak, []byte("{corrupt"), 0o600); err != nil {
					t.Fatal(err)
				}
				env.operatorUser, env.grantOperatorLogRead = third, false
				applied, err := stepGrantEvidenceACLs().apply(t.Context(), env)
				if applied || err == nil {
					t.Fatalf("apply = (%t, %v), want fail-closed error", applied, err)
				}
				if got := currentLogACL(t, env.dataDir); strings.Contains(got, "user:"+third+":") {
					t.Fatalf("failed setup granted traversal: %s", got)
				}
			})
		}
	})
}

// One failed recovery step must stop setup before the selected operator gains
// access. Once the step works again, setup must finish the same recovery.
func TestOperatorLogRecoveryFailureStopsSetup(t *testing.T) {
	const first, replacement, selected = "60121", testLogReader, "60122"
	fault := errors.New("injected recovery failure")
	type inventory = evidenceACLInventory
	// Each hook installs its fault. Setup then runs until it reports it.
	renameLive := func(env *installEnv) {
		rename := env.rename
		env.rename = func(from, to string) error {
			if to == env.evidenceACLInvPath {
				return fault
			}
			return rename(from, to)
		}
	}
	logACL := func(when func(*installEnv) bool) func(*installEnv) {
		return func(env *installEnv) {
			env.runViewerACL = func(ctx context.Context, f *os.File, name string, args ...string) (string, int, error) {
				if when(env) {
					return "", 1, fault
				}
				return runViewerACLCommand(ctx, f, name, args...)
			}
		}
	}
	always := func(*installEnv) bool { return true }
	for _, tc := range []struct {
		name         string
		live, backup *inventory
		traversal    []string
		inject       func(*installEnv)
		wantApplied  bool
		wantErr      string
	}{
		{
			name: "restore missing inventory", backup: &inventory{Operator: first},
			traversal: []string{first}, inject: renameLive,
			wantErr: "restore earlier evidence ACL inventory",
		},
		{
			name: "inspect backup of missing inventory", backup: &inventory{Operator: first},
			traversal: []string{first}, inject: func(env *installEnv) {
				lstat := env.lstat
				env.lstat = func(path string) (os.FileInfo, error) {
					if path == env.evidenceACLInvPath+".bak" {
						return nil, fault
					}
					return lstat(path)
				}
			},
			wantErr: "stat evidence ACL inventory backup",
		},
		{
			name: "read inventory", live: &inventory{Operator: first},
			traversal: []string{first}, inject: failRead(".json", fault),
		},
		{
			name: "read earlier operator", live: &inventory{Operator: replacement, Replacing: first}, backup: &inventory{Operator: first},
			traversal: []string{first, replacement}, inject: failRead(".bak", fault),
			wantErr: "read earlier evidence ACL inventory",
		},
		{
			name: "revoke abandoned operator", live: &inventory{Operator: replacement, Replacing: first}, backup: &inventory{Operator: first},
			traversal: []string{first, replacement}, inject: func(env *installEnv) {
				env.runCmd = func(ctx context.Context, name string, args ...string) (string, int, error) {
					if name == "setfacl" && strings.Contains(strings.Join(args, " "), "-x u:"+replacement) {
						return "", 1, fault
					}
					return realRunCommand(ctx, name, args...)
				}
			},
			wantErr: "finish interrupted change of operator",
		},
		{
			name: "restore earlier inventory", live: &inventory{Operator: replacement, Replacing: first}, backup: &inventory{Operator: first},
			traversal: []string{first, replacement}, inject: renameLive,
			wantErr: "restore earlier evidence ACL inventory",
		},
		{
			name: "clear stale entries of earlier operator", live: &inventory{Operator: replacement, Replacing: first}, backup: &inventory{Operator: first},
			traversal: []string{replacement}, inject: logACL(always),
			wantErr: "finish earlier operator log permission cleanup",
		},
		{
			name: "clear unconfirmed grant in restored inventory", live: &inventory{Operator: replacement, Replacing: first}, backup: &inventory{Operator: first, PendingLogGrant: true},
			traversal: []string{first, replacement}, inject: logACL(func(env *installEnv) bool {
				inv, err := loadEvidenceACLInventory(env)
				return err == nil && inv.Operator == first
			}),
			wantErr: "finish prior log permission cleanup",
		},
		{
			name: "remove replaced operator", live: &inventory{Operator: first},
			traversal: []string{first}, inject: logACL(always),
			wantApplied: true, wantErr: "remove prior operator log access",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := logAccessFixture(t)
			env.runCmd = realRunCommand
			env.lookupUser = numericUsers(env.lookupUser, first, replacement, selected)
			env.operatorUser = selected
			for _, uid := range tc.traversal {
				logFixtureACL(t, env.dataDir, "setfacl", "-m", "u:"+uid+":--x")
			}
			logFixtureACL(t, env.logsDir(), "setfacl", "-m", "u:"+first+":r-x")
			logFixtureACL(t, env.serviceAuditLog, "setfacl", "-m", "u:"+first+":r--")
			// Written oldest first, so the second write moves the first to .bak.
			for _, inv := range []*inventory{tc.backup, tc.live} {
				if inv == nil {
					continue
				}
				record := *inv
				record.Dirs = env.evidenceACLDirs()
				if err := writeEvidenceACLInventory(env, record); err != nil {
					t.Fatal(err)
				}
			}
			backup := env.evidenceACLInvPath + ".bak"
			if tc.live == nil {
				if err := os.Rename(env.evidenceACLInvPath, backup); err != nil {
					t.Fatal(err)
				}
			}

			healthy := *env
			tc.inject(env)
			setup := stepGrantEvidenceACLs()
			applied, err := setup.apply(t.Context(), env)
			matchesErr := errors.Is(err, fault) && ((tc.wantErr == "" && err.Error() == fault.Error()) || (tc.wantErr != "" && strings.Contains(err.Error(), tc.wantErr)))
			if applied != tc.wantApplied || !matchesErr {
				t.Fatalf("setup = (%t, %v), want (applied=%t, wantErr=%q, fault=%v)", applied, err, tc.wantApplied, tc.wantErr, fault)
			}
			env.runCmd, env.runViewerACL, env.lstat, env.readFile, env.rename = healthy.runCmd, healthy.runViewerACL, healthy.lstat, healthy.readFile, healthy.rename
			if applied {
				if err := setup.undo(t.Context(), env); err != nil {
					t.Fatal(err)
				}
			}
			if got := currentLogACL(t, env.dataDir); strings.Contains(got, "user:"+selected+":") {
				t.Errorf("failed setup left access for the selected operator: %s", got)
			}
			if tc.live == nil {
				if inv, err := loadEvidenceACLInventoryPath(env, backup); err != nil || inv.Operator != first {
					t.Errorf("failed recovery lost the backup: %+v, %v", inv, err)
				}
			}

			env.restoredBackups = nil // the retry is a new process
			if _, err := stepGrantEvidenceACLs().apply(t.Context(), env); err != nil {
				t.Fatalf("retry: %v", err)
			}
			for _, path := range []string{env.dataDir, env.logsDir(), env.serviceAuditLog} {
				got := currentLogACL(t, path)
				if strings.Contains(got, "user:"+first+":") || strings.Contains(got, "user:"+replacement+":") {
					t.Errorf("retry left earlier access to %s: %s", path, got)
				}
				if want := path == env.dataDir; strings.Contains(got, "user:"+selected+":") != want {
					t.Errorf("selected operator on %s, want %t: %s", path, want, got)
				}
			}
		})
	}
}

func failRead(suffix string, fault error) func(*installEnv) {
	return func(env *installEnv) {
		readFile := env.readFile
		env.readFile = func(path string) ([]byte, error) {
			if strings.HasPrefix(path, env.evidenceACLInvPath) && strings.HasSuffix(path, suffix) {
				return nil, fault
			}
			return readFile(path)
		}
	}
}

func TestOperatorLogGrantRequiresProxyOwnedLog(t *testing.T) {
	env := logAccessFixture(t)
	lookup := env.lookupUser
	env.lookupUser = func(name string) (*user.User, error) {
		if name == env.proxyUserName {
			return &user.User{Username: name, Uid: "60125", Gid: "60125"}, nil
		}
		return lookup(name)
	}
	dir, log := currentLogACL(t, env.logsDir()), currentLogACL(t, env.serviceAuditLog)
	if err := finishOperatorLogGrant(t.Context(), env); err == nil || !strings.Contains(err.Error(), "proxy-owned") {
		t.Fatalf("granted access to a log the proxy doesn't own: %v", err)
	}
	if currentLogACL(t, env.logsDir()) != dir || currentLogACL(t, env.serviceAuditLog) != log {
		t.Error("refused grant changed permissions")
	}
}

// Cleanup must report a log that was swapped after the grant, and must not
// apply the old file's permissions to its replacement.
func TestOperatorLogRestoreRefusesReplacedFile(t *testing.T) {
	env := logAccessFixture(t)
	probeErr, before := errors.New("access check failed"), ""
	env.runCmd = func(ctx context.Context, name string, args ...string) (string, int, error) {
		if name != "sudo" {
			return realRunCommand(ctx, name, args...)
		}
		if err := os.Rename(env.serviceAuditLog, env.serviceAuditLog+".1"); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(env.serviceAuditLog, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		logFixtureACL(t, env.serviceAuditLog, "setfacl", "-m", "u:60121:r--")
		before = currentLogACL(t, env.serviceAuditLog)
		return "", 1, probeErr
	}
	err := finishOperatorLogGrant(t.Context(), env)
	if !errors.Is(err, probeErr) || !strings.Contains(err.Error(), "replaced or linked") || !env.logRestoreFailed {
		t.Fatalf("cleanup of a replaced log: %v, incomplete=%t", err, env.logRestoreFailed)
	}
	if got := currentLogACL(t, env.serviceAuditLog); got != before {
		t.Errorf("cleanup changed the replacement: %s", got)
	}
}

func TestOpenLogACLTargetRefusesSpecialFiles(t *testing.T) {
	pipe := filepath.Join(writableSymlinkFreeDir(t), "pipe")
	if err := unix.Mkfifo(pipe, 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := openLogACLTarget(pipe)
	if f != nil {
		_ = f.Close()
	}
	if err == nil || !strings.Contains(err.Error(), "expected a directory or a regular file") {
		t.Fatalf("openLogACLTarget(%q) = %v, want regular-file or directory refusal", pipe, err)
	}
}

func numericUsers(lookup func(string) (*user.User, error), names ...string) func(string) (*user.User, error) {
	return func(name string) (*user.User, error) {
		if slices.Contains(names, name) {
			return &user.User{Username: name, Uid: name, Gid: name}, nil
		}
		return lookup(name)
	}
}
