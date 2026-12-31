// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package contain

import (
	"context"
	"errors"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// Exercise the real filesystem without needing root. The second group stands
// in for the proxy's group. A changed owner is exercised by the installer.
func installGroupFixture(t *testing.T, env *installEnv) int {
	t.Helper()
	groups, err := os.Getgroups()
	if err != nil {
		t.Fatal(err)
	}
	for _, gid := range groups {
		if gid == os.Getegid() {
			continue
		}
		lookup := env.lookupUser
		env.lookupUser = func(name string) (*user.User, error) {
			if name == env.proxyUserName {
				return &user.User{Uid: strconv.Itoa(os.Geteuid()), Gid: strconv.Itoa(gid)}, nil
			}
			return lookup(name)
		}
		env.chown = os.Chown
		return gid
	}
	t.Skip("needs membership in a second group")
	return -1
}

func checkInstallGroup(t *testing.T, path string, want int) {
	t.Helper()
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if gid, ok := fileOwnerGID(info); !ok || int(gid) != want {
		t.Errorf("%s group = %d, known %t, want %d", path, gid, ok, want)
	}
}

func TestInstallOwnershipUndo(t *testing.T) {
	for _, tc := range []string{"late failure", "partial walk", "prior service running", "changed file", "replaced file", "missing file"} {
		t.Run(tc, func(t *testing.T) {
			env, _, out := newFakeEnv(t)
			proxy := installGroupFixture(t, env)
			original := os.Getegid()
			dir := filepath.Join(env.dataDir, "nested")
			kept := filepath.Join(dir, "first")
			path := filepath.Join(dir, "second")
			same := filepath.Join(dir, "already-owned")
			for _, p := range []string{kept, path, same} {
				mustWriteFile(t, p, "earlier data")
			}
			if err := os.Chown(same, -1, proxy); err != nil {
				t.Fatal(err)
			}
			if tc == "partial walk" {
				env.chown = func(p string, uid, gid int) error {
					if p == path {
						return errors.New("chown interrupted")
					}
					return os.Chown(p, uid, gid)
				}
			}
			chown := stepChownToProxy("data", func(e *installEnv) string { return e.dataDir })
			late := step{name: "late", apply: func(context.Context, *installEnv) (bool, error) {
				checkInstallGroup(t, kept, proxy)
				checkInstallGroup(t, path, proxy)
				// A later step may have restricted access. Undo of ownership
				// should leave that tighter mode alone.
				if err := os.Chmod(kept, 0o400); err != nil {
					t.Fatal(err)
				}
				mustWriteFile(t, same, "service update on an already-owned file")
				switch tc {
				case "prior service running":
					env.installServiceStateKnown, env.installServiceWasActive = true, true
					env.previousServiceUID, env.previousProxyUID = "988", "988"
				case "changed file":
					mustWriteFile(t, path, "changed during install")
				case "replaced file":
					if err := os.Rename(path, path+".previous"); err != nil {
						t.Fatal(err)
					}
					mustWriteFile(t, path, "replacement")
					if err := os.Chown(path, -1, proxy); err != nil {
						t.Fatal(err)
					}
				case "missing file":
					if err := os.Remove(path); err != nil {
						t.Fatal(err)
					}
				}
				return false, errors.New("failed late")
			}}
			err := runInstallSteps(t.Context(), env, []step{chown, late})
			wantErr := "failed late"
			if tc == "partial walk" {
				wantErr = "chown interrupted"
			}
			if err == nil || !strings.Contains(err.Error(), wantErr) {
				t.Fatalf("installer error = %v, want %s", err, wantErr)
			}
			conflict := tc == "changed file" || tc == "replaced file" || tc == "missing file"
			if strings.Contains(err.Error(), "rollback incomplete") != conflict || (conflict && !strings.Contains(err.Error(), path)) {
				t.Errorf("expected conflict %t, got %v", conflict, err)
			}
			if tc == "prior service running" {
				original = proxy
				if !strings.Contains(out.String(), "kept") {
					t.Errorf("missing notice of retained ownership: %s", out)
				}
			}
			for _, p := range []string{env.dataDir, dir, kept} {
				checkInstallGroup(t, p, original)
			}
			if info, err := os.Stat(kept); tc != "partial walk" && (err != nil || info.Mode().Perm() != 0o400) {
				t.Errorf("unrelated change: %v, %v", info, err)
			}
			checkInstallGroup(t, same, proxy)
			if !conflict {
				checkInstallGroup(t, path, original)
			} else if tc != "missing file" {
				checkInstallGroup(t, path, proxy)
			}
		})
	}
}

// The unit undo requests a restart before the ownership walk runs in reverse.
// Config promotion can request it again afterwards.
func TestRollbackRequiresRestoredAccess(t *testing.T) {
	for _, tc := range []string{"restored", "config owner", "data owner", "directory mode", "config mode"} {
		t.Run(tc, func(t *testing.T) {
			env, runner, out := newPreflightInstallEnv(t)
			seedProspectiveServiceBinary(t, env)
			mustWriteFile(t, env.systemUnitPath, "earlier unit\n")
			seedManagedConfig(t, env)
			opts := installOpts{configSource: preflightManifestSource(t, env)}
			if tc == "config mode" {
				opts.configSource = "" // Tighten the existing file in place.
				env.repairLeafMode = func(_ string, _ os.FileMode, tighten bool) (os.FileMode, bool, error) {
					if tighten {
						return 0o640, true, nil
					}
					return 0, false, os.ErrPermission
				}
			}
			if err := os.MkdirAll(env.dataDir, 0o700); err != nil {
				t.Fatal(err)
			}
			root := env.configDir
			if tc == "data owner" {
				root = env.dataDir
			}
			input := filepath.Join(root, "earlier", "issuer.pem")
			mustWriteFile(t, input, "original\n")
			// Record a change even if the test user has the fake proxy's UID.
			env.previousServiceUID = strconv.Itoa(os.Geteuid())
			env.previousProxyUID = strconv.Itoa(os.Geteuid() + 1)
			lookup := env.lookupUser
			env.lookupUser = func(name string) (*user.User, error) {
				u, err := lookup(name)
				if err == nil && name == env.proxyUserName {
					u.Uid = env.previousProxyUID
				}
				return u, err
			}
			runner.on(argvFor(testSystemctl, "show", "--property=ActiveState", "--value", "pipelock"), "active\n", 0, nil)
			runner.on(argvFor(testSystemctl, "is-enabled", "pipelock"), "enabled\n", 0, nil)
			dataDir := func(e *installEnv) string { return e.dataDir }
			fail := errors.New("failed after startup")
			err := runInstallSteps(t.Context(), env, []step{
				stepCreateDir("data", dataDir, modeDirPrivate),
				stepStagePipelockConfig(opts),
				stepPromotePipelockConfig(opts),
				stepRepairManagedConfigMode(),
				stepChownToProxy("config", func(e *installEnv) string { return e.configDir }),
				stepChownToProxy("data", dataDir),
				stepWriteSystemUnit(installOpts{}),
				stepEnableSystemUnit(),
				{name: "late", apply: func(context.Context, *installEnv) (bool, error) {
					runner.calls = nil // Count only rollback actions.
					switch tc {
					case "config owner", "data owner":
						mustWriteFile(t, input, "edited during install\n")
					case "directory mode":
						env.chmodDir = func(*os.File, os.FileMode) error { return os.ErrPermission }
					}
					return false, fail
				}},
			})
			restored := tc == "restored"
			if !errors.Is(err, fail) || strings.Contains(err.Error(), "rollback incomplete") == restored {
				t.Fatalf("install result = %v\n%s", err, out)
			}
			if (tc == "config owner" || tc == "data owner") &&
				(!strings.Contains(err.Error(), input) || !strings.Contains(err.Error(), "original owner")) {
				t.Errorf("missing ownership detail: %v", err)
			}
			if !runnerSawSystemctl(runner, "stop", "pipelock") || runnerSawSystemctl(runner, "restart", "pipelock") != restored {
				t.Errorf("unexpected service calls during rollback: %v", runner.calls)
			}
			if strings.Contains(out.String(), "systemctl start pipelock") == restored ||
				strings.Contains(out.String(), "accepted the restart request") != restored {
				t.Errorf("unexpected recovery instructions:\n%s", out)
			}
		})
	}
}

func TestInstallUndoMatchingBundleBackup(t *testing.T) {
	for _, tc := range []struct {
		name                   string
		liveOwned, backupOwned bool
		skipChown, failWrite   bool
	}{
		{name: "both change"},
		{name: "only live changes", backupOwned: true},
		{name: "only backup changes", liveOwned: true},
		{name: "failed write", failWrite: true},
		{name: "same owner and access", skipChown: true},
		{name: "same owner and access on write failure", skipChown: true, failWrite: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env, _, _ := newFakeEnv(t)
			// The matching pair and the interrupted write also run on hosts
			// without a second group.
			var proxy int
			if !tc.failWrite && !tc.skipChown {
				proxy = installGroupFixture(t, env)
			}
			mustWriteFile(t, env.systemCABundlePath, "system\n")
			mustWriteFile(t, env.caExportPath, "addition\n")
			paths := []string{env.caBundlePath, env.caBundlePath + ".bak"}
			before := make([]os.FileInfo, 0, len(paths))
			groups := []int{os.Getegid(), os.Getegid()}
			for i, path := range paths {
				mustWriteFile(t, path, "earlier\n")
				if (i == 0 && tc.liveOwned) || (i == 1 && tc.backupOwned) {
					groups[i] = proxy
					if err := os.Chown(path, -1, proxy); err != nil {
						t.Fatal(err)
					}
				}
				info, err := os.Lstat(path)
				if err != nil {
					t.Fatal(err)
				}
				before = append(before, info)
			}
			var steps []step
			if !tc.skipChown {
				steps = append(steps, stepChownToProxy("config", func(e *installEnv) string { return e.configDir }))
			}
			interrupted := errors.New("interrupted install")
			if tc.failWrite {
				env.writeFile = func(string, []byte, os.FileMode) error { return interrupted }
			}
			steps = append(steps, stepWriteCombinedCABundle(), step{name: "late", apply: func(context.Context, *installEnv) (bool, error) {
				if tc.failWrite {
					t.Fatal("continued after a failed write")
				}
				assertFileContents(t, env.caBundlePath, []byte("system\naddition\n"))
				return false, interrupted
			}})
			if err := runInstallSteps(t.Context(), env, steps); !errors.Is(err, interrupted) || strings.Contains(err.Error(), "rollback incomplete") {
				t.Fatalf("expected interrupted install with a complete undo, got %v", err)
			}
			if !tc.skipChown && !strings.Contains(envOutput(env), "[ OK ] undo chown-config") {
				t.Fatalf("ownership step did not run and undo: %s", envOutput(env))
			}
			for i, path := range paths {
				after, err := os.Lstat(path)
				if err != nil || !os.SameFile(before[i], after) || before[i].Mode() != after.Mode() {
					t.Fatalf("original file not restored at %s: %v", path, err)
				}
				checkInstallGroup(t, path, groups[i])
				assertFileContents(t, path, []byte("earlier\n"))
			}
			if archives := backupArchives(t, env.caBundlePath); len(archives) != 0 {
				t.Fatalf("unused backup after undo: %v", archives)
			}
			// A separate removal starts without the failed install's in-memory
			// record. Without the previous .bak it would delete the original.
			fresh, _, _ := newFakeEnv(t)
			fresh.caBundlePath = env.caBundlePath
			restore := actionRestorePath("combined CA bundle", func(e *installEnv) string { return e.caBundlePath })
			if err := restore.undo(t.Context(), fresh); err != nil {
				t.Fatal(err)
			}
			assertFileContents(t, env.caBundlePath, []byte("earlier\n"))
			checkInstallGroup(t, env.caBundlePath, groups[1])
		})
	}
}

func TestInstallOwnershipUndoNamesFailedPaths(t *testing.T) {
	env, _, _ := newFakeEnv(t)
	installGroupFixture(t, env)
	var paths []string
	for i := range maxOwnershipFailuresShown + 1 {
		path := filepath.Join(env.dataDir, "status-"+strconv.Itoa(i))
		mustWriteFile(t, path, "earlier")
		paths = append(paths, path)
	}
	for _, failed := range []int{2, len(paths)} {
		own := stepChownToProxy("data", func(e *installEnv) string { return e.dataDir })
		if _, err := own.apply(t.Context(), env); err != nil {
			t.Fatal(err)
		}
		for _, path := range paths[:failed] {
			mustWriteFile(t, path, "changed during install")
		}
		err := own.undo(t.Context(), env)
		if err == nil || !strings.Contains(err.Error(), "on "+strconv.Itoa(failed)+" paths") {
			t.Fatalf("undo with %d changed files: %v", failed, err)
		}
		named := 0
		for _, line := range strings.Split(err.Error(), "\n") {
			if strings.Contains(line, "original owner") && strings.Contains(line, "changed since staging") {
				named++
			}
		}
		if want := min(failed, maxOwnershipFailuresShown); named != want {
			t.Errorf("named %d of %d paths, want %d: %v", named, failed, want, err)
		}
		// Return the changed files to their first owner for the next case.
		for _, path := range paths {
			mustWriteFile(t, path, "earlier")
			if err := os.Chown(path, -1, os.Getegid()); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// Staging and promotion run before the ownership step. A copy the operator
// made can match the live file's contents but have different access.
func TestInstallUndoMatchingBackupKeepsAccess(t *testing.T) {
	for _, tc := range []struct {
		name           string
		companion      bool
		mode           os.FileMode
		differentGroup bool
	}{
		{name: "config mode", mode: 0o640},
		{name: "config group", mode: modeConfigSecret, differentGroup: true},
		{name: "companion mode", companion: true, mode: 0o640},
		{name: "companion group", companion: true, mode: modeConfigSecret, differentGroup: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env, _, _ := newPreflightInstallEnv(t)
			group := os.Getegid()
			if tc.differentGroup {
				group = installGroupFixture(t, env)
				env.lchown = os.Lchown
			}
			src := preflightManifestSource(t, env)
			path := managedPipelockConfigPath(env)
			if tc.companion {
				path = filepath.Join(env.integrityDir, "manifest.json")
			}
			const earlier = "{\"earlier\": true}\n"
			paths := []string{path, path + ".bak"}
			modes := []os.FileMode{tc.mode, modeConfigSecret}
			groups := []int{group, os.Getegid()}
			before := make([]os.FileInfo, len(paths))
			for i, p := range paths {
				mustWriteFile(t, p, earlier)
				if err := errors.Join(os.Chown(p, -1, groups[i]), os.Chmod(p, modes[i])); err != nil {
					t.Fatal(err)
				}
				info, err := os.Lstat(p)
				if err != nil {
					t.Fatal(err)
				}
				before[i] = info
			}
			opts := installOpts{configSource: src}
			err := runInstallSteps(t.Context(), env, []step{
				stepStagePipelockConfig(opts),
				stepPromotePipelockConfig(opts),
				stepChownToProxy("config", func(e *installEnv) string { return e.configDir }),
				{name: "late", apply: func(context.Context, *installEnv) (bool, error) {
					if body, err := os.ReadFile(filepath.Clean(path)); err != nil || string(body) == earlier {
						t.Errorf("%s was not replaced: %v", path, err)
					}
					return false, errors.New("late failure")
				}},
			})
			if err == nil || !strings.Contains(err.Error(), "late failure") || strings.Contains(err.Error(), "rollback incomplete") {
				t.Fatalf("want the late failure and a complete rollback, got %v", err)
			}
			for i, p := range paths {
				after, err := os.Lstat(p)
				if err != nil {
					t.Errorf("missing after undo: %v", err)
					continue
				}
				if !os.SameFile(before[i], after) || after.Mode() != before[i].Mode() {
					t.Errorf("%s was not restored: mode %v, want %v", p, after.Mode(), before[i].Mode())
				}
				checkInstallGroup(t, p, groups[i])
				assertFileContents(t, p, []byte(earlier))
			}
			if archives := backupArchives(t, path); len(archives) != 0 {
				t.Errorf("unused backup after undo: %v", archives)
			}
		})
	}
}

func TestInstallUndoAfterBrowserCARotation(t *testing.T) {
	env, nss := newBrowserCAEnv(t)
	installGroupFixture(t, env)
	trust := stepEstablishBrowserCATrust()
	if _, err := trust.apply(t.Context(), env); err != nil {
		t.Fatal(err)
	}
	marker := browserCAMarkerPath(env)
	before, err := os.ReadFile(filepath.Clean(marker))
	if err != nil {
		t.Fatal(err)
	}
	first := nss.entries[browserCANSSNickname]
	if err := os.WriteFile(env.caExportPath, []byte(testPEMCA(t)), 0o600); err != nil {
		t.Fatal(err)
	}
	own := stepChownToProxy("config", func(e *installEnv) string { return e.configDir })
	if _, err := own.apply(t.Context(), env); err != nil {
		t.Fatal(err)
	}
	checkInstallGroup(t, marker, os.Getegid())
	if changed, err := trust.apply(t.Context(), env); err != nil || !changed || nss.entries[browserCANSSNickname] == first {
		t.Fatalf("expected certificate replacement, changed=%t err=%v", changed, err)
	}
	if err := trust.undo(t.Context(), env); err != nil {
		t.Fatal(err)
	}
	if err := own.undo(t.Context(), env); err != nil {
		t.Fatal(err)
	}
	if after, err := os.ReadFile(filepath.Clean(marker)); err != nil || string(after) != string(before) || nss.entries[browserCANSSNickname] != first {
		t.Fatalf("browser trust or ownership marker was not restored: %v", err)
	}
	checkInstallGroup(t, marker, os.Getegid())
}

func TestInstallUndoAfterEvidenceWrite(t *testing.T) {
	for _, tc := range []struct {
		name, path, contents string
		conflict             bool
	}{
		{"appended log", "logs/custom.jsonl", "first\nsecond\n", false},
		{"inactive log", "logs/audit.log", "first\nsecond\n", true},
		{"appended receipt", "recorder/run.receipt-v3.jsonl", "first\nsecond\n", false},
		{"appended shard", "recorder/evidence-session-1.jsonl", "first\nsecond\n", false},
		{"rewritten log", "logs/custom.jsonl", "replacement\n", true},
		{"truncated log", "logs/custom.jsonl", "", true},
		{"unrelated receipt", "elsewhere/run.receipt-v3.jsonl", "first\nsecond\n", true},
		{"ordinary recorder file", "recorder/notes.txt", "first\nsecond\n", true},
		{"ordinary file", "logs/notes.txt", "first\nsecond\n", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env, _, _ := newFakeEnv(t)
			proxy := installGroupFixture(t, env)
			path := filepath.Join(env.dataDir, tc.path)
			env.serviceAuditLog = filepath.Join(env.logsDir(), "custom.jsonl")
			mustWriteFile(t, path, "first\n")
			own := stepChownToProxy("data", func(e *installEnv) string { return e.dataDir })
			if _, err := own.apply(t.Context(), env); err != nil {
				t.Fatal(err)
			}
			checkInstallGroup(t, path, proxy)
			if err := os.WriteFile(path, []byte(tc.contents), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := own.undo(t.Context(), env); (err != nil) != tc.conflict {
				t.Fatalf("expected conflict=%t, got %v", tc.conflict, err)
			}
			want := os.Getegid()
			if tc.conflict {
				want = proxy
			}
			checkInstallGroup(t, path, want)
			if data, err := os.ReadFile(filepath.Clean(path)); err != nil || string(data) != tc.contents {
				t.Fatalf("evidence changed on undo: %q, %v", data, err)
			}
		})
	}
}

func TestInstallUndoAfterServiceHandover(t *testing.T) {
	for _, tc := range []struct {
		name, output string
		differentUID bool
	}{
		{"previous writer", "both", false},
		{"unused file", "stdout", false},
		{"different owner", "file", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env, _, _ := newFakeEnv(t)
			proxy := installGroupFixture(t, env)
			env.previousServiceUID = strconv.Itoa(os.Geteuid())
			if tc.differentUID {
				env.previousServiceUID = strconv.Itoa(os.Geteuid() + 1)
			}
			path := filepath.Join(env.configDir, "earlier.jsonl")
			mustWriteFile(t, path, "startup\n")
			mustWriteFile(t, managedPipelockConfigPath(env), "logging:\n  output: "+tc.output+"\n  file: ./earlier.jsonl\n")
			staged := stagedPipelockConfigPath(env)
			log := filepath.Join(env.dataDir, "custom.jsonl")
			mustWriteFile(t, staged, "forward_proxy:\n  enabled: true\nlogging:\n  output: file\n  file: "+log+"\n")
			if err := requireContainForwardProxy(env, staged, staged, installOpts{}, false); err != nil || env.serviceAuditLog != log {
				t.Fatalf("staged audit log = %q, %v", env.serviceAuditLog, err)
			}
			promote := stepPromotePipelockConfig(installOpts{configSource: "updated.yaml"})
			if _, err := promote.apply(t.Context(), env); err != nil {
				t.Fatal(err)
			}
			own := stepChownToProxy("config", func(e *installEnv) string { return e.configDir })
			if _, err := own.apply(t.Context(), env); err != nil {
				t.Fatal(err)
			}
			checkInstallGroup(t, path, proxy)
			mustWriteFile(t, path, "startup\nshutdown\n")
			conflict := tc.output == "stdout" || tc.differentUID
			if err := own.undo(t.Context(), env); (err != nil) != conflict {
				t.Fatalf("expected conflict=%t, got %v", conflict, err)
			}
			want := os.Getegid()
			if conflict {
				want = proxy
			}
			checkInstallGroup(t, path, want)
		})
	}
}

func TestInstallUndoAfterBrowserDefaultsRewrite(t *testing.T) {
	env, _, path, record := browserDefaultsEnv(t)
	installGroupFixture(t, env)
	defaults := stepWriteAgentBrowserDefaults()
	if _, err := defaults.apply(t.Context(), env); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(filepath.Clean(record))
	if err != nil {
		t.Fatal(err)
	}
	// The agent can drop the launch flag. The next install adds it again and
	// replaces the ownership record.
	writeAgentBrowserConfigFixture(t, path, `{"args": "--mine"}`)
	own := stepChownToProxy("config", func(e *installEnv) string { return e.configDir })
	if _, err := own.apply(t.Context(), env); err != nil {
		t.Fatal(err)
	}
	if changed, err := defaults.apply(t.Context(), env); err != nil || !changed {
		t.Fatalf("expected a new record, changed=%t err=%v", changed, err)
	}
	if err := defaults.undo(t.Context(), env); err != nil {
		t.Fatal(err)
	}
	if err := own.undo(t.Context(), env); err != nil {
		t.Fatal(err)
	}
	if after, err := os.ReadFile(filepath.Clean(record)); err != nil || string(after) != string(before) {
		t.Fatalf("ownership record was not restored: %q, %v", after, err)
	}
	checkInstallGroup(t, record, os.Getegid())
}

func TestInstallUndoAfterRecorderHandover(t *testing.T) {
	const shard = "evidence-session-1.jsonl"
	for _, tc := range []struct {
		name, path, contents string
		disabled, otherUID   bool
		conflict             bool
	}{
		{name: "previous recorder", path: "evidence/" + shard, contents: "first\nlast\n"},
		{name: "previous epoch", path: "evidence/epochs/000001/" + shard, contents: "first\nlast\n"},
		{name: "managed epoch", path: "recorder/epochs/000001/" + shard, contents: "first\nlast\n", otherUID: true},
		{name: "rewritten shard", path: "evidence/" + shard, contents: "replacement\n", conflict: true},
		{name: "ordinary file", path: "evidence/notes.txt", contents: "first\nlast\n", conflict: true},
		{name: "sibling directory", path: "evidence-old/" + shard, contents: "first\nlast\n", conflict: true},
		{name: "different owner", path: "evidence/" + shard, contents: "first\nlast\n", otherUID: true, conflict: true},
		{name: "recorder off", path: "evidence/" + shard, contents: "first\nlast\n", disabled: true, conflict: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env, _, _ := newFakeEnv(t)
			proxy := installGroupFixture(t, env)
			env.previousServiceUID = strconv.Itoa(os.Geteuid())
			if tc.otherUID {
				env.previousServiceUID = strconv.Itoa(os.Geteuid() + 1)
			}
			path := filepath.Join(env.dataDir, tc.path)
			mustWriteFile(t, path, "first\n")
			mustWriteFile(t, managedPipelockConfigPath(env), "flight_recorder:\n  enabled: "+strconv.FormatBool(!tc.disabled)+
				"\n  dir: "+filepath.Join(env.dataDir, "evidence")+"\n")
			mustWriteFile(t, stagedPipelockConfigPath(env), "flight_recorder:\n  enabled: true\n  dir: "+env.recorderDir()+"\n")
			if _, err := stepPromotePipelockConfig(installOpts{configSource: "updated.yaml"}).apply(t.Context(), env); err != nil {
				t.Fatal(err)
			}
			own := stepChownToProxy("data", func(e *installEnv) string { return e.dataDir })
			if _, err := own.apply(t.Context(), env); err != nil {
				t.Fatal(err)
			}
			checkInstallGroup(t, path, proxy)
			mustWriteFile(t, path, tc.contents)
			if err := own.undo(t.Context(), env); (err != nil) != tc.conflict {
				t.Fatalf("expected conflict=%t, got %v", tc.conflict, err)
			}
			want := os.Getegid()
			if tc.conflict {
				want = proxy
			}
			checkInstallGroup(t, path, want)
			if data, err := os.ReadFile(filepath.Clean(path)); err != nil || string(data) != tc.contents {
				t.Fatalf("evidence changed on undo: %q, %v", data, err)
			}
		})
	}
}

func TestInstallReportsRetainedOwnership(t *testing.T) {
	env, _, out := newFakeEnv(t)
	userID := strconv.Itoa(os.Geteuid())
	env.lookupUser = func(string) (*user.User, error) {
		return &user.User{Uid: userID, Gid: strconv.Itoa(os.Getegid())}, nil
	}
	path := filepath.Join(env.dataDir, "events")
	mustWriteFile(t, path, "new data")
	step := stepCreateUser(true)
	if err := step.undo(t.Context(), env); err != nil {
		t.Fatal(err)
	}
	for root, count := range map[string]string{env.configDir: "1", env.dataDir: "2"} {
		want := "check ownership under " + root + " before reusing UID " + userID + " or GID " + strconv.Itoa(os.Getegid()) + " (matching paths: " + count + ")"
		if !strings.Contains(out.String(), want) {
			t.Errorf("missing %q in %s", want, out)
		}
	}
	if b, err := os.ReadFile(filepath.Clean(path)); err != nil || string(b) != "new data" {
		t.Errorf("service data changed: %q, %v", b, err)
	}
}

func TestInstallUndoUserDeletionError(t *testing.T) {
	lookupFailure := errors.New("account database unavailable")
	for _, tc := range []struct {
		name       string
		agent      bool
		after      error
		wantNotice bool
	}{
		{name: "proxy removed but home retained", after: user.UnknownUserError("pipelock-proxy"), wantNotice: true},
		{name: "proxy still exists"},
		{name: "proxy lookup failed", after: lookupFailure},
		{name: "agent cleanup failed", agent: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env, runner, out := newFakeEnv(t)
			name := env.proxyUserName
			if tc.agent {
				name = env.agentUserName
			}
			account := &user.User{Uid: strconv.Itoa(os.Geteuid()), Gid: strconv.Itoa(os.Getegid())}
			env.lookupUser = func(got string) (*user.User, error) {
				if got != name {
					t.Fatalf("looked up %q, want %q", got, name)
				}
				if len(runner.calls) != 0 && tc.after != nil {
					return nil, tc.after
				}
				return account, nil
			}
			runner.on(argvFor(testUserDel, "-r", name), "home retained", 12, nil)
			err := stepCreateUser(!tc.agent).undo(t.Context(), env)
			if err == nil || !strings.Contains(err.Error(), "userdel exited 12: home retained") {
				t.Fatalf("lost deletion failure: %v", err)
			}
			if errors.Is(err, lookupFailure) != errors.Is(tc.after, lookupFailure) {
				t.Errorf("unexpected lookup result in %v", err)
			}
			if len(runner.calls) != 1 {
				t.Errorf("unexpected cleanup commands: %v", runner.calls)
			}
			want := "before reusing UID " + account.Uid + " or GID " + account.Gid
			if strings.Contains(out.String(), want) != tc.wantNotice {
				t.Errorf("want retained ownership notice = %t, got %q", tc.wantNotice, out)
			}
		})
	}
}

func TestIntegrityPinUndoAccess(t *testing.T) {
	for _, tc := range []string{"matching pin", "replaced pin", "partial mode repair"} {
		t.Run(tc, func(t *testing.T) {
			env, _, _ := newFakeEnv(t)
			mustWriteFile(t, env.pipelockTarget, "installed binary")
			hash, err := env.hashFile(env.pipelockTarget)
			if err != nil {
				t.Fatal(err)
			}
			body := hash + "\n"
			if tc == "replaced pin" {
				body = "previous pin\n"
			}
			mustWriteFile(t, env.integrityPin, body)
			backup := env.integrityPin + ".bak"
			mustWriteFile(t, backup, "earlier backup")
			initial := map[string]os.FileMode{env.integrityDir: 0o700, env.integrityPin: 0o400}
			for path, mode := range initial {
				if err := os.Chmod(path, mode); err != nil {
					t.Fatal(err)
				}
			}
			if tc == "partial mode repair" {
				env.chmod = func(path string, mode os.FileMode) error {
					if path == env.integrityPin {
						return errors.New("pin chmod failed")
					}
					return os.Chmod(path, mode)
				}
			}
			s := stepWriteIntegrityPin()
			applied, err := s.apply(t.Context(), env)
			if !applied || (err != nil) != (tc == "partial mode repair") {
				t.Fatalf("pin apply = %t, %v", applied, err)
			}
			if info, err := os.Stat(env.integrityDir); err != nil || info.Mode().Perm() != modeDirPrivate {
				t.Fatalf("integrity directory not prepared: %v, %v", info, err)
			}
			for range 2 {
				if err := s.undo(t.Context(), env); err != nil {
					t.Fatal(err)
				}
			}
			for path, want := range initial {
				if info, err := os.Stat(path); err != nil || info.Mode().Perm() != want {
					t.Errorf("%s after undo = %v, %v, want mode %v", path, info, err, want)
				}
			}
			for path, want := range map[string]string{env.integrityPin: body, backup: "earlier backup"} {
				if got, err := os.ReadFile(filepath.Clean(path)); err != nil || string(got) != want {
					t.Errorf("%s after undo = %q, %v, want %q", path, got, err, want)
				}
			}
		})
	}
}
