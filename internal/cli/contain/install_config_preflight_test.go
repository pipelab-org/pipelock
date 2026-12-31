// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package contain

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

func TestRunInstall_ConfigPreflightRefusesBeforeServiceMutation(t *testing.T) {
	tests := []struct {
		name       string
		body       string
		failureOut string
		want       []string
	}{
		{
			name: "removed budget field parse failure",
			body: "forward_proxy:\n  enabled: true\nagents:\n  _default:\n    budget:\n      max_retries_per_endpoint: 2\n",
			failureOut: "Config validation FAILED: parsing config CONFIG: max_retries_per_endpoint was removed because it was not enforced; " +
				"remove it from the config: yaml: unmarshal errors: field max_retries_per_endpoint not found in type config.BudgetConfig\n",
			want: []string{"validator output withheld"},
		},
		{
			name: "reserved concurrent tool limit validation failure",
			body: "forward_proxy:\n  enabled: true\nagents:\n  _default:\n    budget:\n      max_concurrent_tool_calls: 3\n",
			failureOut: "Config validation FAILED: invalid config: agents._default.budget: " +
				"max_concurrent_tool_calls is not yet enforced; it is reserved for future lease-based concurrency control. Unset it\n",
			want: []string{"validator output withheld"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			env, runner, _ := newPreflightInstallEnv(t)
			src := writePreflightConfig(t, "source.yaml", tt.body)
			target := managedPipelockConfigPath(env)
			// The candidate is checked at its staging path. Child diagnostics
			// are withheld because they can contain configuration values.
			staged := stagedPipelockConfigPath(env)
			runner.on(argvFor(env.pipelockBinary, "check", "--config", staged, "--require-build-compatibility"), strings.ReplaceAll(tt.failureOut, "CONFIG", staged), 1, nil)

			err := runInstall(context.Background(), env, installOpts{configSource: src})
			assertNoServiceOrNFTMutationAfterPreflightFailure(t, runner)
			if err == nil {
				t.Fatal("runInstall succeeded, want config preflight failure")
			}
			for _, want := range append([]string{target, "selected binary", env.pipelockBinary}, tt.want...) {
				if !strings.Contains(err.Error(), want) {
					t.Fatalf("error = %q, want substring %q", err, want)
				}
			}
			if strings.Contains(err.Error(), staged) {
				t.Fatalf("staging path leaked into the operator-facing error: %q", err)
			}
			if _, statErr := os.Stat(env.pipelockTarget); !os.IsNotExist(statErr) {
				t.Fatalf("installed binary changed before preflight refusal: stat err=%v", statErr)
			}
		})
	}
}

func TestRunInstall_ConfigPreflightRefusesMissingManagedConfigBeforeServiceMutation(t *testing.T) {
	env, runner, _ := newPreflightInstallEnv(t)
	if err := os.WriteFile(env.caExportPath, []byte(testPEMCA(t)), 0o600); err != nil {
		t.Fatalf("write ca export: %v", err)
	}
	target := managedPipelockConfigPath(env)

	err := runInstall(context.Background(), env, installOpts{})
	assertNoServiceOrNFTMutationAfterPreflightFailure(t, runner)
	if err == nil {
		t.Fatal("runInstall succeeded, want missing managed config preflight failure")
	}
	for _, want := range []string{
		target,
		"--config is required if the managed config is not already in place",
		"No --config was given and no config exists at the managed path",
		"service would start with no configuration",
		"Pass --config",
	} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("error = %q, want substring %q", err, want)
		}
	}
	if _, statErr := os.Stat(env.pipelockTarget); !os.IsNotExist(statErr) {
		t.Fatalf("installed binary changed before preflight refusal: stat err=%v", statErr)
	}
}

func preflightManifestSource(t *testing.T, env *installEnv) string {
	t.Helper()
	home := t.TempDir()
	lookup := env.lookupUser
	env.lookupUser = func(name string) (*user.User, error) {
		u, err := lookup(name)
		if name == env.operatorUser && err == nil {
			u.HomeDir = home
		}
		return u, err
	}
	src := filepath.Join(home, "source.yaml")
	mustWriteFile(t, src, "forward_proxy: {enabled: true}\nmcp_binary_integrity: {manifest_path: manifest.json}\n")
	mustWriteFile(t, filepath.Join(home, "manifest.json"), "{}\n")
	return src
}

func TestRunInstall_PreflightRestoresExistingDirectoryModes(t *testing.T) {
	for _, source := range []bool{false, true} {
		t.Run(fmt.Sprintf("source=%t", source), func(t *testing.T) {
			env, runner, out := newPreflightInstallEnv(t)
			target := seedManagedConfig(t, env)
			dirs := map[string]os.FileMode{env.configDir: 0o750, env.dataDir: 0o700}
			var opts installOpts
			if source {
				opts.configSource = preflightManifestSource(t, env)
				dirs[env.integrityDir] = 0o700
				target = stagedPipelockConfigPath(env)
			}
			runner.on(argvFor(env.pipelockBinary, "check", "--config", target, "--require-build-compatibility"),
				"Config validation FAILED", 1, nil)
			for path, mode := range dirs {
				if err := os.MkdirAll(path, mode); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(path, mode); err != nil {
					t.Fatal(err)
				}
			}

			err := runInstall(context.Background(), env, opts)
			if err == nil || !strings.Contains(err.Error(), "validator output withheld") || strings.Contains(err.Error(), "rollback incomplete") {
				t.Fatalf("want a config refusal and clean rollback, got %v\n%s", err, out)
			}
			assertNoServiceOrNFTMutationAfterPreflightFailure(t, runner)
			for path, want := range dirs {
				assertInstallDirMode(t, path, want)
			}
		})
	}
}

// The temporary group grant also needs an undo if the mode was already
// correct. A replacement at that name must not inherit the original group.
func TestInstallDirectoryGroupRestoreRefusesReplacement(t *testing.T) {
	env, _, _ := newPreflightInstallEnv(t)
	src := preflightManifestSource(t, env)
	if err := os.Mkdir(env.integrityDir, modeDirPrivate); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(env.integrityDir, modeDirPrivate); err != nil {
		t.Fatal(err)
	}
	s := stepStagePipelockConfig(installOpts{configSource: src})
	if ok, err := s.apply(t.Context(), env); err != nil || !ok {
		t.Fatalf("stage = %v, %v", ok, err)
	}
	// Move the original and its companion aside. Leave a new empty directory.
	if err := os.Rename(env.integrityDir, env.integrityDir+"-old"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(env.integrityDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := s.undo(t.Context(), env); err == nil || !strings.Contains(err.Error(), "was replaced") {
		t.Fatalf("expected a refused group restore, got %v", err)
	}
	assertInstallDirMode(t, env.integrityDir, 0o700)
}

func TestStageReusedManifestUndo(t *testing.T) {
	for _, action := range []string{"restore", "replace", "edit"} {
		t.Run(action, func(t *testing.T) {
			env, _, _ := newPreflightInstallEnv(t)
			src := preflightManifestSource(t, env)
			path := filepath.Join(env.integrityDir, "manifest.json")
			mustWriteFile(t, path, "{}\n")
			if err := os.Chmod(path, 0o400); err != nil {
				t.Fatal(err)
			}
			s := stepStagePipelockConfig(installOpts{configSource: src})
			if ok, err := s.apply(t.Context(), env); err != nil || !ok {
				t.Fatalf("stage = %v, %v", ok, err)
			}
			if env.serviceFilesChanged {
				t.Fatal("an identical manifest should not require restarting the service")
			}
			switch action {
			case "replace":
				if err := os.Rename(path, path+".prior"); err != nil {
					t.Fatal(err)
				}
				mustWriteFile(t, path, "{}\n")
			case "edit":
				mustWriteFile(t, path, "changed after staging\n")
			}
			err := s.undo(t.Context(), env)
			if (err != nil) != (action != "restore") {
				t.Fatalf("undo after %s: %v", action, err)
			}
			want := modeConfigSecret
			if action == "restore" {
				want = 0o400
			}
			if info, err := os.Stat(path); err != nil || info.Mode().Perm() != want {
				t.Fatalf("manifest after undo = %v, %v, want mode %v", info, err, want)
			}
		})
	}
}

// Use a real second group to check the staging grant and its undo on both
// a directory and a reused file that already has the requested mode.
func TestInstallDirectoryGroupUndo(t *testing.T) {
	groups, _ := os.Getgroups()
	for _, original := range []os.FileMode{0o700, modeDirPrivate} {
		t.Run(fmt.Sprintf("%#o", original), func(t *testing.T) {
			env, _, _ := newPreflightInstallEnv(t)
			src := preflightManifestSource(t, env)
			if err := os.Mkdir(env.integrityDir, original); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(env.integrityDir, original); err != nil {
				t.Fatal(err)
			}
			manifest := filepath.Join(env.integrityDir, "manifest.json")
			mustWriteFile(t, manifest, "{}\n")
			groupOf := func(path string) int {
				t.Helper()
				info, err := os.Stat(path)
				if err != nil {
					t.Fatal(err)
				}
				gid, _ := fileOwnerGID(info)
				return int(gid)
			}
			before := groupOf(env.integrityDir)
			fileGroup := groupOf(manifest)
			i := slices.IndexFunc(groups, func(gid int) bool { return gid != before && gid != fileGroup })
			if i < 0 {
				t.Skip("needs a user with a second group")
			}
			proxy := groups[i]
			lookup := env.lookupUser
			env.lookupUser = func(name string) (*user.User, error) {
				u, err := lookup(name)
				if name == env.proxyUserName && err == nil {
					u.Uid = strconv.Itoa(os.Geteuid())
					u.Gid = strconv.Itoa(proxy)
				}
				return u, err
			}
			env.lchown = os.Lchown

			s := stepStagePipelockConfig(installOpts{configSource: src})
			if ok, err := s.apply(t.Context(), env); err != nil || !ok {
				t.Fatalf("stage = %v, %v", ok, err)
			}
			for _, path := range []string{env.integrityDir, manifest} {
				if got := groupOf(path); got != proxy {
					t.Fatalf("staged group of %s = %d, want %d", path, got, proxy)
				}
			}
			if err := s.undo(t.Context(), env); err != nil {
				t.Fatal(err)
			}
			if got := groupOf(env.integrityDir); got != before {
				t.Errorf("group after undo = %d, want %d", got, before)
			}
			if got := groupOf(manifest); got != fileGroup {
				t.Errorf("manifest group after undo = %d, want %d", got, fileGroup)
			}
			assertInstallDirMode(t, env.integrityDir, original)
		})
	}
}

// A step can fail after the evidence ACL and service steps have used a reused
// file. If staging left nothing to restore on it, the rollback is complete and
// the earlier service must restart.
func TestLateFailureWithReusedCompanionRestartsService(t *testing.T) {
	groups, _ := os.Getgroups()
	for _, tc := range []struct {
		name       string
		original   os.FileMode
		aclMask    bool // reapplying the operator ACL sets the group bits again
		appended   bool // the service wrote to the file
		otherGroup bool
	}{
		{name: "operator ACL kept", original: 0o640, aclMask: true},
		{name: "service appended", original: modeConfigSecret, appended: true},
		{name: "both", original: 0o640, aclMask: true, appended: true},
		{name: "another group", original: modeConfigSecret, aclMask: true, otherGroup: true},
		{name: "another group, appended", original: modeConfigSecret, appended: true, otherGroup: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env, runner, out := newPreflightInstallEnv(t)
			src := preflightManifestSource(t, env)
			path := filepath.Join(env.integrityDir, "manifest.json")
			mustWriteFile(t, path, "{}\n")
			group := os.Getegid()
			if tc.otherGroup {
				i := slices.IndexFunc(groups, func(gid int) bool { return gid != group })
				if i < 0 {
					t.Skip("needs a user with a second group")
				}
				group = groups[i]
			}
			if err := errors.Join(os.Chown(path, -1, group), os.Chmod(path, tc.original)); err != nil {
				t.Fatal(err)
			}
			lookup := env.lookupUser
			env.lookupUser = func(name string) (*user.User, error) {
				u, err := lookup(name)
				if name == env.proxyUserName && err == nil {
					u.Uid, u.Gid = strconv.Itoa(os.Geteuid()), strconv.Itoa(os.Getegid())
				}
				return u, err
			}
			env.lchown = os.Lchown
			env.installServiceStateKnown, env.installServiceWasActive = true, true
			env.previousServiceUID, env.previousProxyUID = "988", "988"

			wantBody, wantMode := "{}\n", tc.original
			if tc.aclMask {
				wantMode = 0o640
			}
			err := runInstallSteps(t.Context(), env, []step{
				stepStagePipelockConfig(installOpts{configSource: src}),
				{
					name:  "replace-binary",
					apply: func(context.Context, *installEnv) (bool, error) { return true, nil },
					undo:  restartRestoredServiceIfNeeded,
				},
				{name: "late", apply: func(context.Context, *installEnv) (bool, error) {
					if tc.aclMask {
						if err := os.Chmod(path, wantMode); err != nil {
							t.Fatal(err)
						}
					}
					if tc.appended {
						wantBody += "{}\n"
						if err := os.WriteFile(path, []byte(wantBody), modeConfigSecret); err != nil {
							t.Fatal(err)
						}
					}
					return false, errors.New("late failure")
				}},
			})
			if err == nil || !strings.Contains(err.Error(), "late failure") || strings.Contains(err.Error(), "rollback incomplete") {
				t.Fatalf("want the late failure and a complete rollback, got %v\n%s", err, out)
			}
			if !runnerSaw(runner, "systemctl restart pipelock") {
				t.Error("the earlier service was not restarted")
			}
			if warned := strings.Contains(out.String(), "reused during staging"); warned != tc.otherGroup {
				t.Errorf("staging ownership warning = %t, want %t\n%s", warned, tc.otherGroup, out)
			}
			info, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			// The restarted service has to read this file, so it keeps the
			// proxy's group like everything else under the config directory.
			if gid, _ := fileOwnerGID(info); int(gid) != os.Getegid() || info.Mode().Perm() != wantMode {
				t.Errorf("companion after undo: group %d mode %v, want %d %v", gid, info.Mode(), os.Getegid(), wantMode)
			}
			if body, err := os.ReadFile(filepath.Clean(path)); err != nil || string(body) != wantBody {
				t.Errorf("companion contents = %q, %v, want %q", body, err, wantBody)
			}
		})
	}
}

func TestLateFailureRestoresContainDirectoryMode(t *testing.T) {
	env, _, out := newPreflightInstallEnv(t)
	dir := filepath.Dir(env.toolsListPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	late := step{name: "late", apply: func(context.Context, *installEnv) (bool, error) {
		if info, err := os.Stat(dir); err != nil || info.Mode().Perm() != modeDirTraversable {
			t.Errorf("contain directory not prepared: %v, %v", info, err)
		}
		return false, errors.New("late failure")
	}}
	steps := installSteps(installOpts{})
	pick := func(name string) step {
		return steps[slices.IndexFunc(steps, func(s step) bool { return s.name == name })]
	}
	validate := step{name: "validate", apply: func(context.Context, *installEnv) (bool, error) {
		assertInstallDirMode(t, dir, 0o700)
		return false, nil
	}}
	err := runInstallSteps(t.Context(), env, []step{pick("create-dir-config"), validate, pick("write-tools-list"), late})
	if err == nil || !strings.Contains(err.Error(), "late failure") || strings.Contains(err.Error(), "rollback incomplete") {
		t.Fatalf("want the late failure and a complete rollback, got %v\n%s", err, out)
	}
	if info, err := os.Stat(dir); err != nil || info.Mode().Perm() != 0o700 {
		t.Errorf("contain directory after undo = %v, %v, want 0700", info, err)
	}
}

func TestInstallDirectoryModeRestoreFailure(t *testing.T) {
	env, runner, _ := newPreflightInstallEnv(t)
	target := seedManagedConfig(t, env)
	runner.on(argvFor(env.pipelockBinary, "check", "--config", target, "--require-build-compatibility"),
		"Config validation FAILED", 1, nil)
	if err := os.MkdirAll(env.dataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(env.configDir, modeDirPrivate); err != nil {
		t.Fatal(err)
	}
	env.chmodDir = func(f *os.File, mode os.FileMode) error {
		if f.Name() == env.dataDir && mode == 0o700 {
			return os.ErrPermission
		}
		return f.Chmod(mode)
	}

	err := runInstall(t.Context(), env, installOpts{})
	for _, want := range []string{"validator output withheld", "rollback incomplete", "undo create-dir-data", env.dataDir} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("error = %v, want %q", err, want)
		}
	}
	// One failed undo must not stop the earlier one.
	assertInstallDirMode(t, env.configDir, modeDirPrivate)
	assertInstallDirMode(t, env.dataDir, modeDirPrivate)
}

func TestRunInstall_ConfigPreflightCoversUpgradeWithoutConfigFlag(t *testing.T) {
	env, runner, _ := newPreflightInstallEnv(t)
	target := managedPipelockConfigPath(env)
	if err := os.WriteFile(target, []byte("forward_proxy:\n  enabled: true\nmetrics_listen: 127.0.0.1:9091\nagents:\n  _default:\n    budget:\n      fan_out_limit: 4\n"), 0o600); err != nil {
		t.Fatalf("write existing config: %v", err)
	}
	runner.on(argvFor(env.pipelockBinary, "check", "--config", target, "--require-build-compatibility"),
		"Config validation FAILED: parsing config "+target+": fan_out_limit was removed because it was not enforced; remove it from the config\n",
		1, nil)

	err := runInstall(context.Background(), env, installOpts{})
	assertNoServiceOrNFTMutationAfterPreflightFailure(t, runner)
	if err == nil {
		t.Fatal("runInstall succeeded, want config preflight failure")
	}
	for _, want := range []string{target, "validator output withheld"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("error = %q, want substring %q", err, want)
		}
	}
	if strings.Contains(err.Error(), "No --config was given and no config exists") {
		t.Fatalf("invalid existing config used missing-config refusal: %v", err)
	}
}

func TestRunInstall_ConfigPreflightDryRunReportsMissingManagedConfig(t *testing.T) {
	env, runner, _ := newFakeEnv(t)
	target := managedPipelockConfigPath(env)

	err := runInstall(context.Background(), env, installOpts{dryRun: true})
	assertNoServiceOrNFTMutationAfterPreflightFailure(t, runner)
	if err == nil {
		t.Fatal("dry-run succeeded, want missing managed config preflight failure")
	}
	for _, want := range []string{
		target,
		"--config is required if the managed config is not already in place",
		"No --config was given and no config exists at the managed path",
		"service would start with no configuration",
		"Pass --config",
	} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("error = %q, want substring %q", err, want)
		}
	}
	if len(runner.calls) != 0 {
		t.Fatalf("dry-run missing-config preflight shelled out: %+v", runner.calls)
	}
	if _, statErr := os.Stat(target); !os.IsNotExist(statErr) {
		t.Fatalf("dry-run wrote managed config: stat err=%v", statErr)
	}
}

func TestRunInstall_ConfigPreflightDryRunReportsWithoutMutation(t *testing.T) {
	env, runner, _ := newFakeEnv(t)
	trustInstallNFTForTest(env)
	makePreflightReady(t, env)
	src := writePreflightConfig(t, "dry-source.yaml", "forward_proxy:\n  enabled: true\nagents:\n  _default:\n    budget:\n      max_retries_per_endpoint: 2\n")
	target := managedPipelockConfigPath(env)
	runner.on(argvFor(env.pipelockBinary, "check", "--config", src, "--require-build-compatibility"),
		"Config validation FAILED: parsing config "+src+": max_retries_per_endpoint was removed because it was not enforced; remove it from the config\n",
		1, nil)

	err := runInstall(context.Background(), env, installOpts{dryRun: true, configSource: src})
	assertNoServiceOrNFTMutationAfterPreflightFailure(t, runner)
	if err == nil {
		t.Fatal("dry-run succeeded, want config preflight failure")
	}
	for _, want := range []string{target, "validator output withheld"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("error = %q, want substring %q", err, want)
		}
	}
	if _, statErr := os.Stat(target); !os.IsNotExist(statErr) {
		t.Fatalf("dry-run wrote managed config: stat err=%v", statErr)
	}
}

func TestRunInstall_ConfigPreflightAllowsCleanConfig(t *testing.T) {
	env, runner, buf := newPreflightInstallEnv(t)
	if err := os.WriteFile(env.caExportPath, []byte(testPEMCA(t)), 0o600); err != nil {
		t.Fatalf("write ca export: %v", err)
	}
	src := writePreflightConfig(t, "clean.yaml", "mode: balanced\nforward_proxy:\n  enabled: true\n")
	if _, statErr := os.Stat(managedPipelockConfigPath(env)); !os.IsNotExist(statErr) {
		t.Fatalf("managed config exists before fresh install: stat err=%v", statErr)
	}

	if err := runInstall(context.Background(), env, installOpts{configSource: src}); err != nil {
		t.Fatalf("runInstall: %v\noutput:\n%s\ncalls:%+v", err, buf.String(), runner.calls)
	}
	assertSawCall(t, runner, env.pipelockBinary, "check", "--config", stagedPipelockConfigPath(env), "--require-build-compatibility")
	assertSawCall(t, runner, testSystemctl, "enable", "--now", "pipelock")
	// The staged candidate is promoted to the managed path and the staging file
	// is discarded, so a successful install leaves no residue behind.
	if _, statErr := os.Stat(stagedPipelockConfigPath(env)); !os.IsNotExist(statErr) {
		t.Fatalf("staged config survived a successful install: stat err=%v", statErr)
	}
	got, err := os.ReadFile(filepath.Clean(managedPipelockConfigPath(env)))
	if err != nil {
		t.Fatalf("read managed config: %v", err)
	}
	if string(got) != "mode: balanced\nforward_proxy:\n  enabled: true\nmetrics_listen: 127.0.0.1:9091\ncontainment:\n  filesystem:\n    mode: enforce\n" {
		t.Fatalf("managed config = %q, want the promoted candidate", got)
	}
}

// TestRunInstall_ConfigPreflightNeverMakesTheCandidateLive pins the guarantee
// staging exists for, by observing the managed path at the one moment that
// distinguishes staging from the previous ordering: while preflight is running.
//
// An end-state assertion cannot prove this. The step runner rolls back a failed
// install, so under the previous ordering the managed config was written, found
// unacceptable, and restored, ending exactly where it started. What changed is
// the window in between, during which a crash or a concurrent reload would have
// observed a config the binary had already refused. The probe therefore reads
// the managed path from inside the check invocation itself.
func TestRunInstall_ConfigPreflightNeverMakesTheCandidateLive(t *testing.T) {
	env, runner, _ := newPreflightInstallEnv(t)
	target := seedManagedConfig(t, env)
	good, err := os.ReadFile(filepath.Clean(target))
	if err != nil {
		t.Fatalf("read seeded config: %v", err)
	}
	const badBody = "forward_proxy:\n  enabled: true\nagents:\n  _default:\n    budget:\n      max_retries_per_endpoint: 2\n"
	src := writePreflightConfig(t, "bad.yaml", badBody)
	staged := stagedPipelockConfigPath(env)
	runner.on(argvFor(env.pipelockBinary, "check", "--config", staged, "--require-build-compatibility"), "Config validation FAILED\n", 1, nil)

	var liveDuringPreflight string
	var sawCheck bool
	origRun := env.runCmd
	env.runCmd = func(ctx context.Context, name string, args ...string) (string, int, error) {
		if name == env.pipelockBinary && len(args) > 0 && args[0] == "check" {
			sawCheck = true
			if b, readErr := os.ReadFile(filepath.Clean(target)); readErr == nil {
				liveDuringPreflight = string(b)
			} else {
				liveDuringPreflight = "<missing>"
			}
		}
		return origRun(ctx, name, args...)
	}

	if err := runInstall(context.Background(), env, installOpts{configSource: src}); err == nil {
		t.Fatal("runInstall succeeded, want config preflight failure")
	}
	if !sawCheck {
		t.Fatal("config preflight never ran; the probe observed nothing")
	}
	if liveDuringPreflight != string(good) {
		t.Fatalf("managed config during preflight = %q, want the untouched pre-install content %q", liveDuringPreflight, good)
	}
	if _, statErr := os.Stat(staged); !os.IsNotExist(statErr) {
		t.Fatalf("staged candidate survived the refusal: stat err=%v", statErr)
	}
	after, err := os.ReadFile(filepath.Clean(target))
	if err != nil {
		t.Fatalf("managed config missing after refusal: %v", err)
	}
	if string(after) != string(good) {
		t.Fatalf("managed config after refusal = %q, want %q", after, good)
	}
}

func TestRunInstall_ConfigPreflightRefusesBinaryChangedBeforeInstall(t *testing.T) {
	env, runner, _ := newPreflightInstallEnv(t)
	if err := os.WriteFile(env.caExportPath, []byte(testPEMCA(t)), 0o600); err != nil {
		t.Fatalf("write ca export: %v", err)
	}
	src := writePreflightConfig(t, "clean.yaml", "mode: balanced\nforward_proxy:\n  enabled: true\n")

	origChown := env.chown
	mutated := false
	env.chown = func(path string, uid, gid int) error {
		if !mutated {
			mutated = true
			if err := os.WriteFile(env.pipelockBinary, []byte("unchecked replacement binary"), 0o600); err != nil {
				t.Fatalf("mutate source binary: %v", err)
			}
		}
		return origChown(path, uid, gid)
	}

	err := runInstall(context.Background(), env, installOpts{configSource: src})
	assertNoServiceOrNFTMutationAfterPreflightFailure(t, runner)
	if err == nil {
		t.Fatal("runInstall succeeded, want binary TOCTOU failure")
	}
	for _, want := range []string{
		"source binary",
		env.pipelockBinary,
		"changed after config preflight",
		"refusing to install an unvalidated binary",
	} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("error = %q, want substring %q", err, want)
		}
	}
	if _, statErr := os.Stat(env.pipelockTarget); !os.IsNotExist(statErr) {
		t.Fatalf("installed binary changed despite preflight race refusal: stat err=%v", statErr)
	}
}

func TestRunInstall_ConfigPreflightAllowsValidExistingManagedConfigWithoutConfigFlag(t *testing.T) {
	env, runner, buf := newPreflightInstallEnv(t)
	if err := os.WriteFile(env.caExportPath, []byte(testPEMCA(t)), 0o600); err != nil {
		t.Fatalf("write ca export: %v", err)
	}
	target := seedManagedConfig(t, env)

	if err := runInstall(context.Background(), env, installOpts{}); err != nil {
		t.Fatalf("runInstall: %v\noutput:\n%s\ncalls:%+v", err, buf.String(), runner.calls)
	}
	assertSawCall(t, runner, env.pipelockBinary, "check", "--config", target, "--require-build-compatibility")
	assertSawCall(t, runner, testSystemctl, "enable", "--now", "pipelock")
}

func TestPreflightPipelockConfigReportsHelperFailures(t *testing.T) {
	tests := []struct {
		name string
		run  func(*testing.T, *installEnv, *fakeRunner) error
		want string
	}{
		{
			name: "selected binary command error",
			run: func(t *testing.T, env *installEnv, runner *fakeRunner) error {
				t.Helper()
				target := seedManagedConfig(t, env)
				runner.on(argvFor(env.pipelockBinary, "check", "--config", target, "--require-build-compatibility"), "", -1, errors.New("exec failed"))
				return preflightPipelockConfig(context.Background(), env, installOpts{}, false)
			},
			want: "validator command failed",
		},
		{
			name: "selected binary nonzero with empty output",
			run: func(t *testing.T, env *installEnv, runner *fakeRunner) error {
				t.Helper()
				target := seedManagedConfig(t, env)
				runner.on(argvFor(env.pipelockBinary, "check", "--config", target, "--require-build-compatibility"), "", 2, nil)
				return preflightPipelockConfig(context.Background(), env, installOpts{}, false)
			},
			want: "pipelock check exited 2",
		},
		{
			name: "selected binary hash before check fails",
			run: func(t *testing.T, env *installEnv, _ *fakeRunner) error {
				t.Helper()
				seedManagedConfig(t, env)
				env.hashFile = func(string) (string, error) {
					return "", errors.New("hash before failed")
				}
				return preflightPipelockConfig(context.Background(), env, installOpts{}, false)
			},
			want: "hash selected binary before check: hash before failed",
		},
		{
			name: "selected binary hash after check fails",
			run: func(t *testing.T, env *installEnv, _ *fakeRunner) error {
				t.Helper()
				seedManagedConfig(t, env)
				origHash := env.hashFile
				calls := 0
				env.hashFile = func(path string) (string, error) {
					calls++
					if calls == 2 {
						return "", errors.New("hash after failed")
					}
					return origHash(path)
				}
				return preflightPipelockConfig(context.Background(), env, installOpts{}, false)
			},
			want: "hash selected binary after check: hash after failed",
		},
		{
			name: "selected binary changes during check",
			run: func(t *testing.T, env *installEnv, runner *fakeRunner) error {
				t.Helper()
				target := seedManagedConfig(t, env)
				runner.on(argvFor(env.pipelockBinary, "check", "--config", target, "--require-build-compatibility"), "", 0, nil)
				origRun := env.runCmd
				env.runCmd = func(ctx context.Context, name string, args ...string) (string, int, error) {
					out, code, err := origRun(ctx, name, args...)
					if err := os.WriteFile(env.pipelockBinary, []byte("replacement during check"), 0o600); err != nil {
						t.Fatalf("mutate source binary: %v", err)
					}
					return out, code, err
				}
				return preflightPipelockConfig(context.Background(), env, installOpts{}, false)
			},
			want: "selected binary changed during config check",
		},
		{
			name: "managed config stat error",
			run: func(_ *testing.T, env *installEnv, _ *fakeRunner) error {
				env.stat = func(string) (os.FileInfo, error) {
					return nil, errors.New("stat failed")
				}
				return preflightPipelockConfig(context.Background(), env, installOpts{}, false)
			},
			want: "stat managed config",
		},
		{
			name: "managed config is directory",
			run: func(t *testing.T, env *installEnv, _ *fakeRunner) error {
				t.Helper()
				target := managedPipelockConfigPath(env)
				if err := os.MkdirAll(target, 0o750); err != nil {
					t.Fatalf("mkdir config path: %v", err)
				}
				return preflightPipelockConfig(context.Background(), env, installOpts{}, false)
			},
			want: "is a directory",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			env, runner, _ := newFakeEnv(t)
			err := tt.run(t, env, runner)
			if err == nil {
				t.Fatal("preflight succeeded, want error")
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("error = %q, want substring %q", err, tt.want)
			}
		})
	}
}

func TestStepInstallPipelockBinaryRefusesSourceChangedWhileReading(t *testing.T) {
	env, _, _ := newFakeEnv(t)
	env.preflightBinaryHash = mustHashFile(t, env, env.pipelockBinary)
	origReadFile := env.readFile
	env.readFile = func(path string) ([]byte, error) {
		data, err := origReadFile(path)
		if err != nil {
			return nil, err
		}
		if path == env.pipelockBinary {
			return append([]byte(nil), append(data, []byte("unchecked suffix")...)...), nil
		}
		return data, nil
	}

	changed, err := stepInstallPipelockBinary().apply(context.Background(), env)
	if err == nil {
		t.Fatal("stepInstallPipelockBinary succeeded, want source changed while reading failure")
	}
	if changed {
		t.Fatal("stepInstallPipelockBinary reported change despite refusing source changed while reading")
	}
	for _, want := range []string{
		"source binary",
		env.pipelockBinary,
		"changed while reading after config preflight",
		"refusing to install an unvalidated binary",
	} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("error = %q, want substring %q", err, want)
		}
	}
	if _, statErr := os.Stat(env.pipelockTarget); !os.IsNotExist(statErr) {
		t.Fatalf("installed binary changed despite read-race refusal: stat err=%v", statErr)
	}
}

func mustHashFile(t *testing.T, env *installEnv, path string) string {
	t.Helper()
	hash, err := env.hashFile(path)
	if err != nil {
		t.Fatalf("hash %s: %v", path, err)
	}
	return hash
}

func newPreflightInstallEnv(t *testing.T) (*installEnv, *fakeRunner, *strings.Builder) {
	t.Helper()
	env, runner, buf := newFakeEnv(t)
	binDir := installContainCommandFixtures(t)
	env.nftPath = filepath.Join(binDir, "nft")
	// Keep tool availability independent of the host's installed programs
	// and the umask used to create the temporary installer binary.
	plantResolvableDefaultTools(t, env, "claude")
	origStat := env.stat
	env.stat = func(path string) (os.FileInfo, error) {
		if path == env.nftPath {
			return fakeFileInfo{mode: 0o700, sys: fakeFileSysWithUID(0)}, nil
		}
		return origStat(path)
	}
	var out strings.Builder
	out.WriteString(buf.String())
	env.out = &out
	env.errOut = &out
	return env, runner, &out
}

func writePreflightConfig(t *testing.T, name, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	return path
}

func seedManagedConfig(t *testing.T, env *installEnv) string {
	t.Helper()
	target := managedPipelockConfigPath(env)
	if err := os.WriteFile(target, []byte("mode: balanced\nforward_proxy:\n  enabled: true\nmetrics_listen: 127.0.0.1:9091\n"), 0o600); err != nil {
		t.Fatalf("write managed config: %v", err)
	}
	return target
}

func assertNoServiceOrNFTMutationAfterPreflightFailure(t *testing.T, runner *fakeRunner) {
	t.Helper()
	for _, call := range runner.calls {
		if call.name == testSystemctl && containsArg(call.args, "stop") {
			t.Fatalf("systemctl stop reached after config preflight failure: %+v", runner.calls)
		}
		if call.name == testSystemctl && containsArg(call.args, "enable") && containsArg(call.args, "--now") {
			t.Fatalf("systemctl enable --now reached after config preflight failure: %+v", runner.calls)
		}
		if filepath.Base(call.name) == testNFT && containsArg(call.args, "-f") {
			t.Fatalf("nft load/validate reached after config preflight failure: %+v", runner.calls)
		}
	}
}

func assertSawCall(t *testing.T, runner *fakeRunner, name string, args ...string) {
	t.Helper()
	for _, call := range runner.calls {
		if call.name != name || len(call.args) != len(args) {
			continue
		}
		match := true
		for i := range args {
			if call.args[i] != args[i] {
				match = false
				break
			}
		}
		if match {
			return
		}
	}
	t.Fatalf("missing call %s %s in %+v", name, strings.Join(args, " "), runner.calls)
}

func TestPreflightPipelockConfigRequiresForwarding(t *testing.T) {
	env, _, _ := newFakeEnv(t)
	path := seedManagedConfig(t, env)
	if err := os.WriteFile(path, []byte("forward_proxy:\n  enabled: false\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := preflightPipelockConfig(context.Background(), env, installOpts{}, false); err == nil || !strings.Contains(err.Error(), "forward_proxy.enabled") {
		t.Fatalf("forwarding-disabled config accepted: %v", err)
	}
}

func TestRunInstall_CustomPortWithDefaultListener(t *testing.T) {
	cases := []struct {
		name string
		body string
	}{
		{name: "omitted", body: "forward_proxy:\n  enabled: true\n"},
		{name: "blank_listen", body: "forward_proxy:\n  enabled: true\nfetch_proxy:\n  listen: \"\"\n"},
		{name: "null_listen", body: "forward_proxy:\n  enabled: true\nfetch_proxy:\n  listen: null\n"},
		{name: "null_section", body: "forward_proxy:\n  enabled: true\nfetch_proxy: null\n"},
	}
	for _, tc := range cases {
		for _, dryRun := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s/dry-run=%t", tc.name, dryRun), func(t *testing.T) {
				env, runner, _ := newPreflightInstallEnv(t)
				env.proxyPort = 9432
				src := writePreflightConfig(t, "candidate.yaml", tc.body)
				err := runInstall(t.Context(), env, installOpts{configSource: src, proxyPort: 9432, dryRun: dryRun})
				if err == nil || !strings.Contains(err.Error(), "fetch_proxy.listen") ||
					!strings.Contains(err.Error(), "9432") || !strings.Contains(err.Error(), "8888") {
					t.Fatalf("expected both ports and the setting to change, got %v", err)
				}
				if len(runner.calls) != 0 {
					t.Fatalf("ran commands before refusal: %+v", runner.calls)
				}
			})
		}
	}
}

func TestRunInstall_ForwardProxyPreflight(t *testing.T) {
	tests := []struct {
		name string
		body string
		want string
	}{
		{"omitted", "mode: balanced\n", "forward_proxy.enabled: true"},
		{"null section", "forward_proxy: null\n", "forward_proxy.enabled: true"},
		{"blank section", "forward_proxy:\n", "forward_proxy.enabled: true"},
		{"omitted enabled", "forward_proxy: {}\n", "forward_proxy.enabled: true"},
		{"null enabled", "forward_proxy:\n  enabled: null\n", "forward_proxy.enabled: true"},
		{"blank enabled", "forward_proxy:\n  enabled:\n", "forward_proxy.enabled: true"},
		{"false", "forward_proxy:\n  enabled: false\n", "forward_proxy.enabled: true"},
		{"malformed", "forward_proxy: [\n", "parse config"},
		{"invalid boolean", "forward_proxy:\n  enabled: definitely\n", "parse config"},
		{"duplicate", "forward_proxy:\n  enabled: true\n  enabled: false\n", "parse config"},
		{"different port", "forward_proxy:\n  enabled: true\nfetch_proxy:\n  listen: 127.0.0.1:9432\nmetrics_listen: 127.0.0.1:9091\n", "--proxy-port 9432"},
		{"blank listen default port", "forward_proxy:\n  enabled: true\nfetch_proxy:\n  listen: \"\"\nmetrics_listen: 127.0.0.1:9091\n", ""},
		{"true", "forward_proxy:\n  enabled: true\nmetrics_listen: 127.0.0.1:9091\n", ""},
	}
	for _, tc := range tests {
		for _, source := range []bool{false, true} {
			for _, dryRun := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/source=%t/dry-run=%t", tc.name, source, dryRun), func(t *testing.T) {
					env, runner, _ := newPreflightInstallEnv(t)
					if err := os.WriteFile(env.caExportPath, []byte(testPEMCA(t)), 0o600); err != nil {
						t.Fatal(err)
					}
					managed := seedManagedConfig(t, env)
					before, err := os.ReadFile(filepath.Clean(managed))
					if err != nil {
						t.Fatal(err)
					}
					opts := installOpts{dryRun: dryRun}
					path := managed
					if source {
						path = writePreflightConfig(t, "candidate.yaml", tc.body)
						opts.configSource = path
					} else {
						if err := os.WriteFile(managed, []byte(tc.body), 0o600); err != nil {
							t.Fatal(err)
						}
						before = []byte(tc.body)
					}
					mutations := 0
					origWrite, origChmod, origMkdir, origChown := env.writeFile, env.chmod, env.mkdirAll, env.chown
					env.writeFile = func(p string, b []byte, m os.FileMode) error { mutations++; return origWrite(p, b, m) }
					env.chmod = func(p string, m os.FileMode) error { mutations++; return origChmod(p, m) }
					env.mkdirAll = func(p string, m os.FileMode) error { mutations++; return origMkdir(p, m) }
					env.chown = func(p string, u, g int) error { mutations++; return origChown(p, u, g) }
					err = runInstall(context.Background(), env, opts)
					if tc.want == "" {
						if err != nil {
							t.Fatalf("enabled config refused: %v", err)
						}
						if dryRun && mutations != 0 {
							t.Fatalf("dry-run mutated %d times", mutations)
						}
						return
					}
					if err == nil || !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), path) {
						t.Fatalf("refusal = %v, want %q and %q", err, tc.want, path)
					}
					if mutations != 0 || len(runner.calls) != 0 {
						t.Fatalf("mutated before refusal: writes=%d calls=%+v", mutations, runner.calls)
					}
					after, err := os.ReadFile(filepath.Clean(managed))
					if err != nil || string(after) != string(before) {
						t.Fatalf("managed config changed: %q, %v", after, err)
					}
					if _, err := os.Stat(stagedPipelockConfigPath(env)); !os.IsNotExist(err) {
						t.Fatalf("staging residue: %v", err)
					}
				})
			}
		}
	}
}

func TestRunInstall_ForwardProxyUnreadable(t *testing.T) {
	for _, source := range []bool{false, true} {
		for _, dryRun := range []bool{false, true} {
			t.Run(fmt.Sprintf("source=%t/dry-run=%t", source, dryRun), func(t *testing.T) {
				env, runner, _ := newFakeEnv(t)
				path := seedManagedConfig(t, env)
				opts := installOpts{dryRun: dryRun}
				if source {
					path = writePreflightConfig(t, "candidate.yaml", "forward_proxy:\n  enabled: true\n")
					opts.configSource = path
				}
				origRead := env.readFile
				env.readFile = func(p string) ([]byte, error) {
					if p == path {
						return nil, os.ErrPermission
					}
					return origRead(p)
				}
				if err := runInstall(context.Background(), env, opts); !errors.Is(err, os.ErrPermission) {
					t.Fatalf("unreadable config = %v", err)
				}
				if len(runner.calls) != 0 {
					t.Fatalf("commands before read refusal: %+v", runner.calls)
				}
			})
		}
	}
}

func TestRunInstall_ForwardProxyStagedRefusalRollsBack(t *testing.T) {
	env, runner, _ := newPreflightInstallEnv(t)
	managed := seedManagedConfig(t, env)
	before, err := os.ReadFile(filepath.Clean(managed))
	if err != nil {
		t.Fatal(err)
	}
	src := writePreflightConfig(t, "candidate.yaml", "forward_proxy:\n  enabled: true\n")
	origRun := env.runCmd
	env.runCmd = func(ctx context.Context, name string, args ...string) (string, int, error) {
		if name == env.pipelockBinary && len(args) > 0 && args[0] == "check" {
			// Model a candidate changed after the initial source check.
			if err := os.WriteFile(stagedPipelockConfigPath(env), []byte("forward_proxy:\n  enabled: false\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		return origRun(ctx, name, args...)
	}
	if err := runInstall(context.Background(), env, installOpts{configSource: src}); err == nil || !strings.Contains(err.Error(), "forward_proxy.enabled") {
		t.Fatalf("staged refusal = %v", err)
	}
	assertNoServiceOrNFTMutationAfterPreflightFailure(t, runner)
	after, err := os.ReadFile(filepath.Clean(managed))
	if err != nil || string(after) != string(before) {
		t.Fatalf("rollback changed managed config: %q, %v", after, err)
	}
	if _, err := os.Stat(stagedPipelockConfigPath(env)); !os.IsNotExist(err) {
		t.Fatalf("staged file survived rollback: %v", err)
	}
}

func TestContainForwardProxyPreservesFetchOnlyConfig(t *testing.T) {
	if config.Defaults().ForwardProxy.Enabled {
		t.Fatal("general defaults enabled forwarding")
	}
	for _, body := range []string{"mode: balanced\n", "forward_proxy:\n  enabled: false\n"} {
		cfg, err := config.LoadBytes([]byte(body))
		if err != nil {
			t.Fatalf("fetch-only config rejected: %v", err)
		}
		if cfg.ForwardProxy.Enabled {
			t.Fatal("fetch-only config silently enabled forwarding")
		}
	}
}
