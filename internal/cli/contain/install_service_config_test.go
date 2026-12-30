// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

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

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/serviceenv"
)

// A daemon reload can reveal a different account between the first
// permission check and validation of the staged configuration.
func TestInstallStagedServiceAccount(t *testing.T) {
	for _, tc := range []struct {
		name      string
		loadedUID uint32
		consent   string
		allow     bool
	}{
		{"ordinary repair", 988, "", true},
		{"newly observed account", 982, "", false},
		{"known name", 982, "previous", true},
		{"known number", 982, "982", true},
		{"changed again", 880, "previous", false},
		{"implicit root", 0, "", false},
		{"explicit root", 0, "root", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env, runner, _ := serviceAccountFixture(t, "pipelock-proxy", "")
			var opts installOpts
			if tc.consent != "" {
				opts.replaceProxyUsers = []string{tc.consent}
			}
			if err := checkSystemProxyChange(t.Context(), env, opts, false); err != nil {
				t.Fatal(err)
			}
			env.checkServiceConfig = func(_ context.Context, check serviceenv.CheckOptions) error {
				if check.OnLoadedUID == nil || check.ExpectedUser != "" {
					t.Fatal("missing observation of the original service account")
				}
				check.OnLoadedUID(tc.loadedUID)
				return nil
			}
			applied, err := stepPreflightPipelockConfig(opts).apply(t.Context(), env)
			if applied != tc.allow || (err == nil) != tc.allow || (err != nil && !strings.Contains(err.Error(), "--replace-proxy-user")) {
				t.Fatalf("got applied=%t, err=%v", applied, err)
			}
			if runnerSawSystemctl(runner, "restart", "pipelock") || runnerSawSystemctl(runner, "stop", "pipelock") {
				t.Fatal("validation changed the running service")
			}
		})
	}
}

func TestInstallRollbackUsesOriginalServiceAccount(t *testing.T) {
	for _, tc := range []struct {
		name             string
		priorUID         uint32
		newAccount, keep bool
		restartFails     bool
	}{
		{name: "existing proxy", priorUID: 988, keep: true},
		{name: "ordinary account", priorUID: 1000},
		{name: "system account", priorUID: 0},
		{name: "new proxy", priorUID: 988, newAccount: true},
		{name: "existing proxy restart fails", priorUID: 988, keep: true, restartFails: true},
		{name: "ordinary account restart fails", priorUID: 1000, restartFails: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env, runner, _ := newPreflightInstallEnv(t)
			seedManagedConfig(t, env)
			seedProspectiveServiceBinary(t, env)
			if tc.newAccount {
				lookup := env.lookupUser
				env.lookupUser = func(name string) (*user.User, error) {
					if name == env.proxyUserName {
						return nil, user.UnknownUserError(name)
					}
					return lookup(name)
				}
			}
			if created, err := stepCreateUser(true).apply(t.Context(), env); err != nil || created != tc.newAccount {
				t.Fatalf("create proxy: %t, %v", created, err)
			}
			env.checkServiceConfig = func(_ context.Context, opts serviceenv.CheckOptions) error {
				if opts.OnLoadedUID != nil {
					if !opts.AllowMissing {
						t.Fatal("prospective service would overwrite the earlier identity")
					}
					opts.OnLoadedUID(tc.priorUID)
				}
				return nil
			}
			if err := preflightPipelockConfig(t.Context(), env, installOpts{}, false); err != nil {
				t.Fatal(err)
			}
			if keepProxyOwnership(env) {
				t.Fatal("service activity not observed yet")
			}
			runner.on(argvFor(testSystemctl, "show", "--property=ActiveState", "--value", "pipelock"), "active\n", 0, nil)
			runner.on(argvFor(testSystemctl, "is-enabled", "pipelock"), "enabled\n", 0, nil)
			if tc.restartFails {
				// systemd can keep retrying a unit whose start job failed.
				runner.on(argvFor(testSystemctl, "restart", "pipelock"), "start failed", 1, nil)
			}
			env.serviceUnitChanged = true
			enable := stepEnableSystemUnit()
			if applied, err := enable.apply(t.Context(), env); (err != nil) != tc.restartFails || !applied {
				t.Fatalf("replace service: %t, %v", applied, err)
			}
			if err := enable.undo(t.Context(), env); err != nil {
				t.Fatal(err)
			}
			if keepProxyOwnership(env) != tc.keep || runnerSawSystemctl(runner, "stop", "pipelock") == tc.keep {
				t.Fatalf("keep=%t, calls=%v", keepProxyOwnership(env), runner.calls)
			}
		})
	}
}

func TestRollbackReportsPreviousServiceLeftStopped(t *testing.T) {
	for _, tc := range []string{"restored", "companion changed", "unit restore failed"} {
		t.Run(tc, func(t *testing.T) {
			env, runner, out := newPreflightInstallEnv(t)
			src := preflightManifestSource(t, env)
			manifest := filepath.Join(env.integrityDir, "manifest.json")
			mustWriteFile(t, manifest, "{}\n")
			if err := os.Chmod(manifest, 0o400); err != nil {
				t.Fatal(err)
			}
			seedProspectiveServiceBinary(t, env)
			mustWriteFile(t, env.systemUnitPath, "earlier unit\n")
			env.previousServiceUID, env.previousProxyUID = "1000", "988"
			runner.on(argvFor(testSystemctl, "show", "--property=ActiveState", "--value", "pipelock"), "active\n", 0, nil)
			runner.on(argvFor(testSystemctl, "is-enabled", "pipelock"), "enabled\n", 0, nil)
			err := runInstallSteps(t.Context(), env, []step{
				stepStagePipelockConfig(installOpts{configSource: src}),
				stepWriteSystemUnit(installOpts{}),
				stepEnableSystemUnit(),
				{name: "late", apply: func(context.Context, *installEnv) (bool, error) {
					switch tc {
					case "companion changed":
						mustWriteFile(t, manifest, "changed during install\n")
					case "unit restore failed":
						env.rename = func(string, string) error { return errors.New("rename refused") }
					}
					return false, errors.New("late failure")
				}},
			})
			if err == nil || !strings.Contains(err.Error(), "late failure") {
				t.Fatalf("install error = %v", err)
			}
			restored := tc == "restored"
			if strings.Contains(err.Error(), "rollback incomplete") == restored {
				t.Errorf("rollback result = %v", err)
			}
			if !runnerSawSystemctl(runner, "stop", "pipelock") {
				t.Fatalf("replacement was not stopped: %v", runner.calls)
			}
			last := runner.calls[len(runner.calls)-1]
			if restarted := argvFor(last.name, last.args...) == argvFor(testSystemctl, "restart", "pipelock"); restarted != restored {
				t.Errorf("restarted after rollback = %t, want %t: %v", restarted, restored, runner.calls)
			}
			if warned := strings.Contains(out.String(), "left the previous pipelock service stopped"); warned == restored {
				t.Errorf("stopped service warning = %t\n%s", warned, out)
			}
		})
	}
}

// Several undo steps can each ask for a restart. One that succeeds must not
// restart the service when another couldn't restore a file it starts from.
func TestRollbackRestartsOnlyRestoredService(t *testing.T) {
	const stopped, running = "left the previous pipelock service stopped", "did not restart pipelock"
	for _, account := range []struct{ name, uid, warning string }{
		{"other account", "1000", stopped},
		{"proxy account", "988", running},
	} {
		for _, tc := range []struct {
			name    string
			path    func(*installEnv) string
			archive bool // only an older backup can't be put back
			reload  bool
			restart bool
		}{
			{name: "restored", restart: true},
			{name: "unit", path: func(e *installEnv) string { return e.systemUnitPath }},
			{name: "config", path: managedPipelockConfigPath},
			{name: "binary", path: func(e *installEnv) string { return e.pipelockTarget }},
			{name: "unit archive", path: func(e *installEnv) string { return e.systemUnitPath }, archive: true, restart: true},
			{name: "config archive", path: managedPipelockConfigPath, archive: true, restart: true},
			{name: "unit reload", reload: true},
		} {
			t.Run(account.name+"/"+tc.name, func(t *testing.T) {
				env, runner, out := newPreflightInstallEnv(t)
				opts := installOpts{configSource: preflightManifestSource(t, env)}
				seedManagedConfig(t, env)
				mustWriteFile(t, env.pipelockTarget, "earlier binary\n")
				mustWriteFile(t, env.systemUnitPath, "earlier unit\n")
				refused := ""
				if tc.path != nil {
					refused = tc.path(env)
				}
				if tc.archive {
					refused += ".bak"
					mustWriteFile(t, refused, "older\n")
				}
				env.preflightBinaryHash = mustHashFile(t, env, env.pipelockBinary)
				env.previousServiceUID, env.previousProxyUID = account.uid, "988"
				runner.on(argvFor(testSystemctl, "show", "--property=ActiveState", "--value", "pipelock"), "active\n", 0, nil)
				runner.on(argvFor(testSystemctl, "is-enabled", "pipelock"), "enabled\n", 0, nil)
				applied := 0
				err := runInstallSteps(t.Context(), env, []step{
					stepStagePipelockConfig(opts),
					stepPromotePipelockConfig(opts),
					stepInstallPipelockBinary(),
					stepWriteSystemUnit(installOpts{}),
					stepEnableSystemUnit(),
					{name: "late", apply: func(context.Context, *installEnv) (bool, error) {
						applied = len(runner.calls)
						rename := env.rename
						env.rename = func(from, to string) error {
							if to == refused {
								return errors.New("rename refused")
							}
							return rename(from, to)
						}
						if tc.reload {
							runner.on(argvFor(testSystemctl, "daemon-reload"), "reload failed", 1, nil)
						}
						return false, errors.New("late failure")
					}},
				})
				if err == nil || !strings.Contains(err.Error(), "late failure") ||
					strings.Contains(err.Error(), "rollback incomplete") == (tc.name == "restored") {
					t.Fatalf("install error = %v", err)
				}
				restarted := slices.ContainsFunc(runner.calls[applied:], func(c fakeCall) bool {
					return argvFor(c.name, c.args...) == argvFor(testSystemctl, "restart", "pipelock")
				})
				if restarted != tc.restart {
					t.Errorf("restarted = %t, want %t: %v", restarted, tc.restart, runner.calls[applied:])
				}
				for _, warning := range []string{stopped, running} {
					want := !tc.restart && warning == account.warning
					if got := strings.Contains(out.String(), warning); got != want {
						t.Errorf("warning %q = %t, want %t\n%s", warning, got, want, out)
					}
				}
				if strings.Contains(out.String(), "accepted the restart request") != tc.restart {
					t.Errorf("restart message doesn't match the result\n%s", out)
				}
			})
		}
	}
}

func TestInstallServiceConfigOptionsAndOrdering(t *testing.T) {
	env, runner, _ := newPreflightInstallEnv(t)
	seedManagedConfig(t, env)
	var observed []serviceenv.CheckOptions
	env.checkServiceConfig = func(_ context.Context, opts serviceenv.CheckOptions) error {
		observed = append(observed, opts)
		if !opts.AllowMissing {
			if len(runner.calls) == 0 || argvFor(runner.calls[len(runner.calls)-1].name, runner.calls[len(runner.calls)-1].args...) != argvFor("systemctl", "daemon-reload") {
				t.Fatal("prospective check did not immediately follow reload")
			}
		}
		return nil
	}
	if err := preflightPipelockConfig(t.Context(), env, installOpts{}, false); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(env.pipelockTarget, []byte("fake pipelock binary"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := stepEnableSystemUnit().apply(t.Context(), env); err != nil {
		t.Fatal(err)
	}
	if len(observed) != 2 {
		t.Fatal("both validation phases did not run")
	}
	early, prospective := observed[0], observed[1]
	if early.ExpectedUser != "" || prospective.ExpectedUser != env.proxyUserName || prospective.OnLoadedUID != nil {
		t.Fatal("installation must remember the previous service user and independently require the managed account before starting")
	}
	// Independent contracts: config/containment.go defines the managed marker, and
	// TestRenderSystemUnit_StateHomeIsWritable owns writable state placement.
	wantEnvironment := []string{"PIPELOCK_CONTAINMENT_MANAGED=1", "XDG_STATE_HOME=" + filepath.Join(env.dataDir, "state")}
	wantArgv := []string{env.pipelockTarget, "run", "--config", filepath.Join(env.configDir, "pipelock.yaml"), "--capture-output", filepath.Join(env.dataDir, "captures")}
	if !slices.Equal(early.PlannedEnvironment, wantEnvironment) {
		t.Fatal("planned environment differs from the managed service contract")
	}
	if !slices.Equal(prospective.ExpectedExecStart, wantArgv) {
		t.Fatal("prospective command differs from the managed service contract")
	}
	unit := renderSystemUnit(env)
	for _, assignment := range wantEnvironment {
		if !strings.Contains(unit, "Environment="+assignment+"\n") {
			t.Fatal("planned environment missing from rendered unit")
		}
	}
	if !strings.Contains(unit, "ExecStart="+strings.Join(wantArgv, " ")+"\n") {
		t.Fatal("expected command missing from rendered unit")
	}
	if !early.AllowMissing || early.PlannedUser != env.proxyUserName || early.Binary != env.pipelockBinary || !early.RequireBuildCompatibility {
		t.Fatal("incorrect early check options")
	}
	if prospective.AllowMissing || prospective.ExpectedFragmentPath != env.systemUnitPath || prospective.Binary != env.pipelockTarget || prospective.ConfigFile != managedPipelockConfigPath(env) || !prospective.RequireBuildCompatibility {
		t.Fatal("incorrect prospective check options")
	}
}

func TestInstallStagedRelativeCompanionUsesManagedDirectory(t *testing.T) {
	for _, companionPresent := range []bool{true, false} {
		name := "managed companion missing"
		if companionPresent {
			name = "managed companion present"
		}
		t.Run(name, func(t *testing.T) {
			t.Setenv(config.EnvLicenseKey, "")
			env, _, _ := newPreflightInstallEnv(t)
			src := writePreflightConfig(t, "candidate.yaml", "mode: balanced\nforward_proxy:\n  enabled: true\nmetrics_listen: 127.0.0.1:9091\nlicense_file: license.txt\n")
			// A different token beside the source detects accidental use of
			// the operator's source directory instead of the managed directory.
			if err := os.WriteFile(filepath.Join(filepath.Dir(src), "license.txt"), []byte("source-token"), 0o600); err != nil {
				t.Fatal(err)
			}
			if companionPresent {
				if err := os.WriteFile(filepath.Join(env.configDir, "license.txt"), []byte("managed-token"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			opts := installOpts{configSource: src}
			if _, err := stepStagePipelockConfig(opts).apply(t.Context(), env); err != nil {
				t.Fatal(err)
			}
			target, err := pipelockConfigPreflightTargetFor(env, opts, false)
			if err != nil {
				t.Fatal(err)
			}
			if target.checkPath != filepath.Join(env.configDir, "pipelock.yaml.staged") || filepath.Dir(target.checkPath) != filepath.Dir(target.unitPath) {
				t.Fatal("staged candidate does not share the managed configuration directory")
			}
			env.checkServiceConfig = func(_ context.Context, o serviceenv.CheckOptions) error {
				cfg, err := config.Load(o.ConfigFile)
				if err == nil && (cfg.LicenseFile != "license.txt" || cfg.LicenseKey != "managed-token") {
					t.Fatal("staged loader did not resolve the managed relative companion")
				}
				return err
			}
			err = preflightPipelockConfig(t.Context(), env, opts, false)
			if !companionPresent {
				if err == nil {
					t.Fatal("source-only companion passed managed preflight")
				}
				if _, err := os.Stat(target.unitPath); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("failed preflight promoted the candidate")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if _, err := stepPromotePipelockConfig(opts).apply(t.Context(), env); err != nil {
				t.Fatal(err)
			}
			cfg, err := config.Load(target.unitPath)
			if err != nil || cfg.LicenseFile != "license.txt" || cfg.LicenseKey != "managed-token" {
				t.Fatal("promotion changed relative companion resolution")
			}
		})
	}
}

func TestInstallProspectiveRejectionRollsBackWithoutRestartingPriorService(t *testing.T) {
	env, runner, _ := newPreflightInstallEnv(t)
	target := seedManagedConfig(t, env)
	oldConfig, err := os.ReadFile(filepath.Clean(target))
	if err != nil {
		t.Fatal(err)
	}
	oldUnit := []byte("[Service]\nUser=pipelock-proxy\nExecStart=/usr/local/bin/pipelock run\n")
	oldBinary := []byte("previous binary")
	for path, body := range map[string][]byte{env.systemUnitPath: oldUnit, env.pipelockTarget: oldBinary} {
		if err := os.WriteFile(path, body, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// Explicitly establish a previously running service. The failing attempt
	// must never reach any service start/stop/restart/enable operation.
	runner.on(argvFor("systemctl", "show", "--property=ActiveState", "--value", "pipelock"), "active\n", 0, nil)
	runner.on(argvFor("systemctl", "is-enabled", "pipelock"), "enabled\n", 0, nil)
	env.checkServiceConfig = func(_ context.Context, opts serviceenv.CheckOptions) error {
		if !opts.AllowMissing {
			return errors.New("prospective environment rejected")
		}
		return nil
	}
	src := writePreflightConfig(t, "candidate.yaml", "mode: strict\nforward_proxy:\n  enabled: true\nmetrics_listen: 127.0.0.1:9091\n")
	err = runInstall(t.Context(), env, installOpts{configSource: src})
	if err == nil || !strings.Contains(err.Error(), "prospective environment rejected") {
		t.Fatalf("unexpected install outcome: %v", err)
	}
	for path, want := range map[string][]byte{target: oldConfig, env.systemUnitPath: oldUnit, env.pipelockTarget: oldBinary} {
		got, err := os.ReadFile(filepath.Clean(path))
		if err != nil || string(got) != string(want) {
			t.Fatalf("rollback did not restore %s", path)
		}
	}
	for _, call := range runner.calls {
		argv := argvFor(call.name, call.args...)
		for _, action := range []string{"stop", "start", "restart", "enable", "disable"} {
			if argv == argvFor("systemctl", action, "pipelock") || argv == argvFor("systemctl", action, "--now", "pipelock") {
				t.Fatalf("prior service changed: %s", argv)
			}
		}
	}
}

func TestInstallServiceConfigRefusesMissingValidatorAndBinaryChanges(t *testing.T) {
	for _, phase := range []string{"missing early", "missing prospective", "before", "after"} {
		t.Run(phase, func(t *testing.T) {
			env, _, _ := newPreflightInstallEnv(t)
			seedManagedConfig(t, env)
			if err := os.WriteFile(env.pipelockTarget, []byte("fake pipelock binary"), 0o600); err != nil {
				t.Fatal(err)
			}
			env.preflightBinaryHash = mustHashFile(t, env, env.pipelockTarget)
			var called, wantCalled bool
			var want string
			switch phase {
			case "missing early":
				env.checkServiceConfig = nil
				if err := preflightPipelockConfig(t.Context(), env, installOpts{}, false); err == nil || !strings.Contains(err.Error(), "requires service configuration validation") {
					t.Fatalf("missing early validator did not refuse: %v", err)
				}
				return
			case "missing prospective":
				env.checkServiceConfig = nil
				want = "validator is unavailable"
			case "before":
				env.preflightBinaryHash = "different"
				env.checkServiceConfig = func(context.Context, serviceenv.CheckOptions) error {
					called = true
					return nil
				}
				want = "differs from config-preflight binary"
			case "after":
				env.checkServiceConfig = func(context.Context, serviceenv.CheckOptions) error {
					called = true
					return os.WriteFile(env.pipelockTarget, []byte("changed"), 0o600)
				}
				want = "changed during prospective config validation"
				wantCalled = true
			}
			if err := validateProspectivePipelockConfig(t.Context(), env); err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("wrong prospective refusal: got %v, want %q", err, want)
			}
			if called != wantCalled {
				t.Fatalf("prospective validator called=%v, want %v", called, wantCalled)
			}
		})
	}
}

func TestInstallProspectiveRequiresPreflightHash(t *testing.T) {
	env, _, _ := newPreflightInstallEnv(t)
	called := false
	env.checkServiceConfig = func(context.Context, serviceenv.CheckOptions) error {
		called = true
		return nil
	}
	err := validateProspectivePipelockConfig(t.Context(), env)
	if err == nil || !strings.Contains(err.Error(), "preflight binary identity") {
		t.Fatalf("missing preflight identity did not refuse service start: %v", err)
	}
	if called {
		t.Fatal("prospective validator ran without preflight binary identity")
	}
}

func TestInstallServiceConfigResolvesRelativeSelections(t *testing.T) {
	env, _, _ := newPreflightInstallEnv(t)
	src := writePreflightConfig(t, "candidate.yaml", "forward_proxy:\n  enabled: true\n")
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	absBinary := env.pipelockBinary
	env.pipelockBinary, err = filepath.Rel(cwd, absBinary)
	if err != nil {
		t.Fatal(err)
	}
	relSource, err := filepath.Rel(cwd, src)
	if err != nil {
		t.Fatal(err)
	}
	env.checkServiceConfig = func(_ context.Context, opts serviceenv.CheckOptions) error {
		if opts.Binary != absBinary || opts.ConfigFile != src {
			t.Fatal("relative selection did not resolve to absolute validator inputs")
		}
		if opts.PlannedConfigDir != env.configDir || !opts.AllowMissing {
			t.Fatal("preview must resolve companion files in the managed config directory")
		}
		return nil
	}
	if err := preflightPipelockConfig(t.Context(), env, installOpts{configSource: relSource}, true); err != nil {
		t.Fatal(err)
	}
}

// Without --config, install still sets the managed directory's mode before it
// validates. Only a preview may defer when the service can't enter it yet.
func TestInstallPreviewOfExistingConfigUsesManagedDirectory(t *testing.T) {
	env, _, _ := newPreflightInstallEnv(t)
	seedManagedConfig(t, env)
	for _, tc := range []struct {
		name   string
		dryRun bool
		want   string
	}{
		{"preview", true, env.configDir},
		{"install", false, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checks := 0
			env.checkServiceConfig = func(_ context.Context, opts serviceenv.CheckOptions) error {
				checks++
				if opts.PlannedConfigDir != tc.want {
					t.Fatalf("planned config directory = %q, want %q", opts.PlannedConfigDir, tc.want)
				}
				return nil
			}
			if err := preflightPipelockConfig(t.Context(), env, installOpts{}, tc.dryRun); err != nil {
				t.Fatal(err)
			}
			if checks != 1 {
				t.Fatalf("service checks = %d, want 1", checks)
			}
		})
	}
}

func TestInstallPreviewExplainsUnstagedFiles(t *testing.T) {
	env, runner, out := newPreflightInstallEnv(t)
	src := writePreflightConfig(t, "candidate.yaml", "forward_proxy:\n  enabled: true\nlicense_file: license.txt\n")
	refusal := errors.New("service configuration validation failed")
	env.checkServiceConfig = func(context.Context, serviceenv.CheckOptions) error { return refusal }
	err := preflightPipelockConfig(t.Context(), env, installOpts{configSource: src}, true)
	if !errors.Is(err, refusal) || env.preflightBinaryHash != "" {
		t.Fatalf("a preview must preserve the service refusal, got %v", err)
	}
	for _, want := range []string{src, "relative files in " + env.configDir, "does not copy", "license", "older copy"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("preview missing %q in %q", want, out.String())
		}
	}
	assertNoServiceOrNFTMutationAfterPreflightFailure(t, runner)
}

// The validator refuses a leaf symlink, while install hashes and copies
// through one, so the early check must receive the resolved regular file.
func TestInstallServiceConfigResolvesSymlinkedValidator(t *testing.T) {
	env, _, _ := newPreflightInstallEnv(t)
	src := writePreflightConfig(t, "candidate.yaml", "forward_proxy:\n  enabled: true\n")
	resolved, err := filepath.EvalSymlinks(env.pipelockBinary)
	if err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), "pipelock-link")
	if err := os.Symlink(resolved, link); err != nil {
		t.Fatal(err)
	}
	env.pipelockBinary = link
	var got string
	env.checkServiceConfig = func(_ context.Context, opts serviceenv.CheckOptions) error {
		got = opts.Binary
		return nil
	}
	if err := preflightPipelockConfig(t.Context(), env, installOpts{configSource: src}, true); err != nil {
		t.Fatal(err)
	}
	if got != resolved {
		t.Fatalf("validator received %q, want resolved regular file %q", got, resolved)
	}
}

func TestInstallValidatorStartFailureDoesNotBlameConfig(t *testing.T) {
	env, runner, _ := newPreflightInstallEnv(t)
	src := writePreflightConfig(t, "candidate.yaml", "forward_proxy:\n  enabled: true\n")
	startErr := errors.New("cannot run validator under the service identity")
	env.checkServiceConfig = func(context.Context, serviceenv.CheckOptions) error { return startErr }
	err := preflightPipelockConfig(t.Context(), env, installOpts{configSource: src}, true)
	if !errors.Is(err, startErr) || strings.Contains(err.Error(), "fix the config") {
		t.Fatalf("expected the validator startup error without config advice, got %v", err)
	}
	if env.preflightBinaryHash != "" {
		t.Fatal("validator startup failure recorded an assurance hash")
	}
	assertNoServiceOrNFTMutationAfterPreflightFailure(t, runner)
}

func TestInstallDryRunRejectsLinkedConfigDirBeforeDeferral(t *testing.T) {
	env, runner, out := newPreflightInstallEnv(t)
	writePreflightToolsList(t, env)
	src := writePreflightConfig(t, "candidate.yaml", "forward_proxy:\n  enabled: true\n")
	link := filepath.Join(t.TempDir(), "managed")
	if err := os.Symlink(env.configDir, link); err != nil {
		t.Fatal(err)
	}
	env.configDir = link
	env.checkServiceConfig = func(context.Context, serviceenv.CheckOptions) error { return serviceenv.ErrUnavailable }
	err := runInstall(t.Context(), env, installOpts{dryRun: true, configSource: src})
	if err == nil || !strings.Contains(err.Error(), "symlink") || strings.Contains(out.String(), "configuration not validated") {
		t.Fatalf("expected a directory refusal before deferred service validation, got %v, output %s", err, out)
	}
	assertNoServiceOrNFTMutationAfterPreflightFailure(t, runner)
}

func TestInstallConfigDirectoryPreflight(t *testing.T) {
	for _, tc := range []struct {
		name       string
		uid        int
		cause      error
		deferCheck bool
	}{
		{"operator cannot inspect parent", 1000, os.ErrPermission, true},
		{"privileged inspection failed", 0, os.ErrPermission, false},
		{"operator got another error", 1000, os.ErrInvalid, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env, runner, out := newPreflightInstallEnv(t)
			writePreflightToolsList(t, env)
			src := writePreflightConfig(t, "candidate.yaml", "forward_proxy:\n  enabled: true\n")
			env.euid = func() int { return tc.uid }
			env.configDir = filepath.Join(t.TempDir(), "private", "managed")
			lstat := env.lstat
			env.lstat = func(path string) (os.FileInfo, error) {
				if path == filepath.Dir(env.configDir) {
					return nil, tc.cause
				}
				return lstat(path)
			}
			env.checkServiceConfig = func(context.Context, serviceenv.CheckOptions) error { return serviceenv.ErrUnavailable }
			err := runInstall(t.Context(), env, installOpts{dryRun: true, configSource: src})
			plan := strings.Contains(out.String(), "planned steps:")
			if tc.deferCheck {
				if err != nil || !plan || !strings.Contains(out.String(), "[DEFERRED] host preflight: check managed config directory") {
					t.Fatalf("expected explicit deferral and plan, got %v: %s", err, out)
				}
			} else if !errors.Is(err, tc.cause) || plan {
				t.Fatalf("expected refusal without plan, got %v: %s", err, out)
			}
			if _, err := stepPreflight(installOpts{configSource: src}).apply(t.Context(), env); !errors.Is(err, tc.cause) {
				t.Fatalf("real install must refuse an uninspectable parent, got %v", err)
			}
			assertNoServiceOrNFTMutationAfterPreflightFailure(t, runner)
		})
	}
}

func TestInstallRejectsLinkedParentOfExistingConfigDirectory(t *testing.T) {
	env, runner, out := newPreflightInstallEnv(t)
	writePreflightToolsList(t, env)
	src := writePreflightConfig(t, "candidate.yaml", "forward_proxy:\n  enabled: true\n")
	parent := filepath.Join(t.TempDir(), "linked")
	if err := os.Symlink(filepath.Dir(env.configDir), parent); err != nil {
		t.Fatal(err)
	}
	env.configDir = filepath.Join(parent, filepath.Base(env.configDir))
	if info, err := os.Lstat(env.configDir); err != nil || !info.IsDir() {
		t.Fatalf("expected existing config directory: %v", err)
	}
	for _, dryRun := range []bool{true, false} {
		err := runInstall(t.Context(), env, installOpts{dryRun: dryRun, configSource: src})
		if err == nil || !strings.Contains(err.Error(), "symlink parent") || strings.Contains(out.String(), "planned steps:") {
			t.Fatalf("dryRun=%t: expected parent refusal without a plan, got %v: %s", dryRun, err, out)
		}
		if strings.Contains(out.String(), "step 2:") {
			t.Fatal("linked config parent reached account setup")
		}
		assertNoServiceOrNFTMutationAfterPreflightFailure(t, runner)
	}
}

func TestInstallDryRunChecksDataDirectory(t *testing.T) {
	for _, tc := range []struct {
		name    string
		wantErr string
	}{
		{"linked", "symlink"},
		{"dangling", "symlink"},
		{"file", "not a directory"},
		{"existing", ""},
		{"missing", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env, runner, out := newPreflightInstallEnv(t)
			writePreflightToolsList(t, env)
			src := writePreflightConfig(t, "candidate.yaml", "forward_proxy:\n  enabled: true\n")
			env.dataDir = filepath.Join(t.TempDir(), "data")
			var err error
			switch tc.name {
			case "linked":
				err = os.Symlink(t.TempDir(), env.dataDir)
			case "dangling":
				err = os.Symlink(filepath.Join(t.TempDir(), "absent"), env.dataDir)
			case "file":
				err = os.WriteFile(env.dataDir, nil, 0o600)
			case "existing":
				err = os.Mkdir(env.dataDir, 0o750)
			}
			if err != nil {
				t.Fatal(err)
			}
			env.checkServiceConfig = func(context.Context, serviceenv.CheckOptions) error { return serviceenv.ErrUnavailable }
			before, _ := os.Lstat(env.dataDir)
			err = runInstall(t.Context(), env, installOpts{dryRun: true, configSource: src})
			planned := strings.Contains(out.String(), "planned steps:")
			if tc.wantErr == "" {
				if err != nil || !planned {
					t.Fatalf("expected a plan, got %v: %s", err, out)
				}
			} else if err == nil || !strings.Contains(err.Error(), env.dataDir) || !strings.Contains(err.Error(), tc.wantErr) || planned {
				t.Fatalf("expected a directory refusal, got %v: %s", err, out)
			}
			after, statErr := os.Lstat(env.dataDir)
			if before == nil {
				if !errors.Is(statErr, os.ErrNotExist) {
					t.Fatalf("preview created the data directory: %v", statErr)
				}
			} else if statErr != nil || !os.SameFile(before, after) || before.Mode() != after.Mode() {
				t.Fatalf("preview changed the data path: %v", statErr)
			}
			assertNoServiceOrNFTMutationAfterPreflightFailure(t, runner)
		})
	}
}

func TestInstallDryRunDefersUnreadableDataDirectoryOnlyWithoutRoot(t *testing.T) {
	for _, uid := range []int{0, 1000} {
		env, runner, out := newPreflightInstallEnv(t)
		writePreflightToolsList(t, env)
		src := writePreflightConfig(t, "candidate.yaml", "forward_proxy:\n  enabled: true\n")
		env.euid = func() int { return uid }
		lstat := env.lstat
		env.lstat = func(path string) (os.FileInfo, error) {
			if path == env.dataDir {
				return nil, os.ErrPermission
			}
			return lstat(path)
		}
		env.checkServiceConfig = func(context.Context, serviceenv.CheckOptions) error { return serviceenv.ErrUnavailable }
		err := runInstall(t.Context(), env, installOpts{dryRun: true, configSource: src})
		planned := strings.Contains(out.String(), "planned steps:")
		if uid == 0 {
			if !errors.Is(err, os.ErrPermission) || planned {
				t.Fatalf("root should refuse, got %v: %s", err, out)
			}
		} else if err != nil || !planned || !strings.Contains(out.String(), "[DEFERRED] cannot resolve managed data directory") {
			t.Fatalf("expected explicit deferral, got %v: %s", err, out)
		}
		assertNoServiceOrNFTMutationAfterPreflightFailure(t, runner)
	}
}

func TestInstallDryRunDefersUnavailableServiceEnvironment(t *testing.T) {
	env, runner, out := newPreflightInstallEnv(t)
	writePreflightToolsList(t, env)
	src := writePreflightConfig(t, "candidate.yaml", "forward_proxy:\n  enabled: true\n")
	env.checkServiceConfig = func(context.Context, serviceenv.CheckOptions) error { return serviceenv.ErrUnavailable }
	if err := runInstall(t.Context(), env, installOpts{dryRun: true, configSource: src}); err != nil {
		t.Fatalf("plan inspection refused unavailable environment: %v", err)
	}
	if !strings.Contains(out.String(), "[DEFERRED]") || !strings.Contains(out.String(), "not validated") {
		t.Fatal("deferred validation was not disclosed")
	}
	if env.preflightBinaryHash != "" {
		t.Fatal("deferred validation recorded an assurance hash")
	}
	assertNoServiceOrNFTMutationAfterPreflightFailure(t, runner)
}

func TestInstallDryRunUnavailableValidationBoundary(t *testing.T) {
	for _, tc := range []struct {
		name       string
		body       string
		wantRefuse bool
		needsToken bool
	}{
		{name: "malformed YAML", body: "forward_proxy:\n  enabled: true\nbroken: [\n", wantRefuse: true},
		{name: "invalid field type", body: "forward_proxy:\n  enabled: true\nmode: []\n", wantRefuse: true},
		{name: "unknown schema field", body: "forward_proxy:\n  enabled: true\nunknown_option: true\n"},
		{name: "invalid semantic value", body: "forward_proxy:\n  enabled: true\nmode: invalid\n"},
		{name: "service environment dependency", body: "forward_proxy:\n  enabled: true\nkill_switch:\n  api_listen: 127.0.0.1:9090\n", needsToken: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(config.EnvKillSwitchAPIToken, "")
			env, runner, out := newPreflightInstallEnv(t)
			src := writePreflightConfig(t, "candidate.yaml", tc.body)
			if _, err := config.Load(src); err == nil {
				t.Fatal("actual config loader accepted the invalid caller-context fixture")
			}
			if tc.needsToken {
				t.Setenv(config.EnvKillSwitchAPIToken, "service-fixture-token")
				if _, err := config.Load(src); err != nil {
					t.Fatal("environment-dependent fixture did not pass with its required input")
				}
				t.Setenv(config.EnvKillSwitchAPIToken, "")
			}
			checks := 0
			env.checkServiceConfig = func(context.Context, serviceenv.CheckOptions) error {
				checks++
				return serviceenv.ErrUnavailable
			}
			err := preflightPipelockConfig(t.Context(), env, installOpts{configSource: src}, true)
			if (err != nil) != tc.wantRefuse || checks != 1 {
				t.Fatal("dry-run did not preserve the parse-refusal/service-validation boundary")
			}
			if !strings.Contains(out.String(), "[DEFERRED]") || !strings.Contains(out.String(), "configuration not validated") || env.preflightBinaryHash != "" {
				t.Fatal("dry-run incorrectly claimed service validation")
			}
			// A caller-context fallback would reject the environment-dependent
			// fixture even though the actual service input makes it valid.
			if len(runner.calls) != 0 {
				t.Fatal("unavailable service validation invoked a caller-context fallback")
			}
			assertNoServiceOrNFTMutationAfterPreflightFailure(t, runner)
		})
	}
}

func TestInstallRetriesValidationOnlyWhileUnitFilesAreStale(t *testing.T) {
	reload := argvFor("systemctl", "daemon-reload")
	other := errors.New("invalid config")
	for _, tc := range []struct {
		name        string
		results     []error
		reloadFails bool
		want        error
		wantChecks  int
	}{
		{name: "current", results: []error{nil}, wantChecks: 1},
		{name: "changed once by something else", results: []error{serviceenv.ErrStaleDefinitions, nil}, wantChecks: 2},
		{name: "never settles", results: []error{serviceenv.ErrStaleDefinitions, serviceenv.ErrStaleDefinitions, serviceenv.ErrStaleDefinitions}, want: serviceenv.ErrStaleDefinitions, wantChecks: 3},
		{name: "real refusal", results: []error{other}, want: other, wantChecks: 1},
		{name: "reload fails", reloadFails: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env, runner, _ := newPreflightInstallEnv(t)
			seedManagedConfig(t, env)
			if tc.reloadFails {
				runner.on(reload, "", 1, nil)
			}
			checks := 0
			env.checkServiceConfig = func(context.Context, serviceenv.CheckOptions) error {
				if last := runner.calls[len(runner.calls)-1]; argvFor(last.name, last.args...) != reload {
					t.Fatal("check did not follow a reload")
				}
				checks++
				return tc.results[checks-1]
			}
			_, err := stepPreflightPipelockConfig(installOpts{}).apply(t.Context(), env)
			if (err != nil) != (tc.want != nil || tc.reloadFails) || tc.want != nil && !errors.Is(err, tc.want) || checks != tc.wantChecks {
				t.Fatalf("err=%v checks=%d, want err=%v checks=%d", err, checks, tc.want, tc.wantChecks)
			}
		})
	}
}

// The check runs as the proxy account, which can't read root's private copies.
func TestInstallGivesMigratedFilesToProxyBeforeValidation(t *testing.T) {
	env, _, _ := newPreflightInstallEnv(t)
	home := t.TempDir()
	origLookup := env.lookupUser
	env.lookupUser = func(name string) (*user.User, error) {
		if name == containInstallOperatorUser {
			return &user.User{Uid: "1000", Gid: "1000", Username: name, HomeDir: home}, nil
		}
		return origLookup(name)
	}
	mustWriteFile(t, filepath.Join(home, ".pipelock", "ca.pem"), "CA\n")
	mustWriteFile(t, filepath.Join(home, ".pipelock", "ca-key.pem"), "KEY\n")
	src := filepath.Join(home, "pipelock.yaml")
	mustWriteFile(t, src, "forward_proxy:\n  enabled: true\ntls_interception:\n  enabled: true\n")
	proxyUID, proxyGID, err := uidGidFor(env, env.proxyUserName)
	if err != nil {
		t.Fatal(err)
	}
	owner := map[string]int{}
	env.lchown = func(path string, uid, gid int) error {
		if gid != proxyGID {
			t.Errorf("%s group = %d, want proxy group %d", path, gid, proxyGID)
		}
		owner[path] = uid
		return nil
	}
	opts := installOpts{configSource: src}
	if _, err := stepStagePipelockConfig(opts).apply(t.Context(), env); err != nil {
		t.Fatal(err)
	}
	tlsDir := filepath.Join(env.configDir, "tls")
	for path, want := range map[string]int{tlsDir: -1, filepath.Join(tlsDir, "ca.pem"): proxyUID, filepath.Join(tlsDir, "ca-key.pem"): proxyUID} {
		if uid, ok := owner[path]; !ok || uid != want {
			t.Errorf("%s owner change = %d (called=%v), want %d", path, uid, ok, want)
		}
	}

	workingLookup, noProxy := env.lookupUser, errors.New("proxy lookup failed")
	for _, tc := range []struct {
		name string
		fail func()
		want string
	}{
		{"ownership change", func() { env.lchown = func(string, int, int) error { return errors.New("chown failed") } }, "chown failed"},
		{"proxy account lookup", func() {
			env.lookupUser = func(name string) (*user.User, error) {
				if name == env.proxyUserName {
					return nil, noProxy
				}
				return workingLookup(name)
			}
		}, "proxy lookup failed"},
	} {
		if err := os.RemoveAll(env.configDir); err != nil {
			t.Fatal(err)
		}
		tc.fail()
		if _, err := stepStagePipelockConfig(opts).apply(t.Context(), env); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("%s: err = %v, want %q", tc.name, err, tc.want)
		}
		for _, path := range []string{tlsDir, managedPipelockConfigPath(env)} {
			if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("%s: failed staging left %s behind: %v", tc.name, path, err)
			}
		}
	}
}

func TestInterruptedRuntimeInstallRestartsOnUnchangedRerun(t *testing.T) {
	for _, input := range []string{"binary", "unit", "config", "CA", "other migrated file"} {
		for _, sameConfig := range []bool{true, false} {
			name := input + "/without-config"
			if sameConfig {
				name = input + "/with-config"
			}
			t.Run(name, func(t *testing.T) {
				env, runner, _ := newFakeEnv(t)
				seedManagedConfig(t, env)
				seedProspectiveServiceBinary(t, env)
				home := t.TempDir()
				lookup := env.lookupUser
				env.lookupUser = func(name string) (*user.User, error) {
					if name == containInstallOperatorUser {
						return &user.User{Uid: "1000", Gid: "1000", Username: name, HomeDir: home}, nil
					}
					return lookup(name)
				}
				configBody := "mode: balanced\nforward_proxy:\n  enabled: true\nmetrics_listen: 127.0.0.1:9091\n"
				configPath := filepath.Join(home, "pipelock.yaml")
				opts := installOpts{configSource: configPath}
				var change step
				switch input {
				case "binary":
					mustWriteFile(t, env.pipelockTarget, "old binary")
					change = stepInstallPipelockBinary()
				case "unit":
					mustWriteFile(t, env.systemUnitPath, "old unit")
					change = stepWriteSystemUnit(installOpts{})
				case "config":
					configBody += "tls_interception:\n  enabled: false\n"
					change = stepPromotePipelockConfig(opts)
				case "CA":
					configBody += "tls_interception:\n  enabled: true\n"
					mustWriteFile(t, filepath.Join(home, ".pipelock", "ca.pem"), "new CA")
					mustWriteFile(t, filepath.Join(home, ".pipelock", "ca-key.pem"), "new key")
					change = stepStagePipelockConfig(opts)
				default:
					configBody += "license_file: token.txt\n"
					mustWriteFile(t, filepath.Join(home, "token.txt"), "new token")
					change = stepStagePipelockConfig(opts)
				}
				mustWriteFile(t, configPath, configBody)
				if input == "config" {
					if _, err := stepStagePipelockConfig(opts).apply(t.Context(), env); err != nil {
						t.Fatal(err)
					}
				}
				if applied, err := change.apply(t.Context(), env); !applied || err != nil {
					t.Fatalf("apply %s: %v, %v", input, applied, err)
				}
				if input == "CA" || input == "other migrated file" {
					if _, err := stepPromotePipelockConfig(opts).apply(t.Context(), env); err != nil {
						t.Fatal(err)
					}
				}

				// The attempt is interrupted before it reaches service activation.
				// A newly invoked installer sees only the same files on disk.
				env.serviceBinaryChanged, env.serviceConfigChanged = false, false
				env.serviceFilesChanged, env.serviceUnitChanged = false, false
				if !sameConfig {
					opts.configSource = ""
				}
				if _, err := stepStagePipelockConfig(opts).apply(t.Context(), env); err != nil {
					t.Fatal(err)
				}
				if _, err := stepPromotePipelockConfig(opts).apply(t.Context(), env); err != nil {
					t.Fatal(err)
				}
				if env.serviceBinaryChanged || env.serviceConfigChanged || env.serviceFilesChanged || env.serviceUnitChanged {
					t.Fatal("the rerun should have found identical startup inputs")
				}
				runner.on(argvFor(testSystemctl, "show", "--property=ActiveState", "--value", "pipelock"), "active\n", 0, nil)
				runner.on(argvFor(testSystemctl, "is-enabled", "pipelock"), "enabled\n", 0, nil)
				if _, err := stepEnableSystemUnit().apply(t.Context(), env); err != nil {
					t.Fatal(err)
				}
				if !runnerSawSystemctl(runner, "restart", "pipelock") {
					t.Fatal("the rerun did not restart the proxy")
				}
			})
		}
	}
}

func TestPendingProxyInstallSurvivesFailedRestart(t *testing.T) {
	env, runner, out := newFakeEnv(t)
	seedProspectiveServiceBinary(t, env)
	path := pendingServiceInstallPath(env)
	mustWriteFile(t, path, pendingServiceInstallRecord)
	runner.on(argvFor(testSystemctl, "show", "--property=ActiveState", "--value", "pipelock"), "active\n", 0, nil)
	runner.on(argvFor(testSystemctl, "is-enabled", "pipelock"), "enabled\n", 0, nil)
	restart := argvFor(testSystemctl, "restart", "pipelock")
	const restartFailure = "generated restart failure"
	runner.on(restart, restartFailure, 1, nil)
	run := func() error {
		_, err := runSteps(t.Context(), env, out, []step{stepEnableSystemUnit(), stepWaitPipelockReady()})
		return err
	}
	if err := run(); err == nil || !strings.Contains(err.Error(), restartFailure) {
		t.Fatalf("failed restart returned %v", err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("failed rerun lost its pending record: %v", err)
	}
	runner.on(restart, "", 0, nil)
	if err := run(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("ready proxy left a pending restart: %v", err)
	}
	runner.calls = nil
	if err := run(); err != nil || runnerSawSystemctl(runner, "restart", "pipelock") {
		t.Fatalf("healthy unchanged rerun: %v, calls %v", err, runner.calls)
	}
}

func TestPendingProxyInstallCreateAndRemoveFailures(t *testing.T) {
	t.Run("create failure leaves target and backup unchanged", func(t *testing.T) {
		env, _, _ := newFakeEnv(t)
		target := env.systemUnitPath
		backup := target + ".bak"
		const origTarget = "[Service]\nExecStart=/usr/local/bin/pipelock old\n"
		const origBackup = "[Service]\nExecStart=/usr/local/bin/pipelock older\n"
		mustWriteFile(t, target, origTarget)
		mustWriteFile(t, backup, origBackup)

		pendingPath := pendingServiceInstallPath(env)
		baseWrite := env.writeFile
		env.writeFile = func(path string, data []byte, mode os.FileMode) error {
			if path == pendingPath {
				return os.ErrPermission
			}
			return baseWrite(path, data, mode)
		}

		changed, err := writeServiceInstallInput(env, target, []byte("[Service]\nExecStart=/usr/local/bin/pipelock new\n"), modeUnitFile)
		if !errors.Is(err, os.ErrPermission) || changed {
			t.Fatalf("writeServiceInstallInput() = (%v, %v), want (false, ErrPermission)", changed, err)
		}
		if got, err := os.ReadFile(filepath.Clean(target)); err != nil || string(got) != origTarget {
			t.Fatalf("target changed after pending-record write failure: %q, %v", got, err)
		}
		if got, err := os.ReadFile(filepath.Clean(backup)); err != nil || string(got) != origBackup {
			t.Fatalf("backup changed after pending-record write failure: %q, %v", got, err)
		}
		if _, err := os.Stat(pendingPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("pending record should not exist after write failure: %v", err)
		}
	})

	t.Run("remove failure keeps pending record for retry", func(t *testing.T) {
		env, _, _ := newFakeEnv(t)
		pendingPath := pendingServiceInstallPath(env)
		mustWriteFile(t, pendingPath, pendingServiceInstallRecord)

		baseRemove := env.removeFile
		env.removeFile = func(path string) error {
			if path == pendingPath {
				return os.ErrPermission
			}
			return baseRemove(path)
		}

		if err := clearPendingServiceInstall(env); !errors.Is(err, os.ErrPermission) {
			t.Fatalf("clearPendingServiceInstall() = %v, want ErrPermission", err)
		}
		pending, err := pendingServiceInstall(env)
		if err != nil || !pending {
			t.Fatalf("pending record unavailable for retry after remove failure: pending=%v err=%v", pending, err)
		}

		env.removeFile = baseRemove
		if err := clearPendingServiceInstall(env); err != nil {
			t.Fatalf("retry clearPendingServiceInstall() = %v", err)
		}
		if _, err := os.Stat(pendingPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("retry left pending record behind: %v", err)
		}
	})
}

func TestPendingProxyInstallRequiresResolvedServiceState(t *testing.T) {
	for _, tc := range []struct {
		state string
		code  int
		err   error
	}{
		{state: "reloading"},
		{state: "activating"},
		{state: "unknown"},
		{state: "inactive", code: 1, err: os.ErrPermission},
	} {
		t.Run(tc.state, func(t *testing.T) {
			env, runner, out := newFakeEnv(t)
			seedProspectiveServiceBinary(t, env)
			path := pendingServiceInstallPath(env)
			mustWriteFile(t, path, pendingServiceInstallRecord)
			runner.on(argvFor(testSystemctl, "show", "--property=ActiveState", "--value", "pipelock"), tc.state+"\n", tc.code, tc.err)
			runner.on(argvFor(testSystemctl, "is-enabled", "pipelock"), "enabled\n", 0, nil)
			_, err := runSteps(t.Context(), env, out, []step{stepEnableSystemUnit(), stepWaitPipelockReady()})
			if tc.state == "reloading" {
				if err != nil || !runnerSawSystemctl(runner, "restart", "pipelock") {
					t.Fatalf("pending install did not restart a reloading proxy: %v", err)
				}
				return
			}
			if err == nil || runnerSawSystemctl(runner, "enable", "--now", "pipelock") {
				t.Fatalf("install accepted unresolved proxy state %q: %v", tc.state, err)
			}
			if _, err := os.Stat(path); err != nil {
				t.Fatalf("unresolved state cleared pending install: %v", err)
			}
		})
	}
}

func TestPendingProxyInstallPreservesForeignEntry(t *testing.T) {
	env, runner, _ := newFakeEnv(t)
	seedProspectiveServiceBinary(t, env)
	const operatorData = "operator-owned contents"
	path := pendingServiceInstallPath(env)
	mustWriteFile(t, path, operatorData)
	if _, err := stepEnableSystemUnit().apply(t.Context(), env); err == nil {
		t.Fatal("service activation accepted an unrecognized record")
	}
	if runnerSawSystemctl(runner, "enable", "pipelock") || runnerSawSystemctl(runner, "restart", "pipelock") {
		t.Fatal("service mutated despite an unrecognized record")
	}
	if err := clearPendingServiceInstall(env); err == nil {
		t.Fatal("record cleanup accepted an unrecognized record")
	}
	if got, err := env.readFile(path); err != nil || string(got) != operatorData {
		t.Fatalf("operator file changed: %q, %v", got, err)
	}
}

// The CA is copied to a fixed path, so the config doesn't change with it. The
// running proxy would keep serving the old one.
func TestReplacingOnlyTheCAIsARuntimeChange(t *testing.T) {
	env, runner, _ := newPreflightInstallEnv(t)
	home := t.TempDir()
	origLookup := env.lookupUser
	env.lookupUser = func(name string) (*user.User, error) {
		if name == containInstallOperatorUser {
			return &user.User{Uid: "1000", Gid: "1000", Username: name, HomeDir: home}, nil
		}
		return origLookup(name)
	}
	env.lchown = func(string, int, int) error { return nil }
	ca := filepath.Join(home, ".pipelock", "ca.pem")
	mustWriteFile(t, ca, "CA\n")
	mustWriteFile(t, filepath.Join(home, ".pipelock", "ca-key.pem"), "KEY\n")
	src := filepath.Join(home, "pipelock.yaml")
	mustWriteFile(t, src, "forward_proxy:\n  enabled: true\ntls_interception:\n  enabled: true\n")
	stage := func(wantFiles, wantConfig bool) step {
		t.Helper()
		env.serviceFilesChanged, env.serviceConfigChanged = false, false
		staging := stepStagePipelockConfig(installOpts{configSource: src})
		if _, err := staging.apply(t.Context(), env); err != nil {
			t.Fatal(err)
		}
		if _, err := stepPromotePipelockConfig(installOpts{configSource: src}).apply(t.Context(), env); err != nil {
			t.Fatal(err)
		}
		if env.serviceFilesChanged != wantFiles || env.serviceConfigChanged != wantConfig {
			t.Fatalf("files changed = %v, config changed = %v; want %v, %v", env.serviceFilesChanged, env.serviceConfigChanged, wantFiles, wantConfig)
		}
		return staging
	}
	stage(true, true)
	stage(false, false)
	mustWriteFile(t, ca, "NEW CA\n")
	replaced := stage(true, false)

	// A later failure puts the old CA back, and the proxy must load that again.
	env.installServiceStateKnown, env.installServiceWasActive = true, true
	if err := replaced.undo(t.Context(), env); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(filepath.Join(env.configDir, "tls", "ca.pem")); err != nil || string(got) != "CA\n" {
		t.Fatalf("restored CA = %q, %v", got, err)
	}
	if !env.serviceRestartPending && !runnerSaw(runner, "systemctl restart pipelock") {
		t.Fatal("the proxy keeps running with the CA that was rolled back")
	}

	// The staged candidate is not used by the service. Failure to remove it
	// must still be reported, but cannot prevent a restart with restored files.
	replaced = stage(true, false)
	remove := env.removeFile
	env.removeFile = func(path string) error {
		if path == stagedPipelockConfigPath(env) {
			return os.ErrPermission
		}
		return remove(path)
	}
	env.deferServiceRestart = true
	env.serviceRestartPending = false
	if err := replaced.undo(t.Context(), env); !errors.Is(err, os.ErrPermission) || !env.serviceRestartPending {
		t.Fatalf("undo = %v, restart pending = %t; want removal error and a restart", err, env.serviceRestartPending)
	}

	env.removeFile = remove
	replaced = stage(true, false)
	rename := env.rename
	env.rename = func(from, to string) error {
		if to == filepath.Join(env.configDir, "tls", "ca.pem") {
			return os.ErrPermission
		}
		return rename(from, to)
	}
	env.serviceRestartPending = true // An earlier config or binary restore requested it.
	if err := replaced.undo(t.Context(), env); !errors.Is(err, os.ErrPermission) || env.serviceRestartPending {
		t.Fatalf("undo = %v, restart pending = %t; want restore error without restarting", err, env.serviceRestartPending)
	}

	// The CA itself is back, only an older backup is not. The proxy still has
	// to load it.
	env.rename = rename
	if err := replaced.undo(t.Context(), env); err != nil {
		t.Fatal(err)
	}
	mustWriteFile(t, filepath.Join(env.configDir, "tls", "ca.pem.bak"), "OLDER CA\n")
	mustWriteFile(t, ca, "NEWEST CA\n")
	replaced = stage(true, false)
	env.rename = func(from, to string) error {
		if strings.Contains(from, ".archived-") {
			return os.ErrPermission
		}
		return rename(from, to)
	}
	env.serviceRestartPending, env.serviceRestoreFailed = false, false // As at the start of a rollback.
	if err := replaced.undo(t.Context(), env); !errors.Is(err, os.ErrPermission) || !env.serviceRestartPending {
		t.Fatalf("undo = %v, restart pending = %t; want archive error and a restart", err, env.serviceRestartPending)
	}
}

// An install killed after copying the CA leaves it owned by root. The next one
// finds the same bytes and must still hand them to the proxy account.
func TestRerunFixesOwnershipOfUnchangedMigratedFiles(t *testing.T) {
	env, _, _ := newPreflightInstallEnv(t)
	home := t.TempDir()
	origLookup := env.lookupUser
	env.lookupUser = func(name string) (*user.User, error) {
		if name == containInstallOperatorUser {
			return &user.User{Uid: "1000", Gid: "1000", Username: name, HomeDir: home}, nil
		}
		return origLookup(name)
	}
	mustWriteFile(t, filepath.Join(home, ".pipelock", "ca.pem"), "CA\n")
	mustWriteFile(t, filepath.Join(home, ".pipelock", "ca-key.pem"), "KEY\n")
	src := filepath.Join(home, "pipelock.yaml")
	mustWriteFile(t, src, "forward_proxy:\n  enabled: true\ntls_interception:\n  enabled: true\n")
	owned := map[string]bool{}
	env.lchown = func(path string, _, _ int) error { owned[path] = true; return nil }
	for _, run := range []string{"first", "rerun"} {
		clear(owned)
		if _, err := stepStagePipelockConfig(installOpts{configSource: src}).apply(t.Context(), env); err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"tls", "tls/ca.pem", "tls/ca-key.pem"} {
			if !owned[filepath.Join(env.configDir, name)] {
				t.Errorf("%s: %s was not given to the proxy account", run, name)
			}
		}
		if env.serviceFilesChanged != (run == "first") {
			t.Errorf("%s: files changed = %v", run, env.serviceFilesChanged)
		}
	}
}

func TestFailedCAKeyMigrationRestoresCertificate(t *testing.T) {
	env, _, _ := newPreflightInstallEnv(t)
	home := t.TempDir()
	originalLookup := env.lookupUser
	env.lookupUser = func(name string) (*user.User, error) {
		if name == containInstallOperatorUser {
			return &user.User{Uid: "1000", Gid: "1000", Username: name, HomeDir: home}, nil
		}
		return originalLookup(name)
	}
	oldCA := filepath.Join(env.configDir, "tls", "ca.pem")
	mustWriteFile(t, oldCA, "old CA\n")
	ca := filepath.Join(home, "ca.pem")
	mustWriteFile(t, ca, "new CA\n")
	key := filepath.Join(home, "missing-key.pem")
	src := writePreflightConfig(t, "candidate.yaml", "tls_interception:\n  enabled: true\n  ca_cert: "+ca+"\n  ca_key: "+key+"\n")
	if _, err := stepStagePipelockConfig(installOpts{configSource: src}).apply(t.Context(), env); err == nil || !strings.Contains(err.Error(), "tls_interception.ca_key") {
		t.Fatalf("expected CA-key migration failure, got %v", err)
	}
	if got, err := os.ReadFile(filepath.Clean(oldCA)); err != nil || string(got) != "old CA\n" {
		t.Fatalf("managed CA after failed migration = %q, %v", got, err)
	}
}

func TestInstallDryRunDefersStaleUnitFilesWithoutReloading(t *testing.T) {
	env, runner, out := newPreflightInstallEnv(t)
	src := writePreflightConfig(t, "candidate.yaml", "forward_proxy:\n  enabled: true\n")
	env.checkServiceConfig = func(context.Context, serviceenv.CheckOptions) error { return serviceenv.ErrStaleDefinitions }
	if err := preflightPipelockConfig(t.Context(), env, installOpts{configSource: src}, true); err != nil {
		t.Fatalf("dry run refused what the install repairs: %v", err)
	}
	if !strings.Contains(out.String(), "[DEFERRED]") || !strings.Contains(out.String(), "configuration not validated") {
		t.Fatalf("dry run did not say validation was deferred: %q", out.String())
	}
	if len(runner.calls) != 0 {
		t.Fatalf("dry run changed host state: %v", runner.calls)
	}
}

func TestInstallUnavailableEnvironmentStillRefusesRealMutation(t *testing.T) {
	env, runner, _ := newPreflightInstallEnv(t)
	seedManagedConfig(t, env)
	env.checkServiceConfig = func(context.Context, serviceenv.CheckOptions) error { return serviceenv.ErrUnavailable }
	if err := preflightPipelockConfig(t.Context(), env, installOpts{}, false); !errors.Is(err, serviceenv.ErrUnavailable) {
		t.Fatalf("real preflight accepted unavailable environment: %v", err)
	}
	if env.preflightBinaryHash != "" {
		t.Fatal("unavailable environment recorded assurance hash")
	}
	assertNoServiceOrNFTMutationAfterPreflightFailure(t, runner)
}

func TestInstallFreshIdentityExistsBeforeServiceValidation(t *testing.T) {
	env, runner, _ := newPreflightInstallEnv(t)
	src := writePreflightConfig(t, "candidate.yaml", "forward_proxy:\n  enabled: true\n")
	created := false
	lookup := env.lookupUser
	env.lookupUser = func(name string) (*user.User, error) {
		if name == env.proxyUserName && !created {
			return nil, user.UnknownUserError(name)
		}
		return lookup(name)
	}
	run := env.runCmd
	env.runCmd = func(ctx context.Context, name string, args ...string) (string, int, error) {
		if name == "useradd" && slices.Contains(args, env.proxyUserName) {
			created = true
		}
		return run(ctx, name, args...)
	}
	checks := 0
	env.checkServiceConfig = func(context.Context, serviceenv.CheckOptions) error {
		if !created {
			t.Fatal("service validation preceded planned identity creation")
		}
		checks++
		return errors.New("stop before config promotion")
	}
	if err := runInstall(t.Context(), env, installOpts{configSource: src}); err == nil || checks != 1 || !created {
		t.Fatal("fresh identity sequence did not reach service validation")
	}
	for _, call := range runner.calls {
		for _, action := range []string{"start", "restart", "enable"} {
			if call.name == "systemctl" && len(call.args) > 0 && call.args[0] == action {
				t.Fatal("service activated before validation")
			}
		}
	}
}

func TestInstallNativeCredentialRefusalPreservesServiceInputs(t *testing.T) {
	for _, phase := range []string{"early", "prospective"} {
		t.Run(phase, func(t *testing.T) {
			env, runner, _ := newPreflightInstallEnv(t)
			target := seedManagedConfig(t, env)
			preserved := map[string][]byte{}
			body, err := os.ReadFile(filepath.Clean(target))
			if err != nil {
				t.Fatal(err)
			}
			preserved[target] = body
			credential := filepath.Join(env.configDir, "admin-token.encrypted")
			dropin := filepath.Join(env.configDir, "credentials.conf")
			for path, body := range map[string][]byte{
				credential:         []byte("opaque-encrypted-fixture"),
				dropin:             []byte("[Service]\nLoadCredentialEncrypted=admin-token:" + credential + "\nExecStartPre=/bin/false\n"),
				env.systemUnitPath: []byte("[Service]\nUser=pipelock-proxy\nExecStart=/usr/local/bin/pipelock run\n"),
				env.pipelockTarget: []byte("prior-binary"),
			} {
				if err := os.WriteFile(path, body, 0o600); err != nil {
					t.Fatal(err)
				}
				preserved[path] = body
			}
			runner.on(argvFor("systemctl", "show", "--property=ActiveState", "--value", "pipelock"), "active\n", 0, nil)
			runner.on(argvFor("systemctl", "is-enabled", "pipelock"), "enabled\n", 0, nil)
			env.checkServiceConfig = func(_ context.Context, opts serviceenv.CheckOptions) error {
				if phase == "early" || !opts.AllowMissing {
					return errors.New("service configuration validation does not support ExecStartPre; migrate to kill_switch.api_token_file")
				}
				return nil
			}
			src := writePreflightConfig(t, "candidate.yaml", "mode: balanced\nforward_proxy:\n  enabled: true\nkill_switch:\n  api_token_file: $CREDENTIALS_DIRECTORY/admin-token\n")
			if err := runInstall(t.Context(), env, installOpts{configSource: src}); err == nil || !strings.Contains(err.Error(), "api_token_file") {
				t.Fatalf("credential refusal lost: %v", err)
			}
			if phase == "early" {
				assertNoServiceOrNFTMutationAfterPreflightFailure(t, runner)
			}
			for path, want := range preserved {
				got, err := os.ReadFile(filepath.Clean(path))
				if err != nil || string(got) != string(want) {
					t.Fatalf("credential refusal changed %s", path)
				}
			}
			for _, call := range runner.calls {
				for _, action := range []string{"start", "stop", "restart"} {
					if argvFor(call.name, call.args...) == argvFor("systemctl", action, "pipelock") {
						t.Fatal("rejected native credential changed the active service")
					}
				}
			}
		})
	}
}
