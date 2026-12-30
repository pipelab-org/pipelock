// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package contain

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/user"
	"strings"
	"testing"
)

const (
	testSystemIdentityQuery = "systemctl show --all --property=Id,LoadState,NeedDaemonReload,ActiveState,User,MainPID pipelock.service"
	testSystemMissing       = "Id=pipelock.service\nLoadState=not-found\nNeedDaemonReload=no\nActiveState=inactive\nMainPID=0\n"
)

func testSystemIdentity(account string, running bool) string {
	state, pid := "inactive", "0"
	if running {
		state, pid = "active", "456"
	}
	return fmt.Sprintf("Id=pipelock.service\nLoadState=loaded\nNeedDaemonReload=no\nActiveState=%s\nUser=%s\nMainPID=%s\n", state, account, pid)
}

func serviceAccountFixture(t *testing.T, account, servingUID string) (*installEnv, *fakeRunner, *strings.Builder) {
	t.Helper()
	env, runner, out := newPreflightInstallEnv(t)
	seedManagedConfig(t, env)
	runner.on(testSystemIdentityQuery, testSystemIdentity(account, servingUID != ""), 0, nil)
	lookup := env.lookupUser
	env.lookupUser = func(name string) (*user.User, error) {
		switch name {
		case "previous":
			return &user.User{Uid: "982", Username: name}, nil
		case "managed-alias":
			return &user.User{Uid: "988", Username: name}, nil
		}
		return lookup(name)
	}
	read := env.readFile
	env.readFile = func(p string) ([]byte, error) {
		if p == "/proc/456/status" {
			return []byte("Uid:\t999\t" + servingUID + "\t999\t999\n"), nil
		}
		if strings.HasPrefix(p, "/proc/") {
			return nil, os.ErrNotExist
		}
		return read(p)
	}
	return env, runner, out
}

func TestInstallSystemAccountPrecondition(t *testing.T) {
	for _, tc := range []struct{ name, account, serving, expected string }{
		{"stopped", "previous", "", "previous"},
		{"running", "previous", "982", "previous"},
		{"loaded for next start", "pipelock-proxy", "982", "982"},
		{"old unit and managed process", "previous", "988", "previous"},
		{"implicit root", "", "", "root"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env, runner, out := serviceAccountFixture(t, tc.account, tc.serving)
			want := "--replace-proxy-user " + tc.expected
			if err := runInstall(t.Context(), env, installOpts{dryRun: true}); err != nil || !strings.Contains(out.String(), want) || !strings.Contains(out.String(), "planned steps") {
				t.Fatalf("preview should show %q and remain available, err=%v\n%s", want, err, out.String())
			}
			if err := runInstall(t.Context(), env, installOpts{}); err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("expected precondition %q, got %v", want, err)
			}
			assertNoServiceOrNFTMutationAfterPreflightFailure(t, runner)
			for _, call := range runner.calls {
				if call.name == "useradd" || containsArg(call.args, "daemon-reload") {
					t.Fatalf("changed host before permission: %v", call)
				}
			}
			if _, err := os.Stat(env.integrityPin); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("unexpected binary pin, err=%v", err)
			}
		})
	}
}

func TestCheckSystemProxyChange(t *testing.T) {
	for _, tc := range []struct {
		name, configured, serving string
		allowed                   []string
		refuse, restart           bool
	}{
		{name: "managed", configured: "pipelock-proxy", serving: "988"},
		{name: "alias", configured: "managed-alias", serving: "988"},
		{name: "unknown but named", configured: "retired", allowed: []string{"retired"}, restart: true},
		{name: "unresolved numeric alias", configured: "retired", allowed: []string{"987"}, refuse: true},
		{name: "nonstandard name", configured: "legacy.proxy", refuse: true},
		{name: "missing consent value", configured: "previous", allowed: []string{""}, refuse: true},
		{name: "numeric", configured: "988"},
		{name: "previous by UID", configured: "previous", allowed: []string{"982"}, restart: true},
		{name: "running by name", configured: "pipelock-proxy", serving: "982", allowed: []string{"previous"}, restart: true},
		{name: "wrong named account", configured: "previous", allowed: []string{"root"}, refuse: true},
		{name: "wrong numeric account", configured: "previous", allowed: []string{"98"}, refuse: true},
		{name: "uncovered process", configured: "previous", serving: "987", allowed: []string{"previous"}, refuse: true},
		{name: "uncovered unit", configured: "previous", serving: "987", allowed: []string{"987"}, refuse: true},
		{name: "both covered", configured: "previous", serving: "987", allowed: []string{"previous", "987"}, restart: true},
		{name: "same old account", configured: "previous", serving: "982", allowed: []string{"previous"}, restart: true},
		{name: "root", configured: "", serving: "0", allowed: []string{"root"}, restart: true},
		{name: "user service choices give no system permission", configured: "previous", refuse: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env, _, _ := serviceAccountFixture(t, tc.configured, tc.serving)
			err := checkSystemProxyChange(t.Context(), env, installOpts{replaceProxyUsers: tc.allowed}, true)
			if (err != nil) != tc.refuse || env.serviceIdentityChanged != tc.restart {
				t.Fatalf("error=%v, restart=%v", err, env.serviceIdentityChanged)
			}
		})
	}
}

func TestInstallSystemIdentityUnavailable(t *testing.T) {
	active := testSystemIdentity("previous", true)
	for _, tc := range []struct {
		name, reply string
		code        int
		err         error
	}{
		{name: "manager unavailable", err: os.ErrNotExist},
		{name: "not an absence", reply: "no manager", code: 4},
		{name: "command failed", reply: active, code: 1},
		{name: "cannot load", reply: strings.Replace(active, "loaded", "error", 1)},
		{name: "stale after reload", reply: strings.Replace(active, "Reload=no", "Reload=yes", 1)},
		{name: "unknown reload state", reply: strings.Replace(testSystemMissing, "Reload=no", "Reload=unknown", 1)},
		{name: "service alias", reply: strings.Replace(active, "pipelock.service", "other.service", 1)},
		{name: "missing User", reply: strings.Replace(active, "User=previous", "", 1)},
		{name: "starting", reply: strings.Replace(active, "=active", "=activating", 1)},
		{name: "no PID", reply: strings.Replace(active, "456", "0", 1)},
		{name: "process vanished", reply: strings.Replace(active, "456", "1234", 1)},
		{name: "no effective UID", reply: active},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env, runner, out := serviceAccountFixture(t, "previous", "malformed")
			runner.on(testSystemIdentityQuery, tc.reply, tc.code, tc.err)
			opts := installOpts{dryRun: true, replaceProxyUsers: []string{"previous"}}
			if err := checkSystemProxyChange(t.Context(), env, opts, true); err != nil || !strings.Contains(out.String(), "[DEFERRED]") {
				t.Fatalf("preview err=%v, output %q", err, out.String())
			}
			opts.dryRun = false
			if err := checkSystemProxyChange(t.Context(), env, opts, true); err == nil {
				t.Fatal("accepted unknown system service identity")
			}
		})
	}
}

func TestSystemProxyAccountRecheckedBeforeWrite(t *testing.T) {
	env, runner, _ := serviceAccountFixture(t, "previous", "")
	opts := installOpts{replaceProxyUsers: []string{"previous"}}
	if err := checkSystemProxyChange(t.Context(), env, opts, true); err != nil {
		t.Fatal(err)
	}
	runner.on(testSystemIdentityQuery, testSystemIdentity("root", false), 0, nil)
	if changed, err := stepWriteSystemUnit(opts).apply(t.Context(), env); changed || err == nil || !strings.Contains(err.Error(), "--replace-proxy-user root") {
		t.Fatalf("changed=%v, err=%v", changed, err)
	}
	if _, err := os.Stat(env.systemUnitPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unit changed before permission: %v", err)
	}
}

func TestSystemProxyReloadBeforeWrite(t *testing.T) {
	staleMissing := strings.Replace(testSystemMissing, "Reload=no", "Reload=yes", 1)
	for _, tc := range []struct {
		name, after string
		code        int
		wantError   string
	}{
		{"missing after reload", staleMissing, 4, ""},
		{"loaded on reload", testSystemIdentity("previous", false), 0, "--replace-proxy-user previous"},
		{"still stale", strings.Replace(testSystemIdentity("previous", false), "Reload=no", "Reload=yes", 1), 0, "reload"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env, runner, out := newPreflightInstallEnv(t)
			runner.on(testSystemIdentityQuery, staleMissing, 4, nil)
			if err := checkSystemProxyChange(t.Context(), env, installOpts{dryRun: true}, true); err != nil ||
				!strings.Contains(out.String(), "[DEFERRED]") || runnerSawSystemctl(runner, "daemon-reload") {
				t.Fatalf("preview err=%v, output=%s calls=%v", err, out, runner.calls)
			}
			env.runCmd = func(ctx context.Context, name string, args ...string) (string, int, error) {
				if name == testSystemctl && len(args) == 1 && args[0] == "daemon-reload" {
					runner.on(testSystemIdentityQuery, tc.after, tc.code, nil)
				}
				return runner.run(ctx, name, args...)
			}
			err := checkSystemProxyChange(t.Context(), env, installOpts{}, false)
			if !runnerSawSystemctl(runner, "daemon-reload") || (err != nil) != (tc.wantError != "") ||
				(err != nil && !strings.Contains(err.Error(), tc.wantError)) {
				t.Fatalf("recheck err=%v, calls=%v", err, runner.calls)
			}
		})
	}
}

func TestRollbackPreloadedProxyAccount(t *testing.T) {
	// The manager already has the new unit but the old process is still
	// serving. Only the restart changes the account, not a unit rewrite.
	env, runner, out := serviceAccountFixture(t, "pipelock-proxy", "982")
	seedProspectiveServiceBinary(t, env)
	env.previousServiceUID = "988" // Loaded unit uses the newly created account.
	if err := checkSystemProxyChange(t.Context(), env, installOpts{replaceProxyUsers: []string{"previous"}}, true); err != nil {
		t.Fatal(err)
	}
	runner.on(argvFor(testSystemctl, "show", "--property=ActiveState", "--value", "pipelock"), "active\n", 0, nil)
	runner.on(argvFor(testSystemctl, "is-enabled", "pipelock"), "enabled\n", 0, nil)
	enable := stepEnableSystemUnit()
	if changed, err := enable.apply(t.Context(), env); err != nil || !changed {
		t.Fatalf("enable=%v err=%v", changed, err)
	}
	// Restoring the original binary requests a restart after cleanup.
	binary := step{name: "install-binary", undo: restartRestoredServiceIfNeeded}
	err := rollbackApplied(t.Context(), env, out, []step{stepCreateUser(true), binary, enable})
	var actions []string
	for _, call := range runner.calls {
		if call.name == testSystemctl && len(call.args) == 2 && call.args[1] == "pipelock" && (call.args[0] == "stop" || call.args[0] == "restart") {
			actions = append(actions, call.args[0])
		}
		if call.name == "userdel" {
			actions = append(actions, call.name)
		}
	}
	if strings.Join(actions, " ") != "restart stop userdel" {
		t.Fatalf("unexpected service cleanup %v", actions)
	}
	if err == nil || !strings.Contains(err.Error(), "previous unit requires pipelock-proxy") ||
		!strings.Contains(out.String(), "left the previous pipelock service stopped") {
		t.Fatalf("missing recovery instructions: %v\n%s", err, out)
	}
}
