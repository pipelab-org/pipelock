// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package contain

import (
	"errors"
	"strings"
	"testing"
)

const testPersonalState = "systemctl --user -M operator@.host show --property=ActiveState,MainPID pipelock"

func TestPersonalProxyRunningAndLoginAddresses(t *testing.T) {
	const (
		managed = "127.0.0.1:8888"
		other   = "127.0.0.1:18881"
	)
	for _, tc := range []struct {
		name, saved        string
		live               []string
		enabled            bool
		wantStop, wantTake bool
		unknown            bool
	}{
		{name: "changes at next login", saved: managed, enabled: true, live: []string{other}, wantTake: true},
		{name: "manual service changed for next start", saved: managed, live: []string{other}},
		{name: "still in use now", saved: other, enabled: true, live: []string{managed}, wantStop: true},
		{name: "active without a home unit", live: []string{managed}, wantStop: true},
		{name: "different port without a home unit", live: []string{other}},
		{name: "second listener conflicts", saved: other, live: []string{other, "0.0.0.0:8888"}, wantStop: true},
		{name: "same port different IP", saved: other, live: []string{"127.0.0.2:8888"}},
		{name: "both in use", saved: managed, enabled: true, live: []string{managed}, wantTake: true, wantStop: true},
		{name: "unknown with saved conflict", saved: managed, enabled: true, unknown: true, wantTake: true, wantStop: true},
		{name: "unknown without saved conflict", saved: other, enabled: true, unknown: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env, runner, out := newPreflightInstallEnv(t)
			env.readPersonalProxy = func(string) (personalProxy, error) {
				return personalProxy{enabled: tc.enabled, listen: tc.saved}, nil
			}
			runner.on("systemctl show --property=ActiveState --value user@1000.service", "active\n", 0, nil)
			runner.on(testPersonalState, "MainPID=63\nActiveState=active\n", 0, nil)
			env.personalListeners = func(pid, uid int) []string {
				if pid != 63 || uid != 1000 {
					t.Fatalf("inspecting pid=%d uid=%d", pid, uid)
				}
				return tc.live
			}
			if err := checkPersonalProxyChange(t.Context(), env, installOpts{dryRun: true}, true); err != nil {
				t.Fatal(err)
			}
			msg := out.String()
			if strings.Contains(msg, "--stop-user-proxy") != tc.wantStop ||
				strings.Contains(msg, "--take-user-proxy-address "+managed) != tc.wantTake ||
				strings.Contains(msg, "Could not compare") ||
				strings.Contains(msg, "could not confirm its current address") != tc.unknown ||
				strings.Contains(msg, "is running on "+managed) != (tc.wantStop && !tc.unknown) {
				t.Fatalf("wrong permissions or explanation: %s", msg)
			}
			// Permission to take the address must never consent to a stop.
			changed, err := stepStopUserService(installOpts{takeUserProxyAddress: managed}).apply(t.Context(), env)
			if changed || (err != nil) != tc.wantStop {
				t.Fatalf("changed=%t, err=%v", changed, err)
			}
			assertNoServiceOrNFTMutationAfterPreflightFailure(t, runner)
		})
	}
}

func TestPersonalProxyRechecksRunningService(t *testing.T) {
	env, runner, _ := newPreflightInstallEnv(t)
	const managed = "127.0.0.1:8888"
	env.readPersonalProxy = func(string) (personalProxy, error) {
		return personalProxy{enabled: true, listen: "127.0.0.1:18881"}, nil
	}
	runner.on("systemctl show --property=ActiveState --value user@1000.service", "active\n", 0, nil)
	runner.on(testPersonalState, "ActiveState=active\nMainPID=37\n", 0, nil)
	env.personalListeners = func(pid, _ int) []string {
		if pid == 37 {
			return []string{"127.0.0.1:18881"}
		}
		return []string{managed}
	}
	if err := checkPersonalProxyChange(t.Context(), env, installOpts{}, true); err != nil {
		t.Fatal(err)
	}
	runner.on(testPersonalState, "ActiveState=reloading\nMainPID=38\n", 0, nil)
	changed, err := stepStopUserService(installOpts{}).apply(t.Context(), env)
	if changed || err == nil || !strings.Contains(err.Error(), "--stop-user-proxy") {
		t.Fatalf("missed current conflict: changed=%t err=%v", changed, err)
	}
	assertNoServiceOrNFTMutationAfterPreflightFailure(t, runner)
}

func TestPersonalProxyPermissionScope(t *testing.T) {
	const address = "127.0.0.1:8888"
	for _, tc := range []struct {
		name                   string
		enabled, running, stop bool
		take                   string
		wantStop, wantTake     bool
	}{
		{name: "signed out", enabled: true, wantTake: true},
		{name: "signed out accepts address", enabled: true, take: address},
		{name: "address permission stale", enabled: true, take: "127.0.0.1:18889", wantTake: true},
		{name: "stopping gives no address", enabled: true, stop: true, wantTake: true},
		{name: "manual start", running: true, wantStop: true},
		{name: "manual start and allowed stop", running: true, stop: true},
		{name: "enabled running", enabled: true, running: true, wantStop: true, wantTake: true},
		{name: "address gives no stop", enabled: true, running: true, take: address, wantStop: true},
		{name: "stop gives no address", enabled: true, running: true, stop: true, wantTake: true},
		{name: "explicit both", enabled: true, running: true, stop: true, take: address},
		{name: "disabled and idle"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env, runner, out := newPreflightInstallEnv(t)
			env.readPersonalProxy = func(string) (personalProxy, error) {
				return personalProxy{enabled: tc.enabled, listen: address}, nil
			}
			if tc.running {
				runner.on("systemctl show --property=ActiveState --value user@1000.service", "active\n", 0, nil)
				runner.on(testPersonalState, "ActiveState=active\nMainPID=42\n", 0, nil)
				env.personalListeners = func(int, int) []string { return []string{address} }
			}
			opts := installOpts{stopUserProxy: tc.stop, takeUserProxyAddress: tc.take, replaceProxyUsers: []string{"previous"}, dryRun: true}
			if err := checkPersonalProxyChange(t.Context(), env, opts, true); err != nil {
				t.Fatal(err)
			}
			if (tc.wantStop || tc.wantTake) != strings.Contains(out.String(), "[REQUIRED]") {
				t.Fatalf("preview %s", out.String())
			}
			if tc.wantStop && tc.wantTake && strings.Count(out.String(), "[REQUIRED]") != 2 {
				t.Fatalf("preview should identify both required permissions: %s", out.String())
			}
			assertNoServiceOrNFTMutationAfterPreflightFailure(t, runner)
			opts.dryRun = false
			changed, err := stepStopUserService(opts).apply(t.Context(), env)
			wantChanged := tc.running && tc.stop && !tc.wantTake
			if changed != wantChanged || runnerSawSystemctl(runner, "--user", "-M", "operator@.host", "stop", "pipelock") != wantChanged {
				t.Fatalf("changed=%t, err=%v, calls=%+v", changed, err, runner.calls)
			}
			if tc.wantTake || tc.wantStop {
				if err == nil || strings.Contains(err.Error(), "--stop-user-proxy") != tc.wantStop || strings.Contains(err.Error(), "--take-user-proxy-address "+address) != tc.wantTake {
					t.Fatalf("incorrect permissions: %v", err)
				}
			} else if err != nil {
				t.Fatal(err)
			}
			for _, call := range runner.calls {
				if (!tc.running && containsArg(call.args, "--user")) || containsArg(call.args, "enable") || containsArg(call.args, "disable") {
					t.Fatalf("unexpected user manager action: %v", call)
				}
			}
		})
	}
}

func TestPersonalAddressPreflightAndRecheck(t *testing.T) {
	env, runner, out := newPreflightInstallEnv(t)
	seedManagedConfig(t, env)
	proxy := personalProxy{enabled: true, listen: "127.0.0.1:8888"}
	env.readPersonalProxy = func(string) (personalProxy, error) { return proxy, nil }
	if err := runInstall(t.Context(), env, installOpts{}); err == nil || !strings.Contains(err.Error(), "--take-user-proxy-address 127.0.0.1:8888") {
		t.Fatalf("no refusal before install: %v", err)
	}
	assertNoServiceOrNFTMutationAfterPreflightFailure(t, runner)
	proxy.listen = "127.0.0.1:18889"
	if err := checkPersonalProxyChange(t.Context(), env, installOpts{}, true); err != nil {
		t.Fatal(err)
	}
	proxy.listen = "0.0.0.0:8888"
	if _, err := stepStopUserService(installOpts{}).apply(t.Context(), env); err == nil {
		t.Fatal("missed listener change")
	}
	env.readPersonalProxy = func(string) (personalProxy, error) { return personalProxy{}, errors.New("private unit text") }
	if err := checkPersonalProxyChange(t.Context(), env, installOpts{}, true); err != nil || strings.Contains(out.String(), "private unit text") || !strings.Contains(out.String(), "[WARN]") {
		t.Fatalf("unresolved unit: %v %q", err, out.String())
	}
}
