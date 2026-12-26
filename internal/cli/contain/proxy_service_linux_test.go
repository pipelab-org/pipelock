// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package contain

import (
	"errors"
	"maps"
	"strings"
	"testing"
)

func TestProxyService(t *testing.T) {
	for _, s := range []string{"pipelock.service", "proxy@worker-2.service"} {
		if !ValidProxyUnit(s) {
			t.Fatalf("valid: %q", s)
		}
	}
	for _, s := range []string{"", "pipelock", "-bad.service", "bad\n.service", "*.service", "a/b.service", "x@.service", strings.Repeat("x", 256) + ".service"} {
		if ValidProxyUnit(s) {
			t.Fatalf("invalid: %q", s)
		}
		if _, err := ReadProxyService(t.Context(), s); err == nil {
			t.Fatal("bad unit accepted")
		}
	}
	const instance = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	const status = "config accepted instance=" + instance + " generation=12 policy=digest pending_restart=false"
	good := map[string]string{
		"LoadState": "loaded", "ActiveState": "active", "SubState": "running", "MainPID": "42",
		"NotifyAccess": "main", "InvocationID": strings.Repeat("a", 32), "StatusText": status,
	}
	got, err := parseProxyService(good)
	if err != nil || got.Stopped || got.InstanceID != instance || got.Generation != 12 || got.PID != 42 || got.InvocationID != good["InvocationID"] {
		t.Fatalf("got %+v, err %v", got, err)
	}
	// A running simple unit doesn't publish status. Retrying the same
	// invocation won't make its main process identifiable.
	simple := maps.Clone(good)
	simple["NotifyAccess"] = "none"
	delete(simple, "StatusText")
	if info, err := parseProxyService(simple); !errors.Is(err, ErrProxyNotifyAccess) || info != (ProxyService{}) {
		t.Errorf("non-notifying unit: %+v, %v", info, err)
	}
	for key, values := range map[string][]string{
		"LoadState": {"not-found", "masked"}, "ActiveState": {"deactivating", "failed"}, "SubState": {"dead"}, "MainPID": {"", "0", "-2", "+42"},
		"InvocationID": {"", strings.Repeat("0", 32), "bad"}, "NotifyAccess": {"", "all", "none"},
		"StatusText": {
			"", "unrelated status", "config accepted instance=" + instance + " generation=1",
			strings.Replace(status, instance, "ABC", 1), strings.Replace(status, instance, strings.ToLower(instance), 1),
			strings.Replace(status, "generation=12", "generation=0", 1), status + " generation=3", status + " instance=ZZZ",
			strings.Replace(status, "generation=12", "generation=18446744073709551616", 1),
		},
	} {
		for _, value := range values {
			bad := maps.Clone(good)
			bad[key] = value
			if _, err := parseProxyService(bad); err == nil {
				t.Errorf("accepted invalid %s=%q", key, value)
			}
		}
	}
	for _, state := range []string{"inactive", "failed"} {
		stopped, err := parseProxyService(map[string]string{"LoadState": "loaded", "ActiveState": state, "MainPID": "0"})
		if err != nil || !stopped.Stopped || stopped.InstanceID != "" {
			t.Errorf("stopped: %+v, %v", stopped, err)
		}
	}
}
