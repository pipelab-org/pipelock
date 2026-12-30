// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package cliutil

import (
	"slices"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

func TestLocalListenerConflict(t *testing.T) {
	t.Parallel()
	const selected = "127.0.0.1:9100"
	for _, tc := range []struct {
		left, right, want string
		known             bool
	}{
		{selected, selected, selected, true},
		{selected, "[::ffff:127.0.0.1]:09100", selected, true},
		{selected, "[::]:+9100", selected, true},
		{selected, ":9100", selected, true},
		{selected, "127.0.0.2:9100", "", true},
		{selected, "LOCALHOST:9100", selected, true},
		{"localhost:9100", "[::1]:9100", "", false},
		{"LOCALHOST:9100", "127.0.0.2:9100", "", false},
		{"[::1]:9101", "localhost:9100", "", true},
		{selected, "127.0.0.1:9101", "", true},
		{selected, "no-port", "", false},
		{selected, "[::]:0", "", false},
		{selected, "other.example:9100", "", false},
		{selected, "other.example:9999", "", true},
		{"[::1]:9100", "127.0.0.1:9100", "", true},
		{":9100", "[::1]:9100", "[::1]:9100", true},
		{"0.0.0.0:9100", "127.0.0.2:9100", "127.0.0.2:9100", true},
		{"0.0.0.0:9100", "[::]:9100", ":9100", true},
	} {
		a, ok := LocalListenerConflict(tc.left, tc.right)
		b, reverseOK := LocalListenerConflict(tc.right, tc.left)
		if a != tc.want || b != tc.want || ok != tc.known || reverseOK != tc.known {
			t.Errorf("conflict between %q and %q: got (%q, %t) and (%q, %t), want (%q, %t)", tc.left, tc.right, a, ok, b, reverseOK, tc.want, tc.known)
		}
	}
}

func TestProfileListenerConflict(t *testing.T) {
	const selected = "127.0.0.1:9100"
	cfg := config.Defaults()
	cfg.Agents = map[string]config.AgentProfile{
		"reader": {Listeners: []string{selected, "[::1]:9100"}},
		"editor": {Listeners: []string{"127.0.0.1:9101"}},
	}
	check := func(want string) {
		t.Helper()
		if got := ProfileListenerConflict(cfg, "reader", selected); got != want {
			t.Fatalf("conflict = %q, want %q", got, want)
		}
	}
	check("")
	cfg.Agents["reader"] = config.AgentProfile{Listeners: []string{selected, selected}}
	check(`another listener in profile "reader"`)
	cfg.Agents["editor"] = config.AgentProfile{Listeners: []string{"[::ffff:127.0.0.1]:09100"}}
	check(`another listener in profile "editor"`)
	cfg.Agents["reader"] = config.AgentProfile{Listeners: []string{selected}}
	cfg.Agents["editor"] = config.AgentProfile{Listeners: []string{":9100"}}
	check(`another listener in profile "editor"`)

	// Name every competing service once, in a deterministic order, even
	// when the listener also overlaps another profile.
	cfg.FetchProxy.Listen = selected
	cfg.MetricsListen = ":9100"
	cfg.KillSwitch.APIListen = "127.0.0.1:+9100"
	cfg.ScanAPI.Listen = "0.0.0.0:9100"
	cfg.ReverseProxy.Enabled = true
	cfg.ReverseProxy.Listen = "[::]:9100"
	cfg.Containment.LoopbackServices = []config.ContainmentLoopbackService{
		{Host: "::1", Port: 9100},
		{Host: "127.0.0.1", Port: 9100},
	}
	cfg.Containment.PublishedServices = []config.ContainmentPublishedService{
		{HostListen: "[::1]:9100"},
		{HostListen: selected},
	}
	check("fetch_proxy.listen, metrics_listen, kill_switch.api_listen, scan_api.listen, reverse_proxy.listen, " +
		"containment.loopback_services, containment.published_services[].host_listen")
}

func TestProfileConflictSummary(t *testing.T) {
	cfg := config.Defaults()
	cfg.ScanAPI.Listen = "127.0.0.1:9000"
	cfg.ReverseProxy.Enabled = true
	cfg.ReverseProxy.Listen = "[::1]:9000"
	// An inspection file can contain invalid or dynamically allocated
	// addresses. None of these reserve a known port for comparison.
	cfg.LicenseDisabledAgents = map[string][]string{
		"other": {"bad", ":0", "host:65536", "host:port"},
	}
	if got := ProfileConflictSummary(cfg); len(got) != 0 {
		t.Fatalf("invented a collision for an unknown port: %v", got)
	}

	cfg.Agents = map[string]config.AgentProfile{
		"worker": {Listeners: []string{":9000", "127.0.0.1:9000"}},
	}
	want := []string{"another profile listener", "reverse_proxy.listen", "scan_api.listen"}
	if got := ProfileConflictSummary(cfg); !slices.Equal(got, want) {
		t.Fatalf("service conflicts = %v, want %v", got, want)
	}
}

func TestProfileConflictSummaryAcrossProfiles(t *testing.T) {
	const local = "127.0.0.1:9000"
	for _, tc := range []struct {
		first, second string
		conflict      bool
	}{
		{local, "127.0.0.1:+9000", true},
		{local, "[::ffff:127.0.0.1]:09000", true},
		{local, "[::]:9000", true},
		{local, "[::%lo]:9000", true},
		{"[::%lo]:9000", "[::1]:9000", true},
		{"[::%lo]:9001", "[::1]:9000", false},
		{":9000", local, true},
		{local, "[::1]:9000", false},
		{"[::1]:9000", "[::1%lo]:9000", true},
		{"[::1%lo]:9000", "[::1]:9000", true},
		{"[fe80::1%one]:9000", "[fe80::1%two]:9000", false},
		{"[fe80::1%one]:9000", "[fe80::1%one]:9000", true},
		{local, "127.0.0.1:+9001", false},
	} {
		cfg := config.Defaults()
		cfg.Agents = map[string]config.AgentProfile{"first": {Listeners: []string{tc.first}}}
		cfg.LicenseDisabledAgents = map[string][]string{"second": {tc.second}}
		got := ProfileConflictSummary(cfg)
		if slices.Contains(got, "another profile listener") != tc.conflict {
			t.Errorf("%s and %s: got %v, want conflict %v", tc.first, tc.second, got, tc.conflict)
		}
	}
}
