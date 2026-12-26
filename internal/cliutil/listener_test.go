// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package cliutil

import (
	"slices"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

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
		{":9000", local, true},
		{local, "[::1]:9000", false},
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
