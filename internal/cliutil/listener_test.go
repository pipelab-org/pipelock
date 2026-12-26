// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package cliutil

import (
	"slices"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

func TestProfileServiceConflicts(t *testing.T) {
	cfg := config.Defaults()
	cfg.ScanAPI.Listen = "127.0.0.1:9000"
	cfg.ReverseProxy.Enabled = true
	cfg.ReverseProxy.Listen = "[::1]:9000"
	// An inspection file can contain invalid or dynamically allocated
	// addresses. None of these reserve a known port for comparison.
	cfg.LicenseDisabledAgents = map[string][]string{
		"other": {"bad", ":0", "host:65536", "host:port"},
	}
	if got := ProfileServiceConflicts(cfg); len(got) != 0 {
		t.Fatalf("invented a collision for an unknown port: %v", got)
	}

	cfg.Agents = map[string]config.AgentProfile{
		"worker": {Listeners: []string{":9000", "127.0.0.1:9000"}},
	}
	want := []string{"reverse_proxy.listen", "scan_api.listen"}
	if got := ProfileServiceConflicts(cfg); !slices.Equal(got, want) {
		t.Fatalf("service conflicts = %v, want %v", got, want)
	}
}
