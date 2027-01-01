// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The entropy threshold check and the new-tool alias check share one raw parse.
// Each row holds two faults, so it fails if the parse or either check moves
// relative to its neighbors.
func TestLoadBytesRawConfigCheckOrder(t *testing.T) {
	const (
		// EgressProxy's custom unmarshaler reads the key text and ignores its
		// tag. The strict decode accepts this; the generic map decode does not.
		rawParseFault  = "egress_proxy:\n  !!int url: \"http://127.0.0.1:3128\"\n"
		thresholdFault = "fetch_proxy:\n  monitoring:\n    entropy_threshold: 0\n"
		reservedFault  = "agents:\n  worker:\n    budget:\n      max_concurrent_tool_calls: 1\n"
		callersFault   = "agents:\n  worker:\n    mcp_tool_policy:\n      rules:\n        - name: scoped\n          callers: []\n"
		aliasFault     = "mcp_tool_scanning:\n  new_tool_admission: withhold\n  new_tool_action: block\n"

		rawParseErr  = "invalid config: parsing config for entropy threshold validation: yaml: "
		thresholdErr = "invalid config: fetch_proxy.monitoring.entropy_threshold must be greater than 0"
		reservedErr  = "invalid config: agents.worker.budget: max_concurrent_tool_calls is not yet enforced"
		callersErr   = "invalid config: agents.worker.mcp_tool_policy rule \"scoped\": caller selectors are not supported"
		aliasErr     = "invalid config: mcp_tool_scanning: set only one of new_tool_admission"
	)
	tests := []struct {
		name    string
		body    string
		wantErr string
	}{
		{name: "raw parse failure alone rejects the config", body: rawParseFault, wantErr: rawParseErr},
		{name: "reserved limit before raw parse", body: reservedFault + rawParseFault, wantErr: reservedErr},
		{name: "raw parse before threshold", body: rawParseFault + thresholdFault, wantErr: rawParseErr},
		{name: "raw parse before caller selectors", body: rawParseFault + callersFault, wantErr: rawParseErr},
		{name: "raw parse before alias", body: rawParseFault + aliasFault, wantErr: rawParseErr},
		{name: "threshold before caller selectors", body: thresholdFault + callersFault, wantErr: thresholdErr},
		{name: "threshold before alias", body: thresholdFault + aliasFault, wantErr: thresholdErr},
		{name: "caller selectors before alias", body: callersFault + aliasFault, wantErr: callersErr},
		{name: "alias conflict alone", body: aliasFault, wantErr: aliasErr},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg, err := LoadBytes([]byte(tt.body))
			if err == nil {
				t.Fatal("LoadBytes succeeded, want rejection")
			}
			if cfg != nil {
				t.Error("LoadBytes returned a config with its error")
			}
			if !strings.HasPrefix(err.Error(), tt.wantErr) {
				t.Errorf("error = %q, want prefix %q", err, tt.wantErr)
			}
		})
	}
}

// Both checks must read the document being loaded, never an earlier one.
func TestReloaderRawConfigIsPerLoad(t *testing.T) {
	const valid = "fetch_proxy:\n  monitoring:\n    entropy_threshold: 5.5\nmcp_tool_scanning:\n  new_tool_action: block\n"

	path := filepath.Join(t.TempDir(), "config.yaml")
	r := NewReloader(path)
	defer r.Close()
	reload := func(body string, wantErr string) *Config {
		t.Helper()
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatalf("write config: %v", err)
		}
		r.tryReload(ReloadTriggerFile)
		var event ReloadEvent
		select {
		case event = <-r.Reloads():
		default:
			t.Fatal("missing reload verdict")
		}
		if event.SourceHash != policyHashOrigin.Sum([]byte(body)).String() {
			t.Fatal("verdict does not identify the attempted file")
		}
		if wantErr != "" {
			if event.Config != nil || event.Err == nil || !strings.Contains(event.Err.Error(), wantErr) {
				t.Fatalf("expected rejection for %s, got %v", wantErr, event.Err)
			}
			select {
			case <-r.Changes():
				t.Fatal("rejected settings published as active")
			default:
			}
			return nil
		}
		if event.Err != nil || event.Config == nil {
			t.Fatalf("reload failed: %v", event.Err)
		}
		select {
		case cfg := <-r.Changes():
			if cfg != event.Config {
				t.Fatal("published settings differ from the accepted config")
			}
		default:
			t.Fatal("accepted settings not published")
		}
		return event.Config
	}

	first := reload(valid, "")
	if first.FetchProxy.Monitoring.EntropyThreshold != 5.5 || first.MCPToolScanning.NewToolAdmission != NewToolWithhold {
		t.Fatalf("first load: threshold = %v, admission = %q", first.FetchProxy.Monitoring.EntropyThreshold, first.MCPToolScanning.NewToolAdmission)
	}
	initialHash := first.CanonicalPolicyHash()
	reload("fetch_proxy:\n  monitoring:\n    entropy_threshold: 0\n", "entropy_threshold")
	reload(valid+"  new_tool_admission: admit\n", "set only one of new_tool_admission")
	// Recompute so a cached digest cannot hide an in-place change.
	if first.computeCanonicalPolicyHash() != initialHash {
		t.Fatal("rejected settings changed the prior policy")
	}
	empty := reload("", "")
	if empty.CanonicalPolicyHash() == initialHash {
		t.Fatal("recovery retained the prior policy")
	}
	if empty.FetchProxy.Monitoring.EntropyThreshold != 4.5 || empty.NewToolActionAliasWarning != "" {
		t.Fatalf("empty load: threshold = %v, alias warning = %q", empty.FetchProxy.Monitoring.EntropyThreshold, empty.NewToolActionAliasWarning)
	}
}

// BenchmarkLoadBytesPreset measures parsing and defaults for a shipped preset.
// It skips file reads, license resolution, and final validation.
func BenchmarkLoadBytesPreset(b *testing.B) {
	data, err := os.ReadFile(filepath.Join("..", "..", "configs", "balanced.yaml"))
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		if _, err := loadBytes(data, "<benchmark>", ".", loadOptions{skipValidate: true}); err != nil {
			b.Fatal(err)
		}
	}
}
