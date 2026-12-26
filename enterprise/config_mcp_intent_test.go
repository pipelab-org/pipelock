//go:build enterprise

// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Elastic-2.0
// Licensed under the Elastic License 2.0. See enterprise/LICENSE.

package enterprise

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

func TestMergeAgentProfileMCPCompatibilityWarnings(t *testing.T) {
	base, err := config.LoadPolicyBundleBytes([]byte("mcp_input_scanning: {enabled: false}\nmcp_tool_policy: {enabled: false}\n"))
	if err != nil {
		t.Fatal(err)
	}
	want := base.MCPCompatibilityWarnings()
	if len(want) != 2 {
		t.Fatalf("base warnings = %v", want)
	}
	for _, tc := range []struct {
		name    string
		profile *config.AgentProfile
	}{
		{name: "nil"},
		{name: "configured", profile: &config.AgentProfile{Mode: config.ModeAudit}},
		{name: "policy override", profile: &config.AgentProfile{MCPToolPolicy: &config.MCPToolPolicy{Enabled: false, Action: config.ActionWarn}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			merged, mergeErr := MergeAgentProfile(base, tc.profile)
			if mergeErr != nil {
				t.Fatal(mergeErr)
			}
			if got := merged.MCPCompatibilityWarnings(); !reflect.DeepEqual(got, want) {
				t.Fatalf("loaded-source warnings = %v, want %v", got, want)
			}
			resolved, _ := merged.ResolveRuntime(config.RuntimeResolveOpts{Mode: config.RuntimeMCPProxy})
			if !reflect.DeepEqual(resolved.MCPCompatibilityWarnings(), want) {
				t.Fatal("runtime resolution lost loaded-source warnings")
			}
		})
	}
}

func TestMergeAgentProfileMCPExplicitDisable(t *testing.T) {
	for _, tc := range []struct {
		name, body           string
		profile              *config.AgentProfile
		wantBase, wantPolicy bool
	}{
		{name: "omitted", wantBase: true, wantPolicy: true},
		{name: "disabled base", body: "mcp_input_scanning: {enabled: false, action: warn}\nmcp_tool_scanning: {enabled: false, action: warn}\nmcp_tool_policy: {enabled: false, action: warn}\n"},
		{name: "disabled profile", profile: &config.AgentProfile{MCPToolPolicy: &config.MCPToolPolicy{Enabled: false}}, wantBase: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := config.LoadPolicyBundleBytes([]byte(tc.body))
			if err != nil {
				t.Fatal(err)
			}
			base, _ := cfg.ResolveRuntime(config.RuntimeResolveOpts{Mode: config.RuntimeMCPProxy})
			merged, err := MergeAgentProfile(base, tc.profile)
			if err != nil {
				t.Fatal(err)
			}
			if merged.MCPInputScanning.Enabled != tc.wantBase || merged.MCPToolScanning.Enabled != tc.wantBase || merged.MCPToolPolicy.Enabled != tc.wantPolicy {
				t.Fatal("YAML copy or profile override lost effective MCP state")
			}
			if !tc.wantBase {
				again, _ := merged.ResolveRuntime(config.RuntimeResolveOpts{Mode: config.RuntimeMCPProxy})
				if again.MCPInputScanning.Enabled || again.MCPToolScanning.Enabled || again.MCPToolPolicy.Enabled {
					t.Fatal("disabled base did not survive YAML copy and resolution")
				}
			}
			if base.MCPToolPolicy.Enabled != tc.wantBase {
				t.Fatal("profile mutated base")
			}
		})
	}
}

func TestMergeAgentProfileRetainsBuiltInToolPolicyIntent(t *testing.T) {
	for name, tc := range map[string]struct {
		yaml    string
		enabled bool
	}{
		"inherited":          {"mcp_tool_policy: {action: block}\nagents: {worker: {mode: audit}}", true},
		"agent override":     {"agents: {worker: {mcp_tool_policy: {action: block}}}", true},
		"agent turns it off": {"agents: {worker: {mcp_tool_policy: {enabled: false, action: block}}}", false},
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "pipelock.yaml")
			if err := os.WriteFile(path, []byte(tc.yaml), 0o600); err != nil {
				t.Fatal(err)
			}
			base, err := config.LoadForAuditLookup(path)
			if err != nil {
				t.Fatal(err)
			}
			worker := base.Agents["worker"]
			checkBuiltInToolPolicy(t, base, &worker, tc.enabled)
		})
	}
}

func checkBuiltInToolPolicy(t *testing.T, base *config.Config, profile *config.AgentProfile, enabled bool) {
	t.Helper()
	merged, err := MergeAgentProfile(base, profile)
	if err != nil {
		t.Fatal(err)
	}
	resolved, _ := merged.ResolveRuntime(config.RuntimeResolveOpts{
		Mode: config.RuntimeMCPProxy,
		DefaultToolPolicyRules: func() []config.ToolPolicyRule {
			return []config.ToolPolicyRule{{Name: "example", ToolPattern: "^example$"}}
		},
	})
	got := resolved.MCPToolPolicy
	if got.Enabled != enabled || got.Action != config.ActionBlock || (len(got.Rules) == 1) != enabled {
		t.Fatalf("agent merge lost built-in policy: enabled=%t action=%q rules=%d", got.Enabled, got.Action, len(got.Rules))
	}
}

func TestDeepCopyConfigRetainsProfileMCPBuiltInRules(t *testing.T) {
	cfg := testConfig()
	cfg.Agents = map[string]config.AgentProfile{
		"worker": {MCPToolPolicy: &config.MCPToolPolicy{Action: config.ActionBlock, BuiltInRules: true}},
	}
	copied, err := deepCopyConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !copied.Agents["worker"].MCPToolPolicy.BuiltInRules {
		t.Fatal("deep copy lost the worker's built-in MCP rules intent")
	}
}

func TestValidateMergedAgentMCPToolPolicyParity(t *testing.T) {
	for _, tc := range []struct {
		name   string
		policy config.MCPToolPolicy
	}{
		{"incomplete action", config.MCPToolPolicy{Action: config.ActionBlock, BuiltInRules: true, OnIncompleteCheck: "invalid"}},
		{"rule without tool pattern", config.MCPToolPolicy{Enabled: true, Action: config.ActionBlock, Rules: []config.ToolPolicyRule{{Name: "example"}}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := testConfig()
			cfg.MCPToolPolicy = tc.policy
			if err := ValidateMergedAgent("worker", cfg); err == nil {
				t.Fatal("merged agent accepted a tool policy the config validator rejects")
			}
		})
	}
}
