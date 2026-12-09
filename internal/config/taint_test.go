// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

// An unused external_mcp_servers list must not appear in generated YAML: older
// proxies decode strictly and would refuse the unknown key.
func TestExternalMCPServersOmittedFromYAMLWhenEmpty(t *testing.T) {
	for _, tc := range []struct {
		name    string
		servers []string
		want    bool
	}{
		{"nil", nil, false},
		{"empty", []string{}, false},
		{"set", []string{"indexer"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := Defaults()
			cfg.Taint.ExternalMCPServers = tc.servers
			out, err := yaml.Marshal(cfg)
			if err != nil {
				t.Fatalf("marshal: %v", err)
			}
			if got := strings.Contains(string(out), "external_mcp_servers"); got != tc.want {
				t.Fatalf("external_mcp_servers in YAML = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestTaintDeclaresExternalMCPServerRejectsUnprovenName(t *testing.T) {
	var nilCfg *Config
	if nilCfg.TaintDeclaresExternalMCPServer("indexer") {
		t.Fatal("nil config declared a server external")
	}
	cfg := Defaults()
	cfg.Taint.ExternalMCPServers = []string{"indexer"}
	for _, name := range []string{"", "   "} {
		if cfg.TaintDeclaresExternalMCPServer(name) {
			t.Fatalf("blank arming name %q matched a declared server", name)
		}
	}
	if !cfg.TaintDeclaresExternalMCPServer("  indexer ") {
		t.Fatal("trimmed arming name did not match")
	}
}

func TestDefaults_Taint(t *testing.T) {
	cfg := Defaults()

	if !cfg.Taint.Enabled {
		t.Fatal("expected taint to default enabled")
	}
	if cfg.Taint.Policy != ModeBalanced {
		t.Fatalf("policy = %q, want %q", cfg.Taint.Policy, ModeBalanced)
	}
	if cfg.Taint.RecentSources != 10 {
		t.Fatalf("recent_sources = %d, want 10", cfg.Taint.RecentSources)
	}
	if len(cfg.Taint.AllowlistedDomains) == 0 {
		t.Fatal("expected allowlisted domains defaults")
	}
	if len(cfg.Taint.ProtectedPaths) == 0 {
		t.Fatal("expected protected path defaults")
	}
	if len(cfg.Taint.ElevatedPaths) == 0 {
		t.Fatal("expected elevated path defaults")
	}
	if len(cfg.Taint.TrustedMCPServers) != 0 {
		t.Fatalf("trusted_mcp_servers = %#v, want empty default", cfg.Taint.TrustedMCPServers)
	}
}

func TestApplyDefaults_TaintPreservesExplicitEmptySlices(t *testing.T) {
	cfg := &Config{}
	cfg.Taint.AllowlistedDomains = []string{}
	cfg.Taint.ProtectedPaths = []string{}
	cfg.Taint.ElevatedPaths = []string{}

	cfg.ApplyDefaults()

	if cfg.Taint.AllowlistedDomains == nil || len(cfg.Taint.AllowlistedDomains) != 0 {
		t.Fatalf("allowlisted domains = %#v, want explicit empty slice", cfg.Taint.AllowlistedDomains)
	}
	if cfg.Taint.ProtectedPaths == nil || len(cfg.Taint.ProtectedPaths) != 0 {
		t.Fatalf("protected paths = %#v, want explicit empty slice", cfg.Taint.ProtectedPaths)
	}
	if cfg.Taint.ElevatedPaths == nil || len(cfg.Taint.ElevatedPaths) != 0 {
		t.Fatalf("elevated paths = %#v, want explicit empty slice", cfg.Taint.ElevatedPaths)
	}
}

func TestValidateTaint(t *testing.T) {
	tests := []struct {
		name    string
		mutate  func(*Config)
		wantErr string
	}{
		{
			name: "invalid policy",
			mutate: func(cfg *Config) {
				cfg.Taint.Policy = "aggressive"
			},
			wantErr: "taint.policy",
		},
		{
			name: "invalid allowlisted domain",
			mutate: func(cfg *Config) {
				cfg.Taint.AllowlistedDomains = []string{"*.com"}
			},
			wantErr: "taint.allowlisted_domains",
		},
		{
			name: "invalid protected path glob",
			mutate: func(cfg *Config) {
				cfg.Taint.ProtectedPaths = []string{"[broken"}
			},
			wantErr: "taint.protected_paths",
		},
		{
			name: "trust override missing expiry",
			mutate: func(cfg *Config) {
				cfg.Taint.TrustOverrides = []TaintTrustOverride{{
					Scope:       "action",
					ActionMatch: "write:*/auth/*",
				}}
			},
			wantErr: "expires_at",
		},
		{
			name: "trust override invalid scope",
			mutate: func(cfg *Config) {
				cfg.Taint.TrustOverrides = []TaintTrustOverride{{
					Scope:       "task",
					ActionMatch: "write:*/auth/*",
					ExpiresAt:   time.Now().UTC().Add(time.Hour),
				}}
			},
			wantErr: "must be action or source",
		},
		{
			name: "scope action requires action match",
			mutate: func(cfg *Config) {
				cfg.Taint.TrustOverrides = []TaintTrustOverride{{
					Scope:     "action",
					ExpiresAt: time.Now().UTC().Add(time.Hour),
				}}
			},
			wantErr: "action_match is required",
		},
		{
			name: "scope source requires source match",
			mutate: func(cfg *Config) {
				cfg.Taint.TrustOverrides = []TaintTrustOverride{{
					Scope:     "source",
					ExpiresAt: time.Now().UTC().Add(time.Hour),
				}}
			},
			wantErr: "source_match is required",
		},
		{
			name: "trusted MCP server URL rejected",
			mutate: func(cfg *Config) {
				cfg.Taint.TrustedMCPServers = []string{"https://mcp.example.com"}
			},
			wantErr: "taint.trusted_mcp_servers",
		},
		{
			name: "trusted MCP server control character rejected",
			mutate: func(cfg *Config) {
				cfg.Taint.TrustedMCPServers = []string{"docs\fcache"}
			},
			wantErr: "whitespace/control characters",
		},
		{
			name: "duplicate trusted MCP server rejected",
			mutate: func(cfg *Config) {
				cfg.Taint.TrustedMCPServers = []string{"docs-cache", "docs-cache"}
			},
			wantErr: "duplicates",
		},
		{
			name: "valid trusted MCP server",
			mutate: func(cfg *Config) {
				cfg.Taint.TrustedMCPServers = []string{"docs-cache"}
			},
		},
		{
			name: "valid single label allowlisted domain",
			mutate: func(cfg *Config) {
				cfg.Taint.AllowlistedDomains = []string{"litellm"}
			},
		},
		{
			name: "valid trust override",
			mutate: func(cfg *Config) {
				cfg.Taint.TrustOverrides = []TaintTrustOverride{{
					Scope:       "action",
					ActionMatch: "write:*/auth/*",
					ExpiresAt:   time.Now().UTC().Add(time.Hour),
					GrantedBy:   "operator",
					Reason:      "temporary migration",
				}}
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := Defaults()
			tt.mutate(cfg)
			err := cfg.Validate()
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("Validate() error = %v", err)
				}
				return
			}
			if err == nil {
				t.Fatal("expected validation error")
			}
			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("error = %v, want substring %q", err, tt.wantErr)
			}
		})
	}
}

func TestTaintTrustedMCPServersTrimLookupAndHash(t *testing.T) {
	cfg := loadMCPResponseTrustConfig(t, "version: 1\ntaint:\n  trusted_mcp_servers:\n    - \" docs-cache \"\n    - code-search\n")

	if !cfg.TaintTrustsMCPServer("docs-cache") {
		t.Fatal("expected trimmed trusted MCP server lookup to match")
	}
	if cfg.TaintTrustsMCPServer("unknown") {
		t.Fatal("unexpected trust for unknown MCP server")
	}

	a := Defaults()
	a.Taint.TrustedMCPServers = []string{"docs-cache", "code-search"}
	b := Defaults()
	b.Taint.TrustedMCPServers = []string{"code-search", "docs-cache"}
	if gotA, gotB := a.CanonicalPolicyHash(), b.CanonicalPolicyHash(); gotA != gotB {
		t.Fatalf("CanonicalPolicyHash reordered trusted_mcp_servers mismatch:\nA=%s\nB=%s", gotA, gotB)
	}
}

func TestTaintExternalMCPServerConflict(t *testing.T) {
	cfg := Defaults()
	cfg.Taint.TrustedMCPServers = []string{"indexer"}
	cfg.Taint.ExternalMCPServers = []string{"indexer"}
	if err := cfg.validateTaint(); err == nil {
		t.Fatal("conflicting source classifications accepted")
	}
}

func TestTaintExternalMCPServerLoad(t *testing.T) {
	for _, tc := range []struct {
		name, body         string
		wantErr, wantMatch bool
	}{
		{"omitted", "", false, false},
		{"null", "taint: {external_mcp_servers: null}", false, false},
		{"empty", "taint: {external_mcp_servers: []}", false, false},
		{"name", "taint: {external_mcp_servers: [' indexer ']}", false, true},
		{"url", "taint: {external_mcp_servers: ['https://example.org']}", true, false},
		{"slash", "taint: {external_mcp_servers: ['foo/bar']}", true, false},
		{"blank entry", "taint: {external_mcp_servers: ['']}", true, false},
		{"conflict", "taint: {external_mcp_servers: [indexer], trusted_mcp_servers: [indexer]}", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := LoadBytes([]byte(tc.body))
			if (err != nil) != tc.wantErr {
				t.Fatalf("error = %v", err)
			}
			if err == nil && cfg.TaintDeclaresExternalMCPServer("indexer") != tc.wantMatch {
				t.Fatal("unexpected lookup")
			}
		})
	}
}

func TestTaintExternalMCPServerReload(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	r := NewReloader(path)
	for _, tc := range []struct {
		body            string
		valid, external bool
	}{
		{"taint: {external_mcp_servers: [indexer]}", true, true},
		{"taint: {external_mcp_servers: [indexer]}", true, true},
		{"taint: {external_mcp_servers: [indexer], trusted_mcp_servers: [indexer]}", false, true},
		{"taint: {external_mcp_servers: []}", true, false},
	} {
		if err := os.WriteFile(path, []byte(tc.body), 0o600); err != nil {
			t.Fatal(err)
		}
		r.tryReload(ReloadTriggerFile)
		event := <-r.Reloads()
		if (event.Err == nil) != tc.valid {
			t.Fatalf("reload error = %v", event.Err)
		}
		if tc.valid {
			cfg := <-r.Changes()
			if cfg.TaintDeclaresExternalMCPServer("indexer") != tc.external {
				t.Fatal("wrong reload state")
			}
		} else {
			select {
			case <-r.Changes():
				t.Fatal("invalid reload emitted config")
			default:
			}
		}
	}
}

func TestTaintExternalMCPServerCloneHashWarnings(t *testing.T) {
	a, b := Defaults(), Defaults()
	a.Taint.ExternalMCPServers = []string{"alpha", "beta"}
	b.Taint.ExternalMCPServers = []string{"beta", "alpha"}
	if a.CanonicalPolicyHash() != b.CanonicalPolicyHash() {
		t.Fatal("order changed hash")
	}
	clone := a.Clone()
	clone.Taint.ExternalMCPServers[0] = "other"
	if a.Taint.ExternalMCPServers[0] != "alpha" {
		t.Fatal("clone shares list")
	}
	// Adding names tightens classification: no warning, so strict mode and
	// required contracts accept it. Removing names loosens it: a rejectable warning.
	warned := func(old, updated *Config) bool {
		for _, w := range ValidateReload(old, updated) {
			if w.Field == "taint.external_mcp_servers" {
				return w.Disposition != ReloadWarningDispositionAdvisory
			}
		}
		return false
	}
	if warned(Defaults(), a) {
		t.Fatal("adding external servers must not warn")
	}
	if !warned(a, Defaults()) {
		t.Fatal("removing external servers must emit a rejectable warning")
	}
}

func TestTaintTrustOverrideBodyConstraintsValidationAndClone(t *testing.T) {
	future := time.Now().UTC().Add(time.Hour)
	tests := []struct {
		name           string
		yaml           string
		wantErr        string
		wantGraphQL    []string
		wantJSONFields map[string][]string
	}{
		{
			name:        "valid graphql query only",
			yaml:        "taint:\n  trust_overrides:\n    - scope: action\n      action_match: 'publish:post:https://api.vendor.example/api/graphql'\n      graphql:\n        operation_types: ['query']\n      expires_at: " + future.Format(time.RFC3339) + "\n      granted_by: operator\n      reason: read-only graphql\n",
			wantGraphQL: []string{"query"},
		},
		{
			name:           "valid json_fields channel pin",
			yaml:           "taint:\n  trust_overrides:\n    - scope: action\n      action_match: 'publish:post:https://chat.vendor.example/api/chat.postMessage'\n      json_fields:\n        channel: ['D0123456789']\n      expires_at: " + future.Format(time.RFC3339) + "\n      granted_by: operator\n      reason: pinned dm channel\n",
			wantJSONFields: map[string][]string{"channel": {"D0123456789"}},
		},
		{
			name:    "empty json_fields mapping rejected",
			yaml:    "taint:\n  trust_overrides:\n    - scope: action\n      action_match: 'publish:post:https://api.vendor.example/example'\n      json_fields: {}\n      expires_at: " + future.Format(time.RFC3339) + "\n",
			wantErr: "json_fields must not be empty",
		},
		{
			name:    "null json_fields rejected",
			yaml:    "taint:\n  trust_overrides:\n    - scope: action\n      action_match: 'publish:post:https://api.vendor.example/example'\n      json_fields: null\n      expires_at: " + future.Format(time.RFC3339) + "\n",
			wantErr: "json_fields must be a nonempty mapping",
		},
		{
			name:    "null graphql rejected",
			yaml:    "taint:\n  trust_overrides:\n    - scope: action\n      action_match: 'publish:post:https://api.vendor.example/example'\n      graphql: null\n      expires_at: " + future.Format(time.RFC3339) + "\n",
			wantErr: "graphql must be a mapping",
		},
		{
			name:    "unknown graphql field rejected",
			yaml:    "taint:\n  trust_overrides:\n    - scope: action\n      action_match: 'publish:post:https://api.vendor.example/example'\n      graphql: {operation_types: [query], extra: true}\n      expires_at: " + future.Format(time.RFC3339) + "\n",
			wantErr: "field extra not found",
		},
		{
			name:    "empty graphql operation_types rejected",
			yaml:    "taint:\n  trust_overrides:\n    - scope: action\n      action_match: 'publish:post:https://api.vendor.example/api/graphql'\n      graphql:\n        operation_types: []\n      expires_at: " + future.Format(time.RFC3339) + "\n",
			wantErr: "operation_types must not be empty",
		},
		{
			name:    "invalid graphql operation type rejected",
			yaml:    "taint:\n  trust_overrides:\n    - scope: action\n      action_match: 'publish:post:https://api.vendor.example/api/graphql'\n      graphql:\n        operation_types: ['delete']\n      expires_at: " + future.Format(time.RFC3339) + "\n",
			wantErr: "must be query, mutation, or subscription",
		},
		{
			name:    "duplicate graphql operation type rejected",
			yaml:    "taint:\n  trust_overrides:\n    - scope: action\n      action_match: 'publish:post:https://api.vendor.example/api/graphql'\n      graphql:\n        operation_types: ['query', 'QUERY']\n      expires_at: " + future.Format(time.RFC3339) + "\n",
			wantErr: "duplicates an earlier operation type",
		},
		{
			name:    "mcp action_match with HTTP body constraints rejected",
			yaml:    "taint:\n  trust_overrides:\n    - scope: action\n      action_match: 'mcp:write_file*'\n      json_fields:\n        channel: ['D1']\n      expires_at: " + future.Format(time.RFC3339) + "\n",
			wantErr: "cannot be used with MCP action_match",
		},
		{
			name:    "json_fields empty key rejected",
			yaml:    "taint:\n  trust_overrides:\n    - scope: action\n      action_match: 'publish:post:https://chat.vendor.example/api/chat.postMessage'\n      json_fields:\n        ' ': ['D1']\n      expires_at: " + future.Format(time.RFC3339) + "\n",
			wantErr: "must be non-empty without surrounding whitespace",
		},
		{
			name:    "json_fields case-colliding keys rejected",
			yaml:    "taint:\n  trust_overrides:\n    - scope: action\n      action_match: 'publish:post:https://chat.vendor.example/api/chat.postMessage'\n      json_fields:\n        channel: ['D1']\n        Channel: ['D2']\n      expires_at: " + future.Format(time.RFC3339) + "\n",
			wantErr: "conflicts case-insensitively",
		},
		{
			name:    "json_fields empty values rejected",
			yaml:    "taint:\n  trust_overrides:\n    - scope: action\n      action_match: 'publish:post:https://chat.vendor.example/api/chat.postMessage'\n      json_fields:\n        channel: []\n      expires_at: " + future.Format(time.RFC3339) + "\n",
			wantErr: "must specify at least one allowed value",
		},
		{
			name:    "json_fields empty value string rejected",
			yaml:    "taint:\n  trust_overrides:\n    - scope: action\n      action_match: 'publish:post:https://chat.vendor.example/api/chat.postMessage'\n      json_fields:\n        channel: ['']\n      expires_at: " + future.Format(time.RFC3339) + "\n",
			wantErr: "must not be empty",
		},
		{
			name:    "json_fields duplicate value rejected",
			yaml:    "taint:\n  trust_overrides:\n    - scope: action\n      action_match: 'publish:post:https://chat.vendor.example/api/chat.postMessage'\n      json_fields:\n        channel: ['D1', 'D1']\n      expires_at: " + future.Format(time.RFC3339) + "\n",
			wantErr: "duplicates an earlier value",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := LoadBytes([]byte(tc.yaml))
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("LoadBytes() error = %v", err)
				}
				if len(cfg.Taint.TrustOverrides) != 1 {
					t.Fatalf("LoadBytes() decoded %d trust overrides, want 1", len(cfg.Taint.TrustOverrides))
				}
				got := cfg.Taint.TrustOverrides[0]
				if tc.wantGraphQL != nil {
					if got.GraphQL == nil || !slices.Equal(got.GraphQL.OperationTypes, tc.wantGraphQL) {
						t.Fatalf("LoadBytes() GraphQL = %+v, want operation_types %v", got.GraphQL, tc.wantGraphQL)
					}
				} else if got.GraphQL != nil {
					t.Fatalf("LoadBytes() GraphQL = %+v, want nil", got.GraphQL)
				}
				if tc.wantJSONFields != nil {
					if len(got.JSONFields) != len(tc.wantJSONFields) {
						t.Fatalf("LoadBytes() JSONFields = %v, want %v", got.JSONFields, tc.wantJSONFields)
					}
					for k, wantVals := range tc.wantJSONFields {
						if !slices.Equal(got.JSONFields[k], wantVals) {
							t.Fatalf("LoadBytes() JSONFields[%q] = %v, want %v", k, got.JSONFields[k], wantVals)
						}
					}
				} else if got.JSONFields != nil {
					t.Fatalf("LoadBytes() JSONFields = %v, want nil", got.JSONFields)
				}
				clone := cfg.Clone()
				if clone.Taint.TrustOverrides[0].GraphQL != nil {
					clone.Taint.TrustOverrides[0].GraphQL.OperationTypes[0] = "mutation"
					if cfg.Taint.TrustOverrides[0].GraphQL.OperationTypes[0] != "query" {
						t.Fatal("Clone() aliased GraphQL.OperationTypes")
					}
				}
				if clone.Taint.TrustOverrides[0].JSONFields != nil {
					clone.Taint.TrustOverrides[0].JSONFields["channel"][0] = "C_OTHER"
					if cfg.Taint.TrustOverrides[0].JSONFields["channel"][0] != "D0123456789" {
						t.Fatal("Clone() aliased JSONFields")
					}
				}
				return
			}
			if err == nil {
				t.Fatalf("LoadBytes() succeeded, want error containing %q", tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("LoadBytes() error = %v, want substring %q", err, tc.wantErr)
			}
		})
	}
}

func TestTaintAfterHostileConfigLoadAndReload(t *testing.T) {
	const action = "action_match: 'publish:post:https://api.vendor.example:8318/v1/responses'"
	expiry := "expires_at: " + time.Now().UTC().Add(24*time.Hour).Format(time.RFC3339)
	const enabled = "after_hostile: true"
	for _, tc := range []struct {
		name, fields, wantErr string
		wantEnabled           bool
	}{
		{"enabled", "scope: action, " + action + ", " + expiry + ", " + enabled, "", true},
		{"omitted", "scope: action, " + action + ", " + expiry, "", false},
		{"null", "scope: action, " + action + ", " + expiry + ", after_hostile: null", "", false},
		{"false", "scope: action, " + action + ", " + expiry + ", after_hostile: false", "", false},
		{"scope", "scope: source, source_match: 'api.vendor.example', " + action + ", " + expiry + ", " + enabled, "scope=action", false},
		{"wildcard", "scope: action, action_match: 'publish:post:https://api.vendor.example/*', " + expiry + ", " + enabled, "wildcard", false},
		{"empty action", "scope: action, " + expiry + ", " + enabled, "action_match", false},
		{"source", "scope: action, source_match: 'api.vendor.example', " + action + ", " + expiry + ", " + enabled, "source_match", false},
		{"missing expiry", "scope: action, " + action + ", " + enabled, "expires_at", false},
		{"graphql constraint", "scope: action, " + action + ", " + expiry + ", " + enabled + ", graphql: {operation_types: [query]}", "cannot be combined with graphql or form_fields body constraints", false},
		{"json_fields constraint", "scope: action, " + action + ", " + expiry + ", " + enabled + ", json_fields: {channel: [D1]}", "", true},
		{"json_fields mcp rejected", "scope: action, action_match: 'mcp:post_message', " + expiry + ", " + enabled + ", json_fields: {channel: [D1]}", "cannot be used with MCP action_match", false},
		{"json_fields empty rejected", "scope: action, " + action + ", " + expiry + ", " + enabled + ", json_fields: {}", "must not be empty", false},
		{"json_fields with graphql rejected", "scope: action, " + action + ", " + expiry + ", " + enabled + ", graphql: {operation_types: [query]}, json_fields: {channel: [D1]}", "cannot be combined with graphql or form_fields body constraints", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := []byte("taint: {trust_overrides: [{" + tc.fields + "}]}")
			check := func(err error) {
				t.Helper()
				if tc.wantErr == "" && err != nil || tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)) {
					t.Fatalf("error = %v, want %q", err, tc.wantErr)
				}
			}
			cfg, err := LoadBytes(body)
			check(err)
			key := "after_hostile: true"
			if err == nil {
				encoded, err := yaml.Marshal(cfg.Taint.TrustOverrides[0])
				if err != nil || strings.Contains(string(encoded), key) != tc.wantEnabled {
					t.Fatalf("override = %s, error = %v, enabled = %t", encoded, err, tc.wantEnabled)
				}
			}

			path := filepath.Join(t.TempDir(), "config.yaml")
			r := NewReloader(path)
			if err := os.WriteFile(path, body, 0o600); err != nil {
				t.Fatal(err)
			}
			r.tryReload(ReloadTriggerFile)
			check((<-r.Reloads()).Err)
			select {
			case <-r.Changes():
				if tc.wantErr != "" {
					t.Fatal("invalid reload emitted config")
				}
			default:
				if tc.wantErr == "" {
					t.Fatal("valid reload did not emit config")
				}
			}
		})
	}

	now := time.Now().UTC()
	actionRef := "publish:post:https://api.vendor.example:8318/v1/responses"
	cfg := TaintConfig{
		TrustOverrides: []TaintTrustOverride{
			{
				Scope:        "action",
				ActionMatch:  actionRef,
				AfterHostile: true,
				GraphQL:      &TaintTrustOverrideGraphQL{OperationTypes: []string{"query"}},
				ExpiresAt:    now.Add(time.Hour),
			},
			{
				Scope:        "action",
				ActionMatch:  actionRef,
				AfterHostile: true,
				JSONFields:   map[string][]string{"channel": {"D1"}},
				ExpiresAt:    now.Add(time.Hour),
			},
		},
	}
	if cfg.AllowsActionAfterHostile(actionRef, now) {
		t.Fatal("AllowsActionAfterHostile() must fail closed when HTTP body constraints are present")
	}
	if cfg.AllowsActionAfterHostileWithBody(actionRef, now, nil) {
		t.Fatal("AllowsActionAfterHostileWithBody(..., nil) must fail closed when json_fields is present")
	}
	if !cfg.AllowsActionAfterHostileWithBody(actionRef, now, func(o TaintTrustOverride) bool {
		return len(o.JSONFields["channel"]) == 1 && o.JSONFields["channel"][0] == "D1"
	}) {
		t.Fatal("AllowsActionAfterHostileWithBody() should match when json_fields predicate succeeds")
	}
	if cfg.AllowsActionAfterHostileWithBody(actionRef, now, func(TaintTrustOverride) bool { return false }) {
		t.Fatal("AllowsActionAfterHostileWithBody() must fail closed when json_fields predicate returns false")
	}
	gqlOnly := TaintConfig{TrustOverrides: []TaintTrustOverride{cfg.TrustOverrides[0]}}
	if gqlOnly.AllowsActionAfterHostileWithBody(actionRef, now, func(TaintTrustOverride) bool { return true }) {
		t.Fatal("AllowsActionAfterHostileWithBody() must never allow graphql overrides")
	}
}

func TestValidateReload_TaintTrustOverrideBodyConstraints(t *testing.T) {
	future := time.Now().UTC().Add(time.Hour)
	makeCfg := func(override TaintTrustOverride) *Config {
		cfg := Defaults()
		cfg.Taint.TrustOverrides = []TaintTrustOverride{override}
		return cfg
	}
	hasWarn := func(oldCfg, newCfg *Config) bool {
		for _, w := range ValidateReload(oldCfg, newCfg) {
			if w.Field == "taint.trust_overrides" {
				return true
			}
		}
		return false
	}

	unconstrained := makeCfg(TaintTrustOverride{
		Scope: "action", ActionMatch: "publish:post:https://api.vendor.example/api/graphql", ExpiresAt: future,
	})
	queryOnly := makeCfg(TaintTrustOverride{
		Scope: "action", ActionMatch: "publish:post:https://api.vendor.example/api/graphql",
		GraphQL: &TaintTrustOverrideGraphQL{OperationTypes: []string{"query"}}, ExpiresAt: future,
	})
	queryAndMutation := makeCfg(TaintTrustOverride{
		Scope: "action", ActionMatch: "publish:post:https://api.vendor.example/api/graphql",
		GraphQL: &TaintTrustOverrideGraphQL{OperationTypes: []string{"query", "mutation"}}, ExpiresAt: future,
	})
	oneChannel := makeCfg(TaintTrustOverride{
		Scope: "action", ActionMatch: "publish:post:https://chat.vendor.example/api/chat.postMessage",
		JSONFields: map[string][]string{"channel": {"D1"}}, ExpiresAt: future,
	})
	twoChannels := makeCfg(TaintTrustOverride{
		Scope: "action", ActionMatch: "publish:post:https://chat.vendor.example/api/chat.postMessage",
		JSONFields: map[string][]string{"channel": {"D1", "D2"}}, ExpiresAt: future,
	})
	noChannelConstraint := makeCfg(TaintTrustOverride{
		Scope: "action", ActionMatch: "publish:post:https://chat.vendor.example/api/chat.postMessage",
		ExpiresAt: future,
	})

	if queryOnly.CanonicalPolicyHash() == unconstrained.CanonicalPolicyHash() {
		t.Fatal("policy hash must include a configured GraphQL predicate")
	}
	if oneChannel.CanonicalPolicyHash() == noChannelConstraint.CanonicalPolicyHash() {
		t.Fatal("policy hash must include configured JSON field predicates")
	}

	changedPath := queryOnly.Clone()
	changedPath.Taint.TrustOverrides[0].ActionMatch = "publish:post:https://api.vendor.example/api/GraphQL"
	if !hasWarn(queryOnly, changedPath) {
		t.Fatal("changing the case of an action path must warn")
	}

	if hasWarn(queryOnly, queryOnly) {
		t.Fatal("unchanged graphql override must not warn")
	}
	if hasWarn(unconstrained, queryOnly) {
		t.Fatal("adding graphql constraint tightens override and must not warn")
	}
	if hasWarn(queryAndMutation, queryOnly) {
		t.Fatal("narrowing graphql operation_types must not warn")
	}
	if !hasWarn(queryOnly, queryAndMutation) {
		t.Fatal("adding mutation to graphql operation_types must warn")
	}
	if !hasWarn(queryOnly, unconstrained) {
		t.Fatal("removing graphql constraint must warn")
	}
	if hasWarn(twoChannels, oneChannel) {
		t.Fatal("narrowing json_fields values must not warn")
	}
	if !hasWarn(oneChannel, twoChannels) {
		t.Fatal("widening json_fields values must warn")
	}
	afterHostileOneChan := makeCfg(TaintTrustOverride{
		Scope: "action", ActionMatch: "publish:post:https://chat.vendor.example/api/chat.postMessage",
		AfterHostile: true, JSONFields: map[string][]string{"channel": {"D1"}}, ExpiresAt: future,
	})
	afterHostileTwoChan := makeCfg(TaintTrustOverride{
		Scope: "action", ActionMatch: "publish:post:https://chat.vendor.example/api/chat.postMessage",
		AfterHostile: true, JSONFields: map[string][]string{"channel": {"D1", "D2"}}, ExpiresAt: future,
	})
	afterHostileThreadPinned := makeCfg(TaintTrustOverride{
		Scope: "action", ActionMatch: "publish:post:https://chat.vendor.example/api/chat.postMessage",
		AfterHostile: true, JSONFields: map[string][]string{"channel": {"D1"}, "thread_ts": {"1796764534.550449"}}, ExpiresAt: future,
	})
	afterHostileUnconstrained := makeCfg(TaintTrustOverride{
		Scope: "action", ActionMatch: "publish:post:https://chat.vendor.example/api/chat.postMessage",
		AfterHostile: true, ExpiresAt: future,
	})
	afterHostileExtended := afterHostileOneChan.Clone()
	afterHostileExtended.Taint.TrustOverrides[0].ExpiresAt = future.Add(time.Hour)

	if afterHostileOneChan.CanonicalPolicyHash() == afterHostileUnconstrained.CanonicalPolicyHash() {
		t.Fatal("policy hash must distinguish after_hostile with json_fields from unconstrained after_hostile")
	}
	if hasWarn(afterHostileOneChan, afterHostileOneChan.Clone()) {
		t.Fatal("unchanged after_hostile json_fields override must not warn")
	}
	if hasWarn(afterHostileUnconstrained, afterHostileOneChan) {
		t.Fatal("adding json_fields to after_hostile tightens override and must not warn")
	}
	if hasWarn(afterHostileTwoChan, afterHostileOneChan) {
		t.Fatal("narrowing after_hostile json_fields values must not warn")
	}
	if hasWarn(afterHostileOneChan, afterHostileThreadPinned) {
		t.Fatal("adding thread_ts to after_hostile json_fields tightens override and must not warn")
	}
	if !hasWarn(afterHostileThreadPinned, afterHostileOneChan) {
		t.Fatal("removing thread_ts from after_hostile json_fields must warn")
	}
	if !hasWarn(afterHostileOneChan, afterHostileTwoChan) {
		t.Fatal("widening after_hostile json_fields values must warn")
	}
	if !hasWarn(afterHostileOneChan, afterHostileUnconstrained) {
		t.Fatal("removing json_fields from after_hostile must warn")
	}
	if !hasWarn(oneChannel, afterHostileOneChan) {
		t.Fatal("enabling after_hostile on a json_fields override must warn")
	}
	var extendedMsg string
	for _, w := range ValidateReload(afterHostileOneChan, afterHostileExtended) {
		if w.Field == "taint.trust_overrides" {
			extendedMsg = w.Message
		}
	}
	if !strings.Contains(extendedMsg, "after_hostile=true") || !strings.Contains(extendedMsg, "json_fields=channel") || !strings.Contains(extendedMsg, "expires_at=") {
		t.Fatalf("after_hostile json_fields expiry warning = %q, want after_hostile=true, json_fields=channel, expires_at=", extendedMsg)
	}
}

func TestAfterHostileTaintReloadWarning(t *testing.T) {
	old := Defaults()
	old.Taint.TrustOverrides = []TaintTrustOverride{{
		Scope: "action", ActionMatch: "publish:post:https://api.vendor.example/v1/responses", ExpiresAt: time.Now().Add(time.Hour),
	}}
	active := old.Clone()
	active.Taint.TrustOverrides[0].AfterHostile = true
	if old.CanonicalPolicyHash() == active.CanonicalPolicyHash() {
		t.Fatal("changing after_hostile left the policy hash unchanged")
	}
	for _, tc := range []struct {
		name         string
		old, updated *Config
		warn         bool
	}{
		{"enable", old, active, true},
		{"switch to ordinary matcher", active, old, true},
		{"unchanged", active, active.Clone(), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var warned bool
			for _, w := range ValidateReload(tc.old, tc.updated) {
				if w.Field == "taint.trust_overrides" {
					if w.Disposition == ReloadWarningDispositionAdvisory {
						t.Fatalf("unexpected advisory warning: %+v", w)
					}
					if enabled := tc.updated.Taint.TrustOverrides[0].AfterHostile; enabled != strings.Contains(w.Message, "after_hostile=true") {
						t.Fatalf("warning does not describe the updated override: %+v", w)
					}
					warned = true
				}
			}
			if warned != tc.warn {
				t.Fatalf("warned = %t, want %t", warned, tc.warn)
			}
		})
	}
}
