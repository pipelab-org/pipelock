// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"net/url"
	"slices"
	"strings"
	"testing"
)

func TestValidateTaintMCPHTTPEndpoints(t *testing.T) {
	t.Run("valid endpoints", func(t *testing.T) {
		cfg := Defaults()
		cfg.Taint.MCPHTTPEndpoints = []string{
			"https://mcp.vendor.example/mcp",
			"https://relay.internal.example:8443/v1/mcp",
			"http://127.0.0.1:9000/mcp",
			"https://[::1]:8443/mcp",
		}
		if err := cfg.Validate(); err != nil {
			t.Fatalf("expected valid config, got: %v", err)
		}
	})

	invalid := []struct {
		name     string
		endpoint string
		wantErr  string
	}{
		{"empty", "", "non-empty"},
		{"leading whitespace", " https://mcp.vendor.example/mcp", "whitespace"},
		{"wildcard host", "https://*.vendor.example/mcp", "wildcards"},
		{"wildcard path", "https://mcp.vendor.example/*", "wildcards"},
		{"query string", "https://mcp.vendor.example/mcp?mode=cli", "query string"},
		{"fragment", "https://mcp.vendor.example/mcp#frag", "fragment"},
		{"userinfo", "https://user:pass@mcp.vendor.example/mcp", "userinfo"},
		{"non-http scheme", "wss://mcp.vendor.example/mcp", "http or https"},
		{"missing path", "https://mcp.vendor.example", "clean path"},
		{"dotdot path", "https://mcp.vendor.example/a/../mcp", "clean path"},
		{"double slash path", "https://mcp.vendor.example//mcp", "clean path"},
		{"percent encoded path", "https://mcp.vendor.example/%6dcp", "clean path"},
		{"trailing dot host", "https://mcp.vendor.example./mcp", "invalid host"},
		{"invalid port", "https://mcp.vendor.example:99999/mcp", "invalid port"},
	}
	for _, tc := range invalid {
		t.Run(tc.name, func(t *testing.T) {
			cfg := Defaults()
			cfg.Taint.MCPHTTPEndpoints = []string{tc.endpoint}
			err := cfg.Validate()
			if err == nil {
				t.Fatalf("expected error for %q, got nil", tc.endpoint)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("expected error containing %q, got: %v", tc.wantErr, err)
			}
		})
	}

	t.Run("duplicate canonical endpoints rejected", func(t *testing.T) {
		cfg := Defaults()
		cfg.Taint.MCPHTTPEndpoints = []string{
			"https://mcp.vendor.example/mcp",
			"HTTPS://MCP.VENDOR.EXAMPLE:443/mcp",
		}
		err := cfg.Validate()
		if err == nil || !strings.Contains(err.Error(), "duplicates") {
			t.Fatalf("expected duplicate error, got: %v", err)
		}
	})
}

func TestTaintConfigMatchesMCPHTTPEndpoint(t *testing.T) {
	cfg := Defaults()
	cfg.Taint.MCPHTTPEndpoints = []string{
		"https://mcp.vendor.example/mcp",
		"https://relay.internal.example:8443/v1/mcp",
		"http://mcp.local.example:80/mcp",
	}

	cases := []struct {
		name string
		raw  string
		want bool
	}{
		{"exact match", "https://mcp.vendor.example/mcp", true},
		{"explicit default https port", "https://mcp.vendor.example:443/mcp", true},
		{"uppercase host and scheme", "HTTPS://MCP.VENDOR.EXAMPLE/mcp", true},
		{"incoming query params allowed", "https://mcp.vendor.example/mcp?mode=cli&readonly=true", true},
		{"non-default port match", "https://relay.internal.example:8443/v1/mcp", true},
		{"non-default port mismatch", "https://relay.internal.example/v1/mcp", false},
		{"explicit default http port", "http://mcp.local.example/mcp", true},
		{"scheme mismatch", "http://mcp.vendor.example/mcp", false},
		{"subpath mismatch", "https://mcp.vendor.example/mcp/extra", false},
		{"different path", "https://mcp.vendor.example/api", false},
		{"userinfo rejected", "https://u:p@mcp.vendor.example/mcp", false},
		{"dotdot path rejected", "https://mcp.vendor.example/a/../mcp", false},
		{"double slash rejected", "https://mcp.vendor.example//mcp", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			u, err := url.Parse(tc.raw)
			if err != nil {
				t.Fatalf("url.Parse(%q): %v", tc.raw, err)
			}
			if got := cfg.Taint.MatchesMCPHTTPEndpoint(u); got != tc.want {
				t.Fatalf("MatchesMCPHTTPEndpoint(%q) = %v, want %v", tc.raw, got, tc.want)
			}
		})
	}
}

func TestTaintMCPHTTPEndpointsCloneAndReloadWarnings(t *testing.T) {
	oldCfg := Defaults()
	oldCfg.Taint.Enabled = true
	oldCfg.Taint.MCPHTTPEndpoints = []string{"https://mcp.vendor.example/mcp"}

	cloned := oldCfg.Clone()
	cloned.Taint.MCPHTTPEndpoints[0] = "https://other.example/mcp"
	if oldCfg.Taint.MCPHTTPEndpoints[0] != "https://mcp.vendor.example/mcp" {
		t.Fatalf("Clone aliased Taint.MCPHTTPEndpoints")
	}

	// Canonical equivalent spelling should not warn.
	sameCfg := oldCfg.Clone()
	sameCfg.Taint.MCPHTTPEndpoints = []string{"HTTPS://MCP.VENDOR.EXAMPLE:443/mcp"}
	warnings := ValidateReload(oldCfg, sameCfg)
	for _, w := range warnings {
		if w.Field == "taint.mcp_http_endpoints" {
			t.Fatalf("unexpected reload warning for canonical equivalent endpoint: %+v", w)
		}
	}

	// Adding a new endpoint should warn.
	addedCfg := oldCfg.Clone()
	addedCfg.Taint.MCPHTTPEndpoints = append(slices.Clone(oldCfg.Taint.MCPHTTPEndpoints), "https://relay.internal.example/mcp")
	warnings = ValidateReload(oldCfg, addedCfg)
	found := false
	for _, w := range warnings {
		if w.Field == "taint.mcp_http_endpoints" && strings.Contains(w.Message, "https://relay.internal.example/mcp") {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected reload warning for added taint.mcp_http_endpoints, got: %+v", warnings)
	}
}

func TestTaintMCPHTTPEndpointsCanonicalPolicyHash(t *testing.T) {
	hashOf := func(endpoints ...string) string {
		t.Helper()
		cfg := Defaults()
		cfg.Taint.Enabled = true
		cfg.Taint.MCPHTTPEndpoints = endpoints
		return cfg.CanonicalPolicyHash()
	}
	base := hashOf("https://mcp.vendor.example/mcp", "https://relay.internal.example:8443/v1/mcp")
	if got := hashOf("HTTPS://RELAY.INTERNAL.EXAMPLE:8443/v1/mcp", "https://mcp.vendor.example:443/mcp"); got != base {
		t.Fatalf("reordered canonical-equivalent endpoints changed the policy hash")
	}
	if got := hashOf("https://mcp.vendor.example/mcp"); got == base {
		t.Fatalf("removing an endpoint did not change the policy hash")
	}
	if got := hashOf("https://mcp.vendor.example/MCP", "https://relay.internal.example:8443/v1/mcp"); got == base {
		t.Fatalf("a case-sensitive path change did not change the policy hash")
	}
}
