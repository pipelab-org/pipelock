//go:build enterprise

// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Elastic-2.0
// Licensed under the Elastic License 2.0. See enterprise/LICENSE.

package enterprise

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/edition"
	"github.com/luckyPipewrench/pipelock/internal/edition/licenseclocktest"
	"github.com/luckyPipewrench/pipelock/internal/envelope"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

const (
	testProfileClaudeCode = "claude-code"
	testProfileDefault    = "_default"
	testProfileOnlyOne    = "only-one"
	testProfileCursor     = "cursor"
	testListenAddr        = ":8889"
	testListenAddr2       = ":8890"
)

func testConfig() *config.Config {
	cfg := config.Defaults()
	cfg.Internal = nil // disable SSRF checks (no DNS in unit tests)
	cfg.SSRF.IPAllowlist = []string{"127.0.0.0/8", "::1/128"}
	return cfg
}

func TestAgentRegistryLookup(t *testing.T) {
	cfg := testConfig()
	cfg.Agents = map[string]config.AgentProfile{
		testProfileClaudeCode: {Mode: config.ModeStrict},
		testProfileDefault:    {Mode: config.ModeAudit},
	}

	reg, err := NewAgentRegistry(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer reg.Close()

	// Known profile.
	agent := reg.Lookup(testProfileClaudeCode)
	if agent.Name != testProfileClaudeCode {
		t.Errorf("name = %q, want %s", agent.Name, testProfileClaudeCode)
	}
	if agent.Config.Mode != config.ModeStrict {
		t.Errorf("mode = %q, want strict", agent.Config.Mode)
	}

	// Unknown agent -> _default.
	agent = reg.Lookup("unknown-agent")
	if agent.Name != testProfileDefault {
		t.Errorf("name = %q, want %s", agent.Name, testProfileDefault)
	}
	if agent.Config.Mode != config.ModeAudit {
		t.Errorf("mode = %q, want audit", agent.Config.Mode)
	}

	// When no _default is configured, fallback uses base config.
	cfg2 := testConfig()
	cfg2.Mode = config.ModeBalanced
	cfg2.Agents = map[string]config.AgentProfile{
		testProfileOnlyOne: {Mode: config.ModeStrict},
	}
	reg2, err := NewAgentRegistry(cfg2)
	if err != nil {
		t.Fatal(err)
	}
	defer reg2.Close()
	fallback := reg2.Lookup("nonexistent")
	if fallback.Config.Mode != config.ModeBalanced {
		t.Errorf("fallback mode = %q, want balanced", fallback.Config.Mode)
	}
}

func TestAgentRegistryScannerConstructionFailures(t *testing.T) {
	t.Run("fallback", func(t *testing.T) {
		cfg := testConfig()
		cfg.DLP.SecretsFile = filepath.Join(t.TempDir(), "missing-secrets.txt")
		_, err := NewAgentRegistry(cfg)
		if err == nil || !strings.Contains(err.Error(), "fallback scanner") {
			t.Fatalf("error = %v, want fallback scanner failure", err)
		}
	})

	t.Run("agent", func(t *testing.T) {
		cfg := testConfig()
		cfg.DLP.SecretsFile = filepath.Join(t.TempDir(), "missing-secrets.txt")
		cfg.Agents = map[string]config.AgentProfile{testProfileClaudeCode: {Mode: config.ModeStrict}}
		_, err := NewAgentRegistry(cfg)
		if err == nil || !strings.Contains(err.Error(), `agent "claude-code" scanner`) {
			t.Fatalf("error = %v, want agent scanner failure", err)
		}
	})
}

func TestAgentRegistryPortLookup(t *testing.T) {
	cfg := testConfig()
	cfg.Agents = map[string]config.AgentProfile{
		testProfileClaudeCode: {
			Listeners: []string{testListenAddr},
			Mode:      config.ModeStrict,
		},
	}

	reg, err := NewAgentRegistry(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer reg.Close()

	name, ok := reg.ProfileForPort(testListenAddr)
	if !ok {
		t.Fatal("expected port mapping for", testListenAddr)
	}
	if name != testProfileClaudeCode {
		t.Errorf("port profile = %q, want %s", name, testProfileClaudeCode)
	}

	// Unregistered port returns false.
	_, ok = reg.ProfileForPort(":9999")
	if ok {
		t.Error("expected no mapping for unregistered port")
	}
}

func TestAgentRegistryPorts(t *testing.T) {
	cfg := testConfig()
	cfg.Agents = map[string]config.AgentProfile{
		testProfileClaudeCode: {
			Listeners: []string{testListenAddr, testListenAddr2},
			Mode:      config.ModeStrict,
		},
	}

	reg, err := NewAgentRegistry(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer reg.Close()

	ports := reg.Ports()
	if len(ports) != 2 {
		t.Fatalf("Ports() = %d entries, want 2", len(ports))
	}
	if ports[testListenAddr] != testProfileClaudeCode {
		t.Errorf("Ports()[%s] = %q, want %s", testListenAddr, ports[testListenAddr], testProfileClaudeCode)
	}
	if ports[testListenAddr2] != testProfileClaudeCode {
		t.Errorf("Ports()[%s] = %q, want %s", testListenAddr2, ports[testListenAddr2], testProfileClaudeCode)
	}

	// Verify the returned map is a copy (mutations don't affect registry).
	ports["injected"] = "bad"
	_, ok := reg.ProfileForPort("injected")
	if ok {
		t.Error("Ports() returned a reference to internal map, not a copy")
	}
}

func TestAgentRegistryNoAgents(t *testing.T) {
	cfg := testConfig()
	cfg.Mode = config.ModeBalanced
	cfg.Agents = nil

	reg, err := NewAgentRegistry(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer reg.Close()

	agent := reg.Lookup("anything")
	if agent.Name != edition.ProfileDefault {
		t.Errorf("name = %q, want %s", agent.Name, edition.ProfileDefault)
	}
	if agent.Config.Mode != config.ModeBalanced {
		t.Errorf("mode = %q, want balanced", agent.Config.Mode)
	}
	if agent.Scanner == nil {
		t.Error("expected non-nil scanner on fallback agent")
	}

	profiles := reg.Profiles()
	if len(profiles) != 0 {
		t.Errorf("expected 0 profiles, got %d: %v", len(profiles), profiles)
	}
}

func TestAgentRegistryProfiles(t *testing.T) {
	cfg := testConfig()
	cfg.Agents = map[string]config.AgentProfile{
		testProfileClaudeCode: {Mode: config.ModeStrict},
		testProfileCursor:     {Mode: config.ModeBalanced},
		testProfileDefault:    {Mode: config.ModeAudit},
	}

	reg, err := NewAgentRegistry(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer reg.Close()

	profiles := reg.Profiles()
	sort.Strings(profiles)
	expected := []string{testProfileDefault, testProfileClaudeCode, testProfileCursor}
	sort.Strings(expected)

	if len(profiles) != len(expected) {
		t.Fatalf("got %d profiles, want %d", len(profiles), len(expected))
	}
	for i, name := range profiles {
		if name != expected[i] {
			t.Errorf("profiles[%d] = %q, want %q", i, name, expected[i])
		}
	}
}

func TestAgentRegistryCloseIdempotent(t *testing.T) {
	cfg := testConfig()
	cfg.Agents = map[string]config.AgentProfile{
		testProfileClaudeCode: {Mode: config.ModeStrict},
	}

	reg, err := NewAgentRegistry(cfg)
	if err != nil {
		t.Fatal(err)
	}

	reg.Close()
	reg.Close() // should not panic
}

func TestAgentRegistryFallbackScannerNotNil(t *testing.T) {
	cfg := testConfig()

	reg, err := NewAgentRegistry(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer reg.Close()

	agent := reg.Lookup("anything")
	if agent.Scanner == nil {
		t.Error("expected non-nil scanner on fallback")
	}
	if agent.Config == nil {
		t.Error("expected non-nil config on fallback")
	}
}

func TestAgentRegistryFallbackUsesProvidedScanner(t *testing.T) {
	cfg := testConfig()
	cfg.Agents = nil

	baseScanner := scanner.MustNew(cfg)
	defer baseScanner.Close()

	reg, err := NewAgentRegistry(cfg, baseScanner)
	if err != nil {
		t.Fatal(err)
	}
	defer reg.Close()

	agent := reg.Lookup("anything")
	if agent.Scanner != baseScanner {
		t.Fatal("expected fallback agent to reuse provided base scanner")
	}
}

func TestAgentRegistryRejectsBadAgentScannerConfig(t *testing.T) {
	cfg := testConfig()
	cfg.Agents = map[string]config.AgentProfile{
		testProfileClaudeCode: {
			DLP: &config.AgentDLP{
				Patterns: []config.DLPPattern{
					{Name: "agent-bad-regex", Regex: "[invalid", Severity: "high"},
				},
			},
		},
	}

	reg, err := NewAgentRegistry(cfg)
	if err == nil {
		if reg != nil {
			reg.Close()
		}
		t.Fatal("expected bad agent scanner config to reject registry creation")
	}
	if !strings.Contains(err.Error(), `agent "claude-code" scanner`) {
		t.Fatalf("error = %v, want named agent scanner context", err)
	}
}

func TestAgentRegistryDefaultProfileOverridesFallback(t *testing.T) {
	cfg := testConfig()
	cfg.Mode = config.ModeBalanced
	cfg.Agents = map[string]config.AgentProfile{
		testProfileDefault: {Mode: config.ModeStrict},
	}

	reg, err := NewAgentRegistry(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer reg.Close()

	agent := reg.Lookup("nonexistent")
	if agent.Config.Mode != config.ModeStrict {
		t.Errorf("fallback mode = %q, want strict (_default profile should override base)", agent.Config.Mode)
	}
}

func TestAgentRegistryMatchCIDR(t *testing.T) {
	cfg := testConfig()
	cfg.Agents = map[string]config.AgentProfile{
		testProfileClaudeCode: {SourceCIDRs: []string{"10.0.0.0/24"}},
		testProfileCursor:     {SourceCIDRs: []string{"172.16.5.0/24", "192.168.1.0/24"}},
	}

	reg, err := NewAgentRegistry(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer reg.Close()

	tests := []struct {
		ip     string
		want   string
		wantOK bool
	}{
		{"10.0.0.42", testProfileClaudeCode, true},
		{"10.0.0.1", testProfileClaudeCode, true},
		{"172.16.5.100", testProfileCursor, true},
		{"192.168.1.1", testProfileCursor, true},
		{"8.8.8.8", "", false},    // no match
		{"10.0.1.1", "", false},   // outside /24
		{"172.16.6.1", "", false}, // wrong subnet
	}

	for _, tt := range tests {
		t.Run(tt.ip, func(t *testing.T) {
			ip := net.ParseIP(tt.ip)
			if ip == nil {
				t.Fatalf("failed to parse IP %q", tt.ip)
			}
			got, ok := reg.MatchCIDR(ip)
			if ok != tt.wantOK {
				t.Errorf("MatchCIDR(%s) ok = %v, want %v", tt.ip, ok, tt.wantOK)
			}
			if got != tt.want {
				t.Errorf("MatchCIDR(%s) = %q, want %q", tt.ip, got, tt.want)
			}
		})
	}
}

func TestAgentRegistryMatchCIDR_NoCIDRs(t *testing.T) {
	cfg := testConfig()
	cfg.Agents = map[string]config.AgentProfile{
		testProfileClaudeCode: {Mode: config.ModeStrict},
	}

	reg, err := NewAgentRegistry(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer reg.Close()

	_, ok := reg.MatchCIDR(net.ParseIP("10.0.0.1"))
	if ok {
		t.Error("expected no match when no CIDRs configured")
	}
}

func TestAgentRegistryLookup_ExpiredLicense(t *testing.T) {
	cfg := testConfig()
	cfg.Agents = map[string]config.AgentProfile{
		testProfileClaudeCode: {Mode: config.ModeStrict},
		testProfileDefault:    {Mode: config.ModeAudit},
	}
	// Simulate a license that expired 1 hour ago.
	cfg.LicenseExpiresAt = time.Now().Add(-1 * time.Hour).Unix()

	reg, err := NewAgentRegistry(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer reg.Close()

	// Non-default profile should fall back when license is expired.
	agent := reg.Lookup(testProfileClaudeCode)
	if agent.Name != testProfileDefault {
		t.Errorf("expired license: got profile %q, want %q (fallback)", agent.Name, testProfileDefault)
	}

	// _default profile should still work.
	agent = reg.Lookup(testProfileDefault)
	if agent.Name != testProfileDefault {
		t.Errorf("_default lookup failed: got %q", agent.Name)
	}
}

func TestAgentRegistryLookup_PerpetualLicense(t *testing.T) {
	cfg := testConfig()
	cfg.Agents = map[string]config.AgentProfile{
		testProfileClaudeCode: {Mode: config.ModeStrict},
	}
	cfg.LicenseExpiresAt = 0

	reg, err := NewAgentRegistry(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer reg.Close()

	agent := reg.Lookup(testProfileClaudeCode)
	if agent.Name != testProfileClaudeCode {
		t.Errorf("perpetual license: got profile %q, want %q", agent.Name, testProfileClaudeCode)
	}
}

func TestAgentRegistryLookupByName(t *testing.T) {
	cfg := testConfig()
	cfg.Agents = map[string]config.AgentProfile{
		testProfileClaudeCode: {Mode: config.ModeStrict},
		testProfileDefault:    {Mode: config.ModeAudit},
	}

	reg, err := NewAgentRegistry(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer reg.Close()

	// Known profile.
	ra, found := reg.LookupByName(testProfileClaudeCode)
	if !found {
		t.Error("expected found=true for known profile")
	}
	if ra.Name != testProfileClaudeCode {
		t.Errorf("name = %q, want %q", ra.Name, testProfileClaudeCode)
	}

	// Unknown profile.
	ra, found = reg.LookupByName("unknown")
	if found {
		t.Error("expected found=false for unknown profile")
	}
	if ra.Name != testProfileDefault {
		t.Errorf("fallback name = %q, want %q", ra.Name, testProfileDefault)
	}
}

func TestAgentRegistryLookupByName_ExpiredLicense(t *testing.T) {
	cfg := testConfig()
	cfg.Agents = map[string]config.AgentProfile{
		testProfileClaudeCode: {Mode: config.ModeStrict},
		testProfileDefault:    {Mode: config.ModeAudit},
	}
	// License expired 1 hour ago.
	cfg.LicenseExpiresAt = time.Now().Add(-1 * time.Hour).Unix()

	reg, err := NewAgentRegistry(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer reg.Close()

	// Non-default profile should fall back when license expired.
	ra, found := reg.LookupByName(testProfileClaudeCode)
	if found {
		t.Error("expected found=false for expired non-default profile")
	}
	if ra.Name != testProfileDefault {
		t.Errorf("expired: got %q, want fallback %q", ra.Name, testProfileDefault)
	}

	// _default should still resolve.
	ra, found = reg.LookupByName(testProfileDefault)
	if !found {
		t.Error("expected found=true for _default even with expired license")
	}
	if ra.Name != testProfileDefault {
		t.Errorf("_default: got %q", ra.Name)
	}
}

func TestAgentRegistryResolveFromRequest_ContextOverride(t *testing.T) {
	cfg := testConfig()
	cfg.Agents = map[string]config.AgentProfile{
		testProfileClaudeCode: {Mode: config.ModeStrict},
	}

	reg, err := NewAgentRegistry(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer reg.Close()

	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://example.com", nil)
	ctx := edition.WithAgentOverride(r.Context(), testProfileClaudeCode)
	r = r.WithContext(ctx)

	ra, id := reg.ResolveFromRequest(r.Context(), r, cfg, nil)
	if id.Profile != testProfileClaudeCode {
		t.Errorf("profile = %q, want %q", id.Profile, testProfileClaudeCode)
	}
	if ra.Name != testProfileClaudeCode {
		t.Errorf("name = %q, want %q", ra.Name, testProfileClaudeCode)
	}
	// A listener-bound identity is infrastructure-set and spoof-proof; the
	// grade must say so or every downstream identity consumer (OCSF/CEF
	// identity fields, CEE/DoW state keys, the audit log) treats the
	// strongest identity path as untrusted.
	if id.Auth != envelope.ActorAuthBound {
		t.Errorf("auth = %q, want %q", id.Auth, envelope.ActorAuthBound)
	}
}

func TestAgentRegistryResolveFromRequest_ContextOverrideBeatsSpoofedHeader(t *testing.T) {
	cfg := testConfig()
	cfg.Agents = map[string]config.AgentProfile{
		testProfileClaudeCode: {Mode: config.ModeStrict},
		testProfileCursor:     {Mode: config.ModeBalanced},
	}

	reg, err := NewAgentRegistry(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer reg.Close()

	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://example.com", nil)
	r.Header.Set(edition.AgentHeader, testProfileCursor)
	r = r.WithContext(edition.WithAgentOverride(r.Context(), testProfileClaudeCode))

	_, id := reg.ResolveFromRequest(r.Context(), r, cfg, nil)
	if id.Name != testProfileClaudeCode {
		t.Errorf("name = %q, want listener-bound %q despite spoofed header", id.Name, testProfileClaudeCode)
	}
	if id.Auth != envelope.ActorAuthBound {
		t.Errorf("auth = %q, want %q", id.Auth, envelope.ActorAuthBound)
	}
}

func TestAgentRegistryResolveFromRequest_CIDR(t *testing.T) {
	cfg := testConfig()
	cfg.Agents = map[string]config.AgentProfile{
		testProfileClaudeCode: {SourceCIDRs: []string{"10.0.0.0/24"}},
	}

	reg, err := NewAgentRegistry(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer reg.Close()

	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://example.com", nil)
	r.RemoteAddr = "10.0.0.42:12345"
	// A caller-supplied header must not outrank the operator's network mapping.
	r.Header.Set(edition.AgentHeader, testProfileCursor)

	ra, id := reg.ResolveFromRequest(context.Background(), r, cfg, nil)
	if id.Profile != testProfileClaudeCode {
		t.Errorf("profile = %q, want %q", id.Profile, testProfileClaudeCode)
	}
	if ra.Name != testProfileClaudeCode {
		t.Errorf("name = %q, want %q", ra.Name, testProfileClaudeCode)
	}
	// The identity came from the connection's source address matched against
	// operator config, not from anything the caller wrote into the request.
	if id.Auth != envelope.ActorAuthBound {
		t.Errorf("auth = %q, want %q", id.Auth, envelope.ActorAuthBound)
	}
}

func TestAgentRegistryResolveFromRequest_Header(t *testing.T) {
	cfg := testConfig()
	cfg.Agents = map[string]config.AgentProfile{
		testProfileClaudeCode: {Mode: config.ModeAudit},
		testProfileDefault:    {Mode: config.ModeStrict},
	}

	reg, err := NewAgentRegistry(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer reg.Close()

	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://example.com", nil)
	r.Header.Set(edition.AgentHeader, testProfileClaudeCode)

	ra, id := reg.ResolveFromRequest(context.Background(), r, cfg, nil)
	if id.Name != testProfileClaudeCode {
		t.Errorf("name = %q, want claimed name %q retained for attribution", id.Name, testProfileClaudeCode)
	}
	if id.Profile != testProfileDefault {
		t.Errorf("profile = %q, want fallback %q", id.Profile, testProfileDefault)
	}
	if ra.Name != testProfileDefault {
		t.Errorf("resolved policy = %q, want fallback %q", ra.Name, testProfileDefault)
	}
	if ra.Config.Mode != config.ModeStrict {
		t.Errorf("resolved mode = %q, want fallback strict policy", ra.Config.Mode)
	}
	// Self-declared, even though the name matches a configured profile.
	if id.Auth != envelope.ActorAuthMatched {
		t.Errorf("auth = %q, want %q", id.Auth, envelope.ActorAuthMatched)
	}
}

func TestAgentRegistryResolveFromRequest_CallerNameRotationSharesFallbackBudget(t *testing.T) {
	cfg := testConfig()
	cfg.Agents = map[string]config.AgentProfile{
		"caller-a":         {Mode: config.ModeAudit},
		"caller-b":         {Mode: config.ModeAudit},
		testProfileDefault: {Budget: config.BudgetConfig{MaxRequestsPerSession: 1, WindowMinutes: 60}},
	}

	reg, err := NewAgentRegistry(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer reg.Close()

	resolve := func(name string) (*edition.ResolvedAgent, edition.AgentIdentity) {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://example.com", nil)
		req.Header.Set(edition.AgentHeader, name)
		return reg.ResolveFromRequest(req.Context(), req, cfg, nil)
	}

	first, firstID := resolve("caller-a")
	second, secondID := resolve("caller-b")
	if firstID.Name == secondID.Name || first != second || first.Budget != second.Budget {
		t.Fatalf("rotated attribution did not share fallback policy and budget: first=%+v second=%+v", firstID, secondID)
	}
	if err := first.Budget.RecordRequest("example.com", 0); err != nil {
		t.Fatalf("record first fallback request: %v", err)
	}
	if err := second.Budget.CheckAdmission("example.com"); err == nil {
		t.Fatal("caller-controlled name rotation obtained a fresh fallback budget")
	}
}

func TestAgentRegistryResolveFromRequest_QueryCannotSelectPolicy(t *testing.T) {
	cfg := testConfig()
	cfg.Agents = map[string]config.AgentProfile{
		testProfileClaudeCode: {Mode: config.ModeAudit},
		testProfileDefault:    {Mode: config.ModeStrict},
	}

	reg, err := NewAgentRegistry(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer reg.Close()

	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://example.com?agent="+testProfileClaudeCode, nil)
	ra, id := reg.ResolveFromRequest(r.Context(), r, cfg, nil)
	if id.Name != testProfileClaudeCode || id.Auth != envelope.ActorAuthMatched {
		t.Fatalf("identity = %+v, want matched claimed name retained for attribution", id)
	}
	if id.Profile != testProfileDefault || ra.Name != testProfileDefault || ra.Config.Mode != config.ModeStrict {
		t.Fatalf("policy identity = %+v, resolved = %q mode = %q; want strict fallback", id, ra.Name, ra.Config.Mode)
	}
	if method, policy, caller := id.AttributionFor(ra).Fields(); method != "query" || policy != "fallback" || caller != "unverified" {
		t.Errorf("matched query attribution = %q / %q / %q", method, policy, caller)
	}
}

func TestAgentRegistryResolveFromRequest_BoundDefaultSelectsPolicy(t *testing.T) {
	cfg := testConfig()
	cfg.DefaultAgentIdentity = testProfileClaudeCode
	cfg.BindDefaultAgentIdentity = true
	cfg.Agents = map[string]config.AgentProfile{
		testProfileClaudeCode: {Mode: config.ModeStrict},
		testProfileCursor:     {Mode: config.ModeAudit},
	}

	reg, err := NewAgentRegistry(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer reg.Close()

	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://example.com", nil)
	r.Header.Set(edition.AgentHeader, "unknown-agent")
	ra, id := reg.ResolveFromRequest(r.Context(), r, cfg, nil)
	if id.Auth != envelope.ActorAuthConfigDefault || id.Profile != testProfileClaudeCode {
		t.Fatalf("identity = %+v, want config-default profile %q", id, testProfileClaudeCode)
	}
	if ra.Name != testProfileClaudeCode || ra.Config.Mode != config.ModeStrict {
		t.Fatalf("resolved = %q mode = %q, want bound default strict profile", ra.Name, ra.Config.Mode)
	}

	// A known request-supplied profile cannot suppress the operator-bound
	// default identity or its policy.
	r.Header.Set(edition.AgentHeader, testProfileCursor)
	ra, id = reg.ResolveFromRequest(r.Context(), r, cfg, nil)
	if id.Name != testProfileClaudeCode || id.Auth != envelope.ActorAuthConfigDefault || id.Profile != testProfileClaudeCode {
		t.Fatalf("known claimed identity = %+v, want bound-default identity and profile %q", id, testProfileClaudeCode)
	}
	if ra.Name != testProfileClaudeCode || ra.Config.Mode != config.ModeStrict {
		t.Fatalf("known claim resolved = %q mode = %q, want bound default strict policy", ra.Name, ra.Config.Mode)
	}
	if method, policy, caller := id.AttributionFor(ra).Fields(); method != "config_default" || policy != "named_profile" || caller != "unverified" {
		t.Errorf("bound default attribution = %q / %q / %q", method, policy, caller)
	}
}

func TestAgentRegistryResolveFromRequest_Fallback(t *testing.T) {
	cfg := testConfig()
	cfg.Agents = map[string]config.AgentProfile{
		testProfileClaudeCode: {Mode: config.ModeStrict},
	}

	reg, err := NewAgentRegistry(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer reg.Close()

	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://example.com", nil)
	// No override, no CIDR match, no header.

	ra, id := reg.ResolveFromRequest(context.Background(), r, cfg, nil)
	if id.Profile != edition.ProfileDefault {
		t.Errorf("profile = %q, want %q", id.Profile, edition.ProfileDefault)
	}
	if ra.Name != edition.ProfileDefault {
		t.Errorf("name = %q, want %q", ra.Name, edition.ProfileDefault)
	}
	if id.Auth != envelope.ActorAuthSelfDeclared {
		t.Errorf("auth = %q, want %q", id.Auth, envelope.ActorAuthSelfDeclared)
	}
}

func TestAgentRegistryResolveFromRequest_ExpiredProfileIsNotBound(t *testing.T) {
	// An expired license makes Lookup fall back to _default. The identity
	// must fall with it. A listener, source mapping or configured default
	// keeps its selection method even when the profile loses its grade.
	cases := []struct {
		name, method string
		setup        func(r *http.Request) *http.Request
	}{
		{"listener", "listener", func(r *http.Request) *http.Request {
			return r.WithContext(edition.WithAgentOverride(r.Context(), testProfileClaudeCode))
		}},
		{"cidr", "source_ip", func(r *http.Request) *http.Request {
			r.RemoteAddr = "10.0.0.42:12345"
			return r
		}},
		{"bound default", "config_default", func(r *http.Request) *http.Request {
			r.Header.Set(edition.AgentHeader, "caller-label")
			return r
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := testConfig()
			cfg.DefaultAgentIdentity = testProfileClaudeCode
			cfg.BindDefaultAgentIdentity = true
			cfg.Agents = map[string]config.AgentProfile{
				testProfileClaudeCode: {Mode: config.ModeStrict, SourceCIDRs: []string{"10.0.0.0/24"}},
				testProfileDefault:    {Mode: config.ModeAudit},
			}
			cfg.LicenseExpiresAt = time.Now().Add(-1 * time.Hour).Unix()

			reg, err := NewAgentRegistry(cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer reg.Close()

			r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://example.com", nil)
			r = tc.setup(r)

			ra, id := reg.ResolveFromRequest(r.Context(), r, cfg, nil)
			if ra.Name != testProfileDefault {
				t.Fatalf("resolved = %q, want fallback %q", ra.Name, testProfileDefault)
			}
			if id.Profile != testProfileDefault {
				t.Errorf("id.Profile = %q, want fallback %q", id.Profile, testProfileDefault)
			}
			if id.Name != testProfileClaudeCode {
				t.Errorf("id.Name = %q, want matched mapping %q kept for audit", id.Name, testProfileClaudeCode)
			}
			if id.Auth != envelope.ActorAuthUnknown {
				t.Errorf("auth = %q, want %q after expiry fallback", id.Auth, envelope.ActorAuthUnknown)
			}
			method, policy, caller := id.AttributionFor(ra).Fields()
			if method != tc.method || policy != "fallback" || caller != "unverified" {
				t.Errorf("expired attribution = %q / %q / %q", method, policy, caller)
			}
		})
	}
}

func TestAgentRegistryNilClose(t *testing.T) {
	var reg *AgentRegistry
	reg.Close() // should not panic
}

func TestAgentRegistryBudgetIntegration(t *testing.T) {
	cfg := testConfig()
	cfg.Agents = map[string]config.AgentProfile{
		testProfileClaudeCode: {
			Mode: config.ModeStrict,
			Budget: config.BudgetConfig{
				MaxRequestsPerSession: 5,
				WindowMinutes:         60,
			},
		},
	}

	reg, err := NewAgentRegistry(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer reg.Close()

	agent := reg.Lookup(testProfileClaudeCode)
	if agent.Budget == nil {
		t.Fatal("expected non-nil budget for agent with budget config")
	}

	// Budget should work through the BudgetChecker interface.
	if err := agent.Budget.CheckAdmission("example.com"); err != nil {
		t.Fatalf("first admission should succeed: %v", err)
	}
}

func TestAgentRegistryNoBudget(t *testing.T) {
	cfg := testConfig()
	cfg.Agents = map[string]config.AgentProfile{
		testProfileClaudeCode: {Mode: config.ModeStrict},
	}

	reg, err := NewAgentRegistry(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer reg.Close()

	agent := reg.Lookup(testProfileClaudeCode)
	if agent.Budget != edition.NoopBudget {
		t.Errorf("expected NoopBudget when no budget config, got %T", agent.Budget)
	}
}

// TestAgentRegistryNamedAgentAddressAllowlistSurvivesMerge proves that a
// licensed named agent's allowed_addresses survive MergeAgentProfile's
// deep copy. LicenseAgentsFeature is a runtime-only (yaml:"-") bit, so the
// deep-copy round-trip drops it unless explicitly preserved; without that
// preservation the per-agent scanner treats the licensed agent as unlicensed
// and silently disables the paid address-protection allowlist.
func TestAgentRegistryNamedAgentAddressAllowlistSurvivesMerge(t *testing.T) {
	cfg := testConfig()
	cfg.LicenseAgentsFeature = true
	cfg.AddressProtection.Enabled = true
	cfg.AddressProtection.Action = config.ActionBlock
	cfg.AddressProtection.UnknownAction = config.ActionAllow
	cfg.AddressProtection.Similarity.PrefixLength = 4
	cfg.AddressProtection.Similarity.SuffixLength = 4
	eth := true
	off := false
	cfg.AddressProtection.Chains.ETH = &eth
	cfg.AddressProtection.Chains.BTC = &off
	cfg.AddressProtection.Chains.SOL = &off
	cfg.AddressProtection.Chains.BNB = &off
	cfg.Agents = map[string]config.AgentProfile{
		"trader": {
			AllowedAddresses: []string{"0x742d35cc6634c0532925a3b844bc9e7595f2bd3e"},
		},
	}

	reg, err := NewAgentRegistry(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer reg.Close()

	agent := reg.Lookup("trader")
	if agent == nil || agent.Scanner == nil {
		t.Fatal("expected resolved scanner for trader")
	}
	ck := agent.Scanner.AddressChecker()
	if ck == nil {
		t.Fatal("expected non-nil address checker")
	}
	// Lookalike of the allowlisted address (same prefix/suffix, swapped middle):
	// the canonical address-substitution attack the allowlist defends against.
	body := `{"to": "0x742daaaaaaaaaaaaaaaaaaaaaaaaaaaaaaf2bd3e"}`
	if res := ck.CheckText(body, "trader"); len(res.Findings) == 0 {
		t.Fatal("licensed named-agent allowed_addresses was dropped by merge: no lookalike finding")
	}
}

func TestAgentRegistryLookupUsesLicenseClock(t *testing.T) {
	clk := licenseclocktest.Install(t, time.Now().Add(-licenseclocktest.WallOffset))
	cfg := testConfig()
	cfg.Agents = map[string]config.AgentProfile{
		"client": {Mode: config.ModeStrict}, testProfileDefault: {Mode: config.ModeAudit},
	}
	cfg.LicenseExpiresAt = clk.Now().Add(time.Hour).Unix()
	reg, err := NewAgentRegistry(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer reg.Close()
	if _, ok := reg.LookupByName("client"); !ok {
		t.Fatal("future profile refused before license-clock expiry")
	}
	// License deadlines are whole Unix seconds. The expiry second itself is
	// still allowed; the following second is not. See LookupByName.
	clk.Advance(time.Hour)
	if _, ok := reg.LookupByName("client"); !ok {
		t.Fatal("named profile refused during the expiry second")
	}
	clk.Advance(time.Second)
	if agent, ok := reg.LookupByName("client"); ok || agent != reg.Fallback() {
		t.Fatal("expired profile did not fall back")
	}
	if _, ok := reg.LookupByName(testProfileDefault); !ok {
		t.Fatal("expiry removed the default profile")
	}
}
