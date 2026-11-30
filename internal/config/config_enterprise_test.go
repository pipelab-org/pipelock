//go:build enterprise

// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Elastic-2.0
// Licensed under the Elastic License 2.0. See enterprise/LICENSE.

package config_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	_ "github.com/luckyPipewrench/pipelock/enterprise/testinit"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/license"
)

// testLicenseKeyPair generates an Ed25519 keypair and a valid signed license
// token for testing. Returns the token string and the hex-encoded public key.
func testLicenseKeyPair(t *testing.T) (token, pubKeyHex string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	lic := license.License{
		ID:        "lic_test",
		Email:     "test@example.com",
		IssuedAt:  time.Now().Unix(),
		ExpiresAt: time.Now().Add(365 * 24 * time.Hour).Unix(),
		Features:  []string{license.FeatureAgents},
	}
	tok, err := license.Issue(lic, priv)
	if err != nil {
		t.Fatal(err)
	}
	return tok, hex.EncodeToString(pub)
}

// TestAgentProfileParsing tests YAML parsing of the agents section.
// Enterprise-gated because Load() calls EnforceLicenseGateFunc, which strips
// non-default agents when no valid license is present.
func TestAgentProfileParsing(t *testing.T) {
	token, pubHex := testLicenseKeyPair(t)
	yamlContent := "mode: balanced\nlicense_key: " + token + "\nlicense_public_key: " + pubHex + "\n" + `agents:
  claude-code:
    mode: strict
    enforce: true
    api_allowlist:
      - github.com
    dlp:
      include_defaults: true
      patterns:
        - name: "Internal Token"
          regex: "int_tok_[A-Za-z0-9]{32}"
          severity: critical
    budget:
      max_requests_per_session: 500
      max_bytes_per_session: 10485760
      max_unique_domains_per_session: 50
      window_minutes: 60
  _default:
    mode: balanced
    budget:
      max_unique_domains_per_session: 25
`
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(path, []byte(yamlContent), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}

	if len(cfg.Agents) != 2 {
		t.Fatalf("expected 2 agents, got %d", len(cfg.Agents))
	}

	cc := cfg.Agents["claude-code"]
	if cc.Mode != config.ModeStrict {
		t.Errorf("claude-code mode = %q, want strict", cc.Mode)
	}
	if cc.Enforce == nil || !*cc.Enforce {
		t.Error("claude-code enforce should be true")
	}
	if len(cc.APIAllowlist) != 1 || cc.APIAllowlist[0] != "github.com" {
		t.Errorf("claude-code api_allowlist = %v, want [github.com]", cc.APIAllowlist)
	}
	if cc.DLP == nil {
		t.Fatal("claude-code dlp should not be nil")
	}
	if cc.DLP.IncludeDefaults == nil || !*cc.DLP.IncludeDefaults {
		t.Error("claude-code dlp.include_defaults should be true")
	}
	if len(cc.DLP.Patterns) != 1 {
		t.Fatalf("expected 1 dlp pattern, got %d", len(cc.DLP.Patterns))
	}
	if cc.DLP.Patterns[0].Name != "Internal Token" {
		t.Errorf("dlp pattern name = %q, want %q", cc.DLP.Patterns[0].Name, "Internal Token")
	}
	if cc.Budget.MaxRequestsPerSession != 500 {
		t.Errorf("budget.max_requests = %d, want 500", cc.Budget.MaxRequestsPerSession)
	}
	if cc.Budget.MaxBytesPerSession != 10485760 {
		t.Errorf("budget.max_bytes = %d, want 10485760", cc.Budget.MaxBytesPerSession)
	}
	if cc.Budget.MaxUniqueDomainsPerSession != 50 {
		t.Errorf("budget.max_unique_domains = %d, want 50", cc.Budget.MaxUniqueDomainsPerSession)
	}
	if cc.Budget.WindowMinutes != 60 {
		t.Errorf("budget.window_minutes = %d, want 60", cc.Budget.WindowMinutes)
	}

	def := cfg.Agents["_default"]
	if def.Mode != config.ModeBalanced {
		t.Errorf("_default mode = %q, want balanced", def.Mode)
	}
	if def.Budget.MaxUniqueDomainsPerSession != 25 {
		t.Errorf("_default budget.max_unique_domains = %d, want 25", def.Budget.MaxUniqueDomainsPerSession)
	}
	if def.Budget.MaxRequestsPerSession != 0 {
		t.Errorf("_default budget.max_requests should be 0, got %d", def.Budget.MaxRequestsPerSession)
	}
}

func TestLoadBytes_RejectsInvalidNamedAgentSandboxBeforeLicenseGate(t *testing.T) {
	_, err := config.LoadBytes([]byte(`
agents:
  worker:
    sandbox:
      best_effort: true
`))
	if err == nil || !strings.Contains(err.Error(), "agents.worker.sandbox: best_effort_reason is required") {
		t.Fatalf("LoadBytes() error = %v, want named agent sandbox authorization refusal before license gating", err)
	}
}

// Integration tests: Validate() calls ValidateAgentsFunc hook.

func TestValidateAgentsDuplicateListeners(t *testing.T) {
	cfg := config.Defaults()
	cfg.Agents = map[string]config.AgentProfile{
		"a": {Listeners: []string{":8889"}},
		"b": {Listeners: []string{":8889"}},
	}
	err := cfg.Validate()
	if err == nil {
		t.Fatal("expected validation error for duplicate listener")
	}
	if !strings.Contains(err.Error(), "collides") {
		t.Errorf("error should mention collision, got: %v", err)
	}
}

func TestValidateAgentsDuplicateListenerWithMain(t *testing.T) {
	cfg := config.Defaults()
	cfg.Agents = map[string]config.AgentProfile{
		"a": {Listeners: []string{config.DefaultListen}},
	}
	err := cfg.Validate()
	if err == nil {
		t.Fatal("expected validation error for listener colliding with main listen")
	}
	if !strings.Contains(err.Error(), "collides") {
		t.Errorf("error should mention collision, got: %v", err)
	}
}

func TestValidateAgentsInvalidMode(t *testing.T) {
	cfg := config.Defaults()
	cfg.Agents = map[string]config.AgentProfile{
		"bad-agent": {Mode: "invalid_mode"},
	}
	err := cfg.Validate()
	if err == nil {
		t.Fatal("expected validation error for invalid agent mode")
	}
	if !strings.Contains(err.Error(), "bad-agent") {
		t.Errorf("error should mention agent name, got: %v", err)
	}
}

func TestValidateAgentsEmptyName(t *testing.T) {
	cfg := config.Defaults()
	cfg.Agents = map[string]config.AgentProfile{
		"": {Mode: config.ModeStrict},
	}
	err := cfg.Validate()
	if err == nil {
		t.Fatal("expected validation error for empty agent name")
	}
}

func TestValidateAgentsValidConfig(t *testing.T) {
	cfg := config.Defaults()
	cfg.Agents = map[string]config.AgentProfile{
		"agent-a": {
			Listeners:    []string{":8889"},
			Mode:         config.ModeStrict,
			APIAllowlist: []string{"github.com"},
		},
		"agent-b": {
			Listeners: []string{":8890"},
			Mode:      config.ModeAudit,
		},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestValidateAgentsNegativeBudget(t *testing.T) {
	fields := []struct {
		name   string
		modify func(*config.BudgetConfig)
	}{
		{"max_requests_per_session", func(b *config.BudgetConfig) { b.MaxRequestsPerSession = -1 }},
		{"max_bytes_per_session", func(b *config.BudgetConfig) { b.MaxBytesPerSession = -1 }},
		{"max_unique_domains_per_session", func(b *config.BudgetConfig) { b.MaxUniqueDomainsPerSession = -1 }},
		{"window_minutes", func(b *config.BudgetConfig) { b.WindowMinutes = -1 }},
	}
	for _, tt := range fields {
		t.Run(tt.name, func(t *testing.T) {
			cfg := config.Defaults()
			budget := config.BudgetConfig{}
			tt.modify(&budget)
			cfg.Agents = map[string]config.AgentProfile{
				"test": {Budget: budget},
			}
			err := cfg.Validate()
			if err == nil {
				t.Fatalf("expected validation error for negative %s", tt.name)
			}
		})
	}
}

func TestValidateAgentSourceCIDRsInvalid(t *testing.T) {
	cfg := config.Defaults()
	cfg.Agents = map[string]config.AgentProfile{
		"agent-a": {SourceCIDRs: []string{"not-a-cidr"}},
	}
	err := cfg.Validate()
	if err == nil {
		t.Fatal("expected validation error for invalid CIDR")
	}
}

func TestValidateAgentsNegativeRateLimits(t *testing.T) {
	cfg := config.Defaults()
	cfg.Agents = map[string]config.AgentProfile{
		"bad-agent": {
			RateLimit: &config.AgentRateLimit{
				MaxRequestsPerMinute: -1,
			},
		},
	}
	cfg.ApplyDefaults()
	err := cfg.Validate()
	if err == nil {
		t.Fatal("expected validation error for negative rate limit")
	}
	if !strings.Contains(err.Error(), "max_requests_per_minute must be >= 0") {
		t.Errorf("unexpected error: %v", err)
	}
}

// Integration tests: Load() calls EnforceLicenseGateFunc hook.

func TestLicenseGateViaLoad(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "cfg.yaml")
	data := "mode: balanced\nagents:\n  claude-code:\n    mode: audit\n"
	if err := os.WriteFile(cfgPath, []byte(data), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Agents != nil {
		t.Error("agents should be disabled by license gate when loaded without license_key")
	}
}

func TestLoadRejectsReservedDoWLimitBeforeLicenseGate(t *testing.T) {
	_, err := config.LoadBytes([]byte(`
agents:
  unlicensed-agent:
    budget:
      max_concurrent_tool_calls: 3
`))
	if err == nil {
		t.Fatal("reserved DoW limit passed after license gate stripped the named agent")
	}
	for _, want := range []string{"agents.unlicensed-agent.budget", "max_concurrent_tool_calls", "not yet enforced", "Unset it"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error = %q, want substring %q", err, want)
		}
	}
}

func TestLicenseGateViaLoad_WithValidToken(t *testing.T) {
	token, pubHex := testLicenseKeyPair(t)
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "cfg.yaml")
	data := "mode: balanced\nlicense_key: " + token + "\nlicense_public_key: " + pubHex + "\nagents:\n  claude-code:\n    mode: audit\n"
	if err := os.WriteFile(cfgPath, []byte(data), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Agents == nil {
		t.Error("agents should NOT be disabled with valid license token")
	}
	if _, ok := cfg.Agents["claude-code"]; !ok {
		t.Error("claude-code profile should be present")
	}
}

func TestLicenseGateViaLoad_EnvVar(t *testing.T) {
	token, pubHex := testLicenseKeyPair(t)
	t.Setenv(config.EnvLicenseKey, token)

	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "cfg.yaml")
	// No inline license_key; env var is the only source.
	data := "mode: balanced\nlicense_public_key: " + pubHex + "\nagents:\n  claude-code:\n    mode: audit\n"
	if err := os.WriteFile(cfgPath, []byte(data), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Agents == nil {
		t.Error("agents should be enabled when license comes from PIPELOCK_LICENSE_KEY env var")
	}
	if _, ok := cfg.Agents["claude-code"]; !ok {
		t.Error("claude-code profile should be present")
	}
}

func TestLicenseGateViaLoad_LicenseFile(t *testing.T) {
	token, pubHex := testLicenseKeyPair(t)

	tmp := t.TempDir()
	tokenPath := filepath.Join(tmp, "license.token")
	if err := os.WriteFile(tokenPath, []byte(token+"\n"), 0o600); err != nil {
		t.Fatalf("write token file: %v", err)
	}

	cfgPath := filepath.Join(tmp, "cfg.yaml")
	// No inline license_key; license_file is the only source.
	data := "mode: balanced\nlicense_file: license.token\nlicense_public_key: " + pubHex + "\nagents:\n  claude-code:\n    mode: audit\n"
	if err := os.WriteFile(cfgPath, []byte(data), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Agents == nil {
		t.Error("agents should be enabled when license comes from license_file")
	}
	if _, ok := cfg.Agents["claude-code"]; !ok {
		t.Error("claude-code profile should be present")
	}
}

// TestLoadUnlicensedContainedAgentListener drives the real license gate:
// without a license the contained agent's profile is removed, the config is
// still refused (nothing would bind the listener), and the refusal names the
// license cause instead of claiming the listener is undeclared.
func TestLoadUnlicensedContainedAgentListener(t *testing.T) {
	t.Setenv(config.EnvLicenseKey, "")
	token, pubHex := testLicenseKeyPair(t)
	const body = "agents:\n  contained-agent:\n    listeners: [\"127.0.0.1:8889\"]\ncontainment:\n  agent_listener: \"%s\"\n"
	for _, tc := range []struct {
		name     string
		prefix   string
		listener string
		want     []string
		notWant  string
	}{
		{
			name: "no license", listener: "127.0.0.1:8889",
			want:    []string{"agents.contained-agent", "no license key is configured", config.LicenseDisabledProfileRefusal},
			notWant: "not declared under any agents",
		},
		{
			name: "no license, genuinely undeclared", listener: "127.0.0.1:8891",
			want:    []string{"not declared under any agents.<name>.listeners"},
			notWant: config.LicenseDisabledProfileRefusal,
		},
		{
			name: "licensed", listener: "127.0.0.1:8889",
			prefix: "license_key: " + token + "\nlicense_public_key: " + pubHex + "\n",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "cfg.yaml")
			data := tc.prefix + strings.Replace(body, "%s", tc.listener, 1)
			if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
				t.Fatal(err)
			}
			cfg, err := config.Load(path)
			if len(tc.want) == 0 {
				if err != nil {
					t.Fatalf("Load() = %v, want accepted", err)
				}
				if _, ok := cfg.Agents["contained-agent"]; !ok {
					t.Fatal("licensed profile was removed")
				}
				if len(cfg.LicenseDisabledAgents) != 0 {
					t.Fatalf("licensed load recorded disabled agents: %v", cfg.LicenseDisabledAgents)
				}
				return
			}
			if err == nil {
				t.Fatal("Load() accepted an agent_listener no active profile binds")
			}
			for _, w := range tc.want {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("error = %q, want substring %q", err, w)
				}
			}
			if strings.Contains(err.Error(), tc.notWant) {
				t.Errorf("error = %q, must not contain %q", err, tc.notWant)
			}
		})
	}
}

func TestLoadRejectsToolPolicyCallersBeforeAgentLicenseGate(t *testing.T) {
	t.Setenv("PIPELOCK_LICENSE_KEY", "")
	const doc = `mcp_door:
  enabled: true
  mode: jwt
  issuer: https://issuer.example
  audience: https://resource.example/mcp
  jwks_file: /keys.json
  enrollments: [{subject: enrolled, client_id: fixture-client}]
agents:
  unlicensed-agent:
    mcp_tool_policy:
      enabled: true
      action: block
      rules:
        - name: restricted
          tool_pattern: '^publish_report$'
          SELECTOR: [{subject: enrolled, client_id: fixture-client}]
`
	for _, selector := range []string{"callers", "except_callers"} {
		t.Run(selector, func(t *testing.T) {
			_, err := config.LoadBytes([]byte(strings.Replace(doc, "SELECTOR", selector, 1)))
			if err == nil || !strings.Contains(err.Error(), "agents.unlicensed-agent.mcp_tool_policy") ||
				!strings.Contains(err.Error(), "caller selectors") {
				t.Fatalf("LoadBytes accepted or hid the unsupported agent selector: %v", err)
			}
		})
	}
}
