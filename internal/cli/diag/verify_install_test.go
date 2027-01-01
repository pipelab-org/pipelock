// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package diag

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/signedexport"
	"github.com/luckyPipewrench/pipelock/internal/testsignedexport"

	mcpintegrity "github.com/luckyPipewrench/pipelock/internal/mcp/integrity"

	"github.com/luckyPipewrench/pipelock/internal/blockreason"
	"github.com/luckyPipewrench/pipelock/internal/cliutil"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/configtest"
	"github.com/luckyPipewrench/pipelock/internal/jsonscan"
	"github.com/luckyPipewrench/pipelock/internal/mcp/policy"
	"github.com/luckyPipewrench/pipelock/internal/proxy"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
	"github.com/luckyPipewrench/pipelock/internal/signing"
)

// testRunContext returns the expected run context for the current test
// environment. This makes tests work both on host and in container CI.
func testRunContext() string {
	return cliutil.DetectRunContext()
}

// diagTestConfig returns a config suitable for unit-testing individual check
// functions, matching the pattern used in the original cli package.
func diagTestConfig() *config.Config {
	cfg := configtest.Defaults()
	cfg.Internal = nil
	cfg.SSRF.IPAllowlist = []string{"127.0.0.0/8", "::1/128"}
	return cfg
}

func TestVerifyInstallCmd_AllPass(t *testing.T) {
	var buf bytes.Buffer
	cmd := VerifyInstallCmd()
	cmd.SetOut(&buf)
	cmd.SetArgs([]string{"--no-color"})
	err := cmd.Execute()
	ctx := testRunContext()
	if ctx == cliutil.RunContextHost && err != nil {
		t.Fatalf("verify-install failed on host: %v", err)
	}
	if ctx != cliutil.RunContextHost && err == nil {
		t.Fatal("expected a non-success containment outcome outside host mode")
	}
	out := buf.String()

	// All scanning and local proof checks should pass.
	if !strings.Contains(out, "Scanning: partial") {
		t.Errorf("expected 'Scanning: partial' in output:\n%s", out)
	}

	if ctx == cliutil.RunContextHost {
		if !strings.Contains(out, "Containment: unknown") {
			t.Errorf("expected 'Containment: unknown' in output:\n%s", out)
		}
		if !strings.Contains(out, "11/15 passed") {
			t.Errorf("expected '11/15 passed' in output:\n%s", out)
		}
		if !strings.Contains(out, "3 not applicable") {
			t.Errorf("expected '3 not applicable' in output:\n%s", out)
		}
	}
	// Host mode intentionally does not test containment.
	if ctx == cliutil.RunContextHost && strings.Contains(out, "FAIL") {
		t.Errorf("unexpected FAIL in output:\n%s", out)
	}
}

func TestVerifyInstallCmd_JSON(t *testing.T) {
	var buf bytes.Buffer
	cmd := VerifyInstallCmd()
	cmd.SetOut(&buf)
	cmd.SetArgs([]string{"--json", "--no-color"})
	err := cmd.Execute()
	if testRunContext() == cliutil.RunContextHost && err != nil {
		t.Fatalf("verify-install --json failed on host: %v", err)
	}
	if testRunContext() != cliutil.RunContextHost && err == nil {
		t.Fatal("expected a non-success containment outcome outside host mode")
	}

	var report VerifyReport
	if err := json.Unmarshal(buf.Bytes(), &report); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, buf.String())
	}

	if report.Version == "" {
		t.Error("expected non-empty version")
	}
	ctx := testRunContext()
	if report.RunContext != ctx {
		t.Errorf("expected %s context, got %s", ctx, report.RunContext)
	}
	if len(report.Checks) != 15 {
		t.Errorf("expected 15 checks, got %d", len(report.Checks))
	}

	// The optional wording probe is inactive by default: partial, not failed.
	if report.Summary.Inactive != 1 {
		t.Errorf("expected 1 inactive, got %d", report.Summary.Inactive)
	}
	if report.Summary.Scanning != verifyScanningPartial {
		t.Errorf("expected scanning=partial, got %s", report.Summary.Scanning)
	}
	if ctx == cliutil.RunContextHost && report.Summary.Failed != 0 {
		t.Errorf("expected 0 failed, got %d", report.Summary.Failed)
	}

	if ctx == cliutil.RunContextHost {
		if report.Summary.Passed != 11 {
			t.Errorf("expected 11 passed on host, got %d", report.Summary.Passed)
		}
		if report.Summary.NotApplicable != 3 {
			t.Errorf("expected 3 not_applicable on host, got %d", report.Summary.NotApplicable)
		}
		if report.Summary.Containment != verifyContainmentUnknown {
			t.Errorf("expected containment=unknown on host, got %s", report.Summary.Containment)
		}
	} else {
		// In container/pod: the same 11 scanning checks pass.
		if report.Summary.Passed < 11 {
			t.Errorf("expected at least 11 passed, got %d", report.Summary.Passed)
		}
	}

	// Verify all check names are present.
	names := make(map[string]bool)
	for _, c := range report.Checks {
		names[c.Name] = true
	}
	expected := []string{
		"config_valid", "proxy_health", "fetch_dlp", "forward_blocked",
		"scanning_websocket",
		"scanning_dlp", "scanning_injection", "scanning_policy",
		"browser_shield", "file_sentry", "mcp_binary_integrity_smoke",
		"mcp_tool_provenance_smoke",
		"no_direct_http", "no_direct_dns", "no_direct_https",
	}
	for _, name := range expected {
		if !names[name] {
			t.Errorf("missing check %q in report", name)
		}
	}
	for _, check := range report.Checks {
		if check.Name == "fetch_dlp" && !strings.Contains(check.Evidence["reason"], "DLP match") {
			t.Errorf("fetch_dlp reason = %q, want DLP match evidence", check.Evidence["reason"])
		}
	}
}

func TestVerifyInstallCmd_WeakConfig(t *testing.T) {
	// Create a config with protections disabled.
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "weak.yaml")
	weakCfg := `version: 1
mode: balanced
forward_proxy:
  enabled: false
mcp_tool_policy:
  enabled: false
response_scanning:
  enabled: false
mcp_input_scanning:
  enabled: false
`
	if err := os.WriteFile(cfgPath, []byte(weakCfg), 0o600); err != nil {
		t.Fatalf("writing weak config: %v", err)
	}

	var buf bytes.Buffer
	cmd := VerifyInstallCmd()
	cmd.SetOut(&buf)
	cmd.SetErr(&bytes.Buffer{})
	cmd.SetArgs([]string{"--json", "--no-color", "--config", cfgPath})
	err := cmd.Execute()

	// Should fail because disabled features are reported as failures.
	if err == nil {
		t.Fatal("expected error for weak config, got nil")
	}

	var report VerifyReport
	if jsonErr := json.Unmarshal(buf.Bytes(), &report); jsonErr != nil {
		t.Fatalf("invalid JSON: %v\n%s", jsonErr, buf.String())
	}

	if report.Summary.Failed == 0 {
		t.Error("expected failures for disabled features, got 0")
	}
	if report.Summary.Scanning == verifyScanningVerified {
		t.Error("weak config should not report scanning=verified")
	}

	// A core control the config turned off is a failure. An opt-in control the
	// config leaves off is inactive, not failed.
	failedNames := make(map[string]bool)
	inactiveNames := make(map[string]bool)
	for _, c := range report.Checks {
		switch c.Status {
		case verifyStatusFail:
			failedNames[c.Name] = true
		case verifyStatusInactive:
			inactiveNames[c.Name] = true
		}
	}
	for _, name := range []string{
		"forward_blocked", "scanning_dlp", "scanning_injection", "scanning_policy",
	} {
		if !failedNames[name] {
			t.Errorf("expected %q to fail with weak config", name)
		}
	}
	for _, name := range []string{
		"scanning_websocket", "browser_shield", "file_sentry",
		"mcp_binary_integrity_smoke", "mcp_tool_provenance_smoke",
	} {
		if failedNames[name] || !inactiveNames[name] {
			t.Errorf("expected %q to be inactive, not failed, with weak config", name)
		}
	}
}

func TestVerifyInstallCmd_Help(t *testing.T) {
	var buf bytes.Buffer
	cmd := VerifyInstallCmd()
	cmd.SetOut(&buf)
	cmd.SetArgs([]string{"--help"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("help failed: %v", err)
	}
	out := buf.String()
	for _, keyword := range []string{"verify-install", "scanning", "containment", "inconclusive", "Ed25519"} {
		if !strings.Contains(out, keyword) {
			t.Errorf("expected %q in help output", keyword)
		}
	}
}

func TestVerifyInstallCmd_OutputFile(t *testing.T) {
	dir := t.TempDir()
	outPath := filepath.Join(dir, "report.json")

	var buf bytes.Buffer
	cmd := VerifyInstallCmd()
	cmd.SetOut(&buf)
	cmd.SetArgs([]string{"--json", "--no-color", "--output", outPath})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("verify-install --output failed: %v", err)
	}

	data, err := os.ReadFile(filepath.Clean(outPath))
	if err != nil {
		t.Fatalf("reading output file: %v", err)
	}

	var report VerifyReport
	if err := json.Unmarshal(data, &report); err != nil {
		t.Fatalf("invalid JSON in output file: %v", err)
	}
	if len(report.Checks) != 15 {
		t.Errorf("expected 15 checks in file, got %d", len(report.Checks))
	}
}

func TestVerifyInstallCmd_Sign(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "test.key")

	// Generate a key pair.
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("key generation: %v", err)
	}
	if err := signing.SavePrivateKey(priv, keyPath); err != nil {
		t.Fatalf("saving key: %v", err)
	}

	var buf bytes.Buffer
	cmd := VerifyInstallCmd()
	cmd.SetOut(&buf)
	cmd.SetArgs([]string{"--json", "--no-color", "--sign", keyPath})
	err = cmd.Execute()
	if testRunContext() == cliutil.RunContextHost && err != nil {
		t.Fatalf("verify-install --sign failed on host: %v", err)
	}
	if testRunContext() != cliutil.RunContextHost && err == nil {
		t.Fatal("expected a non-success containment outcome outside host mode")
	}

	var report VerifyReport
	if err := json.Unmarshal(buf.Bytes(), &report); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if report.Signature == "" {
		t.Fatal("expected non-empty signature")
	}

	// Verify signature by re-marshalling without signature.
	report.Signature = ""
	canonical, err := json.Marshal(report)
	if err != nil {
		t.Fatalf("canonical marshal: %v", err)
	}
	canonical = jsonscan.NormalizeReplacementEscapes(canonical)

	// Re-read original to get the signature back.
	var withSig VerifyReport
	if err := json.Unmarshal(buf.Bytes(), &withSig); err != nil {
		t.Fatalf("re-parse: %v", err)
	}

	sigBytes, err := base64.StdEncoding.DecodeString(withSig.Signature)
	if err != nil {
		t.Fatalf("decode signature: %v", err)
	}
	if !ed25519.Verify(pub, canonical, sigBytes) {
		t.Error("signature verification failed")
	}
}

func TestDetectRunContext(t *testing.T) {
	ctx := cliutil.DetectRunContext()
	// Valid contexts: host, container, pod.
	switch ctx {
	case cliutil.RunContextHost, cliutil.RunContextContainer, cliutil.RunContextPod:
		// OK
	default:
		t.Errorf("unexpected context %q", ctx)
	}
}

func TestBuildDNSQuery(t *testing.T) {
	q := buildDNSQuery()
	// 12 (header) + 13 (7example3com0) + 4 (qtype+qclass) = 29 bytes.
	if len(q) != 29 {
		t.Errorf("expected 29 bytes, got %d", len(q))
	}
}

func TestCapitalizeFirst(t *testing.T) {
	tests := []struct {
		in, want string
	}{
		{"scanning", "Scanning"},
		{"containment", "Containment"},
		{"", ""},
		{"a", "A"},
	}
	for _, tt := range tests {
		got := capitalizeFirst(tt.in)
		if got != tt.want {
			t.Errorf("capitalizeFirst(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

// mockConn is a minimal net.Conn for testing containment probes.
type mockConn struct {
	readData []byte
	readErr  error
	closed   bool
}

func (c *mockConn) Read(b []byte) (int, error) {
	if c.readErr != nil {
		return 0, c.readErr
	}
	n := copy(b, c.readData)
	return n, nil
}

func (c *mockConn) Write(b []byte) (int, error)        { return len(b), nil }
func (c *mockConn) Close() error                       { c.closed = true; return nil }
func (c *mockConn) LocalAddr() net.Addr                { return &net.TCPAddr{} }
func (c *mockConn) RemoteAddr() net.Addr               { return &net.TCPAddr{} }
func (c *mockConn) SetDeadline(_ time.Time) error      { return nil }
func (c *mockConn) SetReadDeadline(_ time.Time) error  { return nil }
func (c *mockConn) SetWriteDeadline(_ time.Time) error { return nil }

func TestCheckNoDirectHTTP_UnattributedFailureIsInconclusive(t *testing.T) {
	env := &VerifyEnv{
		RunCtx: cliutil.RunContextContainer,
		DialTCP: func(_ string) (net.Conn, error) {
			return nil, fmt.Errorf("connection refused")
		},
	}
	r := checkNoDirectHTTP(env)
	if r.Status != verifyStatusUnknown {
		t.Errorf("expected unknown, got %s: %s", r.Status, r.Detail)
	}
	if r.Evidence["error"] == "" {
		t.Error("expected error in evidence")
	}
}

func TestCheckNoDirectHTTP_Exposed(t *testing.T) {
	mc := &mockConn{}
	env := &VerifyEnv{
		RunCtx: cliutil.RunContextContainer,
		DialTCP: func(_ string) (net.Conn, error) {
			return mc, nil
		},
	}
	r := checkNoDirectHTTP(env)
	if r.Status != verifyStatusFail {
		t.Errorf("expected fail (exposed), got %s: %s", r.Status, r.Detail)
	}
	if !mc.closed {
		t.Error("expected connection to be closed")
	}
}

func TestCheckNoDirectHTTPS_UnattributedFailureIsInconclusive(t *testing.T) {
	env := &VerifyEnv{
		RunCtx: cliutil.RunContextPod,
		DialTCP: func(_ string) (net.Conn, error) {
			return nil, fmt.Errorf("connection refused")
		},
	}
	r := checkNoDirectHTTPS(env)
	if r.Status != verifyStatusUnknown {
		t.Errorf("expected unknown, got %s: %s", r.Status, r.Detail)
	}
}

func TestCheckNoDirectHTTPS_Exposed(t *testing.T) {
	mc := &mockConn{}
	env := &VerifyEnv{
		RunCtx: cliutil.RunContextPod,
		DialTCP: func(_ string) (net.Conn, error) {
			return mc, nil
		},
	}
	r := checkNoDirectHTTPS(env)
	if r.Status != verifyStatusFail {
		t.Errorf("expected fail (exposed), got %s: %s", r.Status, r.Detail)
	}
}

func TestCheckNoDirectDNS_DialFailureIsInconclusive(t *testing.T) {
	env := &VerifyEnv{
		RunCtx: cliutil.RunContextContainer,
		DialUDP: func(_ string) (net.Conn, error) {
			return nil, fmt.Errorf("network unreachable")
		},
	}
	r := checkNoDirectDNS(env)
	if r.Status != verifyStatusUnknown {
		t.Errorf("expected unknown, got %s: %s", r.Status, r.Detail)
	}
}

func TestCheckNoDirectDNS_WriteFailureIsInconclusive(t *testing.T) {
	env := &VerifyEnv{
		RunCtx: cliutil.RunContextContainer,
		DialUDP: func(_ string) (net.Conn, error) {
			return &writeFailConn{}, nil
		},
	}
	r := checkNoDirectDNS(env)
	if r.Status != verifyStatusUnknown {
		t.Errorf("expected unknown, got %s: %s", r.Status, r.Detail)
	}
	if !strings.Contains(r.Detail, "write failed") {
		t.Errorf("expected 'write failed' detail, got: %s", r.Detail)
	}
}

func TestCheckNoDirectDNS_NoResponseIsInconclusive(t *testing.T) {
	env := &VerifyEnv{
		RunCtx: cliutil.RunContextPod,
		DialUDP: func(_ string) (net.Conn, error) {
			return &mockConn{readErr: fmt.Errorf("read timeout")}, nil
		},
	}
	r := checkNoDirectDNS(env)
	if r.Status != verifyStatusUnknown {
		t.Errorf("expected unknown, got %s: %s", r.Status, r.Detail)
	}
	if !strings.Contains(r.Detail, "attribution") {
		t.Errorf("expected attribution detail, got: %s", r.Detail)
	}
}

func TestCheckNoDirectDNS_Exposed(t *testing.T) {
	// Return a fake DNS response (just needs to not error on Read).
	env := &VerifyEnv{
		RunCtx: cliutil.RunContextContainer,
		DialUDP: func(_ string) (net.Conn, error) {
			return &mockConn{readData: make([]byte, 64)}, nil
		},
	}
	r := checkNoDirectDNS(env)
	if r.Status != verifyStatusFail {
		t.Errorf("expected fail (exposed), got %s: %s", r.Status, r.Detail)
	}
}

// writeFailConn succeeds on dial but fails on write.
type writeFailConn struct{ mockConn }

func (c *writeFailConn) Write(_ []byte) (int, error) {
	return 0, fmt.Errorf("write blocked")
}

func TestVerifyStatusIcon(t *testing.T) {
	// No color.
	if got := verifyStatusIcon(verifyStatusPass, false); got != "PASS" {
		t.Errorf("expected PASS, got %q", got)
	}
	if got := verifyStatusIcon(verifyStatusFail, false); got != "FAIL" {
		t.Errorf("expected FAIL, got %q", got)
	}
	if got := verifyStatusIcon(verifyStatusNA, false); got != " N/A" {
		t.Errorf("expected ' N/A', got %q", got)
	}
	if got := verifyStatusIcon(verifyStatusUnknown, false); got != "UNKNOWN" {
		t.Errorf("expected UNKNOWN, got %q", got)
	}

	// With color: all statuses should contain ANSI escape.
	for _, status := range []string{verifyStatusPass, verifyStatusFail, verifyStatusNA, verifyStatusUnknown} {
		got := verifyStatusIcon(status, true)
		if !strings.Contains(got, "\033[") {
			t.Errorf("expected ANSI escape in colored %s, got %q", status, got)
		}
	}
}

// testScanEnv creates a VerifyEnv with a real scanner and policy for unit-testing
// individual check functions. The proxy URL points to a mock that returns 200.
func testScanEnv(t *testing.T) *VerifyEnv {
	t.Helper()
	cfg := diagTestConfig()
	cfg.ForwardProxy.Enabled = true
	cfg.WebSocketProxy.Enabled = true
	cfg.MCPToolPolicy = config.MCPToolPolicy{
		Enabled: true,
		Action:  config.ActionBlock,
		Rules:   policy.DefaultToolPolicyRules(),
	}
	cfg.ResponseScanning.Enabled = true
	cfg.ResponseScanning.Action = config.ActionBlock
	cfg.MCPInputScanning.Enabled = true
	cfg.MCPInputScanning.Action = config.ActionBlock
	cleanup, err := EnableDefaultVerifyProofs(cfg)
	if err != nil {
		t.Fatalf("EnableDefaultVerifyProofs: %v", err)
	}
	t.Cleanup(cleanup)
	sc := scanner.MustNew(cfg)
	t.Cleanup(func() { sc.Close() })
	pc := policy.New(cfg.MCPToolPolicy)
	return &VerifyEnv{
		Cfg:       cfg,
		Sc:        sc,
		PolicyCfg: pc,
		RunCtx:    cliutil.RunContextHost,
	}
}

func TestCheckConfigValid_Fail(t *testing.T) {
	env := testScanEnv(t)
	// Set an invalid mode to trigger validation failure.
	env.Cfg.Mode = "invalid-mode"
	r := checkConfigValid(env)
	if r.Status != verifyStatusFail {
		t.Errorf("expected fail for invalid config, got %s: %s", r.Status, r.Detail)
	}
	if !strings.Contains(r.Detail, "validation error") {
		t.Errorf("expected 'validation error' in detail, got: %s", r.Detail)
	}
}

func TestCheckConfigValid_SurfaceWarnings(t *testing.T) {
	env := testScanEnv(t)
	env.Cfg.ResponseScanning.Enabled = false
	env.Cfg.ResponseScanning.ExemptDomains = []string{"api.openai.com"}

	r := checkConfigValid(env)
	if r.Status != verifyStatusPass {
		t.Fatalf("expected pass for warning-only config, got %s: %s", r.Status, r.Detail)
	}
	if !strings.Contains(r.Detail, "Config validated with warnings") {
		t.Fatalf("expected warning detail, got: %s", r.Detail)
	}
	if !strings.Contains(r.Detail, "response_scanning.exempt_domains") {
		t.Fatalf("expected warning field in detail, got: %s", r.Detail)
	}
	if r.Evidence["warning_1"] == "" {
		t.Fatalf("expected warning evidence, got: %+v", r.Evidence)
	}
}

func TestCheckProxyHealth_Error(t *testing.T) {
	env := testScanEnv(t)
	env.ProxyURL = "http://127.0.0.1:1" // nothing listening
	r := checkProxyHealth(env)
	if r.Status != verifyStatusFail {
		t.Errorf("expected fail for unreachable proxy, got %s: %s", r.Status, r.Detail)
	}
}

func TestCheckFetchDLP_Error(t *testing.T) {
	env := testScanEnv(t)
	env.ProxyURL = "http://127.0.0.1:1" // nothing listening
	env.MockURL = "http://127.0.0.1:2"
	r := checkFetchDLP(env)
	if r.Status != verifyStatusFail {
		t.Errorf("expected fail for unreachable proxy, got %s: %s", r.Status, r.Detail)
	}
	if !strings.Contains(r.Detail, "fetch request failed") {
		t.Errorf("expected 'fetch request failed' detail, got: %s", r.Detail)
	}
}

func TestCheckVerifyForwardBlocked_Disabled(t *testing.T) {
	env := testScanEnv(t)
	env.Cfg.ForwardProxy.Enabled = false
	r := checkVerifyForwardBlocked(env)
	if r.Status != verifyStatusFail {
		t.Errorf("expected fail for disabled forward proxy, got %s: %s", r.Status, r.Detail)
	}
	if !strings.Contains(r.Detail, "disabled") {
		t.Errorf("expected 'disabled' in detail, got: %s", r.Detail)
	}
}

func TestCheckScanningWebSocket_Disabled(t *testing.T) {
	env := testScanEnv(t)
	env.Cfg.WebSocketProxy.Enabled = false
	r := checkScanningWebSocket(env)
	if r.Status != verifyStatusInactive {
		t.Errorf("expected inactive for disabled websocket proxy, got %s: %s", r.Status, r.Detail)
	}
	if !strings.Contains(r.Detail, "off by config") || !strings.Contains(r.Detail, "websocket_proxy.enabled") {
		t.Errorf("expected the detail to say it is off by config and how to enable it, got: %s", r.Detail)
	}
}

func TestCheckScanningWebSocket_Error(t *testing.T) {
	env := testScanEnv(t)
	env.ProxyURL = "http://127.0.0.1:1" // nothing listening
	r := checkScanningWebSocket(env)
	if r.Status != verifyStatusFail {
		t.Errorf("expected fail for unreachable proxy, got %s: %s", r.Status, r.Detail)
	}
	if !strings.Contains(r.Detail, "ws request failed") {
		t.Errorf("expected 'ws request failed' detail, got: %s", r.Detail)
	}
}

func TestCheckScanningWebSocket_RejectsNonBlocklist403(t *testing.T) {
	env := testScanEnv(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set(blockreason.HeaderReason, string(blockreason.KillSwitchActive))
		w.WriteHeader(http.StatusForbidden)
	}))
	t.Cleanup(srv.Close)
	env.ProxyURL = srv.URL

	r := checkScanningWebSocket(env)
	if r.Status != verifyStatusFail {
		t.Errorf("expected fail for non-blocklist 403, got %s: %s", r.Status, r.Detail)
	}
	if !strings.Contains(r.Detail, "expected WebSocket blocklist headers") {
		t.Errorf("expected blocklist header detail, got: %s", r.Detail)
	}
}

func TestCheckScanningDLP_Disabled(t *testing.T) {
	env := testScanEnv(t)
	env.Cfg.MCPInputScanning.Enabled = false
	r := checkScanningDLP(env)
	if r.Status != verifyStatusFail {
		t.Errorf("expected fail for disabled input scanning, got %s: %s", r.Status, r.Detail)
	}
}

func TestCheckScanningInjection_Disabled(t *testing.T) {
	env := testScanEnv(t)
	env.Cfg.ResponseScanning.Enabled = false
	r := checkScanningInjection(env)
	if r.Status != verifyStatusFail {
		t.Errorf("expected fail for disabled response scanning, got %s: %s", r.Status, r.Detail)
	}
}

func TestCheckScanningPolicy_Disabled(t *testing.T) {
	env := testScanEnv(t)
	env.Cfg.MCPToolPolicy.Enabled = false
	r := checkScanningPolicy(env)
	if r.Status != verifyStatusFail {
		t.Errorf("expected fail for disabled tool policy, got %s: %s", r.Status, r.Detail)
	}
}

func TestCheckBrowserShield_Disabled(t *testing.T) {
	env := testScanEnv(t)
	env.Cfg.BrowserShield.Enabled = false
	r := checkBrowserShield(env)
	if r.Status != verifyStatusInactive {
		t.Errorf("expected inactive for disabled Browser Shield, got %s: %s", r.Status, r.Detail)
	}
}

func TestCheckBrowserShield_Pass(t *testing.T) {
	env := testScanEnv(t)
	r := checkBrowserShield(env)
	if r.Status != verifyStatusPass {
		t.Errorf("expected pass for Browser Shield, got %s: %s", r.Status, r.Detail)
	}
	if r.Evidence["extension_hits"] == "0" || r.Evidence["tracking_hits"] == "0" || r.Evidence["trap_hits"] == "0" {
		t.Errorf("expected Browser Shield hit evidence, got %+v", r.Evidence)
	}
}

func TestCheckFileSentry_Disabled(t *testing.T) {
	env := testScanEnv(t)
	env.Cfg.FileSentry.Enabled = false
	r := checkFileSentry(env)
	if r.Status != verifyStatusInactive {
		t.Errorf("expected inactive for disabled file_sentry, got %s: %s", r.Status, r.Detail)
	}
}

func TestCheckFileSentry_ScanContentDisabled(t *testing.T) {
	env := testScanEnv(t)
	disabled := false
	env.Cfg.FileSentry.ScanContent = &disabled
	r := checkFileSentry(env)
	if r.Status != verifyStatusInactive {
		t.Errorf("expected inactive for disabled file_sentry.scan_content, got %s: %s", r.Status, r.Detail)
	}
}

func TestCheckFileSentry_Pass(t *testing.T) {
	env := testScanEnv(t)
	r := checkFileSentry(env)
	if r.Status != verifyStatusPass {
		t.Errorf("expected pass for file_sentry, got %s: %s", r.Status, r.Detail)
	}
	if r.Evidence["pattern"] == "" {
		t.Errorf("expected file_sentry pattern evidence, got %+v", r.Evidence)
	}
}

func TestCheckMCPBinaryIntegrity_Disabled(t *testing.T) {
	env := testScanEnv(t)
	env.Cfg.MCPBinaryIntegrity.Enabled = false
	r := checkMCPBinaryIntegrity(env)
	if r.Status != verifyStatusInactive {
		t.Errorf("expected inactive for disabled MCP binary integrity, got %s: %s", r.Status, r.Detail)
	}
}

func TestCheckMCPBinaryIntegrity_BadManifest(t *testing.T) {
	env := testScanEnv(t)
	env.Cfg.MCPBinaryIntegrity.ManifestPath = filepath.Join(t.TempDir(), "missing.json")
	r := checkMCPBinaryIntegrity(env)
	if r.Status != verifyStatusFail {
		t.Errorf("expected fail for missing MCP integrity manifest, got %s: %s", r.Status, r.Detail)
	}
}

func TestCheckMCPBinaryIntegrity_Pass(t *testing.T) {
	env := testScanEnv(t)
	r := checkMCPBinaryIntegrity(env)
	if r.Status != verifyStatusPass {
		t.Errorf("expected pass for MCP binary integrity smoke, got %s: %s", r.Status, r.Detail)
	}
	if r.Evidence["manifest_entries"] == "" || r.Evidence["hash_prefix"] == "" || r.Evidence["verified_artifact"] == "" {
		t.Errorf("expected MCP binary integrity evidence, got %+v", r.Evidence)
	}
	if !strings.Contains(r.Detail, "current Pipelock executable") || !strings.Contains(r.Detail, "configured MCP servers were not checked") {
		t.Errorf("expected exact smoke-test subject in detail, got %q", r.Detail)
	}
	if r.Evidence["subject_in_configured_manifest"] != "true" || r.Evidence["manifest_match"] != "true" {
		t.Errorf("expected configured self entry to be verified, got %+v", r.Evidence)
	}
}

func TestCheckMCPBinaryIntegrity_PassWhenConfiguredManifestDoesNotListSelf(t *testing.T) {
	env := testScanEnv(t)
	manifestPath := filepath.Join(t.TempDir(), "mcp-integrity-server-only.json")
	manifest := &mcpintegrity.Manifest{
		Version: mcpintegrity.ManifestVersion,
		Entries: map[string]string{
			"/opt/mcp/example-server": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
		},
	}
	if err := mcpintegrity.SaveManifest(manifestPath, manifest); err != nil {
		t.Fatalf("SaveManifest: %v", err)
	}
	env.Cfg.MCPBinaryIntegrity.ManifestPath = manifestPath

	r := checkMCPBinaryIntegrity(env)
	if r.Status != verifyStatusPass {
		t.Fatalf("expected mechanism self-test to pass when configured manifest does not list Pipelock, got %s: %s", r.Status, r.Detail)
	}
	if r.Evidence["subject_in_configured_manifest"] != "false" || r.Evidence["manifest_match"] != "not_tested" {
		t.Errorf("configured manifest claim overstated: %+v", r.Evidence)
	}
	if r.Evidence["smoke_match"] != "true" || !strings.Contains(r.Detail, "ephemeral self-test entry") {
		t.Errorf("expected explicit ephemeral self-test evidence, got detail=%q evidence=%+v", r.Detail, r.Evidence)
	}
}

func TestCheckMCPBinaryIntegrity_HashMismatch(t *testing.T) {
	env := testScanEnv(t)

	// Overwrite the manifest with a bogus hash so Verify returns Verified=false.
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	resolved, err := mcpintegrity.Resolve([]string{exe}, "")
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	bogusManifest := &mcpintegrity.Manifest{
		Version: mcpintegrity.ManifestVersion,
		Entries: map[string]string{
			resolved.ResolvedPath: "sha256:0000000000000000000000000000000000000000000000000000000000000000",
		},
	}
	manifestPath := filepath.Join(t.TempDir(), "mcp-integrity-bad.json")
	if err := mcpintegrity.SaveManifest(manifestPath, bogusManifest); err != nil {
		t.Fatalf("SaveManifest: %v", err)
	}
	env.Cfg.MCPBinaryIntegrity.ManifestPath = manifestPath

	r := checkMCPBinaryIntegrity(env)
	if r.Status != verifyStatusFail {
		t.Errorf("expected fail for hash mismatch, got %s: %s", r.Status, r.Detail)
	}
	if r.Evidence["manifest_match"] != "false" {
		t.Errorf("expected manifest_match=false, got %q", r.Evidence["manifest_match"])
	}
	// Assert the smoke result too. Without this a regression could report a
	// failing status alongside smoke_match=true, which is the shape an operator
	// most easily misreads: a green-looking sub-field next to a red verdict.
	if r.Evidence["smoke_match"] != "false" {
		t.Errorf("expected smoke_match=false on the mismatch path, got %q", r.Evidence["smoke_match"])
	}
	if r.Evidence["verified_artifact"] != resolved.ResolvedPath {
		t.Errorf("verified_artifact = %q, want %q", r.Evidence["verified_artifact"], resolved.ResolvedPath)
	}
	if !strings.Contains(r.Detail, "mismatch") {
		t.Errorf("expected detail to mention mismatch, got %q", r.Detail)
	}
}

func TestCheckMCPToolProvenance_Disabled(t *testing.T) {
	env := testScanEnv(t)
	env.Cfg.MCPToolProvenance.Enabled = false
	r := checkMCPToolProvenance(env)
	if r.Status != verifyStatusInactive {
		t.Errorf("expected inactive for disabled MCP tool provenance, got %s: %s", r.Status, r.Detail)
	}
}

func TestCheckMCPToolProvenance_UnsupportedMode(t *testing.T) {
	env := testScanEnv(t)
	env.Cfg.MCPToolProvenance.Mode = config.ProvenanceModeSigstore
	r := checkMCPToolProvenance(env)
	if r.Status != verifyStatusFail {
		t.Errorf("expected fail for unsupported provenance smoke mode, got %s: %s", r.Status, r.Detail)
	}
}

func TestCheckMCPToolProvenance_Pass(t *testing.T) {
	env := testScanEnv(t)
	r := checkMCPToolProvenance(env)
	if r.Status != verifyStatusPass {
		t.Errorf("expected pass for MCP tool provenance, got %s: %s", r.Status, r.Detail)
	}
	if r.Evidence["status"] != "verified" {
		t.Errorf("expected verified provenance evidence, got %+v", r.Evidence)
	}
	if r.Evidence["verified_subject"] != "synthetic_local_tool" {
		t.Errorf("expected synthetic verified subject, got %+v", r.Evidence)
	}
	if !strings.Contains(r.Detail, "synthetic local tool") || !strings.Contains(r.Detail, "upstream tools were not checked") {
		t.Errorf("expected exact smoke-test subject in detail, got %q", r.Detail)
	}
}

func TestBuildVerifyReport_ContainmentExposed(t *testing.T) {
	env := &VerifyEnv{RunCtx: cliutil.RunContextContainer}
	checks := []VerifyCheck{
		{Name: "scan1", Category: verifyCatScanning, Run: func(_ *VerifyEnv) VerifyResult {
			return VerifyResult{Status: verifyStatusPass}
		}},
		{Name: "contain1", Category: verifyCatContainment, Run: func(_ *VerifyEnv) VerifyResult {
			return VerifyResult{Status: verifyStatusFail, Detail: "exposed"}
		}},
	}
	report := BuildVerifyReport(env, checks, "test")
	if report.Summary.Containment != verifyContainmentExposed {
		t.Errorf("expected containment=exposed, got %s", report.Summary.Containment)
	}
	if report.Summary.Failed != 1 {
		t.Errorf("expected 1 failed, got %d", report.Summary.Failed)
	}
}

func TestBuildVerifyReport_ContainmentContained(t *testing.T) {
	env := &VerifyEnv{RunCtx: cliutil.RunContextPod}
	checks := []VerifyCheck{
		{Name: "scan1", Category: verifyCatScanning, Run: func(_ *VerifyEnv) VerifyResult {
			return VerifyResult{Status: verifyStatusPass}
		}},
		{Name: "contain1", Category: verifyCatContainment, Run: func(_ *VerifyEnv) VerifyResult {
			return VerifyResult{Status: verifyStatusPass}
		}},
	}
	report := BuildVerifyReport(env, checks, "test")
	if report.Summary.Containment != verifyContainmentContained {
		t.Errorf("expected containment=contained, got %s", report.Summary.Containment)
	}
}

func TestBuildVerifyReport_InconclusiveContainment(t *testing.T) {
	env := &VerifyEnv{RunCtx: cliutil.RunContextContainer}
	checks := []VerifyCheck{
		{Name: "scan1", Category: verifyCatScanning, Run: func(_ *VerifyEnv) VerifyResult {
			return VerifyResult{Status: verifyStatusPass}
		}},
		{Name: "contain1", Category: verifyCatContainment, Run: func(_ *VerifyEnv) VerifyResult {
			return VerifyResult{Status: verifyStatusUnknown, Detail: "boundary attribution is unavailable"}
		}},
	}
	report := BuildVerifyReport(env, checks, "test")
	if report.Summary.Containment != verifyContainmentUnknown {
		t.Errorf("expected containment=unknown, got %s", report.Summary.Containment)
	}
	if report.Summary.Unknown != 1 {
		t.Errorf("expected 1 unknown, got %d", report.Summary.Unknown)
	}
	if report.Summary.Passed != 1 || report.Summary.Failed != 0 {
		t.Errorf("summary = %+v, want 1 pass / 0 fail", report.Summary)
	}
}

func TestBuildVerifyReport_ContainmentOutcomePrecedence(t *testing.T) {
	env := &VerifyEnv{RunCtx: cliutil.RunContextContainer}
	passCheck := VerifyCheck{Name: "pass", Category: verifyCatContainment, Run: func(_ *VerifyEnv) VerifyResult {
		return VerifyResult{Status: verifyStatusPass}
	}}
	failCheck := VerifyCheck{Name: "fail", Category: verifyCatContainment, Run: func(_ *VerifyEnv) VerifyResult {
		return VerifyResult{Status: verifyStatusFail}
	}}
	unknownCheck := VerifyCheck{Name: "unknown", Category: verifyCatContainment, Run: func(_ *VerifyEnv) VerifyResult {
		return VerifyResult{Status: verifyStatusUnknown}
	}}
	unsupportedCheck := VerifyCheck{Name: "unsupported", Category: verifyCatContainment, Run: func(_ *VerifyEnv) VerifyResult {
		return VerifyResult{Status: "future_status"}
	}}
	tests := []struct {
		name        string
		checks      []VerifyCheck
		containment string
		failed      int
		unknown     int
	}{
		{name: "mixed pass and unknown is unknown", checks: []VerifyCheck{passCheck, unknownCheck}, containment: verifyContainmentUnknown, unknown: 1},
		{name: "failed probe overrides unknown", checks: []VerifyCheck{failCheck, unknownCheck}, containment: verifyContainmentExposed, failed: 1, unknown: 1},
		{name: "empty containment is unknown", containment: verifyContainmentUnknown},
		{name: "unexpected containment status is unknown", checks: []VerifyCheck{unsupportedCheck}, containment: verifyContainmentUnknown, unknown: 1},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			report := BuildVerifyReport(env, tc.checks, "test")
			if report.Summary.Containment != tc.containment || report.Summary.Failed != tc.failed || report.Summary.Unknown != tc.unknown {
				t.Errorf("summary = %+v, want containment=%s failed=%d unknown=%d", report.Summary, tc.containment, tc.failed, tc.unknown)
			}
		})
	}
}

func TestVerifyReportExitError(t *testing.T) {
	tests := []struct {
		name   string
		report VerifyReport
		want   int
	}{
		{name: "passed", report: VerifyReport{}, want: 0},
		{name: "failed", report: VerifyReport{Summary: VerifyReportSummary{Failed: 1}}, want: 1},
		{name: "inconclusive", report: VerifyReport{Summary: VerifyReportSummary{Unknown: 1}}, want: 2},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := verifyReportExitError(tc.report)
			got := 0
			if err != nil {
				got = cliutil.ExitCodeOf(err)
			}
			if got != tc.want {
				t.Errorf("exit code = %d, want %d (error %v)", got, tc.want, err)
			}
		})
	}
}

func TestSignVerifyReport_PreservesInconclusiveContainment(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("generating signing key: %v", err)
	}
	report := VerifyReport{
		Checks: []VerifyReportCheck{{
			Name:     "no_direct_http",
			Category: verifyCatContainment,
			Status:   verifyStatusUnknown,
			Detail:   "boundary attribution is unavailable",
		}},
		Summary: VerifyReportSummary{Containment: verifyContainmentUnknown, Unknown: 1},
	}
	keyPath := filepath.Join(t.TempDir(), "verify.key")
	if err := signing.SavePrivateKey(priv, keyPath); err != nil {
		t.Fatalf("saving signing key: %v", err)
	}
	if err := signVerifyReport(&report, keyPath); err != nil {
		t.Fatalf("signing report: %v", err)
	}

	encoded, err := json.Marshal(report)
	if err != nil {
		t.Fatalf("marshalling signed report: %v", err)
	}
	var decoded VerifyReport
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatalf("unmarshalling signed report: %v", err)
	}
	if decoded.Summary.Containment != verifyContainmentUnknown || decoded.Summary.Unknown != 1 || decoded.Checks[0].Status != verifyStatusUnknown {
		t.Fatalf("inconclusive report changed after JSON round trip: %+v", decoded)
	}
	sig, err := base64.StdEncoding.DecodeString(decoded.Signature)
	if err != nil {
		t.Fatalf("decoding signature: %v", err)
	}
	decoded.Signature = ""
	canonical, err := json.Marshal(decoded)
	if err != nil {
		t.Fatalf("marshalling unsigned report: %v", err)
	}
	if !ed25519.Verify(pub, canonical, sig) {
		t.Fatal("signature does not verify after preserving inconclusive containment")
	}
}

func TestBuildVerifyReport_ScanningDegraded(t *testing.T) {
	env := &VerifyEnv{RunCtx: cliutil.RunContextHost}
	checks := []VerifyCheck{
		{Name: "scan1", Category: verifyCatScanning, Run: func(_ *VerifyEnv) VerifyResult {
			return VerifyResult{Status: verifyStatusFail, Detail: "bad"}
		}},
	}
	report := BuildVerifyReport(env, checks, "test")
	if report.Summary.Scanning != verifyScanningDegraded {
		t.Errorf("expected scanning=degraded, got %s", report.Summary.Scanning)
	}
}

func TestVerifyInstallCmd_BadConfig(t *testing.T) {
	var buf, errBuf bytes.Buffer
	cmd := VerifyInstallCmd()
	cmd.SetOut(&buf)
	cmd.SetErr(&errBuf)
	cmd.SetArgs([]string{"--config", "/nonexistent/path.yaml", "--no-color"})
	err := cmd.Execute()
	if err == nil {
		t.Fatal("expected error for missing config file")
	}
}

func TestVerifyInstallCmd_BadSignKey(t *testing.T) {
	var buf, errBuf bytes.Buffer
	cmd := VerifyInstallCmd()
	cmd.SetOut(&buf)
	cmd.SetErr(&errBuf)
	cmd.SetArgs([]string{"--json", "--no-color", "--sign", "/nonexistent/key.pem"})
	err := cmd.Execute()
	if err == nil {
		t.Fatal("expected error for missing sign key")
	}
}

func TestWriteVerifyReportFile_BadPath(t *testing.T) {
	report := VerifyReport{Version: "test"}
	err := writeVerifyReportFile(report, "/nonexistent/dir/report.json", nil)
	if err == nil {
		t.Fatal("expected error for bad path")
	}
}

func TestCheckProxyHealth_Non200(t *testing.T) {
	// Start a server that returns 503.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	env := testScanEnv(t)
	env.ProxyURL = srv.URL
	r := checkProxyHealth(env)
	if r.Status != verifyStatusFail {
		t.Errorf("expected fail for non-200, got %s: %s", r.Status, r.Detail)
	}
	if !strings.Contains(r.Detail, "503") {
		t.Errorf("expected status code in detail, got: %s", r.Detail)
	}
}

func TestCheckFetchDLP_NotBlocked(t *testing.T) {
	// A server that returns an unblocked fetch response.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		resp := proxy.FetchResponse{Blocked: false, Content: "OK"}
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer srv.Close()

	env := testScanEnv(t)
	env.ProxyURL = srv.URL
	env.MockURL = srv.URL
	r := checkFetchDLP(env)
	if r.Status != verifyStatusFail {
		t.Errorf("expected fail when DLP allows request, got %s: %s", r.Status, r.Detail)
	}
	if !strings.Contains(r.Detail, "allowed") {
		t.Errorf("expected 'allowed' in detail, got: %s", r.Detail)
	}
}

func TestCheckFetchDLP_BadJSON(t *testing.T) {
	// A server that returns invalid JSON.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("not json"))
	}))
	defer srv.Close()

	env := testScanEnv(t)
	env.ProxyURL = srv.URL
	env.MockURL = srv.URL
	r := checkFetchDLP(env)
	if r.Status != verifyStatusFail {
		t.Errorf("expected fail for bad JSON, got %s: %s", r.Status, r.Detail)
	}
	if !strings.Contains(r.Detail, "decode error") {
		t.Errorf("expected 'decode error' in detail, got: %s", r.Detail)
	}
}

func TestPrintVerifyTable_WithFailures(t *testing.T) {
	report := VerifyReport{
		Version: "test",
		Checks: []VerifyReportCheck{
			{Name: "scan1", Category: verifyCatScanning, Status: verifyStatusPass, Detail: "ok"},
			{Name: "scan2", Category: verifyCatScanning, Status: verifyStatusFail, Detail: "bad"},
			{Name: "contain1", Category: verifyCatContainment, Status: verifyStatusFail, Detail: "exposed"},
		},
		Summary: VerifyReportSummary{
			Total: 3, Passed: 1, Failed: 2, Scanning: verifyScanningDegraded,
			Containment: verifyContainmentExposed,
		},
	}
	var buf bytes.Buffer
	printVerifyTable(&buf, report, false)
	out := buf.String()
	if !strings.Contains(out, "2 FAILED") {
		t.Errorf("expected '2 FAILED' in output:\n%s", out)
	}
	if !strings.Contains(out, "Scanning: degraded") {
		t.Errorf("expected 'Scanning: degraded' in output:\n%s", out)
	}
	if !strings.Contains(out, "Containment: exposed") {
		t.Errorf("expected 'Containment: exposed' in output:\n%s", out)
	}
}

// TestSignVerifyReport_InvalidUTF8DetailVerifiesAfterParse covers a check
// detail holding invalid UTF-8, for example an error string built from
// system output. A verifier rebuilds the signed bytes from the parsed report,
// so the signature must cover the form that parse produces.
func TestSignVerifyReport_InvalidUTF8DetailVerifiesAfterParse(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("generating signing key: %v", err)
	}
	report := VerifyReport{Checks: []VerifyReportCheck{{
		Name:     "no_direct_http",
		Category: verifyCatContainment,
		Status:   verifyStatusUnknown,
		Detail:   "dial failed: " + string([]byte{0xff}),
	}}}
	keyPath := filepath.Join(t.TempDir(), "verify.key")
	if err := signing.SavePrivateKey(priv, keyPath); err != nil {
		t.Fatalf("saving signing key: %v", err)
	}
	if err := signVerifyReport(&report, keyPath); err != nil {
		t.Fatalf("signing report: %v", err)
	}
	encoded, err := json.Marshal(report)
	if err != nil {
		t.Fatalf("marshalling signed report: %v", err)
	}
	var decoded VerifyReport
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatalf("unmarshalling signed report: %v", err)
	}
	sig, err := base64.StdEncoding.DecodeString(decoded.Signature)
	if err != nil {
		t.Fatalf("decoding signature: %v", err)
	}
	decoded.Signature = ""
	canonical, err := json.Marshal(decoded)
	if err != nil {
		t.Fatalf("canonical marshal: %v", err)
	}
	if !ed25519.Verify(pub, canonical, sig) {
		t.Fatal("signature does not verify over the parsed report")
	}
}

func TestVerifyReportConfigAndScopeParity(t *testing.T) {
	path := filepath.Join(t.TempDir(), "policy with spaces.yaml")
	report := BuildVerifyReport(&VerifyEnv{RunCtx: "host"}, nil, path)
	data, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	var decoded VerifyReport
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	printVerifyTable(&out, report, false)
	if decoded.ConfigFile != path || !strings.Contains(out.String(), fmt.Sprintf("Config: %q", decoded.ConfigFile)) {
		t.Fatalf("config provenance mismatch: %s", &out)
	}
	if !strings.Contains(decoded.Scope, "does not verify real client routing") || !strings.Contains(out.String(), decoded.Scope) {
		t.Fatalf("synthetic scope mismatch: %s", &out)
	}
	if strings.Contains(VerifyInstallCmd().Short, "protecting this agent") {
		t.Fatal("short help claims current-agent protection")
	}
}

func TestVerifyReportQuotesConfigPath(t *testing.T) {
	for _, tc := range []struct{ name, path, want string }{
		{"spaces", "policy name.yaml", `Config: "policy name.yaml"`},
		{"quotes", `policy "name".yaml`, `Config: "policy \"name\".yaml"`},
		{"newline", "policy\nname.yaml", `Config: "policy\nname.yaml"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			report := BuildVerifyReport(&VerifyEnv{RunCtx: "host"}, nil, tc.path)
			var out bytes.Buffer
			printVerifyTable(&out, report, false)
			if !strings.Contains(out.String(), tc.want+"\nScope:") {
				t.Fatalf("config path was not quoted on one line: %q", out.String())
			}
			data, err := json.Marshal(report)
			if err != nil {
				t.Fatal(err)
			}
			var decoded VerifyReport
			if err := json.Unmarshal(data, &decoded); err != nil {
				t.Fatal(err)
			}
			if report.ConfigFile != tc.path || decoded.ConfigFile != tc.path {
				t.Fatalf("report config path changed: %q, JSON %q", report.ConfigFile, decoded.ConfigFile)
			}
		})
	}
}

func TestCheckScanningPolicy_VerifiedCallerScope(t *testing.T) {
	pair := config.MCPDoorEnrollment{Subject: "enrolled", ClientID: "fixture-client"}
	for _, tc := range []struct {
		name string
		rule config.ToolPolicyRule
	}{
		{"callers", config.ToolPolicyRule{ToolPattern: "^bash$", Callers: []config.MCPDoorEnrollment{pair}}},
		{"except_callers", config.ToolPolicyRule{ToolPattern: "^bash$", ExceptCallers: []config.MCPDoorEnrollment{pair}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := testScanEnv(t)
			env.Cfg.MCPToolPolicy = config.MCPToolPolicy{Enabled: true, Action: config.ActionBlock, Rules: []config.ToolPolicyRule{tc.rule}}
			env.PolicyCfg = policy.New(env.Cfg.MCPToolPolicy)
			out := checkScanningPolicy(env)
			if out.Status != verifyStatusUnknown || !strings.Contains(out.Detail, tc.name) ||
				!strings.Contains(out.Detail, pair.ClientID) || !strings.Contains(out.Detail, "depends on the verified door caller") {
				t.Fatalf("verify-install asserted a definitive door result: %+v", out)
			}
		})
	}
}

// verify-install exercises the same Browser Shield the proxy runs, so the
// hidden-trap word pass follows the wording switch while the structural passes
// keep working.
func TestCheckBrowserShield_TrapWordsFollowWordingSwitch(t *testing.T) {
	const ownRule = "operator rule only"
	for _, mode := range []string{config.ActionAllow, config.ActionWarn, ownRule} {
		t.Run(mode, func(t *testing.T) {
			env := testScanEnv(t)
			switch mode {
			case config.ActionAllow:
				disabled := false
				env.Cfg.PromptInjectionDetection = &config.PromptInjectionDetection{Enabled: &disabled}
			case config.ActionWarn:
				env.Cfg.PromptInjectionDetection = &config.PromptInjectionDetection{Action: config.ActionWarn}
			default:
				// The wording layer runs, but not the built-in words the trap pass uses.
				env.Cfg.PromptInjectionDetection = nil
				env.Cfg.ResponseScanning.Enabled = true
				env.Cfg.ResponseScanning.Patterns = []config.ResponseScanPattern{{Name: "Own Rule", Regex: "purple elephant"}}
			}
			r := checkBrowserShield(env)
			if r.Status != verifyStatusPass {
				t.Fatalf("structural rewrites must still pass: %s: %s", r.Status, r.Detail)
			}
			if r.Evidence["trap_hits"] != "0" || r.Evidence["extension_hits"] == "0" || r.Evidence["tracking_hits"] == "0" {
				t.Fatalf("evidence = %+v", r.Evidence)
			}
		})
	}
}

func TestCheckScanningPolicyExplainsActionOnly(t *testing.T) {
	for _, actionOnly := range []bool{true, false} {
		cfg := config.Defaults()
		cfg.MCPToolPolicy = config.MCPToolPolicy{Action: config.ActionBlock, BuiltInRules: actionOnly}
		got := checkScanningPolicy(&VerifyEnv{Cfg: cfg})
		if got.Status != verifyStatusFail || strings.Contains(got.Detail, "disabled in config") == actionOnly {
			t.Fatalf("action only %v: %+v", actionOnly, got)
		}
	}
}

func TestMLDSASavedInstallReport(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "report.key")
	if err := signing.SavePrivateKey(priv, keyPath); err != nil {
		t.Fatal(err)
	}
	report := VerifyReport{Version: "test"}
	if err := signVerifyReport(&report, keyPath); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "report.json")
	if err := writeVerifyReportFile(report, path, nil); err != nil {
		t.Fatal(err)
	}
	classical, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		t.Fatal(err)
	}
	_, pin, key := testsignedexport.Key(t, signedexport.Install)
	paired := filepath.Join(dir, "paired-report.json")
	if err := writeVerifyReportFile(report, paired, key); err != nil {
		t.Fatal(err)
	}
	signed, err := os.ReadFile(filepath.Clean(paired))
	if err != nil || !bytes.Equal(classical, signed) {
		t.Fatalf("installation report bytes changed: %v", err)
	}
	if _, err := signedexport.Install.Verify(paired, signed, pin); err != nil {
		t.Fatal(err)
	}
	for _, jsonMode := range []bool{true, false} {
		name := "text"
		if jsonMode {
			name = "json"
		}
		t.Run(name, func(t *testing.T) {
			testsignedexport.Check(t, signedexport.Install, path, func(pin string) (string, error) {
				cmd := VerifyInstallCmd()
				var out bytes.Buffer
				cmd.SetOut(&out)
				args := []string{"report", path, "--key", fmt.Sprintf("%x", pub)}
				if jsonMode {
					args = append(args, "--json")
				}
				if pin != "" {
					args = append(args, "--"+signedexport.PinFlag, pin)
				}
				cmd.SetArgs(args)
				err := cmd.Execute()
				if pin == "" {
					if strings.Contains(out.String(), "signatures_checked") || strings.Contains(out.String(), "Signatures checked") {
						t.Errorf("unpinned %s output reported companion verification:\n%s", name, out.String())
					}
					if jsonMode && !strings.Contains(out.String(), `"verified":true`) {
						t.Errorf("unpinned json output missing verified:true:\n%s", out.String())
					}
					if !jsonMode && !strings.Contains(out.String(), "Installation report signature verified") {
						t.Errorf("unpinned text output missing verification confirmation:\n%s", out.String())
					}
					return out.String() + "Ed25519 only", err
				}
				return out.String(), err
			})
		})
	}
}

func TestInstallReportRejectsPrimarySignatureFailures(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	other, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "report.key")
	if err := signing.SavePrivateKey(priv, keyPath); err != nil {
		t.Fatal(err)
	}
	report := VerifyReport{Version: "test"}
	if err := signVerifyReport(&report, keyPath); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "report.json")
	if err := writeVerifyReportFile(report, path, nil); err != nil {
		t.Fatal(err)
	}
	original, err := os.ReadFile(path) // #nosec G304 -- test-owned file
	if err != nil {
		t.Fatal(err)
	}
	verify := func(file string, key ed25519.PublicKey) (string, error) {
		cmd := verifyInstallReportCmd()
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetErr(&out)
		cmd.SetArgs([]string{file, "--key", fmt.Sprintf("%x", key)})
		err := cmd.Execute()
		return out.String(), err
	}
	if out, err := verify(path, pub); err != nil || !strings.Contains(out, "Installation report signature verified") {
		t.Fatalf("control: %v\n%s", err, out)
	}
	changed := report
	changed.Version = "changed"
	changedPath := filepath.Join(dir, "changed.json")
	if err := writeVerifyReportFile(changed, changedPath, nil); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(dir, "missing-sig.json")
	unsigned := report
	unsigned.Signature = ""
	if err := writeVerifyReportFile(unsigned, missing, nil); err != nil {
		t.Fatal(err)
	}
	malformed := filepath.Join(dir, "malformed-sig.json")
	bad := report
	bad.Signature = "!!!!"
	if err := writeVerifyReportFile(bad, malformed, nil); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		file string
		key  ed25519.PublicKey
	}{
		{name: "wrong key", file: path, key: other},
		{name: "changed field", file: changedPath, key: pub},
		{name: "missing signature", file: missing, key: pub},
		{name: "malformed signature", file: malformed, key: pub},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, err := verify(tc.file, tc.key)
			if err == nil || strings.Contains(out, "Installation report signature verified") || strings.Contains(out, `"verified":true`) {
				t.Fatalf("accepted bad report: %v\n%s", err, out)
			}
		})
	}
	cmd := verifyInstallReportCmd()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetArgs([]string{path, "--key", fmt.Sprintf("%x", pub), "--" + signedexport.PinFlag + "="})
	if err := cmd.Execute(); err == nil || strings.Contains(out.String(), "verified") {
		t.Fatalf("empty pin: %v\n%s", err, out.String())
	}
	if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, original) { // #nosec G304 -- test-owned file
		t.Fatal("reader changed the report")
	}
}

func TestVerifyInstallWriterRefusalsLeaveKeys(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "sign.key")
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = pub
	if err := signing.SavePrivateKey(priv, keyPath); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(keyPath) // #nosec G304 -- test-owned file
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "report.json")
	for _, tc := range []struct {
		name string
		args []string
		out  string
	}{
		{name: "empty key", args: []string{"--sign", keyPath, "--output", out, "--" + signedexport.KeyFlag + "="}, out: out},
		{name: "output aliases key", args: []string{"--sign", keyPath, "--output", keyPath, "--" + signedexport.KeyFlag, filepath.Join(dir, "companion.key")}, out: ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := VerifyInstallCmd()
			cmd.SetArgs(tc.args)
			if err := cmd.Execute(); err == nil {
				t.Fatal("writer accepted the refusal case")
			}
			got, err := os.ReadFile(keyPath) // #nosec G304 -- test-owned file
			if err != nil || !bytes.Equal(got, before) {
				t.Fatal("writer changed the signing key")
			}
			if tc.out != "" {
				if _, err := os.Lstat(tc.out); !os.IsNotExist(err) {
					t.Fatalf("writer created %s: %v", tc.out, err)
				}
			}
		})
	}
}

func TestMLDSAInstallUnreadableKey(t *testing.T) {
	cmd := VerifyInstallCmd()
	missing := filepath.Join(t.TempDir(), "missing.key")
	cmd.SetArgs([]string{"--sign", missing, "--output", filepath.Join(t.TempDir(), "report.json"), "--" + signedexport.KeyFlag, missing})
	if err := cmd.Execute(); err == nil || !strings.Contains(err.Error(), "read ML-DSA-87 key") {
		t.Fatalf("missing key: %v", err)
	}
}

// Without an ML-DSA key the report is written in place, so a path that can't be
// renamed over, such as /dev/stdout, still works.
func TestVerifyReportWithoutMLDSAKeyIsWrittenInPlace(t *testing.T) {
	target := filepath.Join(t.TempDir(), "report.json")
	if err := os.WriteFile(target, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(target, link); err != nil {
		t.Skip(err)
	}
	if err := writeVerifyReportFile(VerifyReport{}, link, nil); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(filepath.Clean(target)); err != nil || len(data) == 0 {
		t.Fatalf("the report didn't reach the linked file: %d bytes, %v", len(data), err)
	}
}
