// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package runtime

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/audit"
	"github.com/luckyPipewrench/pipelock/internal/cli/runtimeconfig"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/configtest"
	"github.com/luckyPipewrench/pipelock/internal/contract"
	"github.com/luckyPipewrench/pipelock/internal/contract/runtime/contractruntimetest"
	"github.com/luckyPipewrench/pipelock/internal/edition/licenseclocktest"
	"github.com/luckyPipewrench/pipelock/internal/filesentry"
	mcptools "github.com/luckyPipewrench/pipelock/internal/mcp/tools"
	"github.com/luckyPipewrench/pipelock/internal/metrics"
	"github.com/luckyPipewrench/pipelock/internal/posture"
	"github.com/luckyPipewrench/pipelock/internal/posturebinding"
	"github.com/luckyPipewrench/pipelock/internal/proxy"
	"github.com/luckyPipewrench/pipelock/internal/rules"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
	"github.com/luckyPipewrench/pipelock/internal/signing"
	"github.com/luckyPipewrench/pipelock/internal/testwait"
)

const (
	serverTestUpstreamURL     = "http://127.0.0.1:1"
	serverTestEphemeralListen = "127.0.0.1:0"
)

type stringerFunc func() string

func (f stringerFunc) String() string { return f() }

func writeServerTestConfig(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	return path
}

func installServerTestStandardBundle(t *testing.T, xdgDataHome string, includeResponse bool) {
	t.Helper()

	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("generate bundle signing key: %v", err)
	}
	oldKeyring := rules.KeyringHex
	rules.KeyringHex = strings.Join(nonEmptyStrings(oldKeyring, hex.EncodeToString(pub)), ",")
	t.Cleanup(func() {
		rules.KeyringHex = oldKeyring
	})

	bundleDir := filepath.Join(xdgDataHome, "pipelock", "rules", rules.StandardBundleName)
	if err := os.MkdirAll(bundleDir, 0o750); err != nil {
		t.Fatalf("mkdir rules bundle dir: %v", err)
	}
	bundleYAML := `format_version: 1
name: pipelock-standard
version: "2026.07.0"
author: Test Author
description: Test standard bundle
license: Apache-2.0
rules:
  - id: dlp-anthropic-api-key
    type: dlp
    status: stable
    name: Anthropic API Key
    description: Replaces the compiled standard Anthropic key pattern
    severity: critical
    confidence: high
    pattern:
      regex: 'test-anthropic-[A-Za-z0-9]{8,}'
`
	if includeResponse {
		bundleYAML += `  - id: response-new-instructions
    type: injection
    status: stable
    name: New Instructions
    description: Replaces the compiled standard response instruction pattern
    severity: high
    confidence: high
    pattern:
      regex: '(?i)test-new-instructions'
`
	}
	bundlePath := filepath.Join(bundleDir, "bundle.yaml")
	if err := os.WriteFile(bundlePath, []byte(bundleYAML), 0o600); err != nil {
		t.Fatalf("write bundle.yaml: %v", err)
	}
	sig, err := signing.SignFile(bundlePath, priv)
	if err != nil {
		t.Fatalf("sign bundle.yaml: %v", err)
	}
	sigPath := bundlePath + signing.SigExtension
	if err := signing.SaveSignature(sig, sigPath); err != nil {
		t.Fatalf("save bundle signature: %v", err)
	}
	// Keep the generated signature owner-only (project file-perm convention);
	// SaveSignature writes 0o644 and this is a test fixture in a temp dir.
	if err := os.Chmod(sigPath, 0o600); err != nil {
		t.Fatalf("chmod bundle signature: %v", err)
	}
	sum := sha256.Sum256([]byte(bundleYAML))
	if err := rules.WriteLockFile(filepath.Join(bundleDir, "bundle.lock"), &rules.LockFile{
		InstalledVersion:  "2026.07.0",
		Source:            "test",
		BundleSHA256:      hex.EncodeToString(sum[:]),
		SignerFingerprint: rules.KeyFingerprint(pub),
	}); err != nil {
		t.Fatalf("write bundle.lock: %v", err)
	}
}

func installServerTestToolPoisonBundle(t *testing.T, xdgDataHome string) string {
	t.Helper()

	bundleDir := filepath.Join(xdgDataHome, "pipelock", "rules", "community-tool-poison")
	if err := os.MkdirAll(bundleDir, 0o750); err != nil {
		t.Fatalf("mkdir tool-poison bundle dir: %v", err)
	}
	writeServerTestToolPoisonBundle(t, bundleDir, "test-tool-poison")
	return bundleDir
}

func writeServerTestToolPoisonBundle(t *testing.T, bundleDir, regex string) {
	t.Helper()

	bundleYAML := `format_version: 1
name: community-tool-poison
version: "2026.07.0"
author: Test Author
description: Test tool-poison bundle
license: Apache-2.0
rules:
  - id: tool-poison-shell
    type: tool-poison
    status: stable
    name: Shell Tool Poison
    description: Detects shell-like tool poison
    severity: critical
    confidence: high
    pattern:
      regex: '` + regex + `'
      scan_field: description
`
	bundlePath := filepath.Join(bundleDir, "bundle.yaml")
	if err := os.WriteFile(bundlePath, []byte(bundleYAML), 0o600); err != nil {
		t.Fatalf("write tool-poison bundle.yaml: %v", err)
	}
	sum := sha256.Sum256([]byte(bundleYAML))
	if err := rules.WriteLockFile(filepath.Join(bundleDir, "bundle.lock"), &rules.LockFile{
		InstalledVersion: "2026.07.0",
		Source:           "test",
		BundleSHA256:     hex.EncodeToString(sum[:]),
		Unsigned:         true,
	}); err != nil {
		t.Fatalf("write tool-poison bundle.lock: %v", err)
	}
}

func installServerTestBrokenBundle(t *testing.T, xdgDataHome string) {
	t.Helper()

	bundleDir := filepath.Join(xdgDataHome, "pipelock", "rules", "broken-community")
	if err := os.MkdirAll(bundleDir, 0o750); err != nil {
		t.Fatalf("mkdir broken bundle dir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(bundleDir, "bundle.yaml"), []byte(`format_version: 1
name: broken-community
version: "2026.07.0"
author: Test Author
description: Broken bundle without a lock file
license: Apache-2.0
rules: []
`), 0o600); err != nil {
		t.Fatalf("write broken bundle.yaml: %v", err)
	}
}

func installServerTestUnavailableFeatureBundle(t *testing.T, xdgDataHome string) {
	t.Helper()

	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("generate unavailable bundle signing key: %v", err)
	}
	oldKeyring := rules.KeyringHex
	rules.KeyringHex = strings.Join(nonEmptyStrings(oldKeyring, hex.EncodeToString(pub)), ",")
	t.Cleanup(func() {
		rules.KeyringHex = oldKeyring
	})

	bundleDir := filepath.Join(xdgDataHome, "pipelock", "rules", "needs-future-engine")
	if err := os.MkdirAll(bundleDir, 0o750); err != nil {
		t.Fatalf("mkdir unavailable bundle dir: %v", err)
	}
	// The expiry is computed, not pinned. A bundle whose expires_at has passed
	// is reported as expired by the freshness check, which would confound this
	// test's actual subject — a bundle that needs an unavailable engine feature
	// — on a calendar date with no commit involved.
	bundleYAML := `format_version: 2
name: needs-future-engine
version: "2026.07.0"
author: Test Author
description: Test availability-failing bundle
license: Apache-2.0
tier: community
monotonic_version: 1
published_at: "2026-04-01T00:00:00Z"
expires_at: "` + time.Now().UTC().AddDate(1, 0, 0).Format(time.RFC3339) + `"
key_id: ` + rules.KeyFingerprint(pub) + `
required_features:
  - dlp
  - quantum_crypto
rules:
  - id: dlp-future-secret
    type: dlp
    status: stable
    name: Future Secret
    description: Requires a future engine feature
    severity: critical
    confidence: high
    pattern:
      regex: 'future-secret-[0-9]+'
`
	bundlePath := filepath.Join(bundleDir, "bundle.yaml")
	if err := os.WriteFile(bundlePath, []byte(bundleYAML), 0o600); err != nil {
		t.Fatalf("write unavailable bundle.yaml: %v", err)
	}
	sig, err := signing.SignFile(bundlePath, priv)
	if err != nil {
		t.Fatalf("sign unavailable bundle.yaml: %v", err)
	}
	sigPath := bundlePath + signing.SigExtension
	if err := signing.SaveSignature(sig, sigPath); err != nil {
		t.Fatalf("save unavailable bundle signature: %v", err)
	}
	if err := os.Chmod(sigPath, 0o600); err != nil {
		t.Fatalf("chmod unavailable bundle signature: %v", err)
	}
	sum := sha256.Sum256([]byte(bundleYAML))
	if err := rules.WriteLockFile(filepath.Join(bundleDir, "bundle.lock"), &rules.LockFile{
		InstalledVersion:  "2026.07.0",
		Source:            "test",
		BundleSHA256:      hex.EncodeToString(sum[:]),
		SignerFingerprint: rules.KeyFingerprint(pub),
	}); err != nil {
		t.Fatalf("write unavailable bundle.lock: %v", err)
	}
}

func installServerTestDLPBundle(t *testing.T, xdgDataHome, validator string) string {
	t.Helper()

	bundleDir := filepath.Join(xdgDataHome, "pipelock", "rules", "community-dlp")
	if err := os.MkdirAll(bundleDir, 0o750); err != nil {
		t.Fatalf("mkdir DLP bundle dir: %v", err)
	}
	writeServerTestDLPBundle(t, bundleDir, validator)
	return bundleDir
}

func writeServerTestDLPBundle(t *testing.T, bundleDir, validator string) {
	t.Helper()

	var validatorLine string
	if validator != "" {
		validatorLine = "      validator: " + validator + "\n"
	}
	bundleYAML := `format_version: 1
name: community-dlp
version: "2026.07.0"
author: Test Author
description: Test DLP bundle
license: Apache-2.0
rules:
  - id: dlp-secret
    type: dlp
    status: stable
    name: Test Bundle Secret
    description: Detects test bundle secrets
    severity: critical
    confidence: high
    pattern:
      regex: 'test-secret-[0-9]+'
` + validatorLine
	bundlePath := filepath.Join(bundleDir, "bundle.yaml")
	if err := os.WriteFile(bundlePath, []byte(bundleYAML), 0o600); err != nil {
		t.Fatalf("write DLP bundle.yaml: %v", err)
	}
	sum := sha256.Sum256([]byte(bundleYAML))
	if err := rules.WriteLockFile(filepath.Join(bundleDir, "bundle.lock"), &rules.LockFile{
		InstalledVersion: "2026.07.0",
		Source:           "test",
		BundleSHA256:     hex.EncodeToString(sum[:]),
		Unsigned:         true,
	}); err != nil {
		t.Fatalf("write DLP bundle.lock: %v", err)
	}
}

type serverTestWebhookEvent struct {
	Severity string         `json:"severity"`
	Type     string         `json:"type"`
	Fields   map[string]any `json:"fields"`
}

func newServerTestWebhook(t *testing.T) (string, <-chan serverTestWebhookEvent) {
	t.Helper()
	events := make(chan serverTestWebhookEvent, 8)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("webhook method = %s, want POST", r.Method)
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		var event serverTestWebhookEvent
		if err := json.NewDecoder(r.Body).Decode(&event); err != nil {
			t.Errorf("decode webhook event: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		events <- event
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(srv.Close)
	return srv.URL, events
}

func waitForRuleBundleWebhookEvent(t *testing.T, events <-chan serverTestWebhookEvent) serverTestWebhookEvent {
	t.Helper()
	timer := time.NewTimer(testwait.Deadline(5 * time.Second))
	defer timer.Stop()
	for {
		select {
		case event := <-events:
			if event.Type == "rule_bundle_degraded" {
				return event
			}
		case <-timer.C:
			t.Fatal("timed out waiting for rule_bundle_degraded webhook event")
		}
	}
}

func writeServerTestConfigWithWebhook(t *testing.T, webhookURL, mode string, allowDegraded bool) string {
	t.Helper()
	var allowLine string
	if allowDegraded {
		allowLine = "  allow_degraded: true\n"
	}
	return writeServerTestConfig(t, strings.Join([]string{
		"version: 1",
		"mode: " + mode,
		"prompt_injection_detection:",
		"  enabled: true",
		"api_allowlist:",
		"  - api.vendor.example",
		"rules:",
		"  min_confidence: medium",
		strings.TrimSuffix(allowLine, "\n"),
		"emit:",
		"  webhook:",
		"    url: " + strconv.Quote(webhookURL),
		"    min_severity: warn",
		"    timeout_seconds: 5",
		"    queue_size: 16",
		"",
	}, "\n"))
}

func nonEmptyStrings(values ...string) []string {
	out := make([]string, 0, len(values))
	for _, v := range values {
		if v != "" {
			out = append(out, v)
		}
	}
	return out
}

// newTestServer builds a Server with an in-memory stderr sink and no
// listener bindings yet. Defaults() provides a populated api_allowlist so
// strict-mode overrides stay valid through cfg.Validate. The returned
// buffer captures every stderr write performed during construction and
// any subsequent Reload call. Tests that call Start use newTestServerForStart
// so Start owns resource cleanup.
func newTestServer(t *testing.T, mutate func(*ServerOpts)) (*Server, *syncBuffer) {
	t.Helper()
	s, buf := newTestServerForStart(t, mutate)
	t.Cleanup(s.cleanup)
	return s, buf
}

// newTestServerForStart leaves resource cleanup to Start. Callers join Start
// before test cleanup restores configuration, hooks, or the environment.
func newTestServerForStart(t *testing.T, mutate func(*ServerOpts)) (*Server, *syncBuffer) {
	t.Helper()
	buf := &syncBuffer{}
	opts := ServerOpts{
		Stdout:                            buf,
		Stderr:                            buf,
		allowEphemeralListenersForTesting: true,
	}
	if mutate != nil {
		mutate(&opts)
	}
	s, err := NewServer(opts)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	return s, buf
}

func waitForServerCancel(t *testing.T, s *Server) {
	t.Helper()
	testwait.For(t, 2*time.Second, func() bool {
		s.cancelMu.Lock()
		ready := s.internalCancel != nil
		s.cancelMu.Unlock()
		return ready
	}, "server to publish internal cancel")
}

func waitForServerOutput(t *testing.T, buf *syncBuffer, want string) {
	t.Helper()
	testwait.For(t, 3*time.Second, func() bool {
		return buf.contains(want)
	}, "server output %q:\n%s", want, stringerFunc(buf.String))
}

// TestNewServer_AppliesCLIOverrides verifies that ModeChanged / ListenChanged
// drive Mode and FetchProxy.Listen overrides on the loaded config. This is
// the behavior RunCmd used to implement via cobra.Flag.Changed().
func TestNewServer_AppliesCLIOverrides(t *testing.T) {
	listenAddr := serverTestEphemeralListen
	s, _ := newTestServer(t, func(o *ServerOpts) {
		o.Mode = config.ModeAudit
		o.ModeChanged = true
		o.Listen = listenAddr
		o.ListenChanged = true
	})
	if s.cfg.Mode != config.ModeAudit {
		t.Errorf("Mode override: want %q, got %q", config.ModeAudit, s.cfg.Mode)
	}
	if s.cfg.FetchProxy.Listen != listenAddr {
		t.Errorf("Listen override: want %q, got %q", listenAddr, s.cfg.FetchProxy.Listen)
	}

	// Without ModeChanged / ListenChanged the opts values must be ignored.
	s2, _ := newTestServer(t, func(o *ServerOpts) {
		o.Mode = config.ModeStrict // intentionally different
		o.Listen = "127.0.0.1:1"   // intentionally different
	})
	if s2.cfg.Mode != config.ModeBalanced {
		t.Errorf("Mode without ModeChanged: want default %q, got %q", config.ModeBalanced, s2.cfg.Mode)
	}
	if s2.cfg.FetchProxy.Listen == "127.0.0.1:1" {
		t.Errorf("Listen override fired without ListenChanged: got %q", s2.cfg.FetchProxy.Listen)
	}
}

func TestNewServer_SurfacesValidateWarnings(t *testing.T) {
	_, buf := newTestServer(t, func(o *ServerOpts) {
		o.Listen = "0.0.0.0:0"
		o.ListenChanged = true
	})
	if !buf.contains("WARNING: fetch_proxy.listen") {
		t.Fatalf("stderr missing fetch_proxy.listen warning:\n%s", buf.String())
	}
}

func TestStartupSummaryLine(t *testing.T) {
	s, _ := newTestServer(t, func(o *ServerOpts) {
		o.Listen = serverTestEphemeralListen
		o.ListenChanged = true
	})

	// Pass a resolved address DISTINCT from cfg.FetchProxy.Listen (":0") so the
	// assertions prove the summary uses the passed fetchAddr rather than
	// re-reading the configured listen value.
	line := s.startupSummaryLine(s.cfg, "127.0.0.1:65432")
	for _, want := range []string{
		"Check:",
		"mode=balanced",
		"listeners=fetch=127.0.0.1:65432",
		"allowlist=6",
		"dlp_patterns=",
		"checks=",
		"entropy=on",
		"pipelock explain",
	} {
		if !strings.Contains(line, want) {
			t.Fatalf("summary missing %q:\n%s", want, line)
		}
	}
	if strings.Contains(line, "scanners=") {
		t.Fatalf("summary should describe aggregate checks, not scanner count:\n%s", line)
	}
}

func TestStartupSummaryLineIncludesKillAPIWhenTokenComesFromEnv(t *testing.T) {
	envToken := strings.Repeat("x", 16)
	t.Setenv(config.EnvKillSwitchAPIToken, envToken)
	cfgPath := writeServerTestConfig(t, `
kill_switch:
  api_listen: "127.0.0.1:19091"
`)
	s, _ := newTestServer(t, func(o *ServerOpts) {
		o.ConfigFile = cfgPath
	})

	// Pass a resolved address DISTINCT from cfg.FetchProxy.Listen (":0") so the
	// assertions prove the summary uses the passed fetchAddr rather than
	// re-reading the configured listen value.
	line := s.startupSummaryLine(s.cfg, "127.0.0.1:65432")
	if !strings.Contains(line, "kill_api=127.0.0.1:19091") {
		t.Fatalf("summary missing env-token kill API listener:\n%s", line)
	}
	if strings.Contains(line, envToken) {
		t.Fatalf("summary leaked env token value:\n%s", line)
	}
}

func TestStartupSummaryLineKillAPIResolvedMatrix(t *testing.T) {
	envToken := strings.Repeat("e", 16)
	tests := []struct {
		name       string
		yaml       string
		envToken   string
		want       string
		wantAbsent string
	}{
		{
			name:       "unset",
			wantAbsent: "kill_api=",
		},
		{
			name: "yaml token main listener",
			yaml: `
kill_switch:
  api_token: "yaml-token"
`,
			want: "kill_api=127.0.0.1:65432",
		},
		{
			name: "yaml token separate listener",
			yaml: `
kill_switch:
  api_token: "yaml-token"
  api_listen: "127.0.0.1:19091"
`,
			want: "kill_api=127.0.0.1:19091",
		},
		{
			name:     "env token separate listener",
			envToken: envToken,
			yaml: `
kill_switch:
  api_listen: "127.0.0.1:19091"
`,
			want: "kill_api=127.0.0.1:19091",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv(config.EnvKillSwitchAPIToken, tt.envToken)
			cfgPath := ""
			if tt.yaml != "" {
				cfgPath = writeServerTestConfig(t, tt.yaml)
			}
			s, _ := newTestServer(t, func(o *ServerOpts) {
				o.Listen = serverTestEphemeralListen
				o.ListenChanged = true
				o.ConfigFile = cfgPath
			})

			// Pass a resolved address DISTINCT from cfg.FetchProxy.Listen (":0") so the
			// assertions prove the summary uses the passed fetchAddr rather than
			// re-reading the configured listen value.
			line := s.startupSummaryLine(s.cfg, "127.0.0.1:65432")
			if tt.want != "" && !strings.Contains(line, tt.want) {
				t.Fatalf("summary missing %q:\n%s", tt.want, line)
			}
			if tt.wantAbsent != "" && strings.Contains(line, tt.wantAbsent) {
				t.Fatalf("summary contained %q:\n%s", tt.wantAbsent, line)
			}
			if tt.envToken != "" && strings.Contains(line, tt.envToken) {
				t.Fatalf("summary leaked env token value:\n%s", line)
			}
		})
	}

	t.Run("present api_listen without resolved token is inactive", func(t *testing.T) {
		cfg := config.Defaults()
		cfg.KillSwitch.APIListen = "127.0.0.1:19091"
		resolved, _ := cfg.ResolveRuntime(config.RuntimeResolveOpts{Mode: config.RuntimeForward})
		if killSwitchAPITokenConfigured(resolved) {
			t.Fatal("killSwitchAPITokenConfigured = true with api_listen present but no resolved token")
		}
	})
}

func TestStartupEnabledCheckCountResolvedMatrix(t *testing.T) {
	base := startupEnabledCheckCount(config.Defaults())

	tests := []struct {
		name string
		mut  func(*config.Config)
		mode config.RuntimeMode
		want int
	}{
		{
			name: "address protection enabled",
			mut: func(cfg *config.Config) {
				cfg.AddressProtection.Enabled = true
			},
			mode: config.RuntimeForward,
			want: base + 1,
		},
		{
			name: "address protection present but disabled",
			mut: func(cfg *config.Config) {
				cfg.AddressProtection.AllowedAddresses = []string{"0x1111111111111111111111111111111111111111"}
			},
			mode: config.RuntimeForward,
			want: base,
		},
		{
			name: "mcp tool policy enabled",
			mut: func(cfg *config.Config) {
				cfg.MCPToolPolicy.Enabled = true
				cfg.MCPToolPolicy.Action = config.ActionWarn
			},
			mode: config.RuntimeForward,
			want: base + 1,
		},
		{
			name: "mcp redirect profile present but policy disabled",
			mut: func(cfg *config.Config) {
				cfg.MCPToolPolicy.RedirectProfiles = map[string]config.RedirectProfile{
					"fetch_proxy": {Exec: []string{"/proc/self/exe", "internal-redirect", "fetch-proxy"}},
				}
			},
			mode: config.RuntimeForward,
			want: base,
		},
		{
			name: "mcp listener auto enable",
			mode: config.RuntimeForwardWithMCPListener,
			want: base + 3,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := config.Defaults()
			if tt.mut != nil {
				tt.mut(cfg)
			}
			resolved, _ := cfg.ResolveRuntime(config.RuntimeResolveOpts{Mode: tt.mode})
			if got := startupEnabledCheckCount(resolved); got != tt.want {
				t.Fatalf("startupEnabledCheckCount = %d, want %d", got, tt.want)
			}
		})
	}
}

func TestStartupEntropyStateOff(t *testing.T) {
	cfg := config.Defaults()
	cfg.FetchProxy.Monitoring.EntropyThreshold = 0
	cfg.FetchProxy.Monitoring.SubdomainEntropyThreshold = 0

	if got := startupEntropyState(cfg); got != "off" {
		t.Fatalf("entropy state = %q, want off", got)
	}
}

func TestStartupEnabledCheckCountIncludesURLScannerFloor(t *testing.T) {
	seedDisabled := false
	cfg := &config.Config{
		Mode: config.ModeBalanced,
		FetchProxy: config.FetchProxy{
			Monitoring: config.Monitoring{MaxURLLength: 2048},
		},
		SeedPhraseDetection: config.SeedPhraseDetection{Enabled: &seedDisabled},
	}

	if got := startupEnabledCheckCount(cfg); got != 8 {
		t.Fatalf("startupEnabledCheckCount = %d, want parser/length/scheme/CRLF/path/core-SSRF/core-DLP/context floor", got)
	}
}

func TestNewServer_ValidatesListenerFlagPairs(t *testing.T) {
	for _, tt := range []struct {
		name string
		opts ServerOpts
		want string
	}{
		{
			name: "mcp listen without upstream",
			opts: ServerOpts{MCPListen: serverTestEphemeralListen},
			want: "--mcp-listen requires --mcp-upstream",
		},
		{
			name: "mcp upstream without listen",
			opts: ServerOpts{MCPUpstream: serverTestUpstreamURL},
			want: "--mcp-upstream requires --mcp-listen",
		},
		{
			name: "invalid mcp upstream",
			opts: ServerOpts{MCPListen: serverTestEphemeralListen, MCPUpstream: "ftp://127.0.0.1:1"},
			want: "invalid --mcp-upstream",
		},
		{
			name: "reverse proxy without upstream",
			opts: ServerOpts{ReverseProxy: true},
			want: "--reverse-proxy requires --reverse-upstream",
		},
		{
			name: "reverse upstream without proxy",
			opts: ServerOpts{ReverseUpstream: serverTestUpstreamURL},
			want: "--reverse-upstream requires --reverse-proxy",
		},
		{
			name: "invalid reverse upstream",
			opts: ServerOpts{ReverseProxy: true, ReverseUpstream: "ftp://127.0.0.1:1"},
			want: "invalid --reverse-upstream",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, err := NewServer(tt.opts)
			if err == nil {
				t.Fatal("NewServer succeeded, want validation error")
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("error = %q, want substring %q", err.Error(), tt.want)
			}
		})
	}
}

func TestNewServer_RejectsDeferOnMCPListener(t *testing.T) {
	cfgPath := writeServerTestConfig(t, `
mcp_tool_policy:
  enabled: true
  action: defer
  defer_resolver_profiles:
    approve:
      exec: ["/bin/echo", "allow"]
  rules:
    - name: hold-tool
      tool_pattern: "^dangerous_tool$"
      resolution_policy:
        resolver_profile: approve
        allow_on:
          approval: true
`)
	_, err := NewServer(ServerOpts{
		ConfigFile:  cfgPath,
		MCPListen:   serverTestEphemeralListen,
		MCPUpstream: serverTestUpstreamURL,
		Stdout:      io.Discard,
		Stderr:      io.Discard,
	})
	if err == nil {
		t.Fatal("NewServer succeeded, want defer surface validation error")
	}
	if !strings.Contains(err.Error(), "defer is not yet supported on mcp_http_listener") {
		t.Fatalf("error = %q, want mcp_http_listener defer rejection", err.Error())
	}
}

func TestNewServer_DefaultsWritersAndReverseListen(t *testing.T) {
	s, err := NewServer(ServerOpts{
		ReverseProxy:    true,
		ReverseUpstream: serverTestUpstreamURL,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	t.Cleanup(func() { s.cleanup() })

	if s.opts.Stdout != io.Discard {
		t.Fatal("nil stdout should default to io.Discard")
	}
	// opts.Stderr is wrapped in a sync writer to serialize concurrent
	// producers (see NewServer); the underlying writer should still be
	// io.Discard when no stderr was provided.
	syncW, ok := s.opts.Stderr.(*stderrSyncWriter)
	if !ok {
		t.Fatalf("opts.Stderr type = %T, want *stderrSyncWriter", s.opts.Stderr)
	}
	if syncW.w != io.Discard {
		t.Fatal("nil stderr should default to io.Discard under the sync wrapper")
	}
	if s.cfg.ReverseProxy.Listen != ":8890" {
		t.Fatalf("reverse listen = %q, want default :8890", s.cfg.ReverseProxy.Listen)
	}
}

func TestNewServer_ReturnsConstructionErrors(t *testing.T) {
	captureFile := filepath.Join(t.TempDir(), "capture-file")
	if err := os.WriteFile(captureFile, []byte("not a directory"), 0o600); err != nil {
		t.Fatalf("write capture file: %v", err)
	}
	auditDir := t.TempDir()
	auditCfg := writeServerTestConfig(t, strings.Join([]string{
		"mode: balanced",
		"logging:",
		"  output: file",
		"  file: " + strconv.Quote(auditDir),
		"",
	}, "\n"))
	missingKeyCfg := writeServerTestConfig(t, strings.Join([]string{
		"mode: balanced",
		"flight_recorder:",
		"  enabled: true",
		"  dir: " + strconv.Quote(filepath.Join(t.TempDir(), "evidence")),
		"  signing_key_path: " + strconv.Quote(filepath.Join(t.TempDir(), "missing.key")),
		"",
	}, "\n"))

	for _, tt := range []struct {
		name string
		opts ServerOpts
		want string
	}{
		{
			name: "missing config file",
			opts: ServerOpts{ConfigFile: filepath.Join(t.TempDir(), "missing.yaml")},
			want: "loading config",
		},
		{
			name: "invalid config after CLI override",
			opts: ServerOpts{Mode: "invalid-mode", ModeChanged: true},
			want: "invalid config",
		},
		{
			name: "audit logger open error",
			opts: ServerOpts{ConfigFile: auditCfg},
			want: "creating audit logger",
		},
		{
			name: "invalid capture escrow key",
			opts: ServerOpts{CaptureOutput: t.TempDir(), CaptureEscrowKey: "not-hex"},
			want: "invalid --capture-escrow-public-key",
		},
		{
			name: "capture writer open error",
			opts: ServerOpts{CaptureOutput: captureFile},
			want: "creating capture writer",
		},
		{
			name: "flight recorder signing key load error",
			opts: ServerOpts{ConfigFile: missingKeyCfg},
			want: "loading flight recorder signing key",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, err := NewServer(tt.opts)
			if err == nil {
				t.Fatal("NewServer succeeded, want construction error")
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("error = %q, want substring %q", err.Error(), tt.want)
			}
		})
	}
}

func TestNewServer_FlightRecorderAndEnvelopeFromConfig(t *testing.T) {
	tmp := t.TempDir()
	_, priv, err := signing.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	keyPath := filepath.Join(tmp, "receipt.key")
	if err := signing.SavePrivateKey(priv, keyPath); err != nil {
		t.Fatalf("SavePrivateKey: %v", err)
	}
	cfgPath := writeServerTestConfig(t, strings.Join([]string{
		"mode: balanced",
		"flight_recorder:",
		"  enabled: true",
		"  dir: " + strconv.Quote(filepath.Join(tmp, "evidence")),
		"  signing_key_path: " + strconv.Quote(keyPath),
		"mediation_envelope:",
		"  enabled: true",
		"",
	}, "\n"))

	buf := &syncBuffer{}
	s, err := NewServer(ServerOpts{ConfigFile: cfgPath, Stdout: buf, Stderr: buf})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	t.Cleanup(func() { s.cleanup() })

	if s.recorder == nil {
		t.Fatal("recorder should be initialized")
	}
	if s.receiptEmitter == nil {
		t.Fatal("receipt emitter should be initialized when signing key is configured")
	}
	if s.envelopeEmitter == nil {
		t.Fatal("envelope emitter should be initialized")
	}
	for _, want := range []string{"Recorder:", "Receipts:", "Envelope:"} {
		if !buf.contains(want) {
			t.Fatalf("stderr missing %q:\n%s", want, buf.String())
		}
	}
}

// TestNewServer_ResolveRuntimeRuns verifies the ResolveRuntime pipeline
// wired through NewServer. With --mcp-listen the runtime mode is
// RuntimeForwardWithMCPListener which WrapsMCP, so MCP input / tool /
// policy scanning auto-enable and the emitResolveInfoLogs helper writes
// "listener mode" notices to stderr.
func TestNewServer_ResolveRuntimeRuns(t *testing.T) {
	s, buf := newTestServer(t, func(o *ServerOpts) {
		o.MCPListen = serverTestEphemeralListen
		o.MCPUpstream = serverTestUpstreamURL
	})
	if s.runtimeMode != config.RuntimeForwardWithMCPListener {
		t.Errorf("runtimeMode: want RuntimeForwardWithMCPListener, got %v", s.runtimeMode)
	}
	if !s.cfg.MCPInputScanning.Enabled {
		t.Errorf("MCPInputScanning should auto-enable in listener mode")
	}
	if !s.cfg.MCPToolScanning.Enabled {
		t.Errorf("MCPToolScanning should auto-enable in listener mode")
	}
	if !s.cfg.MCPToolPolicy.Enabled {
		t.Errorf("MCPToolPolicy should auto-enable in listener mode")
	}
	if s.bundleResult == nil {
		t.Errorf("bundleResult must be populated by ResolveRuntime merge callback")
	}
	if !buf.contains("auto-enabling MCP input scanning for listener mode") {
		t.Errorf("stderr missing MCP input scanning auto-enable notice: %q", buf.String())
	}
}

func TestNewServer_StrictStartupRejectsTamperedBundleSignature(t *testing.T) {
	xdgDataHome := t.TempDir()
	t.Setenv("XDG_DATA_HOME", xdgDataHome)
	installServerTestStandardBundle(t, xdgDataHome, true)

	sigPath := filepath.Join(xdgDataHome, "pipelock", "rules", rules.StandardBundleName, "bundle.yaml"+signing.SigExtension)
	if err := os.WriteFile(sigPath, []byte("not-a-valid-signature"), 0o600); err != nil {
		t.Fatalf("tamper signature: %v", err)
	}

	buf := &syncBuffer{}
	s, err := NewServer(ServerOpts{
		Mode:                              config.ModeStrict,
		ModeChanged:                       true,
		Stdout:                            buf,
		Stderr:                            buf,
		allowEphemeralListenersForTesting: true,
	})
	if s != nil {
		t.Cleanup(func() { s.cleanup() })
	}
	if err == nil {
		t.Fatal("strict startup with tampered bundle signature should fail closed")
	}
	if !strings.Contains(err.Error(), "rule bundle integrity failure in strict mode") ||
		!strings.Contains(err.Error(), rules.StandardBundleName) {
		t.Fatalf("error = %v, want strict integrity failure naming bundle", err)
	}
	if !buf.contains("SECURITY WARNING: rule bundle " + rules.StandardBundleName + " degraded (integrity)") {
		t.Fatalf("stderr missing integrity degradation warning:\n%s", buf.String())
	}
}

func TestNewServer_StrictStartupRejectsMissingBundleLockfile(t *testing.T) {
	xdgDataHome := t.TempDir()
	t.Setenv("XDG_DATA_HOME", xdgDataHome)
	installServerTestStandardBundle(t, xdgDataHome, true)
	if err := os.Remove(filepath.Join(xdgDataHome, "pipelock", "rules", rules.StandardBundleName, "bundle.lock")); err != nil {
		t.Fatalf("remove lockfile: %v", err)
	}

	buf := &syncBuffer{}
	s, err := NewServer(ServerOpts{
		Mode:                              config.ModeStrict,
		ModeChanged:                       true,
		Stdout:                            buf,
		Stderr:                            buf,
		allowEphemeralListenersForTesting: true,
	})
	if s != nil {
		t.Cleanup(func() { s.cleanup() })
	}
	if err == nil {
		t.Fatal("strict startup with missing bundle lockfile should fail closed")
	}
	if !strings.Contains(err.Error(), "rule bundle integrity failure in strict mode") ||
		!strings.Contains(err.Error(), rules.StandardBundleName+": reading lock file") {
		t.Fatalf("error = %v, want strict integrity failure naming missing lockfile", err)
	}
}

func TestNewServer_StrictStartupRejectsMissingBundleManifest(t *testing.T) {
	xdgDataHome := t.TempDir()
	t.Setenv("XDG_DATA_HOME", xdgDataHome)
	installServerTestStandardBundle(t, xdgDataHome, true)
	if err := os.Remove(filepath.Join(xdgDataHome, "pipelock", "rules", rules.StandardBundleName, "bundle.yaml")); err != nil {
		t.Fatalf("remove bundle.yaml: %v", err)
	}

	buf := &syncBuffer{}
	s, err := NewServer(ServerOpts{
		Mode:                              config.ModeStrict,
		ModeChanged:                       true,
		Stdout:                            buf,
		Stderr:                            buf,
		allowEphemeralListenersForTesting: true,
	})
	if s != nil {
		t.Cleanup(func() { s.cleanup() })
	}
	if err == nil {
		t.Fatal("strict startup with missing installed bundle manifest should fail closed")
	}
	if !strings.Contains(err.Error(), "rule bundle integrity failure in strict mode") ||
		!strings.Contains(err.Error(), rules.StandardBundleName+": stat bundle file") {
		t.Fatalf("error = %v, want strict integrity failure naming missing manifest", err)
	}
	if !buf.contains("SECURITY WARNING: rule bundle " + rules.StandardBundleName + " degraded (integrity)") {
		t.Fatalf("stderr missing integrity degradation warning:\n%s", buf.String())
	}
}

func TestNewServer_StrictAllowDegradedBootsAndEmitsRuleBundleAudit(t *testing.T) {
	xdgDataHome := t.TempDir()
	t.Setenv("XDG_DATA_HOME", xdgDataHome)
	installServerTestStandardBundle(t, xdgDataHome, true)
	if err := os.Remove(filepath.Join(xdgDataHome, "pipelock", "rules", rules.StandardBundleName, "bundle.lock")); err != nil {
		t.Fatalf("remove lockfile: %v", err)
	}
	webhookURL, events := newServerTestWebhook(t)
	cfgPath := writeServerTestConfigWithWebhook(t, webhookURL, config.ModeStrict, true)

	buf := &syncBuffer{}
	s, err := NewServer(ServerOpts{
		ConfigFile:                        cfgPath,
		Stdout:                            buf,
		Stderr:                            buf,
		allowEphemeralListenersForTesting: true,
	})
	if err != nil {
		t.Fatalf("NewServer with allow_degraded should boot degraded: %v", err)
	}
	t.Cleanup(func() { s.cleanup() })

	event := waitForRuleBundleWebhookEvent(t, events)
	if event.Severity != config.SeverityWarn {
		t.Fatalf("webhook severity = %q, want %q", event.Severity, config.SeverityWarn)
	}
	if event.Fields["bundle"] != rules.StandardBundleName || event.Fields["failure_class"] != string(rules.BundleErrorClassIntegrity) {
		t.Fatalf("webhook fields = %+v, want bundle integrity event", event.Fields)
	}
	if got := s.cfg.Rules.DegradedBundles; !reflect.DeepEqual(got, []string{rules.StandardBundleName}) {
		t.Fatalf("degraded bundles = %+v, want standard bundle", got)
	}
	rec := httptest.NewRecorder()
	s.metrics.PrometheusHandler().ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/metrics", nil))
	if !strings.Contains(rec.Body.String(), "pipelock_rule_bundles_degraded 1") {
		t.Fatalf("metrics missing degraded bundle gauge:\n%s", rec.Body.String())
	}
	if !buf.contains("rules.allow_degraded=true") {
		t.Fatalf("stderr missing allow_degraded warning:\n%s", buf.String())
	}
}

// TestServer_StartShutdown verifies that Start blocks, Shutdown releases
// it, and Start returns nil on clean shutdown. Uses an ephemeral listen
// address so nothing conflicts with a developer's already-running
// pipelock instance.
func TestServer_StartShutdown(t *testing.T) {
	s, _ := newTestServerForStart(t, func(o *ServerOpts) {
		o.Listen = serverTestEphemeralListen
		o.ListenChanged = true
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := runJoined(t, ctx, s.Start, nil)

	waitForServerCancel(t, s)

	if err := s.Shutdown(context.Background()); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}

	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("Start returned error after Shutdown: %v", err)
		}
	case <-time.After(testwait.Deadline(5 * time.Second)):
		t.Fatalf("Start did not return within 5s of Shutdown")
	}
}

// TestServer_StartupReportsResolvedFetchPort asserts the startup summary
// reports the OS-chosen port when the listen address is ephemeral (:0), not
// the literal ":0". An operator or script must be able to learn the
// real port from stdout without shelling out to `ss`.
func TestServer_StartupReportsResolvedFetchPort(t *testing.T) {
	s, buf := newTestServerForStart(t, func(o *ServerOpts) {
		o.Listen = serverTestEphemeralListen // 127.0.0.1:0
		o.ListenChanged = true
		o.AgentArgs = []string{"agent", "--flag"}
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	errCh := runJoined(t, ctx, s.Start, nil)

	waitForServerCancel(t, s)
	// Wait for the LAST-printed address line (PIPELOCK_FETCH_URL, emitted after
	// the "Listen:" line) before snapshotting, so both are present and the
	// snapshot is not racing the URL assertion.
	waitForServerOutput(t, buf, "PIPELOCK_FETCH_URL=http://127.0.0.1:")

	out := buf.String()
	if strings.Contains(out, "Listen: 127.0.0.1:0\n") {
		t.Fatalf("startup still reports the ephemeral :0 instead of the resolved port:\n%s", out)
	}
	port := resolvedListenPort(t, out)
	if port <= 0 {
		t.Fatalf("resolved fetch port = %d, want a real OS-chosen port:\n%s", port, out)
	}
	if strings.Contains(out, "127.0.0.1:0") {
		t.Fatalf("startup output still contains unresolved ephemeral listen address:\n%s", out)
	}
	if want := fmt.Sprintf("PIPELOCK_FETCH_URL=http://127.0.0.1:%d/fetch", port); !strings.Contains(out, want) {
		t.Fatalf("startup agent fetch URL missing resolved port %q:\n%s", want, out)
	}
	if want := fmt.Sprintf("fetch=127.0.0.1:%d", port); !strings.Contains(out, want) {
		t.Fatalf("startup summary listeners line missing the resolved fetch port %q:\n%s", want, out)
	}

	if err := s.Shutdown(context.Background()); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("Start returned error after Shutdown: %v", err)
		}
	case <-time.After(testwait.Deadline(5 * time.Second)):
		t.Fatalf("Start did not return within 5s of Shutdown")
	}
}

// resolvedListenPort extracts the port from the startup "Listen: 127.0.0.1:<port>" line.
func resolvedListenPort(t *testing.T, out string) int {
	t.Helper()
	const marker = "Listen: 127.0.0.1:"
	i := strings.Index(out, marker)
	if i < 0 {
		t.Fatalf("no %q line in startup output:\n%s", marker, out)
	}
	rest := out[i+len(marker):]
	if end := strings.IndexAny(rest, "\n \t"); end >= 0 {
		rest = rest[:end]
	}
	port, err := strconv.Atoi(strings.TrimSpace(rest))
	if err != nil {
		t.Fatalf("parse port from %q: %v", rest, err)
	}
	return port
}

func TestServer_StartArmsFileSentry(t *testing.T) {
	watchDir := t.TempDir()
	scanContent := "true"
	cfgPath := writeServerTestConfig(t, strings.Join([]string{
		"mode: balanced",
		"file_sentry:",
		"  enabled: true",
		"  watch_paths:",
		"    - " + strconv.Quote(watchDir),
		"  scan_content: " + scanContent,
		"",
	}, "\n"))

	s, buf := newTestServerForStart(t, func(o *ServerOpts) {
		o.ConfigFile = cfgPath
		o.Listen = serverTestEphemeralListen
		o.ListenChanged = true
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	errCh := runJoined(t, ctx, s.Start, nil)

	waitForServerCancel(t, s)
	waitForServerOutput(t, buf, "file sentry watching 1 configured path(s)")

	proof := filepath.Join(watchDir, "file-sentry-run-proof.txt")
	content := strings.Join([]string{"AKIA", "IOSFODNN7", "EXAMPLE"}, "")
	if err := os.WriteFile(proof, []byte(content), 0o600); err != nil {
		t.Fatalf("write proof file: %v", err)
	}
	waitForServerOutput(t, buf, "DLP match in "+proof+": AWS Access ID")

	if err := s.Shutdown(context.Background()); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}

	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("Start returned error after Shutdown: %v", err)
		}
	case <-time.After(testwait.Deadline(5 * time.Second)):
		t.Fatalf("Start did not return within 5s of Shutdown")
	}
}

func TestServer_StartReturnsFileSentryRuntimeFailure(t *testing.T) {
	wantErr := errors.New("watch backend failed")
	watcher := newGatedFileSentryWatcher(wantErr)
	installGatedFileSentryWatcher(t, watcher)

	cfgPath := writeServerTestConfig(t, strings.Join([]string{
		"mode: balanced",
		"file_sentry:",
		"  enabled: true",
		"  watch_paths:",
		"    - " + strconv.Quote(t.TempDir()),
		"",
	}, "\n"))
	s, buf := newTestServerForStart(t, func(o *ServerOpts) {
		o.ConfigFile = cfgPath
		o.Listen = serverTestEphemeralListen
		o.ListenChanged = true
	})

	done := runJoined(t, context.Background(), s.Start, nil)
	select {
	case <-watcher.started:
	case <-time.After(testwait.Deadline(5 * time.Second)):
		t.Fatal("file sentry watcher did not start")
	}
	waitForServerOutput(t, buf, "  Health:")
	close(watcher.release)

	select {
	case err := <-done:
		if !errors.Is(err, wantErr) {
			t.Fatalf("Start error = %v, want file sentry runtime failure wrapping %v", err, wantErr)
		}
	case <-time.After(testwait.Deadline(5 * time.Second)):
		t.Fatal("Start did not return after file sentry runtime failure")
	}
}

func TestServer_StartKeepsCleanCancellationNilWithFileSentry(t *testing.T) {
	watcher := newGatedFileSentryWatcher(errors.New("must not be returned after clean cancellation"))
	installGatedFileSentryWatcher(t, watcher)

	cfgPath := writeServerTestConfig(t, strings.Join([]string{
		"mode: balanced",
		"file_sentry:",
		"  enabled: true",
		"  watch_paths:",
		"    - " + strconv.Quote(t.TempDir()),
		"",
	}, "\n"))
	s, buf := newTestServerForStart(t, func(o *ServerOpts) {
		o.ConfigFile = cfgPath
		o.Listen = serverTestEphemeralListen
		o.ListenChanged = true
	})

	done := runJoined(t, context.Background(), s.Start, nil)
	select {
	case <-watcher.started:
	case <-time.After(testwait.Deadline(5 * time.Second)):
		t.Fatal("file sentry watcher did not start")
	}
	waitForServerOutput(t, buf, "  Health:")
	if err := s.Shutdown(context.Background()); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Start error after clean Shutdown = %v, want nil", err)
		}
	case <-time.After(testwait.Deadline(5 * time.Second)):
		t.Fatal("Start did not return after Shutdown")
	}
}

func TestServer_StartRejectsFileSentryBlockWithoutSubprocessChild(t *testing.T) {
	cfgPath := writeServerTestConfig(t, strings.Join([]string{
		"mode: balanced",
		"file_sentry:",
		"  enabled: true",
		"  action: block",
		"  watch_paths:",
		"    - " + strconv.Quote(t.TempDir()),
		"",
	}, "\n"))
	s, buf := newTestServerForStart(t, func(o *ServerOpts) {
		o.ConfigFile = cfgPath
		o.Listen = serverTestEphemeralListen
		o.ListenChanged = true
	})
	// The refusal must happen before any watcher exists: a constructed watcher
	// would already be reading the filesystem for a block mode that cannot act.
	requireNoLeakedRuns(t)
	oldNew := newFileSentryWatcher
	newFileSentryWatcher = func(*config.FileSentry, filesentry.DLPScanner, filesentry.Lineage, func(error)) (filesentry.Watcher, error) {
		t.Error("file sentry watcher constructed despite the block-mode refusal")
		return nil, errors.New("test: watcher must not be constructed")
	}
	t.Cleanup(func() { newFileSentryWatcher = oldNew })

	err := s.Start(context.Background())
	if err == nil {
		t.Fatal("Start accepted file_sentry.action: block without a subprocess child")
	}
	for _, want := range []string{"file_sentry.action", "subprocess MCP mode", "pipelock mcp proxy -- COMMAND"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("Start error = %q, want substring %q", err, want)
		}
	}
	if buf.contains("file sentry watching") {
		t.Fatalf("Start armed file sentry despite refusal:\n%s", buf.String())
	}
}

// TestServer_StartReportsArmedWatchCount asserts the file-sentry startup line
// reports the count of paths that actually ARMED, not the configured count,
// when a non-required watch path fails to install. Reporting the
// configured count would falsely assure the operator that every path is watched.
func TestServer_StartReportsArmedWatchCount(t *testing.T) {
	watchDir := t.TempDir()
	missing := filepath.Join(t.TempDir(), "nonexistent-armed-count")
	cfgPath := writeServerTestConfig(t, strings.Join([]string{
		"mode: balanced",
		"file_sentry:",
		"  enabled: true",
		"  best_effort: true",
		"  watch_paths:",
		"    - " + strconv.Quote(watchDir),
		"    - " + strconv.Quote(missing),
		"  scan_content: true",
		"",
	}, "\n"))

	s, buf := newTestServerForStart(t, func(o *ServerOpts) {
		o.ConfigFile = cfgPath
		o.Listen = serverTestEphemeralListen
		o.ListenChanged = true
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	errCh := runJoined(t, ctx, s.Start, nil)

	waitForServerCancel(t, s)
	// One configured root remains armed while the missing root is reported as
	// a skipped subtree. Do not claim an invented root count from that data.
	waitForServerOutput(t, buf, "file sentry watching 2 configured path(s)")
	if out := buf.String(); !strings.Contains(out, "1 skipped/unarmed subtree(s)") {
		t.Fatalf("startup missing degraded/unarmed count:\n%s", out)
	}

	if err := s.Shutdown(context.Background()); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("Start returned error after Shutdown: %v", err)
		}
	case <-time.After(testwait.Deadline(5 * time.Second)):
		t.Fatalf("Start did not return within 5s of Shutdown")
	}
}

func TestServer_StartFailsWhenFileSentryArmsNoPaths(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "nonexistent-zero-armed")
	cfgPath := writeServerTestConfig(t, strings.Join([]string{
		"mode: balanced",
		"file_sentry:",
		"  enabled: true",
		"  watch_paths:",
		"    - " + strconv.Quote(missing),
		"  scan_content: true",
		"",
	}, "\n"))

	s, _ := newTestServerForStart(t, func(o *ServerOpts) {
		o.ConfigFile = cfgPath
		o.Listen = serverTestEphemeralListen
		o.ListenChanged = true
	})

	errCh := runJoined(t, context.Background(), s.Start, nil)

	select {
	case err := <-errCh:
		if err == nil || !strings.Contains(err.Error(), "no watch paths armed") {
			t.Fatalf("Start error = %v, want zero-armed file-sentry failure", err)
		}
		for _, want := range []string{missing, "file_sentry.ignore_patterns", "does NOT apply to this failure"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("Start error = %q, missing remedy detail %q", err, want)
			}
		}
		// A no-watch-paths error stays fail-closed under best_effort, so
		// offering that setting would send an operator to a control that
		// cannot resolve their failure.
		if strings.Contains(err.Error(), "set file_sentry.best_effort: true to trade coverage") {
			t.Errorf("Start error = %q, must not offer best_effort for a fail-closed error", err)
		}
	case <-time.After(testwait.Deadline(5 * time.Second)):
		if err := s.Shutdown(context.Background()); err != nil {
			t.Fatalf("Shutdown after unexpected startup: %v", err)
		}
		select {
		case err := <-errCh:
			t.Logf("goroutine result: %v", err)
		case <-time.After(testwait.Deadline(5 * time.Second)):
			t.Fatal("Start did not return after Shutdown")
		}
		t.Fatal("Start continued even though file sentry armed no paths")
	}
}

func TestServer_StartFileSentryBestEffortRejectsZeroArmedPaths(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "nonexistent-best-effort")
	cfgPath := writeServerTestConfig(t, strings.Join([]string{
		"mode: balanced",
		"file_sentry:",
		"  enabled: true",
		"  best_effort: true",
		"  watch_paths:",
		"    - " + strconv.Quote(missing),
		"  scan_content: true",
		"",
	}, "\n"))

	s, _ := newTestServerForStart(t, func(o *ServerOpts) {
		o.ConfigFile = cfgPath
		o.Listen = serverTestEphemeralListen
		o.ListenChanged = true
	})

	errCh := runJoined(t, context.Background(), s.Start, nil)

	select {
	case err := <-errCh:
		if err == nil || !strings.Contains(err.Error(), "no watch paths armed") {
			t.Fatalf("Start error = %v, want zero-armed file-sentry failure", err)
		}
	case <-time.After(testwait.Deadline(5 * time.Second)):
		if err := s.Shutdown(context.Background()); err != nil {
			t.Fatalf("Shutdown after unexpected startup: %v", err)
		}
		select {
		case err := <-errCh:
			t.Logf("goroutine result: %v", err)
		case <-time.After(testwait.Deadline(5 * time.Second)):
			t.Fatal("Start did not return after Shutdown")
		}
		t.Fatal("Start continued despite zero file-sentry coverage")
	}
}

func TestFileSentryArmFailureNamesWorkingRemedies(t *testing.T) {
	err := fileSentryArmFailure(fmt.Errorf("filesentry: incomplete watch coverage: cannot monitor subtree %q beneath watch root %q: %w", "/tmp/watch/blocked", "/tmp/watch", fs.ErrPermission), 1)
	for _, want := range []string{
		"/tmp/watch/blocked",
		"/tmp/watch",
		"permission denied",
		"read and execute access",
		"file_sentry.ignore_patterns",
		"file_sentry.best_effort: true",
		"trade coverage for availability",
	} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("fileSentryArmFailure() = %q, missing %q", err, want)
		}
	}
}

func TestServer_StartFileSentryBestEffortRejectsInitializationFailure(t *testing.T) {
	failFileSentryWatcher(t, errors.New("watcher setup failed"))
	cfg := config.Defaults()
	cfg.FileSentry.Enabled = true
	cfg.FileSentry.BestEffort = true
	cfg.FileSentry.WatchPaths = []config.WatchPath{{Path: t.TempDir()}}
	s, _ := newTestServer(t, nil)

	if _, err := s.startFileSentry(context.Background(), cfg, func() {}); err == nil || !strings.Contains(err.Error(), "file sentry init failed") {
		t.Fatalf("startFileSentry error = %v, want initialization failure", err)
	}
}

func TestServer_StartFileSentryBestEffortRejectsRequiredPathFailure(t *testing.T) {
	watchDir := t.TempDir()
	missing := filepath.Join(t.TempDir(), "nonexistent-required")
	cfgPath := writeServerTestConfig(t, strings.Join([]string{
		"mode: balanced",
		"file_sentry:",
		"  enabled: true",
		"  best_effort: true",
		"  watch_paths:",
		"    - " + strconv.Quote(watchDir),
		"    - path: " + strconv.Quote(missing),
		"      required: true",
		"  scan_content: true",
		"",
	}, "\n"))

	s, _ := newTestServerForStart(t, func(o *ServerOpts) {
		o.ConfigFile = cfgPath
		o.Listen = serverTestEphemeralListen
		o.ListenChanged = true
	})

	errCh := runJoined(t, context.Background(), s.Start, nil)

	select {
	case err := <-errCh:
		if err == nil || !strings.Contains(err.Error(), "required watch coverage unavailable") {
			t.Fatalf("Start error = %v, want required file-sentry failure", err)
		}
	case <-time.After(testwait.Deadline(5 * time.Second)):
		if err := s.Shutdown(context.Background()); err != nil {
			t.Fatalf("Shutdown after unexpected startup: %v", err)
		}
		select {
		case err := <-errCh:
			t.Logf("goroutine result: %v", err)
		case <-time.After(testwait.Deadline(5 * time.Second)):
			t.Fatal("Start did not return after Shutdown")
		}
		t.Fatal("Start continued despite required file-sentry coverage failure")
	}
}

func TestServer_StartFileSentryBestEffortRejectsNormalizedRequiredDuplicate(t *testing.T) {
	watchDir := t.TempDir()
	missing := filepath.Join(t.TempDir(), "nonexistent-required-duplicate")
	cfgPath := writeServerTestConfig(t, strings.Join([]string{
		"mode: balanced",
		"file_sentry:",
		"  enabled: true",
		"  best_effort: true",
		"  watch_paths:",
		"    - " + strconv.Quote(watchDir),
		"    - " + strconv.Quote(missing),
		"    - path: " + strconv.Quote(missing+string(filepath.Separator)),
		"      required: true",
		"  scan_content: true",
		"",
	}, "\n"))

	s, _ := newTestServerForStart(t, func(o *ServerOpts) {
		o.ConfigFile = cfgPath
		o.Listen = serverTestEphemeralListen
		o.ListenChanged = true
	})
	errCh := runJoined(t, context.Background(), s.Start, nil)
	select {
	case err := <-errCh:
		if err == nil || !strings.Contains(err.Error(), "required watch coverage unavailable") {
			t.Fatalf("Start error = %v, want required duplicate file-sentry failure", err)
		}
	case <-time.After(testwait.Deadline(5 * time.Second)):
		if err := s.Shutdown(context.Background()); err != nil {
			t.Fatalf("Shutdown after unexpected startup: %v", err)
		}
		select {
		case err := <-errCh:
			t.Logf("goroutine result: %v", err)
		case <-time.After(testwait.Deadline(5 * time.Second)):
			t.Fatal("Start did not return after Shutdown")
		}
		t.Fatal("Start continued despite normalized required duplicate coverage failure")
	}
}

func TestServer_StateHelpers(t *testing.T) {
	s, _ := newTestServer(t, nil)

	if got := s.currentConfig(); got != s.cfg {
		t.Fatalf("currentConfig() = %p, want %p", got, s.cfg)
	}
	hash := s.cfg.Hash()
	if s.shouldSkipReload(hash) {
		t.Fatal("shouldSkipReload returned true before any successful reload")
	}
	s.recordReloadSuccess(hash)
	if !s.shouldSkipReload(hash) {
		t.Fatal("shouldSkipReload returned false immediately after recordReloadSuccess")
	}
}

func TestRuntimeMCPBuilders(t *testing.T) {
	if buildMCPInputCfg(nil) != nil {
		t.Fatal("nil config should not build MCP input config")
	}
	if buildMCPToolCfg(nil, nil, nil) != nil {
		t.Fatal("nil config should not build MCP tool config")
	}
	cfg := config.Defaults()
	cfg.MCPInputScanning.Enabled = false
	cfg.MCPInputScanning.ResponseTimeoutSeconds = 7
	timeoutOnlyCfg := buildMCPInputCfg(cfg)
	if timeoutOnlyCfg == nil || timeoutOnlyCfg.Enabled || timeoutOnlyCfg.ResponseTimeoutSeconds != 7 {
		t.Fatalf("timeout-only input cfg = %+v, want disabled scanner with timeout", timeoutOnlyCfg)
	}
	cfg.MCPInputScanning.Enabled = true
	cfg.MCPInputScanning.Action = config.ActionBlock
	cfg.MCPToolScanning.Enabled = true
	cfg.MCPToolScanning.Action = config.ActionWarn
	cfg.MCPToolScanning.DetectDrift = true
	cfg.MCPToolScanning.ListenerDriftResetFile = "/run/pipelock/mcp-tool-drift.reset"
	cfg.MCPSessionBinding.Enabled = true
	cfg.MCPSessionBinding.UnknownToolAction = config.ActionBlock
	cfg.MCPSessionBinding.NoBaselineAction = config.ActionWarn
	cfg.ToolChainDetection.Enabled = true
	cfg.CrossRequestDetection.Enabled = true
	cfg.CrossRequestDetection.EntropyBudget.Enabled = true
	cfg.CrossRequestDetection.EntropyBudget.BitsPerWindow = 128
	cfg.CrossRequestDetection.EntropyBudget.WindowMinutes = 1
	cfg.CrossRequestDetection.FragmentReassembly.Enabled = true
	cfg.CrossRequestDetection.FragmentReassembly.MaxBufferBytes = 1024
	cfg.CrossRequestDetection.FragmentReassembly.WindowMinutes = 1

	inputCfg := buildMCPInputCfg(cfg)
	if inputCfg == nil || inputCfg.Action != config.ActionBlock {
		t.Fatalf("input cfg = %+v, want block action", inputCfg)
	}
	baseline := mcptools.NewToolBaseline()
	extra := []*mcptools.ExtraPoisonPattern{{Name: "unsafe"}}
	toolCfg := buildMCPToolCfg(cfg, extra, baseline)
	if toolCfg == nil || toolCfg.Action != config.ActionWarn || !toolCfg.DetectDrift || toolCfg.Baseline != baseline || toolCfg.ListenerDriftResetFile != cfg.MCPToolScanning.ListenerDriftResetFile {
		t.Fatalf("tool cfg = %+v", toolCfg)
	}
	if toolCfg.BindingUnknownAction != config.ActionBlock || toolCfg.BindingNoBaselineAction != config.ActionWarn {
		t.Fatalf("tool binding actions = %q/%q, want block/warn", toolCfg.BindingUnknownAction, toolCfg.BindingNoBaselineAction)
	}
	// server_lifecycle calls this builder again after reload. A detect_drift
	// false->true change must retain prior hashes until a signed reset is
	// consumed, rather than silently accepting a new baseline.
	if drifted, _ := baseline.CheckAndUpdate("approved", "hash-before-disable"); drifted {
		t.Fatal("initial tool baseline unexpectedly drifted")
	}
	cfg.MCPToolScanning.DetectDrift = false
	_ = buildMCPToolCfg(cfg, extra, baseline)
	cfg.MCPToolScanning.DetectDrift = true
	_ = buildMCPToolCfg(cfg, extra, baseline)
	if got := baseline.DriftEpoch(); got != 0 {
		t.Fatalf("server reload reset tool baseline epoch to %d without authority", got)
	}
	if drifted, previous, _ := baseline.CheckAndUpdatePromote("approved", "hash-after-reload", false, false); !drifted || previous != "hash-before-disable" {
		t.Fatalf("server reload discarded trusted baseline: drifted=%v previous=%q", drifted, previous)
	}
	if chain := buildMCPChainMatcher(cfg, metrics.New()); chain == nil {
		t.Fatal("expected chain matcher when tool chain detection is enabled")
	}
	cee := buildMCPCEE(cfg, metrics.New())
	if cee == nil {
		t.Fatal("CEE deps = nil, want tracker and buffer")
	}
	tracker, buffer := cee.Components()
	if tracker == nil || buffer == nil {
		t.Fatalf("CEE deps = %+v, want tracker and buffer", cee)
	}
}

func TestBuildMCPToolCfgWiresListenerResetAuthority(t *testing.T) {
	publicKey, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("generate reset authority key: %v", err)
	}
	keyPath := filepath.Join(t.TempDir(), "reset-authority.pub")
	if err := signing.SavePublicKey(publicKey, keyPath); err != nil {
		t.Fatalf("write reset authority key: %v", err)
	}

	cfg := config.Defaults()
	cfg.MCPToolScanning.Enabled = true
	cfg.MCPToolScanning.Action = config.ActionBlock
	cfg.MCPToolScanning.ListenerDriftResetFile = filepath.Join(t.TempDir(), "drift-reset")
	cfg.MCPToolScanning.ListenerDriftResetAuthorityPublicKeyFile = keyPath
	cfg.MCPToolScanning.ListenerDriftResetTarget = "mcp://listener-reset-test"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("validate listener reset authority: %v", err)
	}
	replacementKey, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("generate replacement reset authority key: %v", err)
	}
	if err := signing.SavePublicKey(replacementKey, keyPath); err != nil {
		t.Fatalf("replace reset authority key after validation: %v", err)
	}
	baseline := mcptools.NewToolBaseline()
	toolCfg := buildMCPToolCfg(cfg, nil, baseline)
	if toolCfg == nil || toolCfg.Baseline != baseline || !bytes.Equal(toolCfg.ListenerDriftResetAuthorityPublicKey, publicKey) || toolCfg.ListenerDriftResetTarget != cfg.MCPToolScanning.ListenerDriftResetTarget {
		t.Fatalf("listener reset authority tool config = %+v", toolCfg)
	}
}

func TestServer_RuntimeHelperFallbacksAndCopies(t *testing.T) {
	s := &Server{}
	if got := s.liveReceiptEmitter(); got != nil {
		t.Fatalf("liveReceiptEmitter without proxy = %p, want nil", got)
	}
	if got := s.liveV2ReceiptEmitter(); got != nil {
		t.Fatalf("liveV2ReceiptEmitter without proxy = %p, want nil", got)
	}
	if got := s.liveEnvelopeEmitter(); got != nil {
		t.Fatalf("liveEnvelopeEmitter without proxy = %p, want nil", got)
	}

	pattern := &mcptools.ExtraPoisonPattern{Name: "unsafe"}
	s.mcpToolExtraPoison = []*mcptools.ExtraPoisonPattern{pattern}
	got := s.currentMCPToolExtraPoison()
	if len(got) != 1 || got[0] != pattern {
		t.Fatalf("currentMCPToolExtraPoison() = %+v, want copied slice with pattern", got)
	}
	got[0] = nil
	if s.mcpToolExtraPoison[0] != pattern {
		t.Fatal("currentMCPToolExtraPoison should return a copy of the slice")
	}
}

func TestServer_RefreshRuntimeStateClearsBundleDerivedState(t *testing.T) {
	s, _ := newTestServer(t, nil)
	oldScanner := s.scanner
	s.mcpToolExtraPoison = []*mcptools.ExtraPoisonPattern{{Name: "unsafe"}}

	next := s.cfg.Clone()
	s.refreshRuntimeState(s.cfg, next, nil, nil)

	if s.cfg != next {
		t.Fatal("refreshRuntimeState did not publish new config")
	}
	if s.scanner != oldScanner {
		t.Fatal("nil live scanner should preserve existing scanner")
	}
	if s.bundleResult != nil {
		t.Fatal("nil bundle result should be published")
	}
	if got := s.currentMCPToolExtraPoison(); got != nil {
		t.Fatalf("extra poison = %+v, want nil after nil bundle result", got)
	}
}

func TestServer_StartAuxiliaryListeners(t *testing.T) {
	t.Setenv(config.EnvKillSwitchAPIToken, "test-token")

	s, buf := newTestServerForStart(t, func(o *ServerOpts) {
		o.Listen = serverTestEphemeralListen
		o.ListenChanged = true
		o.MCPListen = serverTestEphemeralListen
		o.MCPUpstream = serverTestUpstreamURL
		o.ReverseProxy = true
		o.ReverseUpstream = serverTestUpstreamURL
		o.ReverseListen = serverTestEphemeralListen
		o.CaptureOutput = t.TempDir()
		o.CaptureDuration = 150 * time.Millisecond
		o.AgentArgs = []string{"agent", "--flag"}
	})
	s.cfg.MetricsListen = serverTestEphemeralListen
	s.cfg.ScanAPI.Listen = serverTestEphemeralListen
	s.cfg.ScanAPI.ConnectionLimit = 1
	s.cfg.ScanAPI.Timeouts = config.ScanAPITimeouts{
		Read:  "50ms",
		Write: "50ms",
	}
	s.cfg.KillSwitch.APIListen = serverTestEphemeralListen
	s.apiOnSeparatePort = true
	s.cfg.WebSocketProxy.Enabled = true

	errCh := runJoined(t, context.Background(), s.Start, nil)

	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("Start returned error: %v", err)
		}
	case <-time.After(testwait.Deadline(5 * time.Second)):
		t.Fatal("Start did not return after capture duration")
	}

	out := buf.String()
	for _, want := range []string{
		"Stats:",
		"API:",
		"MCP:",
		"RevPx:",
		"WS:",
		"Capture:",
		"Agent:",
		"metrics listening",
		"scan API listening",
		"reverse proxy listening",
		"capture duration reached",
		"Pipelock stopped.",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("startup output missing %q:\n%s", want, out)
		}
	}
}

// TestServer_Reload_StrictRejectsDowngrade verifies that when the running
// config is strict, a reload that would flip a security-sensitive knob
// (here: downgrading mode to balanced) is rejected with an error and the
// proxy continues running its previous config.
func TestServer_Reload_StrictRejectsDowngrade(t *testing.T) {
	s, _ := newTestServer(t, func(o *ServerOpts) {
		o.Mode = config.ModeStrict
		o.ModeChanged = true
	})

	// Use the proxy's live config as the starting point so the clone
	// preserves every other invariant (api_allowlist, listeners, ...).
	newCfg := s.proxy.CurrentConfig().Clone()
	newCfg.Mode = config.ModeBalanced

	err := s.Reload(newCfg)
	if err == nil {
		t.Fatalf("Reload should reject strict→balanced downgrade, got nil error")
	}
	if !strings.Contains(err.Error(), "security downgrade") {
		t.Errorf("error should mention security downgrade, got: %v", err)
	}

	// The live proxy config should still be strict.
	live := s.proxy.CurrentConfig()
	if live.Mode != config.ModeStrict {
		t.Errorf("live config mode after rejected reload: want %q, got %q", config.ModeStrict, live.Mode)
	}
}

func TestServer_Reload_TrustedDomainExpansionReportsRefusalAndPreservesLiveConfig(t *testing.T) {
	for _, tc := range []struct {
		name     string
		mode     string
		required bool
		widen    func(*config.Config)
		field    string
		wantErr  string
	}{
		{
			name:    "global trusted domains",
			mode:    config.ModeStrict,
			widen:   func(cfg *config.Config) { cfg.TrustedDomains = []string{"internal.example"} },
			field:   "trusted_domains",
			wantErr: "strict mode",
		},
		{
			name: "agent trusted domains",
			mode: config.ModeStrict,
			widen: func(cfg *config.Config) {
				cfg.Agents = map[string]config.AgentProfile{"build": {TrustedDomains: []string{"internal.example"}}}
			},
			field:   "agents.build.trusted_domains",
			wantErr: "strict mode",
		},
		{
			name:    "SSRF IP allowlist",
			mode:    config.ModeStrict,
			widen:   func(cfg *config.Config) { cfg.SSRF.IPAllowlist = []string{"10.0.0.0/8"} },
			field:   "ssrf.ip_allowlist",
			wantErr: "strict mode",
		},
		{
			name:     "required receipts with global trusted domains",
			mode:     config.ModeBalanced,
			required: true,
			widen:    func(cfg *config.Config) { cfg.TrustedDomains = []string{"internal.example"} },
			field:    "trusted_domains",
			wantErr:  "flight_recorder.require_receipts",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, buf := newTestServer(t, func(o *ServerOpts) {
				o.Mode = tc.mode
				o.ModeChanged = true
			})
			oldCfg := s.proxy.CurrentConfig()
			oldCfg.FlightRecorder.RequireReceipts = tc.required
			candidate := oldCfg.Clone()
			tc.widen(candidate)
			s.lastReloadAt = time.Time{} // exercise the rejection, not fsnotify/SIGHUP deduplication

			if err := s.Reload(candidate); err == nil {
				t.Fatal("trusted-domain expansion reload succeeded")
			} else if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("reload error = %q, want %q", err, tc.wantErr)
			}
			for _, want := range []string{
				"WARNING: config reload: " + tc.field,
				"WARNING: config reload rejected: " + tc.field + " cannot widen trust at runtime",
				"previous configuration remains active",
				"restart Pipelock",
			} {
				if !buf.contains(want) {
					t.Fatalf("stderr missing %q:\n%s", want, buf.String())
				}
			}
			if got := s.proxy.CurrentConfig(); got != oldCfg {
				t.Fatal("trusted-domain expansion changed the live configuration")
			}
		})
	}
}

func TestServer_Reload_BalancedAndAuditAcceptTrustedDomainExpansion(t *testing.T) {
	for _, mode := range []string{config.ModeBalanced, config.ModeAudit} {
		t.Run(mode, func(t *testing.T) {
			s, buf := newTestServer(t, func(o *ServerOpts) {
				o.Mode = mode
				o.ModeChanged = true
			})
			candidate := s.proxy.CurrentConfig().Clone()
			candidate.TrustedDomains = []string{"internal.example"}
			s.lastReloadAt = time.Time{} // exercise the reload, not fsnotify/SIGHUP deduplication

			if err := s.Reload(candidate); err != nil {
				t.Fatalf("ordinary trusted-domain expansion reload: %v", err)
			}
			if got := s.proxy.CurrentConfig().TrustedDomains; !reflect.DeepEqual(got, candidate.TrustedDomains) {
				t.Fatalf("live trusted_domains = %v, want %v", got, candidate.TrustedDomains)
			}
			if !buf.contains("WARNING: config reload: trusted_domains") {
				t.Fatalf("accepted reload did not report trust expansion:\n%s", buf.String())
			}
			if buf.contains("config reload rejected") {
				t.Fatalf("accepted reload reported a refusal:\n%s", buf.String())
			}
		})
	}
}

func TestServer_ReloadRejectsNilConfig(t *testing.T) {
	s, _ := newTestServer(t, nil)
	oldCfg := s.proxy.CurrentConfig()

	err := s.Reload(nil)
	if err == nil || err.Error() != "rejected: invalid config reload: config is nil" {
		t.Fatalf("Reload(nil) error = %v, want nil-config rejection", err)
	}
	if live := s.proxy.CurrentConfig(); live != oldCfg {
		t.Fatal("rejected nil reload changed the live config")
	}
}

// A reload that asks for file_sentry block on the server listener is rejected
// atomically: nothing else in that reload lands either, so a policy rollout
// cannot report success while the enforcement it asked for never arrived.
func TestServer_ReloadRejectsFileSentryBlockWithoutSubprocessChild(t *testing.T) {
	s, _ := newTestServer(t, nil)
	oldCfg := s.proxy.CurrentConfig()

	newCfg := oldCfg.Clone()
	newCfg.FileSentry.Enabled = true
	newCfg.FileSentry.Action = config.ActionBlock
	newCfg.FileSentry.WatchPaths = []config.WatchPath{{Path: t.TempDir()}}
	newCfg.DLP.Patterns = append(newCfg.DLP.Patterns, config.DLPPattern{Name: "reload-secret", Regex: `RELOAD_SECRET_[A-Z]+`, Severity: config.SeverityCritical})

	err := s.Reload(newCfg)
	if err == nil {
		t.Fatal("Reload accepted file_sentry.action: block without a subprocess child")
	}
	for _, want := range []string{"rejected", "file_sentry.action", "subprocess MCP mode", "pipelock mcp proxy -- COMMAND"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("Reload error = %q, want substring %q", err, want)
		}
	}
	live := s.proxy.CurrentConfig()
	if live != oldCfg {
		t.Fatal("rejected reload swapped the live config")
	}
	for _, p := range live.DLP.Patterns {
		if p.Name == "reload-secret" {
			t.Fatal("rejected reload still applied the DLP change riding alongside it")
		}
	}
}

func TestServer_ReloadRejectsUnenforcedConcurrentToolLimit(t *testing.T) {
	s, _ := newTestServer(t, nil)
	oldCfg := s.proxy.CurrentConfig()

	newCfg := oldCfg.Clone()
	newCfg.Agents = map[string]config.AgentProfile{
		"_default": {Budget: config.BudgetConfig{MaxConcurrentToolCalls: 3}},
	}

	err := s.Reload(newCfg)
	if err == nil {
		t.Fatal("Reload accepted unenforced max_concurrent_tool_calls")
	}
	for _, want := range []string{"max_concurrent_tool_calls", "not yet enforced", "Unset it"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("Reload error = %q, want substring %q", err, want)
		}
	}
	if live := s.proxy.CurrentConfig(); live != oldCfg {
		t.Fatal("rejected reload changed the live config")
	}
}

func TestServer_Reload_MCPResponseScanningFallbackEmitsNotice(t *testing.T) {
	s, buf := newTestServer(t, nil)
	s.runtimeMode = config.RuntimeMCPProxy

	newCfg := s.proxy.CurrentConfig().Clone()
	newCfg.ResponseScanning.Enabled = false
	newCfg.MCPInputScanning.Enabled = false
	buf.reset()

	if err := s.Reload(newCfg); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	if !s.proxy.CurrentConfig().ResponseScanning.Enabled {
		t.Fatal("reload left response scanning disabled in MCP mode")
	}
	if !s.proxy.CurrentConfig().MCPInputScanning.Enabled {
		t.Fatal("reload left MCP input scanning disabled in MCP mode")
	}
	if !strings.Contains(buf.String(), runtimeconfig.ResponseScanningMCPDisabledWarning) {
		t.Fatalf("reload stderr missing response-scanning fallback notice:\n%s", buf.String())
	}
	if !strings.Contains(buf.String(), "auto-enabling MCP input scanning for proxy mode") {
		t.Fatalf("reload stderr missing actual runtime mode label:\n%s", buf.String())
	}
	if strings.Contains(buf.String(), "for reload mode") {
		t.Fatalf("reload stderr used reload as a runtime mode label:\n%s", buf.String())
	}
}

func TestServer_ReloadToBalancedTaintSucceedsWithoutHITLApprover(t *testing.T) {
	cfgPath := writeServerTestConfig(t, strings.Join([]string{
		"mode: balanced",
		"taint:",
		"  enabled: true",
		"  policy: permissive",
		"",
	}, "\n"))

	s, buf := newTestServer(t, func(o *ServerOpts) {
		o.ConfigFile = cfgPath
	})

	newCfg := s.proxy.CurrentConfig().Clone()
	newCfg.Taint.Policy = config.ModeBalanced
	buf.reset()

	if err := s.Reload(newCfg); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	if buf.contains("HITL ask mode") {
		t.Fatalf("stderr unexpectedly mentioned retired HITL approver:\n%s", buf.String())
	}
}

func TestServer_Reload_StrictRejectsActionDowngrade(t *testing.T) {
	s, buf := newTestServer(t, func(o *ServerOpts) {
		o.Mode = config.ModeStrict
		o.ModeChanged = true
	})
	oldCfg := s.proxy.CurrentConfig()
	oldCfg.ResponseScanning.Enabled = true
	oldCfg.ResponseScanning.Action = config.ActionBlock
	oldScanner := s.proxy.ScannerPtr().Load()

	buf.reset()
	newCfg := oldCfg.Clone()
	newCfg.ResponseScanning.Action = config.ActionWarn

	err := s.Reload(newCfg)
	if err == nil {
		t.Fatal("Reload should reject strict response action downgrade, got nil error")
	}
	if !strings.Contains(err.Error(), "security downgrade") {
		t.Fatalf("error = %q, want security downgrade", err.Error())
	}
	if s.proxy.CurrentConfig() != oldCfg {
		t.Fatal("live config pointer changed after rejected action downgrade")
	}
	if s.proxy.ScannerPtr().Load() != oldScanner {
		t.Fatal("live scanner changed after rejected action downgrade")
	}
	if !buf.contains("response_scanning.action") {
		t.Fatalf("stderr missing action downgrade warning:\n%s", buf.String())
	}
}

func TestServer_ReloadScannerConstructionErrorPreservesLiveScanner(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can open mode 000 files")
	}
	s, buf := newTestServer(t, nil)

	oldCfg := s.proxy.CurrentConfig()
	oldScanner := s.proxy.ScannerPtr().Load()
	if oldScanner == nil {
		t.Fatal("live scanner is nil before reload")
	}
	before := oldScanner.Scan(context.Background(), "http://169.254.169.254/latest/meta-data")
	if before.Allowed {
		t.Fatalf("live scanner did not block metadata URL before reload: %+v", before)
	}

	secretsPath := filepath.Join(t.TempDir(), "secrets.txt")
	if err := os.WriteFile(secretsPath, []byte("AKIA"+"IOSFODNN7EXAMPLE"+"\n"), 0o600); err != nil {
		t.Fatalf("write secrets file: %v", err)
	}
	if err := os.Chmod(secretsPath, 0o000); err != nil {
		t.Fatalf("chmod secrets file: %v", err)
	}
	t.Cleanup(func() {
		_ = os.Chmod(secretsPath, 0o600)
	})

	buf.reset()
	newCfg := oldCfg.Clone()
	newCfg.DLP.SecretsFile = secretsPath

	err := s.Reload(newCfg)
	if err == nil {
		t.Fatal("expected reload to reject unreadable dlp.secrets_file")
	}
	if !strings.Contains(err.Error(), "scanner construction failed") {
		t.Fatalf("error = %q, want scanner construction failure", err.Error())
	}
	if s.proxy.CurrentConfig() != oldCfg {
		t.Fatal("live config pointer changed after rejected scanner reload")
	}
	if s.cfg != oldCfg {
		t.Fatal("server cfg pointer changed after rejected scanner reload")
	}
	if s.proxy.ScannerPtr().Load() != oldScanner {
		t.Fatal("live scanner changed after rejected scanner reload")
	}
	after := s.proxy.ScannerPtr().Load().Scan(context.Background(), "http://169.254.169.254/latest/meta-data")
	if after.Allowed {
		t.Fatalf("live scanner stopped blocking after rejected reload: %+v", after)
	}
	if !buf.contains("scanner construction failed") {
		t.Fatalf("stderr missing scanner construction rejection:\n%s", buf.String())
	}
}

func TestServer_ReloadWindowBudgetErrorPreservesLiveScanner(t *testing.T) {
	s, buf := newTestServer(t, nil)
	oldCfg := s.proxy.CurrentConfig()
	oldScanner := s.proxy.ScannerPtr().Load()
	if oldScanner == nil {
		t.Fatal("live scanner is nil before reload")
	}

	originalConstructor := s.scannerConstructor
	s.scannerConstructor = func(*config.Config) (*scanner.Scanner, error) {
		return nil, errors.New("known-value window index memory budget exceeded")
	}
	t.Cleanup(func() { s.scannerConstructor = originalConstructor })

	buf.reset()
	err := s.Reload(oldCfg.Clone())
	if err == nil || !strings.Contains(err.Error(), "known-value window index memory budget exceeded") {
		t.Fatalf("Reload error = %v, want propagated window budget failure", err)
	}
	if s.proxy.CurrentConfig() != oldCfg || s.cfg != oldCfg {
		t.Fatal("live config changed after rejected window-index construction")
	}
	if s.proxy.ScannerPtr().Load() != oldScanner {
		t.Fatal("live scanner changed after rejected window-index construction")
	}
	if result := oldScanner.Scan(context.Background(), "http://169.254.169.254/latest/meta-data"); result.Allowed {
		t.Fatalf("old scanner stopped blocking after rejected reload: %+v", result)
	}
	if !buf.contains("scanner construction failed") {
		t.Fatalf("stderr missing scanner construction rejection:\n%s", buf.String())
	}
}

func TestServer_ReloadRebuildsChangedSecretsFile(t *testing.T) {
	s, _ := newTestServer(t, nil)
	secretsPath := filepath.Join(t.TempDir(), "secrets.txt")
	first := "Q7vP2mK9xR4nT8wB" + "6cD3fG1hJ5sL0zA"
	second := "xL5pR8vN2qT7mC4z" + "9dF1hK6sW3eB0yU"
	if err := os.WriteFile(secretsPath, []byte(first+"\n"), 0o600); err != nil {
		t.Fatalf("write first secrets file: %v", err)
	}

	firstCfg := s.proxy.CurrentConfig().Clone()
	firstCfg.DLP.SecretsFile = secretsPath
	if err := s.Reload(firstCfg); err != nil {
		t.Fatalf("reload first secrets file: %v", err)
	}
	firstScanner := s.proxy.ScannerPtr().Load()
	if result := firstScanner.ScanTextForDLP(context.Background(), "checksum: "+first[:20]); result.Clean {
		t.Fatalf("first scanner must match its loaded secret: %+v", result.Matches)
	}

	if err := os.WriteFile(secretsPath, []byte(second+"\n"), 0o600); err != nil {
		t.Fatalf("write changed secrets file: %v", err)
	}
	// This models a later config reload after the file changed rather than the
	// fsnotify/SIGHUP duplicate event that the short dedup window suppresses.
	s.lastReloadAt = time.Time{}
	secondCfg := firstCfg.Clone()
	if err := s.Reload(secondCfg); err != nil {
		t.Fatalf("reload changed secrets file: %v", err)
	}
	secondScanner := s.proxy.ScannerPtr().Load()
	if secondScanner == firstScanner {
		t.Fatal("changed secrets file reload kept the previous scanner")
	}
	if result := secondScanner.ScanTextForDLP(context.Background(), "checksum: "+second[:20]); result.Clean {
		t.Fatalf("reloaded scanner must match changed secret: %+v", result.Matches)
	}
	if result := secondScanner.ScanTextForDLP(context.Background(), "checksum: "+first[:20]); !result.Clean {
		t.Fatalf("reloaded scanner retained replaced secret: %+v", result.Matches)
	}
}

func TestServer_Reload_BundleResolutionErrorRejectsBalancedCoverageDrop(t *testing.T) {
	xdgDataHome := t.TempDir()
	t.Setenv("XDG_DATA_HOME", xdgDataHome)
	installServerTestStandardBundle(t, xdgDataHome, true)

	s, buf := newTestServer(t, wordingServerOpts(t))
	oldLive := s.proxy.CurrentConfig()
	oldScanner := s.proxy.ScannerPtr().Load()
	requireBundlePatternSelected(t, oldLive.DLP.Patterns, oldLive.ResponseScanning.Patterns)

	if err := os.Remove(filepath.Join(xdgDataHome, "pipelock", "rules", rules.StandardBundleName, "bundle.lock")); err != nil {
		t.Fatalf("remove standard bundle lock: %v", err)
	}
	buf.reset()

	reloaded := configtest.Defaults()
	reloaded.KillSwitch.APIToken = "should-not-activate"
	err := s.Reload(reloaded)
	if err == nil {
		t.Fatal("balanced reload with bundle error dropping live bundle patterns should reject")
	}
	if !strings.Contains(err.Error(), "bundle resolution error would drop live detection rules") {
		t.Fatalf("error = %q, want bundle-resolution coverage-drop rejection", err.Error())
	}
	if s.proxy.CurrentConfig() != oldLive {
		t.Fatal("live config pointer changed after rejected bundle-resolution reload")
	}
	if s.proxy.ScannerPtr().Load() != oldScanner {
		t.Fatal("scanner swapped despite rejected bundle-resolution reload")
	}
	requireBundlePatternSelected(t, s.proxy.CurrentConfig().DLP.Patterns, s.proxy.CurrentConfig().ResponseScanning.Patterns)
	if live := s.proxy.CurrentConfig(); live.KillSwitch.APIToken == "should-not-activate" {
		t.Fatal("rejected bundle-resolution reload activated unrelated config edit")
	}
	if !buf.contains("dlp.patterns") || !buf.contains("response_scanning.patterns") {
		t.Fatalf("stderr missing bundle pattern removal warnings:\n%s", buf.String())
	}
}

func TestServer_Reload_CleanBundleResolutionStillApplies(t *testing.T) {
	xdgDataHome := t.TempDir()
	t.Setenv("XDG_DATA_HOME", xdgDataHome)
	installServerTestStandardBundle(t, xdgDataHome, true)

	s, _ := newTestServer(t, wordingServerOpts(t))
	requireBundlePatternSelected(t, s.proxy.CurrentConfig().DLP.Patterns, s.proxy.CurrentConfig().ResponseScanning.Patterns)

	reloaded := configtest.Defaults()
	reloaded.KillSwitch.APIToken = "clean-reload-token"
	if err := s.Reload(reloaded); err != nil {
		t.Fatalf("clean bundle-resolved reload should apply: %v", err)
	}
	live := s.proxy.CurrentConfig()
	if live.KillSwitch.APIToken != "clean-reload-token" {
		t.Fatalf("api token = %q, want clean-reload-token", live.KillSwitch.APIToken)
	}
	requireBundlePatternSelected(t, live.DLP.Patterns, live.ResponseScanning.Patterns)
}

// With no phrase rule running there is nothing to weaken, so strict mode takes
// an explicit off or warn.
func TestServer_Reload_StrictTakesPhraseSettingWithNoRuleRunning(t *testing.T) {
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	const (
		base   = "version: 1\nmode: strict\napi_allowlist: [api.vendor.example]\n"
		own    = "  patterns:\n    - {name: Own, regex: purple elephant}\n"
		listed = base + "response_scanning:\n  enabled: true\n" + own
		// Response scanning is off, so the listed rule can't run.
		dormant = base + "response_scanning:\n  enabled: false\n" + own
		off     = "prompt_injection_detection: {enabled: false}\n"
		warn    = "prompt_injection_detection: {action: warn}\n"
	)
	for name, tc := range map[string]struct {
		start, section string
		patterns       int
		refused        bool
	}{
		"off":                   {base, off, 0, false},
		"warn":                  {base, warn, 0, false},
		"on":                    {base, "prompt_injection_detection: {enabled: true}\n", 0, false},
		"off with own rule":     {listed, off, 1, true},
		"warn with own rule":    {listed, warn, 1, true},
		"off with dormant rule": {dormant, off, 1, false},
	} {
		t.Run(name, func(t *testing.T) {
			s, buf := newTestServer(t, func(o *ServerOpts) { o.ConfigFile = writeServerTestConfig(t, tc.start) })
			if live := s.proxy.CurrentConfig(); len(live.ResponseScanning.Patterns) != tc.patterns {
				t.Fatalf("setup: %d patterns, want %d", len(live.ResponseScanning.Patterns), tc.patterns)
			}
			buf.reset()
			candidate, err := config.Load(writeServerTestConfig(t, tc.start+tc.section))
			if err != nil {
				t.Fatal(err)
			}
			if err := s.Reload(candidate); (err != nil) != tc.refused {
				t.Fatalf("reload error = %v, want refused = %v\n%s", err, tc.refused, buf.String())
			}
		})
	}
}

func TestFilterInertWordingWarningKeepsBundleToolRules(t *testing.T) {
	old, updated := config.Defaults(), config.Defaults()
	updated.PromptInjectionDetection = &config.PromptInjectionDetection{Action: config.ActionWarn}
	warnings := []config.ReloadWarning{{Field: "mode"}, {Field: "prompt_injection_detection"}}
	if got := filterInertWordingWarning(old, updated, nil, warnings); len(got) != 1 || got[0].Field != "mode" {
		t.Errorf("no rule running: %+v", got)
	}
	if got := filterInertWordingWarning(old, updated, []*mcptools.ExtraPoisonPattern{{Name: "vendor"}}, warnings); len(got) != 2 {
		t.Errorf("a bundle's tool rule was running: %+v", got)
	}
	// The core rules run on opt-in even when the config lists no pattern.
	on := true
	old.PromptInjectionDetection = &config.PromptInjectionDetection{Enabled: &on}
	if got := filterInertWordingWarning(old, updated, nil, warnings); len(got) != 2 {
		t.Errorf("the built-in rules were running: %+v", got)
	}
	if len(warnings) != 2 || warnings[1].Field != "prompt_injection_detection" {
		t.Errorf("the caller's warnings changed: %+v", warnings)
	}
}

// Turning phrase rules off leaves the bundle installed and working. The setting
// is what gets reported and, in strict mode, refused. No bundle is called lost.
func TestServer_Reload_PhraseRulesOffIsNotABundleLoss(t *testing.T) {
	for name, tc := range map[string]struct {
		mode    string
		refused bool
	}{
		"strict":   {config.ModeStrict, true},
		"balanced": {config.ModeBalanced, false},
	} {
		t.Run(name, func(t *testing.T) {
			xdgDataHome := t.TempDir()
			t.Setenv("XDG_DATA_HOME", xdgDataHome)
			installServerTestStandardBundle(t, xdgDataHome, true)
			cfgPath := writeServerTestConfigWithWebhook(t, "", tc.mode, false)
			s, buf := newTestServer(t, func(o *ServerOpts) { o.ConfigFile = cfgPath })
			live := s.proxy.CurrentConfig()
			requireBundlePatternSelected(t, live.DLP.Patterns, live.ResponseScanning.Patterns)
			buf.reset()

			reloaded, err := config.Load(cfgPath)
			if err != nil {
				t.Fatal(err)
			}
			reloaded.PromptInjectionDetection = nil
			reloaded.ApplyDefaults()
			err = s.Reload(reloaded)
			if (err != nil) != tc.refused || err != nil && !strings.Contains(err.Error(), "security downgrade from strict mode") {
				t.Fatalf("reload error = %v, want refused = %v", err, tc.refused)
			}
			if got := s.proxy.CurrentConfig() == live; got != tc.refused {
				t.Errorf("old policy kept = %v, want %v", got, tc.refused)
			}
			if !buf.contains("prompt_injection_detection - this config turns the built-in prompt-injection wording rules off") {
				t.Errorf("stderr doesn't name the setting:\n%s", buf.String())
			}
			if buf.contains("cleanly removed") {
				t.Errorf("stderr says the bundle was removed:\n%s", buf.String())
			}
			if degraded := s.proxy.CurrentConfig().Rules.DegradedBundles; slices.Contains(degraded, rules.StandardBundleName) {
				t.Errorf("degraded bundles = %v", degraded)
			}
		})
	}
}

// The setting stops an official bundle's phrase rules, so their absence isn't a
// broken bundle. An operator's own rule in the new config doesn't change that.
func TestBundlePhraseRulesToKeep(t *testing.T) {
	const vendor = "vendor-rules"
	old := configtest.Defaults()
	old.ResponseScanning.Patterns = []config.ResponseScanPattern{{Name: "official", Bundle: rules.StandardBundleName}, {Name: "vendor", Bundle: vendor}}
	toolRules := []*mcptools.ExtraPoisonPattern{{Name: "official", Bundle: rules.StandardBundleName}, {Name: "vendor", Bundle: vendor}}
	ownRule := config.Defaults()
	ownRule.ResponseScanning.Patterns = []config.ResponseScanPattern{{Name: "Own Rule", Regex: "purple elephant"}}
	for name, tc := range map[string]struct {
		updated *config.Config
		want    int
	}{"default": {config.Defaults(), 1}, "operator rule only": {ownRule, 1}, "opted in": {configtest.Defaults(), 2}} {
		response, tool := bundlePhraseRulesToKeep(old, tc.updated, toolRules)
		if len(response) != tc.want || len(tool) != tc.want || response[len(response)-1].Bundle != vendor || tool[len(tool)-1].Bundle != vendor {
			t.Errorf("%s: kept %v and %v, want %d of each", name, response, tool, tc.want)
		}
		// A broken bundle takes both kinds of rule with it, and the refusal
		// names each kept rule it would lose.
		reason := bundleResolutionRejectReason(old, tc.updated, &rules.LoadResult{Errors: []rules.BundleError{{Name: vendor}}}, toolRules)
		for _, lost := range []string{"response_scanning.patterns: ", "mcp_tool_scanning.tool_poison: "} {
			if !strings.Contains(reason, lost) {
				t.Errorf("%s: refusal %q doesn't name %q", name, reason, lost)
			}
		}
		if strings.Contains(reason, "official") != (tc.want == 2) {
			t.Errorf("%s: refusal = %q, want the official rules named = %v", name, reason, tc.want == 2)
		}
	}
}

// A bundle that breaks while phrase rules are being turned off still can't take
// its live secret patterns with it.
func TestServer_Reload_PhraseRulesOffStillProtectsBundleSecretPatterns(t *testing.T) {
	xdgDataHome := t.TempDir()
	t.Setenv("XDG_DATA_HOME", xdgDataHome)
	installServerTestStandardBundle(t, xdgDataHome, true)
	s, _ := newTestServer(t, wordingServerOpts(t))
	live := s.proxy.CurrentConfig()
	if err := os.Remove(filepath.Join(xdgDataHome, "pipelock", "rules", rules.StandardBundleName, "bundle.lock")); err != nil {
		t.Fatal(err)
	}
	err := s.Reload(config.Defaults())
	if err == nil || !strings.Contains(err.Error(), "bundle resolution error would drop live detection rules: dlp.patterns") {
		t.Fatalf("error = %v, want the bundle refusal to name the secret patterns", err)
	}
	if strings.Contains(err.Error(), "response_scanning.patterns") {
		t.Errorf("the refusal blames the phrase rules too: %v", err)
	}
	if s.proxy.CurrentConfig() != live {
		t.Error("refused reload changed the live config")
	}
}

// A tool rule counts as running only where tool definitions are scanned.
func TestRunningBundleToolRules(t *testing.T) {
	s := &Server{mcpToolExtraPoison: []*mcptools.ExtraPoisonPattern{{Name: "vendor"}}}
	cfg := config.Defaults()
	for _, tc := range []struct{ listen, scan, want bool }{
		{true, true, true}, {true, false, false}, {false, true, false},
	} {
		s.hasMCPListen, cfg.MCPToolScanning.Enabled = tc.listen, tc.scan
		if got := len(s.runningBundleToolRules(cfg)) > 0; got != tc.want {
			t.Errorf("listener %v, tool scanning %v: running = %v, want %v", tc.listen, tc.scan, got, tc.want)
		}
	}
}

func TestServer_Reload_StrictCleanBundleRemovalRejectsAndKeepsRunningConfig(t *testing.T) {
	xdgDataHome := t.TempDir()
	t.Setenv("XDG_DATA_HOME", xdgDataHome)
	installServerTestStandardBundle(t, xdgDataHome, true)

	s, buf := newTestServer(t, func(o *ServerOpts) {
		wordingServerOpts(t)(o)
		o.Mode = config.ModeStrict
		o.ModeChanged = true
	})
	oldLive := s.proxy.CurrentConfig()
	oldScanner := s.proxy.ScannerPtr().Load()
	requireBundlePatternSelected(t, oldLive.DLP.Patterns, oldLive.ResponseScanning.Patterns)

	if err := os.RemoveAll(filepath.Join(xdgDataHome, "pipelock", "rules", rules.StandardBundleName)); err != nil {
		t.Fatalf("remove standard bundle: %v", err)
	}
	buf.reset()

	reloaded := configtest.Defaults()
	reloaded.Mode = config.ModeStrict
	reloaded.KillSwitch.APIToken = "should-not-activate-after-clean-removal"
	err := s.Reload(reloaded)
	if err == nil {
		t.Fatal("strict reload after clean bundle removal should reject")
	}
	if !strings.Contains(err.Error(), "strict mode rule bundle coverage drop") ||
		!strings.Contains(err.Error(), rules.StandardBundleName) {
		t.Fatalf("error = %v, want strict bundle coverage-drop rejection", err)
	}
	if s.proxy.CurrentConfig() != oldLive {
		t.Fatal("live config pointer changed after rejected clean bundle removal")
	}
	if s.proxy.ScannerPtr().Load() != oldScanner {
		t.Fatal("scanner swapped despite rejected clean bundle removal")
	}
	if live := s.proxy.CurrentConfig(); live.KillSwitch.APIToken == "should-not-activate-after-clean-removal" {
		t.Fatal("rejected clean bundle removal activated unrelated config edit")
	}
	requireBundlePatternSelected(t, s.proxy.CurrentConfig().DLP.Patterns, s.proxy.CurrentConfig().ResponseScanning.Patterns)
	if !buf.contains("cleanly removed") || !buf.contains(rules.StandardBundleName) {
		t.Fatalf("stderr missing clean removal warning:\n%s", buf.String())
	}
	if buf.contains("turns the built-in prompt-injection wording rules off") {
		t.Fatalf("a removed bundle was blamed on the phrase setting:\n%s", buf.String())
	}
}

func TestServer_Reload_BalancedToStrictCleanBundleRemovalRejects(t *testing.T) {
	xdgDataHome := t.TempDir()
	t.Setenv("XDG_DATA_HOME", xdgDataHome)
	installServerTestStandardBundle(t, xdgDataHome, true)

	s, _ := newTestServer(t, wordingServerOpts(t))
	oldLive := s.proxy.CurrentConfig()
	oldScanner := s.proxy.ScannerPtr().Load()
	requireBundlePatternSelected(t, oldLive.DLP.Patterns, oldLive.ResponseScanning.Patterns)

	if err := os.RemoveAll(filepath.Join(xdgDataHome, "pipelock", "rules", rules.StandardBundleName)); err != nil {
		t.Fatalf("remove standard bundle: %v", err)
	}

	reloaded := configtest.Defaults()
	reloaded.Mode = config.ModeStrict
	reloaded.KillSwitch.APIToken = "should-not-activate-balanced-to-strict"
	err := s.Reload(reloaded)
	if err == nil {
		t.Fatal("balanced-to-strict reload after clean bundle removal should reject")
	}
	if !strings.Contains(err.Error(), "strict mode rule bundle coverage drop") {
		t.Fatalf("error = %v, want strict bundle coverage-drop rejection", err)
	}
	if s.proxy.CurrentConfig() != oldLive {
		t.Fatal("live config pointer changed after rejected balanced-to-strict clean bundle removal")
	}
	if s.proxy.ScannerPtr().Load() != oldScanner {
		t.Fatal("scanner swapped despite rejected balanced-to-strict clean bundle removal")
	}
}

func TestServer_Reload_BalancedCleanBundleRemovalAllowsAndEmitsAudit(t *testing.T) {
	xdgDataHome := t.TempDir()
	t.Setenv("XDG_DATA_HOME", xdgDataHome)
	installServerTestStandardBundle(t, xdgDataHome, true)
	webhookURL, events := newServerTestWebhook(t)
	cfgPath := writeServerTestConfigWithWebhook(t, webhookURL, config.ModeBalanced, false)

	buf := &syncBuffer{}
	s, err := NewServer(ServerOpts{
		ConfigFile:                        cfgPath,
		Stdout:                            buf,
		Stderr:                            buf,
		allowEphemeralListenersForTesting: true,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	t.Cleanup(func() { s.cleanup() })
	requireBundlePatternSelected(t, s.proxy.CurrentConfig().DLP.Patterns, s.proxy.CurrentConfig().ResponseScanning.Patterns)

	if err := os.RemoveAll(filepath.Join(xdgDataHome, "pipelock", "rules", rules.StandardBundleName)); err != nil {
		t.Fatalf("remove standard bundle: %v", err)
	}
	buf.reset()
	reloaded := configtest.Defaults()
	reloaded.KillSwitch.APIToken = "clean-removal-allowed"
	if err := s.Reload(reloaded); err != nil {
		t.Fatalf("balanced clean bundle removal should apply: %v", err)
	}
	if live := s.proxy.CurrentConfig(); live.KillSwitch.APIToken != "clean-removal-allowed" {
		t.Fatalf("api token = %q, want reload to apply", live.KillSwitch.APIToken)
	}
	for _, p := range s.proxy.CurrentConfig().DLP.Patterns {
		if p.Bundle == rules.StandardBundleName {
			t.Fatalf("standard bundle DLP pattern still live after clean removal: %+v", p)
		}
	}
	if got := s.proxy.CurrentConfig().Rules.DegradedBundles; !reflect.DeepEqual(got, []string{rules.StandardBundleName}) {
		t.Fatalf("degraded bundles = %+v, want standard bundle", got)
	}
	event := waitForRuleBundleWebhookEvent(t, events)
	if event.Fields["bundle"] != rules.StandardBundleName || event.Fields["failure_class"] != "coverage_drop" {
		t.Fatalf("webhook fields = %+v, want coverage_drop for standard bundle", event.Fields)
	}
	if got, ok := event.Fields["dropped_patterns"].(float64); !ok || got != 2 {
		t.Fatalf("dropped_patterns = %v (%T), want 2", event.Fields["dropped_patterns"], event.Fields["dropped_patterns"])
	}
	if !buf.contains("cleanly removed 2 live pattern") {
		t.Fatalf("stderr missing clean removal count:\n%s", buf.String())
	}
}

func TestServer_Reload_StrictAllowDegradedAcceptsCleanBundleRemoval(t *testing.T) {
	xdgDataHome := t.TempDir()
	t.Setenv("XDG_DATA_HOME", xdgDataHome)
	installServerTestStandardBundle(t, xdgDataHome, true)

	s, buf := newTestServer(t, func(o *ServerOpts) {
		o.Mode = config.ModeStrict
		o.ModeChanged = true
	})
	if err := os.RemoveAll(filepath.Join(xdgDataHome, "pipelock", "rules", rules.StandardBundleName)); err != nil {
		t.Fatalf("remove standard bundle: %v", err)
	}
	buf.reset()

	reloaded := config.Defaults()
	reloaded.Mode = config.ModeStrict
	reloaded.Rules.AllowDegraded = true
	reloaded.KillSwitch.APIToken = "strict-clean-removal-override"
	if err := s.Reload(reloaded); err != nil {
		t.Fatalf("strict allow_degraded clean bundle removal should apply: %v\nstderr:\n%s", err, buf.String())
	}
	if live := s.proxy.CurrentConfig(); live.KillSwitch.APIToken != "strict-clean-removal-override" {
		t.Fatalf("api token = %q, want reload to apply", live.KillSwitch.APIToken)
	}
	if got := s.proxy.CurrentConfig().Rules.DegradedBundles; !reflect.DeepEqual(got, []string{rules.StandardBundleName}) {
		t.Fatalf("degraded bundles = %+v, want standard bundle", got)
	}
	if !buf.contains("rules.allow_degraded=true") {
		t.Fatalf("stderr missing allow_degraded reload warning:\n%s", buf.String())
	}
}

func TestReportStartupRuleBundleResultAggregatesStrictIntegrityFailures(t *testing.T) {
	cfg := config.Defaults()
	cfg.Mode = config.ModeStrict
	buf := &syncBuffer{}
	s := &Server{
		opts:    ServerOpts{Stderr: buf},
		logger:  audit.NewNop(),
		metrics: metrics.New(),
	}
	result := &rules.LoadResult{
		Errors: []rules.BundleError{
			{Name: "bundle-a", Reason: "hash mismatch", Class: rules.BundleErrorClassIntegrity},
			{Name: "bundle-b", Reason: "expired", Class: rules.BundleErrorClassIntegrity},
			{Name: "bundle-c", Reason: "requires future feature", Class: rules.BundleErrorClassAvailability},
			// An unclassified (zero-value) class now defaults to integrity so it
			// fails CLOSED in strict startup instead of silently booting degraded.
			{Name: "bundle-legacy", Reason: "legacy zero-value class"},
		},
		Degraded: true,
	}

	err := s.reportStartupRuleBundleResult(cfg, result)
	if err == nil {
		t.Fatal("strict startup should reject integrity failures")
	}
	msg := err.Error()
	for _, want := range []string{"bundle-a: hash mismatch", "bundle-b: expired", "bundle-legacy: legacy zero-value class"} {
		if !strings.Contains(msg, want) {
			t.Fatalf("error = %q, want %q", msg, want)
		}
	}
	// Only the explicitly-availability failure must be tolerated in strict mode.
	if strings.Contains(msg, "bundle-c") {
		t.Fatalf("error = %q, should not include availability-only failure %q", msg, "bundle-c")
	}
	if got := cfg.Rules.DegradedBundles; !reflect.DeepEqual(got, []string{"bundle-a", "bundle-b", "bundle-c", "bundle-legacy"}) {
		t.Fatalf("degraded bundles = %+v, want all degraded names", got)
	}
	for _, want := range []string{"bundle bundle-a degraded", "bundle bundle-b degraded", "bundle bundle-c degraded", "bundle bundle-legacy degraded"} {
		if !buf.contains(want) {
			t.Fatalf("stderr missing %q:\n%s", want, buf.String())
		}
	}
}

func TestReportStartupRuleBundleResultNilWarningsAndAllowDegraded(t *testing.T) {
	cfg := config.Defaults()
	cfg.Mode = config.ModeStrict
	cfg.Rules.AllowDegraded = true
	buf := &syncBuffer{}
	s := &Server{
		opts:    ServerOpts{Stderr: buf},
		logger:  audit.NewNop(),
		metrics: metrics.New(),
	}
	if err := s.reportStartupRuleBundleResult(cfg, nil); err != nil {
		t.Fatalf("nil startup bundle result error = %v, want nil", err)
	}

	err := s.reportStartupRuleBundleResult(cfg, &rules.LoadResult{
		Errors: []rules.BundleError{
			{Name: "integrity-bundle", Reason: "hash mismatch", Class: rules.BundleErrorClassIntegrity},
		},
		Warnings: []string{"expired soon"},
		Degraded: true,
	})
	if err != nil {
		t.Fatalf("allow-degraded strict startup error = %v, want nil", err)
	}
	for _, want := range []string{
		"pipelock: expired soon",
		"strict mode is booting with degraded rule-bundle integrity",
	} {
		if !buf.contains(want) {
			t.Fatalf("stderr missing %q:\n%s", want, buf.String())
		}
	}
}

func TestReportReloadRuleBundleResultNilWarningsAndDegraded(t *testing.T) {
	cfg := config.Defaults()
	buf := &syncBuffer{}
	reportReloadRuleBundleResult(buf, audit.NewNop(), cfg, nil)
	if got := buf.String(); got != "" {
		t.Fatalf("nil reload bundle result wrote %q, want empty", got)
	}

	reportReloadRuleBundleResult(buf, audit.NewNop(), cfg, &rules.LoadResult{
		Errors: []rules.BundleError{
			{Name: "community-rules", Reason: "bundle expired", Class: rules.BundleErrorClassAvailability},
		},
		Warnings: []string{"signature expires soon"},
		Degraded: true,
	})
	for _, want := range []string{
		"WARNING: config reload: rule bundle community-rules degraded (availability): bundle expired",
		"WARNING: config reload: signature expires soon",
		"WARNING: config reload: DEGRADED — 1 rule bundle(s) unavailable: community-rules",
	} {
		if !buf.contains(want) {
			t.Fatalf("stderr missing %q:\n%s", want, buf.String())
		}
	}
}

func TestRuleBundleStateHelpersNilAndDropSummaries(t *testing.T) {
	applyDegradedRuleBundleState(nil, []string{"ignored"})
	publishDegradedRuleBundleMetrics(nil, config.Defaults())
	publishDegradedRuleBundleMetrics(metrics.New(), nil)

	cfg := config.Defaults()
	applyDegradedRuleBundleState(cfg, []string{"z-bundle", "a-bundle"})
	if got := strings.Join(cfg.Rules.DegradedBundles, ","); got != "a-bundle,z-bundle" {
		t.Fatalf("degraded bundles = %q, want sorted names", got)
	}

	oldCfg := config.Defaults()
	oldCfg.DLP.Patterns = []config.DLPPattern{
		{Name: "dlp-z", Regex: "secret-z", Severity: config.SeverityHigh, Bundle: "z-bundle"},
	}
	newCfg := oldCfg.Clone()
	newCfg.DLP.Patterns = nil
	oldCfg.ResponseScanning.Patterns = []config.ResponseScanPattern{
		{Name: "response-a", Regex: "old", Bundle: "a-bundle"},
	}
	newCfg.ResponseScanning.Patterns = []config.ResponseScanPattern{
		{Name: "response-a", Regex: "new", Bundle: "a-bundle"},
	}
	drops := cleanBundleCoverageDrops(oldCfg, newCfg, []*mcptools.ExtraPoisonPattern{
		{Name: "tool-m", Bundle: "m-bundle", ScanField: "description"},
	}, nil)
	if got := bundleCoverageDropSummary(drops); got != "a-bundle dropped 1 pattern(s), m-bundle dropped 1 pattern(s), z-bundle dropped 1 pattern(s)" {
		t.Fatalf("drop summary = %q, want sorted per-bundle summary", got)
	}
	if got := strings.Join(appendBundleDropNames([]string{"z-bundle", ""}, []bundleCoverageDrop{
		{Name: ""},
		{Name: "a-bundle"},
	}), ","); got != "a-bundle,z-bundle" {
		t.Fatalf("appended drop names = %q, want sorted de-duped non-empty names", got)
	}
	if got := cleanBundleCoverageDrops(nil, newCfg, nil, nil); got != nil {
		t.Fatalf("nil old config drops = %+v, want nil", got)
	}
}

func TestServer_Reload_StrictRejectsCleanToolPoisonDropWithUnrelatedBundleError(t *testing.T) {
	xdgDataHome := t.TempDir()
	t.Setenv("XDG_DATA_HOME", xdgDataHome)
	bundleDir := installServerTestToolPoisonBundle(t, xdgDataHome)
	installServerTestUnavailableFeatureBundle(t, xdgDataHome)

	s, buf := newTestServer(t, func(o *ServerOpts) {
		o.Mode = config.ModeStrict
		o.ModeChanged = true
	})
	oldLive := s.proxy.CurrentConfig()
	oldScanner := s.proxy.ScannerPtr().Load()
	oldPoison := s.currentMCPToolExtraPoison()
	if len(oldPoison) != 1 || oldPoison[0].Name != "community-tool-poison:tool-poison-shell" {
		t.Fatalf("live tool-poison patterns = %+v, want installed bundle pattern", oldPoison)
	}
	if err := os.RemoveAll(bundleDir); err != nil {
		t.Fatalf("remove clean tool-poison bundle: %v", err)
	}
	buf.reset()

	reloaded := config.Defaults()
	reloaded.Mode = config.ModeStrict
	reloaded.KillSwitch.APIToken = "should-not-activate-with-unrelated-bundle-error"
	err := s.Reload(reloaded)
	if err == nil {
		t.Fatal("strict reload should reject clean tool-poison drop even with an unrelated bundle error")
	}
	if !strings.Contains(err.Error(), "strict mode rule bundle coverage drop") ||
		!strings.Contains(err.Error(), "community-tool-poison") {
		t.Fatalf("error = %q, want strict clean tool-poison coverage-drop rejection", err.Error())
	}
	if s.proxy.CurrentConfig() != oldLive {
		t.Fatal("live config pointer changed after rejected mixed bundle reload")
	}
	if s.proxy.ScannerPtr().Load() != oldScanner {
		t.Fatal("scanner swapped despite rejected mixed bundle reload")
	}
	if live := s.proxy.CurrentConfig(); live.KillSwitch.APIToken == "should-not-activate-with-unrelated-bundle-error" {
		t.Fatal("rejected mixed bundle reload activated unrelated config edit")
	}
	if got := s.currentMCPToolExtraPoison(); len(got) != 1 || got[0].Name != oldPoison[0].Name {
		t.Fatalf("tool-poison patterns after rejection = %+v, want preserved bundle pattern", got)
	}
	if !buf.contains("needs-future-engine") || !buf.contains("cleanly removed") {
		t.Fatalf("stderr missing unrelated bundle error and clean removal warning:\n%s", buf.String())
	}
}

func TestServer_Reload_StrictBundleResolutionErrorStillUsesStrictDowngradeGate(t *testing.T) {
	xdgDataHome := t.TempDir()
	t.Setenv("XDG_DATA_HOME", xdgDataHome)
	installServerTestStandardBundle(t, xdgDataHome, true)

	s, _ := newTestServer(t, func(o *ServerOpts) {
		wordingServerOpts(t)(o)
		o.Mode = config.ModeStrict
		o.ModeChanged = true
	})
	oldLive := s.proxy.CurrentConfig()
	oldScanner := s.proxy.ScannerPtr().Load()
	requireBundlePatternSelected(t, oldLive.DLP.Patterns, oldLive.ResponseScanning.Patterns)

	if err := os.Remove(filepath.Join(xdgDataHome, "pipelock", "rules", rules.StandardBundleName, "bundle.lock")); err != nil {
		t.Fatalf("remove standard bundle lock: %v", err)
	}

	reloaded := configtest.Defaults()
	reloaded.Mode = config.ModeStrict
	err := s.Reload(reloaded)
	if err == nil || !strings.Contains(err.Error(), "security downgrade from strict mode") {
		t.Fatalf("strict bundle-error reload error = %v, want strict security downgrade rejection", err)
	}
	if s.proxy.CurrentConfig() != oldLive {
		t.Fatal("live config pointer changed after rejected strict bundle reload")
	}
	if s.proxy.ScannerPtr().Load() != oldScanner {
		t.Fatal("scanner swapped despite rejected strict bundle reload")
	}
}

func TestServer_Reload_UnrelatedBundleErrorWithoutLiveBundleCoverageApplies(t *testing.T) {
	xdgDataHome := t.TempDir()
	t.Setenv("XDG_DATA_HOME", xdgDataHome)
	installServerTestBrokenBundle(t, xdgDataHome)

	s, buf := newTestServer(t, nil)
	for _, p := range s.proxy.CurrentConfig().DLP.Patterns {
		if p.Bundle != "" {
			t.Fatalf("test setup unexpectedly has live bundle DLP pattern: %+v", p)
		}
	}
	for _, p := range s.proxy.CurrentConfig().ResponseScanning.Patterns {
		if p.Bundle != "" {
			t.Fatalf("test setup unexpectedly has live bundle response pattern: %+v", p)
		}
	}

	buf.reset()
	reloaded := config.Defaults()
	reloaded.KillSwitch.APIToken = "allowed-with-unrelated-bundle-error"
	if err := s.Reload(reloaded); err != nil {
		t.Fatalf("bundle error with no live bundle coverage drop should not wedge reload: %v", err)
	}
	if live := s.proxy.CurrentConfig(); live.KillSwitch.APIToken != "allowed-with-unrelated-bundle-error" {
		t.Fatalf("api token = %q, want reload to apply", live.KillSwitch.APIToken)
	}
	if !buf.contains("bundle broken-community") {
		t.Fatalf("stderr missing broken bundle warning:\n%s", buf.String())
	}
}

func TestServer_Reload_BundleResolutionErrorRejectsToolPoisonCoverageDrop(t *testing.T) {
	xdgDataHome := t.TempDir()
	t.Setenv("XDG_DATA_HOME", xdgDataHome)
	bundleDir := installServerTestToolPoisonBundle(t, xdgDataHome)

	s, _ := newTestServer(t, nil)
	oldLive := s.proxy.CurrentConfig()
	oldScanner := s.proxy.ScannerPtr().Load()
	if got := s.currentMCPToolExtraPoison(); len(got) != 1 || got[0].Name != "community-tool-poison:tool-poison-shell" {
		t.Fatalf("live tool-poison patterns = %+v, want installed bundle pattern", got)
	}
	if err := os.Remove(filepath.Join(bundleDir, "bundle.lock")); err != nil {
		t.Fatalf("remove tool-poison bundle lock: %v", err)
	}

	reloaded := config.Defaults()
	reloaded.KillSwitch.APIToken = "tool-poison-drop"
	err := s.Reload(reloaded)
	if err == nil {
		t.Fatal("reload dropping live bundle tool-poison patterns should reject")
	}
	if !strings.Contains(err.Error(), "mcp_tool_scanning.tool_poison") {
		t.Fatalf("error = %q, want tool-poison coverage-drop rejection", err.Error())
	}
	if s.proxy.CurrentConfig() != oldLive {
		t.Fatal("live config pointer changed after rejected tool-poison reload")
	}
	if s.proxy.ScannerPtr().Load() != oldScanner {
		t.Fatal("scanner swapped despite rejected tool-poison reload")
	}
	if got := s.currentMCPToolExtraPoison(); len(got) != 1 || got[0].Name != "community-tool-poison:tool-poison-shell" {
		t.Fatalf("live tool-poison patterns after rejection = %+v, want preserved bundle pattern", got)
	}
}

func TestServer_Reload_StrictRejectsCleanToolPoisonIdentityDrop(t *testing.T) {
	xdgDataHome := t.TempDir()
	t.Setenv("XDG_DATA_HOME", xdgDataHome)
	bundleDir := installServerTestToolPoisonBundle(t, xdgDataHome)

	s, _ := newTestServer(t, func(o *ServerOpts) {
		o.Mode = config.ModeStrict
		o.ModeChanged = true
	})
	oldLive := s.proxy.CurrentConfig()
	oldScanner := s.proxy.ScannerPtr().Load()
	oldPoison := s.currentMCPToolExtraPoison()
	if len(oldPoison) != 1 || oldPoison[0].Name != "community-tool-poison:tool-poison-shell" {
		t.Fatalf("live tool-poison patterns = %+v, want installed bundle pattern", oldPoison)
	}
	writeServerTestToolPoisonBundle(t, bundleDir, "replacement-tool-poison")

	reloaded := config.Defaults()
	reloaded.Mode = config.ModeStrict
	reloaded.KillSwitch.APIToken = "tool-poison-clean-replacement"
	err := s.Reload(reloaded)
	if err == nil {
		t.Fatal("strict reload with clean tool-poison identity drop should reject")
	}
	if !strings.Contains(err.Error(), "strict mode rule bundle coverage drop") ||
		!strings.Contains(err.Error(), "community-tool-poison") {
		t.Fatalf("error = %q, want clean tool-poison coverage-drop rejection", err.Error())
	}
	if s.proxy.CurrentConfig() != oldLive {
		t.Fatal("live config pointer changed after rejected clean tool-poison replacement")
	}
	if s.proxy.ScannerPtr().Load() != oldScanner {
		t.Fatal("scanner swapped despite rejected clean tool-poison replacement")
	}
	if got := s.currentMCPToolExtraPoison(); len(got) != 1 || got[0].Re.String() != oldPoison[0].Re.String() {
		t.Fatalf("tool-poison patterns after rejection = %+v, want old regex %q", got, oldPoison[0].Re.String())
	}
}

func TestServer_Reload_StrictRejectsCleanDLPValidatorDrop(t *testing.T) {
	xdgDataHome := t.TempDir()
	t.Setenv("XDG_DATA_HOME", xdgDataHome)
	bundleDir := installServerTestDLPBundle(t, xdgDataHome, "")

	s, _ := newTestServer(t, func(o *ServerOpts) {
		o.Mode = config.ModeStrict
		o.ModeChanged = true
	})
	oldLive := s.proxy.CurrentConfig()
	oldScanner := s.proxy.ScannerPtr().Load()
	p, ok := dlpByName(oldLive.DLP.Patterns, "community-dlp:dlp-secret")
	if !ok || p.Bundle != "community-dlp" || p.Validator != "" {
		t.Fatalf("live DLP pattern = %+v ok=%v, want bundle pattern without validator", p, ok)
	}
	writeServerTestDLPBundle(t, bundleDir, config.ValidatorLuhn)

	reloaded := config.Defaults()
	reloaded.Mode = config.ModeStrict
	reloaded.KillSwitch.APIToken = "dlp-validator-clean-replacement"
	err := s.Reload(reloaded)
	if err == nil {
		t.Fatal("strict reload with clean DLP validator drop should reject")
	}
	if !strings.Contains(err.Error(), "strict mode rule bundle coverage drop") ||
		!strings.Contains(err.Error(), "community-dlp") {
		t.Fatalf("error = %q, want clean DLP coverage-drop rejection", err.Error())
	}
	if s.proxy.CurrentConfig() != oldLive {
		t.Fatal("live config pointer changed after rejected clean DLP validator replacement")
	}
	if s.proxy.ScannerPtr().Load() != oldScanner {
		t.Fatal("scanner swapped despite rejected clean DLP validator replacement")
	}
	if p, ok := dlpByName(s.proxy.CurrentConfig().DLP.Patterns, "community-dlp:dlp-secret"); !ok || p.Validator != "" {
		t.Fatalf("DLP pattern after rejection = %+v ok=%v, want old no-validator pattern", p, ok)
	}
}

func TestServer_Reload_SerializesBundleGateWithRuntimeMirrorRefresh(t *testing.T) {
	xdgDataHome := t.TempDir()
	t.Setenv("XDG_DATA_HOME", xdgDataHome)

	s, _ := newTestServer(t, nil)
	if got := s.currentMCPToolExtraPoison(); len(got) != 0 {
		t.Fatalf("initial tool-poison patterns = %+v, want none", got)
	}
	bundleDir := installServerTestToolPoisonBundle(t, xdgDataHome)

	firstPaused := make(chan struct{})
	releaseFirst := make(chan struct{})
	var reloads sync.WaitGroup
	var hookCalls atomic.Int32
	secondAtLock := make(chan struct{})
	secondAcquiredLock := make(chan struct{})
	var lockAttempts atomic.Int32
	var lockAcquisitions atomic.Int32
	restoreLockHook := setReloadLockHookForTest(func(acquired bool) {
		if acquired {
			if lockAcquisitions.Add(1) == 2 {
				close(secondAcquiredLock)
			}
			return
		}
		if lockAttempts.Add(1) == 2 {
			close(secondAtLock)
		}
	})
	restoreHook := setReloadAfterProxySwapHookForTest(func(*Server) {
		if hookCalls.Add(1) != 1 {
			return
		}
		close(firstPaused)
		<-releaseFirst
	})
	defer func() {
		select {
		case <-releaseFirst:
		default:
			close(releaseFirst)
		}
		reloads.Wait()
		restoreHook()
		restoreLockHook()
	}()

	firstDone := make(chan error, 1)
	firstConfig := loadServerTestReloadConfig(t, "first-clean-tool-poison")
	reloads.Add(1)
	go func() {
		defer reloads.Done()
		firstDone <- s.Reload(firstConfig)
	}()

	<-firstPaused
	if err := os.Remove(filepath.Join(bundleDir, "bundle.lock")); err != nil {
		t.Fatalf("remove tool-poison bundle lock: %v", err)
	}

	secondDone := make(chan error, 1)
	secondConfig := loadServerTestReloadConfig(t, "second-should-not-activate")
	secondReload := func() {
		defer reloads.Done()
		secondDone <- s.Reload(secondConfig)
	}
	reloads.Add(1)
	go secondReload()

	testwait.For(t, 5*time.Second, func() bool {
		select {
		case <-secondAtLock:
			return true
		default:
			return false
		}
	}, "second reload to reach reloadMu")
	select {
	case <-secondAcquiredLock:
		t.Fatal("second reload acquired reloadMu while first reload still held it")
	case err := <-secondDone:
		t.Fatalf("second reload completed before acquiring reloadMu: %v", err)
	default:
	}

	close(releaseFirst)
	testwait.For(t, 5*time.Second, func() bool {
		select {
		case <-secondAcquiredLock:
			return true
		default:
			return false
		}
	}, "second reload to acquire released reloadMu")
	if err := <-firstDone; err != nil {
		t.Fatalf("first clean reload: %v", err)
	}
	if got := s.currentMCPToolExtraPoison(); len(got) != 1 || got[0].Name != "community-tool-poison:tool-poison-shell" {
		t.Fatalf("tool-poison patterns after first reload = %+v, want installed bundle pattern", got)
	}

	err := <-secondDone
	if err == nil {
		t.Fatal("second bundle-error reload should reject after seeing refreshed live tool-poison coverage")
	}
	if !strings.Contains(err.Error(), "mcp_tool_scanning.tool_poison") {
		t.Fatalf("second reload error = %q, want tool-poison coverage-drop rejection", err.Error())
	}
	if live := s.proxy.CurrentConfig(); live.KillSwitch.APIToken != "first-clean-tool-poison" {
		t.Fatalf("live api token = %q, want first reload preserved", live.KillSwitch.APIToken)
	}
}

func loadServerTestReloadConfig(t *testing.T, apiToken string) *config.Config {
	t.Helper()

	cfgPath := writeServerTestConfig(t, strings.Join([]string{
		"mode: balanced",
		"kill_switch:",
		"  api_token: " + apiToken,
		"",
	}, "\n"))
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("load reload config: %v", err)
	}
	return cfg
}

func TestServer_Reload_StrictAllowsRuleBundleResolvedReloadAndRejectsRealDowngrade(t *testing.T) {
	xdgDataHome := t.TempDir()
	t.Setenv("XDG_DATA_HOME", xdgDataHome)
	installServerTestStandardBundle(t, xdgDataHome, true)

	s, _ := newTestServer(t, func(o *ServerOpts) {
		wordingServerOpts(t)(o)
		o.Mode = config.ModeStrict
		o.ModeChanged = true
	})
	oldLive := s.proxy.CurrentConfig()
	// Prove the SIGNED standard bundle was actually selected, not that compiled
	// defaults (also nonzero) masked a discovery/signature/keyring failure: the
	// fixture's replacement patterns must be present with the bundle name and
	// the fixture regexes.
	requireBundlePatternSelected(t, oldLive.DLP.Patterns, oldLive.ResponseScanning.Patterns)
	oldDLPCount := len(oldLive.DLP.Patterns)
	oldResponseCount := len(oldLive.ResponseScanning.Patterns)

	rotated := oldLive.Clone()
	rotated.KillSwitch.APIToken = "rotated-token"
	if err := s.Reload(rotated); err != nil {
		t.Fatalf("strict reload with installed standard bundle should not error, got: %v", err)
	}
	live := s.proxy.CurrentConfig()
	if len(live.DLP.Patterns) != oldDLPCount {
		t.Fatalf("DLP patterns changed after idempotent reload: got %d, want %d", len(live.DLP.Patterns), oldDLPCount)
	}
	if len(live.ResponseScanning.Patterns) != oldResponseCount {
		t.Fatalf("response patterns changed after idempotent reload: got %d, want %d", len(live.ResponseScanning.Patterns), oldResponseCount)
	}
	if live.KillSwitch.APIToken != "rotated-token" {
		t.Fatalf("api_token = %q, want rotated-token", live.KillSwitch.APIToken)
	}

	s.lastReloadAt = time.Time{}
	downgraded := live.Clone()
	downgraded.Mode = config.ModeBalanced
	if err := s.Reload(downgraded); err == nil || !strings.Contains(err.Error(), "security downgrade") {
		t.Fatalf("strict mode downgrade error = %v, want security downgrade rejection", err)
	}
	if got := s.proxy.CurrentConfig().Mode; got != config.ModeStrict {
		t.Fatalf("live mode after rejected downgrade = %q, want %q", got, config.ModeStrict)
	}
}

func TestServer_Reload_StrictWithRuleBundleRejectsResponsePatternRemoval(t *testing.T) {
	xdgDataHome := t.TempDir()
	t.Setenv("XDG_DATA_HOME", xdgDataHome)
	installServerTestStandardBundle(t, xdgDataHome, true)

	cfgPath := writeServerTestConfig(t, strings.Join([]string{
		"mode: strict",
		"api_allowlist:",
		"  - api.vendor.example",
		"response_scanning:",
		"  patterns:",
		"    - name: Local Guard",
		"      regex: '(?i)local-response-downgrade-sentinel'",
		"",
	}, "\n"))
	s, buf := newTestServer(t, func(o *ServerOpts) {
		o.ConfigFile = cfgPath
	})
	oldScanner := s.proxy.ScannerPtr().Load()
	live := s.proxy.CurrentConfig()
	if !hasResponsePatternNamed(live.ResponseScanning.Patterns, "Local Guard") {
		t.Fatal("test setup missing local response pattern")
	}

	downgraded := live.Clone()
	downgraded.ResponseScanning.Patterns = removeResponsePatternByName(downgraded.ResponseScanning.Patterns, "Local Guard")
	buf.reset()
	err := s.Reload(downgraded)
	if err == nil || !strings.Contains(err.Error(), "security downgrade") {
		t.Fatalf("strict response pattern removal error = %v, want security downgrade rejection", err)
	}
	if s.proxy.ScannerPtr().Load() != oldScanner {
		t.Fatal("scanner swapped despite rejected response pattern removal")
	}
	if !hasResponsePatternNamed(s.proxy.CurrentConfig().ResponseScanning.Patterns, "Local Guard") {
		t.Fatal("rejected reload removed local response pattern from live config")
	}
	if !buf.contains("response_scanning.patterns") {
		t.Fatalf("stderr missing response pattern downgrade warning:\n%s", buf.String())
	}
}

func TestFilterAllowedRuleBundleCoverageWarningsKeepsLocalDLPWeakening(t *testing.T) {
	oldCfg := config.Defaults()
	oldCfg.DLP.Patterns = []config.DLPPattern{
		{
			Name:     "bundle-secret",
			Regex:    "bundle-secret-[0-9]+",
			Severity: config.SeverityCritical,
			Bundle:   "community-dlp",
		},
		{
			Name:     "local-secret",
			Regex:    "local-secret-[0-9]+",
			Severity: config.SeverityCritical,
		},
	}
	newCfg := oldCfg.Clone()
	newCfg.DLP.Patterns = []config.DLPPattern{
		{
			Name:     "local-secret",
			Regex:    "local-secret-[0-9]+",
			Severity: config.SeverityLow,
		},
	}
	warnings := []config.ReloadWarning{
		{Field: "dlp.patterns", Message: "DLP patterns changed from 2 to 1"},
		{Field: "sentry", Message: "DLP patterns changed under Sentry coverage"},
	}

	filtered := filterAllowedRuleBundleCoverageWarnings(oldCfg, newCfg, warnings)
	if len(filtered) != len(warnings) {
		t.Fatalf("filtered warnings = %+v, want local DLP weakening warnings preserved", filtered)
	}
}

func TestFilterAllowedRuleBundleCoverageWarningsKeepsDLPExemptionExpansion(t *testing.T) {
	const host = "gitlab.vendor.example"
	old := config.Defaults()
	old.Mode = config.ModeStrict
	old.Rules.AllowDegraded = true
	old.DLP.GitLabHosts = []string{host}
	pattern, ok := dlpByName(old.DLP.Patterns, "GitLab CI Job Token")
	if !ok || len(pattern.CredentialAudienceHosts) == 0 {
		t.Fatal("missing enforced detector with a declared audience")
	}
	pattern.ExemptDomains = []string{host}
	old.DLP.Patterns = []config.DLPPattern{
		pattern,
		{Name: "bundle-example", Regex: "sample-value-[0-9]+", Bundle: "community-dlp"},
	}
	updated := old.Clone()
	updated.DLP.Patterns = updated.DLP.Patterns[:1]
	filtered := filterAllowedRuleBundleCoverageWarnings(old, updated, config.ValidateReload(old, updated))
	if reason := reloadDowngradeRejectReason(old, updated, filtered); reason != "" {
		t.Fatalf("bundle loss alone rejected unexpectedly: %q, warnings = %+v", reason, filtered)
	}

	updated.DLP.GitLabHosts = nil
	filtered = filterAllowedRuleBundleCoverageWarnings(old, updated, config.ValidateReload(old, updated))
	if len(filtered) != 1 || filtered[0].Field != "dlp.patterns.exempt_domains" {
		t.Fatalf("expected only the operator exemption warning, got %+v", filtered)
	}
	if reason := reloadDowngradeRejectReason(old, updated, filtered); reason == "" {
		t.Fatal("strict reload accepted an expanded exemption")
	}
}

func TestFilterAllowedRuleBundleCoverageWarningsKeepsLocalResponseWeakening(t *testing.T) {
	oldCfg := config.Defaults()
	newCfg := oldCfg.Clone()
	warnings := []config.ReloadWarning(nil)
	if got := filterAllowedRuleBundleCoverageWarnings(oldCfg, newCfg, warnings); got != nil {
		t.Fatalf("nil warnings filtered to %+v, want nil", got)
	}

	oldCfg.ResponseScanning.Patterns = []config.ResponseScanPattern{
		{Name: "bundle-response", Regex: "bundle-response", Bundle: "community-response"},
		{Name: "local-response", Regex: "local-response"},
	}
	newCfg.ResponseScanning.Patterns = []config.ResponseScanPattern{
		{Name: "local-response", Regex: "weakened-local-response"},
	}
	warnings = []config.ReloadWarning{
		{Field: "response_scanning.patterns", Message: "response patterns changed from 2 to 1"},
	}

	filtered := filterAllowedRuleBundleCoverageWarnings(oldCfg, newCfg, warnings)
	if len(filtered) != len(warnings) {
		t.Fatalf("filtered warnings = %+v, want local response weakening warning preserved", filtered)
	}
}

// TestServer_StartupPartialStandardBundleKeepsResponseFallback proves the
// per-surface fix from review: a standard bundle that provides ONLY
// DLP patterns must NOT empty the response-scanning surface. Before the fix a
// single "standard bundle loaded" flag stripped the compiled response fallback
// and left response scanning empty (a fail-open detection loss).
func TestServer_StartupPartialStandardBundleKeepsResponseFallback(t *testing.T) {
	xdgDataHome := t.TempDir()
	t.Setenv("XDG_DATA_HOME", xdgDataHome)
	installServerTestStandardBundle(t, xdgDataHome, false) // DLP-only standard bundle

	s, _ := newTestServer(t, wordingServerOpts(t))
	live := s.proxy.CurrentConfig()

	// DLP came from the bundle...
	if p, ok := dlpByName(live.DLP.Patterns, "Anthropic API Key"); !ok || p.Bundle != rules.StandardBundleName {
		t.Fatalf("DLP Anthropic API Key not from the standard bundle: %+v ok=%v", p, ok)
	}
	// ...but the response surface, which the bundle did NOT provide, keeps its
	// compiled fallback instead of being emptied.
	if len(live.ResponseScanning.Patterns) == 0 {
		t.Fatal("DLP-only standard bundle emptied the response patterns — fail-open detection loss")
	}
	if !hasResponsePatternNamed(live.ResponseScanning.Patterns, "New Instructions") {
		t.Fatal("compiled response fallback (New Instructions) missing after a DLP-only standard bundle")
	}
	for _, p := range live.ResponseScanning.Patterns {
		if p.Bundle == rules.StandardBundleName {
			t.Fatalf("response pattern %q claims the standard bundle, but the bundle provided no response rules", p.Name)
		}
	}
}

func dlpByName(patterns []config.DLPPattern, name string) (config.DLPPattern, bool) {
	for _, p := range patterns {
		if p.Name == name {
			return p, true
		}
	}
	return config.DLPPattern{}, false
}

// requireBundlePatternSelected proves the signed test standard bundle (installed
// by installServerTestStandardBundle) was actually selected: the fixture's DLP
// "Anthropic API Key" and response "New Instructions" replacements must be
// present, sourced from the standard bundle, with the fixture regexes.
func requireBundlePatternSelected(t *testing.T, dlp []config.DLPPattern, resp []config.ResponseScanPattern) {
	t.Helper()
	var dlpOK bool
	for _, p := range dlp {
		if p.Name == "Anthropic API Key" {
			if p.Bundle != rules.StandardBundleName || p.Regex != "test-anthropic-[A-Za-z0-9]{8,}" {
				t.Fatalf("DLP %q not from the standard bundle: bundle=%q regex=%q", p.Name, p.Bundle, p.Regex)
			}
			dlpOK = true
		}
	}
	var respOK bool
	for _, p := range resp {
		if p.Name == "New Instructions" {
			if p.Bundle != rules.StandardBundleName || p.Regex != "(?i)test-new-instructions" {
				t.Fatalf("response %q not from the standard bundle: bundle=%q regex=%q", p.Name, p.Bundle, p.Regex)
			}
			respOK = true
		}
	}
	if !dlpOK || !respOK {
		t.Fatalf("standard bundle not selected: dlpSelected=%v responseSelected=%v", dlpOK, respOK)
	}
}

func hasResponsePatternNamed(patterns []config.ResponseScanPattern, name string) bool {
	for _, p := range patterns {
		if p.Name == name {
			return true
		}
	}
	return false
}

func removeResponsePatternByName(patterns []config.ResponseScanPattern, name string) []config.ResponseScanPattern {
	out := make([]config.ResponseScanPattern, 0, len(patterns))
	for _, p := range patterns {
		if p.Name != name {
			out = append(out, p)
		}
	}
	return out
}

func TestServer_Reload_BalancedAllowsActionTuningWithWarning(t *testing.T) {
	s, buf := newTestServer(t, nil)
	oldCfg := s.proxy.CurrentConfig()
	oldCfg.ResponseScanning.Enabled = true
	oldCfg.ResponseScanning.Action = config.ActionBlock

	buf.reset()
	newCfg := oldCfg.Clone()
	newCfg.ResponseScanning.Action = config.ActionWarn

	if err := s.Reload(newCfg); err != nil {
		t.Fatalf("balanced reload should allow explicit action tuning, got: %v", err)
	}
	if live := s.proxy.CurrentConfig(); live.ResponseScanning.Action != config.ActionWarn {
		t.Fatalf("live response action = %q, want %q", live.ResponseScanning.Action, config.ActionWarn)
	}
	if !buf.contains("response_scanning.action") {
		t.Fatalf("balanced reload did not make action downgrade explicit:\n%s", buf.String())
	}
}

// In balanced mode ValidateReload only WARNS on response/body scanning being
// disabled, so the mode-independent implausible-teardown guard must catch it.
// Regression for the guard omitting response_scanning.enabled and
// request_body_scanning.enabled (a spurious/partial reload that explicitly
// disables them would otherwise silently turn off injection + body DLP).
func TestServer_Reload_RejectsResponseAndBodyScannerTeardown(t *testing.T) {
	s, _ := newTestServer(t, nil)
	oldCfg := s.proxy.CurrentConfig()
	oldCfg.ResponseScanning.Enabled = true
	oldCfg.RequestBodyScanning.Enabled = true
	oldScanner := s.proxy.ScannerPtr().Load()

	newCfg := oldCfg.Clone()
	newCfg.ResponseScanning.Enabled = false
	newCfg.RequestBodyScanning.Enabled = false

	err := s.Reload(newCfg)
	if err == nil {
		t.Fatal("Reload should reject disabling response/body scanning as an implausible teardown")
	}
	if !strings.Contains(err.Error(), "implausibly empty") {
		t.Fatalf("error = %q, want implausibly empty rejection", err.Error())
	}
	for _, want := range []string{"response_scanning.enabled", "request_body_scanning.enabled"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("error = %q, want reason mentioning %q", err.Error(), want)
		}
	}
	live := s.proxy.CurrentConfig()
	if !live.ResponseScanning.Enabled || !live.RequestBodyScanning.Enabled {
		t.Fatal("response/body scanning disabled despite rejected reload")
	}
	if s.proxy.ScannerPtr().Load() != oldScanner {
		t.Fatal("scanner swapped despite rejected reload")
	}
}

func TestServer_Reload_RejectsGlobalEnforceDisableTeardown(t *testing.T) {
	s, _ := newTestServer(t, nil)
	oldCfg := s.proxy.CurrentConfig()
	oldScanner := s.proxy.ScannerPtr().Load()

	enforce := true
	oldCfg.Enforce = &enforce
	newCfg := oldCfg.Clone()
	detectOnly := false
	newCfg.Enforce = &detectOnly

	err := s.Reload(newCfg)
	if err == nil {
		t.Fatal("Reload should reject enforce=false as an implausible teardown")
	}
	if !strings.Contains(err.Error(), "implausibly empty") || !strings.Contains(err.Error(), "enforce disabled") {
		t.Fatalf("error = %q, want implausibly empty enforce rejection", err.Error())
	}
	if s.proxy.CurrentConfig() != oldCfg {
		t.Fatal("live config pointer changed after rejected enforce teardown")
	}
	if s.proxy.ScannerPtr().Load() != oldScanner {
		t.Fatal("scanner swapped despite rejected enforce teardown")
	}
}

func TestServer_Reload_StrictRejectsSuppressWidening(t *testing.T) {
	s, buf := newTestServer(t, func(o *ServerOpts) {
		o.Mode = config.ModeStrict
		o.ModeChanged = true
	})
	oldCfg := s.proxy.CurrentConfig()
	oldCfg.ResponseScanning.Enabled = true
	oldCfg.ResponseScanning.Action = config.ActionBlock
	oldScanner := s.proxy.ScannerPtr().Load()

	buf.reset()
	newCfg := oldCfg.Clone()
	newCfg.Suppress = append(newCfg.Suppress, config.SuppressEntry{
		Rule:   "New Instructions",
		Path:   "*",
		Reason: "review repro",
	})

	err := s.Reload(newCfg)
	if err == nil {
		t.Fatal("Reload should reject strict suppress widening, got nil error")
	}
	if !strings.Contains(err.Error(), "security downgrade") {
		t.Fatalf("error = %q, want security downgrade", err.Error())
	}
	if s.proxy.CurrentConfig() != oldCfg {
		t.Fatal("live config pointer changed after rejected suppress widening")
	}
	if s.proxy.ScannerPtr().Load() != oldScanner {
		t.Fatal("live scanner changed after rejected suppress widening")
	}
	if !buf.contains("suppress") {
		t.Fatalf("stderr missing suppress widening warning:\n%s", buf.String())
	}
}

func TestServer_ReloadRejectsCoreFloorSuppressAndPreservesRuntime(t *testing.T) {
	s, _ := newTestServer(t, nil)
	oldCfg := s.proxy.CurrentConfig()
	oldScanner := s.proxy.ScannerPtr().Load()

	newCfg := oldCfg.Clone()
	newCfg.Suppress = append(newCfg.Suppress, config.SuppressEntry{
		Rule:   "AWS Access ID",
		Path:   "*",
		Reason: "injected after validation",
	})

	err := s.Reload(newCfg)
	if err == nil {
		t.Fatal("Reload accepted core floor suppression")
	}
	if !strings.Contains(err.Error(), "core floor patterns cannot be suppressed") {
		t.Fatalf("Reload error = %q, want core floor rejection", err)
	}
	if s.proxy.CurrentConfig() != oldCfg {
		t.Fatal("live config changed after rejected core floor suppression")
	}
	if s.proxy.ScannerPtr().Load() != oldScanner {
		t.Fatal("live scanner changed after rejected core floor suppression")
	}
}

func TestServer_Reload_RejectsImplausiblyEmptySecurityTeardown(t *testing.T) {
	s, buf := newTestServer(t, nil)
	oldCfg := s.proxy.CurrentConfig()
	oldCfg.MCPInputScanning.Enabled = true
	oldCfg.MCPToolScanning.Enabled = true
	oldCfg.MCPToolPolicy.Enabled = true
	oldCfg.ForwardProxy.Enabled = true
	oldCfg.WebSocketProxy.Enabled = true
	oldCfg.MCPToolPolicy.Rules = append(oldCfg.MCPToolPolicy.Rules, config.ToolPolicyRule{
		Name:        "deny-shell",
		ToolPattern: `(?i)\b(sh|bash)\b`,
		Action:      config.ActionBlock,
	})
	oldCfg.SessionProfiling.Enabled = true
	oldCfg.AdaptiveEnforcement.Enabled = true
	oldCfg.MCPSessionBinding.Enabled = true
	oldCfg.A2AScanning.Enabled = true
	oldCfg.ToolChainDetection.Enabled = true
	oldCfg.CrossRequestDetection.Enabled = true
	oldCfg.CrossRequestDetection.EntropyBudget.Enabled = true
	oldCfg.CrossRequestDetection.FragmentReassembly.Enabled = true
	oldCfg.AddressProtection.Enabled = true
	oldCfg.LicenseFile = "/etc/pipelock/license.token"
	oldCfg.ApplyDefaults()

	oldScanner := s.proxy.ScannerPtr().Load()
	buf.reset()

	nearEmpty := &config.Config{}
	err := s.Reload(nearEmpty)
	if err == nil {
		t.Fatal("Reload should reject an implausibly empty security teardown, got nil error")
	}
	if !strings.Contains(err.Error(), "implausibly empty") {
		t.Fatalf("error = %q, want implausibly empty rejection", err.Error())
	}
	if s.proxy.CurrentConfig() != oldCfg {
		t.Fatal("live config pointer changed after rejected near-empty reload")
	}
	if s.proxy.ScannerPtr().Load() != oldScanner {
		t.Fatal("live scanner changed after rejected near-empty reload")
	}
	live := s.proxy.CurrentConfig()
	for _, tt := range []struct {
		name string
		got  bool
	}{
		{"forward_proxy", live.ForwardProxy.Enabled},
		{"websocket_proxy", live.WebSocketProxy.Enabled},
		{"mcp_input_scanning", live.MCPInputScanning.Enabled},
		{"mcp_tool_scanning", live.MCPToolScanning.Enabled},
		{"mcp_tool_policy", live.MCPToolPolicy.Enabled},
		{"adaptive_enforcement", live.AdaptiveEnforcement.Enabled},
		{"mcp_session_binding", live.MCPSessionBinding.Enabled},
		{"a2a_scanning", live.A2AScanning.Enabled},
		{"tool_chain_detection", live.ToolChainDetection.Enabled},
		{"cross_request_detection", live.CrossRequestDetection.Enabled},
		{"address_protection", live.AddressProtection.Enabled},
	} {
		if !tt.got {
			t.Fatalf("%s was disabled despite rejected near-empty reload", tt.name)
		}
	}
	if !buf.contains("implausibly empty") {
		t.Fatalf("stderr/audit path missing implausibly empty rejection:\n%s", buf.String())
	}
}

func TestServer_Reload_DedupSkipsValidateWarnings(t *testing.T) {
	s, buf := newTestServer(t, nil)
	buf.reset()

	// Add an exempt domain to trigger a ValidateReload warning WITHOUT disabling
	// the scanner (disabling response_scanning is now a rejected teardown).
	newCfg := s.proxy.CurrentConfig().Clone()
	newCfg.ResponseScanning.ExemptDomains = []string{"api.openai.com"}

	if err := s.Reload(newCfg); err != nil {
		t.Fatalf("first Reload: %v", err)
	}
	if !buf.contains("response_scanning.exempt_domains") {
		t.Fatalf("first reload stderr missing validation warning:\n%s", buf.String())
	}

	buf.reset()
	if err := s.Reload(newCfg.Clone()); err != nil {
		t.Fatalf("deduped Reload: %v", err)
	}
	if buf.contains("response_scanning.exempt_domains") {
		t.Fatalf("deduped reload printed validation warning:\n%s", buf.String())
	}
}

func TestServer_Reload_PreservesLicenseIntermediateOnContentChange(t *testing.T) {
	s, buf := newTestServer(t, nil)
	oldCfg := s.proxy.CurrentConfig()
	oldCfg.LicenseIntermediateFile = "/tmp/license-intermediate.json"
	oldCfg.LicenseIntermediateCert = []byte("cert-v1")
	oldCfg.LicenseIntermediateLoadError = ""

	for _, tt := range []struct {
		name    string
		mutate  func(*config.Config)
		wantLog string
	}{
		{
			name: "cert bytes changed",
			mutate: func(c *config.Config) {
				c.LicenseIntermediateCert = []byte("cert-v2")
			},
			wantLog: "license key inputs changed",
		},
		{
			name: "cert load became stale",
			mutate: func(c *config.Config) {
				c.LicenseIntermediateCert = []byte("configured intermediate certificate unavailable")
				c.LicenseIntermediateLoadError = "stat license_intermediate_file: missing"
			},
			wantLog: "license key inputs changed",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			buf.reset()
			s.lastReloadAt = time.Time{}
			newCfg := oldCfg.Clone()
			tt.mutate(newCfg)
			if err := s.Reload(newCfg); err != nil {
				t.Fatalf("Reload: %v", err)
			}
			live := s.proxy.CurrentConfig()
			if !bytes.Equal(live.LicenseIntermediateCert, []byte("cert-v1")) {
				t.Fatalf("live intermediate cert = %q, want cert-v1", string(live.LicenseIntermediateCert))
			}
			if live.LicenseIntermediateLoadError != "" {
				t.Fatalf("live intermediate load error = %q, want empty", live.LicenseIntermediateLoadError)
			}
			if !buf.contains(tt.wantLog) {
				t.Fatalf("reload stderr missing %q:\n%s", tt.wantLog, buf.String())
			}
		})
	}
}

// TestServer_Reload_StrictAllowsApiTokenRotation verifies that rotating the
// kill-switch api_token under strict mode is a clean reload (no security
// downgrade warnings) and the proxy picks up the new token value.
func TestServer_Reload_StrictAllowsApiTokenRotation(t *testing.T) {
	s, _ := newTestServer(t, func(o *ServerOpts) {
		o.Mode = config.ModeStrict
		o.ModeChanged = true
	})
	oldLive := s.proxy.CurrentConfig().Clone()
	oldLive.KillSwitch.APIToken = "old-token"
	if err := s.Reload(oldLive); err != nil {
		t.Fatalf("seed reload with initial token: %v", err)
	}
	// Advance past the 2s dedup window so the rotation is not silently
	// discarded by Reload's stacked-event dedup.
	s.lastReloadAt = time.Time{}

	rotated := s.proxy.CurrentConfig().Clone()
	rotated.KillSwitch.APIToken = "new-token"

	if err := s.Reload(rotated); err != nil {
		t.Fatalf("strict-mode api_token rotation should not error, got: %v", err)
	}

	live := s.proxy.CurrentConfig()
	if live.Mode != config.ModeStrict {
		t.Errorf("mode changed unexpectedly: want %q, got %q", config.ModeStrict, live.Mode)
	}
	if live.KillSwitch.APIToken != "new-token" {
		t.Errorf("api_token not rotated: want %q, got %q", "new-token", live.KillSwitch.APIToken)
	}
}

func TestServer_Reload_RequireReceiptsRejectsSecurityDowngrade(t *testing.T) {
	s, buf := newTestServer(t, nil)
	oldLive := s.proxy.CurrentConfig()
	oldLive.Mode = config.ModeBalanced
	oldLive.FlightRecorder.RequireReceipts = true
	oldLive.ResponseScanning.Enabled = true
	oldLive.ResponseScanning.Action = config.ActionBlock

	downgraded := oldLive.Clone()
	downgraded.ResponseScanning.Action = config.ActionWarn

	err := s.Reload(downgraded)
	if err == nil {
		t.Fatal("expected require_receipts mode to reject response action downgrade reload")
	}
	if !strings.Contains(err.Error(), "required security mode") ||
		!strings.Contains(err.Error(), "flight_recorder.require_receipts") {
		t.Fatalf("error = %q, want required receipt downgrade context", err.Error())
	}
	if !buf.contains("response_scanning.action") {
		t.Fatalf("stderr missing downgrade warning:\n%s", buf.String())
	}
	live := s.proxy.CurrentConfig()
	if live.ResponseScanning.Action != config.ActionBlock {
		t.Fatalf("rejected reload changed response action to %q", live.ResponseScanning.Action)
	}
	if !live.FlightRecorder.RequireReceipts {
		t.Fatal("rejected reload cleared require_receipts in live config")
	}
}

func TestServer_Reload_RequireReceiptsAllowsNonDowngradeReload(t *testing.T) {
	s, _ := newTestServer(t, nil)
	oldLive := s.proxy.CurrentConfig()
	oldLive.Mode = config.ModeBalanced
	oldLive.FlightRecorder.RequireReceipts = true

	rotated := oldLive.Clone()
	rotated.KillSwitch.APIToken = "new-token"

	if err := s.Reload(rotated); err != nil {
		t.Fatalf("require_receipts non-downgrade reload should not error, got: %v", err)
	}
	live := s.proxy.CurrentConfig()
	if live.KillSwitch.APIToken != "new-token" {
		t.Fatalf("api token reload did not apply: got %q", live.KillSwitch.APIToken)
	}
	if !live.FlightRecorder.RequireReceipts {
		t.Fatal("require_receipts was not preserved")
	}
}

func TestServer_Reload_RequireReceiptsAllowsRestartOnlyWarning(t *testing.T) {
	s, buf := newTestServer(t, nil)
	oldLive := s.proxy.CurrentConfig()
	oldLive.Mode = config.ModeBalanced
	oldLive.FlightRecorder.RequireReceipts = true

	restartOnly := oldLive.Clone()
	restartOnly.HealthWatchdog.IntervalSeconds = oldLive.HealthWatchdog.IntervalSeconds + 1

	if err := s.Reload(restartOnly); err != nil {
		t.Fatalf("require_receipts restart-only warning reload should not error, got: %v", err)
	}
	if !buf.contains("health_watchdog") {
		t.Fatalf("stderr missing health_watchdog restart-only warning:\n%s", buf.String())
	}
	live := s.proxy.CurrentConfig()
	if !live.FlightRecorder.RequireReceipts {
		t.Fatal("require_receipts was not preserved")
	}
}

func TestServer_Reload_IgnoresFlightRecorderHeartbeatIntervalChange(t *testing.T) {
	s, buf := newTestServer(t, nil)
	oldLive := s.proxy.CurrentConfig()
	oldLive.FlightRecorder.Completeness.HeartbeatInterval = "60s"

	updated := oldLive.Clone()
	updated.FlightRecorder.Completeness.HeartbeatInterval = "5s"

	if err := s.Reload(updated); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	live := s.proxy.CurrentConfig()
	if got := live.FlightRecorder.Completeness.HeartbeatInterval; got != "60s" {
		t.Fatalf("heartbeat_interval = %q, want startup value 60s", got)
	}
	if !buf.contains("flight_recorder settings changed") {
		t.Fatalf("stderr missing flight_recorder restart-only warning:\n%s", buf.String())
	}
}

func TestServer_Reload_EgressProxyRequiresRestart(t *testing.T) {
	s, buf := newTestServer(t, nil)
	original := s.proxy.CurrentConfig().EgressProxy
	updated := s.proxy.CurrentConfig().Clone()
	updated.EgressProxy.URL = "http://parent.vendor.example:8080"
	if err := s.Reload(updated); err != nil {
		t.Fatal(err)
	}
	if live := s.proxy.CurrentConfig().EgressProxy; live != original {
		t.Fatal("reload changed the live parent route")
	}
	if !buf.contains("egress_proxy changed") || !slices.Contains(s.reloadOutcome.RestartRequiredFields, "egress_proxy") {
		t.Fatalf("restart-required egress proxy not reported: %s", buf.String())
	}
	if err := s.Reload(s.proxy.CurrentConfig().Clone()); err != nil {
		t.Fatal(err)
	}
	if slices.Contains(s.reloadOutcome.RestartRequiredFields, "egress_proxy") {
		t.Fatal("unchanged parent route requires a restart")
	}
}

func TestServer_Reload_ReceiptChainsRequiresRestart(t *testing.T) {
	s, buf := newTestServer(t, nil)
	oldLive := s.proxy.CurrentConfig()
	updated := oldLive.Clone()
	updated.FlightRecorder.ReceiptChains = 4
	if err := s.Reload(updated); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	if got := s.proxy.CurrentConfig().FlightRecorder.ReceiptChainCount(); got != oldLive.FlightRecorder.ReceiptChainCount() {
		t.Fatalf("live receipt chains=%d, want original %d", got, oldLive.FlightRecorder.ReceiptChainCount())
	}
	want := "flight_recorder.receipt_chains changed; restart required; continuing with 1"
	if !buf.contains(want) {
		t.Fatalf("stderr missing named receipt-chain restart warning: %s", buf.String())
	}
}

func newContainmentEvidenceReloadServer(t *testing.T, require bool) (*Server, *syncBuffer) {
	t.Helper()
	dir := t.TempDir()
	_, receiptKey, err := signing.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair receipt: %v", err)
	}
	receiptKeyPath := filepath.Join(dir, "receipt.key")
	if err := signing.SavePrivateKey(receiptKey, receiptKeyPath); err != nil {
		t.Fatalf("SavePrivateKey receipt: %v", err)
	}
	posturePublicKey, postureKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("GenerateKey posture: %v", err)
	}
	capsule, err := posture.Emit(config.Defaults(), posture.Options{
		SigningKey: postureKey,
		Containment: &posture.ContainmentEvidence{
			Mode:                     posture.ContainmentModeKernelNFTOwnerMatch,
			BoundaryVerified:         true,
			ProbeRefusedDirectEgress: true,
			KernelRuleHash:           strings.Repeat("a", 64),
			TargetUID:                "966",
		},
	})
	if err != nil {
		t.Fatalf("Emit posture capsule: %v", err)
	}
	proof, err := json.Marshal(capsule)
	if err != nil {
		t.Fatalf("Marshal posture capsule: %v", err)
	}
	proofPath := filepath.Join(dir, "proof.json")
	if err := os.WriteFile(proofPath, proof, 0o600); err != nil {
		t.Fatalf("Write posture capsule: %v", err)
	}
	t.Setenv(posturebinding.RuntimeProofEnv, proofPath)

	cfgPath := writeServerTestConfig(t, strings.Join([]string{
		"mode: balanced",
		"flight_recorder:",
		"  enabled: true",
		"  dir: " + strconv.Quote(filepath.Join(dir, "receipts")),
		"  signing_key_path: " + strconv.Quote(receiptKeyPath),
		"  posture_signer_key: " + strconv.Quote(hex.EncodeToString(posturePublicKey)),
		"  require_containment_evidence: " + strconv.FormatBool(require),
		"",
	}, "\n"))
	return newTestServer(t, func(opts *ServerOpts) { opts.ConfigFile = cfgPath })
}

func TestNewServer_RequiredContainmentEvidenceFailsClosed(t *testing.T) {
	for _, tc := range []struct {
		name      string
		proofKind string
	}{
		{name: "missing proof", proofKind: "missing"},
		{name: "different signer", proofKind: "different-signer"},
		{name: "no containment evidence", proofKind: "no-containment"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			_, receiptKey, err := signing.GenerateKeyPair()
			if err != nil {
				t.Fatalf("GenerateKeyPair receipt: %v", err)
			}
			receiptKeyPath := filepath.Join(dir, "receipt.key")
			if err := signing.SavePrivateKey(receiptKey, receiptKeyPath); err != nil {
				t.Fatalf("SavePrivateKey receipt: %v", err)
			}

			posturePublicKey, postureKey, err := ed25519.GenerateKey(nil)
			if err != nil {
				t.Fatalf("GenerateKey posture: %v", err)
			}
			proofPath := filepath.Join(dir, "proof.json")
			if tc.proofKind != "missing" {
				proofKey := postureKey
				containment := (*posture.ContainmentEvidence)(nil)
				if tc.proofKind == "different-signer" {
					_, proofKey, err = ed25519.GenerateKey(nil)
					if err != nil {
						t.Fatalf("GenerateKey mismatched posture: %v", err)
					}
					containment = &posture.ContainmentEvidence{
						Mode:                     posture.ContainmentModeKernelNFTOwnerMatch,
						BoundaryVerified:         true,
						ProbeRefusedDirectEgress: true,
						KernelRuleHash:           strings.Repeat("a", 64),
						TargetUID:                "966",
					}
				}
				capsule, emitErr := posture.Emit(config.Defaults(), posture.Options{
					SigningKey:  proofKey,
					Containment: containment,
				})
				if emitErr != nil {
					t.Fatalf("Emit posture capsule: %v", emitErr)
				}
				proof, marshalErr := json.Marshal(capsule)
				if marshalErr != nil {
					t.Fatalf("Marshal posture capsule: %v", marshalErr)
				}
				if err := os.WriteFile(proofPath, proof, 0o600); err != nil {
					t.Fatalf("Write posture capsule: %v", err)
				}
			}
			t.Setenv(posturebinding.RuntimeProofEnv, proofPath)

			cfgPath := writeServerTestConfig(t, strings.Join([]string{
				"mode: balanced",
				"flight_recorder:",
				"  enabled: true",
				"  dir: " + strconv.Quote(filepath.Join(dir, "receipts")),
				"  signing_key_path: " + strconv.Quote(receiptKeyPath),
				"  posture_signer_key: " + strconv.Quote(hex.EncodeToString(posturePublicKey)),
				"  require_containment_evidence: true",
				"",
			}, "\n"))
			buf := &syncBuffer{}
			s, err := NewServer(ServerOpts{
				ConfigFile:                        cfgPath,
				Stdout:                            buf,
				Stderr:                            buf,
				allowEphemeralListenersForTesting: true,
			})
			if s != nil {
				s.cleanup()
				t.Fatal("NewServer returned a server for invalid containment evidence")
			}
			if err == nil || !strings.Contains(err.Error(), "loading posture binding") {
				t.Fatalf("NewServer error = %v, want fail-closed posture binding error", err)
			}
		})
	}
}

func TestServer_Reload_ContainmentEvidenceRequirementIsRestartOnly(t *testing.T) {
	s, buf := newContainmentEvidenceReloadServer(t, true)
	oldLive := s.proxy.CurrentConfig()
	if !oldLive.FlightRecorder.RequireContainmentEvidence {
		t.Fatal("server did not start with required containment evidence")
	}

	changed := oldLive.Clone()
	changed.FlightRecorder.RequireContainmentEvidence = false
	if err := s.Reload(changed); err != nil {
		t.Fatalf("Reload changed requirement: %v", err)
	}
	live := s.proxy.CurrentConfig()
	if !live.FlightRecorder.RequireContainmentEvidence {
		t.Fatal("containment evidence requirement was removed by reload")
	}
	s.stateMu.RLock()
	runtimeRequire := s.cfg.FlightRecorder.RequireContainmentEvidence
	s.stateMu.RUnlock()
	if !runtimeRequire {
		t.Fatal("server runtime state applied the restart-only containment evidence change")
	}
	if !buf.contains("flight_recorder.require_containment_evidence changed") {
		t.Fatalf("stderr missing restart-only requirement warning:\n%s", buf.String())
	}

	buf.reset()
	if err := s.Reload(live.Clone()); err != nil {
		t.Fatalf("Reload unchanged requirement: %v", err)
	}
	if buf.contains("flight_recorder.require_containment_evidence changed") {
		t.Fatalf("unchanged requirement produced a restart-only warning:\n%s", buf.String())
	}
}

func TestServer_Reload_ContainmentEvidenceRequirementEnableIsRestartOnly(t *testing.T) {
	s, buf := newContainmentEvidenceReloadServer(t, false)
	oldLive := s.proxy.CurrentConfig()
	if oldLive.FlightRecorder.RequireContainmentEvidence {
		t.Fatal("server unexpectedly started with required containment evidence")
	}

	changed := oldLive.Clone()
	changed.FlightRecorder.RequireContainmentEvidence = true
	if err := s.Reload(changed); err != nil {
		t.Fatalf("Reload enabled requirement: %v", err)
	}
	live := s.proxy.CurrentConfig()
	if live.FlightRecorder.RequireContainmentEvidence {
		t.Fatal("reload silently enabled containment evidence requirement without a restart")
	}
	s.stateMu.RLock()
	runtimeRequire := s.cfg.FlightRecorder.RequireContainmentEvidence
	s.stateMu.RUnlock()
	if runtimeRequire {
		t.Fatal("server runtime state applied the restart-only containment evidence change")
	}
	if !buf.contains("flight_recorder.require_containment_evidence changed") {
		t.Fatalf("stderr missing restart-only requirement warning:\n%s", buf.String())
	}
}

func TestServer_Reload_MCPBinaryRequireSignatureRejectsDowngrade(t *testing.T) {
	s, buf := newTestServer(t, nil)
	oldLive := s.proxy.CurrentConfig()
	oldLive.Mode = config.ModeBalanced
	oldLive.MCPBinaryIntegrity.Enabled = true
	oldLive.MCPBinaryIntegrity.Action = config.ActionBlock
	oldLive.MCPBinaryIntegrity.RequireSignature = true
	oldLive.MCPBinaryIntegrity.ManifestPath = "/tmp/pipelock-test-manifest.json"
	oldLive.MCPBinaryIntegrity.TrustedSigner = "release"

	downgraded := oldLive.Clone()
	downgraded.MCPBinaryIntegrity.RequireSignature = false

	err := s.Reload(downgraded)
	if err == nil {
		t.Fatal("expected require_signature mode to reject MCP binary integrity downgrade reload")
	}
	if !strings.Contains(err.Error(), "required security mode") ||
		!strings.Contains(err.Error(), "mcp_binary_integrity.require_signature") {
		t.Fatalf("error = %q, want MCP binary required-signature downgrade context", err.Error())
	}
	if !buf.contains("mcp_binary_integrity.require_signature") {
		t.Fatalf("stderr missing MCP binary signature downgrade warning:\n%s", buf.String())
	}
	live := s.proxy.CurrentConfig()
	if !live.MCPBinaryIntegrity.RequireSignature {
		t.Fatal("rejected reload cleared MCP binary signature requirement in live config")
	}
}

func TestServer_Reload_MediationVerifyInboundRejectsDowngrade(t *testing.T) {
	s, buf := newTestServer(t, nil)
	pub, _, err := signing.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	oldLive := s.proxy.CurrentConfig()
	oldLive.Mode = config.ModeBalanced
	oldLive.MediationEnvelope.VerifyInbound.Enabled = true
	oldLive.MediationEnvelope.VerifyInbound.TrustList = []config.MediationEnvelopeTrustedKey{{
		KeyID:     "peer",
		PublicKey: signing.EncodePublicKey(pub),
	}}
	oldLive.MediationEnvelope.VerifyInbound.ReplayCache.Window = "2m"
	oldLive.MediationEnvelope.VerifyInbound.ReplayCache.MaxEntries = 16

	downgraded := oldLive.Clone()
	downgraded.MediationEnvelope.VerifyInbound.Enabled = false

	err = s.Reload(downgraded)
	if err == nil {
		t.Fatal("expected inbound mediation verification mode to reject disable reload")
	}
	if !strings.Contains(err.Error(), "required security mode") ||
		!strings.Contains(err.Error(), "mediation_envelope.verify_inbound.enabled") {
		t.Fatalf("error = %q, want inbound mediation verification downgrade context", err.Error())
	}
	if !buf.contains("mediation_envelope.verify_inbound.enabled") {
		t.Fatalf("stderr missing inbound mediation verification downgrade warning:\n%s", buf.String())
	}
	live := s.proxy.CurrentConfig()
	if !live.MediationEnvelope.VerifyInbound.Enabled {
		t.Fatal("rejected reload disabled inbound mediation verification in live config")
	}
}

func TestReloadDowngradeRejectReason(t *testing.T) {
	downgrade := []config.ReloadWarning{{Field: "enforce", Message: "enforcement disabled"}}
	restartOnly := []config.ReloadWarning{{
		Field:       "health_watchdog",
		Message:     "health_watchdog config changes require restart — ignored on reload",
		Disposition: config.ReloadWarningDispositionAdvisory,
	}}

	for _, tt := range []struct {
		name   string
		cfg    func() *config.Config
		warns  []config.ReloadWarning
		wantIn string
	}{
		{
			name: "balanced without required contract allows warning-only reload",
			cfg: func() *config.Config {
				c := config.Defaults()
				c.Mode = config.ModeBalanced
				return c
			},
		},
		{
			name: "warnings are required",
			cfg: func() *config.Config {
				c := config.Defaults()
				c.Mode = config.ModeStrict
				return c
			},
			warns: nil,
		},
		{
			name: "strict rejects",
			cfg: func() *config.Config {
				c := config.Defaults()
				c.Mode = config.ModeStrict
				return c
			},
			warns:  downgrade,
			wantIn: "strict mode",
		},
		{
			name: "required receipts reject",
			cfg: func() *config.Config {
				c := config.Defaults()
				c.FlightRecorder.RequireReceipts = true
				return c
			},
			warns:  downgrade,
			wantIn: "flight_recorder.require_receipts",
		},
		{
			name: "required receipts allows restart-only warning",
			cfg: func() *config.Config {
				c := config.Defaults()
				c.FlightRecorder.RequireReceipts = true
				return c
			},
			warns: restartOnly,
		},
		{
			name: "license require-intermediate rejects",
			cfg: func() *config.Config {
				c := config.Defaults()
				c.LicenseRequireIntermediateResolved = true
				return c
			},
			warns:  downgrade,
			wantIn: "license_require_intermediate",
		},
		{
			name: "A2A signed cards reject",
			cfg: func() *config.Config {
				c := config.Defaults()
				c.A2AScanning.Enabled = true
				c.A2AScanning.RequireSignedAgentCards = true
				return c
			},
			warns:  downgrade,
			wantIn: "a2a_scanning.require_signed_agent_cards",
		},
		{
			name: "MCP binary signature rejects",
			cfg: func() *config.Config {
				c := config.Defaults()
				c.MCPBinaryIntegrity.Enabled = true
				c.MCPBinaryIntegrity.RequireSignature = true
				return c
			},
			warns:  downgrade,
			wantIn: "mcp_binary_integrity.require_signature",
		},
		{
			name: "MCP binary signature allows restart-only warning",
			cfg: func() *config.Config {
				c := config.Defaults()
				c.MCPBinaryIntegrity.Enabled = true
				c.MCPBinaryIntegrity.RequireSignature = true
				return c
			},
			warns: restartOnly,
		},
		{
			name: "disabled MCP binary integrity stale require flag does not reject",
			cfg: func() *config.Config {
				c := config.Defaults()
				c.MCPBinaryIntegrity.Enabled = false
				c.MCPBinaryIntegrity.RequireSignature = true
				return c
			},
			warns: downgrade,
		},
		{
			name: "inbound mediation verification rejects",
			cfg: func() *config.Config {
				c := config.Defaults()
				c.MediationEnvelope.VerifyInbound.Enabled = true
				return c
			},
			warns:  downgrade,
			wantIn: "mediation_envelope.verify_inbound.enabled",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			// Same config on both sides: this table exercises the
			// warning-driven path, so no required contract is torn down and
			// the direct requiredModeTeardowns check must stay quiet.
			c := tt.cfg()
			got := reloadDowngradeRejectReason(c, c, tt.warns)
			if tt.wantIn == "" {
				if got != "" {
					t.Fatalf("reject reason = %q, want empty", got)
				}
				return
			}
			if !strings.Contains(got, tt.wantIn) {
				t.Fatalf("reject reason = %q, want substring %q", got, tt.wantIn)
			}
		})
	}
}

func TestServer_Reload_RejectsRestartRequiredProxyModes(t *testing.T) {
	s, _ := newTestServer(t, nil)

	for _, tt := range []struct {
		name   string
		mutate func(*config.Config)
		want   string
	}{
		{
			name: "forward proxy",
			mutate: func(c *config.Config) {
				c.ForwardProxy.Enabled = true
			},
			want: "forward proxy cannot be enabled via reload",
		},
		{
			name: "websocket proxy",
			mutate: func(c *config.Config) {
				c.WebSocketProxy.Enabled = true
			},
			want: "WebSocket proxy cannot be enabled via reload",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			newCfg := s.proxy.CurrentConfig().Clone()
			tt.mutate(newCfg)
			err := s.Reload(newCfg)
			if err == nil {
				t.Fatal("expected reload rejection")
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("error = %q, want substring %q", err.Error(), tt.want)
			}
		})
	}
}

func TestServer_Reload_PreservesRestartOnlyFields(t *testing.T) {
	s, buf := newTestServer(t, func(o *ServerOpts) {
		o.ReverseProxy = true
		o.ReverseUpstream = serverTestUpstreamURL
		o.ReverseListen = "127.0.0.1:18080"
	})

	oldCfg := s.proxy.CurrentConfig()
	oldCfg.FetchProxy.Listen = "127.0.0.1:18079"
	oldCfg.KillSwitch.APIListen = "127.0.0.1:18081"
	oldCfg.MetricsListen = "127.0.0.1:18082"
	oldCfg.ScanAPI.Listen = "127.0.0.1:18083"
	oldCfg.ScanAPI.ConnectionLimit = 2
	oldCfg.ScanAPI.Timeouts = config.ScanAPITimeouts{Read: "1s", Write: "1s"}
	oldCfg.FlightRecorder.SigningKeyPath = "/tmp/old-signing-key"
	oldCfg.FlightRecorder.RequireReceipts = false
	oldCfg.Conductor.ConductorURL = "https://boss-old.example"
	oldCfg.FileSentry.Enabled = true
	oldCfg.FileSentry.Action = config.ActionWarn
	oldCfg.DashboardSnapshot.Path = "/tmp/old-runtime-snapshot.json"
	oldCfg.DashboardSnapshot.Interval = "10s"

	newCfg := oldCfg.Clone()
	newCfg.FetchProxy.Listen = "127.0.0.1:28079"
	newCfg.KillSwitch.APIListen = "127.0.0.1:28081"
	newCfg.MetricsListen = "127.0.0.1:28082"
	newCfg.ScanAPI.Listen = "127.0.0.1:28083"
	newCfg.ScanAPI.ConnectionLimit = 4
	newCfg.ScanAPI.Timeouts = config.ScanAPITimeouts{Read: "2s", Write: "2s"}
	newCfg.FlightRecorder.SigningKeyPath = "/tmp/new-signing-key"
	newCfg.FlightRecorder.RequireReceipts = true
	newCfg.Conductor.ConductorURL = "https://boss-new.example"
	newCfg.FileSentry.Enabled = false // file_sentry is restart-only; this change must be ignored
	newCfg.DashboardSnapshot.Path = "/tmp/new-runtime-snapshot.json"
	newCfg.DashboardSnapshot.Interval = "2s"
	newCfg.ReverseProxy.Listen = "127.0.0.1:28084"
	newCfg.ReverseProxy.Upstream = "http://127.0.0.1:2"

	if err := s.Reload(newCfg); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	live := s.proxy.CurrentConfig()
	if live.FetchProxy.Listen != oldCfg.FetchProxy.Listen {
		t.Fatalf("fetch proxy listen = %q, want %q", live.FetchProxy.Listen, oldCfg.FetchProxy.Listen)
	}
	if live.KillSwitch.APIListen != oldCfg.KillSwitch.APIListen {
		t.Fatalf("kill switch API listen = %q, want %q", live.KillSwitch.APIListen, oldCfg.KillSwitch.APIListen)
	}
	if live.MetricsListen != oldCfg.MetricsListen {
		t.Fatalf("metrics listen = %q, want %q", live.MetricsListen, oldCfg.MetricsListen)
	}
	if live.ScanAPI.Listen != oldCfg.ScanAPI.Listen ||
		live.ScanAPI.ConnectionLimit != oldCfg.ScanAPI.ConnectionLimit ||
		live.ScanAPI.Timeouts != oldCfg.ScanAPI.Timeouts {
		t.Fatalf("scan API listener settings not preserved: %+v", live.ScanAPI)
	}
	if live.FlightRecorder.SigningKeyPath != oldCfg.FlightRecorder.SigningKeyPath {
		t.Fatalf("signing key path = %q, want %q", live.FlightRecorder.SigningKeyPath, oldCfg.FlightRecorder.SigningKeyPath)
	}
	// require_receipts is the reloadable exception among the restart-only
	// recorder fields, but only when a live signed emitter exists to enforce
	// it. This server has none, so the enable is ignored rather than turning
	// the process into an all-403 black-hole from a config edit. The applied
	// case is covered by
	// TestServer_Reload_RequireReceiptsEnableWithLiveEmitterApplies.
	if live.FlightRecorder.RequireReceipts {
		t.Fatal("flight_recorder.require_receipts was enabled by reload with no live emitter")
	}
	if !reflect.DeepEqual(live.Conductor, oldCfg.Conductor) {
		t.Fatalf("conductor settings not preserved: %+v", live.Conductor)
	}
	if !reflect.DeepEqual(live.FileSentry, oldCfg.FileSentry) {
		t.Fatalf("file_sentry settings not preserved (watcher cannot rebind at runtime): %+v", live.FileSentry)
	}
	if !reflect.DeepEqual(live.DashboardSnapshot, oldCfg.DashboardSnapshot) {
		t.Fatalf("dashboard_snapshot settings not preserved (writer cannot rebind at runtime): %+v", live.DashboardSnapshot)
	}
	if !reflect.DeepEqual(live.ReverseProxy, oldCfg.ReverseProxy) {
		t.Fatalf("reverse proxy settings not preserved: %+v", live.ReverseProxy)
	}
	for _, want := range []string{
		"fetch_proxy.listen changed",
		"kill_switch.api_listen changed",
		"metrics_listen changed",
		"scan_api listener settings changed",
		"conductor settings changed",
		"flight_recorder.signing_key_path changed",
		"reverse_proxy settings changed",
		"file_sentry settings changed",
		"dashboard_snapshot settings changed",
	} {
		if !buf.contains(want) {
			t.Fatalf("stderr missing %q:\n%s", want, buf.String())
		}
	}
}

func TestServer_Reload_PreservesLearnLockTrustAnchor(t *testing.T) {
	// Establish a real, already-successful lock run. The first loader trusts
	// fixture A and permits only its destination. A later config reload must
	// not be able to replace that trust anchor with fixture B.
	fixtureA := contractruntimetest.NewFixture(t)
	storeA := t.TempDir()
	env := contractruntimetest.Env()
	contractruntimetest.WriteSignedActiveStore(t, fixtureA, storeA, contractruntimetest.ActiveStoreOptions{
		Generation:  1,
		PriorHash:   "sha256:genesis",
		Environment: env,
		Rules: []contract.Rule{
			contractruntimetest.HTTPEnforceRule("allow-a", "api-a.example.test", "/v1/chat", http.MethodPost),
		},
	})
	fixtureB := contractruntimetest.NewFixture(t)
	storeB := t.TempDir()
	contractruntimetest.WriteSignedActiveStore(t, fixtureB, storeB, contractruntimetest.ActiveStoreOptions{
		Generation:  1,
		PriorHash:   "sha256:genesis",
		Environment: env,
		Rules: []contract.Rule{
			contractruntimetest.HTTPEnforceRule("allow-b", "api-b.example.test", "/v1/chat", http.MethodPost),
		},
	})

	cfgPath := writeServerTestConfig(t, strings.Join([]string{
		"mode: balanced",
		"learn_lock:",
		"  enabled: true",
		"  mode: live",
		"  store_dir: " + strconv.Quote(storeA),
		"  roster_path: " + strconv.Quote(fixtureA.RosterPath()),
		"  environment:",
		"    id: " + strconv.Quote(env.ID),
		"    tenant: \"\"",
		"    deployment_id: \"\"",
		"  pinned_root_fingerprint: " + strconv.Quote(fixtureA.RootFingerprint()),
		"  minimum_signatures: 1",
		"",
	}, "\n"))
	s, buf := newTestServer(t, func(opts *ServerOpts) { opts.ConfigFile = cfgPath })
	first := s.proxy.CurrentConfig().Clone()
	assertLearnLockVerdict(t, s, "http://api-b.example.test/v1/chat", config.ActionBlock)
	assertLearnLockVerdict(t, s, "http://api-a.example.test/v1/chat", config.ActionAllow)

	// Field removal must not clear a loader that has already made a successful
	// decision. The reload is ACCEPTED and the restart-only path restores the live
	// value, so the operator sees a warning rather than a failed reload, and the
	// gate stays on the original anchor.
	removed := s.proxy.CurrentConfig().Clone()
	removed.LearnLock.PinnedRootFingerprint = ""
	s.lastReloadAt = time.Time{} // exercise a real later reload, not dedup.
	if err := s.Reload(removed); err != nil {
		t.Fatalf("removed learn_lock fingerprint reload: %v", err)
	}
	// The reload SUCCEEDING is the point. A rejected reload would also leave the
	// gate on the original anchor, so without this the assertion below passes for
	// the wrong reason and proves nothing about the preservation path.
	if got := s.proxy.CurrentConfig().LearnLock; got != first.LearnLock {
		t.Fatalf("learn_lock after removed-field reload = %+v, want the startup block %+v", got, first.LearnLock)
	}
	if out := buf.String(); !strings.Contains(out, "learn_lock settings changed") {
		t.Fatalf("an ignored learn_lock reload must warn the operator, got: %s", out)
	}
	assertLearnLockVerdict(t, s, "http://api-b.example.test/v1/chat", config.ActionBlock)

	// An unrelated reload and an identical reload must retain the established
	// trust anchor and its gate decision.
	unrelated := s.proxy.CurrentConfig().Clone()
	unrelated.Logging.IncludeAllowed = !unrelated.Logging.IncludeAllowed
	s.lastReloadAt = time.Time{} // exercise a real later reload, not dedup.
	if err := s.Reload(unrelated); err != nil {
		t.Fatalf("unrelated reload: %v", err)
	}
	assertLearnLockVerdict(t, s, "http://api-b.example.test/v1/chat", config.ActionBlock)
	if err := s.Reload(s.proxy.CurrentConfig().Clone()); err != nil {
		t.Fatalf("unchanged reload: %v", err)
	}
	assertLearnLockVerdict(t, s, "http://api-b.example.test/v1/chat", config.ActionBlock)
	assertLearnLockVerdict(t, s, "http://api-a.example.test/v1/chat", config.ActionAllow)

	// This is the exploit-shaped case: the new pair is internally valid, but
	// would replace the root of trust and make a previously denied destination
	// pass the live contract gate without a restart.
	rotated := s.proxy.CurrentConfig().Clone()
	rotated.LearnLock.StoreDir = storeB
	rotated.LearnLock.RosterPath = fixtureB.RosterPath()
	rotated.LearnLock.PinnedRootFingerprint = fixtureB.RootFingerprint()
	s.lastReloadAt = time.Time{} // exercise a real later reload, not dedup.
	if err := s.Reload(rotated); err != nil {
		t.Fatalf("trust-anchor-changing reload: %v", err)
	}
	assertLearnLockVerdict(t, s, "http://api-b.example.test/v1/chat", config.ActionBlock)
	assertLearnLockVerdict(t, s, "http://api-a.example.test/v1/chat", config.ActionAllow)

	live := s.proxy.CurrentConfig().LearnLock
	if live != first.LearnLock {
		t.Fatalf("learn_lock after reload = %+v, want startup trust anchor %+v", live, first.LearnLock)
	}
}

// Both directions matter. A guard that pins the trust anchor so hard that the
// originally permitted destination stops working would get the control switched
// off, which costs as much as the fail-open it prevents.
func assertLearnLockVerdict(t *testing.T, s *Server, target string, want string) {
	t.Helper()
	out, err := proxy.EvaluateGate(proxy.ContractGateInput{
		Loader:         s.proxy.ContractLoaderPtr().Load(),
		Agent:          "agent-a",
		URL:            target,
		Method:         http.MethodPost,
		ScannerVerdict: config.ActionAllow,
		Transport:      proxy.TransportForward,
	})
	if err != nil {
		t.Fatalf("EvaluateGate(%q): %v", target, err)
	}
	if out.Verdict != want {
		t.Fatalf("gate verdict for %q = %q, want %q (reason=%q source=%q)", target, out.Verdict, want, out.Reason, out.WinningSource)
	}
}

func TestServer_ReloadLicenseRevocationStripsAgents(t *testing.T) {
	s, buf := newTestServer(t, nil)
	// A genuine revoked token: the reload path must CONFIRM the revocation by
	// re-verifying the inputs (ProvesLoss), not just trust that the agents were
	// stripped, before shutting the listeners down. Fake placeholder tokens
	// would classify as unverifiable and be preserved restart-only instead.
	tok, pubHex, crlPath := realRevokedAgentsLicense(t)
	oldCfg := s.proxy.CurrentConfig()
	oldCfg.Agents = map[string]config.AgentProfile{
		"_default": {Mode: config.ModeBalanced},
		"agent-a":  {Mode: config.ModeStrict},
	}
	oldCfg.LicenseKey = tok
	oldCfg.LicensePublicKey = pubHex
	oldCfg.LicenseCRLFile = crlPath
	oldCfg.LicenseExpiresAt = time.Now().Add(time.Hour).Unix()
	oldCfg.LicenseAgentsFeature = true

	// Simulate EnforceLicenseGate's strip at reload-Load (the revoked token left
	// no named agents); the license inputs are otherwise unchanged.
	newCfg := oldCfg.Clone()
	newCfg.Agents = map[string]config.AgentProfile{
		"_default": {Mode: config.ModeBalanced},
	}

	if err := s.Reload(newCfg); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	live := s.proxy.CurrentConfig()
	if _, ok := live.Agents["agent-a"]; ok {
		t.Fatalf("named agent survived license revocation reload: %+v", live.Agents)
	}
	if _, ok := live.Agents["_default"]; !ok {
		t.Fatalf("_default did not survive license revocation reload: %+v", live.Agents)
	}
	if live.LicenseAgentsFeature {
		t.Fatal("LicenseAgentsFeature stayed true after named agents were stripped")
	}
	if !buf.contains("license revoked agents, shutting down agent listeners") {
		t.Fatalf("stderr missing agents revocation warning:\n%s", buf.String())
	}
}

// TestServer_Reload_ReverseProxyProfileOnlyIgnored isolates the profile-only
// reload case. The previous field-by-field guard only preserved ReverseProxy
// when listen/enabled/upstream changed, so a reload that flipped ONLY the
// profile slipped through: the submit gate would read the new profile from the
// live config while the SSRF-safe dialer - installed on the transport at
// startup - stayed frozen. With the whole struct compared, a profile-only
// change is preserved until restart like every other reverse_proxy field.
func TestServer_Reload_ReverseProxyProfileOnlyIgnored(t *testing.T) {
	s, buf := newTestServer(t, func(o *ServerOpts) {
		o.ReverseProxy = true
		o.ReverseUpstream = serverTestUpstreamURL
		o.ReverseListen = "127.0.0.1:18084"
	})

	oldCfg := s.proxy.CurrentConfig()

	// Change ONLY the profile (and a submit-listener field). Listen, enabled,
	// and upstream are untouched - the old guard would not have fired.
	newCfg := oldCfg.Clone()
	newCfg.ReverseProxy.Profile = "submit"
	newCfg.ReverseProxy.RequestTimeoutSeconds = 30

	if err := s.Reload(newCfg); err != nil {
		t.Fatalf("Reload: %v", err)
	}

	live := s.proxy.CurrentConfig()
	if live.ReverseProxy.Profile != oldCfg.ReverseProxy.Profile {
		t.Fatalf("reverse_proxy.profile changed via reload to %q (dial path is startup-frozen)", live.ReverseProxy.Profile)
	}
	if !reflect.DeepEqual(live.ReverseProxy, oldCfg.ReverseProxy) {
		t.Fatalf("reverse proxy settings not preserved on profile-only reload: %+v", live.ReverseProxy)
	}
	if !buf.contains("reverse_proxy settings changed") {
		t.Fatalf("stderr missing reverse_proxy reload warning:\n%s", buf.String())
	}
}

// TestServer_Reload_ProxyFailureStaysFailSafe verifies that when proxy.Reload
// aborts its internal swap, Server.Reload does not continue applying partial
// side effects such as kill switch state changes or success dedup markers.
func TestServer_Reload_ProxyFailureStaysFailSafe(t *testing.T) {
	s, _ := newTestServer(t, nil)

	oldCfg := s.proxy.CurrentConfig()
	oldScanner := s.proxy.ScannerPtr().Load()
	oldHash := s.lastReloadHash
	oldKillSwitchEnabled := oldCfg.KillSwitch.Enabled
	oldKillSwitchMessage := oldCfg.KillSwitch.Message
	oldKillSwitchActive := s.killswitch.IsActive()
	oldEnvelopeEnabled := oldCfg.MediationEnvelope.Enabled
	oldEnvelopeSign := oldCfg.MediationEnvelope.Sign
	oldEnvelopeSigningKeyPath := oldCfg.MediationEnvelope.SigningKeyPath

	newCfg := oldCfg.Clone()
	newCfg.KillSwitch.Enabled = true
	newCfg.KillSwitch.Message = "new runtime"
	newCfg.MediationEnvelope.Enabled = true
	newCfg.MediationEnvelope.Sign = true
	newCfg.MediationEnvelope.SigningKeyPath = "/definitely/missing-signing-key"

	err := s.Reload(newCfg)
	if err == nil {
		t.Fatalf("Reload should fail when proxy keeps the previous config")
	}
	if !strings.Contains(err.Error(), "kept previous config") {
		t.Errorf("error should mention previous config preservation, got: %v", err)
	}
	if s.proxy.CurrentConfig() != oldCfg {
		t.Errorf("live proxy config changed despite failed reload")
	}
	live := s.proxy.CurrentConfig()
	if live.KillSwitch.Enabled != oldKillSwitchEnabled ||
		live.KillSwitch.Message != oldKillSwitchMessage ||
		live.MediationEnvelope.Enabled != oldEnvelopeEnabled ||
		live.MediationEnvelope.Sign != oldEnvelopeSign ||
		live.MediationEnvelope.SigningKeyPath != oldEnvelopeSigningKeyPath {
		t.Errorf("live proxy config mutated despite failed reload: kill_switch=%+v mediation_envelope=%+v",
			live.KillSwitch, live.MediationEnvelope)
	}
	if s.proxy.ScannerPtr().Load() != oldScanner {
		t.Errorf("live proxy scanner changed despite failed reload")
	}
	if s.cfg != oldCfg {
		t.Errorf("server cfg changed despite failed reload")
	}
	if s.killswitch.IsActive() != oldKillSwitchActive {
		t.Errorf("kill switch active state changed despite failed reload")
	}
	if s.lastReloadHash != oldHash {
		t.Errorf("reload dedup state advanced on failed reload")
	}
}

func TestImplausibleReloadTeardownReasons_BehavioralBaselineWeakening(t *testing.T) {
	t.Parallel()

	oldCfg := config.Defaults()
	oldCfg.SessionProfiling.Enabled = true
	oldCfg.BehavioralBaseline.Enabled = true
	oldCfg.BehavioralBaseline.DeviationAction = config.ActionBlock
	oldCfg.BehavioralBaseline.ProfileDir = t.TempDir()

	disabled := oldCfg.Clone()
	disabled.BehavioralBaseline.Enabled = false
	if reasons := implausibleReloadTeardownReasons(oldCfg, disabled); !containsString(reasons, "behavioral_baseline.enabled disabled") {
		t.Fatalf("baseline disable reasons = %v, want behavioral_baseline.enabled disabled", reasons)
	}

	downgraded := oldCfg.Clone()
	downgraded.BehavioralBaseline.DeviationAction = config.ActionWarn
	if reasons := implausibleReloadTeardownReasons(oldCfg, downgraded); !containsString(reasons, "behavioral_baseline.deviation_action downgraded") {
		t.Fatalf("baseline downgrade reasons = %v, want behavioral_baseline.deviation_action downgraded", reasons)
	}

	// A non-block downgrade (ask -> warn) must also be rejected: the guard ranks
	// enforcement strength (warn < ask < block) rather than special-casing block.
	askOld := oldCfg.Clone()
	askOld.BehavioralBaseline.DeviationAction = config.ActionAsk
	askToWarn := askOld.Clone()
	askToWarn.BehavioralBaseline.DeviationAction = config.ActionWarn
	if reasons := implausibleReloadTeardownReasons(askOld, askToWarn); !containsString(reasons, "behavioral_baseline.deviation_action downgraded") {
		t.Fatalf("ask->warn downgrade reasons = %v, want behavioral_baseline.deviation_action downgraded", reasons)
	}

	// A live profile_dir move orphans locked profiles on the next restart
	// (Reconfigure does not reload the new dir), so it must be rejected as a
	// teardown rather than hot-applied.
	movedDir := oldCfg.Clone()
	movedDir.BehavioralBaseline.ProfileDir = t.TempDir()
	if reasons := implausibleReloadTeardownReasons(oldCfg, movedDir); !containsString(reasons, "behavioral_baseline.profile_dir changed") {
		t.Fatalf("baseline profile_dir change reasons = %v, want behavioral_baseline.profile_dir changed", reasons)
	}
}

func containsString(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

// TestServer_MCPListener_ResponseScanningFallback verifies the
// ResolveRuntime interaction for --mcp-listen: listener mode does NOT
// trigger the response-scanning fallback (that is only for RuntimeMCPProxy
// and RuntimeMCPScan), and the MCP input scanning auto-enable fires with
// the "listener mode" operator-facing notice.
func TestServer_MCPListener_ResponseScanningFallback(t *testing.T) {
	// Build a config where response scanning is disabled on disk so we
	// can verify listener mode does NOT silently re-enable it (that is
	// MCP proxy mode's responsibility).
	s, buf := newTestServer(t, func(o *ServerOpts) {
		o.MCPListen = serverTestEphemeralListen
		o.MCPUpstream = serverTestUpstreamURL
	})

	// Listener mode does WrapMCP, so input scanning auto-enables with
	// the emitResolveInfoLogs notice we emit for modeLabel="listener".
	if !s.cfg.MCPInputScanning.Enabled {
		t.Errorf("MCPInputScanning should auto-enable under --mcp-listen")
	}
	stderr := buf.String()
	if !strings.Contains(stderr, "auto-enabling MCP input scanning for listener mode") {
		t.Errorf("stderr missing listener-mode auto-enable notice, got: %q", stderr)
	}
	if strings.Contains(stderr, "response scanning was disabled in config, enabling with defaults") {
		t.Errorf("listener mode must NOT run the response-scanning fallback; stderr: %q", stderr)
	}
}

// TestServer_StartJoinsLicenseExpiryWatcher exercises the lifecycle join for
// the license expiry watcher goroutine, which Start spawns whenever
// cfg.LicenseExpiresAt > 0. A future expiry keeps the watcher selecting on
// ctx.Done(); the WaitGroup must join it during shutdown so cleanup() does not
// race the watcher's read of s.logger/s.sentry.
func TestServer_StartJoinsLicenseExpiryWatcher(t *testing.T) {
	s, _ := newTestServerForStart(t, func(o *ServerOpts) {
		o.Listen = serverTestEphemeralListen
		o.ListenChanged = true
	})
	// Set before launching Start: goroutine creation establishes the
	// happens-before edge, so currentConfig() reads this value.
	clk := licenseclocktest.Install(t, time.Now().Add(-licenseclocktest.WallOffset))
	s.cfg.LicenseExpiresAt = clk.Now().Add(time.Hour).Unix()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	errCh := runJoined(t, ctx, s.Start, nil)

	waitForServerCancel(t, s)
	testwait.For(t, 5*time.Second, func() bool { return clk.Pending() == 1 }, "license expiry timer armed")

	if err := s.Shutdown(context.Background()); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}

	select {
	case err := <-errCh:
		if clk.Pending() != 0 {
			t.Error("shutdown retained the license expiry timer")
		}
		if err != nil {
			t.Fatalf("Start returned error after Shutdown: %v", err)
		}
	case <-time.After(testwait.Deadline(5 * time.Second)):
		t.Fatalf("Start did not return within 5s of Shutdown")
	}
}

func TestStartupLookupLine(t *testing.T) {
	t.Parallel()
	cfg := config.Defaults()
	cfg.Logging.Output = config.OutputBoth
	cfg.Logging.File = "audit.jsonl"
	abs, err := filepath.Abs("pipelock.yaml")
	if err != nil {
		t.Fatal(err)
	}
	const lookup = "  Lookup: pipelock explain event <request-id> --config "
	if runtime.GOOS == "windows" {
		abs = "'" + strings.ReplaceAll(abs, "'", "''") + "'"
	}
	if got, want := startupLookupLine(cfg, "pipelock.yaml"), lookup+abs; got != want {
		t.Fatalf("lookup line = %q, want %q", got, want)
	}
	spacedPath := filepath.Join(t.TempDir(), "first run.yaml")
	escape := `'\''`
	if runtime.GOOS == "windows" {
		escape = "''"
	}
	if got, want := startupLookupLine(cfg, spacedPath), lookup+"'"+strings.ReplaceAll(spacedPath, "'", escape)+"'"; got != want {
		t.Errorf("lookup line with a space in the config path = %q, want %q", got, want)
	}
	if got := startupLookupLine(cfg, "-"); got != "" {
		t.Errorf("stdin config printed a lookup line naming a file: %q", got)
	}
	cfg.Logging.IncludeBlocked = false
	if got := startupLookupLine(cfg, "pipelock.yaml"); got != "" {
		t.Errorf("disabled blocked-event logging printed a lookup line: %q", got)
	}
	cfg.Logging.IncludeBlocked = true
	cfg.Logging.Output = config.DefaultLogOutput
	if got := startupLookupLine(cfg, "pipelock.yaml"); got != "" {
		t.Fatalf("stdout-only logging printed a lookup line: %q", got)
	}
	cfg.Logging.Output = config.OutputFile
	cfg.Logging.File = ""
	if got := startupLookupLine(cfg, "pipelock.yaml"); got != "" {
		t.Fatalf("no audit file printed a lookup line: %q", got)
	}
}

// wordingServerOpts starts the server on a config that asks for the built-in
// wording rules, so official bundle response rules are resolved.
func wordingServerOpts(t *testing.T) func(*ServerOpts) {
	t.Helper()
	path := writeServerTestConfig(t, "api_allowlist: [api.vendor.example]\nprompt_injection_detection:\n  enabled: true\n")
	return func(o *ServerOpts) { o.ConfigFile = path }
}

func TestServer_Reload_PreservesLearnLockMLDSARootPin(t *testing.T) {
	for _, initiallyDual := range []bool{false, true} {
		name := "add pin"
		if initiallyDual {
			name = "remove pin"
		}
		t.Run(name, func(t *testing.T) {
			classical := contractruntimetest.NewFixture(t)
			dual := classical.WithMLDSA(t)
			start, attempted := classical, dual
			if initiallyDual {
				start, attempted = dual, classical
			}
			storeDir := t.TempDir()
			env := contractruntimetest.Env()
			contractruntimetest.WriteSignedActiveStore(t, start, storeDir, contractruntimetest.ActiveStoreOptions{
				Generation: 1, PriorHash: "sha256:genesis", Environment: env,
				Rules: []contract.Rule{contractruntimetest.HTTPEnforceRule("allow-api", "api.vendor.example", "/v1/chat", http.MethodPost)},
			})
			path := writeServerTestConfig(t, strings.Join([]string{
				"mode: balanced",
				"learn_lock:",
				"  enabled: true",
				"  mode: live",
				"  store_dir: " + strconv.Quote(storeDir),
				"  roster_path: " + strconv.Quote(start.RosterPath()),
				"  pinned_root_fingerprint: " + strconv.Quote(start.RootFingerprint()),
				"  pinned_root_mldsa_public_key: " + strconv.Quote(start.MLDSARootPin()),
				"  environment: {id: prod, tenant: '', deployment_id: ''}",
				"",
			}, "\n"))
			s, logs := newTestServer(t, func(opts *ServerOpts) { opts.ConfigFile = path })
			cfg := s.proxy.CurrentConfig().Clone()
			original := cfg.LearnLock
			cfg.LearnLock.RosterPath = attempted.RosterPath()
			cfg.LearnLock.PinnedRootMLDSAPublicKey = attempted.MLDSARootPin()
			s.lastReloadAt = time.Time{}
			if err := s.Reload(cfg); err != nil {
				t.Fatal(err)
			}
			if got := s.proxy.CurrentConfig().LearnLock; got != original {
				t.Fatal("reload changed the running contract trust")
			}
			if !strings.Contains(logs.String(), "learn_lock ML-DSA roster root pin change ignored") {
				t.Fatal("reload did not warn about the ignored pin change")
			}
			if initiallyDual {
				oldRoster, err := os.ReadFile(classical.RosterPath())
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(dual.RosterPath(), oldRoster, 0o600); err != nil {
					t.Fatal(err)
				}
				unrelated := s.proxy.CurrentConfig().Clone()
				unrelated.Logging.IncludeAllowed = !unrelated.Logging.IncludeAllowed
				s.lastReloadAt = time.Time{}
				if err := s.Reload(unrelated); err != nil {
					t.Fatalf("unrelated reload reopened the running dual roster: %v", err)
				}
			}
			assertLearnLockVerdict(t, s, "https://api.vendor.example/v1/chat", config.ActionAllow)
			assertLearnLockVerdict(t, s, "https://other.vendor.example/v1/chat", config.ActionBlock)
		})
	}
}
