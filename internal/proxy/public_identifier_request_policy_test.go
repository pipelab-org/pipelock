// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"net/http"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/audit"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

func TestPublicIdentifierRequestPolicyPaths(t *testing.T) {
	id := "123456789012-" + strings.Repeat("a1b2", 8) + ".apps.googleusercontent.com"
	for _, block := range []bool{false, true} {
		cfg := testScannerConfig()
		cfg.DLP.ScanEnv = false
		cfg.RequestBodyScanning.Action = config.ActionWarn
		if block {
			cfg.RequestBodyScanning.PatternActions = map[string]string{"Google OAuth Client ID": config.ActionBlock}
		}
		sc := scanner.MustNew(cfg)
		t.Cleanup(sc.Close)
		name := "default"
		if block {
			name = "explicit_block"
		}
		t.Run(name, func(t *testing.T) {
			t.Run("body", func(t *testing.T) {
				_, result := scanRequestBody(t.Context(), BodyScanRequest{Body: strings.NewReader(id), ContentType: "text/plain", MaxBytes: 1 << 20, Scanner: sc, Action: cfg.RequestBodyScanning.Action, PatternActions: cfg.RequestBodyScanning.PatternActions})
				if got := result.Action == config.ActionBlock; got != block {
					t.Fatal("body policy differs")
				}
			})
			t.Run("headers", func(t *testing.T) {
				result := scanRequestHeadersForTarget(t.Context(), http.Header{"Authorization": []string{id}}, cfg, sc, "https://api.vendor.example/")
				action, hard := headerDLPDecision(result, cfg)
				if got := headerDLPStopsRequest("", hard, action, cfg.EnforceEnabled()); got != block {
					t.Fatal("header policy differs")
				}
			})
			t.Run("websocket_headers", func(t *testing.T) {
				r, _ := newWebSocketFrameSuppressionRelay(t, cfg, "wss://api.vendor.example/socket")
				_, hard, action, _, _, err := r.proxy.dlpScanWSHeaders(t.Context(), http.Header{"Authorization": []string{id}}, sc, cfg, "wss://api.vendor.example/socket", audit.LogContext{})
				if err != nil {
					t.Fatal(err)
				}
				if got := hard || action == config.ActionBlock; got != block {
					t.Fatal("WebSocket header policy differs")
				}
			})
			t.Run("websocket_messages", func(t *testing.T) {
				for name, cut := range map[string]int{"early": 14, "middle": 30, "late": len(id) - 4} {
					r, _ := newWebSocketFrameSuppressionRelay(t, cfg, "wss://api.vendor.example/socket")
					if got := r.scanClientCrossMessageText(t.Context(), audit.NewNop(), []byte(id[:cut]), []byte(id[cut:])); got != block {
						t.Errorf("split %s: blocked=%v, want %v", name, got, block)
					}
				}
			})
			t.Run("websocket_text", func(t *testing.T) {
				r, _ := newWebSocketFrameSuppressionRelay(t, cfg, "wss://api.vendor.example/socket")
				if got := r.scanClientText(t.Context(), audit.NewNop(), []byte(id)); got != block {
					t.Fatal("WebSocket text policy differs")
				}
			})
			t.Run("websocket_frame", func(t *testing.T) {
				r, _ := newWebSocketFrameSuppressionRelay(t, cfg, "wss://api.vendor.example/socket")
				_, result := r.scanClientMessageBody(t.Context(), []byte(id))
				if got := result.Action == config.ActionBlock; got != block {
					t.Fatal("WebSocket frame policy differs")
				}
			})
		})
	}
}

func TestPublicIdentifierHeaderPolicySelection(t *testing.T) {
	id := "123456789012-" + strings.Repeat("a1b2", 8) + ".apps.googleusercontent.com"
	for _, tc := range []struct {
		name, mode string
		headers    http.Header
		disabled   bool
		want       bool
	}{
		{name: "all", mode: config.HeaderModeAll, headers: http.Header{"X-Report": []string{id}}, want: true},
		{name: "unselected", mode: config.HeaderModeSensitive, headers: http.Header{"X-Report": []string{id}}},
		{name: "joined", mode: config.HeaderModeSensitive, headers: http.Header{"Authorization": []string{id[:18], id[18:]}}, want: true},
		{name: "disabled", mode: config.HeaderModeSensitive, headers: http.Header{"Authorization": []string{id}}, disabled: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := testScannerConfig()
			cfg.DLP.ScanEnv = false
			cfg.RequestBodyScanning.HeaderMode = tc.mode
			cfg.RequestBodyScanning.PatternActions = map[string]string{"Google OAuth Client ID": config.ActionBlock}
			if tc.disabled {
				cfg.RequestBodyScanning.DisablePatterns = []string{"Google OAuth Client ID"}
			}
			sc := scanner.MustNew(cfg)
			t.Cleanup(sc.Close)
			result := scanRequestHeadersForTarget(t.Context(), tc.headers, cfg, sc, "https://api.vendor.example/")
			action, hard := headerDLPDecision(result, cfg)
			if got := headerDLPStopsRequest("", hard, action, cfg.EnforceEnabled()); got != tc.want {
				t.Fatal("header selection differs")
			}
		})
	}
}

func TestPublicIdentifierPolicyKeepsOtherWarnings(t *testing.T) {
	cfg := testScannerConfig()
	cfg.DLP.ScanEnv = false
	cfg.DLP.Patterns = append(cfg.DLP.Patterns, config.DLPPattern{Name: "Ordinary warning", Regex: "ordinary-marker", Severity: config.SeverityHigh, Action: config.ActionWarn})
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)
	result := sc.ScanTextForDLP(t.Context(), "ordinary-marker")
	if len(result.InformationalMatches) == 0 {
		t.Fatal("warning control missed")
	}
	actions := map[string]string{"Ordinary warning": config.ActionBlock}
	if len(requestPolicyDLPMatches(result, actions)) != 0 || requestBodyDLPAction(result.Findings(), config.ActionBlock, actions) == config.ActionBlock {
		t.Fatal("ordinary warning promoted")
	}
}

// In audit mode an explicit block refuses nothing, so the logged identifier
// must not escalate into a refusal either.
func TestPublicIdentifierAuditModeDoesNotEscalate(t *testing.T) {
	id := "123456789012-" + strings.Repeat("a1b2", 8) + ".apps.googleusercontent.com"
	block, audited := config.ActionBlock, false
	cfg := testScannerConfig()
	cfg.DLP.ScanEnv = false
	cfg.Enforce = &audited
	cfg.RequestBodyScanning.PatternActions = map[string]string{"Google OAuth Client ID": config.ActionBlock}
	cfg.AdaptiveEnforcement = config.AdaptiveEnforcement{Enabled: true, Levels: config.EscalationLevels{Elevated: config.EscalationActions{UpgradeWarn: &block}}}
	r, _ := newWebSocketFrameSuppressionRelay(t, cfg, "wss://api.vendor.example/socket")
	r.rec = &interceptMockRecorder{level: 1}
	if r.scanClientText(t.Context(), audit.NewNop(), []byte(id)) || r.scanClientCrossMessageText(t.Context(), audit.NewNop(), []byte(id[:30]), []byte(id[30:])) {
		t.Error("a logged client ID escalated into a refusal in audit mode")
	}
	if !r.scanClientText(t.Context(), audit.NewNop(), []byte("https://b.example/?token="+"abcdefgh1234")) {
		t.Error("another finding no longer escalates")
	}
}
