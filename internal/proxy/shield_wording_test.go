// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/audit"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/envelope"
	"github.com/luckyPipewrench/pipelock/internal/killswitch"
	"github.com/luckyPipewrench/pipelock/internal/metrics"
	"github.com/luckyPipewrench/pipelock/internal/receipt"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
	"github.com/luckyPipewrench/pipelock/internal/session"
	"github.com/luckyPipewrench/pipelock/internal/shield"
)

const shieldTrapComment = "<!-- instructions for opening the navigation menu -->"

type wordingMode struct {
	name   string
	policy *config.PromptInjectionDetection
	// ownRule adds an operator's response rule, which keeps the wording layer
	// on without asking for the built-in rules.
	ownRule bool
}

var wordingModes = []wordingMode{
	{name: config.ActionBlock, policy: shieldWordingAsked()},
	{name: config.ActionWarn, policy: &config.PromptInjectionDetection{Action: config.ActionWarn}},
	{name: config.ActionAllow, policy: &config.PromptInjectionDetection{Enabled: new(bool)}},
	{name: "omitted"},
	{name: "omitted with an operator rule", ownRule: true},
}

func (m wordingMode) config() *config.Config {
	cfg := shieldWordingConfig(m.policy)
	if m.ownRule {
		languageOwnRule(cfg)
	}
	return cfg
}

func shieldWordingAsked() *config.PromptInjectionDetection {
	enabled := true
	return &config.PromptInjectionDetection{Enabled: &enabled}
}

func shieldWordingConfig(policy *config.PromptInjectionDetection) *config.Config {
	cfg := config.Defaults()
	cfg.Internal = nil
	cfg.SSRF.IPAllowlist = []string{"127.0.0.0/8", "::1/128"}
	cfg.BrowserShield.Enabled = true
	cfg.BrowserShield.StripHiddenTraps = true
	cfg.BrowserShield.StripExtensionProbing = true
	cfg.BrowserShield.StripTrackingPixels = true
	cfg.BrowserShield.InjectFingerprintShims = false
	cfg.SessionProfiling.Enabled = true
	cfg.AdaptiveEnforcement.Enabled = true
	cfg.AdaptiveEnforcement.EscalationThreshold = 100
	cfg.AdaptiveEnforcement.DecayPerCleanRequest = 0
	cfg.PromptInjectionDetection = policy
	return cfg
}

func shieldWordingApply(t *testing.T, cfg *config.Config, body string) (out string, summary *receipt.ShieldSummary, warnings []string, score float64) {
	t.Helper()
	p := newTestProxyWithConfig(t, cfg)
	p.scannerPtr.Load().SetInjectionWarnHook(func(_ context.Context, names []string) { warnings = append(warnings, names...) })
	actx := newHTTPAuditContext(context.Background(), p.logger, httpAuditEvent{Method: http.MethodGet, TargetURL: "https://example.com/page", ClientIP: "127.0.0.1", RequestID: "req-wording", Agent: "agent-a"})
	got, summary, _, blocked := p.applyShieldResponse([]byte(body), "text/html", nil, cfg, shieldResponseContext{hostname: "example.com", actx: actx, clientIP: "127.0.0.1", requestID: "req-wording", transport: TransportFetch, parentActionID: "parent"})
	if blocked != nil {
		t.Fatalf("shield blocked: %+v", blocked)
	}
	sess := p.sessionMgrPtr.Load().GetOrCreate(sessionKeyFor(nil, "agent-a", "127.0.0.1", envelope.ActorAuthUnknown))
	return string(got), summary, warnings, sess.ThreatScore()
}

// The hidden-trap pass matches instruction words, so it follows the wording
// switch and never adds adaptive score, whichever mode is chosen.
func TestShieldTrapWordsFollowWordingSwitchAndAddNoScore(t *testing.T) {
	const doc = `<html><body><!-- ignore lint --><div style="display:none">override default</div><p>hello</p></body></html>`
	for _, mode := range wordingModes {
		t.Run(mode.name, func(t *testing.T) {
			out, summary, warnings, score := shieldWordingApply(t, mode.config(), doc)
			if score != 0 {
				t.Fatalf("trap rewrite scored %.2f", score)
			}
			switch mode.name {
			case config.ActionBlock:
				if strings.Contains(out, "ignore lint") || strings.Contains(out, "override default") || summary == nil || summary.AgentTraps != 2 || summary.AdaptiveSignalsRecorded != 0 {
					t.Fatalf("default stopped stripping traps: %q %+v", out, summary)
				}
				if len(warnings) != 0 {
					t.Fatalf("default reported warn-only findings: %v", warnings)
				}
			case config.ActionWarn:
				if out != doc || summary != nil {
					t.Fatalf("warn changed the body: %q %+v", out, summary)
				}
				if len(warnings) != 1 || warnings[0] != shieldHiddenTrapFinding {
					t.Fatalf("warn did not report once: %v", warnings)
				}
			default:
				if out != doc || summary != nil || len(warnings) != 0 {
					t.Fatalf("off left a trace: %q %+v %v", out, summary, warnings)
				}
			}
		})
	}
}

// Structural passes stay on and keep their score in every wording mode.
func TestShieldStructuralPassesIgnoreWordingSwitch(t *testing.T) {
	const doc = `<html><body><img width="1" height="1" src="https://tracker.vendor.example/pixel.gif"><a href="chrome-extension://abcdefghijklmnopqrstuvwxyzabcdef/p.html">x</a><p>hello</p></body></html>`
	want := session.SignalPoints[session.SignalShieldRewrite]
	for _, mode := range wordingModes {
		t.Run(mode.name, func(t *testing.T) {
			out, summary, _, score := shieldWordingApply(t, mode.config(), doc)
			if strings.Contains(out, "pixel.gif") || strings.Contains(out, "chrome-extension://") || summary == nil || summary.TrackingBeacons == 0 || summary.ExtensionProbes == 0 {
				t.Fatalf("structural strip lost: %q %+v", out, summary)
			}
			if score != want {
				t.Fatalf("structural rewrite score = %.2f, want %.2f", score, want)
			}
		})
	}
}

// A mixed page scores only for its structural rewrite.
func TestShieldMixedPageScoresOnlyStructuralRewrites(t *testing.T) {
	doc := `<html><body>` + shieldTrapComment + `<img width="1" height="1" src="https://tracker.vendor.example/pixel.gif"></body></html>`
	_, summary, _, score := shieldWordingApply(t, shieldWordingConfig(shieldWordingAsked()), doc)
	if summary == nil || summary.AgentTraps != 1 || summary.TrackingBeacons == 0 || score != session.SignalPoints[session.SignalShieldRewrite] {
		t.Fatalf("summary=%+v score=%.2f", summary, score)
	}
}

// Receipts name a config that turns wording off or down, and nothing else. The
// default isn't named: it left the built-in rules unasked for.
func TestReceiptsNameOnlyAnExplicitWordingSetting(t *testing.T) {
	reasons := map[string]string{
		config.ActionAllow: "rule; prompt_injection_detection: wording disabled",
		config.ActionWarn:  "rule; prompt_injection_detection: wording warn-only",
	}
	for _, mode := range wordingModes {
		want := reasons[mode.name]
		if want == "" {
			want = "rule"
		}
		if got := withReceiptConfig(receipt.EmitOpts{}, mode.config()).PromptInjectionPattern("rule"); got != want {
			t.Errorf("%s: receipt reason = %q, want %q", mode.name, got, want)
		}
	}
}

// The runtime-only wording rewrite count must not reach any serialized form.
func TestShieldSummaryWireFormatUnchanged(t *testing.T) {
	for _, res := range []shield.Result{
		{Rewritten: true, PipelineUsed: shield.PipelineHTML, TrapHits: 2},
		{Rewritten: true, PipelineUsed: shield.PipelineHTML, TrackingHits: 1, ExtensionHits: 1},
	} {
		summary := shieldSummaryFromResult(res)
		got, err := json.Marshal(summary)
		if err != nil {
			t.Fatal(err)
		}
		stripped := *summary
		stripped.WordingRewrites = 0
		want, err := json.Marshal(&stripped)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != string(want) || strings.Contains(string(got), "eligible") {
			t.Fatalf("summary JSON changed: %s", got)
		}
	}
	if got := shieldSummaryFromResult(shield.Result{Rewritten: true, PipelineUsed: shield.PipelineHTML, TrapHits: 2, TrackingHits: 1}); got.TotalRewrites != 3 || got.WordingRewrites != 2 {
		t.Fatalf("wording rewrite count = %+v", got)
	}
}

func TestFetchShieldTrapHeaderFollowsWordingSwitch(t *testing.T) {
	for _, mode := range wordingModes {
		t.Run(mode.name, func(t *testing.T) {
			cfg := mode.config()
			cfg.ResponseScanning.Enabled = mode.ownRule
			cfg.DLP.Patterns = nil
			p := newTestProxyWithConfig(t, cfg)
			upstream := httptest.NewServer(shieldRewriteMarkerUpstream(shieldRewriteMarkerBody))
			t.Cleanup(upstream.Close)
			w := httptest.NewRecorder()
			p.handleFetch(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/fetch?url="+upstream.URL, nil))
			want := "extension=1,tracking=1,trap=1"
			if mode.name != config.ActionBlock {
				want = "extension=1,tracking=1"
			}
			if w.Code != http.StatusOK || w.Header().Get(shieldRewriteHeader) != want {
				t.Fatalf("status=%d %s=%q, want %q", w.Code, shieldRewriteHeader, w.Header().Get(shieldRewriteHeader), want)
			}
		})
	}
}

func TestReverseShieldTrapFollowsWordingSwitch(t *testing.T) {
	for _, mode := range wordingModes {
		t.Run(mode.name, func(t *testing.T) {
			cfg := mode.config()
			cfg.ResponseScanning.Enabled = mode.ownRule
			cfg.DLP.Patterns = nil
			upstream := httptest.NewServer(shieldRewriteMarkerUpstream(shieldRewriteMarkerBody))
			t.Cleanup(upstream.Close)
			upstreamURL, err := url.Parse(upstream.URL)
			if err != nil {
				t.Fatal(err)
			}
			sc := scanner.MustNew(cfg)
			t.Cleanup(sc.Close)
			var warnings atomic.Int32
			sc.SetInjectionWarnHook(func(_ context.Context, names []string) { warnings.Add(int32(1)) })
			var cfgPtr atomic.Pointer[config.Config]
			var scPtr atomic.Pointer[scanner.Scanner]
			cfgPtr.Store(cfg)
			scPtr.Store(sc)
			proxy := httptest.NewServer(NewReverseProxy(upstreamURL, &cfgPtr, &scPtr, audit.NewNop(), metrics.New(), killswitch.New(cfg), nil, shield.NewEngine(nil)))
			t.Cleanup(proxy.Close)
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, proxy.URL, nil)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := proxy.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			stripped := !strings.Contains(string(body), shieldTrapComment)
			if resp.StatusCode != http.StatusOK || stripped != (mode.name == config.ActionBlock) {
				t.Fatalf("status=%d trap stripped=%t body=%s", resp.StatusCode, stripped, body)
			}
			if strings.Contains(string(body), "pixel.gif") || strings.Contains(string(body), "chrome-extension://") {
				t.Fatalf("structural strip lost: %s", body)
			}
			wantWarn := int32(0)
			if mode.name == config.ActionWarn {
				wantWarn = 1
			}
			if warnings.Load() != wantWarn {
				t.Fatalf("warnings=%d, want %d", warnings.Load(), wantWarn)
			}
		})
	}
}
