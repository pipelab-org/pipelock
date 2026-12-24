// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/capture"

	"github.com/luckyPipewrench/pipelock/internal/audit"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/config/configtest"
	"github.com/luckyPipewrench/pipelock/internal/contract/proxydecision"
	"github.com/luckyPipewrench/pipelock/internal/metrics"
	"github.com/luckyPipewrench/pipelock/internal/receipt"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

func TestCredentialAudienceHosts_BodyAndHeaderCarriers(t *testing.T) {
	cfg := config.Defaults()
	cfg.Internal = nil
	sc := scanner.MustNew(cfg)
	defer sc.Close()

	for _, tc := range credentialAudienceCarrierCases() {
		t.Run(tc.name, func(t *testing.T) {
			body := `{"credential":"` + tc.credential + `"}`
			var bodyAllows []scanner.CredentialAudienceAllow
			_, bodyResult := scanRequestBody(context.Background(), BodyScanRequest{
				Body:            strings.NewReader(body),
				ContentType:     "application/json",
				MaxBytes:        cfg.RequestBodyScanning.MaxBodyBytes,
				Scanner:         sc,
				Target:          tc.target,
				AudienceSurface: "body",
				OnCredentialAudienceAllows: func(allow []scanner.CredentialAudienceAllow) error {
					bodyAllows = append(bodyAllows, allow...)
					return nil
				},
			})
			if bodyResult.Clean || len(bodyAllows) != 0 {
				t.Fatalf("body audience result=%+v allows=%+v", bodyResult, bodyAllows)
			}

			headers := http.Header{"Authorization": []string{"Bearer " + tc.credential}}
			if tc.pattern == "Anthropic API Key" {
				headers = http.Header{"X-Api-Key": []string{tc.credential}}
			}
			if tc.pattern == "Discord Bot Token" {
				headers.Set("Authorization", "Bot "+tc.credential)
			}
			var headerAllows []scanner.CredentialAudienceAllow
			headerResult := scanRequestHeadersForTargetWithAudience(context.Background(), headers, cfg, sc, tc.target, nil, func(allow []scanner.CredentialAudienceAllow) error {
				headerAllows = append(headerAllows, allow...)
				return nil
			})
			if headerResult != nil && !headerResult.Clean {
				t.Fatalf("header audience result=%+v", headerResult)
			}
			if len(headerAllows) != 1 || headerAllows[0].PatternName != tc.pattern {
				t.Fatalf("header audience allows=%+v", headerAllows)
			}

			_, blockedBody := scanRequestBody(context.Background(), BodyScanRequest{
				Body: strings.NewReader(body), ContentType: "application/json", MaxBytes: cfg.RequestBodyScanning.MaxBodyBytes,
				Scanner: sc, Target: "https://api.vendor.example/v1",
			})
			if blockedBody.Clean {
				t.Fatal("non-audience body allowed")
			}
			blockedHeader := scanRequestHeadersForTarget(context.Background(), headers, cfg, sc, "https://api.vendor.example/v1")
			if blockedHeader == nil || blockedHeader.Clean {
				t.Fatal("non-audience header allowed")
			}
		})
	}
}

func TestCredentialAudienceHosts_WebSocketFrameAndFragmentedDirectText(t *testing.T) {
	cfg := config.Defaults()
	cfg.Internal = nil
	sc := scanner.MustNew(cfg)
	defer sc.Close()

	for _, tc := range credentialAudienceCarrierCases() {
		t.Run(tc.name, func(t *testing.T) {
			audienceTarget := strings.Replace(tc.target, "https://", "wss://", 1)

			bodyRelay := newCredentialAudienceWebSocketRelay(sc, cfg, audienceTarget)
			_, bodyResult := bodyRelay.scanClientMessageBody(context.Background(), []byte(`{"credential":"`+tc.credential+`"}`))
			if bodyResult.Clean {
				t.Fatalf("WebSocket body path allowed a header-only credential: %+v", bodyResult)
			}

			directRelay := newCredentialAudienceWebSocketRelay(sc, cfg, audienceTarget)
			if !directRelay.scanClientText(context.Background(), audit.NewNop(), []byte(tc.credential)) {
				t.Fatal("WebSocket direct text path allowed a header-only credential")
			}

			fragmentRelay := newCredentialAudienceWebSocketRelay(sc, cfg, audienceTarget)
			// The complete match arrives across two frame-like pieces. This exercises
			// the direct fragmented-text path, which has no independent authority.
			if !fragmentRelay.scanClientCrossMessageText(context.Background(), audit.NewNop(), []byte(tc.credential[:10]), []byte(tc.credential[10:])) {
				t.Fatal("WebSocket fragmented direct text path allowed a header-only credential")
			}

			blockedRelay := newCredentialAudienceWebSocketRelay(sc, cfg, "wss://api.vendor.example/v1")
			_, blockedBody := blockedRelay.scanClientMessageBody(context.Background(), []byte(`{"credential":"`+tc.credential+`"}`))
			if blockedBody.Clean {
				t.Fatal("WebSocket body path allowed non-audience credential")
			}
			if !blockedRelay.scanClientText(context.Background(), audit.NewNop(), []byte(tc.credential)) {
				t.Fatal("WebSocket direct text path allowed non-audience credential")
			}
			if !blockedRelay.scanClientCrossMessageText(context.Background(), audit.NewNop(), []byte(tc.credential[:10]), []byte(tc.credential[10:])) {
				t.Fatal("WebSocket fragmented direct text path allowed non-audience credential")
			}
		})
	}
}

func TestJoinHeaderValuesInOriginalOrder(t *testing.T) {
	values := []joinedHeaderValue{
		{original: "Bearer ya29." + strings.Repeat("a", 24), scrubbed: "Bearer [authorized-credential]"},
		{original: "Bearer a", scrubbed: "Bearer a"},
	}
	original, scrubbed := joinHeaderValuesInOriginalOrder(values)
	if original != "Bearer a\nBearer ya29."+strings.Repeat("a", 24) || scrubbed != "Bearer a\nBearer [authorized-credential]" {
		t.Fatalf("joined headers lost original order: original=%q scrubbed=%q", original, scrubbed)
	}
}

func TestGoogleOAuthAudience_AuthorizationOnly(t *testing.T) {
	cfg := config.Defaults()
	cfg.Internal = nil
	cfg.RequestBodyScanning.ScanHeaders = true
	cfg.RequestBodyScanning.HeaderMode = config.HeaderModeAll
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)
	token := "ya29." + strings.Repeat("a", 24)
	target := "https://gmail.googleapis.com/gmail/v1/users/me/profile"

	for _, tc := range []struct {
		name   string
		header string
		value  string
		clean  bool
	}{
		{name: "Authorization", header: "Authorization", clean: true},
		{name: "other header", header: "X-Api-Key"},
		{name: "non-Bearer Authorization", header: "Authorization", value: "Token " + token},
	} {
		t.Run(tc.name, func(t *testing.T) {
			value := tc.value
			if value == "" {
				value = "Bearer " + token
			}
			headers := http.Header{tc.header: []string{value}}
			var allows []scanner.CredentialAudienceAllow
			result := scanRequestHeadersForTargetWithAudience(t.Context(), headers, cfg, sc, target, nil, func(allow []scanner.CredentialAudienceAllow) error { allows = append(allows, allow...); return nil })
			clean := result == nil || result.Clean
			if clean != tc.clean || (len(allows) == 1) != tc.clean {
				t.Fatalf("header %q clean=%t allows=%#v result=%#v", tc.header, clean, allows, result)
			}
		})
	}
	mixedHeaders := http.Header{"Authorization": []string{"Bearer " + token + " AKIA" + strings.Repeat("A", 16)}}
	mixedResult := scanRequestHeadersForTarget(t.Context(), mixedHeaders, cfg, sc, target)
	if mixedResult == nil || mixedResult.Clean {
		t.Fatal("unrelated secret in Authorization header was hidden by Google allowance")
	}
	// The allowed token's greedy match must not swallow the first half of a
	// secret whose second half is in another header. The continuation sorts
	// after "Bearer" so the joined copy places the halves together.
	splitHeaders := http.Header{
		"Authorization": []string{"Bearer " + token + "AKIA" + strings.Repeat("A", 8)},
		"X-Split":       []string{"C" + strings.Repeat("A", 7)},
	}
	splitResult := scanRequestHeadersForTarget(t.Context(), splitHeaders, cfg, sc, target)
	if splitResult == nil || splitResult.Clean {
		t.Fatal("secret split across Authorization and another header was hidden")
	}
	sawAWS := false
	for _, match := range splitResult.DLPMatches {
		switch match.PatternName {
		case "AWS Access ID":
			sawAWS = true
		case "Google OAuth Token":
			t.Fatalf("allowed Google token reblocked by joined scan: %#v", splitResult.DLPMatches)
		}
	}
	if !sawAWS {
		t.Fatalf("split AWS key not reported: %#v", splitResult.DLPMatches)
	}
	// Header names remain scanned in all mode even when a Google token in a
	// separate Authorization value is allowed for this destination.
	secretName := "X-AKIA" + strings.Repeat("A", 16)
	nameResult := scanRequestHeadersForTarget(t.Context(), http.Header{
		"Authorization": []string{"Bearer " + token},
		secretName:      []string{"ordinary"},
	}, cfg, sc, target)
	if nameResult == nil || nameResult.Clean {
		t.Fatal("secret in header name was hidden by Google allowance")
	}
	sawAWS = false
	for _, match := range nameResult.DLPMatches {
		if match.PatternName == "AWS Access ID" {
			sawAWS = true
		}
	}
	if !sawAWS {
		t.Fatalf("header-name AWS key not reported: %#v", nameResult.DLPMatches)
	}
	splitGoogle := scanRequestHeadersForTarget(t.Context(), http.Header{
		"Authorization": []string{"Bearer " + token},
		"X-First":       []string{"ya29."},
		"X-Second":      []string{strings.Repeat("z", 24)},
	}, cfg, sc, target)
	if splitGoogle == nil || splitGoogle.Clean {
		t.Fatal("Google token split across non-Authorization headers was allowed")
	}
	sawGoogle := false
	for _, match := range splitGoogle.DLPMatches {
		if match.PatternName == "Google OAuth Token" {
			sawGoogle = true
		}
	}
	if !sawGoogle {
		t.Fatalf("split Google token not reported: %#v", splitGoogle.DLPMatches)
	}

	_, body := scanRequestBody(t.Context(), BodyScanRequest{
		Body: strings.NewReader(`{"credential":"` + token + `"}`), ContentType: "application/json", MaxBytes: cfg.RequestBodyScanning.MaxBodyBytes,
		Scanner: sc, Target: target,
	})
	if body.Clean {
		t.Fatal("Google OAuth token in request body allowed")
	}
	relay := newCredentialAudienceWebSocketRelay(sc, cfg, "wss://gmail.googleapis.com/gmail/v1/users/me/profile")
	if !relay.scanClientText(t.Context(), audit.NewNop(), []byte(token)) {
		t.Fatal("Google OAuth token in WebSocket text allowed")
	}
	wsTarget := "wss://gmail.googleapis.com/gmail/v1/users/me/profile"
	for _, tc := range []struct {
		name   string
		header string
		value  string
		block  bool
	}{
		{name: "Bearer Authorization", header: "Authorization", value: "Bearer " + token},
		{name: "other header", header: "X-Api-Key", value: "Bearer " + token, block: true},
		{name: "non-Bearer Authorization", header: "Authorization", value: "Token " + token, block: true},
	} {
		t.Run("WebSocket "+tc.name, func(t *testing.T) {
			p := &Proxy{metrics: metrics.New(), logger: audit.NewNop()}
			blocked, _, _, _, _, _ := p.dlpScanWSHeaders(t.Context(), http.Header{tc.header: []string{tc.value}}, sc, cfg, wsTarget, audit.LogContext{})
			if blocked != tc.block {
				t.Fatalf("WebSocket header %q blocked=%t want %t", tc.header, blocked, tc.block)
			}
		})
	}
}

func newCredentialAudienceWebSocketRelay(sc *scanner.Scanner, cfg *config.Config, target string) *wsRelay {
	return &wsRelay{
		scanner:      sc,
		proxy:        &Proxy{logger: audit.NewNop(), metrics: metrics.New()},
		cfg:          cfg,
		targetURL:    target,
		hostname:     strings.TrimSuffix(strings.TrimPrefix(strings.TrimPrefix(target, "wss://"), "ws://"), "/v1"),
		path:         "/v1",
		maxMsg:       1 << 20,
		clientConn:   discardConn{},
		upstreamConn: discardConn{},
	}
}

func TestCredentialAudienceHosts_CorePatternWithoutAudienceStillBlocks(t *testing.T) {
	cfg := config.Defaults()
	cfg.Internal = nil
	sc := scanner.MustNew(cfg)
	defer sc.Close()
	core := "AKIA" + "IOSFODNN7EXAMPLE"
	_, result := scanRequestBody(context.Background(), BodyScanRequest{
		Body: strings.NewReader(`{"credential":"` + core + `"}`), ContentType: "application/json", MaxBytes: cfg.RequestBodyScanning.MaxBodyBytes,
		Scanner: sc, Target: "https://api.openai.com/v1",
	})
	if result.Clean {
		t.Fatal("core credential was allowed at an audience host")
	}
}

// Runtime body knobs DO apply to credential-audience patterns, because config
// validation ACCEPTS them with a warning naming the audience they widen. A knob
// the config accepts and the runtime ignores is worse than either choice alone:
// the operator is told the control took effect while traffic keeps blocking.
// The immutable CORE floor is what these knobs still cannot touch.
func TestCredentialAudienceHosts_RuntimeBodyKnobsApplyWhenConfigured(t *testing.T) {
	cfg := config.Defaults()
	cfg.Internal = nil
	// Only the WARN knob here. Setting DisablePatterns as well would remove the
	// match before PatternActions could act on it, so the two together prove
	// only that something suppressed the block, not which control did it.
	// Disablement gets its own case below.
	cfg.RequestBodyScanning.PatternActions = map[string]string{"OpenAI API Key": config.ActionWarn}
	sc := scanner.MustNew(cfg)
	defer sc.Close()

	key := "sk-" + "proj-" + strings.Repeat("a", 24)
	_, result := scanRequestBody(context.Background(), BodyScanRequest{
		Body:            strings.NewReader(`{"credential":"` + key + `"}`),
		ContentType:     "application/json",
		MaxBytes:        cfg.RequestBodyScanning.MaxBodyBytes,
		Scanner:         sc,
		Target:          "https://api.vendor.example/v1",
		Action:          config.ActionBlock,
		DisablePatterns: cfg.RequestBodyScanning.DisablePatterns,
		PatternActions:  cfg.RequestBodyScanning.PatternActions,
	})
	if result.Action == config.ActionBlock {
		t.Fatalf("an accepted runtime knob was ignored and still blocked: %+v", result)
	}

	// CONTROL: with no knobs configured the same out-of-audience credential
	// blocks. Without this the assertion above would pass even if the pattern
	// had simply stopped matching.
	plain := config.Defaults()
	plain.Internal = nil
	psc := scanner.MustNew(plain)
	defer psc.Close()
	_, control := scanRequestBody(context.Background(), BodyScanRequest{
		Body:        strings.NewReader(`{"credential":"` + key + `"}`),
		ContentType: "application/json",
		MaxBytes:    plain.RequestBodyScanning.MaxBodyBytes,
		Scanner:     psc,
		Target:      "https://api.vendor.example/v1",
		Action:      config.ActionBlock,
	})
	if control.Clean || control.Action != config.ActionBlock {
		t.Fatalf("control failed: an out-of-audience credential must block by default: %+v", control)
	}

	// The disable knob, on its own, removes the match entirely. Proven
	// separately so a regression in either control is independently visible.
	disabled := config.Defaults()
	disabled.Internal = nil
	disabled.RequestBodyScanning.DisablePatterns = []string{"OpenAI API Key"}
	dsc := scanner.MustNew(disabled)
	defer dsc.Close()
	_, disabledResult := scanRequestBody(context.Background(), BodyScanRequest{
		Body:            strings.NewReader(`{"credential":"` + key + `"}`),
		ContentType:     "application/json",
		MaxBytes:        disabled.RequestBodyScanning.MaxBodyBytes,
		Scanner:         dsc,
		Target:          "https://api.vendor.example/v1",
		Action:          config.ActionBlock,
		DisablePatterns: disabled.RequestBodyScanning.DisablePatterns,
	})
	if disabledResult.Action == config.ActionBlock {
		t.Fatalf("disable_patterns was ignored and still blocked: %+v", disabledResult)
	}
}

func TestCredentialAudienceReceiptExtensionFallbackKeepsSignedReceipt(t *testing.T) {
	cfg := configtest.Defaults()
	cfg.Internal = nil
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)
	rph := newReceiptProxyHelper(t)
	p, err := New(cfg, audit.NewNop(), sc, metrics.New(), WithReceiptEmitter(rph.emitter))
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}

	_ = p.emitCredentialAudienceReceipt(nil, receipt.EmitOpts{
		ActionID:  receipt.NewActionID(),
		Verdict:   config.ActionAllow,
		Layer:     credentialAudienceReceiptExtensionKey,
		Pattern:   "OpenAI API Key",
		Transport: TransportFetch,
		Method:    http.MethodPost,
		Target:    "https://api.openai.com/v1/responses",
		RequestID: "credential-audience-extension-fallback",
		Extension: json.RawMessage("null"),
	})

	got := rph.requireReceipt(t, credentialAudienceReceiptExtensionKey)
	if len(got.Ext) != 0 {
		t.Fatalf("fallback receipt kept malformed extension: %s", got.Ext)
	}
	if got.ActionRecord.Pattern != "OpenAI API Key" || got.ActionRecord.Verdict != config.ActionAllow {
		t.Fatalf("fallback receipt lost signed audience record: %+v", got.ActionRecord)
	}
}

type credentialAudienceCarrierCase struct {
	name       string
	pattern    string
	credential string
	target     string
}

func credentialAudienceCarrierCases() []credentialAudienceCarrierCase {
	return []credentialAudienceCarrierCase{
		{name: "OpenAI", pattern: "OpenAI API Key", credential: "sk-" + "proj-" + strings.Repeat("a", 24), target: "https://api.openai.com/v1/responses"},
		{name: "Anthropic", pattern: "Anthropic API Key", credential: "sk-" + "ant-" + strings.Repeat("a", 24), target: "https://api.anthropic.com/v1/messages"},
		{name: "Discord", pattern: "Discord Bot Token", credential: "M" + strings.Repeat("a", 23) + "." + strings.Repeat("b", 6) + "." + strings.Repeat("c", 27), target: "https://discord.com/api/v10"},
		{name: "Slack bot", pattern: "Slack Token", credential: fakeSlackBotToken(), target: "https://slack.com:443/api/auth.test"},
		{name: "Slack app", pattern: "Slack App Token", credential: "xapp-1-" + strings.Repeat("a", 11) + "-" + strings.Repeat("2", 14) + "-" + strings.Repeat("b", 64), target: "https://slack.com:443/api/apps.connections.open"},
	}
}

func fakeSlackBotToken() string {
	return strings.Join([]string{"xoxb", "123456789012", "123456789012", strings.Repeat("a", 24)}, "-")
}

// An allow at the declared audience must reach the receipt channel with its
// advisory extension intact. The signed record stays a plain allow; the
// extension carries the audience detail without becoming a signed
// authorization claim.
func TestRecordCredentialAudienceAllow_EmitsReceiptWithExtension(t *testing.T) {
	cfg := configtest.Defaults()
	cfg.Internal = nil
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)
	rph := newReceiptProxyHelper(t)
	p, err := New(cfg, audit.NewNop(), sc, metrics.New(), WithReceiptEmitter(rph.emitter))
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}

	allow := scanner.CredentialAudienceAllow{
		PatternName: "OpenAI API Key",
		Surface:     "header",
		Destination: "api.openai.com",
	}
	if err := p.recordCredentialAudienceAllow(cfg, audit.LogContext{}, allow, TransportFetch, http.MethodPost,
		"https://api.openai.com/v1/responses", "credential-audience-allow", "agent-1"); err != nil {
		t.Fatalf("recordCredentialAudienceAllow: %v", err)
	}

	got := rph.requireReceipt(t, credentialAudienceReceiptExtensionKey)
	if got.ActionRecord.Verdict != config.ActionAllow {
		t.Fatalf("verdict = %q, want allow", got.ActionRecord.Verdict)
	}
	if got.ActionRecord.Pattern != "OpenAI API Key" {
		t.Fatalf("pattern = %q", got.ActionRecord.Pattern)
	}
	if len(got.Ext) == 0 {
		t.Fatal("advisory audience extension was dropped on the happy path")
	}
	if !strings.Contains(string(got.Ext), "api.openai.com") {
		t.Fatalf("extension does not name the destination: %s", got.Ext)
	}
}

// Repeated allows for the same pattern, surface and destination collapse to one
// record. Without this a single request carrying the credential in several
// places would emit a receipt per occurrence.
func TestRecordCredentialAudienceAllows_DeduplicatesBeforeEmitting(t *testing.T) {
	cfg := config.Defaults()
	cfg.Internal = nil
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)
	rph := newReceiptProxyHelper(t)
	p, err := New(cfg, audit.NewNop(), sc, metrics.New(), WithReceiptEmitter(rph.emitter))
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}

	allow := scanner.CredentialAudienceAllow{
		PatternName: "OpenAI API Key",
		Surface:     "header",
		Destination: "api.openai.com",
	}
	other := scanner.CredentialAudienceAllow{
		PatternName: "Anthropic API Key",
		Surface:     "body",
		Destination: "api.anthropic.com",
	}
	if err := p.recordCredentialAudienceAllows(cfg, audit.LogContext{},
		[]scanner.CredentialAudienceAllow{allow, allow, other, allow},
		TransportFetch, http.MethodPost, "https://api.openai.com/v1/responses", "dedup", "agent-1"); err != nil {
		t.Fatalf("recordCredentialAudienceAllows: %v", err)
	}

	var audience int
	for _, r := range rph.findReceipts(t) {
		if r.ActionRecord.Layer == credentialAudienceReceiptExtensionKey {
			audience++
		}
	}
	if audience != 2 {
		t.Fatalf("emitted %d audience receipts, want 2 (one per distinct allow)", audience)
	}
}

// A proxy with no receipt emitter configured must record the allow and return,
// not panic. Receipts are optional; the audit and metric paths are not.
func TestRecordCredentialAudienceAllow_NoReceiptEmitterIsSafe(t *testing.T) {
	cfg := config.Defaults()
	cfg.Internal = nil
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)
	p, err := New(cfg, audit.NewNop(), sc, metrics.New())
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}
	// require_receipts is off in Defaults(): best-effort, so no error.
	if err := p.recordCredentialAudienceAllow(cfg, audit.LogContext{}, scanner.CredentialAudienceAllow{
		PatternName: "OpenAI API Key",
		Surface:     "header",
		Destination: "api.openai.com",
	}, TransportFetch, http.MethodPost, "https://api.openai.com/v1/responses", "no-emitter", "agent-1"); err != nil {
		t.Fatalf("recordCredentialAudienceAllow with require_receipts off = %v, want nil", err)
	}
	// The direct emit path reports the missing emitter.
	if err := p.emitCredentialAudienceReceipt(nil, receipt.EmitOpts{}); !errors.Is(err, errCredentialAudienceReceiptEmitterUnavailable) {
		t.Fatalf("emitCredentialAudienceReceipt err = %v, want errCredentialAudienceReceiptEmitterUnavailable", err)
	}
}

// A nil receiver is reachable through the reverse-proxy handler path and must
// not panic.
func TestRecordCredentialAudienceAllow_NilReceiversAreInert(t *testing.T) {
	var p *Proxy
	required := config.Defaults()
	required.FlightRecorder.RequireReceipts = true
	if err := p.recordCredentialAudienceAllow(required, audit.LogContext{}, scanner.CredentialAudienceAllow{}, TransportFetch, http.MethodGet, "", "", ""); err != nil {
		t.Fatalf("nil Proxy recorder = %v, want nil", err)
	}
	if err := p.emitCredentialAudienceReceipt(nil, receipt.EmitOpts{}); !errors.Is(err, errCredentialAudienceReceiptEmitterUnavailable) {
		t.Fatalf("nil Proxy emit err = %v, want errCredentialAudienceReceiptEmitterUnavailable", err)
	}
	var rp *ReverseProxyHandler
	if err := rp.recordCredentialAudienceAllow(required, audit.LogContext{}, scanner.CredentialAudienceAllow{}, http.MethodGet, "", "", ""); err != nil {
		t.Fatalf("nil ReverseProxyHandler recorder = %v, want nil", err)
	}
}

// The reverse proxy is a separate carrier of the same audience allow and has
// its own receipt path, so it needs its own coverage: a defect here would be
// invisible to every forward-proxy test.
func TestReverseProxy_RecordCredentialAudienceAllow_EmitsReceipt(t *testing.T) {
	rph := newReceiptProxyHelper(t)
	var emitterPtr atomic.Pointer[receipt.Emitter]
	emitterPtr.Store(rph.emitter)

	rp := &ReverseProxyHandler{
		logger:            audit.NewNop(),
		metrics:           metrics.New(),
		receiptEmitterPtr: &emitterPtr,
	}

	allow := scanner.CredentialAudienceAllow{
		PatternName: "Anthropic API Key",
		Surface:     "header",
		Destination: "api.anthropic.com",
	}
	if err := rp.recordCredentialAudienceAllow(config.Defaults(), audit.LogContext{}, allow, http.MethodPost,
		"https://api.anthropic.com/v1/messages", "reverse-audience-allow", "agent-1"); err != nil {
		t.Fatalf("recordCredentialAudienceAllow: %v", err)
	}

	got := rph.requireReceipt(t, credentialAudienceReceiptExtensionKey)
	if got.ActionRecord.Verdict != config.ActionAllow {
		t.Fatalf("verdict = %q, want allow", got.ActionRecord.Verdict)
	}
	if got.ActionRecord.Transport != "reverse" {
		t.Fatalf("transport = %q, want reverse", got.ActionRecord.Transport)
	}
	if !strings.Contains(string(got.Ext), "api.anthropic.com") {
		t.Fatalf("extension does not name the destination: %s", got.Ext)
	}
}

// The reverse handler's dedup wrapper shares the audience path but not the
// forward proxy's, so it is exercised separately.
func TestReverseProxy_RecordCredentialAudienceAllows_Deduplicates(t *testing.T) {
	rph := newReceiptProxyHelper(t)
	var emitterPtr atomic.Pointer[receipt.Emitter]
	emitterPtr.Store(rph.emitter)
	rp := &ReverseProxyHandler{
		logger:            audit.NewNop(),
		metrics:           metrics.New(),
		receiptEmitterPtr: &emitterPtr,
	}

	allow := scanner.CredentialAudienceAllow{
		PatternName: "Anthropic API Key",
		Surface:     "header",
		Destination: "api.anthropic.com",
	}
	if err := rp.recordCredentialAudienceAllows(config.Defaults(), audit.LogContext{},
		[]scanner.CredentialAudienceAllow{allow, allow, allow},
		http.MethodPost, "https://api.anthropic.com/v1/messages", "reverse-dedup", "agent-1"); err != nil {
		t.Fatalf("recordCredentialAudienceAllows: %v", err)
	}

	var audience int
	for _, r := range rph.findReceipts(t) {
		if r.ActionRecord.Layer == credentialAudienceReceiptExtensionKey {
			audience++
		}
	}
	if audience != 1 {
		t.Fatalf("emitted %d audience receipts, want 1", audience)
	}
}

// The fallback exists so a malformed ADVISORY extension never costs the SIGNED
// receipt: losing the whole record is a worse failure direction than dropping
// optional metadata. Each branch is asserted by what it emits, because a defect
// here is silent, and it is the audit record that would be missing.
func TestEmitCredentialAudienceReceiptWithFallback_Branches(t *testing.T) {
	base := receipt.EmitOpts{
		ActionID:  "fallback-branches",
		Verdict:   config.ActionAllow,
		Layer:     credentialAudienceReceiptExtensionKey,
		Extension: json.RawMessage(`{"k":"v"}`),
	}

	t.Run("v1 succeeds, v2 mirrors it, extension kept", func(t *testing.T) {
		var v1, v2 []receipt.EmitOpts
		var failures, dropped int
		_ = emitCredentialAudienceReceiptWithFallback(base,
			func(o receipt.EmitOpts) error { v1 = append(v1, o); return nil },
			func(o receipt.EmitOpts) error { v2 = append(v2, o); return nil },
			func(receipt.EmitOpts, error) { failures++ },
			func(receipt.EmitOpts) { dropped++ },
		)
		if len(v1) != 1 || len(v2) != 1 {
			t.Fatalf("v1=%d v2=%d, want 1 and 1", len(v1), len(v2))
		}
		if len(v1[0].Extension) == 0 {
			t.Fatal("happy path dropped the extension")
		}
		if failures != 0 || dropped != 0 {
			t.Fatalf("failures=%d dropped=%d, want 0 and 0", failures, dropped)
		}
	})

	t.Run("a non-merge error is reported and not retried", func(t *testing.T) {
		var v1, v2 []receipt.EmitOpts
		var failures, dropped int
		_ = emitCredentialAudienceReceiptWithFallback(base,
			func(o receipt.EmitOpts) error { v1 = append(v1, o); return errors.New("disk full") },
			func(o receipt.EmitOpts) error { v2 = append(v2, o); return nil },
			func(receipt.EmitOpts, error) { failures++ },
			func(receipt.EmitOpts) { dropped++ },
		)
		if len(v1) != 1 {
			t.Fatalf("retried a non-merge failure %d times", len(v1))
		}
		if failures != 1 || dropped != 0 || len(v2) != 0 {
			t.Fatalf("failures=%d dropped=%d v2=%d, want 1, 0, 0", failures, dropped, len(v2))
		}
	})

	t.Run("a merge error retries without the extension and keeps the receipt", func(t *testing.T) {
		var v1, v2 []receipt.EmitOpts
		var failures, dropped int
		_ = emitCredentialAudienceReceiptWithFallback(base,
			func(o receipt.EmitOpts) error {
				v1 = append(v1, o)
				if len(o.Extension) > 0 {
					return receipt.ErrExtensionMerge
				}
				return nil
			},
			func(o receipt.EmitOpts) error { v2 = append(v2, o); return nil },
			func(receipt.EmitOpts, error) { failures++ },
			func(receipt.EmitOpts) { dropped++ },
		)
		if len(v1) != 2 {
			t.Fatalf("v1 attempts = %d, want 2 (with extension, then without)", len(v1))
		}
		if len(v1[1].Extension) != 0 {
			t.Fatal("retry still carried the malformed extension")
		}
		if dropped != 1 || failures != 0 {
			t.Fatalf("dropped=%d failures=%d, want 1 and 0", dropped, failures)
		}
		if len(v2) != 1 || len(v2[0].Extension) != 0 {
			t.Fatalf("v2 did not mirror the extension-free fallback: %+v", v2)
		}
	})

	t.Run("a failed fallback is reported and emits nothing", func(t *testing.T) {
		var v2 []receipt.EmitOpts
		var failures, dropped int
		_ = emitCredentialAudienceReceiptWithFallback(base,
			func(o receipt.EmitOpts) error {
				if len(o.Extension) > 0 {
					return receipt.ErrExtensionMerge
				}
				return errors.New("disk full")
			},
			func(o receipt.EmitOpts) error { v2 = append(v2, o); return nil },
			func(receipt.EmitOpts, error) { failures++ },
			func(receipt.EmitOpts) { dropped++ },
		)
		if failures != 1 || dropped != 0 || len(v2) != 0 {
			t.Fatalf("failures=%d dropped=%d v2=%d, want 1, 0, 0", failures, dropped, len(v2))
		}
	})
}

// The reverse proxy's emit path has two branches the happy-path test does not
// reach: stamping the canonical policy hash from live config, and mirroring to
// the v2 emitter. A malformed advisory extension exercises the fallback, which
// must keep the signed record and log the drop.
func TestReverseProxy_EmitCredentialAudienceReceipt_HashAndV2Fallback(t *testing.T) {
	rph := newReceiptProxyHelper(t)
	var v1Ptr atomic.Pointer[receipt.Emitter]
	v1Ptr.Store(rph.emitter)

	signer := proxydecision.NewKeyedSigner(rph.priv)
	v2 := proxydecision.NewEmitter(proxydecision.EmitterConfig{
		Recorder:  rph.rec,
		Signer:    signer,
		Principal: "local",
		Actor:     "pipelock",
	})
	if v2 == nil {
		t.Fatal("v2 emitter construction returned nil")
	}
	var v2Ptr atomic.Pointer[proxydecision.Emitter]
	v2Ptr.Store(v2)

	cfg := configtest.Defaults()
	cfg.Internal = nil
	var cfgPtr atomic.Pointer[config.Config]
	cfgPtr.Store(cfg)

	rp := &ReverseProxyHandler{
		logger:            audit.NewNop(),
		metrics:           metrics.New(),
		cfgPtr:            &cfgPtr,
		receiptEmitterPtr: &v1Ptr,
		v2EmitterPtr:      &v2Ptr,
	}

	_ = rp.emitCredentialAudienceReceipt(nil, receipt.EmitOpts{
		ActionID:  receipt.NewActionID(),
		Verdict:   config.ActionAllow,
		Layer:     credentialAudienceReceiptExtensionKey,
		Pattern:   "Anthropic API Key",
		Transport: "reverse",
		Method:    http.MethodPost,
		Target:    "https://api.anthropic.com/v1/messages",
		RequestID: "reverse-hash-v2-fallback",
		Extension: json.RawMessage("null"),
	})

	got := rph.requireReceipt(t, credentialAudienceReceiptExtensionKey)
	if len(got.Ext) != 0 {
		t.Fatalf("fallback kept the malformed extension: %s", got.Ext)
	}
	if got.ActionRecord.Verdict != config.ActionAllow || got.ActionRecord.Pattern != "Anthropic API Key" {
		t.Fatalf("fallback lost the signed audience record: %+v", got.ActionRecord)
	}
}

// The emit path must stay inert rather than panic when its collaborators are
// absent. A receipt is optional; a crash in the proxy is not.
func TestReverseProxy_EmitCredentialAudienceReceipt_InertWithoutCollaborators(t *testing.T) {
	t.Run("no emitter pointer", func(t *testing.T) {
		rp := &ReverseProxyHandler{logger: audit.NewNop(), metrics: metrics.New()}
		if err := rp.emitCredentialAudienceReceipt(nil, receipt.EmitOpts{Layer: credentialAudienceReceiptExtensionKey}); !errors.Is(err, errCredentialAudienceReceiptEmitterUnavailable) {
			t.Fatalf("emit err = %v, want errCredentialAudienceReceiptEmitterUnavailable", err)
		}
	})
	t.Run("emitter pointer holding nil", func(t *testing.T) {
		var v1Ptr atomic.Pointer[receipt.Emitter]
		rp := &ReverseProxyHandler{
			logger:            audit.NewNop(),
			metrics:           metrics.New(),
			receiptEmitterPtr: &v1Ptr,
		}
		if err := rp.emitCredentialAudienceReceipt(nil, receipt.EmitOpts{Layer: credentialAudienceReceiptExtensionKey}); !errors.Is(err, errCredentialAudienceReceiptEmitterUnavailable) {
			t.Fatalf("emit err = %v, want errCredentialAudienceReceiptEmitterUnavailable", err)
		}
	})
}

// The drop notice is best-effort: with no logger there is nothing to write and
// the caller must not fail because of it.
func TestLogCredentialAudienceReceiptExtensionDropped_NilLoggerIsInert(t *testing.T) {
	logCredentialAudienceReceiptExtensionDropped(nil, receipt.EmitOpts{RequestID: "req-1"})
	logCredentialAudienceReceiptExtensionDropped(audit.NewNop(), receipt.EmitOpts{RequestID: "req-1"})
}

// Transport parity: the audience allow must be wired through the FORWARD PROXY
// end to end, not just proven at the scanner. A defect in that transport's
// callback is invisible to every scanner-level test.
//
// The audience host here is the local test server, declared on a test-owned
// custom pattern. That exercises the real request path with no network call and
// no test-only seam in production code.
func TestForwardProxy_CredentialAudienceAllowIsRecorded(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer upstream.Close()

	upstreamHost, _, err := net.SplitHostPort(strings.TrimPrefix(upstream.URL, "http://"))
	if err != nil {
		t.Fatalf("SplitHostPort: %v", err)
	}

	const credential = "tstaud-" + "AAAAAAAAAAAAAAAAAAAAAAAA"
	proxyAddr, cleanup := setupForwardProxy(t, func(cfg *config.Config) {
		cfg.RequestBodyScanning.Enabled = true
		cfg.RequestBodyScanning.Action = config.ActionBlock
		cfg.RequestBodyScanning.MaxBodyBytes = 1024 * 1024
		cfg.DLP.Patterns = append(cfg.DLP.Patterns, config.DLPPattern{
			Name:                    "Test Audience Key",
			Regex:                   `tstaud-[A-Za-z0-9]{24}`,
			Severity:                config.SeverityCritical,
			CredentialAudienceHosts: []string{upstreamHost},
		})
	})
	defer cleanup()

	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost,
		upstream.URL+"/v1", strings.NewReader(`{"key":"`+credential+`"}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")

	client := &http.Client{Transport: &http.Transport{
		Proxy: func(*http.Request) (*url.URL, error) {
			return &url.URL{Scheme: "http", Host: proxyAddr}, nil
		},
	}}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()

	// CLEARTEXT EARNS NO ALLOW. The upstream here is plain http, and host
	// ownership does not prove transport confidentiality: removing the DLP match
	// would hand the credential to any observer on the path. So even at its
	// declared audience a cleartext request keeps the match and blocks. The
	// allow path over an encrypted scheme is proven by the CONNECT test, which
	// uses a TLS upstream.
	if resp.StatusCode == http.StatusOK {
		t.Fatalf("a credential sent over cleartext earned an audience allow: status %d", resp.StatusCode)
	}
}

// Control for the test above: the same credential to a host that is NOT its
// declared audience must still block. Without this the test above would pass
// even if the pattern never matched at all.
func TestForwardProxy_CredentialOutsideAudienceStillBlocks(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	const credential = "tstaud-" + "AAAAAAAAAAAAAAAAAAAAAAAA"
	proxyAddr, cleanup := setupForwardProxy(t, func(cfg *config.Config) {
		cfg.RequestBodyScanning.Enabled = true
		cfg.RequestBodyScanning.Action = config.ActionBlock
		cfg.RequestBodyScanning.MaxBodyBytes = 1024 * 1024
		cfg.DLP.Patterns = append(cfg.DLP.Patterns, config.DLPPattern{
			Name:                    "Test Audience Key",
			Regex:                   `tstaud-[A-Za-z0-9]{24}`,
			Severity:                config.SeverityCritical,
			CredentialAudienceHosts: []string{"audience.vendor.example"},
		})
	})
	defer cleanup()

	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost,
		upstream.URL+"/v1", strings.NewReader(`{"key":"`+credential+`"}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")

	client := &http.Client{Transport: &http.Transport{
		Proxy: func(*http.Request) (*url.URL, error) {
			return &url.URL{Scheme: "http", Host: proxyAddr}, nil
		},
	}}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusOK {
		t.Fatal("credential sent outside its declared audience was allowed")
	}
}

// Transport parity for TLS-intercepted CONNECT, which is a separate code path
// from the forward proxy and carries its own audience callback.
func TestInterceptTunnel_CredentialAudienceAllowIsRecorded(t *testing.T) {
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprint(w, "ok")
	}))
	defer upstream.Close()

	cache, pool, cfg, _, logger, m := testInterceptSetup(t)
	addr := upstream.Listener.Addr().String()
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatalf("SplitHostPort: %v", err)
	}

	cfg.RequestBodyScanning.Enabled = true
	cfg.RequestBodyScanning.ScanHeaders = true
	cfg.RequestBodyScanning.Action = config.ActionBlock
	cfg.RequestBodyScanning.HeaderMode = config.HeaderModeSensitive
	cfg.RequestBodyScanning.SensitiveHeaders = []string{"Authorization"}
	cfg.DLP.Patterns = append(cfg.DLP.Patterns, config.DLPPattern{
		Name:                    "Test Audience Key",
		Regex:                   `tstaud-[A-Za-z0-9]{24}`,
		Severity:                config.SeverityCritical,
		CredentialAudienceHosts: []string{host},
	})
	sc := scanner.MustNew(cfg)
	t.Cleanup(func() { sc.Close() })

	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://"+addr+"/api", nil)
	req.Header.Set("Authorization", "Bearer tstaud-"+strings.Repeat("A", 24))

	proxy := &Proxy{captureObs: capture.NopObserver{}, metrics: m}
	resp := interceptAndRequestWithRecorder(t, interceptRequestOptions{
		Upstream: upstream,
		Cache:    cache,
		Pool:     pool,
		Config:   cfg,
		Scanner:  sc,
		Logger:   logger,
		Metrics:  m,
		Request:  req,
		Proxy:    proxy,
	})
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("credential sent to its declared audience over CONNECT was blocked: status %d", resp.StatusCode)
	}
	// A 200 alone would still pass if the callback that RECORDS the allow were
	// deleted, so assert the telemetry too. Without this the test proves the
	// request succeeded, not that the decision was accounted for.
	assertMetricSampleValue(t, m,
		`pipelock_dlp_credential_audience_allows_total{pattern="Test Audience Key",surface="header"}`, 1)
}

// These are production-shaped credential regressions: each CONNECT authority is
// evaluated as its real provider host while a local dial override supplies the
// test socket. Slack is on the immutable core floor; Google OAuth is a
// configured built-in pattern.
func TestInterceptTunnel_BuiltInCredentialAudience(t *testing.T) {
	for _, tc := range []struct {
		name        string
		host        string
		path        string
		token       string
		tokenPrefix string
		pattern     string
		core        bool
		declareGHES bool
	}{
		{name: "GitHub REST token", host: "api.github.com", path: "/user", token: fakeGitHubToken(), tokenPrefix: "ghp_", pattern: "GitHub Token", core: true},
		{name: "GitHub release upload", host: "uploads.github.com", path: "/repos/o/r/releases/1/assets", token: fakeGitHubToken(), tokenPrefix: "ghp_", pattern: "GitHub Token", core: true},
		{name: "GitHub Enterprise declared host", host: "ghe.corp.example", path: "/api/v3/user", token: fakeGitHubToken(), tokenPrefix: "ghp_", pattern: "GitHub Token", core: true, declareGHES: true},
		{name: "GitLab.com PAT", host: "gitlab.com", path: "/api/v4/user", token: fakeGitLabPAT(), tokenPrefix: "glpat-", pattern: "GitLab PAT", core: true},
		{name: "Web API bot token", host: "slack.com", path: "/api/auth.test", token: fakeSlackBotToken(), tokenPrefix: "xoxb-", pattern: "Slack Token", core: true},
		{name: "hosted MCP user token", host: "mcp.slack.com", path: "/mcp", token: "xoxp-" + strings.Repeat("a", 24), tokenPrefix: "xoxp-", pattern: "Slack Token", core: true},
		{name: "Cloud Code", host: "cloudcode-pa.googleapis.com", path: "/v1internal:generateContent", token: "ya29." + strings.Repeat("a", 24), tokenPrefix: "ya29.", pattern: "Google OAuth Token"},
		{name: "Cloud Code daily", host: "daily-cloudcode-pa.googleapis.com", path: "/v1internal:loadCodeAssist", token: "ya29." + strings.Repeat("a", 24), tokenPrefix: "ya29.", pattern: "Google OAuth Token"},
		{name: "AI code config", host: "aicode.googleapis.com", path: "/v1alpha:fetchConfig", token: "ya29." + strings.Repeat("a", 24), tokenPrefix: "ya29.", pattern: "Google OAuth Token"},
		{name: "Google telemetry", host: "play.googleapis.com", path: "/log", token: "ya29." + strings.Repeat("a", 24), tokenPrefix: "ya29.", pattern: "Google OAuth Token"},
		{name: "Google user info", host: "www.googleapis.com", path: "/oauth2/v2/userinfo", token: "ya29." + strings.Repeat("a", 24), tokenPrefix: "ya29.", pattern: "Google OAuth Token"},
		{name: "Gmail API access token", host: "gmail.googleapis.com", path: "/gmail/v1/users/me/profile", token: "ya29." + strings.Repeat("a", 24), tokenPrefix: "ya29.", pattern: "Google OAuth Token"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var upstreamHits atomic.Int32
			upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				upstreamHits.Add(1)
				if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer "+tc.tokenPrefix) {
					t.Error("upstream did not receive the expected Authorization header")
				}
				_, _ = fmt.Fprint(w, `{"ok":false,"error":"invalid_auth"}`)
			}))
			defer upstream.Close()

			cache, pool, cfg, _, logger, m := testInterceptSetup(t)
			addr := upstream.Listener.Addr().String()
			_, port, err := net.SplitHostPort(addr)
			if err != nil {
				t.Fatalf("SplitHostPort: %v", err)
			}

			cfg.RequestBodyScanning.Enabled = true
			cfg.RequestBodyScanning.ScanHeaders = true
			cfg.RequestBodyScanning.Action = config.ActionBlock
			cfg.RequestBodyScanning.HeaderMode = config.HeaderModeSensitive
			cfg.RequestBodyScanning.SensitiveHeaders = []string{"Authorization"}
			if tc.core {
				cfg.DLP.Patterns = nil
			}
			if tc.declareGHES {
				cfg.DLP.GitHubEnterpriseHosts = []string{tc.host}
			}
			sc := scanner.MustNew(cfg)
			t.Cleanup(sc.Close)

			target := "https://" + tc.host + ":" + port + tc.path
			req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, target, nil)
			req.Header.Set("Authorization", "Bearer "+tc.token)

			dialer := &net.Dialer{}
			upstreamRT := upstream.Client().Transport.(*http.Transport).Clone()
			upstreamRT.TLSClientConfig = upstreamRT.TLSClientConfig.Clone()
			upstreamRT.TLSClientConfig.InsecureSkipVerify = false
			upstreamRT.TLSClientConfig.ServerName = upstream.Listener.Addr().(*net.TCPAddr).IP.String()
			upstreamRT.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
				return dialer.DialContext(ctx, network, addr)
			}
			t.Cleanup(upstreamRT.CloseIdleConnections)

			proxy := &Proxy{captureObs: capture.NopObserver{}, metrics: m}
			resp := interceptAndRequestWithRecorder(t, interceptRequestOptions{
				Upstream:   upstream,
				TargetHost: tc.host,
				UpstreamRT: upstreamRT,
				Cache:      cache,
				Pool:       pool,
				Config:     cfg,
				Scanner:    sc,
				Logger:     logger,
				Metrics:    m,
				Request:    req,
				Proxy:      proxy,
			})
			defer func() { _ = resp.Body.Close() }()

			if resp.StatusCode != http.StatusOK || upstreamHits.Load() != 1 {
				t.Fatalf("provider credential blocked before upstream: status=%d hits=%d", resp.StatusCode, upstreamHits.Load())
			}
			assertMetricSampleValue(t, m,
				`pipelock_dlp_credential_audience_allows_total{pattern="`+tc.pattern+`",surface="header"}`, 1)
		})
	}
}

// Control for the CONNECT case: outside its audience the same credential must
// still block, so the test above cannot pass by never matching.
func TestInterceptTunnel_CredentialOutsideAudienceStillBlocks(t *testing.T) {
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprint(w, "unexpected")
	}))
	defer upstream.Close()

	cache, pool, cfg, _, logger, m := testInterceptSetup(t)
	addr := upstream.Listener.Addr().String()

	cfg.RequestBodyScanning.Enabled = true
	cfg.RequestBodyScanning.ScanHeaders = true
	cfg.RequestBodyScanning.Action = config.ActionBlock
	cfg.RequestBodyScanning.HeaderMode = config.HeaderModeSensitive
	cfg.RequestBodyScanning.SensitiveHeaders = []string{"Authorization"}
	cfg.DLP.Patterns = append(cfg.DLP.Patterns, config.DLPPattern{
		Name:                    "Test Audience Key",
		Regex:                   `tstaud-[A-Za-z0-9]{24}`,
		Severity:                config.SeverityCritical,
		CredentialAudienceHosts: []string{"audience.vendor.example"},
	})
	sc := scanner.MustNew(cfg)
	t.Cleanup(func() { sc.Close() })

	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://"+addr+"/api", nil)
	req.Header.Set("Authorization", "Bearer tstaud-"+strings.Repeat("A", 24))

	proxy := &Proxy{captureObs: capture.NopObserver{}, metrics: m}
	resp := interceptAndRequestWithRecorder(t, interceptRequestOptions{
		Upstream: upstream,
		Cache:    cache,
		Pool:     pool,
		Config:   cfg,
		Scanner:  sc,
		Logger:   logger,
		Metrics:  m,
		Request:  req,
		Proxy:    proxy,
	})
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusOK {
		t.Fatal("credential sent outside its declared audience over CONNECT was allowed")
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(body), "credential audience mismatch") || !strings.Contains(string(body), "127.0.0.1") || strings.Contains(string(body), "Bearer tstaud-") {
		t.Fatalf("intercepted header explanation = %s", body)
	}
}

// Transport parity for the reverse proxy, the last surface DR-75 names. The
// upstream host is the audience, so the credential is allowed through; the
// paired control declares a different audience and requires a block.
func TestReverseProxy_CredentialAudienceAllowAndControl(t *testing.T) {
	run := func(t *testing.T, audienceHost string) int {
		t.Helper()
		cfg := reverseTestConfig()
		cfg.RequestBodyScanning.ScanHeaders = true
		cfg.RequestBodyScanning.HeaderMode = "all"
		cfg.DLP.Patterns = append(cfg.DLP.Patterns, config.DLPPattern{
			Name:                    "Test Audience Key",
			Regex:                   `tstaud-[A-Za-z0-9]{24}`,
			Severity:                config.SeverityCritical,
			CredentialAudienceHosts: []string{audienceHost},
		})
		proxy := reverseTestSetup(t, cfg, func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		})
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, proxy.URL+"/api/data", nil)
		req.Header.Set("Authorization", "Bearer tstaud-"+strings.Repeat("A", 24))
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("request failed: %v", err)
		}
		defer func() { _ = resp.Body.Close() }()
		return resp.StatusCode
	}

	// This harness's upstream is cleartext http, so the audience allow is
	// correctly withheld: an encrypted scheme is required before a credential
	// match may be removed.
	t.Run("cleartext earns no allow even at the audience host", func(t *testing.T) {
		if got := run(t, "127.0.0.1"); got == http.StatusOK {
			t.Fatalf("a cleartext request earned an audience allow: status %d", got)
		}
	})
	t.Run("outside its audience the credential is blocked", func(t *testing.T) {
		if got := run(t, "audience.vendor.example"); got == http.StatusOK {
			t.Fatalf("credential outside its declared audience was allowed: status %d", got)
		}
	})
}

func newRequiredReceiptFailingProxy(t *testing.T) (*Proxy, *config.Config) {
	t.Helper()
	cfg := config.Defaults()
	cfg.Internal = nil
	cfg.FlightRecorder.RequireReceipts = true
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)
	rph := newReceiptProxyHelper(t)
	p, err := New(cfg, audit.NewNop(), sc, metrics.New(), WithReceiptEmitter(rph.emitter))
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}
	if err := rph.rec.Close(); err != nil {
		t.Fatalf("close recorder: %v", err)
	}
	return p, cfg
}

// A failed first emit must not mark the key seen: a duplicate must retry and
// fail too, never be reported as confirmed.
func TestWSRelayRecordCredentialAudienceAllow_FailedEmitDoesNotDedupe(t *testing.T) {
	p, cfg := newRequiredReceiptFailingProxy(t)
	relay := &wsRelay{proxy: p, cfg: cfg, targetURL: "wss://api.openai.com/v1", requestID: "ws-dedupe", agent: "agent-1"}
	allow := scanner.CredentialAudienceAllow{PatternName: "OpenAI API Key", Surface: "websocket_frame", Destination: "api.openai.com"}

	if err := relay.recordCredentialAudienceAllows([]scanner.CredentialAudienceAllow{allow}); err == nil {
		t.Fatal("first record with a closed recorder under require_receipts returned nil, want error")
	}
	if err := relay.recordCredentialAudienceAllows([]scanner.CredentialAudienceAllow{allow}); err == nil {
		t.Fatal("duplicate after a failed emit returned nil (false confirmation), want error")
	}
}

// A confirmed emit is deduplicated: the duplicate returns nil without a
// second receipt.
func TestWSRelayRecordCredentialAudienceAllow_ConfirmedEmitDedupes(t *testing.T) {
	cfg := config.Defaults()
	cfg.Internal = nil
	cfg.FlightRecorder.RequireReceipts = true
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)
	rph := newReceiptProxyHelper(t)
	p, err := New(cfg, audit.NewNop(), sc, metrics.New(), WithReceiptEmitter(rph.emitter))
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}
	relay := &wsRelay{proxy: p, cfg: cfg, targetURL: "wss://api.openai.com/v1", requestID: "ws-dedupe-ok", agent: "agent-1"}
	allow := scanner.CredentialAudienceAllow{PatternName: "OpenAI API Key", Surface: "websocket_frame", Destination: "api.openai.com"}
	for i := range 2 {
		if err := relay.recordCredentialAudienceAllows([]scanner.CredentialAudienceAllow{allow}); err != nil {
			t.Fatalf("call %d: %v", i, err)
		}
	}
	var audience int
	for _, r := range rph.findReceipts(t) {
		if r.ActionRecord.Layer == credentialAudienceReceiptExtensionKey {
			audience++
		}
	}
	if audience != 1 {
		t.Fatalf("emitted %d audience receipts, want 1", audience)
	}
}

// Hot-reload snapshot: the request's snapshot decides whether the receipt is
// required, not the live pointer. The live config here has require_receipts
// off while the in-flight request's snapshot has it on.
func TestRecordCredentialAudienceAllow_UsesRequestSnapshotNotLiveConfig(t *testing.T) {
	allow := scanner.CredentialAudienceAllow{PatternName: "OpenAI API Key", Surface: "header", Destination: "api.openai.com"}

	t.Run("proxy", func(t *testing.T) {
		p, snapshot := newRequiredReceiptFailingProxy(t)
		live := config.Defaults()
		live.Internal = nil
		live.FlightRecorder.RequireReceipts = false
		p.cfgPtr.Store(live)

		err := p.recordCredentialAudienceAllow(snapshot, audit.LogContext{}, allow, TransportFetch, http.MethodPost, "https://api.openai.com/v1/responses", "reload", "agent-1")
		if err == nil {
			t.Fatal("snapshot with require_receipts=true did not block on emit failure after live config flipped off")
		}
		if err := p.recordCredentialAudienceAllow(live, audit.LogContext{}, allow, TransportFetch, http.MethodPost, "https://api.openai.com/v1/responses", "reload", "agent-1"); err != nil {
			t.Fatalf("snapshot with require_receipts=false returned %v, want nil", err)
		}
		if err := p.recordCredentialAudienceAllow(nil, audit.LogContext{}, allow, TransportFetch, http.MethodPost, "https://api.openai.com/v1/responses", "reload", "agent-1"); err != nil {
			t.Fatalf("nil snapshot returned %v, want nil", err)
		}
	})

	t.Run("reverse", func(t *testing.T) {
		rph := newReceiptProxyHelper(t)
		var emitterPtr atomic.Pointer[receipt.Emitter]
		emitterPtr.Store(rph.emitter)
		live := config.Defaults()
		live.FlightRecorder.RequireReceipts = false
		var cfgPtr atomic.Pointer[config.Config]
		cfgPtr.Store(live)
		rp := &ReverseProxyHandler{logger: audit.NewNop(), metrics: metrics.New(), cfgPtr: &cfgPtr, receiptEmitterPtr: &emitterPtr}
		if err := rph.rec.Close(); err != nil {
			t.Fatalf("close recorder: %v", err)
		}
		snapshot := config.Defaults()
		snapshot.FlightRecorder.RequireReceipts = true
		if err := rp.recordCredentialAudienceAllow(snapshot, audit.LogContext{}, allow, http.MethodPost, "https://api.openai.com/v1/responses", "reload", "agent-1"); err == nil {
			t.Fatal("reverse snapshot with require_receipts=true did not block on emit failure after live config flipped off")
		}
		if err := rp.recordCredentialAudienceAllow(live, audit.LogContext{}, allow, http.MethodPost, "https://api.openai.com/v1/responses", "reload", "agent-1"); err != nil {
			t.Fatalf("reverse snapshot with require_receipts=false returned %v, want nil", err)
		}
	})
}

// The audience-allow receipt must name the policy that decided the request,
// not a config that a reload installed while the request was in flight.
func TestRecordCredentialAudienceAllow_PolicyHashFromRequestSnapshot(t *testing.T) {
	live := config.Defaults()
	live.Internal = nil
	sc := scanner.MustNew(live)
	t.Cleanup(sc.Close)
	p, err := New(live, audit.NewNop(), sc, metrics.New())
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}
	t.Cleanup(p.Close)
	rph := newReceiptProxyHelperWithMetrics(t, p.metrics)
	p.receiptEmitterPtr.Store(rph.emitter)

	snapshot := config.Defaults()
	snapshot.Internal = nil
	snapshot.FetchProxy.Monitoring.Blocklist = append(snapshot.FetchProxy.Monitoring.Blocklist, "blocked.vendor.example")
	if snapshot.CanonicalPolicyHash() == live.CanonicalPolicyHash() {
		t.Fatal("test setup: snapshot and live policy hashes must differ")
	}

	allow := scanner.CredentialAudienceAllow{PatternName: "OpenAI API Key", Surface: "header", Destination: "api.openai.com"}
	if err := p.recordCredentialAudienceAllow(snapshot, audit.LogContext{}, allow, TransportFetch, http.MethodPost, "https://api.openai.com/v1/responses", "hash", "agent-1"); err != nil {
		t.Fatalf("recordCredentialAudienceAllow: %v", err)
	}
	found := false
	for _, r := range rph.findReceipts(t) {
		if r.ActionRecord.Layer != credentialAudienceReceiptExtensionKey {
			continue
		}
		found = true
		if got, want := r.ActionRecord.PolicyHash, snapshot.CanonicalPolicyHash(); got != want {
			t.Fatalf("receipt policy_hash = %q, want request snapshot %q (live %q)", got, want, live.CanonicalPolicyHash())
		}
	}
	if !found {
		t.Fatal("no credential audience allow receipt emitted")
	}
}

// A required allow receipt must be fsync-confirmed before the request forwards.
// A write that succeeds but cannot be synced is not durable evidence, so it must
// block under require_receipts and stay best-effort otherwise. This covers the
// credential-audience receipt and the issuer allows that share its emit path.
func TestAllowReceipts_RequireReceiptsNeedsDurableSync(t *testing.T) {
	allow := scanner.CredentialAudienceAllow{PatternName: "OpenAI API Key", Surface: "header", Destination: "api.openai.com"}
	for _, tc := range []struct {
		name    string
		require bool
		wantErr bool
	}{
		{"required blocks on sync failure", true, true},
		{"best-effort ignores sync failure", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config.Defaults()
			cfg.Internal = nil
			cfg.FlightRecorder.RequireReceipts = tc.require
			sc := scanner.MustNew(cfg)
			t.Cleanup(sc.Close)
			p, err := New(cfg, audit.NewNop(), sc, metrics.New())
			if err != nil {
				t.Fatalf("proxy.New: %v", err)
			}
			t.Cleanup(p.Close)
			rph := newReceiptProxyHelperWithMetrics(t, p.metrics)
			rph.rec.SetSyncForTest(func(*os.File) error { return errors.New("injected durable sync failure") })
			p.receiptEmitterPtr.Store(rph.emitter)

			audienceErr := p.recordCredentialAudienceAllow(cfg, audit.LogContext{}, allow, TransportFetch, http.MethodPost, "https://api.openai.com/v1/responses", "durable", "agent-1")
			queryErr := p.recordIssuerQueryAllow(cfg, audit.LogContext{}, "https://issuer.vendor.example/callback", "durable-q", "agent-1", http.MethodGet, issuerQueryOAuthRedirect)
			for name, err := range map[string]error{"credential audience": audienceErr, "issuer query": queryErr} {
				if (err != nil) != tc.wantErr {
					t.Fatalf("%s: err = %v, wantErr %v", name, err, tc.wantErr)
				}
			}
		})
	}
}

func TestInterceptTunnel_CredentialEndpointAdmission(t *testing.T) {
	key := "sk-" + "ant-" + strings.Repeat("a", 24)
	discord := "M" + strings.Repeat("a", 23) + "." + strings.Repeat("b", 6) + "." + strings.Repeat("c", 27)
	for _, tc := range []struct {
		name, host, path, body, header, value, contentType string
		allow                                              bool
	}{
		{name: "/api/oauth/profile", host: "api.anthropic.com", path: "/api/oauth/profile", header: "Authorization", value: "Bearer " + key, allow: true},
		{name: "/api/oauth/validate", host: "api.anthropic.com", path: "/api/oauth/validate", header: "Authorization", value: "Bearer " + key, allow: true},
		{name: "/api/oauth/claude_cli/roles", host: "api.anthropic.com", path: "/api/oauth/claude_cli/roles", header: "Authorization", value: "Bearer " + key, allow: true},
		{name: "/api/oauth/claude_cli/create_api_key", host: "api.anthropic.com", path: "/api/oauth/claude_cli/create_api_key", header: "Authorization", value: "Bearer " + key, allow: true},
		{name: "/api/claude_code/settings", host: "api.anthropic.com", path: "/api/claude_code/settings", header: "Authorization", value: "Bearer " + key, allow: true},
		{name: "/api/claude_code/policy_limits", host: "api.anthropic.com", path: "/api/claude_code/policy_limits", header: "Authorization", value: "Bearer " + key, allow: true},
		{name: "/api/claude_code/metrics", host: "api.anthropic.com", path: "/api/claude_code/metrics", header: "Authorization", value: "Bearer " + key, allow: true},
		{name: "/api/claude_code/organizations/metrics_enabled", host: "api.anthropic.com", path: "/api/claude_code/organizations/metrics_enabled", header: "Authorization", value: "Bearer " + key, allow: true},
		{name: "/api/event_logging/v2/batch", host: "api.anthropic.com", path: "/api/event_logging/v2/batch", header: "Authorization", value: "Bearer " + key, allow: true},
		{name: "API profile", host: "api.anthropic.com", path: "/api/claude_cli_profile", header: "X-Api-Key", value: key, allow: true},
		{name: "MCP proxy", host: "mcp-proxy.anthropic.com", path: "/v1/mcp/server-id", header: "Authorization", value: "Bearer " + key, allow: true},
		{name: "refresh", host: "platform.claude.com", path: "/v1/oauth/token", body: `{"grant_type":"refresh_token","refresh_token":"` + key + `"}`, contentType: "application/json", allow: true},
		{name: "revoke", host: "platform.claude.com", path: "/v1/oauth/token/revoke", body: `{"token_type_hint":"refresh_token","token":"` + key + `"}`, contentType: "application/json", allow: true},
		{name: "refresh wrong host", host: "api.vendor.example", path: "/v1/oauth/token", body: `{"grant_type":"refresh_token","refresh_token":"` + key + `"}`, contentType: "application/json"},
		{name: "refresh extra field", host: "platform.claude.com", path: "/v1/oauth/token", body: `{"grant_type":"refresh_token","refresh_token":"` + key + `","extra":"` + key + `"}`, contentType: "application/json"},
		{name: "settings query", host: "api.anthropic.com", path: "/api/claude_code/settings?value=" + key},
		{name: "MCP body", host: "mcp-proxy.anthropic.com", path: "/v1/mcp/server-id", body: key},
		{name: "body credential", host: "api.anthropic.com", path: "/v1/messages", body: key},
		{name: "documented header", host: "api.anthropic.com", path: "/v1/messages", header: "X-Api-Key", value: key, allow: true},
		{name: "wrong header route", host: "api.anthropic.com", path: "/unrelated", header: "X-Api-Key", value: key},
		{name: "discord query", host: "discord.com", path: "/api/webhooks/1/2?value=" + discord},
		{name: "discord body", host: "discord.com", path: "/api/webhooks/1/2", body: discord},
		{name: "storage query", host: "storage.googleapis.com", path: "/bucket/object?value=" + "AIza" + strings.Repeat("a", 35)},
		{name: "other provider host", host: "other.groq.com", path: "/openai/v1/chat/completions", header: "Authorization", value: "Bearer " + "gsk_" + strings.Repeat("a", 48)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var upstreamHits atomic.Int32
			upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				upstreamHits.Add(1)

				_, _ = fmt.Fprint(w, `{"ok":false,"error":"invalid_auth"}`)
			}))
			defer upstream.Close()

			cache, pool, cfg, _, logger, m := testInterceptSetup(t)
			addr := upstream.Listener.Addr().String()
			_, port, err := net.SplitHostPort(addr)
			if err != nil {
				t.Fatalf("SplitHostPort: %v", err)
			}

			cfg.RequestBodyScanning.Enabled = true
			cfg.RequestBodyScanning.ScanHeaders = true
			cfg.RequestBodyScanning.Action = config.ActionBlock
			cfg.RequestBodyScanning.HeaderMode = config.HeaderModeSensitive

			sc := scanner.MustNew(cfg)
			t.Cleanup(sc.Close)

			target := "https://" + tc.host + ":" + port + tc.path
			req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, target, strings.NewReader(tc.body))
			if tc.header != "" {
				req.Header.Set(tc.header, tc.value)
			}
			if tc.contentType != "" {
				req.Header.Set("Content-Type", tc.contentType)
			} else {
				req.Header.Set("Content-Type", "text/plain")
			}

			dialer := &net.Dialer{}
			upstreamRT := upstream.Client().Transport.(*http.Transport).Clone()
			upstreamRT.TLSClientConfig = upstreamRT.TLSClientConfig.Clone()
			upstreamRT.TLSClientConfig.InsecureSkipVerify = false
			upstreamRT.TLSClientConfig.ServerName = upstream.Listener.Addr().(*net.TCPAddr).IP.String()
			upstreamRT.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
				return dialer.DialContext(ctx, network, addr)
			}
			t.Cleanup(upstreamRT.CloseIdleConnections)

			proxy := &Proxy{captureObs: capture.NopObserver{}, metrics: m}
			resp := interceptAndRequestWithRecorder(t, interceptRequestOptions{
				Upstream:   upstream,
				TargetHost: tc.host,
				UpstreamRT: upstreamRT,
				Cache:      cache,
				Pool:       pool,
				Config:     cfg,
				Scanner:    sc,
				Logger:     logger,
				Metrics:    m,
				Request:    req,
				Proxy:      proxy,
			})
			defer func() { _ = resp.Body.Close() }()

			if tc.allow {
				if resp.StatusCode != http.StatusOK || upstreamHits.Load() != 1 {
					t.Fatalf("documented header refused: status=%d hits=%d", resp.StatusCode, upstreamHits.Load())
				}
			} else if resp.StatusCode != http.StatusForbidden || upstreamHits.Load() != 0 {
				t.Fatalf("credential reached upstream: status=%d hits=%d", resp.StatusCode, upstreamHits.Load())
			}
		})
	}
}

func TestSlackHostedFileCredentialAudience(t *testing.T) {
	cfg := config.Defaults()
	cfg.RequestBodyScanning.HeaderMode = config.HeaderModeAll
	sc := scanner.MustNew(cfg)
	defer sc.Close()

	const target = "https://files.slack.com/files-pri/TTEST-FTEST/screenshot.png"
	const token = "xox" + "b-test-fixture-not-a-real-credential"
	for _, tc := range []struct {
		name, method, url, header, value string
		allow                            bool
	}{
		{"private GET", http.MethodGet, target, "Authorization", "Bearer " + token, true},
		{"write", http.MethodPost, target, "Authorization", "Bearer " + token, false},
		{"upload", http.MethodGet, "https://files.slack.com/upload/v1/test", "Authorization", "Bearer " + token, false},
		{"untrusted host", http.MethodGet, "https://files.slack.com.vendor.example/files-pri/test", "Authorization", "Bearer " + token, false},
		{"wrong header", http.MethodGet, target, "X-Token", token, false},
		{"wrong scheme", http.MethodGet, strings.Replace(target, "https:", "wss:", 1), "Authorization", "Bearer " + token, false},
		{"wrong port", http.MethodGet, strings.Replace(target, ".com/", ".com:9443/", 1), "Authorization", "Bearer " + token, false},
		{"partial token", http.MethodGet, target, "Authorization", "Bearer other_" + token, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequestWithContext(t.Context(), tc.method, tc.url, nil)
			r.Header.Set(tc.header, tc.value)
			r.Header.Set("Accept", "image/png")
			ctx := context.WithValue(r.Context(), headerDLPMethodKey{}, r.Method)
			result := scanRequestHeadersForTarget(ctx, r.Header, cfg, sc, tc.url)
			if allowed := result == nil || result.Clean; allowed != tc.allow {
				t.Fatalf("allowed = %t, want %t", allowed, tc.allow)
			}
		})
	}
}

func TestSlackHostedFileHTTPTransports(t *testing.T) {
	const target = "https://files.slack.com/files-pri/TTEST-FTEST/screenshot.png"
	const token = "xox" + "b-test-fixture-not-a-real-credential"
	bearer := "Bearer " + token
	for _, transport := range []string{"forward", "intercept", "fetch"} {
		t.Run(transport, func(t *testing.T) {
			for _, tc := range []struct {
				name, method, url, body string
				want                    int
			}{
				{"download", http.MethodGet, target, "", http.StatusOK},
				{"write", http.MethodPost, target, "", http.StatusForbidden},
				{"query", http.MethodGet, target + "?credential=" + token, "", http.StatusForbidden},
				{"body", http.MethodGet, target, token, http.StatusForbidden},
			} {
				if transport == "fetch" && (tc.method != http.MethodGet || tc.body != "") {
					continue
				}
				t.Run(tc.name, func(t *testing.T) {
					hits := 0
					rt := roundTripFunc(func(r *http.Request) (*http.Response, error) {
						hits++
						if r.Method != http.MethodGet || r.URL.Hostname() != "files.slack.com" || r.Header.Get("Authorization") != bearer {
							t.Error("mock upstream received the wrong method, authority or authorization")
						}
						w := httptest.NewRecorder()
						_, _ = w.WriteString("ok")
						resp := w.Result()
						resp.Request = r
						return resp, nil
					})
					p := newForwardBoundaryProxy(t, func(cfg *config.Config) {
						cfg.RequestBodyScanning.Enabled = true
						cfg.RequestBodyScanning.ScanHeaders = true
						cfg.RequestBodyScanning.Action = config.ActionBlock
					}, rt)
					req := httptest.NewRequestWithContext(t.Context(), tc.method, tc.url, strings.NewReader(tc.body))
					req.Header.Set("Authorization", bearer)
					req.Header.Set("Content-Type", "text/plain")
					w := httptest.NewRecorder()
					want := tc.want
					switch transport {
					case "forward":
						p.handleForwardHTTP(w, req)
					case "intercept":
						ic := &InterceptContext{
							TargetHost: "files.slack.com", TargetPort: "443", Config: p.cfgPtr.Load(),
							Scanner: p.scannerPtr.Load(), Logger: p.logger, Metrics: p.metrics,
							Proxy: p, RequestID: "slack-download-test", ClientIP: "192.0.2.1", Agent: agentAnonymous,
						}
						newInterceptHandler(ic, rt).ServeHTTP(w, req)
					case "fetch":
						// Fetch constructs its own request and never relays inbound Authorization.
						want = http.StatusForbidden
						req = httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/fetch?url="+url.QueryEscape(tc.url), nil)
						req.Header.Set("Authorization", bearer)
						p.handleFetch(w, req)
					}
					wantHits := 0
					if want == http.StatusOK {
						wantHits = 1
					}
					if w.Code != want || hits != wantHits {
						t.Fatalf("status=%d hits=%d, want status=%d hits=%d", w.Code, hits, want, wantHits)
					}
				})
			}
		})
	}
}
