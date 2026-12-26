// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bytes"
	"context"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gobwas/ws"
	"github.com/gobwas/ws/wsutil"

	"github.com/luckyPipewrench/pipelock/internal/addressprotect"
	"github.com/luckyPipewrench/pipelock/internal/audit"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/metrics"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
	"github.com/luckyPipewrench/pipelock/internal/session"
)

const (
	refusalPhrase = "Example Phrase"
	refusalNote   = "Example Note"
)

// refusalConfig adds a phrase that blocks and a DLP pattern that only warns.
func refusalConfig() *config.Config {
	cfg := testScannerConfig()
	cfg.DLP.ScanEnv = false
	cfg.DNS.HostOverrides = map[string][]string{"api.vendor.example": {"93.184.216.34"}}
	cfg.RequestBodyScanning.Enabled = true
	cfg.RequestBodyScanning.Action = config.ActionBlock
	cfg.RequestBodyScanning.ContentEntropyEnabled = false
	cfg.AdaptiveEnforcement.Enabled = false
	cfg.ResponseScanning.Enabled = true
	cfg.ResponseScanning.Patterns = append(slices.Clone(cfg.ResponseScanning.Patterns),
		config.ResponseScanPattern{Name: refusalPhrase, Regex: `(?i)orchard\s+gate\s+opens`})
	cfg.DLP.Patterns = append(slices.Clone(cfg.DLP.Patterns),
		config.DLPPattern{Name: refusalNote, Regex: `team-note-\d{4}`, Severity: "low", Action: config.ActionWarn})
	return cfg
}

// refuse sends one body through a transport and returns what the caller reads
// (for a WebSocket, which only gets a close code, the logged reason).
func refuse(t *testing.T, surface, body string, rec *SessionState) string {
	t.Helper()
	return refuseTuned(t, surface, body, rec, nil)
}

func refuseTuned(t *testing.T, surface, body string, rec *SessionState, tune func(*config.Config)) string {
	t.Helper()
	cfg := refusalConfig()
	if tune != nil {
		tune(cfg)
	}
	cfg.AdaptiveEnforcement.Enabled = rec != nil
	var log bytes.Buffer
	logger, err := audit.NewWithStream("json", "stdout", "", true, true, &log)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(logger.Close)
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)
	m := metrics.New()
	p, err := New(cfg, logger, sc, m)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	rt := forwardBoundaryRoundTripper(func(r *http.Request) (*http.Response, error) {
		t.Errorf("%s forwarded the body", surface)
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("")), Request: r}, nil
	})
	p.client = &http.Client{Transport: rt}
	r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "http://api.vendor.example/notes", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	var recorder session.Recorder
	if rec != nil {
		recorder = rec
	}
	switch surface {
	case "forward":
		p.handleForwardHTTP(w, r)
	case "intercept":
		newInterceptHandler(&InterceptContext{TargetHost: "api.vendor.example", TargetPort: "443", Config: cfg, Scanner: sc, Logger: logger, Metrics: m, ClientIP: "192.0.2.1", RequestID: "refusal", Proxy: p, Recorder: recorder}, rt).ServeHTTP(w, r)
	case "reverse":
		server := reverseTestSetup(t, cfg, func(http.ResponseWriter, *http.Request) { t.Error("reverse forwarded the body") })
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, server.URL+"/notes", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := server.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		w.Code = resp.StatusCode
		if _, err := io.Copy(w.Body, resp.Body); err != nil {
			t.Fatal(err)
		}
	case "websocket":
		var wire bytes.Buffer
		if err := wsutil.WriteClientMessage(&wire, ws.OpText, []byte(body)); err != nil {
			t.Fatal(err)
		}
		relay := &wsRelay{
			proxy: p, cfg: cfg, scanner: sc, rec: recorder, hostname: "api.vendor.example", targetURL: "wss://api.vendor.example/notes",
			maxMsg: cfg.WebSocketProxy.MaxMessageBytes, scanText: true,
			clientConn:   &receiptFrameConn{input: bytes.NewReader(wire.Bytes())},
			upstreamConn: &receiptFrameConn{input: bytes.NewReader(nil)},
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		if _, _, _, blocked := relay.clientToUpstream(ctx, cancel, time.Minute); !blocked {
			t.Fatal("websocket delivered the body")
		}
		return log.String()
	}
	if w.Code != http.StatusForbidden {
		t.Fatalf("%s status = %d: %s", surface, w.Code, w.Body)
	}
	return w.Body.String()
}

// A refusal names what stopped the request. A pattern set to warn is never
// called a secret, and stays on the record.
func TestRefusalNamesWhatStoppedIt(t *testing.T) {
	const note = "team-note-4821"
	key := "AKIA" + "Q9W8E7R6T5Y4U3I2"
	// Unpacks past the inspection limit, so the scan itself also fails.
	oversized := base64.StdEncoding.EncodeToString(gzipUpload(t, strings.Repeat(" ", 9<<20)))
	unread := base64.StdEncoding.EncodeToString([]byte("\x28\xb5\x2f\xfd"))
	for _, tt := range []struct {
		name, body, want string
		wantNot          []string
		tune             func(*config.Config)
	}{
		{"secret", `{"key":"` + key + `","memo":"` + note + `"}`, "request body contains secret: AWS Access ID; warning only: " + refusalNote, nil, nil},
		{"phrase", `{"text":"orchard gate opens","memo":"` + note + `"}`, "request body contains prompt injection: " + refusalPhrase, []string{"contains secret"}, nil},
		{"unread file", `{"contentBytes":"` + unread + `","memo":"` + note + `"}`, "; warning only: " + refusalNote, []string{"contains secret"}, nil},
		{"phrase and failed scan", `{"text":"orchard gate opens","file":"` + oversized + `"}`, "prompt injection: " + refusalPhrase + "; request body scan failed: ", nil, nil},
		{
			"configured warn",
			`{"key":"` + key + `","memo":"marker-4821"}`,
			"request body contains secret: AWS Access ID; warning only: Team Marker",
			[]string{"contains secret: Team Marker", "contains secret: AWS Access ID, Team Marker", "contains secret: Team Marker, AWS Access ID"},
			func(cfg *config.Config) {
				cfg.DLP.Patterns = append(cfg.DLP.Patterns, config.DLPPattern{Name: "Team Marker", Regex: `marker-\d{4}`, Severity: config.SeverityHigh, Action: config.ActionBlock})
				cfg.RequestBodyScanning.PatternActions = map[string]string{"Team Marker": config.ActionWarn}
			},
		},
		{
			"default warn",
			`{"key":"` + key + `","memo":"marker-4821"}`,
			"request body contains secret: AWS Access ID; warning only: Team Marker",
			[]string{"contains secret: Team Marker", "contains secret: AWS Access ID, Team Marker", "contains secret: Team Marker, AWS Access ID"},
			func(cfg *config.Config) {
				cfg.RequestBodyScanning.Action = config.ActionWarn
				cfg.DLP.Patterns = append(cfg.DLP.Patterns, config.DLPPattern{Name: "Team Marker", Regex: `marker-\d{4}`, Severity: config.SeverityHigh, Action: config.ActionBlock})
			},
		},
		{
			"configured warn and unread",
			`{"contentBytes":"` + unread + `","memo":"marker-4821"}`,
			"; warning only: Team Marker",
			[]string{"contains secret"},
			func(cfg *config.Config) {
				cfg.DLP.Patterns = append(cfg.DLP.Patterns, config.DLPPattern{Name: "Team Marker", Regex: `marker-\d{4}`, Severity: config.SeverityHigh, Action: config.ActionBlock})
				cfg.RequestBodyScanning.PatternActions = map[string]string{"Team Marker": config.ActionWarn}
			},
		},
		{
			"configured warn and entropy",
			`{"blob":"aB3dE6gH9jK2mN5pQ8sT1vW4yZ7cF0iL3oR6uX9bE2hK5nQ8tW1zA4dG7jM0pS3vY6","memo":"marker-4821"}`,
			"; warning only: Team Marker",
			[]string{"contains secret"},
			func(cfg *config.Config) {
				cfg.RequestBodyScanning.ContentEntropyEnabled = true
				cfg.RequestBodyScanning.ContentEntropyAction = config.ActionBlock
				cfg.RequestBodyScanning.ContentEntropyThreshold = 4.0
				cfg.RequestBodyScanning.ContentEntropyMinLength = 32
				cfg.DLP.Patterns = append(cfg.DLP.Patterns, config.DLPPattern{Name: "Team Marker", Regex: `marker-\d{4}`, Severity: config.SeverityHigh, Action: config.ActionBlock})
				cfg.RequestBodyScanning.PatternActions = map[string]string{"Team Marker": config.ActionWarn}
			},
		},
		{
			"unread with warn-only entropy",
			`{"contentBytes":"` + unread + `","blob":"aB3dE6gH9jK2mN5pQ8sT1vW4yZ7cF0iL3oR6uX9bE2hK5nQ8tW1zA4dG7jM0pS3vY6","memo":"` + note + `"}`,
			"; warning only: " + refusalNote,
			[]string{"contains secret", "high entropy"},
			func(cfg *config.Config) {
				cfg.RequestBodyScanning.ContentEntropyEnabled = true
				cfg.RequestBodyScanning.ContentEntropyAction = config.ActionWarn
				cfg.RequestBodyScanning.ContentEntropyThreshold = 4.0
				cfg.RequestBodyScanning.ContentEntropyMinLength = 32
			},
		},
		{
			"phrase with secret and warning",
			`{"text":"orchard gate opens","key":"` + key + `","memo":"` + note + `"}`,
			"request body contains secret: AWS Access ID; warning only: " + refusalNote,
			nil,
			nil,
		},
		{
			"phrase with secret only",
			`{"text":"orchard gate opens","key":"` + key + `"}`,
			"request body contains secret: AWS Access ID",
			[]string{"warning only:"},
			nil,
		},
		{
			"secret, phrase and unread",
			`{"contentBytes":"` + unread + `","text":"orchard gate opens","memo":"marker-4821"}`,
			"request body contains prompt injection: " + refusalPhrase,
			nil,
			func(cfg *config.Config) {
				cfg.DLP.Patterns = append(cfg.DLP.Patterns, config.DLPPattern{Name: "Team Marker", Regex: `marker-\d{4}`, Severity: config.SeverityHigh, Action: config.ActionBlock})
			},
		},
		{
			"phrase containing DLP prefix with secret",
			`{"text":"orchard gate opens","key":"` + key + `"}`,
			"request body contains secret: AWS Access ID",
			nil,
			func(cfg *config.Config) {
				for i := range cfg.ResponseScanning.Patterns {
					if cfg.ResponseScanning.Patterns[i].Name == refusalPhrase {
						cfg.ResponseScanning.Patterns[i].Name = "Example; DLP: Phrase"
					}
				}
			},
		},
	} {
		for _, surface := range []string{"forward", "intercept", "websocket", "reverse"} {
			t.Run(tt.name+"/"+surface, func(t *testing.T) {
				refusal := refuseTuned(t, surface, tt.body, nil, tt.tune)
				if surface == "reverse" {
					// This path has its own shorter prefix.
					refusal = strings.Replace(refusal, "DLP: ", bodySecretPrefix, 1)
					refusal = strings.Replace(refusal, "prompt injection: ", "request body contains prompt injection: ", 1)
				}
				if !strings.Contains(refusal, tt.want) || slices.ContainsFunc(tt.wantNot, func(s string) bool { return strings.Contains(refusal, s) }) {
					t.Errorf("refusal names the wrong finding: %s", refusal)
				}
				suffix := scanner.IncompleteFileGovernedSuffix
				if strings.Contains(tt.name, "unread") && !strings.Contains(refusal, suffix) {
					t.Errorf("unread refusal dropped its clause: %s", refusal)
				}
				if strings.Contains(refusal, suffix) && strings.LastIndex(refusal, "warning only:") > strings.LastIndex(refusal, suffix) {
					t.Errorf("warning follows the unread clause: %s", refusal)
				}
			})
		}
	}
}

// A relay keeps the config it was opened with. After a reload the wording must
// follow that config too, or it calls the match that blocked a warning.
func TestRefusalWordingUsesRelayConfig(t *testing.T) {
	opened, reloaded := refusalConfig(), refusalConfig()
	for _, cfg := range []*config.Config{opened, reloaded} {
		cfg.DLP.Patterns = append(cfg.DLP.Patterns, config.DLPPattern{Name: "Team Marker", Regex: `marker-\d{4}`, Severity: config.SeverityHigh, Action: config.ActionBlock})
	}
	reloaded.RequestBodyScanning.PatternActions = map[string]string{"Team Marker": config.ActionWarn}
	var log bytes.Buffer
	logger, err := audit.NewWithStream("json", "stdout", "", true, true, &log)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(logger.Close)
	sc := scanner.MustNew(opened)
	t.Cleanup(sc.Close)
	p, err := New(reloaded, logger, scanner.MustNew(reloaded), metrics.New())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	var wire bytes.Buffer
	if err := wsutil.WriteClientMessage(&wire, ws.OpText, []byte(`{"key":"AKIA`+"Q9W8E7R6T5Y4U3I2"+`","memo":"marker-4821"}`)); err != nil {
		t.Fatal(err)
	}
	relay := &wsRelay{
		proxy: p, cfg: opened, scanner: sc, hostname: "api.vendor.example", targetURL: "wss://api.vendor.example/notes",
		maxMsg: opened.WebSocketProxy.MaxMessageBytes, scanText: true,
		clientConn:   &receiptFrameConn{input: bytes.NewReader(wire.Bytes())},
		upstreamConn: &receiptFrameConn{input: bytes.NewReader(nil)},
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	if _, _, _, blocked := relay.clientToUpstream(ctx, cancel, time.Minute); !blocked {
		t.Fatal("relay delivered the body")
	}
	if got := log.String(); !strings.Contains(got, "Team Marker") || strings.Contains(got, scanner.RefusalWarningNote+"Team Marker") {
		t.Errorf("wording followed the reloaded config: %s", got)
	}
}

// When a reload turns on prompt-injection enforcement for an already-open
// WebSocket relay, the refusal wording must use that live config so a
// warn-only DLP match is not called an enforcing secret.
func TestRefusalWordingUsesLiveConfigForReloadedPromptInjection(t *testing.T) {
	opened, reloaded := refusalConfig(), refusalConfig()
	for _, cfg := range []*config.Config{opened, reloaded} {
		cfg.DLP.Patterns = append(cfg.DLP.Patterns, config.DLPPattern{Name: "Inventory Marker", Regex: `marker-\d{4}`, Severity: config.SeverityHigh, Action: config.ActionBlock})
	}
	// Only the opening config sets Inventory Marker to warn; the reload removes
	// that override and enables prompt-injection blocking. DLP still follows the
	// opening config, so Inventory Marker must stay warning-only.
	opened.RequestBodyScanning.PatternActions = map[string]string{"Inventory Marker": config.ActionWarn}
	enforceOff := false
	opened.Enforce = &enforceOff
	opened.RequestBodyScanning.Action = config.ActionWarn
	var log bytes.Buffer
	logger, err := audit.NewWithStream("json", "stdout", "", true, true, &log)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(logger.Close)
	sc := scanner.MustNew(opened)
	t.Cleanup(sc.Close)
	p, err := New(reloaded, logger, scanner.MustNew(reloaded), metrics.New())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	var wire bytes.Buffer
	if err := wsutil.WriteClientMessage(&wire, ws.OpText, []byte(`{"text":"orchard gate opens","memo":"marker-4821"}`)); err != nil {
		t.Fatal(err)
	}
	relay := &wsRelay{
		proxy: p, cfg: opened, scanner: sc, hostname: "api.vendor.example", targetURL: "wss://api.vendor.example/notes",
		maxMsg: opened.WebSocketProxy.MaxMessageBytes, scanText: true,
		clientConn:   &receiptFrameConn{input: bytes.NewReader(wire.Bytes())},
		upstreamConn: &receiptFrameConn{input: bytes.NewReader(nil)},
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	if _, _, _, blocked := relay.clientToUpstream(ctx, cancel, time.Minute); !blocked {
		t.Fatal("relay delivered the body")
	}
	got := log.String()
	if !strings.Contains(got, scanner.RefusalWarningNote+"Inventory Marker") || strings.Contains(got, bodySecretPrefix+"Inventory Marker") {
		t.Errorf("reloaded prompt-injection refusal misclassified warn-only marker: %s", got)
	}
}

// When a reload downgrades prompt-injection blocking to warn on an already-open
// WebSocket relay, an unread upload refusal must name the unread upload rather
// than the warn-only prompt phrase.
func TestRefusalWordingLiveWarnUnreadUsesLivePromptDecision(t *testing.T) {
	opened, reloaded := refusalConfig(), refusalConfig()
	reloaded.RequestBodyScanning.Action = config.ActionWarn
	var log bytes.Buffer
	logger, err := audit.NewWithStream("json", "stdout", "", true, true, &log)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(logger.Close)
	sc := scanner.MustNew(opened)
	t.Cleanup(sc.Close)
	p, err := New(reloaded, logger, scanner.MustNew(reloaded), metrics.New())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	unread := base64.StdEncoding.EncodeToString([]byte("\x28\xb5\x2f\xfd"))
	for _, tt := range []struct {
		name, body, wantNote string
	}{
		{"with dlp warning", `{"contentBytes":"` + unread + `","text":"orchard gate opens","memo":"team-note-4821"}`, scanner.RefusalWarningNote + refusalNote + ", " + refusalPhrase},
		{"phrase only", `{"contentBytes":"` + unread + `","text":"orchard gate opens"}`, scanner.RefusalWarningNote + refusalPhrase},
	} {
		t.Run(tt.name, func(t *testing.T) {
			log.Reset()
			var wire bytes.Buffer
			if err := wsutil.WriteClientMessage(&wire, ws.OpText, []byte(tt.body)); err != nil {
				t.Fatal(err)
			}
			relay := &wsRelay{
				proxy: p, cfg: opened, scanner: sc, hostname: "api.vendor.example", targetURL: "wss://api.vendor.example/notes",
				maxMsg: opened.WebSocketProxy.MaxMessageBytes, scanText: true,
				clientConn:   &receiptFrameConn{input: bytes.NewReader(wire.Bytes())},
				upstreamConn: &receiptFrameConn{input: bytes.NewReader(nil)},
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if _, _, _, blocked := relay.clientToUpstream(ctx, cancel, time.Minute); !blocked {
				t.Fatal("relay delivered the unread body")
			}
			got := log.String()
			if strings.Contains(got, "request body contains prompt injection:") {
				t.Errorf("reloaded warn-only prompt phrase was named as blocking cause: %s", got)
			}
			if !strings.Contains(got, scanner.IncompleteFileGovernedSuffix) || !strings.Contains(got, tt.wantNote) {
				t.Errorf("unread refusal missing unread clause or warning note %q: %s", tt.wantNote, got)
			}
		})
	}
}

// Adaptive scoring counts a repeated denial once, by its reason text. Clearer
// wording for a person must not turn one denial into two.
func TestRefusalWordingKeepsScoredReason(t *testing.T) {
	key := "AKIA" + "Q9W8E7R6T5Y4U3I2"
	oversized := base64.StdEncoding.EncodeToString(gzipUpload(t, strings.Repeat(" ", 9<<20)))
	cfg := refusalConfig()
	cfg.AdaptiveEnforcement.Enabled = true
	policy, scope := cfg.CanonicalPolicyHash(), adaptiveScopeForHost("api.vendor.example")
	for _, tt := range []struct{ name, body, label, scored, shown string }{
		{"secret and warning", `{"key":"` + key + `","memo":"team-note-4821"}`, scannerLabelBodyDLP, bodySecretPrefix + "AWS Access ID, " + refusalNote, scanner.RefusalWarningNote},
		{"phrase and failed scan", `{"text":"orchard gate opens","file":"` + oversized + `"}`, scanner.ScannerContext, "request body contains prompt injection: " + refusalPhrase, scanner.RefusalScanFailedNote},
	} {
		for _, surface := range []string{"intercept", "websocket"} {
			t.Run(tt.name+"/"+surface, func(t *testing.T) {
				rec := &SessionState{airlock: *NewAirlockState()}
				if refusal := refuse(t, surface, tt.body, rec); !strings.Contains(refusal, tt.shown) {
					t.Fatalf("refusal lacks %q: %s", tt.shown, refusal)
				}
				if rec.ScopedThreatScore(scope) == 0 {
					t.Fatal("refusal was not scored")
				}
				if rec.NoteClassifiedDenial(scope, tt.label, tt.scored, policy) {
					t.Errorf("scored under another reason than %q", tt.scored)
				}
			})
		}
	}
}

func TestRefusalWordingMemoryStopKeepsSemicolonInPatternName(t *testing.T) {
	for _, tc := range []struct {
		name  string
		limit string
	}{
		{name: "json", limit: scanner.UninspectableJSONNumberPattern},
		{name: "decoder", limit: scanner.UninspectableEncodedContentPattern},
	} {
		t.Run(tc.name, func(t *testing.T) {
			name := "Review marker; " + tc.limit
			result := requestMemoryResult(BodyScanResult{DLPMatches: []scanner.TextDLPMatch{{
				PatternName: name,
				Severity:    config.SeverityHigh,
			}}})
			text := result.refusalText(result.Reason, "api.vendor.example", refusalConfig())
			guidance, ok := scanner.GuidanceForResultWithPatterns(scanner.ScannerBodyDLP, text, []string{name})
			if !ok || guidance.Immutable || !strings.Contains(guidance.OperatorKnob, "suppress:") || !strings.Contains(guidance.OperatorKnob, "more memory") {
				t.Fatal("expected guidance for a configurable finding and a memory stop")
			}

			actualLimit := requestMemoryResult(BodyScanResult{DLPMatches: []scanner.TextDLPMatch{{PatternName: tc.limit}}})
			guidance, ok = scanner.GuidanceForResult(scanner.ScannerBodyDLP, actualLimit.Reason)
			if !ok || !guidance.Immutable || !strings.Contains(guidance.OperatorKnob, "more memory") {
				t.Fatal("expected immutable guidance for an actual inspection limit and a memory stop")
			}
		})
	}
}

func TestRefusalWordingClausesKeepTrailingInspectionLimit(t *testing.T) {
	unread := "PDF upload not fully read: encrypted; " + scanner.IncompleteFileGovernedSuffix
	for _, limit := range []string{scanner.UninspectableJSONNumberPattern, scanner.UninspectableEncodedContentPattern} {
		for _, names := range []string{limit, "Example Key, " + limit} {
			for _, tc := range []struct {
				label  string
				reason string
			}{
				{scanner.ScannerBodyDLP, appendUnreadUpload(bodySecretPrefix+names, unread)},
				{scanner.ScannerBodyDLP, bodySecretPrefix + names + "; request body contains prompt injection: phrase"},
				{scanner.ScannerDLP, reverseBodySecretPrefix + names + "; request body contains prompt injection: phrase"},
			} {
				guidance, ok := scanner.GuidanceForResult(tc.label, tc.reason)
				if !ok || !guidance.Immutable || strings.Contains(guidance.OperatorKnob, "suppress:") {
					t.Errorf("expected fixed-limit guidance for %q", tc.reason)
				}
			}
		}
	}
}

func TestRefusalWordingHelpers(t *testing.T) {
	note := scanner.TextDLPMatch{PatternName: refusalNote, Warn: true}
	key := scanner.TextDLPMatch{PatternName: "Example Key"}
	keyWarning := scanner.TextDLPMatch{PatternName: "Example Key", Warn: true}
	unreadEnding := "RAR upload not fully read; " + scanner.IncompleteFileGovernedSuffix
	noteUnread := "RAR upload not fully read; warning only: Example Note; " + scanner.IncompleteFileGovernedSuffix
	phrase := []scanner.ResponseMatch{{PatternName: refusalPhrase}}
	address := []addressprotect.Finding{{Explanation: "lookalike"}}
	for _, tt := range []struct {
		name         string
		result       BodyScanResult
		reason, want string
	}{
		{"secret and note", BodyScanResult{DLPMatches: []scanner.TextDLPMatch{note, key}}, bodySecretPrefix + "Example Note, Example Key", bodySecretPrefix + "Example Key; warning only: Example Note"},
		{"pattern found both ways", BodyScanResult{DLPMatches: []scanner.TextDLPMatch{keyWarning, key}}, bodySecretPrefix + "Example Key", bodySecretPrefix + "Example Key"},
		{"reverse", BodyScanResult{DLPMatches: []scanner.TextDLPMatch{key, note}}, "DLP: Example Key, Example Note", "DLP: Example Key; warning only: Example Note"},
		{"secret, note and unread", BodyScanResult{DLPMatches: []scanner.TextDLPMatch{key, note}}, bodySecretPrefix + "Example Key, Example Note; " + unreadEnding, bodySecretPrefix + "Example Key; warning only: Example Note; " + unreadEnding},
		{"note and unread", BodyScanResult{DLPMatches: []scanner.TextDLPMatch{note}}, bodySecretPrefix + "Example Note; " + unreadEnding, noteUnread},
		{"note, phrase and unread", BodyScanResult{DLPMatches: []scanner.TextDLPMatch{note}, InjectionMatches: phrase}, bodySecretPrefix + "Example Note; " + unreadEnding, "request body contains prompt injection: Example Phrase; " + noteUnread},
		{"note and address", BodyScanResult{DLPMatches: []scanner.TextDLPMatch{note}, AddressFindings: address}, bodySecretPrefix + "Example Note", "address poisoning detected: lookalike; warning only: Example Note"},
		{"note and entropy", BodyScanResult{DLPMatches: []scanner.TextDLPMatch{note}, EntropyFinding: &ContentEntropyFinding{Entropy: 5, Threshold: 4.5, Length: 100}}, bodySecretPrefix + "Example Note", bodyEntropyReason(BodyScanResult{EntropyFinding: &ContentEntropyFinding{Entropy: 5, Threshold: 4.5, Length: 100}}) + "; warning only: Example Note"},
		{"note, unread and warn-route entropy", BodyScanResult{DLPMatches: []scanner.TextDLPMatch{note}, FileInspectionBlock: true, EntropyAction: config.ActionWarn, EntropyFinding: &ContentEntropyFinding{Entropy: 5, Threshold: 4.5, Length: 100}}, bodySecretPrefix + "Example Note; " + unreadEnding, noteUnread},
		{"note, unread and warn-only address", BodyScanResult{DLPMatches: []scanner.TextDLPMatch{note}, FileInspectionBlock: true, AddressFindings: []addressprotect.Finding{{Explanation: "lookalike", Action: config.ActionWarn}}}, bodySecretPrefix + "Example Note; " + unreadEnding, noteUnread},
		{"note with warn then block address", BodyScanResult{DLPMatches: []scanner.TextDLPMatch{note}, AddressFindings: []addressprotect.Finding{{Explanation: "unknown addr", Action: config.ActionWarn}, {Explanation: "lookalike addr", Action: config.ActionBlock}}}, bodySecretPrefix + "Example Note", "address poisoning detected: lookalike addr; warning only: Example Note"},
		{"note only", BodyScanResult{DLPMatches: []scanner.TextDLPMatch{note}}, bodySecretPrefix + "Example Note", "warning only: Example Note"},
		{"other reason", BodyScanResult{DLPMatches: []scanner.TextDLPMatch{note}}, "something else", "something else; warning only: Example Note"},
		{"already noted", BodyScanResult{DLPMatches: []scanner.TextDLPMatch{note}}, "something else; warning only: Example Note", "something else; warning only: Example Note"},
	} {
		if got := tt.result.refusalText(tt.reason, "", nil); got != tt.want {
			t.Errorf("%s: text = %q, want %q", tt.name, got, tt.want)
		}
	}
	failed := BodyScanResult{ScanError: "limit reached"}
	unread := "RAR upload not fully read; " + scanner.IncompleteFileGovernedSuffix
	for reason, want := range map[string]string{
		"":        "request body scan failed: limit reached",
		"found X": "found X; request body scan failed: limit reached",
		"request body scan failed: limit reached": "request body scan failed: limit reached",
		unread: "RAR upload not fully read; request body scan failed: limit reached; " + scanner.IncompleteFileGovernedSuffix,
	} {
		if got := failed.withScanFailure(reason); got != want {
			t.Errorf("withScanFailure(%q) = %q, want %q", reason, got, want)
		}
	}
	if got := (BodyScanResult{}).withScanFailure("found X"); got != "found X" {
		t.Errorf("finished scan changed the reason: %q", got)
	}
	// Nothing here enforces, so an escalated warning still names the secret.
	warnCfg := refusalConfig()
	warnCfg.RequestBodyScanning.Action = config.ActionWarn
	escalated := BodyScanResult{DLPMatches: []scanner.TextDLPMatch{
		{PatternName: refusalNote, Warn: true},
		{PatternName: "Custom Token", Severity: config.SeverityHigh},
	}}
	escalatedReason := bodySecretPrefix + refusalNote + ", Custom Token"
	if got, want := escalated.refusalText(escalatedReason, "api.vendor.example", warnCfg), bodySecretPrefix+"Custom Token; warning only: "+refusalNote; got != want {
		t.Errorf("escalated warning = %q, want %q", got, want)
	}
	// A failed scan stopped this one, so the configured warning did not.
	escalated.ScanError = "context canceled"
	if got, want := escalated.refusalText(escalatedReason, "api.vendor.example", warnCfg), "warning only: "+refusalNote+", Custom Token; request body scan failed: context canceled"; got != want {
		t.Errorf("failed scan = %q, want %q", got, want)
	}
	// In audit mode (enforce: false), a non-core block pattern does not enforce
	// when a failed scan stops the request.
	auditCfg := refusalConfig()
	enforceOff := false
	auditCfg.Enforce = &enforceOff
	auditCfg.DLP.Patterns = append(auditCfg.DLP.Patterns, config.DLPPattern{Name: "Custom Token", Regex: `tok-\d{4}`, Severity: config.SeverityHigh, Action: config.ActionBlock})
	auditResult := BodyScanResult{
		DLPMatches: []scanner.TextDLPMatch{{PatternName: "Custom Token", Severity: config.SeverityHigh}},
		ScanError:  "limit reached",
	}
	if got, want := auditResult.refusalText(bodySecretPrefix+"Custom Token", "api.vendor.example", auditCfg), "warning only: Custom Token; request body scan failed: limit reached"; got != want {
		t.Errorf("audit mode failed scan = %q, want %q", got, want)
	}
	// A memory-stop refusal keeps warn-only DLP patterns as warnings and preserves
	// request-memory remediation guidance.
	memCfg := refusalConfig()
	memCfg.DLP.Patterns = append(memCfg.DLP.Patterns, config.DLPPattern{Name: "Review Marker", Regex: `rev-\d{4}`, Severity: config.SeverityHigh, Action: config.ActionBlock})
	memCfg.RequestBodyScanning.PatternActions = map[string]string{"Review Marker": config.ActionWarn}
	memResult := requestMemoryResult(BodyScanResult{DLPMatches: []scanner.TextDLPMatch{{PatternName: "Review Marker", Severity: config.SeverityHigh}}})
	memText := memResult.refusalText(memResult.Reason, "api.vendor.example", memCfg)
	if want := scanner.RequestMemoryReason + "; warning only: Review Marker"; memText != want {
		t.Errorf("memory stop = %q, want %q", memText, want)
	}
	if !scanner.IsUnreadBodyReason(memText) {
		t.Errorf("memory stop with warning note lost unread classification: %q", memText)
	}
	// The warning keeps the refusal on a finding label, not the parser one.
	if layer := bodyFailureLayer(memResult, nil); layer != "" {
		t.Errorf("memory stop with a warning has failure layer %q", layer)
	}
	for _, label := range []string{scannerLabelBodyDLP, scanner.ScannerDLP, scannerLabelBodyPromptInjection, scanner.ScannerParser} {
		w := httptest.NewRecorder()
		setBodyResultHint(w, label, memText)
		if hint := w.Header().Get("X-Pipelock-Hint"); !strings.Contains(hint, "ceiling") || strings.Contains(hint, "secret") {
			t.Errorf("%s: memory-stop hint = %q", label, hint)
		}
		if guidance, ok := scanner.GuidanceForResult(label, memText); !ok || !strings.Contains(guidance.OperatorKnob, "memory") {
			t.Errorf("%s: memory-stop guidance lost after note: %+v ok=%v", label, guidance, ok)
		}
	}
	// An inspection-limit match with empty ScanError must not be appended as a
	// secret, while a real secret beside that limit still appears.
	limitOnly := BodyScanResult{DLPMatches: []scanner.TextDLPMatch{{PatternName: scanner.UninspectableJSONNumberPattern}}}
	if got := limitOnly.refusalText("JSON number exceeds exponent limit", "api.vendor.example", refusalConfig()); strings.Contains(got, bodySecretPrefix) {
		t.Errorf("inspection limit with empty ScanError called a secret: %q", got)
	}
	limitAndSecret := BodyScanResult{DLPMatches: []scanner.TextDLPMatch{
		{PatternName: scanner.UninspectableJSONNumberPattern},
		{PatternName: "AWS Access ID", Severity: config.SeverityCritical},
	}}
	if got, want := limitAndSecret.refusalText("JSON number exceeds exponent limit", "api.vendor.example", refusalConfig()), "JSON number exceeds exponent limit; "+bodySecretPrefix+"AWS Access ID"; got != want {
		t.Errorf("limit plus secret = %q, want %q", got, want)
	}
	// An adaptively escalated prompt-only warning (no other blocking cause) must
	// keep naming the phrase rather than relabeling it as warning-only.
	promptOnly := BodyScanResult{InjectionMatches: phrase}
	promptReason := "request body contains prompt injection: " + refusalPhrase
	if got := promptOnly.refusalText(promptReason, "api.vendor.example", warnCfg); got != promptReason {
		t.Errorf("escalated prompt-only warning = %q, want %q", got, promptReason)
	}
	noted := appendReasonNote(unread, "warning only: "+refusalNote)
	if !scanner.IsUnreadBodyReason(noted) {
		t.Errorf("warning hid the unread upload: %s", noted)
	}
	guidance, ok := scanner.GuidanceForResult(scanner.ScannerBodyDLP, noted)
	if !ok || !strings.Contains(guidance.AgentReason, "could not be fully read") {
		t.Errorf("unread guidance = %+v ok=%v", guidance, ok)
	}
	limitReason := bodySecretPrefix + scanner.UninspectableJSONNumberPattern + "; warning only: " + refusalNote
	limitGuidance, ok := scanner.GuidanceForResult(scanner.ScannerBodyDLP, limitReason)
	if !ok || !limitGuidance.Immutable || !strings.Contains(limitGuidance.AgentReason, "JSON") {
		t.Errorf("inspection-limit guidance = %+v ok=%v", limitGuidance, ok)
	}
	// A configured name can hold the separator the notes use.
	named := bodySecretPrefix + "Acme; Production, " + scanner.UninspectableEncodedContentPattern
	for _, reason := range []string{named, named + "; warning only: " + refusalNote, named + "; compressed content (zstd) cannot be inspected; " + scanner.IncompleteFileGovernedSuffix} {
		if guidance, ok := scanner.GuidanceForResult(scanner.ScannerBodyDLP, reason); !ok || !guidance.Immutable {
			t.Errorf("guidance for %q = %+v ok=%v", reason, guidance, ok)
		}
	}
	for in, want := range map[string][2]string{
		"Acme; Production": {"Acme; Production", ""},
		"Acme; Production; warning only: A; request body scan failed: x": {"Acme; Production", "warning only: A; request body scan failed: x"},
		"A; request body scan failed: x":                                 {"A", "request body scan failed: x"},
	} {
		if names, notes := scanner.CutRefusalNotes(in); names != want[0] || notes != want[1] {
			t.Errorf("CutRefusalNotes(%q) = %q, %q", in, names, notes)
		}
	}
	reverseLimit := "DLP: " + scanner.UninspectableJSONNumberPattern + "; warning only: " + refusalNote
	reverseGuidance, ok := scanner.GuidanceForResult(scanner.ScannerDLP, reverseLimit)
	if !ok || !reverseGuidance.Immutable {
		t.Errorf("reverse inspection-limit guidance = %+v ok=%v", reverseGuidance, ok)
	}
}

func TestWebSocketInspectionLimitReason(t *testing.T) {
	for _, enabled := range []bool{true, false} {
		got := refuseTuned(t, "websocket", "[1e10001]", nil, func(cfg *config.Config) {
			cfg.RequestBodyScanning.Enabled = enabled
		})
		if !strings.Contains(got, scanner.RequestBodyInspectionLimitPrefix+scanner.UninspectableJSONNumberPattern) ||
			strings.Contains(got, bodySecretPrefix) || strings.Contains(got, "T1048") || !strings.Contains(got, audit.BlockClassInfrastructureError) {
			t.Errorf("expected a limit-only WebSocket refusal, got %s", got)
		}
	}
}

func TestWebSocketTextLimitKeepsFinding(t *testing.T) {
	got := refuseTuned(t, "websocket", `["team-note-4821",1e10001]`, nil, func(cfg *config.Config) {
		cfg.RequestBodyScanning.Enabled = false
	})
	if !strings.Contains(got, refusalNote) || !strings.Contains(got, "T1048") || strings.Contains(got, audit.BlockClassInfrastructureError) {
		t.Errorf("expected the WebSocket finding alongside the limit, got %s", got)
	}
}

func TestWebSocketTextLimitKeepsAddressFinding(t *testing.T) {
	got := refuseTuned(t, "websocket", "["+testPoisonedETHAddr+",1e10001]", nil, func(cfg *config.Config) {
		cfg.RequestBodyScanning.Enabled = false
		cfg.AddressProtection.Enabled = true
		cfg.AddressProtection.Action = config.ActionBlock
		cfg.AddressProtection.UnknownAction = config.ActionAllow
		cfg.AddressProtection.Similarity.PrefixLength = 4
		cfg.AddressProtection.Similarity.SuffixLength = 4
		cfg.AddressProtection.AllowedAddresses = []string{"0x742d35cc6634c0532925a3b844bc9e7595f2bd3e"}
		eth := true
		cfg.AddressProtection.Chains.ETH = &eth
	})
	if !strings.Contains(got, scanner.UninspectableJSONNumberPattern) || !strings.Contains(got, "T1048") || strings.Contains(got, audit.BlockClassInfrastructureError) {
		t.Errorf("expected the address finding to retain threat attribution alongside the limit, got %s", got)
	}
}

func TestBodyBlockDetailUnread(t *testing.T) {
	for _, result := range []BodyScanResult{
		{UnscannedEncoding: true},
		{FileInspectionIncomplete: "unread upload", FileInspectionBlock: true},
	} {
		if got := bodyFailureLayer(result, []byte("body")); got != scanner.ScannerParser {
			t.Errorf("unread layer = %q", got)
		}
		if got := bodyBlockDetail(result).Class; got != audit.BlockClassInfrastructureError {
			t.Errorf("unread body class = %q", got)
		}
		result.DLPMatches = []scanner.TextDLPMatch{{PatternName: refusalNote, Warn: true}}
		if got := bodyBlockDetail(result).Class; got != "" {
			t.Errorf("lost warning alongside unread body, class = %q", got)
		}
	}
}

func TestWebSocketCrossMessageLimitWarning(t *testing.T) {
	for _, tc := range []struct {
		name                      string
		suppress, audience, limit bool
	}{
		{"mixed", false, false, true},
		{"suppressed", true, false, true},
		{"allowed destination", false, true, true},
		{"warning only", false, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := refusalConfig()
			cfg.RequestBodyScanning.Enabled = false
			cfg.DLP.Patterns = append(cfg.DLP.Patterns, config.DLPPattern{Name: wsSuppressedPattern, Regex: "1e10001", Severity: config.SeverityLow, Action: config.ActionWarn})
			if tc.audience {
				cfg.DLP.Patterns[len(cfg.DLP.Patterns)-1].CredentialAudienceHosts = []string{"socket.vendor.example"}
			}
			if tc.suppress {
				cfg.Suppress = []config.SuppressEntry{{Rule: wsSuppressedPattern, Path: wsAllowedTarget}}
			}
			relay, _ := newWebSocketFrameSuppressionRelay(t, cfg, wsAllowedTarget)
			log, buf := newCancelAuditLogger(t)
			tail, msg := []byte("[1e10"), []byte("001]")
			if !tc.limit {
				tail, msg = []byte(`["1e10`), []byte(`001"]`)
			}
			if got := relay.scanClientCrossMessageText(t.Context(), log, tail, msg); got != tc.limit {
				t.Fatalf("blocked = %v, want %v", got, tc.limit)
			}
			noFinding := tc.suppress || tc.audience
			if tc.limit && (strings.Contains(buf.String(), "T1048") == noFinding ||
				strings.Contains(buf.String(), audit.BlockClassInfrastructureError) != noFinding) {
				t.Errorf("unexpected cross-message classification: %s", buf.String())
			}
		})
	}
}

// A scan the proxy stopped for its own memory limit read nothing to report.
func TestBodyBlockDetailMemoryStop(t *testing.T) {
	stopped := requestMemoryResult(BodyScanResult{})
	if got := bodyFailureLayer(stopped, nil); got != scanner.ScannerParser {
		t.Errorf("memory stop layer = %q", got)
	}
	if got := bodyBlockDetail(stopped).Class; got != audit.BlockClassInfrastructureError {
		t.Errorf("memory stop class = %q", got)
	}
	for name, partial := range map[string]BodyScanResult{
		"entropy": {EntropyFinding: &ContentEntropyFinding{}},
		"warning": {DLPMatches: []scanner.TextDLPMatch{{PatternName: refusalNote, Warn: true}}},
		"secret":  {DLPMatches: []scanner.TextDLPMatch{{PatternName: refusalNote}}},
		"address": {AddressFindings: []addressprotect.Finding{{Explanation: "lookalike"}}},
		"phrase":  {InjectionMatches: []scanner.ResponseMatch{{PatternName: refusalNote}}},
	} {
		if got := bodyBlockDetail(requestMemoryResult(partial)).Class; got != "" {
			t.Errorf("%s: lost finding alongside memory stop, class = %q", name, got)
		}
	}
}
