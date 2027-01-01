// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/audit"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/redact"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
	"github.com/luckyPipewrench/pipelock/internal/session"
	"github.com/luckyPipewrench/pipelock/internal/testwait"
)

// denseDecodeBody has one text that reaches the decoding limit when it is read in
// one piece.
func denseDecodeBody() string {
	return strings.Repeat("!", 275<<10) + `\u005cu0021!%2521!&amp;#33;!=3D21!+ACs-ACE-! section-warning! section-drop!`
}

func TestRequestSectionsPublishFindingsOnce(t *testing.T) {
	cfg := testScannerConfig()
	cfg.DLP.ScanEnv = false
	cfg.DLP.Patterns = append(cfg.DLP.Patterns,
		config.DLPPattern{Name: "Section warning", Regex: `section-warning`, Severity: config.SeverityLow, Action: config.ActionWarn},
		config.DLPPattern{Name: "Section drop", Regex: `section-drop`, Severity: config.SeverityHigh})
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)
	if !sc.ScanResponseOutbound(t.Context(), denseDecodeBody()).InspectionIncomplete {
		t.Fatal("fixture must reach the limit in one piece")
	}
	for _, surface := range []string{"", "websocket_frame", "websocket_binary"} {
		if raceEnabled && surface != "" {
			break
		}
		var warnings, drops int
		sc.SetDLPWarnHook(func(context.Context, string, string) { warnings++ })
		scanRequestBody(t.Context(), BodyScanRequest{
			Body: strings.NewReader("plain words section-warning"), ContentType: "text/plain", MaxBytes: 5 << 20, Scanner: sc, AudienceSurface: surface, Action: config.ActionBlock,
		})
		single := warnings
		warnings = 0
		body, got := scanRequestBody(t.Context(), BodyScanRequest{
			Body: strings.NewReader(denseDecodeBody()), ContentType: "text/plain", MaxBytes: 5 << 20, Scanner: sc, AudienceSurface: surface,
			Action: config.ActionBlock, DisablePatterns: []string{"Section drop"}, OnDroppedDLP: func(scanner.TextDLPMatch, string) { drops++ },
		})
		if isFailClosedBodyResult(got, body) || got.ScanError != "" || drops != 1 || single == 0 || warnings != single || scanner.HasInspectionLimit(got.DLPMatches) {
			t.Errorf("surface=%q error=%q patterns=%v drops=%d warnings=%d, want %d", surface, got.ScanError, dlpMatchNames(got.DLPMatches), drops, warnings, single)
		}
	}
}

func TestRequestSectionsKeepBlockingFinding(t *testing.T) {
	cfg := testScannerConfig()
	cfg.DLP.ScanEnv = false
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)
	for _, body := range []string{denseDecodeBody() + " " + fakeGitHubToken(), fakeGitHubToken() + " " + denseDecodeBody()} {
		_, got := scanRequestBody(t.Context(), BodyScanRequest{Body: strings.NewReader(body), ContentType: "text/plain", MaxBytes: 5 << 20, Scanner: sc, Action: config.ActionBlock})
		if got.Clean || got.Action != config.ActionBlock || scanner.HasInspectionLimit(got.DLPMatches) || !strings.Contains(strings.Join(dlpMatchNames(got.DLPMatches), ","), "GitHub") {
			t.Fatalf("clean=%v error=%q patterns=%v", got.Clean, got.ScanError, dlpMatchNames(got.DLPMatches))
		}
	}
}

func TestRequestOrdinaryBodiesKeepAdmissionAndConcurrency(t *testing.T) {
	cfg := testScannerConfig()
	cfg.DLP.ScanEnv = false
	cfg.DLP.Patterns = append(cfg.DLP.Patterns, config.DLPPattern{Name: "Admission marker", Regex: `admission-marker`, Severity: config.SeverityHigh})
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)
	q := newRequestScans(1<<30, 0)
	q.live = quietMemory
	useRequestScans(t, q)
	arrived := make(chan struct{}, 3)
	release := make(chan struct{})
	results := make(chan BodyScanResult, 3)
	sizes := []int{100 << 10, 900 << 10, 900 << 10}
	for _, size := range sizes {
		body := strings.Repeat("!", size-len("admission-marker")) + "admission-marker"
		go func() {
			_, r := scanRequestBody(t.Context(), BodyScanRequest{Body: strings.NewReader(body), ContentType: "text/plain", MaxBytes: 5 << 20, Scanner: sc, Action: config.ActionBlock, DisablePatterns: []string{"Admission marker"}, OnDroppedDLP: func(scanner.TextDLPMatch, string) { arrived <- struct{}{}; <-release }})
			results <- r
		}()
	}
	defer func() {
		close(release)
		for range sizes {
			if r := <-results; !r.Clean {
				t.Errorf("ordinary body refused: %s", r.Reason)
			}
		}
	}()
	for range sizes {
		select {
		case <-arrived:
		case <-time.After(testwait.Deadline(10 * time.Second)):
			t.Fatal("ordinary requests did not run concurrently")
		}
	}
	q.mu.Lock()
	ordinary, large := q.ordinary.used, q.large.used
	q.mu.Unlock()
	want := int64((100+900+900)<<10) * requestScanCost
	if ordinary != want || large != 0 {
		t.Fatalf("ordinary=%d want=%d large=%d", ordinary, want, large)
	}
}

func TestRequestScanDeadlineAllModes(t *testing.T) {
	if requestBodyScanTimeout != 5*time.Minute {
		t.Fatal("request deadline changed")
	}
	cfg := testScannerConfig()
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)
	q := newRequestScans(1<<30, 0)
	q.live = quietMemory
	useRequestScans(t, q)
	_, release, err := q.admit(t.Context(), 32<<20)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	for _, auditMode := range []bool{false, true} {
		for _, action := range []string{config.ActionBlock, config.ActionWarn, config.ActionAsk, config.ActionStrip} {
			t.Run(fmt.Sprintf("audit_%v/%s", auditMode, action), func(t *testing.T) {
				callbacks := 0
				body, r := scanRequestBodyWithin(t.Context(), BodyScanRequest{Body: strings.NewReader(strings.Repeat("!", 3<<20)), ContentType: "text/plain", MaxBytes: 5 << 20, Scanner: sc, Action: action, AuditMode: auditMode, OnCredentialAudienceAllows: func([]scanner.CredentialAudienceAllow) error { callbacks++; return nil }}, 10*time.Millisecond)
				if body != nil || r.Clean || r.Reason != errRequestScanTimeout.Error() || r.ScanError != r.Reason || bodyResultHasFinding(r) || !r.observed.incomplete || callbacks != 0 {
					t.Fatalf("deadline result: clean=%v reason=%q error=%q", r.Clean, r.Reason, r.ScanError)
				}
				if bodyRefusalSignal(r, session.SignalBlock) != session.WordingRefusalSignal() {
					t.Fatal("timeout increased adaptive risk")
				}
				if bodyFailureLayer(r, body) != scanner.ScannerContext || bodyBlockDetail(r).Class != audit.BlockClassInfrastructureError || requestBodyRefusalStatus(r) != http.StatusServiceUnavailable {
					t.Fatal("deadline became a policy block")
				}
			})
		}
	}
}

func TestRequestScanDeadlineStopsWalk(t *testing.T) {
	cfg := testScannerConfig()
	cfg.DLP.ScanEnv = false
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)
	content := strings.Repeat(`\u005cu005cu005cu0041!`, (5<<20)/22)
	start := time.Now()
	body, r := scanRequestBodyWithin(t.Context(), BodyScanRequest{Body: strings.NewReader(content), ContentType: "text/plain", MaxBytes: 5 << 20, Scanner: sc, Action: config.ActionWarn}, 100*time.Millisecond)
	if body != nil || r.ScanError != errRequestScanTimeout.Error() || bodyResultHasFinding(r) || time.Since(start) > 3*time.Second {
		t.Fatalf("deadline did not stop the walk: error=%q elapsed=%v", r.ScanError, time.Since(start))
	}
}

// A deadline that arrives after a blocking finding must not erase it from the
// refusal, its status or its score. A finding that only warns blocks nothing,
// so the deadline stays the reason.
func TestRequestScanDeadlineKeepsBlockingFinding(t *testing.T) {
	cfg := testScannerConfig()
	cfg.DLP.ScanEnv = false
	cfg.DLP.Patterns = append(cfg.DLP.Patterns,
		config.DLPPattern{Name: "Deadline finding", Regex: `deadline-finding`, Severity: config.SeverityHigh},
		config.DLPPattern{Name: "Deadline trigger", Regex: `deadline-trigger`, Severity: config.SeverityHigh})
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)
	for _, action := range []string{config.ActionBlock, config.ActionWarn} {
		t.Run(action, func(t *testing.T) {
			ctx, cancel := context.WithCancelCause(t.Context())
			defer cancel(nil)
			body, r := scanRequestBody(ctx, BodyScanRequest{
				Body: strings.NewReader("deadline-finding deadline-trigger"), ContentType: "text/plain", MaxBytes: 1 << 20,
				Scanner: sc, Action: action, DisablePatterns: []string{"Deadline trigger"},
				OnDroppedDLP: func(scanner.TextDLPMatch, string) { cancel(errRequestScanTimeout) },
			})
			if body != nil || r.Clean || r.Action != config.ActionBlock {
				t.Fatal("expired scan returned a body to forward")
			}
			blocked := action == config.ActionBlock
			if bodyResultHasFinding(r) != blocked || (r.ScanError == errRequestScanTimeout.Error()) == blocked {
				t.Fatalf("finding kept=%v error=%q, want blocking=%v", bodyResultHasFinding(r), r.ScanError, blocked)
			}
			wantStatus, wantSignal := http.StatusServiceUnavailable, session.WordingRefusalSignal()
			if blocked {
				wantStatus, wantSignal = http.StatusForbidden, session.SignalBlock
			}
			if requestBodyRefusalStatus(r) != wantStatus || bodyRefusalSignal(r, session.SignalBlock) != wantSignal {
				t.Fatalf("status=%d, want %d with its matching score", requestBodyRefusalStatus(r), wantStatus)
			}
		})
	}
}

// A completed finding settles a request whatever else could not be read.
func TestRequestCompletedFindingFollowsCallerPolicy(t *testing.T) {
	for _, tc := range []struct {
		name                                     string
		redacted, trusted, audit, override, core bool
		action                                   string
		want                                     bool
	}{
		{name: "raw critical", action: config.ActionWarn},
		{name: "untrusted redacted", redacted: true, action: config.ActionWarn},
		{name: "trusted redacted warning", redacted: true, trusted: true, action: config.ActionWarn, want: true},
		{name: "trusted redacted block", redacted: true, trusted: true, action: config.ActionBlock},
		{name: "ordinary audit", audit: true, action: config.ActionBlock, want: true},
		{name: "core audit", audit: true, core: true, action: config.ActionWarn},
		{name: "pattern warning", override: true, action: config.ActionBlock, want: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config.Defaults()
			enforce := !tc.audit
			cfg.Enforce = &enforce
			cfg.RequestBodyScanning.Action = tc.action
			pattern := "Synthetic critical finding"
			if tc.core {
				pattern = "GitHub Token"
			}
			if tc.trusted {
				cfg.RequestBodyScanning.TrustedHosts = []string{"api.vendor.example"}
			}
			if tc.override {
				cfg.RequestBodyScanning.PatternActions = map[string]string{pattern: config.ActionWarn}
			}
			result := BodyScanResult{
				Reason: "original refusal", ScanError: "injection inspection incomplete: decoding limit reached",
				RedactedDLPOnly: tc.redacted,
				DLPMatches:      []scanner.TextDLPMatch{{PatternName: pattern, Severity: config.SeverityCritical}},
			}
			if tc.redacted {
				result.RedactionReport = &redact.Report{Applied: true, TotalRedactions: 1}
			}
			req := BodyScanRequest{policy: cfg, AuditMode: tc.audit, Host: "api.vendor.example", Action: tc.action, PatternActions: cfg.RequestBodyScanning.PatternActions}
			if got := !completedFindingBlocks(result, req); got != tc.want {
				t.Fatalf("passes=%v, want %v", got, tc.want)
			}
			if result.Reason != "original refusal" || len(result.DLPMatches) != 1 {
				t.Fatal("the decision mutated the original finding")
			}
		})
	}
}

func TestRequestCompletedWordingFollowsCallerPolicy(t *testing.T) {
	for _, action := range []string{config.ActionBlock, config.ActionWarn} {
		for _, enforce := range []bool{false, true} {
			cfg := config.Defaults()
			cfg.Enforce = &enforce
			cfg.RequestBodyScanning.Action = action
			cfg.RequestBodyScanning.TrustedHosts = []string{"api.vendor.example"}
			result := BodyScanResult{ScanError: "injection inspection incomplete: decoding limit reached", InjectionMatches: []scanner.ResponseMatch{{PatternName: "Synthetic wording"}}}
			req := BodyScanRequest{policy: cfg, Action: action, AuditMode: !enforce, Host: "api.vendor.example"}
			want := shouldHardBlockBodyPromptInjection(result, req.Host, cfg)
			if got := completedFindingBlocks(result, req); got != want {
				t.Fatalf("action=%s enforce=%v blocks=%v want=%v", action, enforce, got, want)
			}
		}
	}
}
