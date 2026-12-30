// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"context"
	"fmt"
	"net/http"
	"reflect"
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

func smallDecodeRetryBody() string {
	return strings.Repeat("!", 275<<10) + `\u005cu0021!%2521!&amp;#33;!=3D21!+ACs-ACE-! retry-warning! retry-drop!`
}

func TestRequestDecodeRetryPublishesOnce(t *testing.T) {
	cfg := testScannerConfig()
	cfg.DLP.ScanEnv = false
	cfg.DLP.Patterns = append(cfg.DLP.Patterns,
		config.DLPPattern{Name: "Retry warning", Regex: `retry-warning`, Severity: config.SeverityLow, Action: config.ActionWarn},
		config.DLPPattern{Name: "Retry drop", Regex: `retry-drop`, Severity: config.SeverityHigh})
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)
	body := smallDecodeRetryBody()
	req := BodyScanRequest{Body: strings.NewReader(body), ContentType: "text/plain", MaxBytes: 5 << 20, Scanner: sc, Action: config.ActionWarn, DisablePatterns: []string{"Retry drop"}}
	_, first := scanRequestBodyAttempt(t.Context(), req, &requestBodyInput{})
	if !retryBodyDecode(first, req) {
		t.Fatalf("fixture did not exhaust ordinary decoding: error=%q patterns=%v", first.ScanError, dlpMatchNames(first.DLPMatches))
	}
	var warnings, drops int
	sc.SetDLPWarnHook(func(context.Context, string, string) { warnings++ })
	req.OnDroppedDLP = func(scanner.TextDLPMatch, string) { drops++ }
	req.Body = strings.NewReader(body)
	expandedBody, expanded := scanRequestBodyAttempt(t.Context(), req, &requestBodyInput{expanded: true})
	if isFailClosedBodyResult(expanded, expandedBody) || expanded.ScanError != "" || drops == 0 || warnings == 0 {
		t.Fatalf("expanded control: clean=%v error=%q drops=%d warnings=%d", expanded.Clean, expanded.ScanError, drops, warnings)
	}
	wantWarnings, wantDrops := warnings, drops
	warnings, drops = 0, 0
	req.Body = strings.NewReader(body)
	gotBody, got := scanRequestBody(t.Context(), req)
	if isFailClosedBodyResult(got, gotBody) || got.ScanError != "" || warnings != wantWarnings || drops != wantDrops {
		t.Fatalf("retry: clean=%v error=%q warnings=%d/%d drops=%d/%d", got.Clean, got.ScanError, warnings, wantWarnings, drops, wantDrops)
	}
}

func TestRequestDecodeRetryKeepsBlockingFinding(t *testing.T) {
	cfg := testScannerConfig()
	cfg.DLP.ScanEnv = false
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)
	body := smallDecodeRetryBody() + " " + fakeGitHubToken()
	req := BodyScanRequest{Body: strings.NewReader(body), ContentType: "text/plain", MaxBytes: 5 << 20, Scanner: sc, Action: config.ActionBlock}
	_, first := scanRequestBodyAttempt(t.Context(), req, &requestBodyInput{})
	if retryBodyDecode(first, req) || !scanner.HasInspectionLimit(first.DLPMatches) && first.ScanError != "injection inspection incomplete: decoding limit reached" || len(first.DLPMatches) == 0 {
		t.Fatal("fixture must keep its blocking finding and exhaustion")
	}
	req.Body = strings.NewReader(body)
	_, got := scanRequestBody(t.Context(), req)
	if got.Reason != first.Reason || got.ScanError != first.ScanError || !reflect.DeepEqual(dlpMatchNames(got.DLPMatches), dlpMatchNames(first.DLPMatches)) {
		t.Fatal("retry changed the existing block reason")
	}
}

func TestRequestDecodeRetrySkipsWebSocketMessages(t *testing.T) {
	cfg := testScannerConfig()
	cfg.DLP.ScanEnv = false
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)
	for surface, incomplete := range map[string]bool{"": false, "websocket_frame": true, "websocket_binary": true} {
		req := BodyScanRequest{Body: strings.NewReader(smallDecodeRetryBody()), ContentType: "text/plain", MaxBytes: 5 << 20, Scanner: sc, Action: config.ActionWarn, AudienceSurface: surface}
		_, got := scanRequestBody(t.Context(), req)
		if stopped := got.ScanError != "" || scanner.HasInspectionLimit(got.DLPMatches); stopped != incomplete {
			t.Errorf("surface=%q stopped at the ordinary limit=%v, want %v", surface, stopped, incomplete)
		}
	}
}

func TestRequestDecodeRetryReleasesFirstAdmission(t *testing.T) {
	cfg := testScannerConfig()
	cfg.DLP.ScanEnv = false
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)
	q := newRequestScans(1<<30, 0)
	q.live = quietMemory
	useRequestScans(t, q)
	_, release, err := q.admit(scanner.WithRequestBodyDecodeBudget(t.Context()), 5<<20)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	results := make(chan BodyScanResult, 1)
	go func() {
		_, result := scanRequestBody(ctx, BodyScanRequest{Body: strings.NewReader(smallDecodeRetryBody()), ContentType: "text/plain", MaxBytes: 5 << 20, Scanner: sc, Action: config.ActionWarn})
		results <- result
	}()
	waitQueued(t, q, &q.large, 1)
	q.mu.Lock()
	ordinary := q.ordinary.used
	charge := q.large.waiting[0].charge
	q.mu.Unlock()
	if ordinary != 0 || charge != q.large.size {
		t.Errorf("retry held ordinary charge %d or missed expanded charge %d", ordinary, charge)
	}
	cancel()
	result := <-results
	if result.Clean || result.ScanError != context.Canceled.Error() {
		t.Fatalf("queued retry did not cancel: clean=%v error=%q", result.Clean, result.ScanError)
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
	_, release, err := q.admit(scanner.WithRequestBodyDecodeBudget(t.Context()), 5<<20)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	for _, auditMode := range []bool{false, true} {
		for _, action := range []string{config.ActionBlock, config.ActionWarn, config.ActionAsk, config.ActionStrip} {
			t.Run(fmt.Sprintf("audit_%v/%s", auditMode, action), func(t *testing.T) {
				callbacks := 0
				body, r := scanRequestBodyWithin(t.Context(), BodyScanRequest{Body: strings.NewReader(strings.Repeat("!", expandedRequestMinBytes+1)), ContentType: "text/plain", MaxBytes: 5 << 20, Scanner: sc, Action: action, AuditMode: auditMode, OnCredentialAudienceAllows: func([]scanner.CredentialAudienceAllow) error { callbacks++; return nil }}, 10*time.Millisecond)
				if auditMode {
					if len(body) != expandedRequestMinBytes+1 || r.Clean || r.Action != config.ActionWarn || r.InspectionIncomplete != errRequestScanTimeout.Error() || !r.observed.incomplete || callbacks != 0 {
						t.Fatalf("audit deadline: clean=%v action=%q reason=%q", r.Clean, r.Action, r.Reason)
					}
					return
				}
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

func TestRequestExpandedBodyThreshold(t *testing.T) {
	cfg := testScannerConfig()
	cfg.DLP.ScanEnv = false
	cfg.DLP.Patterns = append(cfg.DLP.Patterns, config.DLPPattern{Name: "Threshold marker", Regex: `threshold-marker`, Severity: config.SeverityHigh})
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)
	q := newRequestScans(1<<30, 0)
	q.live = quietMemory
	useRequestScans(t, q)
	for _, tc := range []struct {
		size             int
		surface          string
		ordinary, charge int64
	}{
		{size: expandedRequestMinBytes, ordinary: expandedRequestMinBytes * requestScanCost},
		{size: expandedRequestMinBytes + 1, charge: q.large.size},
		// WebSocket messages keep the ordinary decoding limits at any size.
		{size: expandedRequestMinBytes + 1, surface: "websocket_frame", ordinary: (expandedRequestMinBytes + 1) * requestScanCost},
		{size: expandedRequestMinBytes + 1, surface: "websocket_binary", ordinary: (expandedRequestMinBytes + 1) * requestScanCost},
	} {
		size := tc.size
		body := strings.Repeat("!", size-len("threshold-marker")) + "threshold-marker"
		called := false
		_, r := scanRequestBody(t.Context(), BodyScanRequest{Body: strings.NewReader(body), ContentType: "text/plain", MaxBytes: 5 << 20, Scanner: sc, AudienceSurface: tc.surface, Action: config.ActionBlock, DisablePatterns: []string{"Threshold marker"}, OnDroppedDLP: func(scanner.TextDLPMatch, string) {
			called = true
			q.mu.Lock()
			defer q.mu.Unlock()
			if q.ordinary.used != tc.ordinary || q.large.used != tc.charge {
				t.Errorf("size=%d surface=%q charged ordinary=%d large=%d", size, tc.surface, q.ordinary.used, q.large.used)
			}
		}})
		if !r.Clean || !called {
			t.Fatal("threshold control was not fully scanned")
		}
	}
}

func TestRequestDecodeRetryPreservesCallerPolicy(t *testing.T) {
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
			if got := retryBodyDecode(result, req); got != tc.want {
				t.Fatalf("retry=%v, want %v", got, tc.want)
			}
			if result.Reason != "original refusal" || len(result.DLPMatches) != 1 {
				t.Fatal("retry decision mutated the original finding")
			}
		})
	}
}

func TestRequestDecodeRetryWordingPolicy(t *testing.T) {
	for _, action := range []string{config.ActionBlock, config.ActionWarn} {
		for _, enforce := range []bool{false, true} {
			cfg := config.Defaults()
			cfg.Enforce = &enforce
			cfg.RequestBodyScanning.Action = action
			cfg.RequestBodyScanning.TrustedHosts = []string{"api.vendor.example"}
			result := BodyScanResult{ScanError: "injection inspection incomplete: decoding limit reached", InjectionMatches: []scanner.ResponseMatch{{PatternName: "Synthetic wording"}}}
			req := BodyScanRequest{policy: cfg, Action: action, AuditMode: !enforce, Host: "api.vendor.example"}
			want := !shouldHardBlockBodyPromptInjection(result, req.Host, cfg)
			if got := retryBodyDecode(result, req); got != want {
				t.Fatalf("action=%s enforce=%v retry=%v want=%v", action, enforce, got, want)
			}
		}
	}
}
