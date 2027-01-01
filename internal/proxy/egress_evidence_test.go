// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/audit"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/contract/egresswriter"
	"github.com/luckyPipewrench/pipelock/internal/contract/proxydecision"
	"github.com/luckyPipewrench/pipelock/internal/egressevidence"
	"github.com/luckyPipewrench/pipelock/internal/envelope"
	"github.com/luckyPipewrench/pipelock/internal/metrics"
	"github.com/luckyPipewrench/pipelock/internal/receipt"
	"github.com/luckyPipewrench/pipelock/internal/receiptcontent"
	"github.com/luckyPipewrench/pipelock/internal/recorder"
	"github.com/luckyPipewrench/pipelock/internal/redact"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
	"github.com/luckyPipewrench/pipelock/internal/session"
)

func newTestReverseEgressSetup(t *testing.T, action string, requireReceipts bool) (
	*ReverseProxyHandler, *egresswriter.Run, string,
) {
	return newTestReverseEgressSetupWith(t, action, requireReceipts, nil)
}

func newTestReverseEgressSetupWith(t *testing.T, action string, requireReceipts bool, configure func(*config.Config)) (
	*ReverseProxyHandler, *egresswriter.Run, string,
) {
	t.Helper()
	upstreamSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	t.Cleanup(upstreamSrv.Close)
	upstreamURL, err := url.Parse(upstreamSrv.URL)
	if err != nil {
		t.Fatal(err)
	}

	cfg := config.Defaults()
	cfg.Internal = nil
	cfg.DLP.ScanEnv = false
	cfg.DLP.Patterns = append(cfg.DLP.Patterns, config.DLPPattern{
		Name:     "BenignMarker",
		Regex:    "BENIGN[_-]EGRESS[_-]MARKER",
		Severity: config.SeverityMedium,
	})
	cfg.RequestBodyScanning.Enabled = true
	cfg.RequestBodyScanning.Action = action
	cfg.RequestBodyScanning.ScanHeaders = true
	cfg.RequestBodyScanning.HeaderMode = config.HeaderModeAll
	cfg.FlightRecorder.Enabled = true
	cfg.FlightRecorder.RequireReceipts = requireReceipts
	if configure != nil {
		configure(cfg)
	}
	cfg.ApplyDefaults()
	cfg.DLP.Patterns = append(cfg.DLP.Patterns, audienceReceiptTestPattern("api.vendor.example"))

	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	recDir := t.TempDir()
	rec, err := recorder.NewWithScanner(recorder.Config{
		Enabled:         true,
		Dir:             recDir,
		Redact:          true,
		SignCheckpoints: true,
	}, sc, priv)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rec.Close() })

	reg, err := ReverseProxyEgressRegistry()
	if err != nil {
		t.Fatal(err)
	}
	run, err := egresswriter.NewRun(egresswriter.WriterConfig{
		Registry:   reg,
		Recorder:   rec,
		Session:    "egress",
		Principal:  "local",
		Actor:      "pipelock",
		PolicyHash: cfg.CanonicalPolicyHash(),
		Signer:     proxydecision.NewKeyedSigner(priv),
		PublicKey:  pub,
		// Allow for full scanner-backed receipt reconstruction under race instrumentation.
		Timeout:      time.Minute,
		MaxDecisions: 100,
		Authorize:    AuthorizeReverseEgressDecision(reg, cfg, sc, upstreamURL),
	}, egressevidence.HealthScope{
		Generation:    1,
		AgentID:       "local",
		SessionID:     ReverseProxyEgressScope,
		DestinationID: "rp:test",
	}, requireReceipts)
	if err != nil {
		t.Fatal(err)
	}

	var cfgPtr atomic.Pointer[config.Config]
	cfgPtr.Store(cfg)
	var scPtr atomic.Pointer[scanner.Scanner]
	scPtr.Store(sc)
	var runPtr atomic.Pointer[egresswriter.Run]
	runPtr.Store(run)

	rp := NewReverseProxy(upstreamURL, &cfgPtr, &scPtr, audit.NewNop(), metrics.New(), nil, nil, nil)
	rp.SetEgressEvidenceRun(&runPtr)
	return rp, run, recDir
}

func observeAllReverseSites(t *testing.T, run *egresswriter.Run, start, end time.Time) {
	t.Helper()
	scope := run.Scope()
	for _, site := range run.Registry().All() {
		if err := run.Observe(scope, egressevidence.CoverageSegment{
			SiteID: site.ID,
			Start:  start,
			End:    end,
			State:  egressevidence.CoverageComplete,
		}); err != nil {
			t.Fatalf("observe %s: %v", site.ID, err)
		}
	}
}

func readSignedReverseDecisions(t *testing.T, recDir, session string) []egressevidence.Decision {
	t.Helper()
	var decisions []egressevidence.Decision
	if err := recorder.WalkSessionHistory(recDir, session, func(e recorder.Entry) error {
		var env struct {
			Payload struct {
				Decision egressevidence.Decision `json:"decision"`
			} `json:"payload"`
		}
		if err := json.Unmarshal(e.RawDetail, &env); err == nil && env.Payload.Decision.DecisionID != "" {
			decisions = append(decisions, env.Payload.Decision)
		}
		return nil
	}); err != nil {
		t.Fatalf("walk session history: %v", err)
	}
	return decisions
}

func TestReverseProxyEgressEvidenceVerifiedAndMissing(t *testing.T) {
	t.Run("blocked_method", func(t *testing.T) {
		rp, run, dir := newTestReverseEgressSetup(t, config.ActionBlock, false)
		req := httptest.NewRequestWithContext(t.Context(), "BENIGN-EGRESS-MARKER", "/benign", nil)
		w := httptest.NewRecorder()
		rp.ServeHTTP(w, req)
		if w.Code != http.StatusForbidden {
			t.Fatalf("method status = %d, want 403", w.Code)
		}
		decisions := readSignedReverseDecisions(t, dir, run.Session())
		if len(decisions) != 2 || decisions[0].DecisionID != decisions[1].DecisionID ||
			decisions[1].Outcome == nil || decisions[1].Outcome.Release != egressevidence.ReleaseNone {
			t.Fatalf("method decisions = %+v", decisions)
		}
		for _, d := range decisions {
			if d.SiteID != "reverse.upstream_request.envelope.original.method" ||
				d.FindingDisposition != egressevidence.FindingBlock {
				t.Fatalf("method decision = %+v", d)
			}
		}
	})

	t.Run("clean_benign_verified_after_seal_and_health", func(t *testing.T) {
		rp, run, _ := newTestReverseEgressSetup(t, config.ActionBlock, false)
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/benign", strings.NewReader(`{"note":"clean benign payload"}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Benign", "clean")
		w := httptest.NewRecorder()
		rp.ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", w.Code)
		}
		if got := run.Report(); got.Status != "unverified" {
			t.Fatalf("open run status = %s, want unverified", got.Status)
		}
		start, end := run.Seal()
		observeAllReverseSites(t, run, start, end)
		got := run.Report()
		if got.Status != "checked_no_findings" || got.Observed.Decisions != 0 {
			t.Fatalf("closed clean report = %+v, want checked_no_findings with 0 decisions", got)
		}
	})

	t.Run("clean_benign_stays_unverified_without_health_evidence", func(t *testing.T) {
		rp, run, _ := newTestReverseEgressSetup(t, config.ActionBlock, false)
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/benign", strings.NewReader(`{"note":"clean"}`))
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		rp.ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", w.Code)
		}
		run.Seal()
		if got := run.Report(); got.Status != "unverified" {
			t.Fatalf("missing-health report = %+v, want unverified", got)
		}
	})

	t.Run("blocked_finding_paired_and_verified", func(t *testing.T) {
		rp, run, _ := newTestReverseEgressSetup(t, config.ActionBlock, false)
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/benign", strings.NewReader(`{"note":"BENIGN_EGRESS_MARKER"}`))
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		rp.ServeHTTP(w, req)
		if w.Code != http.StatusForbidden {
			t.Fatalf("status = %d, want 403", w.Code)
		}
		start, end := run.Seal()
		observeAllReverseSites(t, run, start, end)
		got := run.Report()
		if got.Status != "findings" || got.Observed.Decisions != 1 || got.Observed.Paired != 1 || !got.Observed.PairedAll || got.Observed.Contradictions != 0 {
			t.Fatalf("blocked finding report = %+v, want findings with 1 paired decision", got)
		}
	})

	t.Run("warn_finding_forwarded_paired_and_verified", func(t *testing.T) {
		rp, run, _ := newTestReverseEgressSetup(t, config.ActionWarn, false)
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/benign", strings.NewReader(`{"note":"BENIGN_EGRESS_MARKER"}`))
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		rp.ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", w.Code)
		}
		start, end := run.Seal()
		observeAllReverseSites(t, run, start, end)
		got := run.Report()
		if got.Status != "findings" || got.Observed.Decisions != 1 || got.Observed.Paired != 1 || !got.Observed.PairedAll || got.Observed.Contradictions != 0 {
			t.Fatalf("warn finding report = %+v, want findings with 1 paired decision", got)
		}
	})

	t.Run("tampered_disk_evidence_stays_unverified", func(t *testing.T) {
		rp, run, recDir := newTestReverseEgressSetup(t, config.ActionBlock, false)
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/benign", strings.NewReader(`{"note":"BENIGN_EGRESS_MARKER"}`))
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		rp.ServeHTTP(w, req)
		if w.Code != http.StatusForbidden {
			t.Fatalf("status = %d, want 403", w.Code)
		}
		start, end := run.Seal()
		observeAllReverseSites(t, run, start, end)
		matches, err := filepath.Glob(filepath.Join(recDir, "evidence-*.jsonl"))
		if err != nil || len(matches) == 0 {
			t.Fatalf("expected evidence jsonl files: %v %v", matches, err)
		}
		if err := os.Remove(matches[0]); err != nil {
			t.Fatal(err)
		}
		if got := run.Report(); got.Status != "unverified" {
			t.Fatalf("missing disk file report = %+v, want unverified", got)
		}
	})

	t.Run("persistence_policy_honored_on_writer_failure", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			required bool
			wantCode int
		}{
			{name: "best_effort_preserves_warn_and_marks_unverified", required: false, wantCode: http.StatusOK},
			{name: "required_blocks_before_forwarding", required: true, wantCode: http.StatusForbidden},
		} {
			t.Run(tc.name, func(t *testing.T) {
				rp, run, _ := newTestReverseEgressSetup(t, config.ActionWarn, tc.required)
				// Seal the run before the request so Before() fails deterministically.
				start, end := run.Seal()
				observeAllReverseSites(t, run, start, end)
				req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/benign", strings.NewReader(`{"note":"BENIGN_EGRESS_MARKER"}`))
				req.Header.Set("Content-Type", "application/json")
				w := httptest.NewRecorder()
				rp.ServeHTTP(w, req)
				if w.Code != tc.wantCode {
					t.Fatalf("status = %d, want %d", w.Code, tc.wantCode)
				}
				if got := run.Report(); got.Status != "unverified" {
					t.Fatalf("failed-write report = %+v, want unverified", got)
				}
			})
		}
	})
}

func TestReverseProxyEgressEvidenceConfiguredExemption(t *testing.T) {
	rp, run, dir := newTestReverseEgressSetupWith(t, config.ActionBlock, false, func(cfg *config.Config) {
		cfg.Suppress = []config.SuppressEntry{{Rule: "BenignMarker", Path: "*"}}
	})
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/benign", strings.NewReader(httpMarker))
	req.Header.Set("Content-Type", "text/plain")
	w := httptest.NewRecorder()
	rp.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("exempt reverse request status=%d body=%s", w.Code, w.Body)
	}
	start, end := run.Seal()
	observeAllReverseSites(t, run, start, end)
	if report := run.Report(); report.Status != "findings" || report.Observed.Decisions != 1 || report.Observed.Paired != 1 || !report.Observed.PairedAll {
		t.Fatalf("reverse exemption report = %+v", report)
	}
	ds := readSignedReverseDecisions(t, dir, run.Session())
	if len(ds) != 2 || ds[0].SiteID != SiteReverseBodyOriginal || ds[0].RuleID != egressRuleID("BenignMarker") ||
		ds[0].FindingDisposition != egressevidence.FindingExempt || ds[0].Authorization.Kind != egressevidence.AuthorizationExemption ||
		ds[0].Authorization.Origin != egressevidence.PolicyOriginOperator || ds[0].Authorization.Ref != httpExemptionRef("suppress", "BenignMarker") ||
		ds[0].PlannedByteForm != egressevidence.ByteFormOriginal || ds[1].Outcome.Release != egressevidence.ReleaseComplete {
		t.Fatalf("unexpected reverse exemption decision pair: %+v", ds)
	}
}

func TestReverseProxyEgressEvidenceMissingRequiredRun(t *testing.T) {
	rp, _, _ := newTestReverseEgressSetup(t, config.ActionWarn, true)
	rp.egressRunPtr.Store(nil)
	tracker := rp.newReverseEgressTracker(t.Context(), rp.snapshotRuntime(nil))
	if err := tracker.recordForward(t.Context(), SiteReverseBodyOriginal, egressevidence.PatternConfigured, "BenignMarker", egressevidence.FindingObserve, egressevidence.ByteFormOriginal, egressevidence.Authorization{Kind: egressevidence.AuthorizationNone}); err == nil {
		t.Fatal("missing required writer accepted a forward intent")
	}
}

func TestReverseProxyEgressEvidencePrivateDestination(t *testing.T) {
	rp, _, _ := newTestReverseEgressSetup(t, config.ActionWarn, false)
	rp.upstream.Host = "BENIGN-EGRESS-MARKER.vendor.example"
	tracker := rp.newReverseEgressTracker(t.Context(), rp.snapshotRuntime(nil))
	d, ok := tracker.buildDecision(SiteReverseBodyOriginal, egressevidence.PatternConfigured, "BenignMarker", egressevidence.FindingBlock, egressevidence.ByteFormNone, egressevidence.Authorization{Kind: egressevidence.AuthorizationNone})
	if !ok || d.DestinationRef != "" || d.DestinationRedaction == nil {
		t.Fatal("classified destination was not withheld")
	}
}

func TestReverseProxyEgressEvidenceAudience(t *testing.T) {
	cfg := config.Defaults()
	cfg.Internal = nil
	cfg.DLP.ScanEnv = false
	cfg.RequestBodyScanning.Enabled = true
	cfg.RequestBodyScanning.Action = config.ActionBlock
	cfg.RequestBodyScanning.ScanHeaders = true
	cfg.RequestBodyScanning.HeaderMode = config.HeaderModeAll
	cfg.FlightRecorder.Enabled = true
	cfg.ApplyDefaults()
	cfg.DLP.Patterns = append(cfg.DLP.Patterns, audienceReceiptTestPattern("api.vendor.example"))
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rec, err := recorder.NewWithScanner(recorder.Config{Enabled: true, Dir: t.TempDir(), Redact: true, SignCheckpoints: true}, sc, priv)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rec.Close() })
	reg, err := ReverseProxyEgressRegistry()
	if err != nil {
		t.Fatal(err)
	}
	upstreamURL, err := url.Parse("https://api.vendor.example")
	if err != nil {
		t.Fatal(err)
	}
	run, err := egresswriter.NewRun(egresswriter.WriterConfig{
		Registry:     reg,
		Recorder:     rec,
		Session:      "egress",
		Principal:    "local",
		Actor:        "pipelock",
		PolicyHash:   cfg.CanonicalPolicyHash(),
		Signer:       proxydecision.NewKeyedSigner(priv),
		PublicKey:    pub,
		Timeout:      time.Minute,
		MaxDecisions: 100,
		Authorize:    AuthorizeReverseEgressDecision(reg, cfg, sc, upstreamURL),
	}, egressevidence.HealthScope{
		Generation:    1,
		AgentID:       "local",
		SessionID:     ReverseProxyEgressScope,
		DestinationID: "rp:audience",
	}, false)
	if err != nil {
		t.Fatal(err)
	}
	var cfgPtr atomic.Pointer[config.Config]
	cfgPtr.Store(cfg)
	var scPtr atomic.Pointer[scanner.Scanner]
	scPtr.Store(sc)
	var runPtr atomic.Pointer[egresswriter.Run]
	runPtr.Store(run)
	rp := NewReverseProxy(upstreamURL, &cfgPtr, &scPtr, audit.NewNop(), metrics.New(), nil, nil, nil)
	rp.SetEgressEvidenceRun(&runPtr)
	rp.proxy.Transport = roundTripperFunc(func(r *http.Request) (*http.Response, error) {
		httptrace.ContextClientTrace(r.Context()).WroteRequest(httptrace.WroteRequestInfo{})
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("{}")), Request: r}, nil
	})
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/benign", strings.NewReader(`{"key":"`+audienceReceiptTestCredential+`"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+audienceReceiptTestCredential)
	w := httptest.NewRecorder()
	rp.ServeHTTP(w, req)
	start, end := run.Seal()
	observeAllReverseSites(t, run, start, end)
	if got := run.Report(); w.Code != http.StatusOK || got.Status != "findings" || got.Observed.Paired != 2 {
		t.Fatalf("status %d, expected header and body permits, got %+v", w.Code, got)
	}
}

func TestAuthorizeReverseEgressDecisionPolicyResolution(t *testing.T) {
	cfg := config.Defaults()
	cfg.Internal = nil
	cfg.DLP.ScanEnv = false
	cfg.FlightRecorder.Enabled = true
	cfg.FlightRecorder.RequireReceipts = true
	cfg.ApplyDefaults()
	pat := audienceReceiptTestPattern("api.vendor.example")
	pat.CredentialAudienceAuthorizationOnly = true
	cfg.DLP.Patterns = append(cfg.DLP.Patterns, pat)
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)

	reg, err := ReverseProxyEgressRegistry()
	if err != nil {
		t.Fatal(err)
	}
	upstreamURL, err := url.Parse("https://api.vendor.example")
	if err != nil {
		t.Fatal(err)
	}
	authorize := AuthorizeReverseEgressDecision(reg, cfg, sc, upstreamURL)

	base := func(siteID egressevidence.SiteID) egressevidence.Decision {
		site, _ := reg.Lookup(siteID)
		d := egressevidence.Decision{
			Version:            egressevidence.ContractVersion,
			ActionID:           receiptcontent.NewGeneratedID().String(),
			DecisionID:         receiptcontent.NewGeneratedID().String(),
			SiteID:             site.ID,
			Plane:              site.Plane,
			Transport:          site.Transport,
			Location:           site.Location,
			View:               site.View,
			Boundary:           site.Boundary,
			Phase:              egressevidence.PhaseIntent,
			DestinationKind:    egressevidence.DestinationNetwork,
			DestinationRef:     "api.vendor.example",
			PatternClass:       egressevidence.PatternConfigured,
			RuleID:             "dlp.test",
			FindingDisposition: egressevidence.FindingAuthorize,
			PlannedByteForm:    egressevidence.ByteFormOriginal,
			PersistencePolicy:  egressevidence.PersistenceRequired,
			Authorization: egressevidence.Authorization{
				Kind:   egressevidence.AuthorizationPermit,
				Ref:    egressRuleID("audience." + pat.Name),
				Origin: egressevidence.PolicyOriginOperator,
			},
		}
		if err := d.ValidateAt(reg); err != nil {
			t.Fatalf("base decision invalid: %v", err)
		}
		return d
	}

	// Authorized operator permit on header passes.
	if !authorize(base(SiteReverseHeader)) {
		t.Fatal("expected authorized header operator permit to pass")
	}
	// AuthorizationOnly permit on body must be rejected.
	if authorize(base(SiteReverseBodyOriginal)) {
		t.Fatal("expected AuthorizationOnly permit on body site to be rejected")
	}
	// Unknown permit ref must be rejected.
	badRef := base(SiteReverseHeader)
	badRef.Authorization.Ref = "audience.unconfigured_rule"
	if authorize(badRef) {
		t.Fatal("expected unconfigured permit ref to be rejected")
	}
	// Wrong origin (claiming builtin for operator-only host) must be rejected.
	badOrigin := base(SiteReverseHeader)
	badOrigin.Authorization.Origin = egressevidence.PolicyOriginBuiltin
	if authorize(badOrigin) {
		t.Fatal("expected mismatched builtin origin to be rejected")
	}
	// Mismatched destination host must be rejected.
	badDest := base(SiteReverseHeader)
	badDest.DestinationRef = "other.vendor.example"
	if authorize(badDest) {
		t.Fatal("expected mismatched destination ref to be rejected")
	}
	// Configured body exemptions are admitted only when the exact pattern and
	// exemption kind are present in the policy snapshot.
	const exemptPattern = "BenignMarker"
	cfg.RequestBodyScanning.Enabled = true
	cfg.RequestBodyScanning.DisablePatterns = []string{exemptPattern}
	cfg.DLP.Patterns = append(cfg.DLP.Patterns, config.DLPPattern{Name: exemptPattern, Regex: "BENIGN[_-]EGRESS[_-]MARKER", Severity: config.SeverityMedium})
	// The scanner snapshot is immutable; rebuild it with the policy additions.
	sc.Close()
	sc = scanner.MustNew(cfg)
	t.Cleanup(sc.Close)
	authorize = AuthorizeReverseEgressDecision(reg, cfg, sc, upstreamURL)
	exempt := base(SiteReverseHeader)
	exempt.RuleID = egressRuleID(exemptPattern)
	exempt.FindingDisposition = egressevidence.FindingExempt
	exempt.Authorization = egressevidence.Authorization{Kind: egressevidence.AuthorizationExemption, Ref: httpExemptionRef("disabled", exemptPattern), Origin: egressevidence.PolicyOriginOperator}
	if !authorize(exempt) {
		t.Fatal("configured header exemption rejected")
	}
	badExempt := exempt
	badExempt.Authorization.Ref = httpExemptionRef("disabled", "OtherPattern")
	if authorize(badExempt) {
		t.Fatal("unconfigured exemption reference accepted")
	}
	coreExempt := exempt
	coreExempt.PatternClass = egressevidence.PatternCoreFloor
	coreExempt.RuleID = egressRuleID("AWS Access ID")
	coreExempt.Authorization.Ref = httpExemptionRef("disabled", "AWS Access ID")
	if authorize(coreExempt) {
		t.Fatal("operator exemption for core pattern accepted")
	}
	// FindingRedact must be rejected when redaction is disabled in config.
	redactDec := base(SiteReverseBodyPostTransform)
	redactDec.FindingDisposition = egressevidence.FindingRedact
	redactDec.PlannedByteForm = egressevidence.ByteFormTransformed
	redactDec.Authorization = egressevidence.Authorization{Kind: egressevidence.AuthorizationNone}
	if authorize(redactDec) {
		t.Fatal("expected FindingRedact without configured redaction to be rejected")
	}
}

func TestReverseProxyEgressEvidenceInterruptedForward(t *testing.T) {
	rp, run, dir := newTestReverseEgressSetup(t, config.ActionWarn, false)
	rp.proxy.Transport = roundTripperFunc(func(*http.Request) (*http.Response, error) {
		panic(http.ErrAbortHandler)
	})
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/benign", strings.NewReader(`{"note":"BENIGN_EGRESS_MARKER"}`))
	req.Header.Set("Content-Type", "application/json")
	func() {
		defer func() {
			if err, ok := recover().(error); !ok || !errors.Is(err, http.ErrAbortHandler) {
				t.Fatal("expected interrupted upstream")
			}
		}()
		rp.ServeHTTP(httptest.NewRecorder(), req)
	}()
	start, end := run.Seal()
	observeAllReverseSites(t, run, start, end)
	if report := run.Report(); report.Status != "unverified" {
		t.Errorf("interrupted forward reported %+v", report)
	}
	var unknown bool
	if err := recorder.WalkSessionHistory(dir, run.Session(), func(e recorder.Entry) error {
		unknown = unknown || strings.Contains(string(e.RawDetail), `"release":"unknown"`)
		return nil
	}); err != nil || !unknown {
		t.Fatalf("expected unknown release after abort, read error %v", err)
	}
}

// The last taint check refuses inside the transport, before anything is written,
// so the evidence says nothing was released instead of not knowing.
func TestReverseProxyEgressEvidenceRefusedBeforeSendIsUnreleased(t *testing.T) {
	rp, run, dir := newTestReverseEgressSetup(t, config.ActionWarn, false)
	cfg := rp.cfgPtr.Load()
	p, err := New(cfg, audit.NewNop(), rp.scPtr.Load(), metrics.New())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	rp.SetOwnerProxy(p)
	rec := p.SessionMgrPtr().Load().GetOrCreate(responseTaintSessionKey(cfg, "", "192.0.2.1", envelope.ActorAuthSelfDeclared))
	send := rp.proxy.Transport
	sends := 0
	rp.proxy.Transport = roundTripperFunc(func(req *http.Request) (*http.Response, error) {
		sends++
		rec.ObserveRisk(session.RiskObservation{Source: session.TaintSourceRef{
			URL: "https://untrusted.vendor.example/other", Kind: "forward_response", Level: session.TaintExternalHostile,
		}, PromptHit: true})
		return send.RoundTrip(req)
	})
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/benign", strings.NewReader(`{"note":"BENIGN_EGRESS_MARKER"}`))
	req.RemoteAddr = "192.0.2.1:1234"
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	rp.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden || sends != 1 {
		t.Fatalf("status=%d transport calls=%d body=%s, want a refusal in the transport", w.Code, sends, w.Body)
	}
	run.Seal()
	var none, unknown bool
	if err := recorder.WalkSessionHistory(dir, run.Session(), func(e recorder.Entry) error {
		none = none || strings.Contains(string(e.RawDetail), `"release":"none"`)
		unknown = unknown || strings.Contains(string(e.RawDetail), `"release":"unknown"`)
		return nil
	}); err != nil || !none || unknown {
		t.Fatalf("release none=%v unknown=%v err=%v, want only none", none, unknown, err)
	}
}

func TestReverseProxyEgressEvidenceCanceledForwardWritesUnknownOutcome(t *testing.T) {
	rp, run, dir := newTestReverseEgressSetup(t, config.ActionWarn, false)
	reqCtx, cancelReq := context.WithCancel(t.Context())
	rp.proxy.Transport = roundTripperFunc(func(*http.Request) (*http.Response, error) {
		cancelReq()
		return nil, context.Canceled
	})
	req := httptest.NewRequestWithContext(reqCtx, http.MethodPost, "/benign", strings.NewReader(`{"note":"BENIGN_EGRESS_MARKER"}`))
	req.Header.Set("Content-Type", "application/json")
	rp.ServeHTTP(httptest.NewRecorder(), req)
	start, end := run.Seal()
	observeAllReverseSites(t, run, start, end)
	if report := run.Report(); report.Status != "unverified" {
		t.Errorf("canceled forward reported %+v, want unverified", report)
	}
	var unknown bool
	if err := recorder.WalkSessionHistory(dir, run.Session(), func(e recorder.Entry) error {
		unknown = unknown || strings.Contains(string(e.RawDetail), `"release":"unknown"`)
		return nil
	}); err != nil || !unknown {
		t.Fatalf("expected durable release=unknown outcome after client cancellation, read error %v", err)
	}
}

func attachTestReceiptEmitter(t *testing.T, rp *ReverseProxyHandler, cfg *config.Config, sc *scanner.Scanner, priv ed25519.PrivateKey) {
	t.Helper()
	rec, err := recorder.NewWithScanner(recorder.Config{Enabled: true, Dir: t.TempDir(), Redact: true, SignCheckpoints: true}, sc, priv)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rec.Close() })
	em := receipt.NewEmitter(receipt.EmitterConfig{
		Recorder:   rec,
		PrivKey:    priv,
		ConfigHash: cfg.CanonicalPolicyHash(),
		Principal:  "local",
		Actor:      "pipelock",
	})
	var emPtr atomic.Pointer[receipt.Emitter]
	emPtr.Store(em)
	rp.SetReceiptEmitter(&emPtr)
}

func TestReverseProxyEgressEvidenceCorePatternAudienceDefaultsDisabled(t *testing.T) {
	// Build a synthetic GitHub-shaped token from split parts to satisfy gosec G101.
	ghToken := "ghp_" + "A1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6Q7R8"
	for _, tc := range []struct {
		name     string
		upstream string
		wantCode int
		wantPair int
	}{
		{name: "trusted_github_host_forwards_with_permit", upstream: "https://api.github.com", wantCode: http.StatusOK, wantPair: 1},
		{name: "untrusted_host_blocks", upstream: "https://api.untrusted.example", wantCode: http.StatusForbidden, wantPair: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			includeDefaults := false
			cfg := config.Defaults()
			cfg.Internal = nil
			cfg.DLP.ScanEnv = false
			cfg.DLP.IncludeDefaults = &includeDefaults
			cfg.DLP.Patterns = []config.DLPPattern{{
				Name:     "CustomMarker",
				Regex:    "CUSTOM_ONLY_MARKER",
				Severity: config.SeverityMedium,
			}}
			cfg.RequestBodyScanning.Enabled = true
			cfg.RequestBodyScanning.Action = config.ActionBlock
			cfg.RequestBodyScanning.ScanHeaders = true
			cfg.RequestBodyScanning.HeaderMode = config.HeaderModeAll
			cfg.FlightRecorder.Enabled = true
			cfg.FlightRecorder.RequireReceipts = true
			cfg.ApplyDefaults()
			cfg.Internal = nil

			sc := scanner.MustNew(cfg)
			t.Cleanup(sc.Close)

			pub, priv, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			rec, err := recorder.NewWithScanner(recorder.Config{Enabled: true, Dir: t.TempDir(), Redact: true, SignCheckpoints: true}, sc, priv)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = rec.Close() })

			reg, err := ReverseProxyEgressRegistry()
			if err != nil {
				t.Fatal(err)
			}
			upstreamURL, err := url.Parse(tc.upstream)
			if err != nil {
				t.Fatal(err)
			}
			run, err := egresswriter.NewRun(egresswriter.WriterConfig{
				Registry:     reg,
				Recorder:     rec,
				Session:      "egress",
				Principal:    "local",
				Actor:        "pipelock",
				PolicyHash:   cfg.CanonicalPolicyHash(),
				Signer:       proxydecision.NewKeyedSigner(priv),
				PublicKey:    pub,
				Timeout:      time.Minute,
				MaxDecisions: 100,
				Authorize:    AuthorizeReverseEgressDecision(reg, cfg, sc, upstreamURL),
			}, egressevidence.HealthScope{
				Generation:    1,
				AgentID:       "local",
				SessionID:     ReverseProxyEgressScope,
				DestinationID: "rp:core-audience",
			}, true)
			if err != nil {
				t.Fatal(err)
			}
			var cfgPtr atomic.Pointer[config.Config]
			cfgPtr.Store(cfg)
			var scPtr atomic.Pointer[scanner.Scanner]
			scPtr.Store(sc)
			var runPtr atomic.Pointer[egresswriter.Run]
			runPtr.Store(run)

			rp := NewReverseProxy(upstreamURL, &cfgPtr, &scPtr, audit.NewNop(), metrics.New(), nil, nil, nil)
			attachTestReceiptEmitter(t, rp, cfg, sc, priv)
			rp.SetEgressEvidenceRun(&runPtr)
			rp.proxy.Transport = roundTripperFunc(func(r *http.Request) (*http.Response, error) {
				httptrace.ContextClientTrace(r.Context()).WroteRequest(httptrace.WroteRequestInfo{})
				return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("{}")), Request: r}, nil
			})

			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/repos", strings.NewReader(`{"ok":true}`))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Authorization", "Bearer "+ghToken)
			w := httptest.NewRecorder()
			rp.ServeHTTP(w, req)
			if w.Code != tc.wantCode {
				t.Fatalf("status = %d, want %d (body=%s)", w.Code, tc.wantCode, w.Body.String())
			}
			start, end := run.Seal()
			observeAllReverseSites(t, run, start, end)
			if got := run.Report(); got.Status != "findings" || got.Observed.Paired != tc.wantPair || !got.Observed.PairedAll {
				t.Fatalf("report = %+v, want findings with %d paired decision", got, tc.wantPair)
			}
		})
	}
}

func TestReverseProxyEgressEvidenceWarnModeRedactedBodyForm(t *testing.T) {
	upstreamBody := ""
	upstreamSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		upstreamBody = string(raw)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	t.Cleanup(upstreamSrv.Close)
	upstreamURL, err := url.Parse(upstreamSrv.URL)
	if err != nil {
		t.Fatal(err)
	}

	cfg := config.Defaults()
	cfg.Internal = nil
	cfg.DLP.ScanEnv = false
	cfg.DLP.Patterns = append(cfg.DLP.Patterns, config.DLPPattern{
		Name:     "BenignMarker",
		Regex:    "BENIGN_EGRESS_MARKER",
		Severity: config.SeverityMedium,
	})
	cfg.RequestBodyScanning.Enabled = true
	cfg.RequestBodyScanning.Action = config.ActionWarn
	cfg.RequestBodyScanning.ScanHeaders = true
	cfg.RequestBodyScanning.HeaderMode = config.HeaderModeAll
	cfg.Redaction = redact.Config{
		Enabled:        true,
		DefaultProfile: "benign",
		Profiles: map[string]redact.ProfileSpec{
			"benign": {Dictionaries: []string{"markers"}},
		},
		Dictionaries: map[string]redact.DictionarySpec{
			"markers": {Class: "marker", Entries: []string{"BENIGN_EGRESS_MARKER"}},
		},
		Limits: redact.DefaultLimits(),
	}
	cfg.FlightRecorder.Enabled = true
	cfg.FlightRecorder.RequireReceipts = true
	cfg.ApplyDefaults()

	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	recDir := t.TempDir()
	rec, err := recorder.NewWithScanner(recorder.Config{Enabled: true, Dir: recDir, Redact: true, SignCheckpoints: true}, sc, priv)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rec.Close() })

	reg, err := ReverseProxyEgressRegistry()
	if err != nil {
		t.Fatal(err)
	}
	run, err := egresswriter.NewRun(egresswriter.WriterConfig{
		Registry:     reg,
		Recorder:     rec,
		Session:      "egress",
		Principal:    "local",
		Actor:        "pipelock",
		PolicyHash:   cfg.CanonicalPolicyHash(),
		Signer:       proxydecision.NewKeyedSigner(priv),
		PublicKey:    pub,
		Timeout:      time.Minute,
		MaxDecisions: 100,
		Authorize:    AuthorizeReverseEgressDecision(reg, cfg, sc, upstreamURL),
	}, egressevidence.HealthScope{
		Generation:    1,
		AgentID:       "local",
		SessionID:     ReverseProxyEgressScope,
		DestinationID: "rp:warn-redact",
	}, true)
	if err != nil {
		t.Fatal(err)
	}
	var cfgPtr atomic.Pointer[config.Config]
	cfgPtr.Store(cfg)
	var scPtr atomic.Pointer[scanner.Scanner]
	scPtr.Store(sc)
	var runPtr atomic.Pointer[egresswriter.Run]
	runPtr.Store(run)

	p := &Proxy{}
	p.scannerPtr.Store(sc)
	rt, err := p.buildRedactionRuntimeWithScanner(cfg, sc)
	if err != nil {
		t.Fatalf("build redaction runtime: %v", err)
	}
	var runtimePtr atomic.Pointer[redactionRuntime]
	runtimePtr.Store(rt)

	rp := NewReverseProxy(upstreamURL, &cfgPtr, &scPtr, audit.NewNop(), metrics.New(), nil, nil, nil)
	attachTestReceiptEmitter(t, rp, cfg, sc, priv)
	rp.SetRedactionRuntimePtr(&runtimePtr)
	rp.SetEgressEvidenceRun(&runPtr)

	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/benign", strings.NewReader(`{"note":"BENIGN_EGRESS_MARKER"}`))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	rp.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body=%s)", w.Code, w.Body.String())
	}
	if strings.Contains(upstreamBody, "BENIGN_EGRESS_MARKER") || !strings.Contains(upstreamBody, "<pl:") {
		t.Fatalf("expected rewritten body upstream, got %q", upstreamBody)
	}
	start, end := run.Seal()
	observeAllReverseSites(t, run, start, end)
	if got := run.Report(); got.Status != "findings" || got.Observed.Paired != 1 || !got.Observed.PairedAll {
		t.Fatalf("report = %+v, want findings with 1 paired decision", got)
	}
	var sawTransformedIntent, sawTransformedOutcome, sawOriginal bool
	if err := recorder.WalkSessionHistory(recDir, run.Session(), func(e recorder.Entry) error {
		detail := string(e.RawDetail)
		if strings.Contains(detail, `"planned_byte_form":"transformed"`) {
			sawTransformedIntent = true
		}
		if strings.Contains(detail, `"byte_form":"transformed"`) {
			sawTransformedOutcome = true
		}
		if strings.Contains(detail, `"planned_byte_form":"original"`) || strings.Contains(detail, `"byte_form":"original"`) {
			sawOriginal = true
		}
		return nil
	}); err != nil {
		t.Fatalf("walk session history: %v", err)
	}
	if !sawTransformedIntent || !sawTransformedOutcome || sawOriginal {
		t.Fatalf("byte forms mismatch: transformedIntent=%v transformedOutcome=%v original=%v", sawTransformedIntent, sawTransformedOutcome, sawOriginal)
	}
}

func TestReverseProxyEgressRegistryForProfile(t *testing.T) {
	genericReg, err := ReverseProxyEgressRegistryForProfile("")
	if err != nil {
		t.Fatalf("generic registry: %v", err)
	}
	if _, ok := genericReg.Lookup(SiteReverseURLTarget); ok {
		t.Fatal("generic profile registry must not include SiteReverseURLTarget")
	}
	for _, id := range []egressevidence.SiteID{
		SiteReverseURLPath, SiteReverseMethod, SiteReverseHeader, SiteReverseBodyOriginal, SiteReverseBodyPostTransform,
	} {
		if _, ok := genericReg.Lookup(id); !ok {
			t.Fatalf("generic profile registry missing %q", id)
		}
	}
	submitReg, err := ReverseProxyEgressRegistryForProfile(config.ReverseProxyProfileSubmit)
	if err != nil {
		t.Fatalf("submit registry: %v", err)
	}
	if _, ok := submitReg.Lookup(SiteReverseURLTarget); !ok {
		t.Fatal("submit profile registry must include SiteReverseURLTarget")
	}
}

func TestReverseProxyEgressEvidenceDeduplicatesRepeatedAudienceAllows(t *testing.T) {
	ghToken := "ghp_" + "A1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6Q7R8"
	cfg := config.Defaults()
	cfg.Internal = nil
	cfg.DLP.ScanEnv = false
	cfg.RequestBodyScanning.Enabled = true
	cfg.RequestBodyScanning.Action = config.ActionBlock
	cfg.RequestBodyScanning.ScanHeaders = true
	cfg.RequestBodyScanning.HeaderMode = config.HeaderModeAll
	cfg.FlightRecorder.Enabled = true
	cfg.FlightRecorder.RequireReceipts = true
	cfg.ApplyDefaults()

	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rec, err := recorder.NewWithScanner(recorder.Config{Enabled: true, Dir: t.TempDir(), Redact: true, SignCheckpoints: true}, sc, priv)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rec.Close() })

	reg, err := ReverseProxyEgressRegistry()
	if err != nil {
		t.Fatal(err)
	}
	upstreamURL, err := url.Parse("https://api.github.com")
	if err != nil {
		t.Fatal(err)
	}
	run, err := egresswriter.NewRun(egresswriter.WriterConfig{
		Registry:     reg,
		Recorder:     rec,
		Session:      "egress",
		Principal:    "local",
		Actor:        "pipelock",
		PolicyHash:   cfg.CanonicalPolicyHash(),
		Signer:       proxydecision.NewKeyedSigner(priv),
		PublicKey:    pub,
		Timeout:      time.Minute,
		MaxDecisions: 100,
		Authorize:    AuthorizeReverseEgressDecision(reg, cfg, sc, upstreamURL),
	}, egressevidence.HealthScope{
		Generation:    1,
		AgentID:       "local",
		SessionID:     ReverseProxyEgressScope,
		DestinationID: "rp:dedup-audience",
	}, true)
	if err != nil {
		t.Fatal(err)
	}
	var cfgPtr atomic.Pointer[config.Config]
	cfgPtr.Store(cfg)
	var scPtr atomic.Pointer[scanner.Scanner]
	scPtr.Store(sc)
	var runPtr atomic.Pointer[egresswriter.Run]
	runPtr.Store(run)

	rp := NewReverseProxy(upstreamURL, &cfgPtr, &scPtr, audit.NewNop(), metrics.New(), nil, nil, nil)
	attachTestReceiptEmitter(t, rp, cfg, sc, priv)
	rp.SetEgressEvidenceRun(&runPtr)
	rp.proxy.Transport = roundTripperFunc(func(r *http.Request) (*http.Response, error) {
		httptrace.ContextClientTrace(r.Context()).WroteRequest(httptrace.WroteRequestInfo{})
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("{}")), Request: r}, nil
	})

	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/repos", strings.NewReader(`{"ok":true}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Add("Authorization", "Bearer "+ghToken)
	req.Header.Add("Authorization", "Bearer "+ghToken)
	w := httptest.NewRecorder()
	rp.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body=%s)", w.Code, w.Body.String())
	}
	// Also verify recordCredentialAudienceAllows directly deduplicates a raw
	// slice containing repeated allows before calling recordActiveAudienceAllows.
	tr := &reverseEgressTracker{
		run: run, required: true, ctx: t.Context(), sc: sc, upstream: upstreamURL,
		actionID: "01990000-0000-7000-8000-000000000071", activeSite: SiteReverseHeader,
	}
	dupAllows := []scanner.CredentialAudienceAllow{
		{PatternName: "GitHub Token", Destination: "api.github.com", Surface: "header"},
		{PatternName: "GitHub Token", Destination: "api.github.com", Surface: "header"},
		{PatternName: "GitHub Token", Destination: "api.github.com", Surface: "header"},
	}
	shard := receipt.EmitOpts{ContentScanContext: tr.withContext(t.Context())}
	if err := rp.recordCredentialAudienceAllows(cfg, audit.NewMethodLogContext(http.MethodPost), dupAllows, http.MethodPost, "https://api.github.com/repos", "req-dedup", "local", shard); err != nil {
		t.Fatalf("recordCredentialAudienceAllows: %v", err)
	}
	tr.finishUnreleased(t.Context())
	start, end := run.Seal()
	observeAllReverseSites(t, run, start, end)
	got := run.Report()
	// 1 deduplicated decision from the HTTP request + 1 deduplicated decision
	// from the direct 3x duplicate slice = 2 total (not 5).
	if got.Status != "findings" || got.Observed.Decisions != 2 || got.Observed.Paired != 2 || !got.Observed.PairedAll {
		t.Fatalf("report = %+v, want findings with 2 deduplicated paired decisions", got)
	}
}

func TestReverseProxyEgressEvidenceMultipleCapacityRotations(t *testing.T) {
	cfg := config.Defaults()
	cfg.Internal = nil
	cfg.DLP.ScanEnv = false
	cfg.DLP.Patterns = []config.DLPPattern{{
		Name:     "SyntheticMarker",
		Regex:    "BENIGN_EGRESS_MARKER",
		Severity: config.SeverityHigh,
	}}
	cfg.RequestBodyScanning.Enabled = true
	cfg.RequestBodyScanning.Action = config.ActionWarn
	cfg.RequestBodyScanning.ScanHeaders = true
	cfg.RequestBodyScanning.HeaderMode = config.HeaderModeAll
	cfg.FlightRecorder.Enabled = true
	cfg.FlightRecorder.RequireReceipts = true
	cfg.ApplyDefaults()

	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	upstreamURL, err := url.Parse("https://api.vendor.example")
	if err != nil {
		t.Fatal(err)
	}
	reg, err := ReverseProxyEgressRegistry()
	if err != nil {
		t.Fatal(err)
	}
	makeRun := func(gen uint64, maxDec int) *egresswriter.Run {
		rec, err := recorder.NewWithScanner(recorder.Config{Enabled: true, Dir: t.TempDir(), Redact: true, SignCheckpoints: true}, sc, priv)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = rec.Close() })
		run, err := egresswriter.NewRun(egresswriter.WriterConfig{
			Registry:     reg,
			Recorder:     rec,
			Session:      "egress",
			Principal:    "local",
			Actor:        "pipelock",
			PolicyHash:   cfg.CanonicalPolicyHash(),
			Signer:       proxydecision.NewKeyedSigner(priv),
			PublicKey:    pub,
			Timeout:      time.Minute,
			MaxDecisions: maxDec,
			Authorize:    AuthorizeReverseEgressDecision(reg, cfg, sc, upstreamURL),
		}, egressevidence.HealthScope{
			Generation:    gen,
			AgentID:       "local",
			SessionID:     ReverseProxyEgressScope,
			DestinationID: "rp:multi-rot",
		}, true)
		if err != nil {
			t.Fatal(err)
		}
		return run
	}

	fillRun := func(run *egresswriter.Run) {
		tr := &reverseEgressTracker{run: run, required: true, ctx: t.Context(), sc: sc, upstream: upstreamURL, actionID: "01990000-0000-7000-8000-000000000051"}
		tr.recordBlocked(t.Context(), SiteReverseBodyOriginal, egressevidence.PatternConfigured, "SyntheticMarker")
	}

	run1 := makeRun(1, 1)
	fillRun(run1)
	run2 := makeRun(2, 1)
	fillRun(run2) // Also already full when handed out on first rotation!
	run3 := makeRun(3, 5)

	var cfgPtr atomic.Pointer[config.Config]
	cfgPtr.Store(cfg)
	var scPtr atomic.Pointer[scanner.Scanner]
	scPtr.Store(sc)
	var runPtr atomic.Pointer[egresswriter.Run]
	runPtr.Store(run1)

	rp := NewReverseProxy(upstreamURL, &cfgPtr, &scPtr, audit.NewNop(), metrics.New(), nil, nil, nil)
	attachTestReceiptEmitter(t, rp, cfg, sc, priv)
	rp.SetEgressEvidenceRun(&runPtr)
	rp.SetEgressEvidenceRotate(func(full *egresswriter.Run) (*egresswriter.Run, func(), error) {
		switch full {
		case run1:
			runPtr.Store(run2)
			rel, ok := run2.BeginUse()
			if !ok {
				return nil, nil, egresswriter.ErrWriterUnavailable
			}
			return run2, rel, nil
		case run2:
			runPtr.Store(run3)
			rel, ok := run3.BeginUse()
			if !ok {
				return nil, nil, egresswriter.ErrWriterUnavailable
			}
			return run3, rel, nil
		default:
			return nil, nil, egresswriter.ErrWriterUnavailable
		}
	})
	rp.proxy.Transport = roundTripperFunc(func(r *http.Request) (*http.Response, error) {
		httptrace.ContextClientTrace(r.Context()).WroteRequest(httptrace.WroteRequestInfo{})
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("{}")), Request: r}, nil
	})

	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/benign", strings.NewReader(`{"note":"BENIGN_EGRESS_MARKER"}`))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	rp.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 after retrying past second full replacement", w.Code)
	}
	if run2.Interrupted() {
		t.Fatal("full replacement run2 must not be interrupted when retry rotates to run3")
	}
	start3, end3 := run3.Seal()
	observeAllReverseSites(t, run3, start3, end3)
	if got := run3.Report(); got.Status != "findings" || got.Observed.Decisions != 1 || !got.Observed.PairedAll {
		t.Fatalf("run3 report = %+v, want findings with 1 paired decision", got)
	}
}

func TestReverseProxyEgressEvidenceQualifiedGitHubBlobSAS(t *testing.T) {
	cfg := config.Defaults()
	cfg.Internal = nil
	cfg.DLP.ScanEnv = false
	cfg.ReverseProxy.Enabled = true
	cfg.ReverseProxy.Profile = config.ReverseProxyProfileSubmit
	cfg.ReverseProxy.Upstream = "https://tmaproduction.blob.core.windows.net"
	cfg.ReverseProxy.AllowedMethods = []string{http.MethodGet}
	cfg.ReverseProxy.AllowedPaths = []config.ReverseProxyPathRule{{Exact: "/attestations/1152497359/2026/10/03/52325653.json.sn"}}
	cfg.RequestBodyScanning.Enabled = true
	cfg.RequestBodyScanning.Action = config.ActionBlock
	cfg.FlightRecorder.Enabled = true
	cfg.FlightRecorder.RequireReceipts = true
	cfg.ApplyDefaults()
	// Disable DNS SSRF lookups after ApplyDefaults so unit tests never depend
	// on external DNS resolution for the public attestation hostname.
	cfg.Internal = nil

	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	upstreamURL, err := url.Parse(cfg.ReverseProxy.Upstream)
	if err != nil {
		t.Fatal(err)
	}
	reg, err := ReverseProxyEgressRegistryForProfile(cfg.ReverseProxy.Profile)
	if err != nil {
		t.Fatal(err)
	}
	recDir := t.TempDir()
	rec, err := recorder.NewWithScanner(recorder.Config{Enabled: true, Dir: recDir, Redact: true, SignCheckpoints: true}, sc, priv)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rec.Close() })

	authFn := AuthorizeReverseEgressDecision(reg, cfg, sc, upstreamURL)
	run, err := egresswriter.NewRun(egresswriter.WriterConfig{
		Registry:     reg,
		Recorder:     rec,
		Session:      "egress",
		Principal:    "local",
		Actor:        "pipelock",
		PolicyHash:   cfg.CanonicalPolicyHash(),
		Signer:       proxydecision.NewKeyedSigner(priv),
		PublicKey:    pub,
		Timeout:      time.Minute,
		MaxDecisions: 10,
		Authorize:    authFn,
	}, egressevidence.HealthScope{
		Generation:    1,
		AgentID:       "local",
		SessionID:     ReverseProxyEgressScope,
		DestinationID: "rp:github-blob-sas",
	}, true)
	if err != nil {
		t.Fatal(err)
	}

	var cfgPtr atomic.Pointer[config.Config]
	cfgPtr.Store(cfg)
	var scPtr atomic.Pointer[scanner.Scanner]
	scPtr.Store(sc)
	var runPtr atomic.Pointer[egresswriter.Run]
	runPtr.Store(run)

	rp := NewReverseProxy(upstreamURL, &cfgPtr, &scPtr, audit.NewNop(), metrics.New(), nil, nil, nil)
	attachTestReceiptEmitter(t, rp, cfg, sc, priv)
	rp.SetEgressEvidenceRun(&runPtr)
	forwarded := false
	rp.proxy.Transport = roundTripperFunc(func(r *http.Request) (*http.Response, error) {
		forwarded = true
		httptrace.ContextClientTrace(r.Context()).WroteRequest(httptrace.WroteRequestInfo{})
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("{}")), Request: r}, nil
	})

	now := time.Now().UTC().Truncate(time.Second)
	sum := sha256.Sum256([]byte("test-attestation-bundle-sas"))
	v := url.Values{}
	v.Set("sp", "r")
	v.Set("sv", "2026-12-06")
	v.Set("sr", "b")
	v.Set("spr", "https")
	v.Set("st", now.Add(-5*time.Minute).Format(time.RFC3339))
	v.Set("se", now.Add(30*time.Minute).Format(time.RFC3339))
	v.Set("skoid", "322a4be5-8e0b-4548-9b48-4e436a2c7c75")
	v.Set("sktid", "398a6654-997b-47e9-b12b-9515b896b4de")
	v.Set("skt", now.Add(-5*time.Minute).Format(time.RFC3339))
	v.Set("ske", now.Add(45*time.Minute).Format(time.RFC3339))
	v.Set("sks", "b")
	v.Set("skv", "2026-12-06")
	v.Set("sig", base64.StdEncoding.EncodeToString(sum[:]))

	reqPath := "/attestations/1152497359/2026/10/03/52325653.json.sn?" + v.Encode()
	targetURL := cfg.ReverseProxy.Upstream + reqPath
	urlRes := sc.Scan(t.Context(), targetURL)
	if !urlRes.Allowed || len(urlRes.CredentialAudienceAllows) == 0 {
		t.Fatalf("sc.Scan(%q) = allowed:%v allows:%+v, want allowed with qualified SAS allow", targetURL, urlRes.Allowed, urlRes.CredentialAudienceAllows)
	}
	if gotRule := urlRes.CredentialAudienceAllows[0].QualifiedRule; gotRule != scanner.AudienceRuleGitHubAttestationBundleSAS {
		t.Fatalf("QualifiedRule = %q, want %q", gotRule, scanner.AudienceRuleGitHubAttestationBundleSAS)
	}

	// The reverse proxy keeps released v3.8 behavior: the full-URL scan
	// records the qualified permit on SiteReverseURLTarget, and the path+query
	// finding follows request_body_scanning.action (block), so the qualified
	// HTTPS attestation request is refused and never reaches the upstream.
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, reqPath, nil)
	w := httptest.NewRecorder()
	rp.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatalf("submit-profile qualified SAS status = %d, want 403 (body=%s)", w.Code, w.Body.String())
	}
	if forwarded {
		t.Fatal("qualified SAS request with a path+query finding must not reach upstream transport")
	}

	// A base64-encoded Azure SAS smuggled in an extra query parameter alongside
	// a valid attestation bundle SAS must still be rejected and never exempted
	// by the raw query-qualified grant.
	smuggledSum := sha256.Sum256([]byte("test-smuggled-sas"))
	smuggledVals := url.Values{}
	smuggledVals.Set("sv", "2024-11-04")
	smuggledVals.Set("ss", "b")
	smuggledVals.Set("srt", "o")
	smuggledVals.Set("sp", "r")
	smuggledVals.Set("se", now.Add(time.Hour).Format(time.RFC3339))
	smuggledVals.Set("sig", base64.StdEncoding.EncodeToString(smuggledSum[:]))
	smuggledSAS := smuggledVals.Encode()
	forwarded = false
	smuggledReq := httptest.NewRequestWithContext(
		t.Context(),
		http.MethodGet,
		reqPath+"&extra="+url.QueryEscape(base64.StdEncoding.EncodeToString([]byte(smuggledSAS))),
		nil,
	)
	smuggledW := httptest.NewRecorder()
	rp.ServeHTTP(smuggledW, smuggledReq)
	if smuggledW.Code != http.StatusForbidden {
		t.Fatalf("smuggled encoded SAS status = %d, want 403 (body=%s)", smuggledW.Code, smuggledW.Body.String())
	}
	if forwarded {
		t.Fatal("smuggled encoded SAS alongside valid attestation SAS must not be forwarded")
	}

	start, end := run.Seal()
	observeAllReverseSites(t, run, start, end)
	if got := run.Report(); got.Status != "findings" || got.Observed.Decisions != 3 || !got.Observed.PairedAll {
		t.Fatalf("report = %+v, want findings with 3 paired decisions (1 qualified permit + 1 path block + 1 smuggled block)", got)
	}
	wantPermitRef := egressRuleID("audience.Azure SAS Token." + scanner.AudienceRuleGitHubAttestationBundleSAS)
	var sawPermit, sawBlock bool
	for _, dec := range readSignedReverseDecisions(t, recDir, run.Session()) {
		if dec.SiteID != SiteReverseURLTarget || dec.Phase != egressevidence.PhaseIntent {
			continue
		}
		if dec.FindingDisposition == egressevidence.FindingAuthorize &&
			dec.Authorization.Kind == egressevidence.AuthorizationPermit &&
			dec.Authorization.Ref == wantPermitRef &&
			dec.Authorization.Origin == egressevidence.PolicyOriginBuiltin {
			sawPermit = true
		}
		if dec.FindingDisposition == egressevidence.FindingBlock {
			sawBlock = true
		}
	}
	if !sawPermit || !sawBlock {
		t.Fatalf("expected both qualified permit and smuggled block on SiteReverseURLTarget, got sawPermit=%v sawBlock=%v", sawPermit, sawBlock)
	}

	// The same qualified SAS is refused the same way when the submit upstream
	// carries a benign fixed query parameter (?download=1).
	fixedUpstreamURL, err := url.Parse(cfg.ReverseProxy.Upstream + "?download=1")
	if err != nil {
		t.Fatal(err)
	}
	fixedForwarded := false
	rpFixed := NewReverseProxy(fixedUpstreamURL, &cfgPtr, &scPtr, audit.NewNop(), metrics.New(), nil, nil, nil)
	attachTestReceiptEmitter(t, rpFixed, cfg, sc, priv)
	rpFixed.proxy.Transport = roundTripperFunc(func(r *http.Request) (*http.Response, error) {
		fixedForwarded = true
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("{}")), Request: r}, nil
	})
	fixedW := httptest.NewRecorder()
	rpFixed.ServeHTTP(fixedW, httptest.NewRequestWithContext(t.Context(), http.MethodGet, reqPath, nil))
	if fixedW.Code != http.StatusForbidden || fixedForwarded {
		t.Fatalf("fixed-query upstream qualified SAS = (status=%d forwarded=%v), want (403, false), body=%s", fixedW.Code, fixedForwarded, fixedW.Body.String())
	}

	// Ordinary Azure SAS allowlist must NOT be broadened to the blob host, and
	// the qualified rule must only authorize SiteReverseURLTarget over HTTPS.
	baseDecision := egressevidence.Decision{
		Version:            egressevidence.ContractVersion,
		ActionID:           receiptcontent.NewGeneratedID().String(),
		DecisionID:         receiptcontent.NewGeneratedID().String(),
		SiteID:             SiteReverseURLTarget,
		Plane:              egressevidence.PlaneProxy,
		Transport:          egressevidence.TransportReverse,
		Location:           egressevidence.LocationURL,
		View:               egressevidence.ViewOriginal,
		Boundary:           egressevidence.BoundaryUpstreamRequest,
		Phase:              egressevidence.PhaseIntent,
		DestinationKind:    egressevidence.DestinationNetwork,
		DestinationRef:     "tmaproduction.blob.core.windows.net",
		PatternClass:       egressevidence.PatternConfigured,
		RuleID:             "dlp.azure_sas_token",
		FindingDisposition: egressevidence.FindingAuthorize,
		PlannedByteForm:    egressevidence.ByteFormOriginal,
		PersistencePolicy:  egressevidence.PersistenceRequired,
		Authorization: egressevidence.Authorization{
			Kind:   egressevidence.AuthorizationPermit,
			Ref:    egressRuleID("audience.Azure SAS Token." + scanner.AudienceRuleGitHubAttestationBundleSAS),
			Origin: egressevidence.PolicyOriginBuiltin,
		},
	}
	if !authFn(baseDecision) {
		t.Fatal("expected qualified GitHub attestation-bundle SAS ref to be authorized on SiteReverseURLTarget")
	}
	unqualified := baseDecision
	unqualified.Authorization.Ref = egressRuleID("audience.Azure SAS Token")
	if authFn(unqualified) {
		t.Fatal("ordinary unqualified audience.azure_sas_token must not be authorized on blob storage host")
	}
	wrongSite := baseDecision
	wrongSite.SiteID = SiteReverseHeader
	wrongSite.Location = egressevidence.LocationHeader
	if authFn(wrongSite) {
		t.Fatal("qualified GitHub blob SAS ref must not be authorized on SiteReverseHeader")
	}
	httpUpstream, _ := url.Parse("http://tmaproduction.blob.core.windows.net")
	if AuthorizeReverseEgressDecision(reg, cfg, sc, httpUpstream)(baseDecision) {
		t.Fatal("qualified GitHub blob SAS ref must not be authorized on non-HTTPS upstream")
	}
}

func TestReverseProxyEgressEvidenceIncompleteBodyInspectionMarksUnverified(t *testing.T) {
	rp, run, _ := newTestReverseEgressSetup(t, config.ActionWarn, false)
	// A minimal RAR header triggers FileInspectionIncomplete in warn mode with
	// zero DLP matches. Forwarding must still succeed, and the scoped egress
	// run must close as unverified rather than checked_no_findings.
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/upload", bytes.NewReader([]byte("Rar!\x1a\x07\x01\x00")))
	req.Header.Set("Content-Type", "video/mp4")
	w := httptest.NewRecorder()
	rp.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("warn-mode incomplete upload status = %d, want 200 (body=%s)", w.Code, w.Body.String())
	}
	if !run.Interrupted() {
		t.Fatal("expected incomplete body inspection in warn mode to interrupt egress run")
	}
	start, end := run.Seal()
	observeAllReverseSites(t, run, start, end)
	if got := run.Report(); got.Status != "unverified" {
		t.Fatalf("report = %+v, want unverified after forwarding partially inspected body", got)
	}

	t.Run("incomplete_inspection_carries_across_capacity_rotation", func(t *testing.T) {
		cfg := config.Defaults()
		cfg.Internal = nil
		cfg.DLP.ScanEnv = false
		cfg.DLP.Patterns = []config.DLPPattern{{
			Name:     "SyntheticMarker",
			Regex:    "BENIGN_EGRESS_MARKER",
			Severity: config.SeverityMedium,
		}}
		cfg.RequestBodyScanning.Enabled = true
		cfg.RequestBodyScanning.Action = config.ActionWarn
		cfg.FlightRecorder.Enabled = true
		cfg.FlightRecorder.RequireReceipts = true
		cfg.ApplyDefaults()
		sc := scanner.MustNew(cfg)
		t.Cleanup(sc.Close)

		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		upstreamURL, _ := url.Parse("https://api.vendor.example")
		reg, err := ReverseProxyEgressRegistry()
		if err != nil {
			t.Fatal(err)
		}
		makeRun := func(gen uint64, maxDec int) *egresswriter.Run {
			rec, err := recorder.NewWithScanner(recorder.Config{Enabled: true, Dir: t.TempDir(), Redact: true, SignCheckpoints: true}, sc, priv)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = rec.Close() })
			r, err := egresswriter.NewRun(egresswriter.WriterConfig{
				Registry:     reg,
				Recorder:     rec,
				Session:      "egress",
				Principal:    "local",
				Actor:        "pipelock",
				PolicyHash:   cfg.CanonicalPolicyHash(),
				Signer:       proxydecision.NewKeyedSigner(priv),
				PublicKey:    pub,
				Timeout:      time.Minute,
				MaxDecisions: maxDec,
				Authorize:    AuthorizeReverseEgressDecision(reg, cfg, sc, upstreamURL),
			}, egressevidence.HealthScope{
				Generation:    gen,
				AgentID:       "local",
				SessionID:     ReverseProxyEgressScope,
				DestinationID: "rp:incomplete-rot",
			}, true)
			if err != nil {
				t.Fatal(err)
			}
			return r
		}

		run1 := makeRun(1, 1)
		// Fill run1 so the request's next decision rotates to run2.
		fillTr := &reverseEgressTracker{run: run1, required: true, ctx: t.Context(), sc: sc, upstream: upstreamURL, actionID: receiptcontent.NewGeneratedID().String()}
		fillTr.recordBlocked(t.Context(), SiteReverseBodyOriginal, egressevidence.PatternConfigured, "SyntheticMarker")
		run2 := makeRun(2, 5)

		tr := &reverseEgressTracker{
			run:      run1,
			required: true,
			ctx:      t.Context(),
			sc:       sc,
			upstream: upstreamURL,
			actionID: receiptcontent.NewGeneratedID().String(),
			rotateOnCapacity: func(*egresswriter.Run) (*egresswriter.Run, func(), error) {
				rel, ok := run2.BeginUse()
				if !ok {
					return nil, nil, egresswriter.ErrWriterUnavailable
				}
				return run2, rel, nil
			},
		}
		defer tr.close(t.Context())
		tr.recordIncompleteInspection()
		if err := tr.recordForward(
			t.Context(), SiteReverseBodyOriginal, egressevidence.PatternConfigured, "SyntheticMarker",
			egressevidence.FindingObserve, egressevidence.ByteFormOriginal,
			egressevidence.Authorization{Kind: egressevidence.AuthorizationNone},
		); err != nil {
			t.Fatalf("recordForward across rotation: %v", err)
		}
		tr.finishForwarded(t.Context(), true)

		if !run1.Interrupted() || !run2.Interrupted() {
			t.Fatalf("expected both original and replacement runs interrupted: run1=%v run2=%v", run1.Interrupted(), run2.Interrupted())
		}
		s2, e2 := run2.Seal()
		observeAllReverseSites(t, run2, s2, e2)
		if got := run2.Report(); got.Status != "unverified" {
			t.Fatalf("replacement run report = %+v, want unverified", got)
		}
	})
}

func TestReverseProxyEgressEvidenceQualifiedSignInBearer(t *testing.T) {
	if !scanner.BuiltInQualifiedAudienceHostMatches(scanner.AudienceRuleSignInBearer, "chatgpt.com.") {
		t.Fatal("expected trailing-dot chatgpt.com. to match sign-in bearer route")
	}
	if !scanner.BuiltInQualifiedAudienceHostMatches(scanner.AudienceRuleSignInBearer, "CHATGPT.COM.") {
		t.Fatal("expected uppercase trailing-dot CHATGPT.COM. to match sign-in bearer route")
	}
	if scanner.BuiltInQualifiedAudienceHostMatches(scanner.AudienceRuleSignInBearer, "evil.chatgpt.com.") {
		t.Fatal("unexpected sign-in bearer route match for subdomain evil.chatgpt.com.")
	}

	// Build a synthetic JWT carrying ChatGPT Codex sign-in claims at runtime.
	jwtHeader := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`))
	jwtClaims := base64.RawURLEncoding.EncodeToString([]byte(`{"iss":"https://auth.openai.com","client_id":"app_EMoamEEZ73f0CkXaXp7hrann","sub":"user-1"}`))
	jwtSig := base64.RawURLEncoding.EncodeToString([]byte("synthetic-signature-bytes"))
	token := jwtHeader + "." + jwtClaims + "." + jwtSig

	for _, tc := range []struct {
		name     string
		upstream string
	}{
		{name: "canonical_host", upstream: "https://chatgpt.com"},
		{name: "trailing_dot_host", upstream: "https://chatgpt.com."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config.Defaults()
			cfg.Internal = nil
			cfg.DLP.ScanEnv = false
			cfg.ReverseProxy.Enabled = true
			cfg.ReverseProxy.Upstream = tc.upstream
			cfg.RequestBodyScanning.Enabled = true
			cfg.RequestBodyScanning.ScanHeaders = true
			cfg.RequestBodyScanning.HeaderMode = config.HeaderModeAll
			cfg.RequestBodyScanning.Action = config.ActionBlock
			cfg.FlightRecorder.Enabled = true
			cfg.FlightRecorder.RequireReceipts = true
			cfg.ApplyDefaults()
			cfg.Internal = nil

			sc := scanner.MustNew(cfg)
			t.Cleanup(sc.Close)

			pub, priv, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			upstreamURL, err := url.Parse(cfg.ReverseProxy.Upstream)
			if err != nil {
				t.Fatal(err)
			}
			reg, err := ReverseProxyEgressRegistryForProfile(cfg.ReverseProxy.Profile)
			if err != nil {
				t.Fatal(err)
			}
			rec, err := recorder.NewWithScanner(recorder.Config{Enabled: true, Dir: t.TempDir(), Redact: true, SignCheckpoints: true}, sc, priv)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = rec.Close() })

			authFn := AuthorizeReverseEgressDecision(reg, cfg, sc, upstreamURL)
			run, err := egresswriter.NewRun(egresswriter.WriterConfig{
				Registry:     reg,
				Recorder:     rec,
				Session:      "egress",
				Principal:    "local",
				Actor:        "pipelock",
				PolicyHash:   cfg.CanonicalPolicyHash(),
				Signer:       proxydecision.NewKeyedSigner(priv),
				PublicKey:    pub,
				Timeout:      time.Minute,
				MaxDecisions: 10,
				Authorize:    authFn,
			}, egressevidence.HealthScope{
				Generation:    1,
				AgentID:       "local",
				SessionID:     ReverseProxyEgressScope,
				DestinationID: "rp:signin-bearer:" + tc.name,
			}, true)
			if err != nil {
				t.Fatal(err)
			}

			var cfgPtr atomic.Pointer[config.Config]
			cfgPtr.Store(cfg)
			var scPtr atomic.Pointer[scanner.Scanner]
			scPtr.Store(sc)
			var runPtr atomic.Pointer[egresswriter.Run]
			runPtr.Store(run)

			forwarded := false
			rp := NewReverseProxy(upstreamURL, &cfgPtr, &scPtr, audit.NewNop(), metrics.New(), nil, nil, nil)
			attachTestReceiptEmitter(t, rp, cfg, sc, priv)
			rp.SetEgressEvidenceRun(&runPtr)
			rp.proxy.Transport = roundTripperFunc(func(r *http.Request) (*http.Response, error) {
				forwarded = true
				httptrace.ContextClientTrace(r.Context()).WroteRequest(httptrace.WroteRequestInfo{})
				return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("{}")), Request: r}, nil
			})

			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/backend-api/codex/responses", strings.NewReader(`{"ok":true}`))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Authorization", "Bearer "+token)
			w := httptest.NewRecorder()
			rp.ServeHTTP(w, req)
			if w.Code != http.StatusOK {
				t.Fatalf("sign-in bearer status = %d, want 200 (body=%s)", w.Code, w.Body.String())
			}
			if !forwarded {
				t.Fatal("expected sign-in bearer request to reach upstream transport")
			}

			start, end := run.Seal()
			observeAllReverseSites(t, run, start, end)
			if got := run.Report(); got.Status != "findings" || got.Observed.Decisions != 1 || !got.Observed.PairedAll {
				t.Fatalf("report = %+v, want findings with 1 paired decision", got)
			}

			// Ordinary JWT Token allowlist must NOT be broadened to chatgpt.com, and
			// the qualified sign-in rule must only authorize SiteReverseHeader over HTTPS.
			wantDestRef, wantDestRedaction := reverseEgressDestination(t.Context(), sc, upstreamURL)
			baseDecision := egressevidence.Decision{
				Version:              egressevidence.ContractVersion,
				ActionID:             receiptcontent.NewGeneratedID().String(),
				DecisionID:           receiptcontent.NewGeneratedID().String(),
				SiteID:               SiteReverseHeader,
				Plane:                egressevidence.PlaneProxy,
				Transport:            egressevidence.TransportReverse,
				Location:             egressevidence.LocationHeader,
				View:                 egressevidence.ViewOriginal,
				Boundary:             egressevidence.BoundaryUpstreamRequest,
				Phase:                egressevidence.PhaseIntent,
				DestinationKind:      egressevidence.DestinationNetwork,
				DestinationRef:       wantDestRef,
				DestinationRedaction: wantDestRedaction,
				PatternClass:         egressevidence.PatternConfigured,
				RuleID:               "dlp.jwt_token",
				FindingDisposition:   egressevidence.FindingAuthorize,
				PlannedByteForm:      egressevidence.ByteFormOriginal,
				PersistencePolicy:    egressevidence.PersistenceRequired,
				Authorization: egressevidence.Authorization{
					Kind:   egressevidence.AuthorizationPermit,
					Ref:    egressRuleID("audience.JWT Token." + scanner.AudienceRuleSignInBearer),
					Origin: egressevidence.PolicyOriginBuiltin,
				},
			}
			if !authFn(baseDecision) {
				t.Fatal("expected qualified sign-in bearer ref to be authorized on SiteReverseHeader")
			}
			unqualified := baseDecision
			unqualified.Authorization.Ref = egressRuleID("audience.JWT Token")
			if authFn(unqualified) {
				t.Fatal("ordinary unqualified audience.jwt_token must not be authorized on chatgpt.com")
			}
			wrongSite := baseDecision
			wrongSite.SiteID = SiteReverseBodyOriginal
			wrongSite.Location = egressevidence.LocationBody
			if authFn(wrongSite) {
				t.Fatal("qualified sign-in bearer ref must not be authorized on SiteReverseBodyOriginal")
			}
			httpUpstream, _ := url.Parse("http://chatgpt.com")
			if AuthorizeReverseEgressDecision(reg, cfg, sc, httpUpstream)(baseDecision) {
				t.Fatal("qualified sign-in bearer ref must not be authorized on non-HTTPS upstream")
			}
		})
	}
}
