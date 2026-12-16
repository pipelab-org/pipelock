// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/addressprotect"
	"github.com/luckyPipewrench/pipelock/internal/audit"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/metrics"
	"github.com/luckyPipewrench/pipelock/internal/redact"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

func TestEgressHTTPCollection(t *testing.T) {
	cfg := config.Defaults()
	cfg.DLP.ScanEnv = false
	cfg.DLP.Patterns = append(cfg.DLP.Patterns, config.DLPPattern{
		Name: "Example", Regex: "EGRESS_SAMPLE", Severity: config.SeverityHigh,
	})
	cfg.RequestBodyScanning.Enabled = true
	cfg.RequestBodyScanning.Action = config.ActionBlock
	cfg.RequestBodyScanning.ScanHeaders = true
	cfg.RequestBodyScanning.HeaderMode = config.HeaderModeAll
	cfg.ApplyDefaults()
	cfg.Internal = nil
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)
	m := metrics.New()
	p, err := New(cfg, audit.NewNop(), sc, m)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	check := func(started, findings, incomplete int) {
		t.Helper()
		c := egressCheckSnapshot(t, m)
		if c.Started != started || c.Finished != started || c.Findings != findings || c.Incomplete != incomplete {
			t.Fatalf("collection = %+v, want %d paired checks, %d findings, %d incomplete", c, started, findings, incomplete)
		}
	}
	header := func(ctx context.Context, value string) {
		_, _, _, scanErr := p.evalHeaderDLP(ctx, headerDLPParams{
			headers: http.Header{"X-Sample": {value}}, cfg: cfg, sc: sc, logger: audit.NewNop(),
			hostname: "api.vendor.example", target: "https://api.vendor.example/sample",
		})
		if (scanErr != nil) != (ctx.Err() != nil) {
			t.Fatalf("unexpected header error: %v", scanErr)
		}
	}
	header(t.Context(), "plain")
	check(1, 0, 0)
	header(t.Context(), "EGRESS_SAMPLE")
	check(2, 1, 0)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	header(ctx, "plain")
	check(3, 1, 1)
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "http://api.vendor.example/sample", strings.NewReader(`{"example":"EGRESS_SAMPLE"}`))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	p.handleForwardHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatalf("unexpected status %d", w.Code)
	}
	check(5, 2, 1)
}

func TestEgressHTTPSession(t *testing.T) {
	cfg := config.Defaults()
	cfg.Internal = nil
	cfg.DLP.ScanEnv = false
	cfg.CrossRequestDetection.Enabled = true
	cfg.CrossRequestDetection.FragmentReassembly.Enabled = true
	cfg.CrossRequestDetection.EntropyBudget.Enabled = false
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)
	fb := scanner.NewFragmentBuffer(1<<20, 8, 300)
	t.Cleanup(fb.Close)
	m := metrics.New()
	opts := ceeAdmitOptions{
		Agent: "example", ClientIP: "203.0.113.44", Outbound: []byte("sample"),
		BodyFragmentPayloads: map[string][]byte{"field": []byte("sample")},
		Config:               cfg.CrossRequestDetection, Fragments: fb, Scanner: sc, Logger: audit.NewNop(), Metrics: m,
	}
	ceeAdmit(t.Context(), opts)
	if c := egressCheckSnapshot(t, m); c.Started != 2 || c.Finished != 2 || c.Findings != 0 || c.Incomplete != 0 {
		t.Fatalf("unexpected session result %+v", c)
	}
	opts.PathPayload = &ceePathPayload{depthExceeded: true}
	ceeAdmit(t.Context(), opts)
	if c := egressCheckSnapshot(t, m); c.Started != 3 || c.Finished != 3 || c.Findings != 0 || c.Incomplete != 1 {
		t.Fatalf("unexpected incomplete result %+v", c)
	}
}

func TestEgressHTTPAndWebSocketExemption(t *testing.T) {
	cfg := config.Defaults()
	cfg.DLP.ScanEnv = false
	cfg.RequestBodyScanning.Enabled = true
	cfg.RequestBodyScanning.ScanHeaders = true
	cfg.RequestBodyScanning.HeaderMode = config.HeaderModeAll
	cfg.ApplyDefaults()
	cfg.Internal = nil
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)
	m := metrics.New()
	p, err := New(cfg, audit.NewNop(), sc, m)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	h := http.Header{}
	h.Set(headerNameAuthorization, buildSigV4Authorization(sigV4HeaderTestKey()))
	_, _, _, err = p.evalHeaderDLP(t.Context(), headerDLPParams{headers: h, cfg: cfg, sc: sc, logger: audit.NewNop(), target: sigV4HeaderAWSTarget})
	if c := egressCheckSnapshot(t, m); err != nil || c.Findings != 1 || c.Incomplete != 0 {
		t.Errorf("HTTP exempt observation %+v", c)
	}
	blocked, _, _, _, _, err := p.dlpScanWSHeaders(t.Context(), h, sc, cfg, sigV4HeaderAWSTarget, audit.LogContext{})
	if c := egressCheckSnapshot(t, m); blocked || err != nil || c.Findings != 2 || c.Incomplete != 0 {
		t.Errorf("WebSocket exempt observation %+v", c)
	}
}

func TestEgressHTTPBodyPolicyScope(t *testing.T) {
	for _, r := range []BodyScanResult{
		{InjectionMatches: []scanner.ResponseMatch{{}}},
		{AddressFindings: []addressprotect.Finding{{}}},
		{EntropyFinding: &ContentEntropyFinding{}},
	} {
		if got := egressBodyResult(r); got != metrics.EgressClean {
			t.Errorf("completed non-secret check = %v", got)
		}
		r.ScanError = "incomplete"
		if got := egressBodyResult(r); got != metrics.EgressUnverified {
			t.Errorf("incomplete check = %v", got)
		}
		r.DLPMatches = []scanner.TextDLPMatch{{PatternName: "sample"}}
		if got := egressBodyResult(r); got != metrics.EgressFindingIncomplete {
			t.Errorf("partial secret finding = %v", got)
		}
	}
	if got := egressBodyResult(BodyScanResult{}); got != metrics.EgressUnverified {
		t.Errorf("unexplained result = %v", got)
	}
}

func TestEgressHTTPPreRedactionCancellation(t *testing.T) {
	sc := scanner.MustNew(testScannerConfig())
	t.Cleanup(sc.Close)
	for _, matcher := range []*redact.Matcher{nil, redact.NewDefaultMatcher()} {
		for _, canceled := range []bool{false, true} {
			ctx, cancel := context.WithCancel(t.Context())
			want := metrics.EgressClean
			if canceled {
				cancel()
				want = metrics.EgressUnverified
			}
			_, result := scanRequestBody(ctx, BodyScanRequest{
				Body: strings.NewReader("{}"), ContentType: contentTypeJSON, MaxBytes: 256,
				Scanner: sc, RedactMatcher: matcher,
			})
			cancel()
			if !result.Clean || egressBodyResult(result) != want {
				t.Errorf("redaction=%v canceled=%v clean=%v observation=%v want=%v", matcher != nil, canceled, result.Clean, egressBodyResult(result), want)
			}
		}
	}
}
