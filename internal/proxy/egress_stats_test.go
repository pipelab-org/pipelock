// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/audit"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/metrics"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

func TestEgressWithoutMetrics(t *testing.T) {
	matches := []scanner.TextDLPMatch{{PatternName: "example"}}
	recordBodyDLPObservation(nil, config.ActionWarn, "example", matches)
	recordHeaderDLPObservation(nil, config.ActionWarn, "example", matches)
}

func TestEgressBodyHitRequiresMatch(t *testing.T) {
	m := metrics.New()
	recordIncompleteFileObservation(m, nil, audit.LogContext{}, config.ActionWarn, "example", BodyScanResult{FileInspectionIncomplete: "sample"})
	w := httptest.NewRecorder()
	m.PrometheusHandler().ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/metrics", nil))
	if !strings.Contains(w.Body.String(), `pipelock_body_dlp_hits_total{action="warn",agent="example"} 1`) {
		t.Fatal("missing existing inspection metric")
	}
	check := func(want int) {
		t.Helper()
		w := httptest.NewRecorder()
		m.StatsHandler()(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/stats", nil))
		var stats struct {
			Egress struct {
				BodyHits   *int `json:"body_hits"`
				HeaderHits *int `json:"header_hits"`
			} `json:"secret_egress"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &stats); err != nil {
			t.Fatal(err)
		}
		if stats.Egress.HeaderHits == nil {
			t.Fatal("missing header hit count")
		}
		if *stats.Egress.HeaderHits != want {
			t.Fatalf("expected %d header hits, got %d", want, *stats.Egress.HeaderHits)
		}
		if stats.Egress.BodyHits == nil {
			t.Fatal("missing body hit count")
		}
		if *stats.Egress.BodyHits != want {
			t.Fatalf("expected %d body hits, got %d", want, *stats.Egress.BodyHits)
		}
	}
	check(0)
	observe := func(matches ...scanner.TextDLPMatch) {
		recordBodyDLPObservation(m, config.ActionWarn, "example", matches)
		recordHeaderDLPObservation(m, config.ActionWarn, "example", matches)
	}
	limitA := scanner.TextDLPMatch{PatternName: scanner.UninspectableJSONNumberPattern}
	limitB := scanner.TextDLPMatch{PatternName: scanner.UninspectableEncodedContentPattern}
	match := scanner.TextDLPMatch{PatternName: "example"}
	observe()
	check(0)
	observe(limitA, limitB)
	check(0)
	observe(limitA, limitB, match)
	check(1)
	observe(match, limitB, match)
	check(2)
	w = httptest.NewRecorder()
	m.PrometheusHandler().ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/metrics", nil))
	if !strings.Contains(w.Body.String(), `pipelock_body_dlp_hits_total{action="warn",agent="example"} 4`) {
		t.Fatal("expected one legacy body observation per result plus the file observation")
	}
	if !strings.Contains(w.Body.String(), `pipelock_header_dlp_hits_total{action="warn",agent="example"} 3`) {
		t.Fatal("expected one legacy header observation per nonempty result")
	}
}

func TestEgressForwardAndHeaderRequireMatch(t *testing.T) {
	cfg := config.Defaults()
	cfg.DLP.ScanEnv = false
	cfg.DLP.Patterns = append(cfg.DLP.Patterns, config.DLPPattern{
		Name:     "Synthetic Egress Sample",
		Regex:    `SYNTHETIC_EGRESS_SAMPLE`,
		Severity: config.SeverityHigh,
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
		t.Fatalf("proxy.New: %v", err)
	}
	t.Cleanup(p.Close)

	readCounts := func() (bodyHits, headerHits int) {
		t.Helper()
		w := httptest.NewRecorder()
		m.StatsHandler()(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/stats", nil))
		var stats struct {
			Egress struct {
				BodyHits   int `json:"body_hits"`
				HeaderHits int `json:"header_hits"`
			} `json:"secret_egress"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &stats); err != nil {
			t.Fatal(err)
		}
		return stats.Egress.BodyHits, stats.Egress.HeaderHits
	}

	postBody := func(payload, wantSubstr string) {
		t.Helper()
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "http://api.vendor.example/submit", strings.NewReader(payload))
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		p.handleForwardHTTP(w, req)
		if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), wantSubstr) {
			t.Fatalf("payload %q: expected 403 containing %q, got %d: %s", payload, wantSubstr, w.Code, w.Body.String())
		}
	}

	// Inspection-limit-only body must not count as a secret_egress body hit.
	postBody(`[1e10001]`, scanner.UninspectableJSONNumberPattern)
	if bodyHits, _ := readCounts(); bodyHits != 0 {
		t.Fatalf("inspection-limit-only forward body: got body_hits=%d, want 0", bodyHits)
	}
	// Mixed inspection limit + real synthetic DLP match counts once.
	postBody(`["SYNTHETIC_EGRESS_SAMPLE",1e10001]`, "Synthetic Egress Sample")
	if bodyHits, _ := readCounts(); bodyHits != 1 {
		t.Fatalf("mixed forward body: got body_hits=%d, want 1", bodyHits)
	}
	// Real synthetic DLP match counts once.
	postBody(`{"sample":"SYNTHETIC_EGRESS_SAMPLE"}`, "Synthetic Egress Sample")
	if bodyHits, _ := readCounts(); bodyHits != 2 {
		t.Fatalf("matched forward body: got body_hits=%d, want 2", bodyHits)
	}

	evalHeader := func(val string) {
		t.Helper()
		blocked, hadFinding, _, err := p.evalHeaderDLP(t.Context(), headerDLPParams{
			headers:  http.Header{"X-Sample": {val}},
			cfg:      cfg,
			sc:       sc,
			logger:   audit.NewNop(),
			hostname: "api.vendor.example",
			target:   "https://api.vendor.example/submit",
		})
		if err != nil || !blocked || !hadFinding {
			t.Fatalf("header %q: blocked=%v hadFinding=%v err=%v", val, blocked, hadFinding, err)
		}
	}

	// Inspection-limit-only header must not count as a secret_egress header hit.
	evalHeader(`[1e10001]`)
	if _, headerHits := readCounts(); headerHits != 0 {
		t.Fatalf("inspection-limit-only header: got header_hits=%d, want 0", headerHits)
	}
	// Mixed inspection limit + real synthetic DLP match counts once.
	evalHeader(`["SYNTHETIC_EGRESS_SAMPLE",1e10001]`)
	if _, headerHits := readCounts(); headerHits != 1 {
		t.Fatalf("mixed header: got header_hits=%d, want 1", headerHits)
	}
	// Real synthetic DLP match counts once.
	evalHeader(`SYNTHETIC_EGRESS_SAMPLE`)
	if _, headerHits := readCounts(); headerHits != 2 {
		t.Fatalf("matched header: got header_hits=%d, want 2", headerHits)
	}

	w := httptest.NewRecorder()
	m.PrometheusHandler().ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/metrics", nil))
	prom := w.Body.String()
	if !strings.Contains(prom, `pipelock_body_dlp_hits_total{action="block",agent="_default"} 3`) {
		t.Fatal("expected 3 legacy body DLP observations")
	}
	if !strings.Contains(prom, `pipelock_header_dlp_hits_total{action="block",agent=""} 3`) {
		t.Fatal("expected 3 legacy header DLP observations")
	}
}
