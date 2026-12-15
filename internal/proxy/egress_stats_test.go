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
				BodyHits *int `json:"body_hits"`
			} `json:"secret_egress"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &stats); err != nil {
			t.Fatal(err)
		}
		if stats.Egress.BodyHits == nil {
			t.Fatal("missing body hit count")
		}
		if *stats.Egress.BodyHits != want {
			t.Fatalf("expected %d body hits, got %d", want, *stats.Egress.BodyHits)
		}
	}
	check(0)
	recordBodyDLPObservation(m, config.ActionWarn, "example", nil)
	check(0)
	limits := []scanner.TextDLPMatch{{PatternName: scanner.UninspectableJSONNumberPattern}, {PatternName: scanner.UninspectableEncodedContentPattern}}
	recordBodyDLPObservation(m, config.ActionWarn, "example", limits)
	check(0)
	match := scanner.TextDLPMatch{PatternName: "example"}
	recordBodyDLPObservation(m, config.ActionWarn, "example", append(limits, match))
	check(1)
	recordBodyDLPObservation(m, config.ActionWarn, "example", []scanner.TextDLPMatch{match})
	check(2)
	w = httptest.NewRecorder()
	m.PrometheusHandler().ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/metrics", nil))
	if !strings.Contains(w.Body.String(), `pipelock_body_dlp_hits_total{action="warn",agent="example"} 4`) {
		t.Fatal("expected one legacy observation per result")
	}
}
