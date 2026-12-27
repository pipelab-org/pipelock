// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package metrics

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sync"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

func readEgress(t *testing.T, m *Metrics, operational any, fault bool, active bool) {
	t.Helper()
	w := httptest.NewRecorder()
	m.StatsHandler()(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/stats", nil))
	var response struct {
		Summary map[string]any `json:"secret_egress"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	want := map[string]any{
		"body_hits": 0.0, "header_hits": 0.0, "body_redactions": 0.0,
		"warn_matches": 0.0, "dropped_matches": 0.0, "credential_audience_allows": 0.0,
		"local_recorder_operational": operational, "recorder_fault_observed": fault,
		"coverage": "unavailable",
	}
	if active {
		for i, key := range []string{"body_hits", "header_hits", "body_redactions", "warn_matches", "dropped_matches", "credential_audience_allows"} {
			want[key] = float64(i + 1)
		}
	}
	if !reflect.DeepEqual(response.Summary, want) {
		t.Fatalf("summary = %#v, want %#v", response.Summary, want)
	}
}

func TestEgressIncompleteInspection(t *testing.T) {
	const agent = "example"
	// Recording an incomplete inspection is safe without a collector.
	var disabled *Metrics
	disabled.RecordIncompleteBodyInspection(config.ActionWarn, agent)
	disabled.RecordIncompleteHeaderInspection(config.ActionWarn, agent)

	m := New()
	m.RecordIncompleteBodyInspection(config.ActionWarn, agent)
	if got := testutil.ToFloat64(m.bodyDLPHits.WithLabelValues(config.ActionWarn, agent)); got != 1 {
		t.Errorf("incomplete body inspection counter = %v, want 1", got)
	}
	m.RecordIncompleteHeaderInspection(config.ActionWarn, agent)
	if got := testutil.ToFloat64(m.headerDLPHits.WithLabelValues(config.ActionWarn, agent)); got != 1 {
		t.Errorf("incomplete header inspection counter = %v, want 1", got)
	}
	readEgress(t, m, nil, false, false)
}

func TestEgressObservations(t *testing.T) {
	m := New()
	readEgress(t, m, nil, false, false)
	const label = "synthetic"
	m.RecordBodyDLP(label, label)
	for range 2 {
		m.RecordHeaderDLP(label, label)
	}
	for _, n := range []int{-1, 0, 1, 2} {
		m.RecordBodyRedactions(label, label, label, label, label, n)
	}
	for range 4 {
		m.RecordDLPWarnMatch(label, label)
	}
	for range 5 {
		m.RecordDLPDroppedMatch(label, label, label)
	}
	for range 6 {
		m.RecordDLPCredentialAudienceAllow(label, label)
	}
	readEgress(t, m, nil, false, true)
	m.SetEvidenceHealthFunc(func() (EvidenceHealthStats, bool) {
		return EvidenceHealthStats{LocalRecorderOperational: true}, true
	})
	readEgress(t, m, true, false, true)
}

func TestEgressRecorderLifecycle(t *testing.T) {
	for name, record := range map[string]func(*Metrics){
		"emit":     func(m *Metrics) { m.RecordEmitFailure("record") },
		"sequence": func(m *Metrics) { m.RecordEvidenceSequenceGap("resume") },
		"sync":     func(m *Metrics) { m.RecordFsyncError(false, 1) },
		"tail":     func(m *Metrics) { m.RecordEvidenceTornTail("synthetic", 1) },
	} {
		t.Run(name, func(t *testing.T) {
			m := New()
			record(m)
			readEgress(t, m, nil, true, false)
			m.SetEvidenceHealthFunc(func() (EvidenceHealthStats, bool) { return EvidenceHealthStats{}, true })
			readEgress(t, m, false, true, false)
			m.SetEvidenceHealthFunc(func() (EvidenceHealthStats, bool) { return EvidenceHealthStats{LocalRecorderOperational: true}, true })
			readEgress(t, m, true, true, false)
			m.SetEvidenceHealthFunc(func() (EvidenceHealthStats, bool) { return EvidenceHealthStats{}, false })
			readEgress(t, m, nil, true, false)
			readEgress(t, New(), nil, false, false)
		})
	}
}

func TestEgressFaultFollowsHealthRead(t *testing.T) {
	m := New()
	m.SetEvidenceHealthFunc(func() (EvidenceHealthStats, bool) {
		m.RecordEmitFailure("record")
		m.RecordEvidenceTornTail("synthetic", 1)
		return EvidenceHealthStats{LocalRecorderOperational: true}, true
	})
	w := httptest.NewRecorder()
	m.StatsHandler()(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/stats", nil))
	var body struct {
		SecretEgress struct {
			Operational *bool `json:"local_recorder_operational"`
			Fault       bool  `json:"recorder_fault_observed"`
		} `json:"secret_egress"`
		Receipts struct {
			EmitFailures []rankedEntry `json:"emit_failures"`
		} `json:"receipts"`
		Evidence *struct {
			Torn bool `json:"torn_tail_present"`
		} `json:"evidence_health"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.SecretEgress.Operational == nil || !*body.SecretEgress.Operational || !body.SecretEgress.Fault {
		t.Fatalf("secret_egress = %+v, want operational true and fault true", body.SecretEgress)
	}
	if body.Evidence == nil || !body.Evidence.Torn {
		t.Fatalf("evidence torn tail = %+v, want present", body.Evidence)
	}
	if len(body.Receipts.EmitFailures) != 1 || body.Receipts.EmitFailures[0].Name != "record" || body.Receipts.EmitFailures[0].Count != 1 {
		t.Fatalf("emit failures = %+v, want one record failure", body.Receipts.EmitFailures)
	}
}

func TestEgressConcurrent(t *testing.T) {
	m := New()
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for range 50 {
				m.RecordDLPWarnMatch("synthetic", "sample")
				m.StatsHandler()(httptest.NewRecorder(), httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/stats", nil))
			}
		})
	}
	wg.Wait()
	if got := m.egress.warnings.Load(); got != 200 {
		t.Fatalf("got %d warnings", got)
	}
}

func TestEgressSelfAuditHistory(t *testing.T) {
	m := New()
	// A measurement error alone says nothing about recorder integrity.
	m.RecordSelfAuditFailure("sampler_error")
	readEgress(t, m, nil, false, false)
	m.SetEvidenceSelfAuditOK(false)
	readEgress(t, m, nil, true, false)
	m.SetEvidenceSelfAuditOK(true)
	m.SetEvidenceHealthFunc(func() (EvidenceHealthStats, bool) {
		return EvidenceHealthStats{LocalRecorderOperational: true}, true
	})
	readEgress(t, m, true, true, false)
	m.SetEvidenceHealthFunc(nil)
	readEgress(t, m, nil, true, false)
}
