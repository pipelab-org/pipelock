// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package metrics

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
)

const fragmentMemoryMetric = "pipelock_cross_request_fragment_buffer_bytes"

func TestPrometheusHandler_CEELiveState(t *testing.T) {
	t.Parallel()
	t.Run("manual gauge", func(t *testing.T) {
		m := New()
		handler := m.PrometheusHandler()
		m.SetCrossRequestFragmentBytes(13)
		checkExportedSample(t, scrapeMetricsHandler(t, handler), fragmentMemoryMetric+" 13")
	})

	for _, tc := range []struct {
		name   string
		change func(*Metrics, *atomic.Int64)
		want   int
	}{
		{"callback installed after handler", nil, 78},
		{"retained bytes grow", func(_ *Metrics, retained *atomic.Int64) { retained.Store(120) }, 120},
		{"retained bytes cleared", func(_ *Metrics, retained *atomic.Int64) { retained.Store(0) }, 0},
		{"callback replaced", func(m *Metrics, _ *atomic.Int64) {
			m.SetCEEStatsFunc(func() CEEStats { return CEEStats{FragmentBufferBytes: 9} })
		}, 9},
		{"callback removed preserves manual setter", func(m *Metrics, _ *atomic.Int64) {
			m.SetCEEStatsFunc(nil)
			m.SetCrossRequestFragmentBytes(27)
		}, 27},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := New()
			handler := m.PrometheusHandler()
			check := func(want int) {
				t.Helper()
				checkExportedSample(t, scrapeMetricsHandler(t, handler), fmt.Sprintf("%s %d", fragmentMemoryMetric, want))
			}
			var retained atomic.Int64
			m.SetCrossRequestFragmentBytes(13)
			retained.Store(78)
			m.SetCEEStatsFunc(func() CEEStats {
				return CEEStats{FragmentBufferActive: true, FragmentBufferBytes: int(retained.Load())}
			})
			if tc.change != nil {
				check(78)
				tc.change(m, &retained)
			}
			check(tc.want)
		})
	}
}

func TestPrometheusHandler_CEECallbackOutsideLock(t *testing.T) {
	t.Parallel()
	m := New()
	m.SetCEEStatsFunc(func() CEEStats {
		// Taking the registration lock here must not deadlock the scrape.
		m.SetCEEStatsFunc(nil)
		return CEEStats{FragmentBufferActive: true, FragmentBufferBytes: 41}
	})
	checkExportedSample(t, scrapeMetrics(t, m), fragmentMemoryMetric+" 41")
}

func TestPrometheusHandler_CEEConcurrentReplacement(t *testing.T) {
	t.Parallel()
	m := New()
	handler := m.PrometheusHandler()
	var wg sync.WaitGroup
	wg.Go(func() {
		for i := 0; i < 40; i++ {
			value := i
			m.SetCEEStatsFunc(func() CEEStats { return CEEStats{FragmentBufferBytes: value} })
		}
	})
	for i := 0; i < 4; i++ {
		wg.Go(func() {
			for j := 0; j < 10; j++ {
				w := httptest.NewRecorder()
				handler.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/metrics", nil))
				if w.Code != http.StatusOK {
					t.Errorf("concurrent scrape status=%d", w.Code)
				}
			}
		})
	}
	wg.Wait()
	// Once writers settle, both operator views must agree on the current value.
	m.SetCEEStatsFunc(func() CEEStats { return CEEStats{FragmentBufferBytes: 53} })
	checkExportedSample(t, scrapeMetricsHandler(t, handler), fragmentMemoryMetric+" 53")
	w := httptest.NewRecorder()
	m.StatsHandler().ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/stats", nil))
	var stats statsResponse
	if err := json.Unmarshal(w.Body.Bytes(), &stats); err != nil {
		t.Fatal(err)
	}
	if stats.CEE.FragmentBufferBytes != 53 {
		t.Fatalf("JSON retained bytes=%d, want 53", stats.CEE.FragmentBufferBytes)
	}
}
