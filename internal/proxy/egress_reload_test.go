// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/metrics"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

func TestEgressCollectionConfigSwap(t *testing.T) {
	cfg := config.Defaults()
	cfg.Internal = nil
	cfg.DLP.ScanEnv = false
	p := newTestProxyWithConfig(t, cfg)
	p.metrics.BeginEgressCheck().Finish(metrics.EgressClean)
	read := func(want bool) {
		t.Helper()
		w := httptest.NewRecorder()
		p.metrics.StatsHandler()(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/stats", nil))
		var out struct {
			Report struct {
				Interrupted *bool  `json:"interrupted"`
				Status      string `json:"status"`
			} `json:"egress_collection"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		if out.Report.Interrupted == nil || *out.Report.Interrupted != want || (want && out.Report.Status != "unverified") {
			t.Fatal(out.Report)
		}
	}
	read(false)
	rejected := cfg.Clone()
	rejected.EgressProxy.URL = "http://parent.vendor.example:3128"
	if p.Reload(rejected, scanner.MustNew(rejected)) {
		t.Fatal("unexpected reload")
	}
	read(false)
	next := config.Defaults()
	next.Internal = nil
	next.DLP.ScanEnv = false
	if !p.Reload(next, scanner.MustNew(next)) {
		t.Fatal("reload failed")
	}
	p.metrics.BeginEgressCheck().Finish(metrics.EgressClean)
	read(true)
}
