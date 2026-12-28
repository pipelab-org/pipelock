// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/blockreason"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/receipt"
)

func TestOptionalResponseDecisionPolicyHash(t *testing.T) {
	for _, surface := range []string{"proxy", "reverse"} {
		for _, supplied := range []bool{false, true} {
			t.Run(surface+"/"+map[bool]string{false: "snapshot", true: "preserved"}[supplied], func(t *testing.T) {
				f := newDualEmitFixture(t, false)
				cfg := config.Defaults()
				cfg.ResponseScanning.Action = config.ActionStrip
				opts := receipt.EmitOpts{ActionID: receipt.NewActionID(), Verdict: config.ActionAllow, Layer: "response_decision", Transport: TransportForward, Method: http.MethodGet, Target: "https://api.vendor.example/content"}
				want := cfg.CanonicalPolicyHash()
				if supplied {
					want = strings.Repeat("b", 64)
					opts.PolicyHash = want
				}
				var err error
				if surface == "proxy" {
					err = f.p.confirmResponseDecision(cfg, opts)
				} else {
					rp := &ReverseProxyHandler{cfgPtr: &f.p.cfgPtr, logger: f.p.logger, metrics: f.p.metrics, receiptEmitterPtr: &f.p.receiptEmitterPtr, v2EmitterPtr: &f.p.v2EmitterPtr, owner: f.p}
					err = rp.confirmResponseDecision(cfg, opts)
				}
				if err != nil {
					t.Fatal(err)
				}
				if err := f.rec.Close(); err != nil {
					t.Fatal(err)
				}
				records := extractReceiptsFromDir(t, f.dir)
				if len(records) != 1 {
					t.Fatalf("receipts=%d", len(records))
				}
				if got := records[0].ActionRecord.PolicyHash; got != want {
					t.Fatalf("policy hash=%q want snapshot %q", got, want)
				}
			})
		}
	}
}

// A retry based only on the old transient hint can repeat a completed write.
// Check the actual response fields, without decoder defaults.
func checkResponseReceiptRefusal(t *testing.T, resp *http.Response) {
	t.Helper()
	checkReceiptRefusal(t, resp.StatusCode, resp.Header, "response_receipt_failed", "none")
}

func checkReceiptRefusal(t *testing.T, status int, h http.Header, reason, retry string) {
	t.Helper()
	if status != http.StatusForbidden || h.Get(blockreason.HeaderReason) != reason ||
		h.Get(blockreason.HeaderSeverity) != "critical" || h.Get(blockreason.HeaderRetry) != retry {
		t.Errorf("receipt refusal: status=%d reason=%q severity=%q retry=%q, want 403 %q critical %q",
			status, h.Get(blockreason.HeaderReason), h.Get(blockreason.HeaderSeverity), h.Get(blockreason.HeaderRetry), reason, retry)
	}
}

func TestInterceptResponseConfirmationWithoutProxy(t *testing.T) {
	cfg := config.Defaults()
	cfg.FlightRecorder.RequireReceipts = true
	w := httptest.NewRecorder()
	if !interceptConfirmResponseOrBlock(&InterceptContext{Config: cfg}, w, receipt.EmitOpts{}) {
		t.Fatal("missing proxy did not fail closed")
	}
	resp := w.Result()
	defer func() { _ = resp.Body.Close() }()
	checkResponseReceiptRefusal(t, resp)
}
