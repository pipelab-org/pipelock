// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/audit"
	"github.com/luckyPipewrench/pipelock/internal/blockreason"
	"github.com/luckyPipewrench/pipelock/internal/emit"
	"github.com/luckyPipewrench/pipelock/internal/metrics"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

type offlineDecisionSink struct{ blocks []emit.Event }

func (s *offlineDecisionSink) Emit(_ context.Context, e emit.Event) error {
	if e.Type == string(audit.EventBlocked) {
		s.blocks = append(s.blocks, e)
	}
	return errors.New("offline")
}
func (*offlineDecisionSink) Close() error { return nil }

func TestSIEMReceiptCorrelation(t *testing.T) {
	for _, tc := range []struct{ transport, method, target string }{
		{TransportFetch, http.MethodGet, "/fetch?url=https://blocked.example/"},
		{TransportForward, http.MethodGet, "http://blocked.example/"},
		{TransportWS, http.MethodGet, "/ws?url=wss://blocked.example/"},
		{TransportConnect, http.MethodConnect, "blocked.example:443"},
	} {
		for _, mode := range []string{"recorded", "disabled", "failed"} {
			t.Run(tc.transport+"/"+mode, func(t *testing.T) {
				cfg := testScannerConfig()
				cfg.Enforce = ptrBool(true)
				cfg.WebSocketProxy.Enabled = true
				cfg.FetchProxy.Monitoring.Blocklist = []string{"blocked.example"}
				sc := scanner.MustNew(cfg)
				t.Cleanup(sc.Close)
				logger, err := audit.NewWithStream("json", "stdout", "", true, true, io.Discard)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(logger.Close)
				sink := new(offlineDecisionSink)
				logger.SetEmitter(emit.NewEmitter("edge", sink))
				p, err := New(cfg, logger, sc, metrics.New())
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(p.Close)
				h := newReceiptProxyHelper(t)
				if mode != "disabled" {
					p.receiptEmitterPtr.Store(h.emitter)
				}
				if mode == "failed" {
					h.emitter.MarkUnhealthy(errors.New("unavailable"))
				}
				w := httptest.NewRecorder()
				req := httptest.NewRequestWithContext(t.Context(), tc.method, tc.target, nil)
				p.Handler().ServeHTTP(w, req)
				if w.Code != http.StatusForbidden || len(sink.blocks) != 1 {
					t.Fatalf("status=%d blocks=%v", w.Code, sink.blocks)
				}
				fields := sink.blocks[0].Fields
				hash := strings.TrimPrefix(cfg.CanonicalPolicyHash(), "sha256:")
				if fields["policy_hash"] != hash || fields["request_id"] == nil || fields["request_id"] == "" {
					t.Fatalf("missing correlation: %v", fields)
				}
				id, ok := fields["action_id"]
				if mode != "recorded" {
					_ = h.findReceipts(t)
					if ok {
						t.Fatalf("unrecorded action: %v", id)
					}
					return
				}
				header := w.Header().Get(blockreason.HeaderRecordedReceipt)
				if !ok || id != header {
					t.Fatalf("header=%q fields=%v", header, fields)
				}
				receipts := h.findReceipts(t)
				requireSignedRecordedReceipt(t, h, receipts, header)
				for _, r := range receipts {
					if r.ActionRecord.ActionID == header && (r.ActionRecord.PolicyHash != hash || r.ActionRecord.RequestID != fields["request_id"]) {
						t.Fatal("receipt does not match alert")
					}
				}
			})
		}
	}
}
