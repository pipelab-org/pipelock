// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/gobwas/ws"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

type expireBodyScanReader struct {
	io.Reader
	cancel context.CancelCauseFunc
}

func (r expireBodyScanReader) Read(p []byte) (int, error) {
	n, err := r.Reader.Read(p)
	r.cancel(errRequestScanTimeout)
	return n, err
}

func TestRequestDeadlineHTTPConsumers(t *testing.T) {
	for _, kind := range []string{"forward", "intercept", "reverse"} {
		for _, enforce := range []bool{false, true} {
			t.Run(kind+"/enforce_"+map[bool]string{false: "false", true: "true"}[enforce], func(t *testing.T) {
				cfg := testScannerConfig()
				cfg.DLP.ScanEnv = false
				cfg.Enforce = &enforce
				cfg.RequestBodyScanning.Action = config.ActionWarn
				cfg.DNS.HostOverrides = map[string][]string{"api.vendor.example": {"93.184.216.34"}}
				logger, logs := newCancelAuditLogger(t)
				var calls atomic.Int32
				var serve http.HandlerFunc
				var p *Proxy
				var reverse *ReverseProxyHandler
				if kind == "reverse" {
					rp, owner, _ := newReverseParityHarnessWithLogger(t, cfg, logger, func(http.ResponseWriter, *http.Request) { calls.Add(1) })
					p = owner
					reverse = rp
					serve = rp.ServeHTTP
				} else {
					p = newTestProxyWithConfig(t, cfg)
					p.logger = logger
					rt := forwardBoundaryRoundTripper(func(*http.Request) (*http.Response, error) { calls.Add(1); return nil, io.ErrUnexpectedEOF })
					p.client = &http.Client{Transport: rt}
					serve = p.handleForwardHTTP
					if kind == "intercept" {
						h := newInterceptHandler(&InterceptContext{TargetHost: "api.vendor.example", TargetPort: "443", Config: cfg, Scanner: p.ScannerPtr().Load(), Logger: logger, Metrics: p.metrics, ClientIP: "192.0.2.1", RequestID: "body-deadline", Proxy: p}, rt)
						serve = h.ServeHTTP
					}
				}
				rph := newReceiptProxyHelperWithMetrics(t, p.metrics)
				p.receiptEmitterPtr.Store(rph.emitter)
				if reverse != nil {
					reverse.SetReceiptEmitter(&p.receiptEmitterPtr)
				}
				ctx, cancel := context.WithCancelCause(t.Context())
				defer cancel(nil)
				req := httptest.NewRequestWithContext(ctx, http.MethodPost, "http://api.vendor.example/ordinary", expireBodyScanReader{Reader: strings.NewReader("ordinary body"), cancel: cancel})
				req.Header.Set("Content-Type", "text/plain")
				rec := httptest.NewRecorder()
				serve(rec, req)
				if rec.Code != http.StatusServiceUnavailable || calls.Load() != 0 || !strings.Contains(rec.Body.String(), errRequestScanTimeout.Error()) {
					t.Fatalf("deadline: status=%d upstream=%d body=%s", rec.Code, calls.Load(), rec.Body.String())
				}
				if rec.Header().Get("X-Pipelock-Block-Reason") != "parse_error" || rec.Header().Get("X-Pipelock-Block-Reason-Layer") != scanner.ScannerContext {
					t.Fatalf("deadline headers: %v", rec.Header())
				}
				assertIncompleteRequestLog(t, logs.String())
				receipts := 0
				for _, got := range rph.findReceipts(t) {
					if got.ActionRecord.Layer == scanner.ScannerContext {
						receipts++
						if got.ActionRecord.Pattern != errRequestScanTimeout.Error() || got.ActionRecord.Verdict != config.ActionBlock {
							t.Fatal("deadline receipt lost its failure reason")
						}
					}
				}
				if receipts != 1 {
					t.Fatalf("deadline emitted %d context receipts, want one", receipts)
				}

				if strings.Contains(logs.String(), "body_dlp") || strings.Contains(rec.Body.String(), "contains secret") {
					t.Fatal("deadline described as a credential finding")
				}
			})
		}
	}
}

func TestRequestDeadlineWebSocketConsumer(t *testing.T) {
	cfg := testScannerConfig()
	cfg.Enforce = new(false)
	cfg.RequestBodyScanning.Action = config.ActionWarn
	relay, _ := newWebSocketFrameSuppressionRelay(t, cfg, "wss://api.vendor.example/socket")
	ctx, cancel := context.WithCancelCause(t.Context())
	cancel(errRequestScanTimeout)
	body, result := relay.scanClientMessageBody(ctx, []byte("ordinary body"))
	if body != nil || result.ScanError != errRequestScanTimeout.Error() || bodyResultHasFinding(result) {
		t.Fatal("frame timeout became clean or a finding")
	}
	client, peer := net.Pipe()
	defer func() { _ = client.Close() }()
	defer func() { _ = peer.Close() }()
	relay.clientConn = client
	logger, logs := newCancelAuditLogger(t)
	done := make(chan bool, 1)
	go func() { done <- relay.handleClientMessageBodyResult(logger, body, result) }()
	assertWebSocketBoundaryClose(t, peer, ws.StatusInternalServerError)
	if !<-done {
		t.Fatal("deadline frame was forwarded")
	}
	if !strings.Contains(logs.String(), errRequestScanTimeout.Error()) || !strings.Contains(logs.String(), scanner.ScannerContext) {
		t.Fatalf("timeout missing from frame audit: %s", logs.String())
	}
}
