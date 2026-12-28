// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gobwas/ws"

	"github.com/luckyPipewrench/pipelock/internal/audit"
	"github.com/luckyPipewrench/pipelock/internal/capture"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/killswitch"
	"github.com/luckyPipewrench/pipelock/internal/metrics"
	"github.com/luckyPipewrench/pipelock/internal/receipt"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

func TestResponseScanCancellationIsAnErrorAcrossHTTPHandlers(t *testing.T) {
	for _, transport := range []string{"fetch", "forward", "intercept"} {
		t.Run(transport, func(t *testing.T) {
			cfg := testScannerConfig()
			cfg.DNS.HostOverrides = map[string][]string{"api.vendor.example": {"93.184.216.34"}}
			cfg.ResponseScanning.Enabled = true
			cfg.ResponseScanning.Action = config.ActionWarn
			cfg.DLP.ScanEnv = false
			var logs bytes.Buffer
			logger, err := audit.NewWithStream("json", "stdout", "", true, true, &logs)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(logger.Close)
			sc := scanner.MustNew(cfg)
			t.Cleanup(sc.Close)
			m := metrics.New()
			p, err := New(cfg, logger, sc, m)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(p.Close)
			obs := newReverseDLPRecordObserver()
			p.captureObs = obs
			rph := newReceiptProxyHelperWithMetrics(t, m)
			p.receiptEmitterPtr.Store(rph.emitter)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			rt := forwardBoundaryRoundTripper(func(r *http.Request) (*http.Response, error) {
				cancel()
				return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"text/plain"}}, Body: io.NopCloser(strings.NewReader("ordinary content")), Request: r}, nil
			})
			p.client = &http.Client{Transport: rt}
			target := "http://api.vendor.example/content"
			requestURL := target
			if transport == "fetch" {
				requestURL = "/fetch?url=" + target
			}
			r := httptest.NewRequestWithContext(ctx, http.MethodGet, requestURL, nil)
			w := httptest.NewRecorder()
			switch transport {
			case "fetch":
				p.handleFetch(w, r)
			case "forward":
				p.handleForwardHTTP(w, r)
			case "intercept":
				h := newInterceptHandler(&InterceptContext{TargetHost: "api.vendor.example", TargetPort: "443", Config: cfg, Scanner: sc, Logger: logger, Metrics: m, ClientIP: "192.0.2.1", RequestID: "scan-error", Proxy: p}, rt)
				h.ServeHTTP(w, r)
			}
			assertScanErrorEvidence(t, obs, rph)
			if transport == "intercept" {
				assertMetricsContain(t, m, `pipelock_tls_response_blocked_total{reason="response_scan_error"} 1`)
			}
			if w.Code != http.StatusServiceUnavailable {
				t.Fatalf("status=%d body=%s logs=%s", w.Code, w.Body.String(), logs.String())
			}
			if !strings.Contains(logs.String(), "response scan failed") {
				t.Fatalf("scan error missing: %s", logs.String())
			}
			requireOneBlockedLine(t, logs.String(), scanner.AuditResponseScanError)
			for _, forbidden := range []string{"response scan detected prompt injection", "context_canceled", "T1059", "suppress:"} {
				if strings.Contains(logs.String(), forbidden) {
					t.Fatalf("error misclassified as %q: %s", forbidden, logs.String())
				}
			}
		})
	}
}

func TestResponseScanCancellationDispositionByTransport(t *testing.T) {
	for _, transport := range []string{"reverse", "websocket"} {
		t.Run(transport, func(t *testing.T) {
			cfg := testScannerConfig()
			cfg.ResponseScanning.Enabled = true
			cfg.ResponseScanning.Action = config.ActionWarn
			var logs bytes.Buffer
			logger, err := audit.NewWithStream("json", "stdout", "", true, true, &logs)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(logger.Close)
			sc := scanner.MustNew(cfg)
			t.Cleanup(sc.Close)
			m := metrics.New()
			obs := newReverseDLPRecordObserver()
			rph := newReceiptProxyHelperWithMetrics(t, m)
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			if transport == "reverse" {
				var cfgPtr atomic.Pointer[config.Config]
				var scPtr atomic.Pointer[scanner.Scanner]
				cfgPtr.Store(cfg)
				scPtr.Store(sc)
				target, parseErr := url.Parse("http://api.vendor.example/content")
				if parseErr != nil {
					t.Fatal(parseErr)
				}
				rp := NewReverseProxy(target, &cfgPtr, &scPtr, logger, m, killswitch.New(cfg), nil, nil)
				rp.captureObs = obs
				var emitter atomic.Pointer[receipt.Emitter]
				emitter.Store(rph.emitter)
				rp.SetReceiptEmitter(&emitter)
				resp := &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"text/plain"}}, Body: io.NopCloser(strings.NewReader("ordinary content")), Request: httptest.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)}
				if modifyErr := rp.modifyResponse(resp); modifyErr != nil {
					t.Fatal(modifyErr)
				}
				defer func() { _ = resp.Body.Close() }()
				if resp.StatusCode != http.StatusForbidden {
					t.Fatalf("reverse status=%d, want blocked", resp.StatusCode)
				}
			} else {
				p := &Proxy{logger: logger, metrics: m, captureObs: obs}
				p.receiptEmitterPtr.Store(rph.emitter)
				relay := &wsRelay{proxy: p, cfg: cfg, scanner: sc, scanText: true, clientConn: discardConn{}, upstreamConn: discardConn{}, targetURL: "ws://api.vendor.example/events", hostname: "api.vendor.example"}
				payload, blocked := relay.enforceUpstreamTextPayload(ctx, logger, []byte("ordinary content"), true)
				if blocked || payload != nil {
					t.Fatalf("websocket payload=%q blocked=%v", payload, blocked)
				}
			}
			if transport == "websocket" {
				// Cancellation ends the relay without a policy finding. The
				// handler records the connection's terminal outcome separately.
				if receipts := rph.findReceipts(t); len(receipts) != 0 || logs.Len() != 0 {
					t.Fatalf("cancelled WebSocket scan produced findings: receipts=%d logs=%s", len(receipts), logs.String())
				}
				return
			} else {
				assertScanErrorEvidence(t, obs, rph)
				requireOneBlockedLine(t, logs.String(), scanner.AuditResponseScanError)
			}
			if !strings.Contains(logs.String(), "response scan failed") || strings.Contains(logs.String(), "context_canceled") || strings.Contains(logs.String(), "prompt injection") {
				t.Fatalf("scan failure not classified as error: %s", logs.String())
			}
		})
	}
}

// requireOneBlockedLine checks that a refusal can be found by its request ID:
// the audit log holds exactly one blocked line for it, under the given check.
func requireOneBlockedLine(t *testing.T, logs, check string) string {
	t.Helper()
	found := 0
	var requestID string
	for _, line := range strings.Split(logs, "\n") {
		var entry map[string]any
		if json.Unmarshal([]byte(line), &entry) != nil || entry["event"] != string(audit.EventBlocked) {
			continue
		}
		found++
		requestID, _ = entry["request_id"].(string)
		if entry["scanner"] != check {
			t.Errorf("blocked line names %v, want %s", entry["scanner"], check)
		}
	}
	if found != 1 {
		t.Fatalf("blocked lines = %d, want 1:\n%s", found, logs)
	}
	return requestID
}

func assertScanErrorEvidence(t *testing.T, obs *reverseDLPRecordObserver, rph *receiptProxyHelper) {
	t.Helper()
	select {
	case record := <-obs.responseCh:
		if record.EffectiveAction != config.ActionBlock || record.Outcome != capture.OutcomeBlocked || len(record.RawFindings) != 0 || len(record.EffectiveFindings) != 0 {
			t.Fatalf("incomplete scan capture = %+v", record)
		}
	default:
		t.Fatal("missing response capture")
	}
	r := rph.requireReceipt(t, "response_scan_error")
	if r.ActionRecord.Verdict != config.ActionBlock {
		t.Fatalf("scan error receipt verdict = %q", r.ActionRecord.Verdict)
	}
}

func TestFetchResponseScanErrorRecordsErrorOutcomeForHTMLAndPlain(t *testing.T) {
	for _, tt := range []struct {
		name        string
		contentType string
		body        string
	}{
		{
			name:        "html_hidden_content",
			contentType: "text/html",
			body:        "<!doctype html><html><body><!-- ordinary hidden content --><p>visible response</p></body></html>",
		},
		{
			name:        "plain_content",
			contentType: "text/plain",
			body:        "ordinary response",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p, rph := fetchRequireReceiptsLiveProxy(t, func(cfg *config.Config) {
				cfg.DNS.HostOverrides = map[string][]string{"api.vendor.example": {"93.184.216.34"}}
				cfg.DLP.ScanEnv = false
				cfg.ResponseScanning.Enabled = true
				cfg.ResponseScanning.Action = config.ActionWarn
			})
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			p.client = &http.Client{Transport: forwardBoundaryRoundTripper(func(r *http.Request) (*http.Response, error) {
				cancel()
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Type": {tt.contentType}},
					Body:       io.NopCloser(strings.NewReader(tt.body)),
					Request:    r,
				}, nil
			})}
			w := httptest.NewRecorder()
			p.handleFetch(w, httptest.NewRequestWithContext(ctx, http.MethodGet, "/fetch?url=http://api.vendor.example/content", nil))

			if w.Code != http.StatusServiceUnavailable {
				t.Fatalf("status = %d, want %d; body=%s", w.Code, http.StatusServiceUnavailable, w.Body.String())
			}
			assertMetricsContain(t, p.metrics, `pipelock_scanner_hits_total{agent="_default",scanner="response_scan_error"} 1`)
			assertResponseScanErrorOutcome(t, rph)
		})
	}
}

func TestForwardA2AResponseScanErrorRecordsErrorOutcome(t *testing.T) {
	cfg := testScannerConfig()
	cfg.Internal = nil
	cfg.DNS.HostOverrides = map[string][]string{"api.vendor.example": {"93.184.216.34"}}
	cfg.DLP.ScanEnv = false
	cfg.FlightRecorder.RequireReceipts = true
	cfg.A2AScanning.Enabled = true
	cfg.A2AScanning.Action = config.ActionWarn
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)
	m := metrics.New()
	p, err := New(cfg, audit.NewNop(), sc, m)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	rph := newReceiptProxyHelperWithMetrics(t, m)
	p.receiptEmitterPtr.Store(rph.emitter)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	p.client = &http.Client{Transport: forwardBoundaryRoundTripper(func(r *http.Request) (*http.Response, error) {
		cancel()
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": {"application/a2a+json"}},
			Body:       io.NopCloser(strings.NewReader(`{"message":{"parts":[{"text":"ordinary response"}]}}`)),
			Request:    r,
		}, nil
	})}
	req := httptest.NewRequestWithContext(ctx, http.MethodPost, "http://api.vendor.example/message", strings.NewReader(`{"method":"tasks/send"}`))
	req.Header.Set("Content-Type", "application/a2a+json")
	w := httptest.NewRecorder()
	p.handleForwardHTTP(w, req)

	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want %d; body=%s", w.Code, http.StatusServiceUnavailable, w.Body.String())
	}
	assertMetricsContain(t, m, `pipelock_scanner_hits_total{agent="_default",scanner="response_scan_error"} 1`)
	assertResponseScanErrorOutcome(t, rph)
}

func TestInterceptA2AResponseScanErrorBlocksWithoutEnforcement(t *testing.T) {
	for _, enforce := range []bool{false, true} {
		t.Run(fmt.Sprintf("enforce_%t", enforce), func(t *testing.T) {
			cfg := testScannerConfig()
			cfg.Internal = nil
			cfg.DNS.HostOverrides = map[string][]string{"api.vendor.example": {"93.184.216.34"}}
			cfg.DLP.ScanEnv = false
			cfg.Enforce = &enforce
			cfg.ResponseScanning.Enabled = false
			cfg.FlightRecorder.RequireReceipts = true
			cfg.A2AScanning.Enabled = true
			cfg.A2AScanning.Action = config.ActionWarn
			sc := scanner.MustNew(cfg)
			t.Cleanup(sc.Close)
			m := metrics.New()
			var logs bytes.Buffer
			logger, err := audit.NewWithStream("json", "stdout", "", true, true, &logs)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(logger.Close)
			p, err := New(cfg, logger, sc, m)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(p.Close)
			rph := newReceiptProxyHelperWithMetrics(t, m)
			p.receiptEmitterPtr.Store(rph.emitter)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			rt := forwardBoundaryRoundTripper(func(r *http.Request) (*http.Response, error) {
				cancel()
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Type": {"application/a2a+json"}},
					Body:       io.NopCloser(strings.NewReader(`{"message":{"parts":[{"text":"ordinary response"}]}}`)),
					Request:    r,
				}, nil
			})
			req := httptest.NewRequestWithContext(ctx, http.MethodPost, "http://api.vendor.example/message", strings.NewReader(`{"method":"tasks/send"}`))
			req.Header.Set("Content-Type", "application/a2a+json")
			w := httptest.NewRecorder()
			h := newInterceptHandler(&InterceptContext{TargetHost: "api.vendor.example", TargetPort: "443", Config: cfg, Scanner: sc, Logger: logger, Metrics: m, ClientIP: "192.0.2.1", RequestID: "a2a-scan-error", Proxy: p}, rt)
			h.ServeHTTP(w, req)
			if w.Code != http.StatusServiceUnavailable {
				t.Fatalf("status = %d, want 503; body=%s", w.Code, w.Body.String())
			}
			assertMetricsContain(t, m, `pipelock_tls_response_blocked_total{reason="response_scan_error"} 1`)
			assertResponseScanErrorOutcome(t, rph)
			if !strings.Contains(logs.String(), "response scan failed") || strings.Contains(logs.String(), `"event":"anomaly"`) || strings.Contains(logs.String(), "T1059") {
				t.Fatalf("scan error misclassified: %s", logs.String())
			}
		})
	}
}

func assertResponseScanErrorOutcome(t *testing.T, rph *receiptProxyHelper) {
	t.Helper()
	var errorReceipt, outcome receipt.Receipt
	for _, r := range rph.findReceipts(t) {
		switch r.ActionRecord.Layer {
		case "response_scan", "a2a_response":
			t.Fatalf("scanner failure emitted a content-finding receipt: %+v", r.ActionRecord)
		case "response_scan_error":
			errorReceipt = r
		case receiptOutcomeLayer:
			if r.ActionRecord.DecisionPhase == receipt.DecisionPhaseOutcome {
				outcome = r
			}
		}
	}
	if errorReceipt.ActionRecord.Layer == "" || errorReceipt.ActionRecord.Verdict != config.ActionBlock {
		t.Fatalf("missing response-scan error block receipt: %+v", errorReceipt.ActionRecord)
	}
	if outcome.ActionRecord.DecisionPhase != receipt.DecisionPhaseOutcome || !strings.Contains(outcome.ActionRecord.Pattern, "status=503") || !strings.Contains(outcome.ActionRecord.Pattern, "reason=response_scan_error") {
		t.Fatalf("outcome receipt = %+v, want status=503 reason=response_scan_error", outcome.ActionRecord)
	}
}

type cancelAfterFirstResponseRead struct {
	io.Reader
	cancel context.CancelFunc
	fired  bool
}

func (r *cancelAfterFirstResponseRead) Read(p []byte) (int, error) {
	n, err := r.Reader.Read(p)
	if n > 0 && !r.fired {
		r.fired = true
		r.cancel()
	}
	return n, err
}

func (r *cancelAfterFirstResponseRead) Close() error {
	return nil
}

func TestSSEScanErrorUsesErrorEvidenceAfterHeadersCommitted(t *testing.T) {
	for _, transport := range []string{"forward", "intercept"} {
		t.Run(transport, func(t *testing.T) {
			cfg := testScannerConfig()
			cfg.Internal = nil
			cfg.DNS.HostOverrides = map[string][]string{"api.vendor.example": {"93.184.216.34"}}
			cfg.DLP.ScanEnv = false
			cfg.FlightRecorder.RequireReceipts = true
			cfg.ResponseScanning.Enabled = true
			cfg.ResponseScanning.SSEStreaming.Enabled = true
			cfg.ResponseScanning.SSEStreaming.Action = config.ActionWarn
			sc := scanner.MustNew(cfg)
			t.Cleanup(sc.Close)
			m := metrics.New()
			p, err := New(cfg, audit.NewNop(), sc, m)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(p.Close)
			rph := newReceiptProxyHelperWithMetrics(t, m)
			p.receiptEmitterPtr.Store(rph.emitter)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			rt := forwardBoundaryRoundTripper(func(r *http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Type": {"text/event-stream"}},
					Body:       &cancelAfterFirstResponseRead{Reader: strings.NewReader("data: ordinary response\n\n"), cancel: cancel},
					Request:    r,
				}, nil
			})
			req := httptest.NewRequestWithContext(ctx, http.MethodGet, "http://api.vendor.example/events", nil)
			w := httptest.NewRecorder()
			if transport == "forward" {
				p.client = &http.Client{Transport: rt}
				p.handleForwardHTTP(w, req)
			} else {
				h := newInterceptHandler(&InterceptContext{TargetHost: "api.vendor.example", TargetPort: "443", Config: cfg, Scanner: sc, Logger: audit.NewNop(), Metrics: m, ClientIP: "192.0.2.1", RequestID: "sse-scan-error", Proxy: p}, rt)
				h.ServeHTTP(w, req)
			}
			if w.Code != http.StatusOK {
				t.Fatalf("stream status = %d, want upstream status %d after headers commit", w.Code, http.StatusOK)
			}
			if transport == "forward" {
				assertMetricsContain(t, m, `pipelock_scanner_hits_total{agent="_default",scanner="response_scan_error"} 1`)
			} else {
				assertMetricsContain(t, m, `pipelock_tls_response_blocked_total{reason="response_scan_error"} 1`)
			}
			assertCommittedSSEScanErrorEvidence(t, rph)
		})
	}
}

func TestA2ASSEInspectionBoundsUseErrorEvidence(t *testing.T) {
	for _, transport := range []string{"forward", "intercept"} {
		for name, body := range map[string]string{
			"depth":     strings.Repeat(`{"payload":`, 65) + `{"text":"hello"}` + strings.Repeat("}", 65),
			"duplicate": `{"text":"hello","text":"goodbye"}`,
			"invalid":   `{"text":`,
		} {
			t.Run(transport+"/"+name, func(t *testing.T) {
				cfg := testScannerConfig()
				cfg.Internal = nil
				cfg.DNS.HostOverrides = map[string][]string{"api.vendor.example": {"93.184.216.34"}}
				cfg.DLP.ScanEnv = false
				enforce := false
				cfg.Enforce = &enforce
				cfg.A2AScanning.Enabled = true
				cfg.A2AScanning.Action = config.ActionWarn
				cfg.RequestBodyScanning.Enabled = false
				cfg.ResponseScanning.SSEStreaming.Action = config.ActionWarn
				cfg.FlightRecorder.RequireReceipts = true
				sc := scanner.MustNew(cfg)
				t.Cleanup(sc.Close)
				m := metrics.New()
				p, err := New(cfg, audit.NewNop(), sc, m)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(p.Close)
				rph := newReceiptProxyHelperWithMetrics(t, m)
				p.receiptEmitterPtr.Store(rph.emitter)
				rt := forwardBoundaryRoundTripper(func(r *http.Request) (*http.Response, error) {
					return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"text/event-stream"}}, Body: io.NopCloser(strings.NewReader("data: " + body + "\n\n")), Request: r}, nil
				})
				req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "http://api.vendor.example/message", strings.NewReader(`{"text":"hello"}`))
				req.Header.Set("Content-Type", "application/a2a+json")
				w := httptest.NewRecorder()
				if transport == "forward" {
					p.client = &http.Client{Transport: rt}
					p.handleForwardHTTP(w, req)
					assertMetricsContain(t, m, `pipelock_scanner_hits_total{agent="_default",scanner="response_scan_error"} 1`)
				} else {
					h := newInterceptHandler(&InterceptContext{TargetHost: "api.vendor.example", TargetPort: "443", Config: cfg, Scanner: sc, Logger: audit.NewNop(), Metrics: m, ClientIP: "192.0.2.1", RequestID: "a2a-inspection-error", Proxy: p}, rt)
					h.ServeHTTP(w, req)
					assertMetricsContain(t, m, `pipelock_tls_response_blocked_total{reason="response_scan_error"} 1`)
				}
				if w.Code != http.StatusOK || w.Body.Len() != 0 {
					t.Fatal("incomplete event changed committed status or released bytes")
				}
				assertCommittedSSEScanErrorEvidence(t, rph)
			})
		}
	}
}

func assertCommittedSSEScanErrorEvidence(t *testing.T, rph *receiptProxyHelper) {
	t.Helper()
	var errorReceipt, outcome receipt.Receipt
	for _, r := range rph.findReceipts(t) {
		switch r.ActionRecord.Layer {
		case LayerSSEStream, LayerA2AStream:
			t.Fatalf("incomplete scan emitted a content-finding receipt: %+v", r.ActionRecord)
		case "response_scan_error":
			errorReceipt = r
		case receiptOutcomeLayer:
			if r.ActionRecord.DecisionPhase == receipt.DecisionPhaseOutcome {
				outcome = r
			}
		}
	}
	if errorReceipt.ActionRecord.Verdict != config.ActionBlock {
		t.Fatalf("scan error receipt = %+v, want block", errorReceipt.ActionRecord)
	}
	if outcome.ActionRecord.DecisionPhase != receipt.DecisionPhaseOutcome || !strings.Contains(outcome.ActionRecord.Pattern, "status=200") || !strings.Contains(outcome.ActionRecord.Pattern, "reason=response_scan_error") {
		t.Fatalf("outcome receipt = %+v, want committed status=200 and response_scan_error", outcome.ActionRecord)
	}
}

func TestReverseSSEScanErrorRecordsErrorOutcomeAfterStreamClose(t *testing.T) {
	cfg := testScannerConfig()
	cfg.Internal = nil
	cfg.FlightRecorder.RequireReceipts = true
	cfg.ResponseScanning.Enabled = true
	cfg.ResponseScanning.SSEStreaming.Enabled = true
	cfg.ResponseScanning.SSEStreaming.Action = config.ActionWarn
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)
	m := metrics.New()
	var cfgPtr atomic.Pointer[config.Config]
	var scPtr atomic.Pointer[scanner.Scanner]
	cfgPtr.Store(cfg)
	scPtr.Store(sc)
	rp := NewReverseProxy(nil, &cfgPtr, &scPtr, audit.NewNop(), m, killswitch.New(cfg), nil, nil)
	rph := newReceiptProxyHelperWithMetrics(t, m)
	var emitter atomic.Pointer[receipt.Emitter]
	emitter.Store(rph.emitter)
	rp.SetReceiptEmitter(&emitter)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	req := httptest.NewRequestWithContext(ctx, http.MethodGet, "http://api.vendor.example/events", nil)
	tracker := newReverseOutcomeTracker(cfg, receipt.EmitOpts{
		ActionID: receipt.NewActionID(), Verdict: config.ActionAllow, Transport: "reverse", Method: req.Method, Target: req.URL.String(),
	})
	req = req.WithContext(context.WithValue(req.Context(), ctxKeyReverseOutcome, tracker))
	resp := &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": {"text/event-stream"}},
		Body:       &cancelAfterFirstResponseRead{Reader: strings.NewReader("data: ordinary response\n\n"), cancel: cancel},
		Request:    req,
	}
	if err := rp.modifyResponse(resp); err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(resp.Body)
	tracker.EmitOnce(rp)

	assertMetricsContain(t, m, `pipelock_reverse_proxy_scan_blocked_total{direction="response",reason="scan_error"} 1`)
	assertCommittedSSEScanErrorEvidence(t, rph)
}

func TestForwardSSEContextCancellationIsNotScanError(t *testing.T) {
	cfg := testScannerConfig()
	cfg.Internal = nil
	cfg.DNS.HostOverrides = map[string][]string{"api.vendor.example": {"93.184.216.34"}}
	cfg.DLP.ScanEnv = false
	cfg.FlightRecorder.RequireReceipts = true
	cfg.ResponseScanning.Enabled = true
	cfg.ResponseScanning.SSEStreaming.Enabled = true
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)
	m := metrics.New()
	p, err := New(cfg, audit.NewNop(), sc, m)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	rph := newReceiptProxyHelperWithMetrics(t, m)
	p.receiptEmitterPtr.Store(rph.emitter)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	p.client = &http.Client{Transport: forwardBoundaryRoundTripper(func(r *http.Request) (*http.Response, error) {
		cancel()
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": {"text/event-stream"}},
			Body:       io.NopCloser(strings.NewReader("data: ordinary response\n\n")),
			Request:    r,
		}, nil
	})}
	w := httptest.NewRecorder()
	p.handleForwardHTTP(w, httptest.NewRequestWithContext(ctx, http.MethodGet, "http://api.vendor.example/events", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want upstream status %d", w.Code, http.StatusOK)
	}
	assertMetricsNotContain(t, m, `pipelock_scanner_hits_total{agent="_default",scanner="response_scan_error"} 1`)
	foundCancelled := false
	for _, r := range rph.findReceipts(t) {
		if r.ActionRecord.DecisionPhase == receipt.DecisionPhaseOutcome && strings.Contains(r.ActionRecord.Pattern, "reason="+receiptReasonSSEStreamCancelled) {
			foundCancelled = true
		}
		if r.ActionRecord.Layer == "response_scan_error" {
			t.Fatalf("ordinary context cancellation emitted scan-error receipt: %+v", r.ActionRecord)
		}
		if r.ActionRecord.DecisionPhase == receipt.DecisionPhaseOutcome && strings.Contains(r.ActionRecord.Pattern, "reason=response_scan_error") {
			t.Fatalf("ordinary context cancellation emitted scan-error outcome: %+v", r.ActionRecord)
		}
	}
	if !foundCancelled {
		t.Fatalf("missing %s outcome", receiptReasonSSEStreamCancelled)
	}
}

type bodyScanCheckpointContext struct {
	context.Context
	cancel context.CancelFunc
	checks atomic.Int32
	after  int32
}

func (c *bodyScanCheckpointContext) Err() error {
	if c.checks.Add(1) == c.after {
		c.cancel()
	}
	return c.Context.Err()
}

func TestRequestBodyCancellationAtSuccessiveScanCheckpoints(t *testing.T) {
	sc := scanner.MustNew(testScannerConfig())
	defer sc.Close()
	const maxCheckpoint = 128
	cancelledCheckpoints := 0
	ended := false
	for checkpoint := int32(1); checkpoint <= maxCheckpoint; checkpoint++ {
		reached := false
		t.Run(fmt.Sprint(checkpoint), func(t *testing.T) {
			base, cancel := context.WithCancel(t.Context())
			defer cancel()
			ctx := &bodyScanCheckpointContext{Context: base, cancel: cancel, after: checkpoint}
			body, result := scanRequestBody(ctx, BodyScanRequest{
				Body:        strings.NewReader(`{"a":"ordinary","b":"content"}`),
				ContentType: "application/json", MaxBytes: 1024, Scanner: sc, Action: config.ActionWarn,
			})
			if base.Err() == nil {
				t.Skipf("checkpoint %d not reached; finite request-body scan completed", checkpoint)
			}
			reached = true
			cancelledCheckpoints++
			if result.Clean || result.Action != config.ActionBlock || !isFailClosedBodyResult(result, body) || len(result.InjectionMatches) != 0 {
				t.Fatalf("cancelled body returned %+v", result)
			}
		})
		if !reached {
			ended = true
			break
		}
	}
	if cancelledCheckpoints == 0 {
		t.Fatal("request-body scan exposed no reachable cancellation checkpoint")
	}
	if !ended && cancelledCheckpoints == maxCheckpoint {
		t.Fatalf("request-body scan exceeded bounded checkpoint guard of %d", maxCheckpoint)
	}
}

func TestRequestHeaderTextDLPIncompleteIsScanError(t *testing.T) {
	cfg := testScannerConfig()
	cfg.Enforce = new(false)
	cfg.RequestBodyScanning.Enabled = true
	cfg.RequestBodyScanning.ScanHeaders = true
	cfg.RequestBodyScanning.Action = config.ActionWarn
	cfg.RequestBodyScanning.HeaderMode = config.HeaderModeAll
	sc := scanner.MustNew(cfg)
	defer sc.Close()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	var logs bytes.Buffer
	log, err := audit.NewWithStream("json", "stdout", "", true, true, &logs)
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	p := &Proxy{logger: log, metrics: metrics.New()}
	headers := http.Header{"Authorization": {"Bearer ordinary"}, "X-Fixture": {"ordinary"}}
	result := scanRequestHeaders(ctx, headers, cfg, sc)
	if result == nil || result.Clean || result.Action != config.ActionBlock || result.ScanError == "" || len(result.DLPMatches) != 0 {
		t.Fatalf("incomplete header scan: %+v", result)
	}
	_, finding, _, scanErr := p.evalHeaderDLP(ctx, headerDLPParams{headers: headers, cfg: cfg, sc: sc, logger: log})
	if finding || !errors.Is(scanErr, scanner.ErrTextDLPIncomplete) {
		t.Fatalf("incomplete header evaluation: finding=%v err=%v", finding, scanErr)
	}
	_, _, _, _, pattern, wsErr := p.dlpScanWSHeaders(ctx, headers, sc, cfg, "wss://api.vendor.example/events", audit.LogContext{})
	if pattern != "" || !errors.Is(wsErr, scanner.ErrTextDLPIncomplete) {
		t.Fatalf("incomplete WS header scan: pattern=%q error=%v", pattern, wsErr)
	}
	cleanResponse := httptest.NewRecorder()
	if refuseTextDLPScanError(cleanResponse, log, audit.LogContext{}, "complete-scan", nil) || cleanResponse.Body.Len() != 0 {
		t.Fatal("complete scan was refused")
	}
	w := httptest.NewRecorder()
	if !refuseTextDLPScanError(w, log, audit.LogContext{}, "incomplete-scan", scanErr) || w.Code != http.StatusServiceUnavailable {
		t.Fatalf("incomplete scan not refused: status=%d body=%s", w.Code, w.Body.String())
	}
	if w.Header().Get("X-Pipelock-Block-Reason") != "parse_error" || strings.Contains(logs.String(), "header_dlp") {
		t.Fatalf("incomplete scan labeled as DLP: headers=%v logs=%s", w.Header(), logs.String())
	}
	assertIncompleteRequestLog(t, logs.String())
}

func TestWebSocketCrossMessageTextDLPIncompleteClosesRelay(t *testing.T) {
	cfg := testScannerConfig()
	sc := scanner.MustNew(cfg)
	defer sc.Close()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	relay := &wsRelay{scanner: sc, cfg: cfg}
	if !relay.scanClientCrossMessageText(ctx, nil, []byte("ordinary"), []byte("reply")) {
		t.Fatal("incomplete quiet cross-message scans did not close the relay")
	}
}

func TestWebSocketUninspectableGatewayFrameIsBlocked(t *testing.T) {
	cfg := testScannerConfig()
	cfg.RequestBodyScanning.Enabled = false
	p := newTestProxyWithConfig(t, cfg)
	sc := p.ScannerPtr().Load()
	relay := newCredentialAudienceWebSocketRelay(sc, cfg, "wss://gateway.discord.gg/")
	relay.proxy = p
	var wire bytes.Buffer
	if err := ws.WriteFrame(&wire, ws.MaskFrameInPlace(ws.NewTextFrame([]byte(`{"op":"2"}`)))); err != nil {
		t.Fatal(err)
	}
	source := &cancelPayloadConn{reader: bytes.NewReader(wire.Bytes()), cancel: func() {}}
	sink := &cancelPayloadConn{}
	relay.clientConn, relay.upstreamConn, relay.scanText = source, sink, true
	n, _, _, blocked := relay.clientToUpstream(t.Context(), func() {}, time.Second)
	if !blocked || n != 0 || relay.panicked.Load() {
		t.Fatalf("uninspectable frame not refused: blocked=%v bytes=%d panic=%v", blocked, n, relay.panicked.Load())
	}
	for sink.written.Len() > 0 {
		frame, err := ws.ReadFrame(&sink.written)
		if err != nil || frame.Header.OpCode != ws.OpClose {
			t.Fatalf("uninspectable frame forwarded: frame=%+v err=%v", frame, err)
		}
	}
	p.recordWSRelayCompletion(wsRelayStats{blocked: blocked}, false)
	assertMetricsContain(t, p.metrics, `pipelock_ws_connections_total{result="blocked"} 1`)
}

func TestReverseURLTextDLPIncompleteIsScanError(t *testing.T) {
	cfg := testScannerConfig()
	cfg.Enforce = new(false)
	sc := scanner.MustNew(cfg)
	defer sc.Close()
	var cfgPtr atomic.Pointer[config.Config]
	var scPtr atomic.Pointer[scanner.Scanner]
	cfgPtr.Store(cfg)
	scPtr.Store(sc)
	var logs bytes.Buffer
	log, err := audit.NewWithStream("json", "stdout", "", true, true, &logs)
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	target, err := url.Parse("http://api.vendor.example")
	if err != nil {
		t.Fatal(err)
	}
	rp := NewReverseProxy(target, &cfgPtr, &scPtr, log, metrics.New(), killswitch.New(cfg), nil, nil)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	w := httptest.NewRecorder()
	rp.ServeHTTP(w, httptest.NewRequestWithContext(ctx, http.MethodGet, "http://api.vendor.example/ordinary", nil))
	if w.Code != http.StatusServiceUnavailable || w.Header().Get("X-Pipelock-Block-Reason") != "" || !strings.Contains(logs.String(), `"event":"request_canceled"`) || strings.Contains(logs.String(), `"event":"blocked"`) {
		t.Fatalf("reverse URL cancel result: status=%d headers=%v body=%s logs=%s", w.Code, w.Header(), w.Body.String(), logs.String())
	}
}

func TestCookieAuditNameIncompleteDLPIsRedacted(t *testing.T) {
	sc := scanner.MustNew(testScannerConfig())
	defer sc.Close()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if got := loggableCookieName(ctx, "ordinary=content", sc); got != issuerCookieRedactedName {
		t.Fatalf("unverified audit name was released: %q", got)
	}
}
