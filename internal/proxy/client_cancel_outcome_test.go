// Copyright 2026 Pipelock contributors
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
	"time"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/metrics"
	"github.com/luckyPipewrench/pipelock/internal/receipt"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
	"github.com/luckyPipewrench/pipelock/internal/shield"
	"github.com/luckyPipewrench/pipelock/internal/testwait"
)

type prefixCancelBody struct {
	io.Reader
}

func (*prefixCancelBody) Close() error { return nil }

func extendedCancelBody(ctx context.Context, started chan struct{}, size int, structured bool) io.ReadCloser {
	prefix := strings.Repeat(" ", size)
	if structured {
		prefix = "[\"" + strings.Repeat("a", size-2)
	}
	return &prefixCancelBody{Reader: io.MultiReader(strings.NewReader(prefix), &cancelReadBody{ctx: ctx, started: started})}
}

type cancelReadBody struct {
	ctx     context.Context
	started chan struct{}
}

func (b *cancelReadBody) Read(_ []byte) (int, error) {
	close(b.started)
	<-b.ctx.Done()
	return 0, b.ctx.Err()
}

func (*cancelReadBody) Close() error { return nil }

// An intent can be recorded before the client's cancellation. The buffered
// response still left the handler before it reached a local disposition.
func checkCanceledActivity(t *testing.T, activity *ListenerActivity) {
	t.Helper()
	if got := activity.Snapshot(); got.Requests != (DecisionCounts{Unknown: 1}) || got.LastDecision != nil {
		t.Errorf("cancellation before decision: counts=%+v last=%+v", got.Requests, got.LastDecision)
	}
}

func TestInterceptCanceledUpstreamOutcome(t *testing.T) {
	for _, phase := range []string{"roundtrip", "read", "extended", "structured"} {
		for _, clientCancel := range []bool{true, false} {
			name := phase + "/proxy"
			if clientCancel {
				name = phase + "/client"
			}
			t.Run(name, func(t *testing.T) {
				cfg := testScannerConfig()
				cfg.Internal = nil
				cfg.DLP.ScanEnv = false
				cfg.FlightRecorder.RequireReceipts = true
				cfg.ResponseScanning.Enabled = true
				cfg.TLSInterception.MaxResponseBytes = 1024
				if phase == "extended" {
					cfg.ResponseScanning.SizeExemptDomains = []string{"api.vendor.example"}
				}
				sc := scanner.MustNew(cfg)
				t.Cleanup(sc.Close)
				logger, path := newFileAuditLogger(t)
				m := metrics.New()
				p, err := New(cfg, logger, sc, m)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(p.Close)
				rph := newReceiptProxyHelperWithMetrics(t, m)
				p.receiptEmitterPtr.Store(rph.emitter)
				ctx, cancel := context.WithCancelCause(t.Context())
				defer cancel(nil)
				started := make(chan struct{})
				rt := forwardBoundaryRoundTripper(func(r *http.Request) (*http.Response, error) {
					if phase == "roundtrip" {
						close(started)
						<-r.Context().Done()
						return nil, r.Context().Err()
					}
					body := io.ReadCloser(&cancelReadBody{ctx: r.Context(), started: started})
					if phase == "extended" || phase == "structured" {
						body = extendedCancelBody(r.Context(), started, 1025, phase == "structured")
					}
					return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"text/plain"}}, Body: body, Request: r}, nil
				})
				h := newInterceptHandler(&InterceptContext{TargetHost: "api.vendor.example", TargetPort: "443", Config: cfg, Scanner: sc, Logger: logger, Metrics: m, Proxy: p}, rt)
				w := httptest.NewRecorder()
				var activity ListenerActivity
				activity.Start()
				req := httptest.NewRequestWithContext(activity.WithContext(ctx), http.MethodGet, "http://api.vendor.example/test", nil)
				done := make(chan struct{})
				go func() { defer close(done); h.ServeHTTP(w, req) }()
				select {
				case <-started:
				case <-time.After(testwait.Deadline(5 * time.Second)):
					t.Fatal("upstream did not start")
				}
				if clientCancel {
					cancel(nil)
				} else {
					cancel(errors.New("proxy policy stop"))
				}
				select {
				case <-done:
				case <-time.After(testwait.Deadline(5 * time.Second)):
					t.Fatal("handler did not finish")
				}
				if clientCancel {
					checkCanceledActivity(t, &activity)
					if w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), clientCanceledStatusText) {
						t.Fatalf("response = %d %q", w.Code, w.Body.String())
					}
					if len(auditEventsNamed(t, path, auditEventRequestCanceled)) != 1 {
						t.Fatal("missing cancellation log")
					}
					assertMetricsNotContain(t, m, `pipelock_tls_response_blocked_total{reason="read_error"} 1`)
				} else if phase != "roundtrip" && w.Code != http.StatusForbidden {
					t.Fatalf("proxy cancellation status = %d", w.Code)
				} else if phase == "roundtrip" && w.Code != http.StatusBadGateway {
					t.Fatalf("proxy cancellation status = %d", w.Code)
				}
				if !clientCancel && phase == "read" {
					assertMetricsContain(t, m, `pipelock_tls_response_blocked_total{reason="read_error"} 1`)
				}
				var outcomes, blocks int
				for _, rec := range rph.findReceipts(t) {
					a := rec.ActionRecord
					if a.Verdict == config.ActionBlock {
						blocks++
					}
					if a.DecisionPhase == receipt.DecisionPhaseOutcome {
						outcomes++
						if clientCancel && a.Verdict != config.ActionAllow {
							t.Fatalf("outcome verdict = %q", a.Verdict)
						}
						if clientCancel && !strings.Contains(a.Pattern, "reason=stream_cancelled") {
							t.Fatalf("outcome = %+v", a)
						}
						if clientCancel {
							status := "status=200"
							if phase == "roundtrip" {
								status = "status=503"
							}
							if !strings.Contains(a.Pattern, status) {
								t.Fatalf("outcome = %+v", a)
							}
						}
					}
				}
				if outcomes != 1 || (clientCancel && blocks != 0) || (!clientCancel && blocks == 0) {
					t.Fatalf("outcomes = %d, blocks = %d", outcomes, blocks)
				}
			})
		}
	}
}

func TestBufferedResponseClientCancelOutcome(t *testing.T) {
	for _, surface := range []string{"forward", "fetch", "forward_extended", "forward_structured"} {
		for _, clientCancel := range []bool{true, false} {
			name := surface + "/proxy"
			if clientCancel {
				name = surface + "/client"
			}
			t.Run(name, func(t *testing.T) {
				cfg := testScannerConfig()
				cfg.Internal = nil
				cfg.DLP.ScanEnv = false
				cfg.FlightRecorder.RequireReceipts = true
				cfg.ResponseScanning.Enabled = true
				cfg.FetchProxy.MaxResponseMB = 1
				if surface == "forward_extended" {
					cfg.ResponseScanning.SizeExemptDomains = []string{"api.vendor.example"}
				}
				sc := scanner.MustNew(cfg)
				t.Cleanup(sc.Close)
				logger, path := newFileAuditLogger(t)
				m := metrics.New()
				p, err := New(cfg, logger, sc, m)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(p.Close)
				rph := newReceiptProxyHelperWithMetrics(t, m)
				p.receiptEmitterPtr.Store(rph.emitter)
				ctx, cancel := context.WithCancelCause(t.Context())
				defer cancel(nil)
				started := make(chan struct{})
				p.client = &http.Client{Transport: forwardBoundaryRoundTripper(func(r *http.Request) (*http.Response, error) {
					body := io.ReadCloser(&cancelReadBody{ctx: r.Context(), started: started})
					if strings.HasPrefix(surface, "forward_") {
						body = extendedCancelBody(r.Context(), started, 1024*1024+1, surface == "forward_structured")
					}
					return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"text/plain"}}, Body: body, Request: r}, nil
				})}
				target := "http://api.vendor.example/test"
				if surface == "fetch" {
					target = "/fetch?url=" + target
				}
				var activity ListenerActivity
				activity.Start()
				req := httptest.NewRequestWithContext(activity.WithContext(ctx), http.MethodGet, target, nil)
				w := httptest.NewRecorder()
				done := make(chan struct{})
				go func() {
					defer close(done)
					if surface == "fetch" {
						p.handleFetch(w, req)
					} else {
						p.handleForwardHTTP(w, req)
					}
				}()
				select {
				case <-started:
				case <-time.After(testwait.Deadline(5 * time.Second)):
					t.Fatal("upstream read did not start")
				}
				if clientCancel {
					cancel(nil)
				} else {
					cancel(errors.New("proxy policy stop"))
				}
				select {
				case <-done:
				case <-time.After(testwait.Deadline(5 * time.Second)):
					t.Fatal("handler did not finish")
				}
				if clientCancel {
					checkCanceledActivity(t, &activity)
					if w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), clientCanceledStatusText) {
						t.Fatalf("response = %d %q", w.Code, w.Body.String())
					}
					if len(auditEventsNamed(t, path, auditEventRequestCanceled)) != 1 {
						t.Fatal("missing cancellation log")
					}
					assertMetricsNotContain(t, m, `pipelock_requests_total{agent="_default",result="blocked"} 1`)
				} else if surface != "fetch" && w.Code != http.StatusForbidden {
					t.Fatalf("status = %d", w.Code)
				} else if surface == "fetch" && w.Code != http.StatusBadGateway {
					t.Fatalf("status = %d", w.Code)
				}
				var outcomes int
				for _, rec := range rph.findReceipts(t) {
					a := rec.ActionRecord
					if clientCancel && a.Verdict == config.ActionBlock {
						t.Fatalf("unexpected block receipt: %+v", a)
					}
					if a.DecisionPhase == receipt.DecisionPhaseOutcome {
						outcomes++
						if clientCancel && a.Verdict != config.ActionAllow {
							t.Fatalf("outcome verdict = %q", a.Verdict)
						}
						if clientCancel && !strings.Contains(a.Pattern, "reason=stream_cancelled") {
							t.Fatalf("outcome = %+v", a)
						}
					}
				}
				if outcomes != 1 {
					t.Fatalf("outcomes = %d", outcomes)
				}
			})
		}
	}
}

func TestReverseCanceledResponseOutcome(t *testing.T) {
	for _, phase := range []string{"upstream", "text", "binary", "media_peek", "media_image", "extended", "structured", "shield_extended"} {
		for _, clientCancel := range []bool{true, false} {
			name := phase + "/proxy"
			if clientCancel {
				name = phase + "/client"
			}
			t.Run(name, func(t *testing.T) {
				cfg := testScannerConfig()
				cfg.Internal = nil
				cfg.DLP.ScanEnv = false
				cfg.FlightRecorder.RequireReceipts = true
				cfg.ResponseScanning.Enabled = true
				cfg.ResponseScanning.SizeExemptDomains = []string{"api.vendor.example"}
				if phase == "structured" {
					cfg.ResponseScanning.SizeExemptDomains = nil
				}
				if phase == "shield_extended" {
					cfg.ResponseScanning.Enabled = false
					cfg.BrowserShield.Enabled = true
				}
				mediaEnabled := phase == "media_peek" || phase == "media_image"
				cfg.MediaPolicy.Enabled = &mediaEnabled
				sc := scanner.MustNew(cfg)
				t.Cleanup(sc.Close)
				logger, path := newFileAuditLogger(t)
				m := metrics.New()
				p, err := New(cfg, logger, sc, m)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(p.Close)
				rph := newReceiptProxyHelperWithMetrics(t, m)
				p.receiptEmitterPtr.Store(rph.emitter)
				opts := receipt.EmitOpts{ActionID: receipt.NewActionID(), Verdict: config.ActionAllow, Transport: TransportReverse, Target: "http://api.vendor.example/test", Method: http.MethodGet}
				if err := p.emitRequiredReceipt(opts); err != nil {
					t.Fatal(err)
				}
				tracker := newReverseOutcomeTracker(cfg, opts)
				ctx, cancel := context.WithCancelCause(t.Context())
				defer cancel(nil)
				ctx = context.WithValue(ctx, ctxKeyReverseOutcome, tracker)
				req := httptest.NewRequestWithContext(ctx, http.MethodGet, "http://api.vendor.example/test", nil)
				started := make(chan struct{})
				rp := &ReverseProxyHandler{cfgPtr: &p.cfgPtr, scPtr: &p.scannerPtr, logger: logger, metrics: m, owner: p, captureObs: p.captureObs, receiptEmitterPtr: &p.receiptEmitterPtr, v2EmitterPtr: &p.v2EmitterPtr, envelopeEmitterPtr: &p.envelopeEmitterPtr, envelopeVerifierPtr: &p.envelopeVerifierPtr}
				if phase == "shield_extended" {
					rp.shieldEngine = shield.NewEngine(nil)
				}
				w := httptest.NewRecorder()
				done := make(chan struct{})
				go func() {
					defer close(done)
					if phase == "upstream" {
						close(started)
						<-ctx.Done()
						rp.errorHandler(w, req, ctx.Err())
						return
					}
					contentType := "text/plain"
					switch phase {
					case "binary":
						contentType = "audio/mpeg"
					case "media_image":
						contentType = "image/png"
					}
					body := io.ReadCloser(&cancelReadBody{ctx: ctx, started: started})
					if phase == "extended" || phase == "structured" || phase == "shield_extended" {
						body = extendedCancelBody(ctx, started, reverseProxyMaxBodyBytes+1, phase == "structured")
					}
					resp := &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {contentType}}, Body: body, Request: req}
					if err := rp.modifyResponse(resp); err != nil {
						rp.errorHandler(w, req, err)
						return
					}
					w.WriteHeader(resp.StatusCode)
					_, _ = io.Copy(w, resp.Body)
				}()
				select {
				case <-started:
				case <-time.After(testwait.Deadline(5 * time.Second)):
					t.Fatal("upstream did not start")
				}
				if clientCancel {
					cancel(nil)
				} else {
					cancel(errors.New("proxy policy stop"))
				}
				select {
				case <-done:
				case <-time.After(testwait.Deadline(5 * time.Second)):
					t.Fatal("handler did not finish")
				}
				tracker.EmitOnce(rp)
				if clientCancel {
					if w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), clientCanceledStatusText) {
						t.Fatalf("response = %d %q", w.Code, w.Body.String())
					}
					if len(auditEventsNamed(t, path, auditEventRequestCanceled)) != 1 {
						t.Fatal("missing cancellation log")
					}
					assertMetricsNotContain(t, m, `pipelock_reverse_proxy_scan_blocked_total{direction="response",reason="read_error"} 1`)
					assertMetricsNotContain(t, m, `pipelock_reverse_proxy_scan_blocked_total{direction="response",reason="scan_error"} 1`)
					assertMetricsNotContain(t, m, `pipelock_reverse_proxy_scan_blocked_total{direction="response",reason="media_policy"} 1`)
				} else if phase == "upstream" && w.Code != http.StatusBadGateway {
					t.Fatalf("status = %d", w.Code)
				} else if phase != "upstream" && w.Code != http.StatusForbidden {
					t.Fatalf("status = %d", w.Code)
				}
				if !clientCancel && phase != "upstream" && phase != "extended" && phase != "structured" && phase != "shield_extended" {
					reason := "media_policy"
					switch phase {
					case "text":
						reason = "scan_error"
					case "binary":
						reason = "read_error"
					}
					assertMetricsContain(t, m, `pipelock_reverse_proxy_scan_blocked_total{direction="response",reason="`+reason+`"} 1`)
				}
				var outcomes, blocks int
				for _, rec := range rph.findReceipts(t) {
					a := rec.ActionRecord
					if a.Verdict == config.ActionBlock {
						blocks++
					}
					if clientCancel && a.Verdict == config.ActionBlock {
						t.Fatalf("unexpected block receipt: %+v", a)
					}
					if a.DecisionPhase == receipt.DecisionPhaseOutcome {
						outcomes++
						if clientCancel && a.Verdict != config.ActionAllow {
							t.Fatalf("outcome verdict = %q", a.Verdict)
						}
						if clientCancel && !strings.Contains(a.Pattern, "reason=stream_cancelled") {
							t.Fatalf("outcome = %+v", a)
						}
						if clientCancel {
							status := "status=200"
							if phase == "upstream" {
								status = "status=503"
							}
							if !strings.Contains(a.Pattern, status) {
								t.Fatalf("outcome = %+v", a)
							}
						}
					}
				}
				if outcomes != 1 {
					t.Fatalf("outcomes = %d", outcomes)
				}
				if !clientCancel && phase != "upstream" && blocks == 0 {
					t.Fatal("proxy cancellation emitted no block receipt")
				}
			})
		}
	}
}

var _ io.ReadCloser = (*cancelReadBody)(nil)

func TestInterceptCanceledBestEffortReceipt(t *testing.T) {
	for _, phase := range []string{"roundtrip", "read", "extended", "structured"} {
		for _, clientCancel := range []bool{true, false} {
			name := phase + "/proxy"
			if clientCancel {
				name = phase + "/client"
			}
			t.Run(name, func(t *testing.T) {
				cfg := testScannerConfig()
				cfg.Internal = nil
				cfg.DLP.ScanEnv = false
				cfg.FlightRecorder.RequireReceipts = false
				cfg.ResponseScanning.Enabled = true
				cfg.TLSInterception.MaxResponseBytes = 1024
				if phase == "extended" {
					cfg.ResponseScanning.SizeExemptDomains = []string{"api.vendor.example"}
				}
				sc := scanner.MustNew(cfg)
				t.Cleanup(sc.Close)
				logger, path := newFileAuditLogger(t)
				m := metrics.New()
				p, err := New(cfg, logger, sc, m)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(p.Close)
				rph := newReceiptProxyHelperWithMetrics(t, m)
				p.receiptEmitterPtr.Store(rph.emitter)
				ctx, cancel := context.WithCancelCause(t.Context())
				defer cancel(nil)
				started := make(chan struct{})
				rt := forwardBoundaryRoundTripper(func(r *http.Request) (*http.Response, error) {
					if phase == "roundtrip" {
						close(started)
						<-r.Context().Done()
						return nil, r.Context().Err()
					}
					body := io.ReadCloser(&cancelReadBody{ctx: r.Context(), started: started})
					if phase == "extended" || phase == "structured" {
						body = extendedCancelBody(r.Context(), started, 1025, phase == "structured")
					}
					return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"text/plain"}}, Body: body, Request: r}, nil
				})
				h := newInterceptHandler(&InterceptContext{TargetHost: "api.vendor.example", TargetPort: "443", Config: cfg, Scanner: sc, Logger: logger, Metrics: m, Proxy: p}, rt)
				w := httptest.NewRecorder()
				var activity ListenerActivity
				activity.Start()
				req := httptest.NewRequestWithContext(activity.WithContext(ctx), http.MethodGet, "http://api.vendor.example/test", nil)
				done := make(chan struct{})
				go func() { defer close(done); h.ServeHTTP(w, req) }()
				select {
				case <-started:
				case <-time.After(testwait.Deadline(5 * time.Second)):
					t.Fatal("upstream did not start")
				}
				if clientCancel {
					cancel(nil)
				} else {
					cancel(errors.New("proxy policy stop"))
				}
				select {
				case <-done:
				case <-time.After(testwait.Deadline(5 * time.Second)):
					t.Fatal("handler did not finish")
				}
				if clientCancel {
					checkCanceledActivity(t, &activity)
					if w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), clientCanceledStatusText) {
						t.Fatalf("response = %d %q", w.Code, w.Body.String())
					}
					if len(auditEventsNamed(t, path, auditEventRequestCanceled)) != 1 {
						t.Fatal("missing cancellation log")
					}
					assertMetricsNotContain(t, m, `pipelock_tls_response_blocked_total{reason="read_error"} 1`)
				} else if phase != "roundtrip" && w.Code != http.StatusForbidden {
					t.Fatalf("proxy cancellation status = %d", w.Code)
				} else if phase == "roundtrip" && w.Code != http.StatusBadGateway {
					t.Fatalf("proxy cancellation status = %d", w.Code)
				}
				if !clientCancel && phase == "read" {
					assertMetricsContain(t, m, `pipelock_tls_response_blocked_total{reason="read_error"} 1`)
				}
				records := rph.findReceipts(t)
				if clientCancel {
					if len(records) != 1 || records[0].ActionRecord.Verdict != config.ActionAllow {
						t.Fatalf("expected one allow receipt, got %+v", records)
					}
				} else {
					wantBlock := phase != "roundtrip"
					if wantBlock {
						if len(records) != 1 || records[0].ActionRecord.Verdict != config.ActionBlock {
							t.Fatalf("expected one block receipt, got %+v", records)
						}
					} else if len(records) != 0 {
						t.Fatalf("unexpected best-effort receipt: %+v", records)
					}
				}
			})
		}
	}
}

func TestBufferedCanceledBestEffortReceipt(t *testing.T) {
	for _, surface := range []string{"forward", "fetch", "forward_extended", "forward_structured"} {
		for _, clientCancel := range []bool{true, false} {
			name := surface + "/proxy"
			if clientCancel {
				name = surface + "/client"
			}
			t.Run(name, func(t *testing.T) {
				cfg := testScannerConfig()
				cfg.Internal = nil
				cfg.DLP.ScanEnv = false
				cfg.FlightRecorder.RequireReceipts = false
				cfg.ResponseScanning.Enabled = true
				cfg.FetchProxy.MaxResponseMB = 1
				if surface == "forward_extended" {
					cfg.ResponseScanning.SizeExemptDomains = []string{"api.vendor.example"}
				}
				sc := scanner.MustNew(cfg)
				t.Cleanup(sc.Close)
				logger, path := newFileAuditLogger(t)
				m := metrics.New()
				p, err := New(cfg, logger, sc, m)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(p.Close)
				rph := newReceiptProxyHelperWithMetrics(t, m)
				p.receiptEmitterPtr.Store(rph.emitter)
				ctx, cancel := context.WithCancelCause(t.Context())
				defer cancel(nil)
				started := make(chan struct{})
				p.client = &http.Client{Transport: forwardBoundaryRoundTripper(func(r *http.Request) (*http.Response, error) {
					body := io.ReadCloser(&cancelReadBody{ctx: r.Context(), started: started})
					if strings.HasPrefix(surface, "forward_") {
						body = extendedCancelBody(r.Context(), started, 1024*1024+1, surface == "forward_structured")
					}
					return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"text/plain"}}, Body: body, Request: r}, nil
				})}
				target := "http://api.vendor.example/test"
				if surface == "fetch" {
					target = "/fetch?url=" + target
				}
				var activity ListenerActivity
				activity.Start()
				req := httptest.NewRequestWithContext(activity.WithContext(ctx), http.MethodGet, target, nil)
				w := httptest.NewRecorder()
				done := make(chan struct{})
				go func() {
					defer close(done)
					if surface == "fetch" {
						p.handleFetch(w, req)
					} else {
						p.handleForwardHTTP(w, req)
					}
				}()
				select {
				case <-started:
				case <-time.After(testwait.Deadline(5 * time.Second)):
					t.Fatal("upstream read did not start")
				}
				if clientCancel {
					cancel(nil)
				} else {
					cancel(errors.New("proxy policy stop"))
				}
				select {
				case <-done:
				case <-time.After(testwait.Deadline(5 * time.Second)):
					t.Fatal("handler did not finish")
				}
				if clientCancel {
					checkCanceledActivity(t, &activity)
					if w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), clientCanceledStatusText) {
						t.Fatalf("response = %d %q", w.Code, w.Body.String())
					}
					if len(auditEventsNamed(t, path, auditEventRequestCanceled)) != 1 {
						t.Fatal("missing cancellation log")
					}
					assertMetricsNotContain(t, m, `pipelock_requests_total{agent="_default",result="blocked"} 1`)
				} else if surface != "fetch" && w.Code != http.StatusForbidden {
					t.Fatalf("status = %d", w.Code)
				} else if surface == "fetch" && w.Code != http.StatusBadGateway {
					t.Fatalf("status = %d", w.Code)
				}
				records := rph.findReceipts(t)
				if clientCancel {
					if len(records) != 1 || records[0].ActionRecord.Verdict != config.ActionAllow {
						t.Fatalf("expected one allow receipt, got %+v", records)
					}
				} else {
					wantBlock := strings.HasPrefix(surface, "forward_")
					if wantBlock {
						if len(records) != 1 || records[0].ActionRecord.Verdict != config.ActionBlock {
							t.Fatalf("expected one block receipt, got %+v", records)
						}
					} else if len(records) != 0 {
						t.Fatalf("unexpected best-effort receipt: %+v", records)
					}
				}
			})
		}
	}
}

func TestReverseCanceledBestEffortReceipt(t *testing.T) {
	for _, phase := range []string{"upstream", "text", "media_peek", "media_image", "extended", "structured", "shield_extended"} {
		for _, clientCancel := range []bool{true, false} {
			name := phase + "/proxy"
			if clientCancel {
				name = phase + "/client"
			}
			t.Run(name, func(t *testing.T) {
				cfg := testScannerConfig()
				cfg.Internal = nil
				cfg.DLP.ScanEnv = false
				cfg.FlightRecorder.RequireReceipts = false
				cfg.ResponseScanning.Enabled = true
				cfg.ResponseScanning.SizeExemptDomains = []string{"api.vendor.example"}
				if phase == "structured" {
					cfg.ResponseScanning.SizeExemptDomains = nil
				}
				if phase == "shield_extended" {
					cfg.ResponseScanning.Enabled = false
					cfg.BrowserShield.Enabled = true
				}
				mediaEnabled := phase == "media_peek" || phase == "media_image"
				cfg.MediaPolicy.Enabled = &mediaEnabled
				sc := scanner.MustNew(cfg)
				t.Cleanup(sc.Close)
				logger, path := newFileAuditLogger(t)
				m := metrics.New()
				p, err := New(cfg, logger, sc, m)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(p.Close)
				rph := newReceiptProxyHelperWithMetrics(t, m)
				p.receiptEmitterPtr.Store(rph.emitter)
				opts := receipt.EmitOpts{ActionID: receipt.NewActionID(), Verdict: config.ActionAllow, Transport: TransportReverse, Target: "http://api.vendor.example/test", Method: http.MethodGet}

				ctx, cancel := context.WithCancelCause(t.Context())
				defer cancel(nil)
				ctx = context.WithValue(ctx, ctxKeyReverseCancelReceipt, withReceiptConfig(opts, cfg))
				req := httptest.NewRequestWithContext(ctx, http.MethodGet, "http://api.vendor.example/test", nil)
				started := make(chan struct{})
				rp := &ReverseProxyHandler{cfgPtr: &p.cfgPtr, scPtr: &p.scannerPtr, logger: logger, metrics: m, owner: p, captureObs: p.captureObs, receiptEmitterPtr: &p.receiptEmitterPtr, v2EmitterPtr: &p.v2EmitterPtr, envelopeEmitterPtr: &p.envelopeEmitterPtr, envelopeVerifierPtr: &p.envelopeVerifierPtr}
				if phase == "shield_extended" {
					rp.shieldEngine = shield.NewEngine(nil)
				}
				w := httptest.NewRecorder()
				done := make(chan struct{})
				go func() {
					defer close(done)
					if phase == "upstream" {
						close(started)
						<-ctx.Done()
						rp.errorHandler(w, req, ctx.Err())
						return
					}
					contentType := "text/plain"
					switch phase {
					case "binary":
						contentType = "audio/mpeg"
					case "media_image":
						contentType = "image/png"
					}
					body := io.ReadCloser(&cancelReadBody{ctx: ctx, started: started})
					if phase == "extended" || phase == "structured" || phase == "shield_extended" {
						body = extendedCancelBody(ctx, started, reverseProxyMaxBodyBytes+1, phase == "structured")
					}
					resp := &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {contentType}}, Body: body, Request: req}
					if err := rp.modifyResponse(resp); err != nil {
						rp.errorHandler(w, req, err)
						return
					}
					w.WriteHeader(resp.StatusCode)
					_, _ = io.Copy(w, resp.Body)
				}()
				select {
				case <-started:
				case <-time.After(testwait.Deadline(5 * time.Second)):
					t.Fatal("upstream did not start")
				}
				if clientCancel {
					cancel(nil)
				} else {
					cancel(errors.New("proxy policy stop"))
				}
				select {
				case <-done:
				case <-time.After(testwait.Deadline(5 * time.Second)):
					t.Fatal("handler did not finish")
				}
				if clientCancel {
					if w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), clientCanceledStatusText) {
						t.Fatalf("response = %d %q", w.Code, w.Body.String())
					}
					if len(auditEventsNamed(t, path, auditEventRequestCanceled)) != 1 {
						t.Fatal("missing cancellation log")
					}
					assertMetricsNotContain(t, m, `pipelock_reverse_proxy_scan_blocked_total{direction="response",reason="read_error"} 1`)
					assertMetricsNotContain(t, m, `pipelock_reverse_proxy_scan_blocked_total{direction="response",reason="scan_error"} 1`)
					assertMetricsNotContain(t, m, `pipelock_reverse_proxy_scan_blocked_total{direction="response",reason="media_policy"} 1`)
				} else if phase == "upstream" && w.Code != http.StatusBadGateway {
					t.Fatalf("status = %d", w.Code)
				} else if phase != "upstream" && w.Code != http.StatusForbidden {
					t.Fatalf("status = %d", w.Code)
				}
				if !clientCancel && phase != "upstream" && phase != "extended" && phase != "structured" && phase != "shield_extended" {
					reason := "media_policy"
					switch phase {
					case "text":
						reason = "scan_error"
					case "binary":
						reason = "read_error"
					}
					assertMetricsContain(t, m, `pipelock_reverse_proxy_scan_blocked_total{direction="response",reason="`+reason+`"} 1`)
				}
				records := rph.findReceipts(t)
				if clientCancel {
					if len(records) != 1 || records[0].ActionRecord.Verdict != config.ActionAllow {
						t.Fatalf("expected one allow receipt, got %+v", records)
					}
				} else {
					wantBlock := phase != "upstream"
					if wantBlock {
						if len(records) != 1 || records[0].ActionRecord.Verdict != config.ActionBlock {
							t.Fatalf("expected one block receipt, got %+v", records)
						}
					} else if len(records) != 0 {
						t.Fatalf("unexpected best-effort receipt: %+v", records)
					}
				}
			})
		}
	}
}

func TestCanceledRoundTripOutcome(t *testing.T) {
	for _, surface := range []string{"forward", "fetch"} {
		for _, clientCancel := range []bool{true, false} {
			name := surface + "/proxy"
			if clientCancel {
				name = surface + "/client"
			}
			t.Run(name, func(t *testing.T) {
				cfg := testScannerConfig()
				cfg.Internal = nil
				cfg.DLP.ScanEnv = false
				cfg.FlightRecorder.RequireReceipts = true
				cfg.ResponseScanning.Enabled = true
				cfg.FetchProxy.MaxResponseMB = 1
				sc := scanner.MustNew(cfg)
				t.Cleanup(sc.Close)
				logger, path := newFileAuditLogger(t)
				m := metrics.New()
				p, err := New(cfg, logger, sc, m)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(p.Close)
				rph := newReceiptProxyHelperWithMetrics(t, m)
				p.receiptEmitterPtr.Store(rph.emitter)
				ctx, cancel := context.WithCancelCause(t.Context())
				defer cancel(nil)
				started := make(chan struct{})
				p.client = &http.Client{Transport: forwardBoundaryRoundTripper(func(r *http.Request) (*http.Response, error) {
					close(started)
					<-r.Context().Done()
					return nil, r.Context().Err()
				})}
				target := "http://api.vendor.example/test"
				if surface == "fetch" {
					target = "/fetch?url=" + target
				}
				req := httptest.NewRequestWithContext(ctx, http.MethodGet, target, nil)
				w := httptest.NewRecorder()
				done := make(chan struct{})
				go func() {
					defer close(done)
					if surface == "fetch" {
						p.handleFetch(w, req)
					} else {
						p.handleForwardHTTP(w, req)
					}
				}()
				select {
				case <-started:
				case <-time.After(testwait.Deadline(5 * time.Second)):
					t.Fatal("upstream read did not start")
				}
				if clientCancel {
					cancel(nil)
				} else {
					cancel(errors.New("proxy policy stop"))
				}
				select {
				case <-done:
				case <-time.After(testwait.Deadline(5 * time.Second)):
					t.Fatal("handler did not finish")
				}
				if clientCancel {
					if w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), clientCanceledStatusText) {
						t.Fatalf("response = %d %q", w.Code, w.Body.String())
					}
					if len(auditEventsNamed(t, path, auditEventRequestCanceled)) != 1 {
						t.Fatal("missing cancellation log")
					}
					assertMetricsNotContain(t, m, `pipelock_requests_total{agent="_default",result="blocked"} 1`)
				} else if w.Code != http.StatusBadGateway {
					t.Fatalf("status = %d", w.Code)
				}
				if clientCancel && len(auditEventsNamed(t, path, "error")) != 0 {
					t.Fatal("client cancellation logged as error")
				}
				var outcomes int
				for _, rec := range rph.findReceipts(t) {
					a := rec.ActionRecord
					if clientCancel && a.Verdict == config.ActionBlock {
						t.Fatalf("unexpected block receipt: %+v", a)
					}
					if a.DecisionPhase == receipt.DecisionPhaseOutcome {
						outcomes++
						if clientCancel && a.Verdict != config.ActionAllow {
							t.Fatalf("outcome verdict = %q", a.Verdict)
						}
						if !clientCancel && (!strings.Contains(a.Pattern, "reason=fetch_failed") || !strings.Contains(a.Pattern, "status=502")) {
							t.Fatalf("proxy-cause outcome = %+v", a)
						}
						if clientCancel && !strings.Contains(a.Pattern, "status=503") {
							t.Fatalf("client outcome = %+v", a)
						}
						if clientCancel && !strings.Contains(a.Pattern, "reason=stream_cancelled") {
							t.Fatalf("outcome = %+v", a)
						}
					}
				}
				if outcomes != 1 {
					t.Fatalf("outcomes = %d", outcomes)
				}
			})
		}
	}
}

func TestCanceledRoundTripBestEffortReceipt(t *testing.T) {
	for _, surface := range []string{"forward", "fetch"} {
		for _, clientCancel := range []bool{true, false} {
			name := surface + "/proxy"
			if clientCancel {
				name = surface + "/client"
			}
			t.Run(name, func(t *testing.T) {
				cfg := testScannerConfig()
				cfg.Internal = nil
				cfg.DLP.ScanEnv = false
				cfg.FlightRecorder.RequireReceipts = false
				cfg.ResponseScanning.Enabled = true
				cfg.FetchProxy.MaxResponseMB = 1
				sc := scanner.MustNew(cfg)
				t.Cleanup(sc.Close)
				logger, path := newFileAuditLogger(t)
				m := metrics.New()
				p, err := New(cfg, logger, sc, m)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(p.Close)
				rph := newReceiptProxyHelperWithMetrics(t, m)
				p.receiptEmitterPtr.Store(rph.emitter)
				ctx, cancel := context.WithCancelCause(t.Context())
				defer cancel(nil)
				started := make(chan struct{})
				p.client = &http.Client{Transport: forwardBoundaryRoundTripper(func(r *http.Request) (*http.Response, error) {
					close(started)
					<-r.Context().Done()
					return nil, r.Context().Err()
				})}
				target := "http://api.vendor.example/test"
				if surface == "fetch" {
					target = "/fetch?url=" + target
				}
				req := httptest.NewRequestWithContext(ctx, http.MethodGet, target, nil)
				w := httptest.NewRecorder()
				done := make(chan struct{})
				go func() {
					defer close(done)
					if surface == "fetch" {
						p.handleFetch(w, req)
					} else {
						p.handleForwardHTTP(w, req)
					}
				}()
				select {
				case <-started:
				case <-time.After(testwait.Deadline(5 * time.Second)):
					t.Fatal("upstream read did not start")
				}
				if clientCancel {
					cancel(nil)
				} else {
					cancel(errors.New("proxy policy stop"))
				}
				select {
				case <-done:
				case <-time.After(testwait.Deadline(5 * time.Second)):
					t.Fatal("handler did not finish")
				}
				if clientCancel {
					if w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), clientCanceledStatusText) {
						t.Fatalf("response = %d %q", w.Code, w.Body.String())
					}
					if len(auditEventsNamed(t, path, auditEventRequestCanceled)) != 1 {
						t.Fatal("missing cancellation log")
					}
					assertMetricsNotContain(t, m, `pipelock_requests_total{agent="_default",result="blocked"} 1`)
				} else if w.Code != http.StatusBadGateway {
					t.Fatalf("status = %d", w.Code)
				}
				if clientCancel && len(auditEventsNamed(t, path, "error")) != 0 {
					t.Fatal("client cancellation logged as error")
				}
				records := rph.findReceipts(t)
				if clientCancel {
					if len(records) != 1 || records[0].ActionRecord.Verdict != config.ActionAllow {
						t.Fatalf("expected one allow receipt, got %+v", records)
					}
				} else {
					wantBlock := false
					if wantBlock {
						if len(records) != 1 || records[0].ActionRecord.Verdict != config.ActionBlock {
							t.Fatalf("expected one block receipt, got %+v", records)
						}
					} else if len(records) != 0 {
						t.Fatalf("unexpected best-effort receipt: %+v", records)
					}
				}
			})
		}
	}
}

func TestV3CanceledNoLegacyReceipt(t *testing.T) {
	for _, surface := range []string{"intercept", "forward", "fetch"} {
		for _, phase := range []string{"roundtrip", "read"} {
			t.Run(surface+"/"+phase, func(t *testing.T) {
				p, writer, dir, _ := newTestV3HTTPProxy(t, surface, false, nil, func(cfg *config.Config) {
					cfg.ResponseScanning.Enabled = true
					cfg.DLP.ScanEnv = false
					cfg.TLSInterception.MaxResponseBytes = 1024
					cfg.FetchProxy.MaxResponseMB = 1
				})
				rph := newReceiptProxyHelperWithMetrics(t, p.metrics)
				p.receiptEmitterPtr.Store(rph.emitter)
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				started := make(chan struct{})
				rt := forwardBoundaryRoundTripper(func(r *http.Request) (*http.Response, error) {
					if phase == "roundtrip" {
						close(started)
						<-r.Context().Done()
						return nil, r.Context().Err()
					}
					return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"text/plain"}}, Body: &cancelReadBody{ctx: r.Context(), started: started}, Request: r}, nil
				})
				p.client = &http.Client{Transport: fetchReceiptTransport{base: rt}}
				target := "http://api.vendor.example/test"
				if surface == "fetch" {
					target = "/fetch?url=" + target
				}
				var activity ListenerActivity
				activity.Start()
				req := httptest.NewRequestWithContext(activity.WithContext(ctx), http.MethodGet, target, nil)
				w := httptest.NewRecorder()
				done := make(chan struct{})
				go func() {
					defer close(done)
					switch surface {
					case "intercept":
						h := newInterceptHandler(&InterceptContext{TargetHost: "api.vendor.example", TargetPort: "443", Config: p.cfgPtr.Load(), Scanner: p.scannerPtr.Load(), Logger: p.logger, Metrics: p.metrics, Proxy: p}, rt)
						h.ServeHTTP(w, req)
					case "forward":
						p.handleForwardHTTP(w, req)
					case "fetch":
						p.handleFetch(w, req)
					}
				}()
				select {
				case <-started:
				case <-time.After(testwait.Deadline(5 * time.Second)):
					t.Fatal("upstream did not start")
				}
				cancel()
				select {
				case <-done:
				case <-time.After(testwait.Deadline(5 * time.Second)):
					t.Fatal("handler did not finish")
				}
				checkCanceledActivity(t, &activity)
				if err := writer.Close(t.Context(), nil); err != nil {
					t.Fatal(err)
				}
				// Receiving response headers completes the upstream send even if the body read is canceled.
				outcome := "attempt_unknown"
				if phase == "read" {
					outcome = "completed"
				}
				assertV3BoundaryPair(t, readV3TransportActions(t, dir), boundaryUpstreamSend, "", outcome)
				if records := rph.findReceipts(t); len(records) != 0 {
					t.Errorf("unexpected legacy receipts: %+v", records)
				}
				// Under v3 a cancel during the intercept or forward body read
				// answers through the v3 delivery writer, whose admission runs
				// on the already-canceled request context. That status reaches
				// no client and predates this change; only the round trip and
				// fetch answers are asserted here.
				if (phase == "roundtrip" || surface == "fetch") && w.Code != http.StatusServiceUnavailable {
					t.Errorf("status = %d body = %s", w.Code, w.Body.String())
				}
			})
		}
	}
}
