// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/audit"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

func TestHeaderScanErrorRefusedAcrossHTTPConsumers(t *testing.T) {
	for _, kind := range []string{"forward", "connect", "intercept", "websocket"} {
		t.Run(kind, func(t *testing.T) {
			cfg := testScannerConfig()
			cfg.Internal = nil
			cfg.Enforce = new(false)
			cfg.DNS.HostOverrides = map[string][]string{"api.vendor.example": {"93.184.216.34"}}
			cfg.RequestBodyScanning.Enabled = true
			cfg.RequestBodyScanning.ScanHeaders = true
			cfg.RequestBodyScanning.HeaderMode = config.HeaderModeAll
			cfg.RequestBodyScanning.Action = config.ActionWarn
			cfg.WebSocketProxy.Enabled = true
			p := newTestProxyWithConfig(t, cfg)
			logger, logs := newCancelAuditLogger(t)
			p.logger = logger
			var calls atomic.Int32
			rt := forwardBoundaryRoundTripper(func(*http.Request) (*http.Response, error) {
				calls.Add(1)
				return nil, fmt.Errorf("unverified headers reached upstream")
			})
			p.client = &http.Client{Transport: rt}
			refused := false
			for checkpoint := int32(1); checkpoint <= 64; checkpoint++ {
				base, cancel := context.WithCancel(t.Context())
				ctx := &bodyScanCheckpointContext{Context: base, cancel: cancel, after: checkpoint}
				target, method := "http://api.vendor.example/ordinary", http.MethodGet
				switch kind {
				case "connect":
					target, method = "http://api.vendor.example:443", http.MethodConnect
				case "websocket":
					target = "/ws?url=ws://api.vendor.example/events"
				}
				req := httptest.NewRequestWithContext(ctx, method, target, nil)
				if kind == "connect" {
					req.URL.Scheme = ""
					req.URL.Host = "api.vendor.example:443"
					req.Host = "api.vendor.example:443"
				}
				req.Header.Set("Authorization", "Bearer ordinary")
				w := httptest.NewRecorder()
				logs.Reset()
				switch kind {
				case "forward":
					p.handleForwardHTTP(w, req)
				case "connect":
					p.handleConnect(w, req)
				case "intercept":
					h := newInterceptHandler(&InterceptContext{TargetHost: "api.vendor.example", TargetPort: "443", Config: cfg, Scanner: p.ScannerPtr().Load(), Logger: logger, Metrics: p.metrics, ClientIP: "192.0.2.1", RequestID: "header-scan-error", Proxy: p}, rt)
					h.ServeHTTP(w, req)
				case "websocket":
					p.handleWebSocket(w, req)
				}
				cancelledDuringRequest := base.Err() != nil
				cancel()
				if w.Code == http.StatusServiceUnavailable && strings.Contains(w.Body.String(), clientCanceledStatusText) {
					if !cancelledDuringRequest || calls.Load() != 0 || w.Header().Get("X-Pipelock-Block-Reason") != "" {
						t.Fatalf("client cancel was treated as a block: canceled=%v upstream=%d headers=%v body=%s", cancelledDuringRequest, calls.Load(), w.Header(), w.Body.String())
					}
					// A cancel during URL admission answers the same way.
					// Keep walking until the header scan is the one that
					// stopped, so this fails if that handling is removed.
					if !requestCanceledByHeaderScan(logs.String()) {
						continue
					}
					refused = true
					break
				}
				if calls.Load() != 0 {
					t.Fatalf("unverified headers reached upstream at checkpoint %d", checkpoint)
				}
			}
			if !refused {
				t.Fatal("no incomplete header scan refusal reached")
			}
		})
	}
}

func TestReverseRequestScanErrorPreservesRefusalEvidence(t *testing.T) {
	for _, clientGone := range []bool{false, true} {
		for _, headers := range []bool{false, true} {
			t.Run(fmt.Sprintf("client_gone_%t/headers_%t", clientGone, headers), func(t *testing.T) {
				cfg := reverseParityBaseConfig(t)
				cfg.Enforce = new(false)
				cfg.RequestBodyScanning.Enabled = true
				cfg.RequestBodyScanning.ScanHeaders = true
				cfg.RequestBodyScanning.HeaderMode = config.HeaderModeAll
				cfg.RequestBodyScanning.Action = config.ActionWarn
				var calls atomic.Int32
				rp, p, _ := newReverseParityHarness(t, cfg, func(http.ResponseWriter, *http.Request) { calls.Add(1) })
				logger, logs := newCancelAuditLogger(t)
				rp.logger = logger
				rph := newReceiptProxyHelperWithMetrics(t, p.metrics)
				p.receiptEmitterPtr.Store(rph.emitter)
				rp.SetReceiptEmitter(&p.receiptEmitterPtr)
				base, cancel := scanStopContext(t, clientGone)
				defer cancel()
				ctx := &bodyScanCheckpointContext{Context: base, cancel: cancel, after: 1}
				if headers {
					// Measure the complete URL scan rather than assuming its number
					// of context checks; cancel when the subsequent header scan starts.
					probe := &bodyScanCheckpointContext{Context: t.Context(), after: -1}
					if result := rp.scPtr.Load().ScanTextForDLP(probe, "/ordinary"); !result.Clean {
						t.Fatalf("URL control = %+v", result)
					}
					ctx.after = probe.checks.Load() + 1
				}
				req := httptest.NewRequestWithContext(ctx, http.MethodGet, "http://reverse.example/ordinary", nil)
				if headers {
					req.Header.Set("X-Fixture", "ordinary")
				}
				w := httptest.NewRecorder()
				rp.ServeHTTP(w, req)
				if ctx.Err() == nil || w.Code != http.StatusServiceUnavailable || calls.Load() != 0 {
					t.Fatalf("scan failure: canceled=%v status=%d upstream=%d body=%s", ctx.Err(), w.Code, calls.Load(), w.Body.String())
				}
				if clientGone {
					if !strings.Contains(w.Body.String(), clientCanceledStatusText) || w.Header().Get("X-Pipelock-Block-Reason") != "" {
						t.Fatalf("client cancel was treated as a block: headers=%v body=%s", w.Header(), w.Body.String())
					}
					assertMetricsNotContain(t, p.metrics, `pipelock_reverse_proxy_scan_blocked_total{direction="request",reason="scan_error"} 1`)
					for _, got := range rph.findReceipts(t) {
						if got.ActionRecord.Verdict == config.ActionBlock {
							t.Fatalf("client cancel emitted a block receipt: %+v", got.ActionRecord)
						}
					}
					return
				}
				var result ReverseProxyBlockResponse
				if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil || !result.Blocked || result.Error == "" || result.Direction != scanDirectionRequest || !strings.Contains(result.BlockReason, scanner.ErrTextDLPIncomplete.Error()) {
					t.Errorf("reverse refusal lost its JSON contract: result=%+v err=%v body=%s", result, err, w.Body.String())
				}
				assertRequestScanErrorHeaders(t, w)
				assertMetricsContain(t, p.metrics, `pipelock_reverse_proxy_requests_total{method="GET",status="503"} 1`)
				assertMetricsContain(t, p.metrics, `pipelock_reverse_proxy_scan_blocked_total{direction="request",reason="scan_error"} 1`)
				assertRequestScanErrorReceipt(t, rph, TransportReverse)
				assertIncompleteRequestLog(t, logs.String())
			})
		}
	}
}

// A canceled URL scan that already matched a secret is a block. The client
// going away must not turn a found credential into a plain cancellation.
func TestReverseCanceledURLScanWithSecretStaysBlocked(t *testing.T) {
	cfg := reverseParityBaseConfig(t)
	cfg.Enforce = new(false)
	cfg.RequestBodyScanning.Enabled = true
	cfg.RequestBodyScanning.Action = config.ActionWarn
	var calls atomic.Int32
	rp, p, _ := newReverseParityHarness(t, cfg, func(http.ResponseWriter, *http.Request) { calls.Add(1) })
	path := "/ordinary?token=" + fakeNonCoreAPIKey()
	base, cancel := context.WithCancel(t.Context())
	defer cancel()
	probe := &bodyScanCheckpointContext{Context: base, cancel: cancel, after: 1}
	if result := rp.scPtr.Load().ScanTextForDLP(probe, path); !result.Incomplete || len(result.Matches) == 0 {
		t.Fatalf("fixture must stop unfinished with a match: %+v", result)
	}
	reqBase, reqCancel := context.WithCancel(t.Context())
	defer reqCancel()
	ctx := &bodyScanCheckpointContext{Context: reqBase, cancel: reqCancel, after: 1}
	w := httptest.NewRecorder()
	rp.ServeHTTP(w, httptest.NewRequestWithContext(ctx, http.MethodGet, "http://reverse.example"+path, nil))
	if reqBase.Err() == nil || calls.Load() != 0 {
		t.Fatalf("canceled=%v upstream=%d", reqBase.Err(), calls.Load())
	}
	if strings.Contains(w.Body.String(), clientCanceledStatusText) || w.Header().Get("X-Pipelock-Block-Reason") == "" {
		t.Fatalf("a matched secret was recorded as a cancellation: status=%d headers=%v body=%s", w.Code, w.Header(), w.Body.String())
	}
	assertMetricsContain(t, p.metrics, `pipelock_reverse_proxy_scan_blocked_total{direction="request",reason="scan_error"} 1`)
}

// A warning match seen before the path scan stopped does not enforce, but it
// stays on the block record rather than being reported as a failed inspection.
func TestReverseURLScanErrorKeepsWarningMatch(t *testing.T) {
	cfg := reverseParityBaseConfig(t)
	cfg.Enforce = new(false)
	cfg.RequestBodyScanning.Enabled = true
	cfg.RequestBodyScanning.Action = config.ActionWarn
	cfg.DLP.Patterns = append(cfg.DLP.Patterns, config.DLPPattern{
		Name: "example warning", Regex: "ordinary-example-marker", Severity: config.SeverityHigh, Action: config.ActionWarn,
	})
	var calls atomic.Int32
	rp, _, _ := newReverseParityHarness(t, cfg, func(http.ResponseWriter, *http.Request) { calls.Add(1) })
	logger, logs := newCancelAuditLogger(t)
	rp.logger = logger
	const path = "/ordinary-example-marker"
	base, cancel := proxyStoppedContext(t.Context())
	defer cancel()
	probe := &bodyScanCheckpointContext{Context: base, cancel: cancel, after: 1}
	if result := rp.scPtr.Load().ScanTextForDLP(probe, path); !result.Incomplete || len(result.Matches) != 0 || len(result.InformationalMatches) == 0 {
		t.Fatalf("fixture must stop unfinished with only a warning: %+v", result)
	}
	reqBase, reqCancel := proxyStoppedContext(t.Context())
	defer reqCancel()
	ctx := &bodyScanCheckpointContext{Context: reqBase, cancel: reqCancel, after: 1}
	w := httptest.NewRecorder()
	rp.ServeHTTP(w, httptest.NewRequestWithContext(ctx, http.MethodGet, "http://reverse.example"+path, nil))
	if w.Code != http.StatusServiceUnavailable || calls.Load() != 0 {
		t.Fatalf("status=%d upstream=%d", w.Code, calls.Load())
	}
	for line := range strings.SplitSeq(logs.String(), "\n") {
		var entry map[string]any
		if json.Unmarshal([]byte(line), &entry) == nil && entry["event"] == string(audit.EventBlocked) && entry["scanner"] == scanner.ScannerContext {
			if entry["block_class"] != nil {
				t.Errorf("warning match reported as a failed inspection: %v", entry["block_class"])
			}
			return
		}
	}
	t.Error("missing context block")
}

func TestFetchHeaderScanErrorPreservesRefusalEvidence(t *testing.T) {
	for _, clientGone := range []bool{false, true} {
		t.Run(fmt.Sprintf("client_gone_%t", clientGone), func(t *testing.T) {
			p, rph := fetchRequireReceiptsLiveProxy(t, func(cfg *config.Config) {
				cfg.Enforce = new(false)
				cfg.DNS.HostOverrides = map[string][]string{"api.vendor.example": {"93.184.216.34"}}
				cfg.DLP.ScanEnv = false
				cfg.RequestBodyScanning.Enabled = true
				cfg.RequestBodyScanning.ScanHeaders = true
				cfg.RequestBodyScanning.HeaderMode = config.HeaderModeAll
				cfg.RequestBodyScanning.Action = config.ActionWarn
			})
			logger, logs := newCancelAuditLogger(t)
			p.logger = logger
			var calls atomic.Int32
			p.client = &http.Client{Transport: forwardBoundaryRoundTripper(func(*http.Request) (*http.Response, error) {
				calls.Add(1)
				return nil, fmt.Errorf("unverified request reached upstream")
			})}
			// Walk the finite request's cancellation checkpoints to reach the header
			// scan without depending on the URL scanner's implementation details.
			found := false
			for checkpoint := int32(1); checkpoint <= 64; checkpoint++ {
				base, cancel := scanStopContext(t, clientGone)
				ctx := &bodyScanCheckpointContext{Context: base, cancel: cancel, after: checkpoint}
				req := httptest.NewRequestWithContext(ctx, http.MethodGet, "/fetch?url=http://api.vendor.example/ordinary", nil)
				req.Header.Set("X-Fixture", "ordinary")
				w := httptest.NewRecorder()
				logs.Reset()
				p.handleFetch(w, req)
				cancel()
				if w.Code != http.StatusServiceUnavailable {
					continue
				}
				var result FetchResponse
				err := json.Unmarshal(w.Body.Bytes(), &result)
				if clientGone {
					if err != nil || result.Blocked || result.Error != clientCanceledStatusText || result.URL != "http://api.vendor.example/ordinary" {
						t.Errorf("fetch cancel lost its response: result=%+v err=%v body=%s", result, err, w.Body.String())
					}
					if w.Header().Get("X-Pipelock-Block-Reason") != "" {
						t.Errorf("client cancel set a block header: %v", w.Header())
					}
					// A cancel during URL admission answers the same way; only
					// one stopped by the header scan proves that handling.
					if !requestCanceledByHeaderScan(logs.String()) {
						continue
					}
					found = true
					assertMetricsNotContain(t, p.metrics, `pipelock_scanner_hits_total{agent="_default",scanner="context"} 1`)
					for _, got := range rph.findReceipts(t) {
						if got.ActionRecord.Verdict == config.ActionBlock {
							t.Fatalf("client cancel emitted a block receipt: %+v", got.ActionRecord)
						}
					}
					break
				}
				found = true
				if err != nil || !result.Blocked || result.URL != "http://api.vendor.example/ordinary" || !strings.Contains(result.BlockReason, scanner.ErrTextDLPIncomplete.Error()) {
					t.Errorf("fetch refusal lost its JSON contract: result=%+v err=%v body=%s", result, err, w.Body.String())
				}
				assertRequestScanErrorHeaders(t, w)
				assertMetricsContain(t, p.metrics, `pipelock_scanner_hits_total{agent="_default",scanner="context"} 1`)
				assertRequestScanErrorReceipt(t, rph, TransportFetch)
				assertIncompleteRequestLog(t, logs.String())
				break
			}
			if !found || calls.Load() != 0 {
				t.Fatalf("header scan not refused before forwarding: found=%v upstream=%d", found, calls.Load())
			}
		})
	}
}

// scanStopContext returns a context that ends the way a departing client ends
// it, or with a cause, the way the proxy ends a request it stops itself.
func scanStopContext(t *testing.T, clientGone bool) (context.Context, context.CancelFunc) {
	t.Helper()
	if clientGone {
		return context.WithCancel(t.Context())
	}
	return proxyStoppedContext(t.Context())
}

// requestCanceledByHeaderScan reports a cancellation record whose reason is
// the unfinished header scan rather than an earlier URL check.
func requestCanceledByHeaderScan(logs string) bool {
	for line := range strings.SplitSeq(logs, "\n") {
		if strings.Contains(line, `"event":"`+string(audit.EventRequestCanceled)+`"`) && strings.Contains(line, scanner.ErrTextDLPIncomplete.Error()) {
			return true
		}
	}
	return false
}

func assertRequestScanErrorHeaders(t *testing.T, w *httptest.ResponseRecorder) {
	t.Helper()
	if w.Header().Get("Content-Type") != "application/json" || w.Header().Get("X-Pipelock-Block-Reason") != "parse_error" {
		t.Errorf("scan error headers = %v", w.Header())
	}
}

func assertRequestScanErrorReceipt(t *testing.T, rph *receiptProxyHelper, transport string) {
	t.Helper()
	r := rph.requireReceipt(t, scanner.ScannerContext)
	if r.ActionRecord.Verdict != config.ActionBlock || r.ActionRecord.Transport != transport || !strings.Contains(r.ActionRecord.Pattern, scanner.ErrTextDLPIncomplete.Error()) {
		t.Errorf("scan error receipt = %+v", r.ActionRecord)
	}
	if r.ActionRecord.ActionID == "" || r.ActionRecord.RequestID == "" {
		t.Errorf("scan error receipt lacks request identity: %+v", r.ActionRecord)
	}
}

func assertIncompleteRequestLog(t *testing.T, logs string) {
	t.Helper()
	for line := range strings.SplitSeq(logs, "\n") {
		var entry map[string]any
		if json.Unmarshal([]byte(line), &entry) == nil && entry["event"] == string(audit.EventBlocked) && entry["scanner"] == scanner.ScannerContext {
			if entry["block_class"] != audit.BlockClassInfrastructureError || entry["mitre_technique"] != nil {
				t.Error("unfinished request scan reported as a threat")
			}
			return
		}
	}
	t.Error("missing context block")
}

func TestInterruptedHeaderWarning(t *testing.T) {
	for _, kind := range []string{"reverse", "fetch", "forward", "connect", "intercept", "websocket"} {
		for _, disabled := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/disabled_%t", kind, disabled), func(t *testing.T) {
				checkInterruptedHeaderWarning(t, kind, disabled)
			})
		}
	}
}

func checkInterruptedHeaderWarning(t *testing.T, kind string, disabled bool) {
	t.Helper()
	cfg := refusalConfig()
	cfg.Internal = nil
	if disabled {
		cfg.RequestBodyScanning.DisablePatterns = []string{refusalNote}
	}
	cfg.RequestBodyScanning.ScanHeaders = true
	cfg.RequestBodyScanning.HeaderMode = config.HeaderModeAll
	cfg.WebSocketProxy.Enabled = true
	logger, logs := newCancelAuditLogger(t)
	var calls atomic.Int32
	rt := forwardBoundaryRoundTripper(func(*http.Request) (*http.Response, error) {
		calls.Add(1)
		return nil, fmt.Errorf("unfinished headers reached upstream")
	})
	var p *Proxy
	var rp *ReverseProxyHandler
	var rph *receiptProxyHelper
	if kind == "reverse" {
		rp, p, _ = newReverseParityHarness(t, cfg, func(http.ResponseWriter, *http.Request) { calls.Add(1) })
		rp.logger = logger
		rph = newReceiptProxyHelperWithMetrics(t, p.metrics)
		p.receiptEmitterPtr.Store(rph.emitter)
		rp.SetReceiptEmitter(&p.receiptEmitterPtr)
	} else {
		p = newTestProxyWithConfig(t, cfg)
		p.client = &http.Client{Transport: rt}
	}
	p.logger = logger
	sc := p.ScannerPtr().Load()
	if rp != nil {
		sc = rp.scPtr.Load()
	}
	for _, gone := range []bool{false, true} {
		ctx, stop := scanStopContext(t, gone)
		sc.SetDLPWarnHook(func(context.Context, string, string) { stop() })
		target := "http://api.vendor.example/ordinary"
		switch kind {
		case "fetch":
			target = "/fetch?url=http://api.vendor.example/ordinary"
		case "websocket":
			target = "/ws?url=ws://api.vendor.example/events"
		}
		req := httptest.NewRequestWithContext(ctx, http.MethodGet, target, nil)
		req.Header.Set("User-Agent", "team-note-4821")
		w := httptest.NewRecorder()
		logs.Reset()
		switch kind {
		case "reverse":
			rp.ServeHTTP(w, req)
		case "fetch":
			p.handleFetch(w, req)
		case "forward":
			p.handleForwardHTTP(w, req)
		case "connect":
			req.Method = http.MethodConnect
			req.Host = "api.vendor.example:443"
			req.URL.Host, req.URL.Scheme = req.Host, ""
			p.handleConnect(w, req)
		case "intercept":
			h := newInterceptHandler(&InterceptContext{TargetHost: "api.vendor.example", TargetPort: "443", Config: cfg, Scanner: sc, Logger: logger, Metrics: p.metrics, ClientIP: "192.0.2.1", RequestID: "header-warning", Proxy: p}, rt)
			h.ServeHTTP(w, req)
		case "websocket":
			p.handleWebSocket(w, req)
		}
		interrupted := ctx.Err() != nil
		stop()
		if !interrupted || w.Code != http.StatusServiceUnavailable || calls.Load() != 0 {
			t.Fatalf("interrupted=%v status=%d upstream=%d", interrupted, w.Code, calls.Load())
		}
		if gone {
			if !requestCanceledByHeaderScan(logs.String()) || w.Header().Get("X-Pipelock-Block-Reason") != "" {
				t.Error("warning changed client cancellation into a block")
			}
			continue
		}
		if w.Header().Get("X-Pipelock-Block-Reason") != "parse_error" {
			t.Error("warning changed the scan error reason")
		}
		if rph != nil {
			assertRequestScanErrorReceipt(t, rph, TransportReverse)
		}
		if disabled {
			assertIncompleteRequestLog(t, logs.String())
			continue
		}
		if !strings.Contains(logs.String(), `"scanner":"context"`) || !strings.Contains(logs.String(), `"event":"blocked"`) || strings.Contains(logs.String(), audit.BlockClassInfrastructureError) || strings.Contains(logs.String(), "mitre_technique") {
			t.Errorf("lost warning on interrupted scan: %s", logs)
		}
	}
}
