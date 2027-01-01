// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/audit"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/metrics"
	"github.com/luckyPipewrench/pipelock/internal/receipt"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
	"github.com/luckyPipewrench/pipelock/internal/testwait"
)

type sseWarnStreamResult struct {
	status      int
	body        string
	err         error
	auditEvents []map[string]any
	receipts    []receipt.Receipt
	metrics     *metrics.Metrics
}

// A finding that stops the scanner must not look like a finished event
// stream. Events already released stay. The stopped event and anything
// after it do not, and the read ends short while keeping warn-mode allow
// anomaly evidence and unchanged enforcement.
func TestSSEStoppedWarnFindingEndsIncomplete(t *testing.T) {
	const first = "data: {\"text\":\"first\"}\n\n"
	const stopped = "data: {\"url\":\"https://blocked.example/message\"}\n\n"
	const later = "data: {\"text\":\"last\"}\n\n"

	cases := []struct {
		name     string
		stream   string
		wantBody string
	}{
		{name: "after_release", stream: first + stopped + later, wantBody: first},
		{name: "before_release", stream: stopped + later, wantBody: ""},
	}
	for _, tc := range cases {
		for _, transport := range []string{TransportForward, TransportConnect} {
			t.Run(transport+"/"+tc.name, func(t *testing.T) {
				res := runSSEWarnStream(t, transport, tc.stream, "application/a2a+json", func(cfg *config.Config) {
					cfg.A2AScanning.Enabled = true
					cfg.A2AScanning.Action = config.ActionWarn
					cfg.FetchProxy.Monitoring.Blocklist = []string{"blocked.example"}
					cfg.ResponseScanning.Enabled = true
					cfg.ResponseScanning.Action = config.ActionWarn
					cfg.ResponseScanning.SSEStreaming.Enabled = true
					cfg.ResponseScanning.SSEStreaming.Action = config.ActionWarn
				})
				if res.status != http.StatusOK || res.body != tc.wantBody || !errors.Is(res.err, io.ErrUnexpectedEOF) {
					t.Fatalf("status=%d body=%q err=%v, want 200, %q, and io.ErrUnexpectedEOF", res.status, res.body, res.err, tc.wantBody)
				}
				wantLayer := LayerA2AStream
				if transport == TransportConnect {
					wantLayer = scannerLabelA2A
					outcome := requireSingleInterceptIntentOutcome(t, res.receipts)
					requireOutcomeReceipt(t, outcome, config.ActionAllow, http.StatusOK, receiptReasonIncomplete)
				}
				assertSSEWarnAuditAndEnforcement(t, transport, res, wantLayer, "1 URL/SSRF finding(s)")
			})
		}
	}
}

// A warning the scanner actually releases stays in the stream, including
// events after it, and the read finishes with recorded warning evidence.
func TestSSEDeliveredWarnFindingFinishes(t *testing.T) {
	const (
		warnMarkerName  = "sse warn test marker"
		warnMarkerValue = "amber-warn-marker-01"
		stream          = "data: before\n\ndata: " + warnMarkerValue + "\n\ndata: after warn finding\n\n"
	)
	for _, transport := range []string{TransportForward, TransportConnect} {
		t.Run(transport, func(t *testing.T) {
			res := runSSEWarnStream(t, transport, stream, "", func(cfg *config.Config) {
				cfg.DLP.Patterns = append(cfg.DLP.Patterns, config.DLPPattern{
					Name:     warnMarkerName,
					Regex:    warnMarkerValue,
					Severity: config.SeverityMedium,
					Action:   config.ActionWarn,
				})
				cfg.ResponseScanning.Enabled = true
				cfg.ResponseScanning.Action = config.ActionWarn
				cfg.ResponseScanning.SSEStreaming.Enabled = true
				cfg.ResponseScanning.SSEStreaming.Action = config.ActionWarn
			})
			if res.status != http.StatusOK || res.body != stream || res.err != nil {
				t.Fatalf("status=%d body=%q err=%v, want 200 and the full stream", res.status, res.body, res.err)
			}
			assertSSEWarnAuditAndEnforcement(t, transport, res, LayerSSEStream, warnMarkerName)
			if transport == TransportConnect {
				outcome := requireSingleInterceptIntentOutcome(t, res.receipts)
				requireOutcomeReceipt(t, outcome, config.ActionAllow, http.StatusOK, LayerSSEStream)
			}
		})
	}
}

func assertSSEWarnAuditAndEnforcement(t *testing.T, transport string, res sseWarnStreamResult, wantScanner, wantReasonSubstr string) {
	t.Helper()

	var matchedAnomaly bool
	for _, ev := range res.auditEvents {
		eventName, _ := ev["event"].(string)
		if eventName == string(audit.EventBlocked) {
			t.Fatalf("unexpected blocked audit event in warn mode: %v", ev)
		}
		if eventName == string(audit.EventAnomaly) {
			scannerName, _ := ev["scanner"].(string)
			reason, _ := ev["reason"].(string)
			if scannerName == wantScanner && strings.Contains(reason, wantReasonSubstr) {
				matchedAnomaly = true
			}
		}
	}
	if !matchedAnomaly {
		t.Fatalf("missing warn anomaly event for scanner=%q reason containing %q; audit events=%v", wantScanner, wantReasonSubstr, res.auditEvents)
	}

	metricName, labelName := "pipelock_scanner_hits_total", "scanner"
	if transport == TransportConnect {
		metricName, labelName = "pipelock_tls_response_blocked_total", "reason"
	}
	if blocks := attackCounter(t, res.metrics, metricName, labelName, wantScanner); blocks != 0 {
		t.Fatalf("warn mode recorded block metric %s{%s=%q}=%g, want 0", metricName, labelName, wantScanner, blocks)
	}

	for _, r := range res.receipts {
		if r.ActionRecord.Verdict == config.ActionBlock {
			t.Fatalf("unexpected block receipt in warn mode: %+v", r.ActionRecord)
		}
	}
}

func runSSEWarnStream(t *testing.T, transport, stream, requestType string, configure func(*config.Config)) sseWarnStreamResult {
	t.Helper()

	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	logger, err := audit.New("json", "file", auditPath, false, true)
	if err != nil {
		t.Fatalf("audit.New: %v", err)
	}
	closedLogger := false
	closeLogger := func() {
		if !closedLogger {
			closedLogger = true
			logger.Close()
		}
	}
	t.Cleanup(closeLogger)

	if transport == TransportForward {
		backend := newIPv4Server(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = io.WriteString(w, stream)
		}))
		t.Cleanup(backend.Close)
		addr, p, cleanup := setupForwardProxyWithLogger(t, logger, func(cfg *config.Config) {
			// Clear opt-in built-in wording rules so tests never pass or rely
			// on hidden configtest.Defaults() rules.
			cfg.ResponseScanning.Patterns = nil
			configure(cfg)
		})
		cleaned := false
		doCleanup := func() {
			if !cleaned {
				cleaned = true
				cleanup()
			}
		}
		t.Cleanup(doCleanup)

		rph := newReceiptProxyHelperWithMetrics(t, p.metrics)
		p.receiptEmitterPtr.Store(rph.emitter)

		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, backend.URL+"/events", nil)
		if err != nil {
			t.Fatal(err)
		}
		if requestType != "" {
			req.Header.Set("Content-Type", requestType)
		}
		resp, err := proxyClient(addr).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, readErr := io.ReadAll(resp.Body)
		_ = resp.Body.Close()

		doCleanup()
		closeLogger()
		return sseWarnStreamResult{
			status:      resp.StatusCode,
			body:        string(body),
			err:         readErr,
			auditEvents: readAuditJSONLEvents(t, auditPath),
			receipts:    rph.findReceipts(t),
			metrics:     p.metrics,
		}
	}

	cache, pool, cfg, _, _, m := testInterceptSetup(t)
	cfg.FlightRecorder.RequireReceipts = true
	cfg.ResponseScanning.Patterns = nil
	configure(cfg)
	savedInternal := cfg.Internal
	cfg.ApplyDefaults()
	cfg.Internal = savedInternal

	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)
	p, err := New(cfg, logger, sc, m)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	rph := newReceiptProxyHelperWithMetrics(t, p.metrics)
	p.receiptEmitterPtr.Store(rph.emitter)

	rt := roundTripperFunc(func(_ *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"text/event-stream"}},
			Body:       io.NopCloser(strings.NewReader(stream)),
		}, nil
	})
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://"+net.JoinHostPort(testLoopbackIP, "9999")+"/events", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Close = true
	if requestType != "" {
		req.Header.Set("Content-Type", requestType)
	}

	clientConn, proxyConn := net.Pipe()
	t.Cleanup(func() { _ = clientConn.Close() })
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)

	ic := &InterceptContext{
		Proxy:      p,
		TargetHost: testLoopbackIP,
		TargetPort: "9999",
		Config:     cfg,
		Scanner:    sc,
		CertCache:  cache,
		Logger:     logger,
		Metrics:    m,
		UpstreamRT: rt,
		ClientIP:   testClientIP,
		RequestID:  "sse-warn-completion",
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = interceptTunnel(ctx, proxyConn, ic)
	}()

	tlsConn := tls.Client(clientConn, &tls.Config{
		RootCAs:    pool,
		ServerName: testLoopbackIP,
	})
	t.Cleanup(func() { _ = tlsConn.Close() })

	if err := req.Write(tlsConn); err != nil {
		t.Fatalf("write request: %v", err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(tlsConn), req)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	body, readErr := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	cancel()
	_ = clientConn.Close()
	_ = tlsConn.Close()
	select {
	case <-done:
	case <-time.After(testwait.Deadline(5 * time.Second)):
		t.Fatal("intercept tunnel did not finish before audit read")
	}

	closeLogger()
	return sseWarnStreamResult{
		status:      resp.StatusCode,
		body:        string(body),
		err:         readErr,
		auditEvents: readAuditJSONLEvents(t, auditPath),
		receipts:    rph.findReceipts(t),
		metrics:     m,
	}
}

func readAuditJSONLEvents(t *testing.T, auditPath string) []map[string]any {
	t.Helper()
	raw, err := os.ReadFile(filepath.Clean(auditPath))
	if err != nil {
		t.Fatalf("read audit log: %v", err)
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil
	}
	var events []map[string]any
	for _, line := range bytes.Split(trimmed, []byte("\n")) {
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		var ev map[string]any
		if err := json.Unmarshal(line, &ev); err != nil {
			t.Fatalf("unmarshal audit line %q: %v", line, err)
		}
		events = append(events, ev)
	}
	return events
}
