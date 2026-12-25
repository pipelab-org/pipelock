// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/audit"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/contract/proxydecision"
	"github.com/luckyPipewrench/pipelock/internal/metrics"
	"github.com/luckyPipewrench/pipelock/internal/receipt"
	"github.com/luckyPipewrench/pipelock/internal/recorder"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
	"github.com/luckyPipewrench/pipelock/internal/testwait"
)

const (
	auditEventError           = "error"
	auditEventRequestCanceled = "request_canceled"
	causeDiskFull             = "disk full"
)

// fakeLimiterClock is a settable clock for the emit-failure limiter, so a test
// crosses the summary window without sleeping.
type fakeLimiterClock struct {
	mu  sync.Mutex
	now time.Time
}

func newFakeLimiterClock() *fakeLimiterClock {
	return &fakeLimiterClock{now: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)}
}

func (c *fakeLimiterClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeLimiterClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

// readAuditEvents returns every JSON audit line in path.
func readAuditEvents(t *testing.T, path string) []map[string]any {
	t.Helper()
	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		t.Fatalf("read audit log: %v", err)
	}
	var out []map[string]any
	for _, line := range strings.Split(string(data), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var entry map[string]any
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			t.Fatalf("audit line is not JSON: %q: %v", line, err)
		}
		out = append(out, entry)
	}
	return out
}

func auditEventsNamed(t *testing.T, path, event string) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, entry := range readAuditEvents(t, path) {
		if entry["event"] == event {
			out = append(out, entry)
		}
	}
	return out
}

func auditErrorText(entry map[string]any) string {
	s, _ := entry["error"].(string)
	return s
}

func newFileAuditLogger(t *testing.T) (*audit.Logger, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	logger, err := audit.New("json", "file", path, true, true)
	if err != nil {
		t.Fatalf("audit.New: %v", err)
	}
	t.Cleanup(logger.Close)
	return logger, path
}

func latchedV2Error(cause error) error {
	return fmt.Errorf("%w: %w", errV2ReceiptEmit,
		fmt.Errorf("%w: %w", proxydecision.ErrEmitterUnhealthy, cause))
}

func TestReceiptFailureClass_EmitterUnhealthy(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		err  error
		want string
	}{
		{"latched with an unlabeled cause", fmt.Errorf("%w: %w", proxydecision.ErrEmitterUnhealthy, errors.New(causeDiskFull)), receiptFailureEmitterUnhealthy},
		{"latched, wrapped by the v2 emit error", latchedV2Error(errors.New(causeDiskFull)), receiptFailureEmitterUnhealthy},
		{"latched on a durability cause keeps the cause label", latchedV2Error(recorder.ErrDurability), "durability"},
		{"fresh v2 failure is v2_emit, not other", fmt.Errorf("%w: %w", errV2ReceiptEmit, errors.New(causeDiskFull)), "v2_emit"},
		{"unwrapped unknown error stays other", errors.New(causeDiskFull), receiptLabelOther},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := receiptFailureClass(tc.err); got != tc.want {
				t.Fatalf("receiptFailureClass = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestV2EmitFailureLog_Observe(t *testing.T) {
	t.Parallel()
	clock := newFakeLimiterClock()
	l := &receipt.FailureLog{Now: clock.Now}

	if v, n := l.Observe("other"); v != receipt.LogFailureFull || n != 0 {
		t.Fatalf("first = (%v, %d), want full line", v, n)
	}
	for i := 0; i < 3; i++ {
		if v, _ := l.Observe("other"); v != receipt.SuppressFailure {
			t.Fatalf("repeat %d = %v, want suppressed", i, v)
		}
	}
	// A different cause is its own event and is never hidden by another's.
	if v, _ := l.Observe("durability"); v != receipt.LogFailureFull {
		t.Fatalf("new cause = %v, want full line", v)
	}

	clock.Advance(receipt.FailureSummaryInterval - time.Nanosecond)
	if v, _ := l.Observe("other"); v != receipt.SuppressFailure {
		t.Fatalf("just before the window closes = %v, want suppressed", v)
	}
	clock.Advance(time.Nanosecond)
	v, n := l.Observe("other")
	if v != receipt.LogFailureSummary || n != 5 {
		t.Fatalf("window closed = (%v, %d), want summary of 5 (3 + 1 + this one)", v, n)
	}
	// The summary restarts the window.
	if v, _ := l.Observe("other"); v != receipt.SuppressFailure {
		t.Fatalf("after summary = %v, want suppressed", v)
	}

	l.Reset()
	if v, _ := l.Observe("other"); v != receipt.LogFailureFull {
		t.Fatalf("after reset = %v, want a full line", v)
	}
}

func TestV2EmitFailureLog_NilNeverSuppresses(t *testing.T) {
	t.Parallel()
	var l *receipt.FailureLog
	for i := 0; i < 3; i++ {
		if v, _ := l.Observe("other"); v != receipt.LogFailureFull {
			t.Fatalf("nil limiter call %d = %v, want full line", i, v)
		}
	}
	l.Reset()
}

func TestV2EmitFailureLog_ConcurrentCountsEveryFailure(t *testing.T) {
	t.Parallel()
	clock := newFakeLimiterClock()
	l := &receipt.FailureLog{Now: clock.Now}
	const workers, perWorker = 16, 50

	var wg sync.WaitGroup
	var mu sync.Mutex
	full := 0
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < perWorker; j++ {
				if v, _ := l.Observe("other"); v == receipt.LogFailureFull {
					mu.Lock()
					full++
					mu.Unlock()
				}
			}
		}()
	}
	wg.Wait()
	if full != 1 {
		t.Fatalf("full lines = %d, want exactly 1 under concurrency", full)
	}
	clock.Advance(receipt.FailureSummaryInterval)
	v, n := l.Observe("other")
	if v != receipt.LogFailureSummary || n != workers*perWorker {
		t.Fatalf("summary = (%v, %d), want (%v, %d): the first failure was logged, every other counted once", v, n, receipt.LogFailureSummary, workers*perWorker)
	}
}

func TestLogV2EmitFailure_LatchedEmitterLogsOnceThenSummarizes(t *testing.T) {
	t.Parallel()
	logger, path := newFileAuditLogger(t)
	clock := newFakeLimiterClock()
	limiter := &receipt.FailureLog{Now: clock.Now}
	opts := receipt.EmitOpts{Verdict: config.ActionAllow, RequestID: "req-1"}
	err := latchedV2Error(errors.New(causeDiskFull))

	for i := 0; i < 5; i++ {
		logV2EmitFailure(logger, limiter, opts, err)
	}
	lines := auditEventsNamed(t, path, auditEventError)
	if len(lines) != 1 {
		t.Fatalf("error lines after 5 latched failures = %d, want 1", len(lines))
	}
	first := auditErrorText(lines[0])
	for _, want := range []string{"verdict=allow", "failure=emitter_unhealthy", "cause=other"} {
		if !strings.Contains(first, want) {
			t.Fatalf("first line %q missing %q", first, want)
		}
	}
	if strings.Contains(first, causeDiskFull) {
		t.Fatalf("first line %q carries the raw cause; only fixed labels are logged", first)
	}

	clock.Advance(receipt.FailureSummaryInterval)
	logV2EmitFailure(logger, limiter, opts, err)
	lines = auditEventsNamed(t, path, auditEventError)
	if len(lines) != 2 {
		t.Fatalf("error lines after the window closed = %d, want 2 (first + summary)", len(lines))
	}
	summary := auditErrorText(lines[1])
	for _, want := range []string{"failure=emitter_unhealthy", "suppressed=5", "window=1m0s"} {
		if !strings.Contains(summary, want) {
			t.Fatalf("summary %q missing %q", summary, want)
		}
	}

	// A durability-latched emitter reports its own cause.
	logV2EmitFailure(logger, limiter, opts, latchedV2Error(recorder.ErrDurability))
	lines = auditEventsNamed(t, path, auditEventError)
	if len(lines) != 3 || !strings.Contains(auditErrorText(lines[2]), "cause=durability") {
		t.Fatalf("a new cause must log in full, got %d lines: %v", len(lines), lines)
	}
}

func TestLogV2EmitFailure_NonLatchedFailureAlwaysLogs(t *testing.T) {
	t.Parallel()
	logger, path := newFileAuditLogger(t)
	limiter := &receipt.FailureLog{Now: newFakeLimiterClock().Now}
	opts := receipt.EmitOpts{Verdict: config.ActionBlock, RequestID: "req-2"}
	fresh := fmt.Errorf("%w: %w", errV2ReceiptEmit, errors.New(causeDiskFull))

	for i := 0; i < 4; i++ {
		logV2EmitFailure(logger, limiter, opts, fresh)
	}
	lines := auditEventsNamed(t, path, auditEventError)
	if len(lines) != 4 {
		t.Fatalf("error lines for 4 fresh failures = %d, want 4 (never rate limited)", len(lines))
	}
	for _, line := range lines {
		text := auditErrorText(line)
		if !strings.Contains(text, "failure=v2_emit") || strings.Contains(text, "emitter_unhealthy") {
			t.Fatalf("fresh failure line = %q, want failure=v2_emit", text)
		}
	}
}

func TestLogV2EmitFailure_NilLoggerAndNilLimiter(t *testing.T) {
	t.Parallel()
	logV2EmitFailure(nil, nil, receipt.EmitOpts{}, latchedV2Error(errors.New(causeDiskFull)))

	logger, path := newFileAuditLogger(t)
	for i := 0; i < 3; i++ {
		logV2EmitFailure(logger, nil, receipt.EmitOpts{}, latchedV2Error(errors.New(causeDiskFull)))
	}
	if got := len(auditEventsNamed(t, path, auditEventError)); got != 3 {
		t.Fatalf("nil limiter error lines = %d, want 3", got)
	}
}

// TestProxy_LatchedV2EmitterErrorLogIsRateLimited drives a real emitter whose
// recorder fails: its first failure latches it, and every decision after that
// is refused with the unhealthy error. The metric keeps counting each failure;
// only the log line is limited.
func TestProxy_LatchedV2EmitterErrorLogIsRateLimited(t *testing.T) {
	logger, path := newFileAuditLogger(t)
	cfg := config.Defaults()
	cfg.Internal = nil
	sc := scanner.MustNew(cfg)
	rph := newReceiptProxyHelper(t)
	t.Cleanup(func() { _ = rph.rec.Close() })
	m := metrics.New()
	p, err := New(cfg, logger, sc, m, WithReceiptEmitter(rph.emitter))
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}
	t.Cleanup(p.Close)
	p.v2EmitterPtr.Store(proxydecision.NewEmitter(proxydecision.EmitterConfig{
		Recorder:  failingProxyV2Recorder{},
		Signer:    proxydecision.NewKeyedSigner(rph.priv),
		Principal: "local",
		Actor:     "pipelock",
	}))
	clock := newFakeLimiterClock()
	p.v2EmitFailLog.Now = clock.Now

	emit := func(id string) {
		t.Helper()
		if err := p.emitReceipt(receipt.EmitOpts{
			ActionID:  receipt.NewActionID(),
			Transport: TransportForward,
			Method:    http.MethodGet,
			Target:    "https://api.vendor.example/a",
			Verdict:   config.ActionAllow,
			RequestID: id,
		}); err != nil {
			t.Fatalf("best-effort emitReceipt = %v, want nil: v2 failure must not change the decision", err)
		}
	}
	const n = 6
	for i := 0; i < n; i++ {
		emit(fmt.Sprintf("req-%d", i))
	}

	lines := auditEventsNamed(t, path, auditEventError)
	if len(lines) != 2 {
		t.Fatalf("error lines for %d failures = %d, want 2: the failure that latched the emitter and the first refusal", n, len(lines))
	}
	if text := auditErrorText(lines[0]); !strings.Contains(text, "failure=v2_emit") {
		t.Fatalf("latching failure line = %q, want failure=v2_emit", text)
	}
	if text := auditErrorText(lines[1]); !strings.Contains(text, "failure=emitter_unhealthy") || !strings.Contains(text, "cause=other") {
		t.Fatalf("first refusal line = %q, want failure=emitter_unhealthy cause=other", text)
	}
	assertMetricsContain(t, m, fmt.Sprintf(`pipelock_receipt_emit_failures_total{reason="record"} %d`, n))

	clock.Advance(receipt.FailureSummaryInterval)
	emit("req-summary")
	lines = auditEventsNamed(t, path, auditEventError)
	if len(lines) != 3 {
		t.Fatalf("error lines after the window = %d, want 3", len(lines))
	}
	// Refusals 2..n were counted after the first, plus the one that closed the window.
	if text := auditErrorText(lines[2]); !strings.Contains(text, fmt.Sprintf("suppressed=%d", n-1)) {
		t.Fatalf("summary = %q, want suppressed=%d", text, n-1)
	}
	assertMetricsContain(t, m, fmt.Sprintf(`pipelock_receipt_emit_failures_total{reason="record"} %d`, n+1))

	// Reload swaps the emitter; its first failure must be logged in full.
	p.v2EmitFailLog.Reset()
	emit("req-after-reset")
	lines = auditEventsNamed(t, path, auditEventError)
	if len(lines) != 4 || !strings.Contains(auditErrorText(lines[3]), "failure=emitter_unhealthy") ||
		strings.Contains(auditErrorText(lines[3]), "suppressed=") {
		t.Fatalf("after reset want a full emitter_unhealthy line, got %d lines: %v", len(lines), lines)
	}
}

func TestLogRequestFailure(t *testing.T) {
	t.Parallel()
	canceledCtx := func() context.Context {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		return ctx
	}
	deadlineCtx := func() context.Context {
		ctx, cancel := context.WithDeadline(context.Background(), time.Unix(0, 0))
		t.Cleanup(cancel)
		return ctx
	}
	closedConn := fmt.Errorf("read tcp 192.0.2.1:1->192.0.2.2:2: %w", net.ErrClosed)
	closedFile := fmt.Errorf("write: %w", os.ErrClosed)

	tests := []struct {
		name      string
		ctx       context.Context
		err       error
		wantError bool
		wantCanc  bool
	}{
		{"closed network connection after the client left", canceledCtx(), closedConn, false, true},
		{"closed file after the client left", canceledCtx(), closedFile, false, true},
		{"context canceled after the client left", canceledCtx(), context.Canceled, false, true},
		{"closed connection while the client is still connected is a real error", context.Background(), closedConn, true, false},
		{"other error after the client left is carried as the cancellation reason", canceledCtx(), errors.New("upstream reset"), false, true},
		{"real error with a live request", context.Background(), errors.New("upstream reset"), true, false},
		{"deadline is a timeout, not a disconnect", deadlineCtx(), context.DeadlineExceeded, true, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			logger, path := newFileAuditLogger(t)
			logRequestFailure(tc.ctx, logger, audit.NewRequestLogContext("req-x"), tc.err)
			if got := len(auditEventsNamed(t, path, auditEventError)) == 1; got != tc.wantError {
				t.Fatalf("event:error logged = %v, want %v", got, tc.wantError)
			}
			if got := len(auditEventsNamed(t, path, auditEventRequestCanceled)) == 1; got != tc.wantCanc {
				t.Fatalf("event:request_canceled logged = %v, want %v", got, tc.wantCanc)
			}
		})
	}
	t.Run("cancellation reason keeps URL-error redaction", func(t *testing.T) {
		t.Parallel()
		logger, path := newFileAuditLogger(t)
		ue := &url.Error{Op: "Get", URL: "https://api.vendor.example/path?note=private-note", Err: context.Canceled}
		logRequestFailure(canceledCtx(), logger, audit.NewRequestLogContext("req-x"), ue)
		events := auditEventsNamed(t, path, auditEventRequestCanceled)
		if len(events) != 1 {
			t.Fatalf("request_canceled events = %d, want 1", len(events))
		}
		raw, err := os.ReadFile(filepath.Clean(path))
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(raw), "private-note") || strings.Contains(string(raw), "note=") {
			t.Fatalf("cancellation event leaked URL content: %s", raw)
		}
	})
	logRequestFailure(context.Background(), nil, audit.NewRequestLogContext("req-x"), closedConn)
	logger, path := newFileAuditLogger(t)
	logRequestFailure(context.Background(), logger, audit.NewRequestLogContext("req-x"), nil)
	if len(readAuditEvents(t, path)) != 0 {
		t.Fatal("nil error must log nothing")
	}
}

// abortingUpstream answers a request in one of two ways, then waits until the
// proxy gives up on it: "hang" never sends a response, "partial" sends headers
// and part of the body.
type abortingUpstream struct {
	modes   chan string
	started chan struct{}
}

func newAbortingUpstream() *abortingUpstream {
	return &abortingUpstream{modes: make(chan string, 4), started: make(chan struct{}, 4)}
}

func (u *abortingUpstream) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if <-u.modes == "partial" {
		w.Header().Set("Content-Length", "100000")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("partial"))
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
	}
	u.started <- struct{}{}
	<-r.Context().Done()
}

// TestUpstreamClientAbortIsCancellationNotError covers the sites that answer
// an upstream round-trip or response-read failure with their own error
// response: a client that disconnects mid-request is a cancellation, not an
// error, on the forward proxy and inside an intercepted tunnel.
func TestUpstreamClientAbortIsCancellationNotError(t *testing.T) {
	for _, mode := range []string{"hang", "partial"} {
		t.Run("forward/"+mode, func(t *testing.T) {
			up := newAbortingUpstream()
			backend := httptest.NewServer(up)
			defer backend.Close()
			logger, path := newFileAuditLogger(t)
			proxyAddr, _, cleanup := setupForwardProxyWithLogger(t, logger, nil)
			defer cleanup()
			proxyURL, err := url.Parse("http://" + proxyAddr)
			if err != nil {
				t.Fatal(err)
			}
			client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}
			t.Cleanup(client.CloseIdleConnections)

			ctx, cancel := context.WithCancel(context.Background())
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, backend.URL+"/x", nil)
			if err != nil {
				t.Fatal(err)
			}
			up.modes <- mode
			done := make(chan struct{})
			go func() {
				defer close(done)
				if resp, doErr := client.Do(req); doErr == nil {
					_ = resp.Body.Close()
				}
			}()
			<-up.started
			cancel()
			<-done

			assertAbortRecordedAsCancellation(t, path)
		})

		t.Run("intercept/"+mode, func(t *testing.T) {
			up := newAbortingUpstream()
			backend := newIPv4TLSServer(t, up)
			defer backend.Close()
			backendPool := x509.NewCertPool()
			backendPool.AddCert(backend.Certificate())
			logger, path := newFileAuditLogger(t)
			connectDone := make(chan struct{}, 1)
			wrap := func(next http.Handler) http.Handler {
				return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.Method == http.MethodConnect {
						defer close(connectDone)
					}
					next.ServeHTTP(w, r)
				})
			}
			var p *Proxy
			var rph *receiptProxyHelper
			proxyAddr, pool, cleanup := setupForwardProxyWithTLSLoggerInstance(t, logger, func(cfg *config.Config) {
				cfg.FlightRecorder.RequireReceipts = true
			}, backendPool, wrap, func(proxy *Proxy) {
				p = proxy
				rph = newReceiptProxyHelperWithMetrics(t, p.metrics)
				p.receiptEmitterPtr.Store(rph.emitter)
			})
			defer cleanup()

			conn := dialProxy(t, proxyAddr)
			target := backend.Listener.Addr().String()
			_, _ = fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
			br := bufio.NewReader(conn)
			resp, err := http.ReadResponse(br, nil)
			if err != nil {
				t.Fatalf("CONNECT response: %v", err)
			}
			_ = resp.Body.Close()
			host, _, _ := net.SplitHostPort(target)
			tlsConn := tls.Client(readerConn{Reader: br, Conn: conn}, &tls.Config{RootCAs: pool, ServerName: host})
			req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://"+target+"/x", nil)
			up.modes <- mode
			if err := req.Write(tlsConn); err != nil {
				t.Fatalf("write request: %v", err)
			}
			<-up.started
			_ = conn.Close()

			select {
			case <-connectDone:
			case <-time.After(testwait.Deadline(5 * time.Second)):
				t.Fatal("CONNECT handler did not finish")
			}
			assertAbortRecordedAsCancellation(t, path)
			families, err := p.metrics.Registry().Gather()
			if err != nil {
				t.Fatal(err)
			}
			for _, family := range families {
				if family.GetName() == "pipelock_tls_response_blocked_total" {
					for _, metric := range family.Metric {
						if metric.GetCounter().GetValue() != 0 {
							t.Fatalf("unexpected blocked response metric: %v", metric)
						}
					}
				}
			}
			var outcomes int
			for _, recorded := range rph.findReceipts(t) {
				action := recorded.ActionRecord
				if action.Transport != "intercept" {
					continue
				}
				if action.Verdict == config.ActionBlock {
					t.Fatalf("unexpected block receipt: %+v", action)
				}
				if action.DecisionPhase == receipt.DecisionPhaseOutcome {
					outcomes++
					if !strings.Contains(action.Pattern, "stream_cancelled") {
						t.Fatalf("unexpected outcome: %+v", action)
					}
				}
			}
			if outcomes != 1 {
				t.Fatalf("intercept outcome count = %d, want 1", outcomes)
			}
		})
	}
}

func assertAbortRecordedAsCancellation(t *testing.T, path string) {
	t.Helper()
	testwait.For(t, 5*time.Second, func() bool {
		return len(auditEventsNamed(t, path, auditEventRequestCanceled)) > 0
	}, "client abort recorded as request_canceled")
	if errs := auditEventsNamed(t, path, auditEventError); len(errs) != 0 {
		t.Fatalf("client abort logged %d event:error lines, first: %v", len(errs), errs[0])
	}
}

// TestNormalProxiedTrafficLogsNoErrors is the regression for the error log
// being flooded by non-errors: ordinary forward requests and an ordinary
// CONNECT close, with healthy v1 and v2 receipts being written, produce zero
// error-level audit lines.
func TestNormalProxiedTrafficLogsNoErrors(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprint(w, "clean response")
	}))
	defer backend.Close()

	logger, path := newFileAuditLogger(t)
	proxyAddr, p, cleanup := setupForwardProxyWithLogger(t, logger, nil)
	defer cleanup()
	rph := newReceiptProxyHelperWithMetrics(t, p.metrics)
	t.Cleanup(func() { _ = rph.rec.Close() })
	p.receiptEmitterPtr.Store(rph.emitter)
	p.v2EmitterPtr.Store(proxydecision.NewEmitter(proxydecision.EmitterConfig{
		Recorder:  rph.rec,
		Signer:    proxydecision.NewKeyedSigner(rph.priv),
		Principal: "local",
		Actor:     "pipelock",
	}))

	client := forwardHTTPClient(t, proxyAddr)
	for i := 0; i < 3; i++ {
		resp := doGet(t, client, backend.URL+"/ok")
		_ = resp.Body.Close()
	}

	// CONNECT passthrough tunnel, closed by the client.
	target := backend.Listener.Addr().String()
	conn := dialProxy(t, proxyAddr)
	_, _ = fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatalf("CONNECT response: %v", err)
	}
	_ = resp.Body.Close()
	_, _ = fmt.Fprintf(conn, "GET / HTTP/1.1\r\nHost: %s\r\n\r\n", target)
	inner, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatalf("tunneled response: %v", err)
	}
	_ = inner.Body.Close()
	_ = conn.Close()

	testwait.For(t, 5*time.Second, func() bool {
		return len(auditEventsNamed(t, path, "tunnel_close")) >= 1
	}, "tunnel closed")
	cleanup()

	if p.v2EmitterPtr.Load().HealthError() != nil {
		t.Fatalf("v2 emitter latched during a normal run: %v", p.v2EmitterPtr.Load().HealthError())
	}
	if errs := auditEventsNamed(t, path, auditEventError); len(errs) != 0 {
		t.Fatalf("normal proxied traffic logged %d event:error lines, first: %v", len(errs), errs[0])
	}
	if got := len(auditEventsNamed(t, path, "forward_http")); got < 3 {
		t.Fatalf("forward_http events = %d, want at least 3: the test did not drive the proxy", got)
	}
}

// TestNormalInterceptedTrafficLogsNoErrors is the same for TLS interception:
// a request inside a tunnel, then the tunnel closing by TLS close_notify, by
// the client dropping TCP, and by both.
func TestNormalInterceptedTrafficLogsNoErrors(t *testing.T) {
	backend := newIPv4TLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprint(w, "clean response")
	}))
	defer backend.Close()
	backendPool := x509.NewCertPool()
	backendPool.AddCert(backend.Certificate())

	logger, path := newFileAuditLogger(t)
	// connectDone receives once per CONNECT handler return. Hijacked tunnels
	// outlive their intercept_http record, and server shutdown does not wait
	// for them, so the log is read only after every tunnel handler returned.
	connectDone := make(chan struct{}, 8)
	trackConnect := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodConnect {
				defer func() { connectDone <- struct{}{} }()
			}
			next.ServeHTTP(w, r)
		})
	}
	proxyAddr, pool, cleanup := setupForwardProxyWithTLSLoggerWrapped(t, logger, nil, backendPool, trackConnect)
	defer cleanup()

	target := backend.Listener.Addr().String()
	host, _, _ := net.SplitHostPort(target)
	// openTunnel serves one request through a fresh intercepted tunnel.
	openTunnel := func() (*tls.Conn, net.Conn) {
		conn := dialProxy(t, proxyAddr)
		_, _ = fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
		br := bufio.NewReader(conn)
		resp, err := http.ReadResponse(br, nil)
		if err != nil {
			t.Fatalf("CONNECT response: %v", err)
		}
		_ = resp.Body.Close()
		tlsConn := tls.Client(readerConn{Reader: br, Conn: conn}, &tls.Config{RootCAs: pool, ServerName: host})
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://"+target+"/ok", nil)
		if err := req.Write(tlsConn); err != nil {
			t.Fatalf("write request: %v", err)
		}
		inner, err := http.ReadResponse(bufio.NewReader(tlsConn), req)
		if err != nil {
			t.Fatalf("intercepted response: %v", err)
		}
		_, _ = io.Copy(io.Discard, inner.Body)
		_ = inner.Body.Close()
		return tlsConn, conn
	}
	closers := []func(tlsConn *tls.Conn, conn net.Conn){
		func(tlsConn *tls.Conn, _ net.Conn) { _ = tlsConn.Close() },
		func(_ *tls.Conn, conn net.Conn) { _ = conn.Close() },
		func(tlsConn *tls.Conn, conn net.Conn) { _ = tlsConn.Close(); _ = conn.Close() },
	}
	for _, closeTunnel := range closers {
		closeTunnel(openTunnel())
	}
	for range closers {
		select {
		case <-connectDone:
		case <-time.After(testwait.Deadline(10 * time.Second)):
			t.Fatal("a closed tunnel's CONNECT handler never returned")
		}
	}
	if got := len(auditEventsNamed(t, path, "intercept_http")); got < len(closers) {
		t.Fatalf("intercept_http events = %d, want at least %d: the test did not drive the proxy", got, len(closers))
	}

	if errs := auditEventsNamed(t, path, auditEventError); len(errs) != 0 {
		t.Fatalf("normal intercepted traffic logged %d event:error lines, first: %v", len(errs), errs[0])
	}
}

// TestNormalProxiedRequestWithLatchedV2EmitterLogsBoundedErrors is the same
// request flow as the flood in the field: a latched v2 emitter under a stream
// of ordinary requests logs a bounded number of error lines, not one per
// request.
func TestNormalProxiedRequestWithLatchedV2EmitterLogsBoundedErrors(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprint(w, "clean response")
	}))
	defer backend.Close()
	logger, path := newFileAuditLogger(t)
	proxyAddr, p, cleanup := setupForwardProxyWithLogger(t, logger, nil)
	defer cleanup()
	rph := newReceiptProxyHelperWithMetrics(t, p.metrics)
	t.Cleanup(func() { _ = rph.rec.Close() })
	p.receiptEmitterPtr.Store(rph.emitter)
	p.v2EmitterPtr.Store(proxydecision.NewEmitter(proxydecision.EmitterConfig{
		Recorder:  failingProxyV2Recorder{},
		Signer:    proxydecision.NewKeyedSigner(rph.priv),
		Principal: "local",
		Actor:     "pipelock",
	}))
	p.v2EmitFailLog.Now = newFakeLimiterClock().Now

	client := forwardHTTPClient(t, proxyAddr)
	const requests = 12
	for i := 0; i < requests; i++ {
		resp := doGet(t, client, backend.URL+"/ok")
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}
	client.CloseIdleConnections()
	cleanup()

	errs := auditEventsNamed(t, path, auditEventError)
	if len(errs) == 0 || len(errs) > 2 {
		t.Fatalf("error lines for %d requests with a latched emitter = %d, want 1 or 2 (the latching failure, then one refusal)", requests, len(errs))
	}
	var refusals int
	for _, e := range errs {
		if strings.Contains(auditErrorText(e), "failure=emitter_unhealthy") {
			refusals++
		}
		if strings.Contains(auditErrorText(e), "failure=other") {
			t.Fatalf("v2 emit failure still classified as other: %q", auditErrorText(e))
		}
	}
	if refusals != 1 {
		t.Fatalf("emitter_unhealthy lines = %d, want exactly 1", refusals)
	}
}
