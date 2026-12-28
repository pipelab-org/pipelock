// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/audit"
	"github.com/luckyPipewrench/pipelock/internal/blockreason"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/edition"
	"github.com/luckyPipewrench/pipelock/internal/httpstream"
	"github.com/luckyPipewrench/pipelock/internal/metrics"
	"github.com/luckyPipewrench/pipelock/internal/receipt"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
	"github.com/luckyPipewrench/pipelock/internal/session"
)

type recordingBudget struct {
	edition.BudgetChecker
	recorded []int64
}

func (b *recordingBudget) RecordBytes(n int64) error {
	b.recorded = append(b.recorded, n)
	return nil
}

type failAfterReader struct {
	data []byte
	err  error
}

func (f *failAfterReader) Read(p []byte) (int, error) {
	if len(f.data) == 0 {
		return 0, f.err
	}
	n := copy(p, f.data)
	f.data = f.data[n:]
	return n, nil
}

// handlerOutcome stands in for the variables handleForwardHTTP owns and its
// deferred outcome receipt reads after delivery returns.
type handlerOutcome struct {
	status, reason string
	bytes          int64
	sseDelivered   bool
	findingKinds   []session.HostileFindingKind
}

func newStreamDelivery(t *testing.T, body io.Reader, budgetRemaining int64) (*forwardResponseDelivery, *httptest.ResponseRecorder, *handlerOutcome, *recordingBudget, *int) {
	t.Helper()
	cfg := config.Defaults()
	cfg.Internal = nil
	p := newTestProxyWithConfig(t, cfg)
	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://api.vendor.example/file", nil)
	w := httptest.NewRecorder()
	resp := &http.Response{
		StatusCode: http.StatusPartialContent,
		Header:     http.Header{"X-Upstream": []string{"kept"}},
		Body:       io.NopCloser(body),
		Request:    r,
	}
	out := &handlerOutcome{status: "unknown", bytes: -1, reason: "incomplete"}
	budget := &recordingBudget{BudgetChecker: edition.NoopBudget}
	allowCalls := new(int)
	maxBytes := int64(1 << 20)
	if budgetRemaining >= 0 && budgetRemaining < maxBytes {
		maxBytes = budgetRemaining
	}
	return &forwardResponseDelivery{
		p: p, w: w, r: r, resp: resp, cfg: cfg, sc: scanner.MustNew(cfg),
		actx: audit.LogContext{}, start: time.Now(), budget: budget,
		agentLabel: "test", targetURL: r.URL.String(),
		emitForwardReceipt:      func(receipt.EmitOpts) {},
		emitForwardAllowReceipt: func() { *allowCalls++ },
		finishDownloadError:     func(error) string { return "download_error" },
		policyObserved:          new(atomic.Bool),
		redirectExempt:          new(atomic.Bool),
		respHost:                "api.vendor.example",
		configMaxBytes:          1 << 20,
		maxBytes:                maxBytes,
		budgetRemaining:         budgetRemaining,
		outcomeStatus:           &out.status,
		outcomeBytes:            &out.bytes,
		outcomeReason:           &out.reason,
		sseDelivered:            &out.sseDelivered,
		responseFindingKinds:    &out.findingKinds,
	}, w, out, budget, allowCalls
}

func TestForwardSSEAuditCountsWrittenEvents(t *testing.T) {
	const complete = "data: first\n\ndata: café\n\n"
	origin := newIPv4Server(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		// Flush the headers first so there is no upstream Content-Length to copy.
		if err := http.NewResponseController(w).Flush(); err != nil {
			t.Errorf("flush headers: %v", err)
			return
		}
		_, _ = io.WriteString(w, complete)
	}))
	defer origin.Close()
	logger, logs, _ := identityAuditLogger(t)
	addr, _, cleanup := setupForwardProxyWithLogger(t, logger, func(cfg *config.Config) {
		cfg.ResponseScanning.SSEStreaming.Enabled = true
		cfg.ResponseScanning.SSEStreaming.Action = config.ActionBlock
	})
	defer cleanup()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, origin.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := proxyClient(addr).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil || string(body) != complete {
		t.Fatalf("stream = %q, err = %v, want %q", body, err, complete)
	}
	checkForwardAuditDelivery(t, logs, resp.StatusCode, int64(len(body)))
}

// A session can reach lockdown while the origin is replying. Keep the
// upstream decision, but report the status and body written to the client.
func TestForwardAdaptiveRefusalDelivery(t *testing.T) {
	for _, tc := range []struct {
		name, contentType                  string
		escalate, exempt, incomplete, head bool
	}{
		{name: "event stream", contentType: "text/event-stream", escalate: true},
		{name: "incomplete scan", contentType: "text/event-stream", escalate: true, incomplete: true},
		{name: "buffered", contentType: "text/plain", escalate: true},
		{name: "exempt", contentType: "application/octet-stream", escalate: true, exempt: true},
		{name: "event stream HEAD", contentType: "text/event-stream", escalate: true, head: true},
		{name: "buffered HEAD", contentType: "text/plain", escalate: true, head: true},
		{name: "exempt HEAD", contentType: "application/octet-stream", escalate: true, exempt: true, head: true},
		{name: "upstream error", contentType: "text/event-stream"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := adaptiveConfigBlockAll()
			cfg.Enforce = ptrBool(true)
			cfg.ForwardProxy.Enabled = true
			cfg.FlightRecorder.RequireReceipts = true
			cfg.ResponseScanning.Enabled = true
			cfg.ResponseScanning.SSEStreaming.Enabled = true
			cfg.ResponseScanning.SSEStreaming.Action = config.ActionBlock
			if tc.exempt {
				cfg.ResponseScanning.ExemptDomains = []string{testLoopbackIP}
			}
			logger, logs, _ := identityAuditLogger(t)
			sc := scanner.MustNew(cfg)
			t.Cleanup(sc.Close)
			rph := newReceiptProxyHelper(t)
			p, err := New(cfg, logger, sc, metrics.New(), WithReceiptEmitter(rph.emitter))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(p.Close)
			events := strings.Repeat("data: ordinary event\n\n", 50)
			if tc.incomplete {
				events = fieldLimitSSEBody()
			}
			origin := newIPv4Server(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if tc.escalate {
					escalateRec(p.sessionMgrPtr.Load().GetOrCreate(adaptiveSessionKeyHTTPTest), 1)
				}
				w.Header().Set("Content-Type", tc.contentType)
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = io.WriteString(w, events)
			}))
			defer origin.Close()
			w := httptest.NewRecorder()
			switch {
			case tc.incomplete:
				requireOutcomeAbort(t, http.HandlerFunc(p.handleForwardHTTP), w, origin.URL)
			case tc.head:
				// A recorder keeps a HEAD body, but a real server drops it.
				front := newIPv4Server(t, http.HandlerFunc(func(fw http.ResponseWriter, r *http.Request) {
					r.RemoteAddr = net.JoinHostPort(adaptiveSessionKeyHTTPTest, "1234")
					p.handleForwardHTTP(fw, r)
				}))
				req, err := http.NewRequestWithContext(t.Context(), http.MethodHead, origin.URL, nil)
				if err != nil {
					t.Fatal(err)
				}
				resp, err := proxyClient(front.Listener.Addr().String()).Do(req)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = resp.Body.Close() }()
				front.Close() // wait for the outcome receipt
				maps.Copy(w.Header(), resp.Header)
				w.WriteHeader(resp.StatusCode)
				if _, err := io.Copy(w, resp.Body); err != nil {
					t.Fatal(err)
				}
			default:
				p.handleForwardHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, origin.URL, nil))
			}
			if tc.escalate {
				resp := w.Result()
				defer func() { _ = resp.Body.Close() }()
				if got := resp.Header.Get(blockreason.HeaderReason); resp.StatusCode != http.StatusForbidden ||
					got != string(blockreason.EscalationLevel) || (w.Body.Len() == 0) != tc.head || strings.Contains(w.Body.String(), "ordinary event") {
					t.Fatalf("status %d, reason %q, body %q, want the adaptive refusal", resp.StatusCode, got, w.Body.String())
				}
			} else if w.Code != http.StatusServiceUnavailable || w.Body.String() != events {
				t.Fatalf("upstream response changed: status %d, body %q", w.Code, w.Body.String())
			}
			want := "status=" + strconv.Itoa(w.Code) + " bytes=" + strconv.Itoa(w.Body.Len()) + " reason=complete"
			if tc.incomplete {
				want = "status=403 bytes=unknown reason=response_scan_error"
			} else {
				checkForwardAuditDelivery(t, logs, w.Code, int64(w.Body.Len()))
			}
			outcomes := 0
			for _, r := range rph.findReceipts(t) {
				if record := r.ActionRecord; record.DecisionPhase == receipt.DecisionPhaseOutcome {
					outcomes++
					if record.Pattern != want || record.Verdict != config.ActionAllow {
						t.Errorf("outcome = %q %q, want allow %q", record.Verdict, record.Pattern, want)
					}
				}
			}
			if outcomes != 1 {
				t.Errorf("got %d outcomes, want 1", outcomes)
			}
		})
	}
}

func checkForwardAuditDelivery(t *testing.T, logs *auditLogBuffer, status int, size int64) {
	t.Helper()
	var logged struct {
		Size   int64 `json:"size_bytes"`
		Status int   `json:"status_code"`
	}
	if err := json.Unmarshal([]byte(identityAuditLine(t, logs, string(audit.EventForwardHTTP))), &logged); err != nil {
		t.Fatal(err)
	}
	if logged.Size != size || logged.Status != status {
		t.Errorf("forward audit = %d/%d, writer accepted %d/%d", logged.Status, logged.Size, status, size)
	}
}

func TestForwardStreamAdaptiveRefusalDelivery(t *testing.T) {
	body := strings.Repeat("ordinary response", 10)
	for _, short := range []bool{false, true} {
		t.Run("short="+strconv.FormatBool(short), func(t *testing.T) {
			d, w, out, budget, _ := newStreamDelivery(t, strings.NewReader(body), -1)
			d.resp.StatusCode = http.StatusServiceUnavailable
			cfg := adaptiveConfigBlockAll()
			if short {
				d.w = &shortResponseWriter{ResponseWriter: w, accept: 1}
			}
			d.w = d.p.withAdaptiveRefusal(d.w, adaptiveRefusalOptions{
				config: cfg, transport: TransportForward, level: func() int { return 1 },
			})
			d.deliverStream()
			if w.Code != http.StatusForbidden || out.status != strconv.Itoa(w.Code) {
				t.Errorf("response status = %d, outcome status = %q, want 403", w.Code, out.status)
			}
			if short {
				if out.bytes != -1 || out.reason != httpstream.Cancelled {
					t.Errorf("short refusal outcome = %d %s, want cancelled with unknown size", out.bytes, out.reason)
				}
			} else if out.bytes != int64(w.Body.Len()) || out.reason != "complete" || w.Body.Len() == 0 {
				t.Errorf("outcome = %d %s, want %d complete", out.bytes, out.reason, w.Body.Len())
			}
			if len(budget.recorded) != 1 || budget.recorded[0] != int64(len(body)) {
				t.Errorf("download budget recorded %v, want [%d]", budget.recorded, len(body))
			}
		})
	}
}

func TestForwardShortRefusalKeepsStreamCancellation(t *testing.T) {
	d, w, out, _, _ := newStreamDelivery(t, strings.NewReader(""), -1)
	logger, logs, _ := identityAuditLogger(t)
	d.p = &Proxy{logger: logger}
	a := d.p.withAdaptiveRefusal(&shortResponseWriter{ResponseWriter: w, accept: 1}, adaptiveRefusalOptions{
		config: adaptiveConfigBlockAll(), transport: TransportForward, level: func() int { return 1 },
	})
	// If lockdown takes effect while the receipt refusal is being written,
	// only the adaptive writer sees the short write to the client.
	delivery := &v3DeliveryWriter{ResponseWriter: a, request: d.r, options: receipt.EmitOpts{Transport: TransportForward}}
	delivery.deny(io.ErrClosedPipe)
	// A final SSE flush can succeed after the synthetic body write failed.
	out.sseDelivered = true
	d.w = delivery
	d.recordDelivery(0, time.Second, "complete")
	if out.reason != receiptReasonSSEStreamCancelled || out.bytes != -1 || out.status != "403" {
		t.Fatalf("short refusal outcome = %q %d %q", out.status, out.bytes, out.reason)
	}
	checkForwardAuditDelivery(t, logs, http.StatusForbidden, 1)
}

func TestForwardResponseDelivery_DeliverStream(t *testing.T) {
	body := strings.Repeat("x", 100)
	tests := []struct {
		name            string
		budgetRemaining int64
		wantBody        string
		wantReason      string
	}{
		{name: "unlimited budget streams whole body", budgetRemaining: -1, wantBody: body, wantReason: "complete"},
		{name: "byte budget truncates the stream", budgetRemaining: 10, wantBody: body[:10], wantReason: "budget_truncated"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d, w, out, budget, allowCalls := newStreamDelivery(t, strings.NewReader(body), tt.budgetRemaining)
			d.deliverStream()

			if w.Code != http.StatusPartialContent {
				t.Fatalf("status = %d, want upstream %d", w.Code, http.StatusPartialContent)
			}
			if got := w.Header().Get("X-Upstream"); got != "kept" {
				t.Fatalf("upstream header = %q, want kept", got)
			}
			if got := w.Body.String(); got != tt.wantBody {
				t.Fatalf("body length = %d, want %d", len(got), len(tt.wantBody))
			}
			// The handler's deferred outcome receipt reads these after return.
			wantBytes := int64(len(tt.wantBody))
			if out.status != strconv.Itoa(http.StatusPartialContent) || out.bytes != wantBytes || out.reason != tt.wantReason {
				t.Fatalf("outcome = (%q, %d, %q), want (%q, %d, %q)", out.status, out.bytes, out.reason,
					strconv.Itoa(http.StatusPartialContent), wantBytes, tt.wantReason)
			}
			if *allowCalls != 1 {
				t.Fatalf("allow receipt emitted %d times, want 1", *allowCalls)
			}
			if len(budget.recorded) != 1 || budget.recorded[0] != wantBytes {
				t.Fatalf("budget recorded %v, want [%d]", budget.recorded, wantBytes)
			}
			if out.sseDelivered {
				t.Fatal("plain stream must not mark SSE delivery")
			}
		})
	}
}

func TestForwardResponseDelivery_DeliverStreamCopyError(t *testing.T) {
	readErr := errors.New("upstream reset")
	d, w, out, budget, allowCalls := newStreamDelivery(t, &failAfterReader{data: []byte("partial"), err: readErr}, -1)
	d.deliverStream()

	if got := w.Body.String(); got != "partial" {
		t.Fatalf("body = %q, want the bytes read before the error", got)
	}
	if out.reason != "download_error" || out.bytes != int64(len("partial")) {
		t.Fatalf("outcome = (%q, %d), want (download_error, %d)", out.reason, out.bytes, len("partial"))
	}
	if *allowCalls != 1 {
		t.Fatalf("allow receipt emitted %d times, want 1", *allowCalls)
	}
	if len(budget.recorded) != 1 || budget.recorded[0] != int64(len("partial")) {
		t.Fatalf("budget recorded %v, want the partial byte count", budget.recorded)
	}
}
