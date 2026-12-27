// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/gobwas/ws"
	gobwasutil "github.com/gobwas/ws/wsutil"

	"github.com/luckyPipewrench/pipelock/internal/ael"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/egressevidence"
	"github.com/luckyPipewrench/pipelock/internal/mcp/transport"
	"github.com/luckyPipewrench/pipelock/internal/receipt"
	"github.com/luckyPipewrench/pipelock/internal/recorder"
	"github.com/luckyPipewrench/pipelock/internal/testwait"
)

const initializedNotification = `{"jsonrpc":"2.0","method":"notifications/initialized"}`

// beforeRead runs once, when the proxy asks for its first message.
type beforeRead struct {
	io.Reader
	run func()
}

func (r *beforeRead) Read(p []byte) (int, error) {
	if r.run != nil {
		r.run()
		r.run = nil
	}
	return r.Reader.Read(p)
}

// The initialized notification is admitted with a single forward record.
// Every later refusal must close it, or the chain shows a send that never
// happened.
func TestWithheldNotificationSettlesAdmission(t *testing.T) {
	type env struct {
		h        *mcpDecisionReceiptHarness
		upstream string
		hits     *atomic.Int32
		sending  func()
	}
	// Legacy receipts keep working while the separate egress writer is gone.
	refusedEvidence := func(t *testing.T, e *env, mode egressevidence.Transport) MCPProxyOpts {
		f := newEvidenceFixture(t, mode, true, 4, e.upstream)
		f.opts.EgressEvidenceRun.Store(nil)
		f.opts.ReceiptEmitter, f.opts.V2ReceiptEmitter = e.h.v1, e.h.v2
		return f.opts
	}
	listen := func(t *testing.T, e *env, opts MCPProxyOpts) {
		base, _ := startListenerProxyWithOpts(t, e.upstream, opts)
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, base+"/", strings.NewReader(initializedNotification))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("status = %d, want a refusal", resp.StatusCode)
		}
	}
	bridge := func(ctx context.Context, e *env, message string, opts MCPProxyOpts) {
		_ = RunHTTPProxy(ctx, strings.NewReader(message+"\n"), io.Discard, io.Discard, e.upstream, nil, opts)
	}
	for _, tc := range []struct {
		name, status, reason string
		sent                 bool
		run                  func(*testing.T, *env)
	}{
		{"stdio evidence refused", "error", mcpEvidenceRefusedReason, false, func(t *testing.T, e *env) {
			opts := refusedEvidence(t, e, egressevidence.TransportMCPStdio)
			ForwardScannedInput(transport.NewStdioReader(strings.NewReader(initializedNotification+"\n")),
				failingUpstream{func() { e.hits.Add(1) }}, io.Discard, config.ActionBlock, config.ActionBlock,
				make(chan BlockedRequest, 1), nil, NewRequestTracker(), opts)
		}},
		{"bridge evidence refused", "error", mcpEvidenceRefusedReason, false, func(t *testing.T, e *env) {
			bridge(t.Context(), e, initializedNotification, refusedEvidence(t, e, egressevidence.TransportMCPHTTPUpstream))
		}},
		{"bridge contract denied", "error", mcpContractDeniedReason, false, func(t *testing.T, e *env) {
			bridge(t.Context(), e, initializedNotification, contractRefusedOpts(t, e.h, true))
		}},
		{"bridge contract failed", "error", mcpContractEvaluationFailedReason, false, func(t *testing.T, e *env) {
			bridge(t.Context(), e, initializedNotification, contractRefusedOpts(t, e.h, false))
		}},
		{"bridge header refused", "error", "tool_header_contract_unavailable", false, func(t *testing.T, e *env) {
			message := `{"jsonrpc":"2.0","method":"notifications/initialized","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-99-99"}}}`
			bridge(t.Context(), e, message, MCPProxyOpts{
				Scanner: testScannerForHTTP(t), PolicyHash: mcpTestPolicyHash,
				ReceiptEmitter: e.h.v1, V2ReceiptEmitter: e.h.v2, RequireReceipts: true,
			})
		}},
		{"bridge capacity stop", "cancelled", nativeCapacityReason, true, func(t *testing.T, e *env) {
			ctx, cancel := context.WithCancelCause(t.Context())
			defer cancel(nil)
			e.sending = func() { cancel(ael.ErrCapacity) }
			bridge(ctx, e, initializedNotification, MCPProxyOpts{
				Scanner: testScannerForHTTP(t), PolicyHash: mcpTestPolicyHash,
				ReceiptEmitter: e.h.v1, V2ReceiptEmitter: e.h.v2, RequireReceipts: true,
			})
		}},
		{"websocket evidence refused", "error", mcpEvidenceRefusedReason, false, func(t *testing.T, e *env) {
			f := newEvidenceFixture(t, egressevidence.TransportMCPWS, true, 4)
			f.opts.ReceiptEmitter, f.opts.V2ReceiptEmitter = e.h.v1, e.h.v2
			// The dial has its evidence. The writer goes away before the message.
			in := &beforeRead{Reader: strings.NewReader(initializedNotification + "\n"), run: func() { f.opts.EgressEvidenceRun.Store(nil) }}
			if err := RunWSProxy(t.Context(), in, io.Discard, io.Discard, "ws"+strings.TrimPrefix(e.upstream, "http"), f.opts); err != nil {
				t.Fatal(err)
			}
		}},
		{"websocket session ended", "cancelled", "stream_cancelled", false, func(t *testing.T, e *env) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			// Writing the forward record is the last step before the send.
			appends := 0
			e.h.rec.SetReceiptAppendGuardForTest(func(entry recorder.Entry) error {
				if entry.Type == actionReceiptEntryType {
					if appends++; appends == 2 {
						cancel()
					}
				}
				return nil
			})
			_ = RunWSProxy(ctx, strings.NewReader(initializedNotification+"\n"), io.Discard, io.Discard, "ws"+strings.TrimPrefix(e.upstream, "http"), MCPProxyOpts{
				Scanner: testScannerForHTTP(t), PolicyHash: mcpTestPolicyHash,
				ReceiptEmitter: e.h.v1, V2ReceiptEmitter: e.h.v2, RequireReceipts: true,
			})
		}},
		{"listener contract denied", "error", mcpContractDeniedReason, false, func(t *testing.T, e *env) {
			listen(t, e, contractRefusedOpts(t, e.h, true))
		}},
		{"listener session missing", "error", listenerSessionRequiredPattern, false, func(t *testing.T, e *env) {
			required := true
			listen(t, e, MCPProxyOpts{
				Scanner: testScannerForHTTP(t), PolicyHash: mcpTestPolicyHash, listenerStateTokenRequired: &required,
				ReceiptEmitter: e.h.v1, V2ReceiptEmitter: e.h.v2, RequireReceipts: true,
			})
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := &env{h: newMCPDecisionReceiptHarness(t), hits: new(atomic.Int32)}
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Upgrade") == "" {
					e.hits.Add(1)
					if e.sending != nil {
						_, _ = io.Copy(io.Discard, r.Body)
						e.sending()
						<-r.Context().Done()
					}
					return
				}
				conn, _, _, err := ws.UpgradeHTTP(r, w)
				if err != nil {
					return
				}
				defer func() { _ = conn.Close() }()
				if messages, err := gobwasutil.ReadClientMessage(conn, nil); err == nil {
					for _, m := range messages {
						if m.OpCode == ws.OpText {
							e.hits.Add(1)
						}
					}
				}
			}))
			defer srv.Close()
			e.upstream = srv.URL
			tc.run(t, e)
			if sent := e.hits.Load() != 0; sent != tc.sent {
				t.Fatalf("message sent = %t, want %t", sent, tc.sent)
			}
			var opening *receipt.ActionRecord
			var results []receipt.ActionRecord
			_ = mcpV2Receipts(t, e.h)
			for _, signed := range readActionReceipts(t, e.h.dir) {
				r := signed.ActionRecord
				switch {
				case r.Verdict == config.ActionForward && r.Layer != mcpTransportAdmissionLayer && opening == nil:
					opening = &r
				case opening != nil && r.ActionID == opening.ActionID:
					results = append(results, r)
				}
			}
			if opening == nil {
				t.Fatal("notification was never admitted")
			}
			if len(results) != 1 {
				t.Fatalf("admission has %d results, want 1", len(results))
			}
			if r := results[0]; r.Verdict != config.ActionWarn || r.DecisionPhase != "" ||
				!strings.Contains(r.Pattern, "status="+tc.status) || !strings.Contains(r.Pattern, "reason="+tc.reason) {
				t.Fatalf("result = %s %q %s, want %s and %s", r.Verdict, r.DecisionPhase, r.Pattern, tc.status, tc.reason)
			}
		})
	}
}

// v1 can record the forward before v2 finds no space for its own record. The
// notification is withheld, so v1 must say so in the space it still holds.
func TestNotificationV2RefusalSettlesAdmission(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("requires physical allocation")
	}
	h := newMCPDecisionReceiptHarness(t)
	var allocations atomic.Int32
	h.rec.SetReserveForTest(func(f *os.File, offset, length int64) error {
		if allocations.Add(1) > 1 {
			return syscall.ENOSPC
		}
		return recorder.ReserveFileSpace(f, offset, length)
	})
	opts := MCPProxyOpts{
		Scanner: testScannerForHTTP(t), PolicyHash: mcpTestPolicyHash, Transport: transportMCPHTTP,
		ReceiptEmitter: h.v1, V2ReceiptEmitter: h.v2, RequireReceipts: true,
	}
	decision := scanHTTPInputDecision([]byte(initializedNotification), io.Discard, "s", "s", opts)
	if decision.Blocked == nil {
		t.Fatal("notification forwarded without its v2 record")
	}
	if err := h.rec.Close(); err != nil && !errors.Is(err, recorder.ErrReservation) {
		t.Fatal(err)
	}
	v1 := readActionReceipts(t, h.dir)
	if len(v1) != 2 {
		t.Fatalf("v1 records = %d, want the admission and its refusal", len(v1))
	}
	if a, b := v1[0].ActionRecord, v1[1].ActionRecord; a.Verdict != config.ActionForward || b.Verdict != config.ActionWarn ||
		b.ActionID != a.ActionID || !strings.Contains(b.Pattern, "reason=admission_receipt_failed") {
		t.Fatalf("admission=%s result=%s %s", a.Verdict, b.Verdict, b.Pattern)
	}
}

// A caller that hangs up while the listener waits for its evidence ended the
// request itself. The result must say cancelled, not that evidence failed.
func TestListenerCancelledEvidenceSettlesAdmission(t *testing.T) {
	for _, tc := range []struct {
		name, method, body, verdict, phase string
	}{
		{"get", http.MethodGet, "", config.ActionWarn, ""},
		{"delete", http.MethodDelete, "", config.ActionWarn, ""},
		{"notification", http.MethodPost, initializedNotification, config.ActionWarn, ""},
		{"tool", http.MethodPost, jsonToolsCallEcho, config.ActionAllow, receipt.DecisionPhaseOutcome},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var hits atomic.Int32
			upstream := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
			defer upstream.Close()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			release := make(chan struct{})
			unblock := sync.OnceFunc(func() { close(release) })
			defer unblock()
			h := newMCPDecisionReceiptHarness(t)
			f := newGatedEvidenceFixture(t, egressevidence.TransportMCPHTTPListener, true, 4, func(d egressevidence.Decision) {
				if d.Phase == egressevidence.PhaseIntent {
					cancel()
					<-release
				}
			}, upstream.URL)
			f.opts.UpstreamHeaders = http.Header{"X-Probe": []string{mcpMarker}}
			f.opts.ReceiptEmitter, f.opts.V2ReceiptEmitter = h.v1, h.v2
			base, _ := startListenerProxyWithOpts(t, upstream.URL, f.opts)
			req, err := http.NewRequestWithContext(ctx, tc.method, base+"/", strings.NewReader(tc.body))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Accept", "application/json, text/event-stream")
			req.Header.Set("Content-Type", "application/json")
			if resp, err := http.DefaultClient.Do(req); err == nil {
				_ = resp.Body.Close()
				t.Fatalf("cancelled request answered with %d", resp.StatusCode)
			}
			testwait.For(t, 5*time.Second, func() bool {
				entries, err := recorder.ReadEntries(filepath.Join(h.dir, "evidence-proxy-0.jsonl"))
				return err == nil && len(entries) >= 4
			}, "v1 and v2 admission and result")
			unblock()
			_ = mcpV2Receipts(t, h)
			records := readActionReceipts(t, h.dir)
			if len(records) != 2 || hits.Load() != 0 {
				t.Fatalf("records=%d upstream=%d, want a withheld admission and its result", len(records), hits.Load())
			}
			opening, result := records[0].ActionRecord, records[1].ActionRecord
			if result.ActionID != opening.ActionID || result.Verdict != tc.verdict || result.DecisionPhase != tc.phase ||
				!strings.Contains(result.Pattern, "status=cancelled") || !strings.Contains(result.Pattern, "reason="+mcpEvidenceCanceledReason) {
				t.Fatalf("result = %s %q %s", result.Verdict, result.DecisionPhase, result.Pattern)
			}
		})
	}
}

// Compatibility callers have no native lease. Once a notification succeeds,
// the next one should need space for just one possible failure result.
func TestNotificationReservationEndsWithRequest(t *testing.T) {
	h := newMCPDecisionReceiptHarness(t)
	var end int64
	h.rec.SetReserveForTest(func(_ *os.File, offset, size int64) error {
		end = offset + size
		return nil
	})
	opts := MCPProxyOpts{
		Scanner: testScannerForHTTP(t), PolicyHash: mcpTestPolicyHash, Transport: transportMCPHTTP,
		ReceiptEmitter: h.v1, V2ReceiptEmitter: h.v2, RequireReceipts: true,
	}
	stream, err := opts.admitNativeRequest(io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	defer stream.ReleaseNativeAdmission()
	var first int64
	for i := range 3 {
		child, childErr := stream.ReserveNativeChild(nativeMCPRequestRecords)
		admission, err := opts.resolveNativeRequest(io.Discard, child, childErr)
		if err != nil {
			t.Fatal(err)
		}
		opts.nativeAdmission = admission
		decision := scanHTTPInputDecision([]byte(initializedNotification), io.Discard, "s", "s", opts)
		admission.ReleaseNativeAdmission()
		if decision.Blocked != nil || decision.admission.ActionID == "" || admission.NativeLease != nil {
			t.Fatal("expected a compatibility admission")
		}
		if i == 0 {
			first = end
		}
		if first < 2*recorder.MaxEntryLineBytes || end-first >= recorder.MaxEntryLineBytes {
			t.Fatalf("reserved end grew from %d to %d", first, end)
		}
	}
}

// The WebSocket bridge reports a failed send through its stream options. The
// result must still use the space held for that message, even on a full disk.
func TestNotificationResultKeepsItsOwnReservation(t *testing.T) {
	h := newMCPDecisionReceiptHarness(t)
	var full atomic.Bool
	h.rec.SetReserveForTest(func(*os.File, int64, int64) error {
		if full.Load() {
			return syscall.ENOSPC
		}
		return nil
	})
	opts := MCPProxyOpts{
		Scanner: testScannerForHTTP(t), PolicyHash: mcpTestPolicyHash, Transport: transportMCPHTTP,
		ReceiptEmitter: h.v1, V2ReceiptEmitter: h.v2, RequireReceipts: true,
	}
	stream, err := opts.admitNativeRequest(io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	defer stream.ReleaseNativeAdmission()
	opts.nativeAdmission = stream
	child, childErr := stream.ReserveNativeChild(nativeMCPRequestRecords)
	admission, err := opts.resolveNativeRequest(io.Discard, child, childErr)
	if err != nil {
		t.Fatal(err)
	}
	defer admission.ReleaseNativeAdmission()
	input := opts
	input.nativeAdmission = admission
	decision := scanHTTPInputDecision([]byte(initializedNotification), io.Discard, "s", "s", input)
	if decision.Blocked != nil {
		t.Fatal("notification was refused")
	}
	full.Store(true)
	warnTransportAdmission(io.Discard, opts, decision.admission, mcpUpstreamWriteFailed)
	if err := errors.Join(h.v1.HealthError(), h.v2.HealthError()); err != nil {
		t.Fatalf("writer health: %v", err)
	}
	if err := h.rec.Close(); err != nil {
		t.Fatal(err)
	}
	v1, v2 := readActionReceipts(t, h.dir), mcpV2Receipts(t, h)
	if len(v1) != 2 || len(v2) != 2 {
		t.Fatalf("v1=%d v2=%d records, want the admission and its result in both", len(v1), len(v2))
	}
}
