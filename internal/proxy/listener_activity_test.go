// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/ael"
	"github.com/luckyPipewrench/pipelock/internal/blockreason"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/receipt/v3"
	"github.com/luckyPipewrench/pipelock/internal/testport"
	"github.com/luckyPipewrench/pipelock/internal/testwait"
)

func TestListenerActivityHandlerDecisions(t *testing.T) {
	var a ListenerActivity
	if a.Snapshot() != nil {
		t.Fatal("unstarted socket claimed a quiet window")
	}
	a.Start()
	ctx := a.WithContext(t.Context())
	_, p, cleanup := setupForwardProxyWithInstance(t, func(cfg *config.Config) { cfg.FetchProxy.Monitoring.Blocklist = []string{"api.vendor.example"} })
	t.Cleanup(cleanup)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		http.Error(w, "catalogue unavailable", http.StatusForbidden)
	}))
	t.Cleanup(upstream.Close)
	h := p.Handler()
	for _, tc := range []struct {
		target string
		code   int
	}{
		{"/health", http.StatusOK},
		{"/health?identity=1", http.StatusOK},
		{"/fetch?url=https://api.vendor.example/item", http.StatusForbidden},
		{"http://api.vendor.example/item", http.StatusForbidden},
		{upstream.URL + "/item", http.StatusForbidden},
	} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequestWithContext(ctx, http.MethodGet, tc.target, nil))
		if w.Code != tc.code {
			t.Fatalf("target %q status=%d", tc.target, w.Code)
		}
	}
	got := a.Snapshot()
	if got.Requests != (DecisionCounts{Allowed: 1, Blocked: 2}) || got.LastDecision == nil || got.LastDecision.Verdict != config.ActionAllow || got.LastDecision.Transport != TransportForward {
		t.Fatalf("two local refusals and one upstream 403: %+v last=%+v", got, got.LastDecision)
	}
	before := *got.LastDecision
	got.LastDecision.Transport = "modified"
	if *a.Snapshot().LastDecision != before {
		t.Fatal("mutable snapshot")
	}
}

func TestListenerActivityFetch(t *testing.T) {
	p, up := setupTestProxy(t)
	t.Cleanup(up.Close)
	t.Cleanup(p.Close)
	var a ListenerActivity
	a.Start()
	w := httptest.NewRecorder()
	p.Handler().ServeHTTP(w, httptest.NewRequestWithContext(a.WithContext(t.Context()), http.MethodGet, "/fetch?url="+url.QueryEscape(up.URL+"/text"), nil))
	if got := a.Snapshot(); w.Code != http.StatusOK || got.Requests != (DecisionCounts{Allowed: 1}) || got.LastDecision.Transport != TransportFetch {
		t.Fatalf("fetch status=%d report=%+v", w.Code, got)
	}
}

func TestListenerActivityConnectAndWebSocket(t *testing.T) {
	_, p, cleanup := setupForwardProxyWithInstance(t, func(cfg *config.Config) {
		cfg.WebSocketProxy.Enabled = true
		addressHosts(cfg)
	})
	t.Cleanup(cleanup)
	var a ListenerActivity
	a.Start()
	h := p.Handler()
	ln := testport.ListenOn(t, "127.0.0.1")
	stop := startTestProxyServer(t, ln, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.ServeHTTP(w, r.WithContext(a.WithContext(r.Context())))
	}))
	t.Cleanup(stop)
	addr := ln.Addr().String()
	up := listenEcho(t)
	t.Cleanup(func() { _ = up.Close() })
	target := up.Addr().String()
	_, port, err := net.SplitHostPort(target)
	if err != nil {
		t.Fatal(err)
	}
	byName := net.JoinHostPort(addressHostA, port)
	var want DecisionCounts
	for _, tc := range []struct{ target, name, result string }{
		{byName, addressHostB, tunnelClosed},
		{byName, addressHostA, tunnelRelayed},
		{target, "elsewhere.example", tunnelClosed},
		{target, addressHostA, tunnelRelayed},
	} {
		gotTunnel := connectHelloAfter(t, addr, tc.target, tc.name, func() {
			pending := want
			pending.Pending++
			if got := a.Snapshot().Tunnels; got != pending {
				t.Errorf("before server name check: %+v, want %+v", got, pending)
			}
		})
		if gotTunnel != tc.result {
			t.Fatalf("CONNECT %s naming %s: %s, want %s", tc.target, tc.name, gotTunnel, tc.result)
		}
		testwait.For(t, 3*time.Second, func() bool { return a.Snapshot().Tunnels.Pending == 0 }, "CONNECT decision")
		got := a.Snapshot()
		verdict := config.ActionBlock
		if tc.result == tunnelRelayed {
			want.Allowed++
			verdict = config.ActionAllow
		} else {
			want.Blocked++
		}
		if got.Tunnels != want || got.LastDecision == nil || got.LastDecision.Transport != TransportConnect || got.LastDecision.Verdict != verdict {
			t.Fatalf("CONNECT %s naming %s: %+v last=%+v, want %+v %s", tc.target, tc.name, got.Tunnels, got.LastDecision, want, verdict)
		}
	}
	echo, closeEcho := wsEchoServer(t)
	t.Cleanup(closeEcho)
	ws := dialWS(t, addr, echo)
	defer func() { _ = ws.Close() }()
	testwait.For(t, 3*time.Second, func() bool {
		got := a.Snapshot()
		return got.WebSockets.Allowed == 1 && got.Tunnels == want
	}, "connection admissions without waiting for close")
	if got := a.Snapshot(); got.Requests != (DecisionCounts{}) || got.Tunnels.Pending != 0 || got.WebSockets.Pending != 0 {
		t.Fatalf("handshakes counted as requests: %+v", got)
	}
}

// A name reached by its address still counts an upstream outage as unknown, as
// a tunnel requested by name does. The block receipt for the unserved name
// remains.
func TestListenerActivityConnectNamedOutage(t *testing.T) {
	for _, tc := range []struct {
		name, host, sni, tunnel string
		want                    DecisionCounts
		receipts                int
	}{
		{"outage by name", addressHostA, addressHostA, "HTTP 502", DecisionCounts{Unknown: 1}, 0},
		{"outage by address", addressLoopback, addressHostA, tunnelClosed, DecisionCounts{Unknown: 1}, 1},
		{"wrong address", addressLoopback, "elsewhere.example", tunnelClosed, DecisionCounts{Blocked: 1}, 1},
		{"malformed name", addressLoopback, "api.vendor.example:443", tunnelClosed, DecisionCounts{Blocked: 1}, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var a ListenerActivity
			a.Start()
			var p *Proxy
			addr, _, cleanup := setupForwardProxyWithTLSLoggerInstance(t, nil, func(cfg *config.Config) {
				addressHosts(cfg)
				cfg.TLSInterception.PassthroughDomains = []string{addressHostA}
			}, nil, func(next http.Handler) http.Handler {
				return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					next.ServeHTTP(w, r.WithContext(a.WithContext(r.Context())))
				})
			}, func(created *Proxy) { p = created })
			stop := sync.OnceFunc(cleanup)
			defer stop()
			receipts := newReceiptProxyHelper(t)
			p.receiptEmitterPtr.Store(receipts.emitter)
			// Interception puts off the dial, so only the name's pass meets the outage.
			port := testport.Port(t)
			if got := connectHello(t, addr, net.JoinHostPort(tc.host, port), tc.sni); got != tc.tunnel {
				t.Fatalf("tunnel = %s, want %s", got, tc.tunnel)
			}
			testwait.For(t, 3*time.Second, func() bool { return a.Snapshot().Tunnels.Pending == 0 }, "CONNECT decision")
			got := a.Snapshot()
			if got.Tunnels != tc.want || (got.LastDecision != nil) != (tc.want.Blocked == 1) {
				t.Errorf("counts = %+v last = %+v, want %+v", got.Tunnels, got.LastDecision, tc.want)
			}
			stop()
			blocks := 0
			for _, r := range receipts.findReceipts(t) {
				if r.ActionRecord.Verdict == config.ActionBlock {
					blocks++
				}
			}
			if blocks != tc.receipts {
				t.Errorf("block receipts = %d, want %d", blocks, tc.receipts)
			}
		})
	}
}

func TestListenerActivityInterceptedRequests(t *testing.T) {
	_, h, _, target, ic := newTaintInterceptFixture(t, nil)
	var a ListenerActivity
	a.Start()
	outer := a.WithContext(t.Context())
	beginDecision(outer, TransportConnect).finish(config.ActionAllow)
	inner := ic.tunnelBaseContext(outer)(nil)
	for range 2 {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequestWithContext(inner, http.MethodGet, target, nil))
		if w.Code != http.StatusOK {
			t.Fatalf("intercepted reply=%d", w.Code)
		}
	}
	if got := a.Snapshot(); got.Requests != (DecisionCounts{Allowed: 2}) || got.Tunnels != (DecisionCounts{Allowed: 1}) || got.LastDecision.Transport != transportInterceptReceipt {
		t.Fatalf("inner decisions: %+v", got)
	}
}

func TestListenerActivityInterceptedEventStream(t *testing.T) {
	_, _, _, target, ic := newTaintInterceptFixture(t, nil)
	const payload = "data: catalog result\n\n"
	upstream := roundTripperFunc(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"text/event-stream"}}, Body: io.NopCloser(strings.NewReader(payload)), Request: r, ContentLength: -1}, nil
	})
	var activity ListenerActivity
	activity.Start()
	ctx := ic.tunnelBaseContext(activity.WithContext(t.Context()))(nil)
	w := httptest.NewRecorder()
	newInterceptHandler(ic, upstream).ServeHTTP(w, httptest.NewRequestWithContext(ctx, http.MethodPost, target, nil))
	got := activity.Snapshot()
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "catalog result") {
		t.Fatalf("stream not delivered, status=%d", w.Code)
	}
	if got.Requests != (DecisionCounts{Allowed: 1}) || got.LastDecision == nil || got.LastDecision.Transport != transportInterceptReceipt {
		t.Fatalf("stream decisions %+v", got)
	}
}

func TestListenerActivityAfterClose(t *testing.T) {
	var a ListenerActivity
	a.Start()
	ctx := a.WithContext(t.Context())
	inflight := beginDecision(ctx, TransportFetch)
	a.Stop()
	frozen := a.Snapshot()
	if frozen.Requests.Pending != 1 {
		t.Fatal("closing discarded a pending request")
	}
	testwait.For(t, time.Second, func() bool { return time.Now().After(frozen.Through) }, "clock advanced after close")
	inflight.finish(config.ActionAllow)
	after := a.Snapshot()
	if after.Requests != (DecisionCounts{Allowed: 1}) || !after.Through.After(frozen.Through) || after.LastDecision == nil || !after.Through.Equal(after.LastDecision.At) {
		t.Fatalf("post-close decision outside observation window: %+v", after)
	}
	// An already accepted connection can deliver another request.
	beginDecision(ctx, TransportForward).finish("")
	if got := a.Snapshot(); got.Requests != (DecisionCounts{Allowed: 1, Unknown: 1}) || got.Through.Before(after.Through) || got.Through != a.Snapshot().Through {
		t.Fatalf("invalid final window: %+v", got)
	}
}

func TestListenerActivityConcurrent(t *testing.T) {
	var a ListenerActivity
	a.Start()
	ctx := a.WithContext(t.Context())
	since := a.Snapshot().Since
	d := beginDecision(ctx, TransportForward)
	if a.Snapshot().Requests.Pending != 1 {
		t.Fatal("pending missing")
	}
	d.finish("")
	if a.Snapshot().LastDecision != nil {
		t.Fatal("incomplete request invented a decision")
	}
	var wg sync.WaitGroup
	for range 30 {
		wg.Go(func() {
			decision := beginDecision(ctx, TransportFetch)
			decision.observeRefusal(config.ActionWarn)
			decision.observeRefusal(config.ActionBlock)
			decision.finish(config.ActionAllow)
			decision.finish("")
			_ = a.Snapshot()
		})
	}
	wg.Wait()
	for _, target := range []string{"/health", "/api/v1/config/status", "/ws", "/fetch", "https://api.vendor.example/health", "api.vendor.example:443"} {
		method := http.MethodGet
		if strings.HasSuffix(target, ":443") {
			method = http.MethodConnect
		}
		recordFrontDoorBlock(httptest.NewRequestWithContext(ctx, method, target, nil))
	}
	a.Start()
	got := a.Snapshot()
	if got.Since != since || got.Requests != (DecisionCounts{Blocked: 32, Unknown: 1}) || got.WebSockets.Blocked != 1 || got.Tunnels.Blocked != 1 || got.LastDecision.Verdict != config.ActionBlock {
		t.Fatalf("lost or duplicated decisions: %+v", got)
	}
}

// Several refusals answer the client without a receipt of their own. They
// are still decisions this proxy made, on every transport.
func TestListenerActivityRefusalWithoutReceipt(t *testing.T) {
	for _, transport := range []string{TransportForward, TransportConnect, TransportWS} {
		t.Run(transport, func(t *testing.T) {
			cfg := config.Defaults()
			cfg.Internal = nil
			cfg.APIAllowlist = nil
			cfg.ForwardProxy.Enabled = true
			cfg.WebSocketProxy.Enabled = true
			p := newTestProxyWithConfig(t, cfg)
			p.editionPtr.Store(&editionSnapshot{fixedBudgetEdition{
				cfg: cfg, sc: p.scannerPtr.Load(), budget: requestIDDeniedBudget{newFixedRemainingBudget(0)},
			}})
			var a ListenerActivity
			a.Start()
			target, method := "https://api.vendor.example/item", http.MethodGet
			switch transport {
			case TransportConnect:
				target, method = "api.vendor.example:443", http.MethodConnect
			case TransportWS:
				target = "/ws?url=wss://api.vendor.example/chat"
			}
			w := httptest.NewRecorder()
			p.Handler().ServeHTTP(w, httptest.NewRequestWithContext(a.WithContext(t.Context()), method, target, nil))
			got := a.Snapshot()
			counts := map[string]DecisionCounts{TransportForward: got.Requests, TransportConnect: got.Tunnels, TransportWS: got.WebSockets}[transport]
			if w.Code != http.StatusTooManyRequests || counts != (DecisionCounts{Blocked: 1}) || got.LastDecision == nil || got.LastDecision.Transport != transport {
				t.Fatalf("budget refusal status=%d counts=%+v last=%+v", w.Code, counts, got.LastDecision)
			}
		})
	}
}

// Malformed input never reached a policy decision.
func TestListenerActivityMalformedInput(t *testing.T) {
	p := newTestProxyWithConfig(t, func() *config.Config {
		cfg := config.Defaults()
		cfg.Internal = nil
		cfg.WebSocketProxy.Enabled = true
		return cfg
	}())
	var a ListenerActivity
	a.Start()
	w := httptest.NewRecorder()
	p.Handler().ServeHTTP(w, httptest.NewRequestWithContext(a.WithContext(t.Context()), http.MethodGet, "/ws", nil))
	if got := a.Snapshot(); w.Code != http.StatusBadRequest || got.WebSockets != (DecisionCounts{Unknown: 1}) || got.LastDecision != nil {
		t.Fatalf("missing target status=%d counts=%+v", w.Code, got.WebSockets)
	}
}

// A failed upstream can close an intent with a blocked outcome. It is a
// listener refusal only if this proxy replaces the error with its own block.
func TestListenerActivityUpstreamFailure(t *testing.T) {
	for _, tc := range []struct {
		required bool
		lockdown bool
		canceled bool
	}{
		{},
		{required: true},
		{lockdown: true},
		{required: true, lockdown: true},
		{required: true, canceled: true},
		{required: true, lockdown: true, canceled: true},
	} {
		t.Run(fmt.Sprintf("required=%t/lockdown=%t/canceled=%t", tc.required, tc.lockdown, tc.canceled), func(t *testing.T) {
			p, _, rec, target, ic := newTaintInterceptFixture(t, func(cfg *config.Config) {
				cfg.FlightRecorder.RequireReceipts = tc.required
				if tc.lockdown {
					cfg.AdaptiveEnforcement = adaptiveConfigBlockAll().AdaptiveEnforcement
				}
			})
			if tc.required {
				receipts := newReceiptProxyHelper(t)
				t.Cleanup(func() { _ = receipts.rec.Close() })
				p.receiptEmitterPtr.Store(receipts.emitter)
			}
			var a ListenerActivity
			a.Start()
			ctx, cancel := context.WithCancel(ic.tunnelBaseContext(a.WithContext(t.Context()))(nil))
			defer cancel()
			down := roundTripperFunc(func(*http.Request) (*http.Response, error) {
				if tc.lockdown {
					escalateRec(rec, 1)
				}
				if tc.canceled {
					cancel()
					return nil, context.Canceled
				}
				return nil, io.ErrUnexpectedEOF
			})
			w := httptest.NewRecorder()
			newInterceptHandler(ic, down).ServeHTTP(w, httptest.NewRequestWithContext(ctx, http.MethodGet, target, nil))
			got := a.Snapshot()
			if tc.lockdown {
				if w.Code != http.StatusForbidden || w.Header().Get(blockreason.HeaderReason) != string(blockreason.EscalationLevel) {
					t.Fatalf("missing lockdown refusal: status=%d", w.Code)
				}
				if got.Requests != (DecisionCounts{Blocked: 1}) || got.LastDecision == nil ||
					got.LastDecision.Verdict != config.ActionBlock || got.LastDecision.Transport != transportInterceptReceipt {
					t.Fatalf("lockdown refusal: counts=%+v last=%+v", got.Requests, got.LastDecision)
				}
				return
			}
			want := http.StatusBadGateway
			if tc.canceled {
				want = http.StatusServiceUnavailable
			}
			if w.Code != want || got.Requests != (DecisionCounts{Unknown: 1}) || got.LastDecision != nil {
				t.Fatalf("upstream outage status=%d counts=%+v last=%+v", w.Code, got.Requests, got.LastDecision)
			}
		})
	}
}

// An upstream can send the same reason header. It cannot turn a download that
// was cut short into a refusal by this proxy.
func TestListenerActivityUpstreamReasonHeader(t *testing.T) {
	_, p, cleanup := setupForwardProxyWithInstance(t, func(cfg *config.Config) {
		cfg.ResponseScanning.ExemptDomains = []string{"127.0.0.1"}
	})
	t.Cleanup(cleanup)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set(blockreason.HeaderReason, string(blockreason.DLPMatch))
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("Content-Length", "64")
		_, _ = io.WriteString(w, "partial catalogue")
	}))
	t.Cleanup(up.Close)
	var a ListenerActivity
	a.Start()
	w := httptest.NewRecorder()
	p.Handler().ServeHTTP(w, httptest.NewRequestWithContext(a.WithContext(t.Context()), http.MethodGet, up.URL+"/item", nil))
	if got := a.Snapshot(); w.Header().Get(blockreason.HeaderReason) != "" || got.Requests != (DecisionCounts{Allowed: 1}) || got.LastDecision == nil || got.LastDecision.Verdict != config.ActionAllow {
		t.Fatalf("cut upstream response headers=%v counts=%+v last=%+v", w.Header(), got.Requests, got.LastDecision)
	}
}

// Once a response has been released, a stream that ends early was still
// allowed. Every transport reports it the same way, with and without a
// required outcome receipt.
func TestListenerActivityCutStream(t *testing.T) {
	const event = "data: catalogue entry\n\n"
	// Fill the 4096-byte rolling tail so block mode releases the first
	// event before the cut. The incomplete stream must drop the last one.
	stream := event + "data: " + strings.Repeat("x", 4096) + "\n\n"
	for _, tc := range []struct {
		name, contentType, body string
		exempt, recorderFull    bool
	}{
		{"event stream", "text/event-stream", stream, false, false},
		{"exempt download", "text/plain", "partial catalogue", true, false},
		{"recorder full", "text/plain", "partial catalogue", true, true},
	} {
		for _, transport := range []string{TransportForward, transportInterceptReceipt} {
			for _, required := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/%s/required=%t", tc.name, transport, required), func(t *testing.T) {
					configure := func(cfg *config.Config) {
						cfg.FlightRecorder.RequireReceipts = required
						if tc.exempt {
							cfg.ResponseScanning.ExemptDomains = []string{"127.0.0.1", interceptTaintHost}
						}
					}
					var cancel context.CancelCauseFunc
					end := readerFunc(func([]byte) (int, error) {
						if tc.recorderFull {
							cancel(ael.ErrCapacity)
						}
						return 0, io.ErrUnexpectedEOF
					})
					cut := roundTripperFunc(func(r *http.Request) (*http.Response, error) {
						return &http.Response{
							StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {tc.contentType}},
							Body:          io.NopCloser(io.MultiReader(strings.NewReader(tc.body), end)),
							ContentLength: -1, Request: r,
						}, nil
					})
					var a ListenerActivity
					a.Start()
					ctx := a.WithContext(t.Context())
					var p *Proxy
					var h http.Handler
					target := "http://127.0.0.1/item"
					if transport == TransportForward {
						_, forward, cleanup := setupForwardProxyWithInstance(t, configure)
						t.Cleanup(cleanup)
						p = forward
						p.client.Transport = cut
						h = p.Handler()
					} else {
						proxy, _, _, innerTarget, ic := newTaintInterceptFixture(t, configure)
						p, target = proxy, innerTarget
						h = newInterceptHandler(ic, cut)
						ctx = ic.tunnelBaseContext(ctx)(nil)
					}
					if required {
						receipts := newReceiptProxyHelper(t)
						t.Cleanup(func() { _ = receipts.rec.Close() })
						p.receiptEmitterPtr.Store(receipts.emitter)
					}
					// Interception starts from a fresh base, so cancel the inner one.
					ctx, cancel = context.WithCancelCause(ctx)
					defer cancel(nil)
					w := httptest.NewRecorder()
					h.ServeHTTP(w, httptest.NewRequestWithContext(ctx, http.MethodGet, target, nil))
					want := tc.body
					if tc.body == stream {
						want = event
					}
					if w.Code != http.StatusOK || w.Body.String() != want {
						t.Fatalf("response not released before the cut: status=%d body=%q", w.Code, w.Body.String())
					}
					got := a.Snapshot()
					if got.Requests != (DecisionCounts{Allowed: 1}) || got.LastDecision == nil || got.LastDecision.Transport != transport {
						t.Fatalf("released stream: counts=%+v last=%+v", got.Requests, got.LastDecision)
					}
				})
			}
		}
	}
}

// A warned stream reached the client, so it counts the same as it does on an
// intercepted connection.
func TestListenerActivityWarnedStream(t *testing.T) {
	configure := func(cfg *config.Config) {
		cfg.ResponseScanning.Action = config.ActionWarn
		cfg.ResponseScanning.SSEStreaming.Action = config.ActionWarn
		cfg.A2AScanning.Enabled = true
		cfg.A2AScanning.Action = config.ActionWarn
	}
	warned := roundTripperFunc(func(r *http.Request) (*http.Response, error) {
		body := "event: message\ndata: {\"result\":{\"parts\":[{\"text\":\"" + testInjectionPayload + "\"}]}}\n\n"
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"text/event-stream"}}, Body: io.NopCloser(strings.NewReader(body)), Request: r, ContentLength: -1}, nil
	})
	for _, transport := range []string{TransportForward, transportInterceptReceipt} {
		t.Run(transport, func(t *testing.T) {
			var a ListenerActivity
			a.Start()
			ctx := a.WithContext(t.Context())
			var h http.Handler
			target := "http://127.0.0.1/message:send"
			if transport == TransportForward {
				_, p, cleanup := setupForwardProxyWithInstance(t, configure)
				t.Cleanup(cleanup)
				p.client.Transport = warned
				h = p.Handler()
			} else {
				_, _, _, inner, ic := newTaintInterceptFixture(t, configure)
				target = inner + "/message:send"
				h = newInterceptHandler(ic, warned)
				ctx = ic.tunnelBaseContext(ctx)(nil)
			}
			req := httptest.NewRequestWithContext(ctx, http.MethodPost, target, nil)
			req.Header.Set("Content-Type", "application/a2a+json")
			w := httptest.NewRecorder()
			h.ServeHTTP(w, req)
			if got := a.Snapshot(); w.Code != http.StatusOK || got.Requests != (DecisionCounts{Allowed: 1}) || got.LastDecision == nil {
				t.Fatalf("warned stream: status=%d counts=%+v last=%+v", w.Code, got.Requests, got.LastDecision)
			}
		})
	}
}

// deliveryIntentFile runs a hook at the append that admits delivery. The
// opening record, the upstream intent and its outcome come first.
type deliveryIntentFile struct {
	*os.File
	writes int
	hook   func() error
}

func (f *deliveryIntentFile) Write(data []byte) (int, error) {
	f.writes++
	if f.writes == 4 {
		if err := f.hook(); err != nil {
			return 0, err
		}
	}
	return f.File.Write(data)
}

func atDeliveryIntent(hook func() error) func(string, string) (v3.StreamFile, error) {
	first := true
	return func(dir, pattern string) (v3.StreamFile, error) {
		file, err := os.CreateTemp(dir, pattern)
		if err != nil || !first {
			return file, err
		}
		first = false
		return &deliveryIntentFile{File: file, hook: hook}, nil
	}
}

// The request was allowed and sent, then this proxy withheld the response.
// The client got a refusal, so the listener reports one. A response that was
// admitted stays allowed whatever its status or the state of the connection.
func TestListenerActivityDeliveryAdmission(t *testing.T) {
	scanned := func(cfg *config.Config) { cfg.ResponseScanning.Enabled = true }
	exempt := func(cfg *config.Config) {
		scanned(cfg)
		cfg.ResponseScanning.ExemptDomains = []string{testLoopbackIP}
	}
	unscanned := func(cfg *config.Config) {
		off := false
		cfg.ResponseScanning.Enabled = false
		cfg.BrowserShield.Enabled = false
		cfg.MediaPolicy.Enabled = &off
	}
	const event = "data: catalogue entry\n\n"
	all := []string{TransportFetch, TransportForward, transportInterceptReceipt}
	proxied := all[1:]
	for _, path := range []struct {
		name       string
		transports []string
		configure  func(*config.Config)
		exercise   v3TransportExercise
	}{
		{"buffered", all, scanned, v3TransportExercise{}},
		{"empty body", proxied, scanned, v3TransportExercise{upstreamStatus: http.StatusNoContent}},
		{"event stream", proxied, scanned, v3TransportExercise{contentType: "text/event-stream", responseBody: event}},
		{"exempt download", proxied, exempt, v3TransportExercise{}},
		{"unscanned stream", proxied, unscanned, v3TransportExercise{}},
	} {
		for _, tc := range []struct {
			name       string
			fail       bool
			cancel     bool
			flushError bool
			forbidden  bool
			want       DecisionCounts
			verdict    string
		}{
			{name: "admitted", want: DecisionCounts{Allowed: 1}, verdict: config.ActionAllow},
			{name: "admitted upstream 403", forbidden: true, want: DecisionCounts{Allowed: 1}, verdict: config.ActionAllow},
			{name: "admitted then interrupted", flushError: true, want: DecisionCounts{Allowed: 1}, verdict: config.ActionAllow},
			{name: "refused", fail: true, want: DecisionCounts{Blocked: 1}, verdict: config.ActionBlock},
			{name: "refused after client left", fail: true, cancel: true, want: DecisionCounts{Blocked: 1}, verdict: config.ActionBlock},
			{name: "client left", cancel: true, want: DecisionCounts{Unknown: 1}},
		} {
			for _, transport := range path.transports {
				for _, required := range []bool{false, true} {
					t.Run(fmt.Sprintf("%s/%s/%s/required=%t", path.name, tc.name, transport, required), func(t *testing.T) {
						var a ListenerActivity
						a.Start()
						ctx, cancel := context.WithCancel(a.WithContext(t.Context()))
						defer cancel()
						var reached, attempted atomic.Bool
						p, _, _, _ := newTestV3HTTPProxy(t, transport, required, atDeliveryIntent(func() error {
							attempted.Store(true)
							if tc.cancel {
								cancel()
							}
							if tc.fail {
								return errors.New("append failed")
							}
							return nil
						}), path.configure, func(cfg *config.Config) { cfg.FlightRecorder.RequireReceipts = required })
						exercise := path.exercise
						exercise.ctx, exercise.flushError = ctx, tc.flushError
						if tc.forbidden {
							exercise.upstreamStatus = http.StatusForbidden
						}
						status, _ := exerciseV3Transport(t, p, transport, exercise, func() { reached.Store(true) })
						if !reached.Load() || !attempted.Load() {
							t.Fatalf("upstream reached=%t delivery admission attempted=%t", reached.Load(), attempted.Load())
						}
						if (tc.fail || tc.cancel) && status != http.StatusForbidden {
							t.Fatalf("withheld delivery status=%d", status)
						}
						got := a.Snapshot()
						if got.Requests != tc.want {
							t.Fatalf("status=%d counts=%+v, want %+v", status, got.Requests, tc.want)
						}
						if tc.verdict == "" {
							if got.LastDecision != nil {
								t.Fatalf("inconclusive delivery recorded %+v", got.LastDecision)
							}
						} else if got.LastDecision == nil || got.LastDecision.Verdict != tc.verdict || got.LastDecision.Transport != transport {
							t.Fatalf("last decision=%+v, want %s", got.LastDecision, tc.verdict)
						}
					})
				}
			}
		}
	}
}

// Lockdown can start while the upstream answers. The refusal that replaces an
// upstream error is this proxy's decision, with or without signed receipts.
func TestListenerActivityAdaptiveDeliveryRefusal(t *testing.T) {
	for _, transport := range []string{TransportForward, transportInterceptReceipt} {
		for _, receipts := range []bool{false, true} {
			for _, lockdown := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/receipts=%t/lockdown=%t", transport, receipts, lockdown), func(t *testing.T) {
					settings := adaptiveConfigBlockAll()
					p, _, _, _ := newTestV3HTTPProxy(t, transport, false, nil, func(cfg *config.Config) {
						cfg.SessionProfiling = settings.SessionProfiling
						cfg.AdaptiveEnforcement = settings.AdaptiveEnforcement
					})
					if !receipts {
						p.receiptEffects = proxyReceiptEffects{}
					}
					var a ListenerActivity
					a.Start()
					var headers http.Header
					exercise := v3TransportExercise{ctx: a.WithContext(t.Context()), upstreamStatus: http.StatusForbidden, headers: &headers}
					status, _ := exerciseV3Transport(t, p, transport, exercise, func() {
						if lockdown {
							escalateRec(p.sessionMgrPtr.Load().GetOrCreate(adaptiveSessionKeyHTTPTest), 1)
						}
					})
					want, verdict, reason := DecisionCounts{Allowed: 1}, config.ActionAllow, ""
					if lockdown {
						want, verdict, reason = DecisionCounts{Blocked: 1}, config.ActionBlock, string(blockreason.EscalationLevel)
					}
					if status != http.StatusForbidden || headers.Get(blockreason.HeaderReason) != reason {
						t.Fatalf("status=%d reason=%q, want %q", status, headers.Get(blockreason.HeaderReason), reason)
					}
					if got := a.Snapshot(); got.Requests != want || got.LastDecision == nil || got.LastDecision.Verdict != verdict {
						t.Fatalf("counts=%+v last=%+v, want %+v", got.Requests, got.LastDecision, want)
					}
				})
			}
		}
	}
}
