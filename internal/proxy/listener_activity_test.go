// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bufio"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/config"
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
	_, p, cleanup := setupForwardProxyWithInstance(t, func(cfg *config.Config) { cfg.WebSocketProxy.Enabled = true })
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
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	t.Cleanup(up.Close)
	target := up.Listener.Addr().String()
	conn := dialProxy(t, addr)
	defer func() { _ = conn.Close() }()
	_, _ = fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	_ = conn.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT status=%d", resp.StatusCode)
	}
	echo, closeEcho := wsEchoServer(t)
	t.Cleanup(closeEcho)
	ws := dialWS(t, addr, echo)
	defer func() { _ = ws.Close() }()
	testwait.For(t, 3*time.Second, func() bool {
		got := a.Snapshot()
		return got.WebSockets.Allowed == 1 && got.Tunnels.Allowed == 1
	}, "connection admissions without waiting for payloads or close")
	if got := a.Snapshot(); got.Requests != (DecisionCounts{}) || got.Tunnels.Pending != 0 || got.WebSockets.Pending != 0 {
		t.Fatalf("handshakes counted as requests: %+v", got)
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
