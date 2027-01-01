// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestAwaitProxyIgnoresUnrelatedListener(t *testing.T) {
	healthy := httptest.NewServer(http.HandlerFunc(serveFakeHealth))
	defer healthy.Close()

	cases := []struct {
		name     string
		handler  http.HandlerFunc
		wantHint string
	}{
		{
			name: "plain-ok",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte("ok"))
			},
			wantHint: "GET /health status 200",
		},
		{
			name: "unhealthy-503-json",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = w.Write([]byte(`{"status":"unhealthy","forward_proxy_enabled":true,"tls_interception_enabled":false,"kill_switch_active":false}`))
			},
			wantHint: "GET /health status 503",
		},
		{
			name: "redirect-to-healthy",
			handler: func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, healthy.URL+"/health", http.StatusFound)
			},
			wantHint: "GET /health status 302",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(tc.handler)
			defer server.Close()
			p := &proxyProc{exited: make(chan struct{})}
			err := awaitProxy(t.Context(), server.Listener.Addr().String(), p, 200*time.Millisecond)
			if err == nil || !strings.Contains(err.Error(), "proxy did not listen") || !strings.Contains(err.Error(), tc.wantHint) {
				t.Fatalf("%s: got %v, want readiness timeout containing %q", tc.name, err, tc.wantHint)
			}
		})
	}
}

func TestAwaitProxyExitBeforeListenOnOccupiedHealthPort(t *testing.T) {
	var probes atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		probes.Add(1)
		serveFakeHealth(w, r)
	}))
	defer server.Close()
	exitErr := errors.New("listen tcp: bind: address already in use")
	p := &proxyProc{exited: make(chan struct{}), exitErr: exitErr}
	close(p.exited)
	err := awaitProxy(t.Context(), server.Listener.Addr().String(), p, time.Second)
	if err == nil || !strings.Contains(err.Error(), "proxy exited before listening") || !errors.Is(err, exitErr) {
		t.Fatalf("occupied health port with exited child: got %v, want exited error (%v)", err, exitErr)
	}
	if got := probes.Load(); got != 0 {
		t.Fatalf("already-exited child probed /health %d time(s), want 0", got)
	}
}

func TestAwaitProxyExitDuringProbe(t *testing.T) {
	exitErr := errors.New("listen tcp: bind: address already in use")
	p := &proxyProc{exited: make(chan struct{})}
	var once sync.Once
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		once.Do(func() {
			p.exitErr = exitErr
			close(p.exited)
		})
		serveFakeHealth(w, r)
	}))
	defer server.Close()
	err := awaitProxy(t.Context(), server.Listener.Addr().String(), p, time.Second)
	if err == nil || !strings.Contains(err.Error(), "proxy exited before listening") || !errors.Is(err, exitErr) {
		t.Fatalf("child exited during healthy probe: got %v, want exited error (%v)", err, exitErr)
	}
}

func TestAwaitProxyLongerTimeout(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	port, err := freePort(ctx)
	if err != nil {
		t.Fatal(err)
	}
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	p := &proxyProc{exited: make(chan struct{})}
	longDone := make(chan error, 1)
	joined := make(chan struct{})
	go func() {
		defer close(joined)
		longDone <- awaitProxy(ctx, addr, p, 4*time.Second)
	}()
	t.Cleanup(func() { cancel(); <-joined })

	// Keep the listener closed until the shorter readiness budget expires.
	if err := awaitProxy(ctx, addr, p, 200*time.Millisecond); err == nil || !strings.Contains(err.Error(), "proxy did not listen") {
		t.Fatalf("short readiness wait = %v, want timeout", err)
	}
	select {
	case err := <-longDone:
		t.Fatalf("long readiness wait ended before listening: %v", err)
	default:
	}
	l, err := (&net.ListenConfig{}).Listen(ctx, "tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(serveFakeHealth), ReadHeaderTimeout: time.Second}
	defer func() { _ = srv.Close() }()
	go func() { _ = srv.Serve(l) }()
	select {
	case err := <-longDone:
		if err != nil {
			t.Fatalf("long readiness wait = %v", err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
}

func TestAwaitProxyExitBeforeListen(t *testing.T) {
	for _, exitErr := range []error{nil, errors.New("startup failed")} {
		t.Run(strconv.FormatBool(exitErr != nil), func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			port, err := freePort(ctx)
			if err != nil {
				t.Fatal(err)
			}
			p := &proxyProc{exited: make(chan struct{}), exitErr: exitErr}
			close(p.exited)
			err = awaitProxy(ctx, net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), p, time.Minute)
			if err == nil || !strings.Contains(err.Error(), "proxy exited before listening") || (exitErr != nil && !errors.Is(err, exitErr)) {
				t.Fatalf("readiness wait = %v, want immediate process exit (%v)", err, exitErr)
			}
		})
	}
}

func TestAwaitProxyCanceled(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	err := awaitProxy(ctx, "127.0.0.1:0", &proxyProc{exited: make(chan struct{})}, time.Minute)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("readiness wait = %v, want cancellation", err)
	}
}
