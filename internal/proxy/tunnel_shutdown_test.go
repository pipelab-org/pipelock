// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/audit"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/httpstream"
	"github.com/luckyPipewrench/pipelock/internal/metrics"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
	"github.com/luckyPipewrench/pipelock/internal/testwait"
)

// Only a launcher opts a tunnel into closing with its context. The service's
// own server context also ends at shutdown, and its tunnels must not change.
func TestAfterTunnelShutdown(t *testing.T) {
	for _, tc := range []struct {
		name    string
		mark    bool
		stopped bool
		want    bool
	}{
		{name: "launcher", mark: true, want: true},
		{name: "launcher, tunnel already finished", mark: true, stopped: true},
		{name: "service"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if tc.mark {
				ctx = WithTunnelShutdown(ctx)
			}
			if tunnelShutdownStarted(ctx) {
				t.Fatal("shutdown reported before cancellation")
			}
			closed := make(chan struct{})
			stop := afterTunnelShutdown(ctx, func() { close(closed) })
			if tc.stopped {
				stop()
			}
			cancel()
			if got := tunnelShutdownStarted(ctx); got != tc.mark {
				t.Fatalf("shutdown started = %v, want %v", got, tc.mark)
			}
			if !tc.want {
				// context.AfterFunc registered later on the same context runs
				// after cancellation too, so it orders this negative check.
				settled := make(chan struct{})
				context.AfterFunc(ctx, func() { close(settled) })
				<-settled
				select {
				case <-closed:
					t.Fatal("tunnel closed without an active launcher watch")
				default:
				}
				return
			}
			select {
			case <-closed:
			case <-time.After(testwait.Deadline(5 * time.Second)):
				t.Fatal("launcher shutdown did not close the tunnel")
			}
		})
	}
}

// Let the client read report closure before the shutdown callback closes the
// upstream. This is a valid socket scheduling order, not a completed stream.
func TestConnectLauncherShutdownRetainsCancelledOutcome(t *testing.T) {
	cfg := config.Defaults()
	cfg.Internal = nil
	cfg.SSRF.IPAllowlist = []string{"127.0.0.1/32"}
	cfg.ForwardProxy.Enabled = true
	off := false
	cfg.ForwardProxy.SNIVerification = &off
	cfg.ForwardProxy.SNIRequireTLS = &off
	cfg.FlightRecorder.RequireReceipts = true
	upstream, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = upstream.Close() })
	_, port, err := net.SplitHostPort(upstream.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	portNumber, err := strconv.Atoi(port)
	if err != nil {
		t.Fatal(err)
	}
	cfg.ForwardProxy.ConnectPorts = []int{portNumber}
	accepted := make(chan net.Conn, 1)
	go func() {
		if conn, err := upstream.Accept(); err == nil {
			accepted <- conn
		}
	}()
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)
	p, err := New(cfg, audit.NewNop(), sc, metrics.New())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	rph := newReceiptProxyHelperWithMetrics(t, p.metrics)
	p.receiptEmitterPtr.Store(rph.emitter)
	shutdown, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan struct{})
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer close(done)
		p.Handler().ServeHTTP(shutdownOrderWriter{ResponseWriter: w, t: t}, r)
	}))
	srv.Config.BaseContext = func(net.Listener) context.Context { return WithTunnelShutdown(shutdown) }
	srv.Start()
	t.Cleanup(srv.Close)
	client := dialProxy(t, strings.TrimPrefix(srv.URL, "http://"))
	t.Cleanup(func() { _ = client.Close() })
	readEgressTestConnect(t, client, upstream.Addr().String())
	var target net.Conn
	select {
	case target = <-accepted:
	case <-time.After(testwait.Deadline(5 * time.Second)):
		t.Fatal("upstream not accepted")
	}
	t.Cleanup(func() { _ = target.Close() })
	_ = target.SetReadDeadline(time.Now().Add(testwait.Deadline(5 * time.Second)))
	if _, err := io.WriteString(client, "hello"); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(target, make([]byte, 5)); err != nil {
		t.Fatal(err)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(testwait.Deadline(5 * time.Second)):
		t.Fatal("shutdown did not drain")
	}
	requireEgressConnectOutcome(t, rph.findReceipts(t), httpstream.Cancelled)
}

type shutdownOrderWriter struct {
	http.ResponseWriter
	t *testing.T
}

func (w shutdownOrderWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	conn, rw, err := http.NewResponseController(w.ResponseWriter).Hijack()
	if err != nil {
		return nil, nil, err
	}
	return &shutdownOrderConn{Conn: conn, again: make(chan struct{}), t: w.t}, rw, nil
}

type shutdownOrderConn struct {
	net.Conn
	closes atomic.Int32
	again  chan struct{}
	t      *testing.T
}

func (c *shutdownOrderConn) Close() error {
	err := c.Conn.Close()
	switch c.closes.Add(1) {
	case 1:
		select {
		case <-c.again:
		case <-time.After(testwait.Deadline(5 * time.Second)):
			c.t.Error("relay did not observe client close")
		}
	case 2:
		close(c.again)
	}
	return err
}
