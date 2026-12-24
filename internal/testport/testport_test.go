// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package testport

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"testing"
	"time"
)

func TestAddrIsUnusedDistinctAndOutsideTheEphemeralRange(t *testing.T) {
	const count = 200
	seen := make(map[int]bool, count)
	for range count {
		addr := Addr(t)
		host, portText, err := net.SplitHostPort(addr)
		if err != nil {
			t.Fatal(err)
		}
		port, err := strconv.Atoi(portText)
		if err != nil {
			t.Fatal(err)
		}
		if !net.ParseIP(host).IsLoopback() {
			t.Fatalf("%s is not a loopback address", addr)
		}
		if port < minPort || port >= maxPort {
			t.Fatalf("port %d is outside [%d, %d)", port, minPort, maxPort)
		}
		if seen[port] {
			t.Fatalf("port %d returned twice", port)
		}
		seen[port] = true
	}

	addr := Addr(t)
	if conn, err := dial(t, addr); err == nil {
		_ = conn.Close()
		t.Fatalf("%s accepted a connection before anything bound it", addr)
	}
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", addr)
	if err != nil {
		t.Fatalf("returned address does not bind: %v", err)
	}
	_ = ln.Close()
}

func TestPortPoolStopsWhenExhausted(t *testing.T) {
	p := &portPool{first: 100, limit: 105, used: map[int]bool{}}
	seen := map[int]bool{}
	for range 5 {
		port, ok := p.claim()
		if !ok || port < 100 || port >= 105 || seen[port] {
			t.Fatalf("claim = %d, %v after %v", port, ok, seen)
		}
		seen[port] = true
	}
	if port, ok := p.claim(); ok {
		t.Fatalf("exhausted pool returned %d", port)
	}
}

func TestClosedServerRefusesConnections(t *testing.T) {
	srv := NewServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "up")
	}))
	addr := srv.Listener.Addr().String()
	conn, err := dial(t, addr)
	if err != nil {
		t.Fatalf("live server refused a connection: %v", err)
	}
	_ = conn.Close()

	srv.Close()
	if conn, err := dial(t, addr); err == nil {
		_ = conn.Close()
		t.Fatal("closed server's address still accepts connections")
	}
}

func TestWithAddrsRunsOnce(t *testing.T) {
	calls := 0
	WithAddrs(t, 3, func(addrs []string) error {
		calls++
		if len(addrs) != 3 {
			return errors.New("wrong address count")
		}
		return nil
	})
	if calls != 1 {
		t.Fatalf("fn called %d times, want 1", calls)
	}
}

func dial(t *testing.T, addr string) (net.Conn, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	return (&net.Dialer{}).DialContext(ctx, "tcp", addr)
}
