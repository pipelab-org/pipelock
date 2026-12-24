// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package testport

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"runtime"
	"strconv"
	"testing"
	"time"
)

func TestAddrIsUnusedDistinctAndOutsideTheEphemeralRange(t *testing.T) {
	const count = 200
	seen := make(map[int]bool, count)
	hosts := make(map[string]bool, count)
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
		ip := net.ParseIP(host).To4()
		if ip == nil || !ip.IsLoopback() {
			t.Fatalf("%s is not an IPv4 loopback address", addr)
		}
		// Literals, not minPort/maxPort: those constants are the guard under test.
		if port < 10240 || port >= 32768 {
			t.Fatalf("port %d is outside [10240, 32768)", port)
		}
		if runtime.GOOS == "linux" || runtime.GOOS == "windows" {
			if ip[0] != 127 || ip[1] < 64 || ip[1] > 127 {
				t.Fatalf("%s is outside 127.64.0.0/10", addr)
			}
		} else if host != "127.0.0.1" {
			t.Fatalf("%s is not 127.0.0.1", addr)
		}
		if seen[port] {
			t.Fatalf("port %d returned twice", port)
		}
		seen[port] = true
		hosts[host] = true
	}
	if (runtime.GOOS == "linux" || runtime.GOOS == "windows") && len(hosts) < 2 {
		t.Fatalf("loopback hosts = %d, want addresses spread across 127.64.0.0/10", len(hosts))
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

func TestListenContextCanceled(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	ln, err := ListenContext(ctx, "127.0.0.1")
	if ln != nil {
		_ = ln.Close()
		t.Fatal("opened a listener after cancellation")
	}
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("listen error = %v, want cancellation", err)
	}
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
