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
	"strings"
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

func TestListenContextReportsEmptyPool(t *testing.T) {
	usePool(t, &portPool{first: 20000, limit: 20001, used: map[int]bool{20000: true}})
	ln, err := ListenContext(t.Context(), "127.0.0.1")
	if ln != nil {
		_ = ln.Close()
		t.Fatal("opened a listener without a port to use")
	}
	if err == nil || !strings.Contains(err.Error(), "already handed out") {
		t.Fatalf("listen error = %v, want an empty pool", err)
	}
}

func TestListenContextStopsAfterFailedBinds(t *testing.T) {
	p := &portPool{first: minPort, limit: maxPort, used: map[int]bool{}}
	usePool(t, p)
	// 192.0.2.0/24 is reserved for documentation, so no interface has it.
	ln, err := ListenContext(t.Context(), "192.0.2.1")
	if ln != nil {
		_ = ln.Close()
		t.Fatal("bound an address this host does not have")
	}
	var bindErr *net.OpError
	if !errors.As(err, &bindErr) || bindErr.Op != "listen" {
		t.Fatalf("listen error = %v, want the bind error", err)
	}
	if len(p.used) != 100 {
		t.Fatalf("tried %d ports, want 100", len(p.used))
	}
}

func TestPortIsFreeOnEveryAddress(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("other systems let a wildcard listener share a port with a specific address")
	}
	held := ListenOn(t, "127.0.0.2")
	defer func() { _ = held.Close() }()
	taken := held.Addr().(*net.TCPAddr).Port
	usePool(t, &portPool{first: taken, limit: taken + 1, used: map[int]bool{}})
	refused := &fatalRecorder{TB: t}
	done := make(chan struct{})
	go func() {
		defer close(done)
		Port(refused)
	}()
	<-done
	if !refused.failed {
		t.Fatalf("port %d counts as free while 127.0.0.2 holds it", taken)
	}

	usePool(t, &portPool{first: minPort, limit: maxPort, used: map[int]bool{taken: true}})
	port := Port(t)
	for _, host := range []string{"127.0.0.1", "127.0.0.2", "0.0.0.0"} {
		ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", net.JoinHostPort(host, port))
		if err != nil {
			t.Fatalf("port is not free on %s: %v", host, err)
		}
		_ = ln.Close()
	}
}

// fatalRecorder notes a Fatal call instead of failing the test. Fatal ends the
// calling goroutine, as it does on a real test.
type fatalRecorder struct {
	testing.TB
	failed bool
}

func (r *fatalRecorder) Fatal(...any) {
	r.failed = true
	runtime.Goexit()
}

// usePool replaces the process-wide pool until the test ends.
func usePool(t *testing.T, p *portPool) {
	t.Helper()
	previous := pool
	pool = p
	t.Cleanup(func() { pool = previous })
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

func TestWithAddrsReportsError(t *testing.T) {
	calls := 0
	recorded := &fatalRecorder{TB: t}
	done := make(chan struct{})
	go func() {
		defer close(done)
		WithAddrs(recorded, 1, func([]string) error {
			calls++
			return errors.New("callback failed")
		})
	}()
	<-done
	if !recorded.failed {
		t.Fatal("WithAddrs dropped the callback's error")
	}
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
