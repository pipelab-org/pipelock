// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

// Package testport assigns test TCP addresses outside default ephemeral port ranges.
//
// Some tests need a concrete address before anything listens on it: a server
// that binds from its config, or an upstream that must refuse connections.
// Opening "127.0.0.1:0", closing it and keeping the address looks right but
// gives the port back to the kernel, which can hand it to the next listener or
// outgoing connection in this process or any other. A server then fails to
// bind, or a "dead" upstream answers. In the worst case the proxy under test
// receives the port of its own dead upstream and calls itself until the machine
// runs out of ports, which fails unrelated tests for the next minute.
//
// Addresses from this package avoid the kernel's choices instead of retrying
// after losing to them. Ports come from below the ephemeral range, and on Linux
// and Windows the host is a random loopback address, reducing collisions
// between test processes. A process never returns the same port twice. An
// explicitly bound port or a customized ephemeral range can still collide.
//
// A listener that can stay open doesn't need this package. Bind "127.0.0.1:0"
// and read the address back.
package testport

import (
	"context"
	"crypto/rand"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strconv"
	"sync"
	"testing"
	"time"
)

// Ports are drawn from [minPort, maxPort). Linux assigns ephemeral ports from
// 32768 by default, macOS and Windows from 49152.
const (
	minPort = 10240
	maxPort = 32768

	// maxAttempts bounds the search when other services occupy fixed ports.
	maxAttempts = 100
)

// portPool hands out each port in [first, limit) once.
type portPool struct {
	mu           sync.Mutex
	first, limit int
	used         map[int]bool
}

var pool = &portPool{first: minPort, limit: maxPort, used: map[int]bool{}}

// Addr binds and releases a loopback address before returning it.
func Addr(t testing.TB) string {
	t.Helper()
	return AddrOn(t, loopbackHost())
}

// AddrOn is Addr for a specific local IP address.
func AddrOn(t testing.TB, host string) string {
	t.Helper()
	ln := ListenOn(t, host)
	defer func() { _ = ln.Close() }()
	return ln.Addr().String()
}

// Port returns a port that is free on every local IPv4 address. Use it when a
// test joins the port to an address of its own, such as 0.0.0.0 or 127.0.0.2.
// The host from Addr is random, so its port may be taken on other addresses.
// Only Linux reliably refuses a wildcard bind when one address is in use.
func Port(t testing.TB) string {
	t.Helper()
	_, port, err := net.SplitHostPort(AddrOn(t, "0.0.0.0"))
	if err != nil {
		t.Fatal(err)
	}
	return port
}

// Listen returns a listener whose port this process will not allocate again.
// Use it for a peer that a test shuts down and then expects to be gone.
func Listen(t testing.TB) net.Listener {
	t.Helper()
	return ListenOn(t, loopbackHost())
}

// ListenOn is Listen for a specific local IP address.
func ListenOn(t testing.TB, host string) net.Listener {
	t.Helper()
	ln, err := ListenContext(context.Background(), host)
	if err != nil {
		t.Fatal(err)
	}
	return ln
}

// ListenContext is ListenOn for test harnesses that have no testing.TB.
func ListenContext(ctx context.Context, host string) (net.Listener, error) {
	var lastErr error
	for range maxAttempts {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		port, ok := pool.claim()
		if !ok {
			return nil, fmt.Errorf("every port in [%d, %d) was already handed out in this process", minPort, maxPort)
		}
		ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
		if err == nil {
			return ln, nil
		}
		lastErr = err
	}
	return nil, fmt.Errorf("no free port on %s after %d attempts: %w", host, maxAttempts, lastErr)
}

// NewServer is httptest.NewServer on an address from Listen.
func NewServer(t testing.TB, handler http.Handler) *httptest.Server {
	t.Helper()
	// httptest.NewUnstartedServer would open a kernel-chosen port first.
	srv := &httptest.Server{
		Listener: Listen(t),
		Config:   &http.Server{Handler: handler, ReadHeaderTimeout: 10 * time.Second},
	}
	srv.Start()
	return srv
}

// WithAddrs calls fn with count addresses, all with different ports, and fails
// the test if fn returns an error.
func WithAddrs(t testing.TB, count int, fn func(addrs []string) error) {
	t.Helper()
	addrs := make([]string, count)
	for i := range addrs {
		addrs[i] = Addr(t)
	}
	if err := fn(addrs); err != nil {
		t.Fatal(err)
	}
}

// loopbackHost picks a random address in 127.64.0.0/10 where the whole
// 127.0.0.0/8 block is local, and 127.0.0.1 elsewhere.
func loopbackHost() string {
	if runtime.GOOS != "linux" && runtime.GOOS != "windows" {
		return "127.0.0.1"
	}
	return fmt.Sprintf("127.%d.%d.%d", 64+randomOffset(64), randomOffset(256), 1+randomOffset(254))
}

func randomOffset(limit int) int {
	n, err := rand.Int(rand.Reader, big.NewInt(int64(limit)))
	if err != nil {
		panic(err)
	}
	return int(n.Int64())
}

// claim returns a port it has not returned before, or false when none is left.
func (p *portPool) claim() (int, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	size := p.limit - p.first
	start := randomOffset(size)
	for i := range size {
		port := p.first + (start+i)%size
		if !p.used[port] {
			p.used[port] = true
			return port, true
		}
	}
	return 0, false
}
