// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

// Package testport hands tests TCP addresses that nothing else will take.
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
// and Windows the host is a random loopback address, so parallel test processes
// don't share one either. A process never returns the same port twice.
//
// A listener that can stay open doesn't need this package. Bind "127.0.0.1:0"
// and read the address back.
package testport

import (
	"context"
	"fmt"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strconv"
	"sync"
	"testing"
)

// Ports are drawn from [minPort, maxPort). Linux assigns ephemeral ports from
// 32768 by default, macOS and Windows from 49152.
const (
	minPort = 10240
	maxPort = 32768

	// maxAttempts bounds the search when other services occupy fixed ports.
	maxAttempts = 100
)

var used = struct {
	sync.Mutex
	ports map[int]bool
}{ports: map[int]bool{}}

// Addr returns a loopback address with no listener. It stays unused until the
// test binds it.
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

// Listen returns a listener whose address no other listener receives after it
// closes. Use it for a peer that a test shuts down and then expects to be gone.
func Listen(t testing.TB) net.Listener {
	t.Helper()
	return ListenOn(t, loopbackHost())
}

// ListenOn is Listen for a specific local IP address.
func ListenOn(t testing.TB, host string) net.Listener {
	t.Helper()
	var lastErr error
	for range maxAttempts {
		port := claimPort()
		ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
		if err == nil {
			return ln
		}
		lastErr = err
	}
	t.Fatalf("no free port on %s after %d attempts: %v", host, maxAttempts, lastErr)
	return nil
}

// NewServer is httptest.NewServer on an address from Listen.
func NewServer(t testing.TB, handler http.Handler) *httptest.Server {
	t.Helper()
	srv := httptest.NewUnstartedServer(handler)
	_ = srv.Listener.Close()
	srv.Listener = Listen(t)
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
	//nolint:gosec // G404: spreads test addresses; nothing depends on secrecy.
	return fmt.Sprintf("127.%d.%d.%d", 64+rand.IntN(64), rand.IntN(256), 1+rand.IntN(254))
}

func claimPort() int {
	used.Lock()
	defer used.Unlock()
	for {
		//nolint:gosec // G404: spreads test ports; nothing depends on secrecy.
		port := minPort + rand.IntN(maxPort-minPort)
		if !used.ports[port] {
			used.ports[port] = true
			return port
		}
	}
}
