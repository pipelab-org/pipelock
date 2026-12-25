// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/testport"

	"github.com/luckyPipewrench/pipelock/internal/audit"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/edition"
	"github.com/luckyPipewrench/pipelock/internal/envelope"
	"github.com/luckyPipewrench/pipelock/internal/metrics"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
	"github.com/luckyPipewrench/pipelock/internal/testwait"
)

func TestEgressProxyChildRetainsEntitlement(t *testing.T) {
	revoked := make(chan struct{})
	p := &Proxy{}
	WithChildForwardIdentity(edition.AgentIdentity{Name: "fixture", Profile: "fixture", Auth: envelope.ActorAuthBound},
		&edition.ResolvedAgent{Budget: edition.NoopBudget, LicenseRevoked: revoked})(p)
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://origin.vendor.example/", nil)
	req.Header.Set(edition.AgentHeader, "other")
	resolved, id := p.resolveAgentFromRequest(req)
	if id.Profile != "fixture" || id.Auth != envelope.ActorAuthBound {
		t.Fatal("child helper changed the launcher-bound identity")
	}
	close(revoked)
	ctx, cancel := agentLicenseContext(t.Context(), resolved)
	defer cancel()
	if !errors.Is(context.Cause(ctx), errAgentLicenseRevoked) {
		t.Fatal("child helper lost the launcher's entitlement revocation signal")
	}
}

type changingParentResolver struct{ calls atomic.Int32 }

func (r *changingParentResolver) LookupHost(_ context.Context, _ string) ([]string, error) {
	if r.calls.Add(1) == 1 {
		return []string{"127.0.0.1"}, nil
	}
	return []string{"169.254.169.254"}, nil
}

func TestEgressProxyRechecksParentDNS(t *testing.T) {
	cfg := config.Defaults()
	cfg.EgressProxy.URL = "http://parent.vendor.example:8080"
	resolver := &changingParentResolver{}
	sc, err := scanner.NewWithOptions(cfg, scanner.Options{UpstreamResolver: resolver})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(sc.Close)
	p := &Proxy{egressProxy: egressProxyRoute{addr: "parent.vendor.example:8080"}}
	p.cfgPtr.Store(cfg)
	p.scannerPtr.Store(sc)
	// Resolve without dialing so even a failing metadata guard cannot send
	// traffic to the substituted address.
	addrs, err := p.egressProxyAddresses(t.Context())
	if err != nil || len(addrs) != 1 || addrs[0] != "127.0.0.1:8080" {
		t.Fatalf("first lookup = %v, %v", addrs, err)
	}
	if _, err := p.egressProxyAddresses(t.Context()); err == nil || !strings.Contains(err.Error(), "prohibited address") {
		t.Fatalf("second lookup = %v, want a prohibited-address refusal", err)
	}
}

func TestEgressProxyRefusesLiteralFloorParentAtStartup(t *testing.T) {
	t.Parallel()
	for _, host := range []string{"169.254.169.254", "0.0.0.0", "[fe80::1]", "[::ffff:169.254.169.254]"} {
		cfg := config.Defaults()
		cfg.Internal = nil
		cfg.EgressProxy.URL = "http://" + host + ":3128"
		sc, err := scanner.New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		p, err := New(cfg, audit.NewNop(), sc, metrics.New())
		sc.Close()
		if err == nil {
			p.Close()
			t.Fatalf("parent %s accepted at startup", host)
		}
		if !strings.Contains(err.Error(), "metadata") {
			t.Fatalf("parent %s: unexpected error %v", host, err)
		}
	}
	// Private and loopback parents remain valid, as are hostnames (checked per dial).
	for _, host := range []string{"10.0.0.5", "127.0.0.1", "parent.vendor.example"} {
		if err := refuseLiteralEgressProxyTarget(net.JoinHostPort(host, "3128")); err != nil {
			t.Fatalf("parent %s refused: %v", host, err)
		}
	}
}

func TestEgressProxyParentAddressGuards(t *testing.T) {
	const parentHost = "parent.vendor.example"
	for _, kind := range []string{"metadata", "metrics", "listener"} {
		t.Run(kind, func(t *testing.T) {
			ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = ln.Close() })
			host, port, err := net.SplitHostPort(ln.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			want := "Pipelock " + kind + " listener"
			switch kind {
			case "metadata":
				host = "169.254.169.254"
				want = "prohibited address"
			case "listener":
				want = "Pipelock listener"
			}
			_, p, closeProxy := setupForwardProxyWithInstance(t, func(cfg *config.Config) {
				cfg.EgressProxy.URL = "http://" + net.JoinHostPort(parentHost, port)
				cfg.DNS.HostOverrides = map[string][]string{parentHost: {host}}
				if kind == "metrics" {
					cfg.MetricsListen = ln.Addr().String()
				}
			})
			t.Cleanup(closeProxy)
			if kind == "listener" {
				ln = p.RegisterEgressProxyListener(ln)
			}
			// No socket is opened even if an address validation step regresses.
			_, err = p.egressProxyAddresses(t.Context())
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("parent address verdict = %v, want %q", err, want)
			}
		})
	}
}

func TestEgressProxyCONNECT(t *testing.T) {
	const originHost = "origin.vendor.example"
	const response = "tunneled"
	var originRequests atomic.Int32
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		originRequests.Add(1)
		_, _ = io.WriteString(w, "direct")
	}))
	t.Cleanup(origin.Close)
	originAddr := origin.Listener.Addr().String()
	host, port, err := net.SplitHostPort(originAddr)
	if err != nil {
		t.Fatal(err)
	}
	parent := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect || r.RequestURI != originAddr || r.Host != originAddr || len(r.Header) != 0 {
			t.Errorf("parent got %s %s with host %s and %d headers", r.Method, r.RequestURI, r.Host, len(r.Header))
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		conn, rw, hijackErr := http.NewResponseController(w).Hijack()
		if hijackErr != nil {
			t.Errorf("parent hijack: %v", hijackErr)
			return
		}
		defer func() { _ = conn.Close() }()
		_, _ = rw.WriteString("HTTP/1.1 200 Connection established\r\n\r\n" + response)
		_ = rw.Flush()
	}))
	t.Cleanup(parent.Close)
	_, p, closeProxy := setupForwardProxyWithInstance(t, func(cfg *config.Config) {
		cfg.EgressProxy.URL = parent.URL
		cfg.DNS.HostOverrides = map[string][]string{originHost: {host}}
	})
	t.Cleanup(closeProxy)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	conn, err := p.SafeDialer()(ctx, "tcp", net.JoinHostPort(originHost, port))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if err := conn.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(response))
	if _, err := io.ReadFull(conn, got); err != nil || string(got) != response || originRequests.Load() != 0 {
		t.Fatalf("parent tunnel delivered %q, err %v, direct origin requests %d", got, err, originRequests.Load())
	}
}

func TestEgressProxyParentRefusals(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
	}{
		{"unreachable", 0},
		{"redirect", http.StatusFound},
		{"forbidden", http.StatusForbidden},
		{"proxy auth required", http.StatusProxyAuthRequired},
	} {
		t.Run(tc.name, func(t *testing.T) {
			parent := testport.NewServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Proxy-Authenticate", "test-only-challenge")
				w.WriteHeader(tc.status)
			}))
			t.Cleanup(parent.Close)
			if tc.status == 0 {
				parent.Close()
			}
			origin, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = origin.Close() })
			_, p, closeProxy := setupForwardProxyWithInstance(t, func(cfg *config.Config) {
				cfg.EgressProxy.URL = parent.URL
			})
			t.Cleanup(closeProxy)
			conn, err := p.SafeDialer()(t.Context(), "tcp", origin.Addr().String())
			if conn != nil {
				_ = conn.Close()
				t.Fatal("a refused parent connection fell through to a tunnel")
			}
			if err == nil || !strings.Contains(err.Error(), "egress proxy") || strings.Contains(err.Error(), "test-only-challenge") {
				t.Fatalf("unexpected parent refusal: %v", err)
			}
			// A fallback would leave a connection queued at the origin, even
			// if the caller discarded it before returning the parent failure.
			if err := origin.(*net.TCPListener).SetDeadline(time.Now().Add(50 * time.Millisecond)); err != nil {
				t.Fatal(err)
			}
			if direct, err := origin.Accept(); err == nil {
				_ = direct.Close()
				t.Fatal("parent failure contacted the direct origin")
			} else if !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatal(err)
			}
		})
	}
}

func TestEgressProxyHandshakeBounds(t *testing.T) {
	for _, tc := range []struct {
		name  string
		reply string
		want  string
	}{
		{name: "malformed", reply: "invalid HTTP reply\r\n\r\n", want: "incomplete or malformed"},
		{name: "oversize", reply: "HTTP/1.1 200 OK\r\nX-Test: " + strings.Repeat("x", 16*1024) + "\r\n\r\n", want: "headers exceed"},
		{name: "unsupported version", reply: "HTTP/2.0 200 OK\r\n\r\n", want: "CONNECT refused"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			conn, peer := net.Pipe()
			defer func() { _ = conn.Close() }()
			done := make(chan struct{})
			defer func() { _ = peer.Close(); <-done }()
			go func() {
				defer close(done)
				defer func() { _ = peer.Close() }()
				if _, err := http.ReadRequest(bufio.NewReader(peer)); err == nil {
					_, _ = io.WriteString(peer, tc.reply)
				}
			}()
			tunnel, _, err := openEgressProxyTunnel(ctx, conn, "192.0.2.1:443")
			if tunnel != nil || err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("handshake got %v, want refusal containing %q", err, tc.want)
			}
		})
	}
}

func TestEgressProxyHandshakeCancellation(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	conn, peer := net.Pipe()
	defer func() { _ = conn.Close() }()
	defer func() { _ = peer.Close() }()
	reply := make(chan error, 1)
	go func() {
		_, _, err := openEgressProxyTunnel(ctx, conn, "192.0.2.1:443")
		reply <- err
	}()
	if err := peer.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := http.ReadRequest(bufio.NewReader(peer)); err != nil {
		t.Fatal(err)
	}
	cancel()
	select {
	case err := <-reply:
		if err == nil {
			t.Fatal("handshake succeeded after cancellation")
		}
	case <-time.After(testwait.Deadline(time.Second)):
		t.Fatal("handshake did not stop after context cancellation")
	}
}

func TestEgressProxyOriginRefusalsPrecedeParent(t *testing.T) {
	var calls atomic.Int32
	parent := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusBadGateway)
	}))
	t.Cleanup(parent.Close)
	const allowedHost = "origin.vendor.example"
	const deniedHost = "denied.vendor.example"
	const blockedHost = "blocked.vendor.example"
	proxyAddr, p, closeProxy := setupForwardProxyWithInstance(t, func(cfg *config.Config) {
		cfg.EgressProxy.URL = parent.URL
		cfg.Mode = config.ModeStrict
		cfg.APIAllowlist = []string{allowedHost, blockedHost, "169.254.169.254"}
		cfg.FetchProxy.Monitoring.Blocklist = []string{blockedHost}
		cfg.DNS.HostOverrides = map[string][]string{allowedHost: {"192.0.2.1"}, deniedHost: {"192.0.2.2"}, blockedHost: {"192.0.2.3"}}
		cfg.DLP.Patterns = []config.DLPPattern{{Name: "fixture", Regex: "fixture-sensitive-value"}}
	})
	t.Cleanup(closeProxy)
	proxyURL, err := url.Parse("http://" + proxyAddr)
	if err != nil {
		t.Fatal(err)
	}
	tr := &http.Transport{Proxy: http.ProxyURL(proxyURL)}
	t.Cleanup(tr.CloseIdleConnections)
	cl := &http.Client{Transport: tr, Timeout: 3 * time.Second}
	for _, tc := range []struct{ name, target string }{
		{"allowlist", "http://" + deniedHost + "/"},
		{"blocklist", "http://" + blockedHost + "/"},
		{"URL DLP", "http://" + allowedHost + "/fixture-sensitive-value"},
		{"metadata", "http://169.254.169.254/"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, tc.target, nil)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := cl.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusForbidden || calls.Load() != 0 {
				t.Fatalf("origin refusal status = %d, parent requests = %d", resp.StatusCode, calls.Load())
			}
		})
	}
	// Check dial-time origin validation independently of URL admission.
	if conn, err := p.SafeDialer()(t.Context(), "tcp", "169.254.169.254:443"); err == nil {
		_ = conn.Close()
		t.Fatal("dial-time metadata floor did not refuse the destination")
	}
	if calls.Load() != 0 {
		t.Fatal("dial-time origin refusal reached the parent")
	}
}

func TestEgressProxyForwardTransports(t *testing.T) {
	const host = "origin.vendor.example"
	for _, surface := range []string{"fetch", "forward", "connect", "reverse submit", "websocket"} {
		t.Run(surface, func(t *testing.T) {
			origin := httptest.NewServer(http.NotFoundHandler())
			t.Cleanup(origin.Close)
			ip, _, err := net.SplitHostPort(origin.Listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			contacted := make(chan struct{}, 1)
			parent := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodConnect || !strings.HasPrefix(r.RequestURI, ip+":") {
					t.Errorf("parent received %s %s", r.Method, r.RequestURI)
				}
				select {
				case contacted <- struct{}{}:
				default:
				}
				w.WriteHeader(http.StatusProxyAuthRequired)
			}))
			t.Cleanup(parent.Close)
			cfgMod := func(cfg *config.Config) {
				cfg.EgressProxy.URL = parent.URL
				cfg.DNS.HostOverrides = map[string][]string{host: {ip}}
				cfg.WebSocketProxy.Enabled = true
			}
			_, p, closeProxy := setupForwardProxyWithInstance(t, cfgMod)
			t.Cleanup(closeProxy)
			var req *http.Request
			w := httptest.NewRecorder()
			switch surface {
			case "fetch":
				req = httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/fetch?url="+url.QueryEscape("http://"+host+"/"), nil)
				p.Handler().ServeHTTP(w, req)
			case "forward":
				req = httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+host+"/", nil)
				p.Handler().ServeHTTP(w, req)
			case "connect":
				req = httptest.NewRequestWithContext(t.Context(), http.MethodConnect, host+":443", nil)
				p.Handler().ServeHTTP(w, req)
			case "reverse submit":
				cfg, upstream := submitProfileTestConfig("http://" + host)
				cfgMod(cfg)
				rp := submitProfileReverseProxyWithDialer(t, cfg, upstream, p.SafeDialer())
				req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, rp.URL+"/v1/batch", strings.NewReader(`{"clean":true}`))
				if err != nil {
					t.Fatal(err)
				}
				req.Header.Set("Content-Type", "application/json")
				resp, err := (&http.Client{Timeout: 3 * time.Second}).Do(req)
				if err != nil {
					t.Fatal(err)
				}
				_ = resp.Body.Close()
				w.Code = resp.StatusCode
			case "websocket":
				srv := httptest.NewServer(p.Handler())
				t.Cleanup(srv.Close)
				reqURL := srv.URL + "/ws?url=" + url.QueryEscape("ws://"+host+"/")
				req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, reqURL, nil)
				if err != nil {
					t.Fatal(err)
				}
				for key, value := range map[string]string{
					"Connection": "Upgrade", "Upgrade": "websocket", "Sec-WebSocket-Version": "13",
					"Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ==",
				} {
					req.Header.Set(key, value)
				}
				resp, err := (&http.Client{Timeout: 3 * time.Second}).Do(req)
				if err != nil {
					t.Fatal(err)
				}
				_ = resp.Body.Close()
				w.Code = resp.StatusCode
			}
			select {
			case <-contacted:
			case <-time.After(testwait.Deadline(2 * time.Second)):
				t.Fatalf("parent was not contacted, status=%d, body=%s", w.Code, w.Body)
			}
			want := http.StatusBadGateway
			if surface == "websocket" {
				want = http.StatusSwitchingProtocols
			}
			if w.Code != want {
				t.Fatalf("status=%d, want %d, body=%s", w.Code, want, w.Body)
			}
		})
	}
}

func TestEgressProxyRetriesOnReachedParent(t *testing.T) {
	// The parent name resolves to a dead address first and a live one second.
	// The first origin spends two attempts (dead TCP, live 502); the last
	// attempt must go to the live parent for the second origin.
	if runtime.GOOS != "linux" {
		t.Skip("needs 127.0.0.2 routed to loopback")
	}
	const parentHost = "parent.vendor.example"
	const originHost = "origin.vendor.example"
	var connects []string
	var mu sync.Mutex
	parent := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		connects = append(connects, r.RequestURI)
		first := len(connects) == 1
		mu.Unlock()
		if first {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(parent.Close)
	_, port, err := net.SplitHostPort(parent.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	_, p, closeProxy := setupForwardProxyWithInstance(t, func(cfg *config.Config) {
		cfg.EgressProxy.URL = "http://" + net.JoinHostPort(parentHost, port)
		cfg.DNS.HostOverrides = map[string][]string{
			parentHost: {"127.0.0.2", "127.0.0.1"},
			originHost: {"192.0.2.1", "192.0.2.2"},
		}
	})
	t.Cleanup(closeProxy)
	ctx, cancel := context.WithTimeout(t.Context(), testwait.Deadline(2*time.Second))
	defer cancel()
	conn, err := p.SafeDialer()(ctx, "tcp", originHost+":443")
	if conn != nil {
		_ = conn.Close()
	}
	mu.Lock()
	defer mu.Unlock()
	want := []string{"192.0.2.1:443", "192.0.2.2:443"}
	if err != nil || !slices.Equal(connects, want) {
		t.Fatalf("dial err=%v, parent CONNECTs=%v, want success after %v", err, connects, want)
	}
}

func TestEgressProxyOriginFallback(t *testing.T) {
	const host = "origin.vendor.example"
	addresses := []string{"2001:db8::1", "192.0.2.1", "192.0.2.2", "192.0.2.3"}
	for _, tc := range []struct {
		name         string
		statuses     []int
		wantAttempts int
		success      bool
	}{
		{"502", []int{502, 200}, 2, true},
		{"503", []int{503, 200}, 2, true},
		{"504", []int{504, 200}, 2, true},
		{"handshake interrupted", []int{0, 200}, 2, true},
		{"forbidden", []int{403, 200}, 1, false},
		{"proxy authentication required", []int{407, 200}, 1, false},
		{"other client error", []int{429, 200}, 1, false},
		{"policy denial after origin failure", []int{502, 403, 200}, 2, false},
		{"other server error", []int{500, 200}, 1, false},
		{"attempt budget", []int{502, 502, 502, 200}, 3, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			targets := make(chan string, len(addresses))
			var attempts atomic.Int32
			parent := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				targets <- r.RequestURI
				index := int(attempts.Add(1)) - 1
				if index >= len(tc.statuses) {
					t.Errorf("unexpected CONNECT to %s", r.RequestURI)
					w.WriteHeader(http.StatusInternalServerError)
					return
				}
				if status := tc.statuses[index]; status != 0 {
					w.WriteHeader(status)
					return
				}
				conn, _, err := http.NewResponseController(w).Hijack()
				if err != nil {
					t.Error(err)
					return
				}
				_ = conn.Close()
			}))
			t.Cleanup(parent.Close)
			_, p, closeProxy := setupForwardProxyWithInstance(t, func(cfg *config.Config) {
				cfg.EgressProxy.URL = parent.URL
				cfg.DNS.HostOverrides = map[string][]string{host: addresses}
			})
			t.Cleanup(closeProxy)
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			conn, err := p.SafeDialer()(ctx, "tcp", host+":443")
			if conn != nil {
				_ = conn.Close()
			}
			var got, want []string
			for range len(targets) {
				got = append(got, <-targets)
			}
			for _, addr := range addresses[:tc.wantAttempts] {
				want = append(want, net.JoinHostPort(addr, "443"))
			}
			if (err == nil) != tc.success || !slices.Equal(got, want) {
				t.Fatalf("CONNECT targets = %v, want %v, error = %v, want success = %t", got, want, err, tc.success)
			}
		})
	}
}

func TestEgressProxyCONNECTResponse(t *testing.T) {
	const tunnelBytes = "tunnel bytes"
	const success = "HTTP/1.1 200 Connection Established\r\n"
	const hints = "HTTP/1.1 103 Early Hints\r\n"
	const largeHeader = "X-Padding: "
	const challenge = "fixture-challenge"
	for _, tc := range []struct {
		name      string
		response  string
		wantError string
	}{
		{"informational", hints + "Link: </asset>\r\n\r\nHTTP/1.1 100 Continue\r\n\r\n" + success + "\r\n" + tunnelBytes, ""},
		{"switching protocols", "HTTP/1.1 101 Switching Protocols\r\n\r\n" + success + "\r\n", "HTTP 101"},
		{"bare status code", "HTTP/1.1 200\r\n\r\n" + tunnelBytes, ""},
		{"framing ignored", success + "Content-Length: invalid\r\nContent-Length: 17\r\nTransfer-Encoding: gzip\r\n\r\n" + tunnelBytes, ""},
		{"malformed status", "HTTP/1.1 +20 Invalid\r\n\r\n", "malformed"},
		{"malformed headers", success + "Bad Header: " + challenge + "\r\n\r\n", "malformed"},
		{"truncated headers", success + "X-Header: value\r\n", "incomplete"},
		{"denial after informational", hints + "\r\nHTTP/1.1 407 Refused\r\nProxy-Authenticate: " + challenge + "\r\n\r\n", "HTTP 407"},
		{"cumulative header limit", hints + largeHeader + strings.Repeat("a", 9000) + "\r\n\r\n" + success + largeHeader + strings.Repeat("b", 9000) + "\r\n\r\n", "exceed 16 KiB"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			parent := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				conn, rw, err := http.NewResponseController(w).Hijack()
				if err != nil {
					t.Error(err)
					return
				}
				defer func() { _ = conn.Close() }()
				_, _ = rw.WriteString(tc.response)
				_ = rw.Flush()
			}))
			t.Cleanup(parent.Close)
			_, p, closeProxy := setupForwardProxyWithInstance(t, func(cfg *config.Config) {
				cfg.EgressProxy.URL = parent.URL
			})
			t.Cleanup(closeProxy)
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			conn, err := p.SafeDialer()(ctx, "tcp", "192.0.2.1:443")
			if conn != nil {
				defer func() { _ = conn.Close() }()
			}
			if tc.wantError != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantError) || strings.Contains(err.Error(), challenge) {
					t.Fatalf("CONNECT error = %v, want %q without challenge data", err, tc.wantError)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if err := conn.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
				t.Fatal(err)
			}
			data := make([]byte, len(tunnelBytes))
			if _, err := io.ReadFull(conn, data); err != nil || string(data) != tunnelBytes {
				t.Fatalf("tunnel starts with %q, error %v", data, err)
			}
		})
	}
}

func TestEgressProxyReload(t *testing.T) {
	_, p, closeProxy := setupForwardProxyWithInstance(t, func(cfg *config.Config) {
		cfg.EgressProxy.URL = "http://parent.vendor.example:3128"
	})
	t.Cleanup(closeProxy)
	liveConfig, liveScanner := p.cfgPtr.Load(), p.scannerPtr.Load()
	changed := liveConfig.Clone()
	changed.EgressProxy.URL = "http://other.vendor.example:3128"
	candidate, err := scanner.New(changed)
	if err != nil {
		t.Fatal(err)
	}
	if p.Reload(changed, candidate) {
		t.Fatal("changed parent route was reloaded")
	}
	if p.cfgPtr.Load() != liveConfig || p.scannerPtr.Load() != liveScanner || liveScanner.Closed() || !candidate.Closed() {
		t.Fatal("reload did not preserve the live state and close the candidate scanner")
	}

	unchanged := liveConfig.Clone()
	candidate, err = scanner.New(unchanged)
	if err != nil {
		t.Fatal(err)
	}
	if !p.Reload(unchanged, candidate) || p.cfgPtr.Load() != unchanged || p.scannerPtr.Load() != candidate || candidate.Closed() {
		t.Fatal("reload did not install the candidate with an unchanged parent route")
	}
}

func TestEgressProxyListenerLifetime(t *testing.T) {
	lc := net.ListenConfig{}
	ln := testport.Listen(t) // closed and bound again below
	t.Cleanup(func() { _ = ln.Close() })
	addr := ln.Addr().String()
	_, p, closeProxy := setupForwardProxyWithInstance(t, func(cfg *config.Config) {
		cfg.EgressProxy.URL = "http://" + addr
	})
	t.Cleanup(closeProxy)
	ln = p.RegisterEgressProxyListener(ln)
	if _, err := p.egressProxyAddresses(t.Context()); err == nil || !strings.Contains(err.Error(), "Pipelock listener") {
		t.Fatalf("bound listener verdict = %v", err)
	}
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}

	replacement, err := lc.Listen(t.Context(), "tcp4", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = replacement.Close() })
	if got, err := p.egressProxyAddresses(t.Context()); err != nil || !slices.Equal(got, []string{addr}) {
		t.Fatalf("replacement listener verdict = %v, %v", got, err)
	}
}

func TestEgressProxyInterceptParentRefusal(t *testing.T) {
	const host = "origin.vendor.example"
	var calls atomic.Int32
	parent := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method != http.MethodConnect || r.RequestURI != "192.0.2.1:443" {
			t.Errorf("parent received %s %s", r.Method, r.RequestURI)
		}
		w.WriteHeader(http.StatusProxyAuthRequired)
	}))
	t.Cleanup(parent.Close)
	addr, roots, closeProxy := setupForwardProxyWithTLSLogger(t, nil, func(cfg *config.Config) {
		cfg.EgressProxy.URL = parent.URL
		cfg.DNS.HostOverrides = map[string][]string{host: {"192.0.2.1"}}
	}, nil)
	t.Cleanup(closeProxy)
	proxyURL := &url.URL{Scheme: "http", Host: addr}
	tr := &http.Transport{
		Proxy:           http.ProxyURL(proxyURL),
		TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
	}
	t.Cleanup(tr.CloseIdleConnections)
	client := &http.Client{Transport: tr, Timeout: 5 * time.Second}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://"+host+"/inner", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil || resp.TLS == nil || !resp.TLS.HandshakeComplete ||
		resp.StatusCode != http.StatusBadGateway || !strings.Contains(string(body), "egress proxy tunnel failed") || calls.Load() != 1 {
		t.Fatalf("inner response = %d %q, TLS = %t, parent calls = %d, body read = %v", resp.StatusCode, body, resp.TLS != nil, calls.Load(), err)
	}
}
