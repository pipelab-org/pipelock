// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/audit"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/egressevidence"
	"github.com/luckyPipewrench/pipelock/internal/killswitch"
	"github.com/luckyPipewrench/pipelock/internal/metrics"
	"github.com/luckyPipewrench/pipelock/internal/receipt/v3"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
	"github.com/luckyPipewrench/pipelock/internal/testwait"
)

const (
	addressHostA      = "api.vendor.example"
	addressHostB      = "files.provider.example"
	addressHostBanned = "banned.example"
	addressLoopback   = "127.0.0.1"
	addressHostTLS    = "example.com" // the httptest certificate covers this name

	tunnelRelayed = "relayed"
	tunnelClosed  = "closed after ClientHello"
)

// addressHosts maps the fixture names without touching real DNS.
func addressHosts(cfg *config.Config) {
	cfg.DNS.HostOverrides = map[string][]string{
		addressHostA:        {addressLoopback},
		addressHostB:        {"127.0.0.7", addressLoopback}, // several addresses
		"elsewhere.example": {"127.0.0.9"},
		addressHostBanned:   {addressLoopback},
		"127.1":             {addressLoopback}, // some system resolvers read this as an address
	}
}

// connectHello opens a tunnel to target, sends a ClientHello naming sni, and
// reports whether the bytes came back from the echo upstream.
func connectHello(t *testing.T, proxyAddr, target, sni string) string {
	t.Helper()
	return connectHelloAfter(t, proxyAddr, target, sni, nil)
}

// connectHelloAfter runs between after the CONNECT reply, before the ClientHello.
func connectHelloAfter(t *testing.T, proxyAddr, target, sni string, between func()) string {
	t.Helper()
	conn := dialProxy(t, proxyAddr)
	defer func() { _ = conn.Close() }()
	_, _ = fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatalf("read CONNECT response: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Sprintf("HTTP %d", resp.StatusCode)
	}
	if between != nil {
		between()
	}
	hello := buildClientHello(sni)
	if _, err := conn.Write(hello); err != nil {
		t.Fatalf("write ClientHello: %v", err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(testwait.Deadline(5 * time.Second)))
	got := make([]byte, len(hello))
	if _, err := io.ReadFull(br, got); err != nil {
		var timeout net.Error
		if errors.As(err, &timeout) && timeout.Timeout() {
			t.Fatal("tunnel neither relayed nor closed")
		}
		return tunnelClosed
	}
	if string(got) != string(hello) {
		t.Fatal("relayed bytes differ from the ClientHello")
	}
	return tunnelRelayed
}

func TestConnectAddressNamedByClientHello(t *testing.T) {
	echo := listenEcho(t)
	defer func() { _ = echo.Close() }()
	_, port, _ := net.SplitHostPort(echo.Addr().String())
	byAddress := net.JoinHostPort(addressLoopback, port)

	internalGuard := func(cfg *config.Config) {
		cfg.Internal = []string{"127.0.0.0/8"}
		cfg.SSRF.IPAllowlist = nil
		cfg.TrustedDomains = []string{addressHostA}
	}
	tests := []struct {
		name   string
		mod    func(*config.Config)
		target string
		sni    string
		want   string
	}{
		{name: "host at that address", target: byAddress, sni: addressHostA, want: tunnelRelayed},
		{name: "host with several addresses", target: byAddress, sni: addressHostB, want: tunnelRelayed},
		{name: "case and trailing dot", target: byAddress, sni: "API.Vendor.Example.", want: tunnelRelayed},
		{name: "address in mapped form", target: "[::ffff:127.0.0.1]:" + port, sni: addressHostA, want: tunnelRelayed},
		{name: "TLS with a name required", mod: func(c *config.Config) { v := true; c.ForwardProxy.SNIRequireTLS = &v }, target: byAddress, sni: addressHostA, want: tunnelRelayed},
		{name: "host at another address", target: byAddress, sni: "elsewhere.example", want: tunnelClosed},
		{name: "host that does not resolve", target: byAddress, sni: "nowhere.invalid", want: tunnelClosed},
		{name: "blocklisted host at that address", mod: func(c *config.Config) { c.FetchProxy.Monitoring.Blocklist = []string{addressHostBanned} }, target: byAddress, sni: addressHostBanned, want: tunnelClosed},
		{name: "another address as the name", target: byAddress, sni: "127.0.0.2", want: tunnelClosed},
		{name: "malformed name", target: byAddress, sni: "api.vendor.example:443", want: tunnelClosed},
		{name: "named target still needs its own name", target: addressHostA + ":" + port, sni: addressHostB, want: tunnelClosed},
		{name: "short numeric form is not an address", target: "127.1:" + port, sni: addressHostA, want: tunnelClosed},
		{name: "internal address, trusted name", mod: internalGuard, target: byAddress, sni: addressHostA, want: "HTTP 403"},
		{name: "address with no name is unchanged", target: byAddress, want: tunnelRelayed},
		{name: "address with no name when TLS names are required", mod: func(c *config.Config) { v := true; c.ForwardProxy.SNIRequireTLS = &v }, target: byAddress, want: tunnelClosed},
		{name: "observe-only mode only logs the host policy", mod: func(c *config.Config) {
			v := false
			c.Enforce = &v
			c.FetchProxy.Monitoring.Blocklist = []string{addressHostBanned}
		}, target: byAddress, sni: addressHostBanned, want: tunnelRelayed},
		{name: "observe-only mode keeps the address check", mod: func(c *config.Config) { v := false; c.Enforce = &v }, target: byAddress, sni: "elsewhere.example", want: tunnelClosed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			addr, cleanup := setupForwardProxy(t, func(cfg *config.Config) {
				addressHosts(cfg)
				if tt.mod != nil {
					tt.mod(cfg)
				}
			})
			defer cleanup()
			if got := connectHello(t, addr, tt.target, tt.sni); got != tt.want {
				t.Fatalf("tunnel = %q, want %q", got, tt.want)
			}
		})
	}
}

// Every host rule that a named CONNECT meets applies to the name, not only the
// address.
func TestConnectAddressHostPolicyUsesName(t *testing.T) {
	echo := listenEcho(t)
	defer func() { _ = echo.Close() }()
	_, port, _ := net.SplitHostPort(echo.Addr().String())
	byAddress := net.JoinHostPort(addressLoopback, port)

	t.Run("request policy", func(t *testing.T) {
		addr, p, cleanup := setupForwardProxyWithInstance(t, func(cfg *config.Config) {
			addressHosts(cfg)
			cfg.RequestPolicy = config.RequestPolicy{Enabled: true, OnParseError: config.ActionBlock, Rules: []config.RequestPolicyRule{{
				Name: "no-tunnels", Action: config.ActionBlock, Reason: "fixture",
				Route: config.RequestPolicyRoute{Hosts: []string{addressHostA}, Methods: []string{http.MethodConnect}, PathPrefixes: []string{"/"}},
			}}}
		})
		defer cleanup()
		if err := p.setupRequestPolicy(p.cfgPtr.Load()); err != nil {
			t.Fatal(err)
		}
		if got := connectHello(t, addr, byAddress, addressHostA); got != tunnelClosed {
			t.Fatalf("ruled host = %q, want %q", got, tunnelClosed)
		}
		if got := connectHello(t, addr, byAddress, addressHostB); got != tunnelRelayed {
			t.Fatalf("other host = %q, want %q", got, tunnelRelayed)
		}
	})

	t.Run("agent budget", func(t *testing.T) {
		addr, p, cleanup := setupForwardProxyWithInstance(t, addressHosts)
		defer cleanup()
		budget := &hostBudget{fixedRemainingBudget: newFixedRemainingBudget(1 << 20), deny: addressHostB}
		p.editionPtr.Store(&editionSnapshot{fixedBudgetEdition{cfg: p.cfgPtr.Load(), sc: p.scannerPtr.Load(), budget: budget}})
		if got := connectHello(t, addr, byAddress, addressHostA); got != tunnelRelayed {
			t.Fatalf("host in budget = %q, want %q", got, tunnelRelayed)
		}
		if got := connectHello(t, addr, byAddress, addressHostB); got != tunnelClosed {
			t.Fatalf("host over budget = %q, want %q", got, tunnelClosed)
		}
		want := []string{addressLoopback, addressHostA, addressLoopback, addressHostB}
		if got := budget.admitted(); !slices.Equal(got, want) {
			t.Fatalf("budget saw %v, want %v", got, want)
		}
	})

	t.Run("rate limit", func(t *testing.T) {
		addr, cleanup := setupForwardProxy(t, func(cfg *config.Config) {
			addressHosts(cfg)
			cfg.FetchProxy.Monitoring.MaxReqPerMinute = 2
		})
		defer cleanup()
		// Two ordinary tunnels spend the host's allowance.
		for range 2 {
			if got := connectHello(t, addr, addressHostA+":"+port, addressHostA); got != tunnelRelayed {
				t.Fatalf("named tunnel = %q, want %q", got, tunnelRelayed)
			}
		}
		if got := connectHello(t, addr, byAddress, addressHostA); got != tunnelClosed {
			t.Fatalf("over the host's limit = %q, want %q", got, tunnelClosed)
		}
	})
}

type hostBudget struct {
	*fixedRemainingBudget
	deny  string
	mu    sync.Mutex
	hosts []string
}

func (b *hostBudget) CheckAdmission(host string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.hosts = append(b.hosts, host)
	if host == b.deny {
		return errors.New("fixture budget spent")
	}
	return nil
}

func (b *hostBudget) admitted() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return slices.Clone(b.hosts)
}

type recordingResolver struct {
	mu    sync.Mutex
	asked []string
}

func (r *recordingResolver) LookupHost(_ context.Context, host string) ([]string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.asked = append(r.asked, host)
	return []string{addressLoopback}, nil
}

// A name is a covert channel if Pipelock looks it up before scanning it.
func TestConnectAddressScansNameBeforeLookup(t *testing.T) {
	echo := listenEcho(t)
	defer func() { _ = echo.Close() }()
	_, port, _ := net.SplitHostPort(echo.Addr().String())
	addr, p, cleanup := setupForwardProxyWithInstance(t, nil)
	defer cleanup()
	resolver := &recordingResolver{}
	sc, err := scanner.NewWithOptions(p.cfgPtr.Load(), scanner.Options{UpstreamResolver: resolver})
	if err != nil {
		t.Fatal(err)
	}
	previous := p.scannerPtr.Swap(sc) // the dialer's lookup uses this one
	defer previous.Close()
	p.editionPtr.Store(&editionSnapshot{fixedBudgetEdition{cfg: p.cfgPtr.Load(), sc: sc, budget: newFixedRemainingBudget(1 << 20)}})

	secret := "AKIA" + "IOSFODNN7" + "ABCDEFG" // split so source scanners do not match the fixture
	target := net.JoinHostPort(addressLoopback, port)
	if got := connectHello(t, addr, target, secret+".vendor.example"); got != tunnelClosed {
		t.Fatalf("secret-bearing name = %q, want %q", got, tunnelClosed)
	}
	if got := connectHello(t, addr, target, addressHostA); got != tunnelRelayed {
		t.Fatalf("ordinary name = %q, want %q", got, tunnelRelayed)
	}
	resolver.mu.Lock()
	defer resolver.mu.Unlock()
	for _, host := range resolver.asked {
		if strings.Contains(strings.ToUpper(host), secret) {
			t.Fatalf("resolver was asked for a secret-bearing name: %q", host)
		}
	}
	if !slices.Contains(resolver.asked, addressHostA) {
		t.Fatalf("resolver asked %v; the ordinary name should have been looked up", resolver.asked)
	}
}

// A second Pipelock is an ordinary parent proxy: egress_proxy asks it for the
// checked address, and the client's ClientHello still names the host.
func TestConnectAddressPipelockBehindPipelock(t *testing.T) {
	echo := listenEcho(t)
	defer func() { _ = echo.Close() }()
	_, port, _ := net.SplitHostPort(echo.Addr().String())
	parent, closeParent := setupForwardProxy(t, addressHosts)
	defer closeParent()
	child, closeChild := setupForwardProxy(t, func(cfg *config.Config) {
		addressHosts(cfg)
		cfg.EgressProxy.URL = "http://" + parent
	})
	defer closeChild()
	for _, target := range []string{addressHostA + ":" + port, net.JoinHostPort(addressLoopback, port)} {
		if got := connectHello(t, child, target, addressHostA); got != tunnelRelayed {
			t.Fatalf("CONNECT %s through two proxies = %q, want %q", target, got, tunnelRelayed)
		}
	}
}

// pinnedClient behaves like a client that looks addressHostTLS up, then connects to that
// address while TLS and the Host header keep the name.
func pinnedClient(proxyAddr string, roots *x509.CertPool) *http.Client {
	return &http.Client{Timeout: testwait.Deadline(10 * time.Second), Transport: &http.Transport{
		Proxy:             http.ProxyURL(&url.URL{Scheme: "http", Host: proxyAddr}),
		TLSClientConfig:   &tls.Config{ServerName: addressHostTLS, RootCAs: roots, MinVersion: tls.VersionTLS12},
		DisableKeepAlives: true,
	}}
}

func TestConnectAddressTLSInterception(t *testing.T) {
	const name = addressHostTLS
	var hits sync.Map
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Store(r.URL.Path, r.Host)
		_, _ = io.WriteString(w, "ok")
	}))
	defer upstream.Close()
	_, port, _ := net.SplitHostPort(upstream.Listener.Addr().String())
	upstreamRoots := x509.NewCertPool()
	upstreamRoots.AddCert(upstream.Certificate())

	get := func(t *testing.T, client *http.Client, path, host string) (int, error) {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://"+net.JoinHostPort(addressLoopback, port)+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = host
		resp, err := client.Do(req)
		if err != nil {
			return 0, err
		}
		defer func() { _ = resp.Body.Close() }()
		_, _ = io.Copy(io.Discard, resp.Body)
		return resp.StatusCode, nil
	}
	hosts := func(cfg *config.Config) { cfg.DNS.HostOverrides = map[string][]string{name: {addressLoopback}} }

	t.Run("decrypted under the name", func(t *testing.T) {
		addr, ca, cleanup := setupForwardProxyWithTLS(t, hosts, upstreamRoots)
		defer cleanup()
		client := pinnedClient(addr, ca) // trusts only the interception CA
		status, err := get(t, client, "/by-name", name+":"+port)
		if err != nil {
			t.Fatalf("GET: %v", err)
		}
		if status != http.StatusOK {
			t.Fatalf("status = %d, want 200", status)
		}
		if _, ok := hits.Load("/by-name"); !ok {
			t.Fatal("request did not reach the upstream")
		}
		// The inner request is held to the name, as in any intercepted tunnel.
		status, err = get(t, client, "/other-host", "other.example:"+port)
		if err != nil {
			t.Fatalf("GET: %v", err)
		}
		if status != http.StatusForbidden {
			t.Fatalf("inner Host mismatch status = %d, want 403", status)
		}
		if _, ok := hits.Load("/other-host"); ok {
			t.Fatal("mismatched inner request reached the upstream")
		}
	})

	t.Run("bytes count against the name and the address", func(t *testing.T) {
		var p *Proxy
		addr, ca, cleanup := setupForwardProxyWithTLSLoggerInstance(t, nil, func(cfg *config.Config) {
			hosts(cfg)
			cfg.FetchProxy.Monitoring.MaxDataPerMinute = 1 // the body is two bytes
		}, upstreamRoots, nil, func(created *Proxy) { p = created })
		defer cleanup()
		if status, err := get(t, pinnedClient(addr, ca), "/budget", name+":"+port); err != nil || status != http.StatusOK {
			t.Fatalf("GET: status %d, err %v", status, err)
		}
		for _, host := range []string{name, addressLoopback} {
			testwait.For(t, 5*time.Second, func() bool { return overDataBudget(t, p, host) }, "the data budget of %s was not charged", host)
		}
	})

	t.Run("a spent address budget stops an open tunnel", func(t *testing.T) {
		var p *Proxy
		addr, ca, cleanup := setupForwardProxyWithTLSLoggerInstance(t, nil, func(cfg *config.Config) {
			hosts(cfg)
			cfg.FetchProxy.Monitoring.MaxDataPerMinute = 1 << 20
			enabled := true
			cfg.ExplainBlocks = &enabled
		}, upstreamRoots, nil, func(created *Proxy) { p = created })
		defer cleanup()
		client := pinnedClient(addr, ca)
		client.Transport.(*http.Transport).DisableKeepAlives = false // one tunnel for both requests
		if status, err := get(t, client, "/first", name+":"+port); err != nil || status != http.StatusOK {
			t.Fatalf("first GET: status %d, err %v", status, err)
		}
		p.scannerPtr.Load().RecordRequest(addressLoopback, 1<<20) // another host at this address
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://"+net.JoinHostPort(addressLoopback, port)+"/second", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = name + ":" + port
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("second GET: %v", err)
		}
		defer func() { _ = resp.Body.Close() }()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatalf("read second response: %v", err)
		}
		if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(body), "data budget exceeded") {
			t.Fatalf("second GET: status %d, body %q; want ordinary data-budget refusal", resp.StatusCode, body)
		}
		if resp.Header.Get("X-Pipelock-Hint") == "" {
			t.Fatal("address data-budget refusal omitted the enabled X-Pipelock-Hint")
		}
		if _, ok := hits.Load("/second"); ok {
			t.Fatal("request reached the upstream after the address budget was spent")
		}
	})

	t.Run("passthrough by name stays encrypted", func(t *testing.T) {
		addr, _, cleanup := setupForwardProxyWithTLS(t, func(cfg *config.Config) {
			hosts(cfg)
			cfg.TLSInterception.PassthroughDomains = []string{name}
		}, upstreamRoots)
		defer cleanup()
		// Trusts only the upstream, so an intercepted tunnel would fail.
		status, err := get(t, pinnedClient(addr, upstreamRoots), "/passthrough", name+":"+port)
		if err != nil || status != http.StatusOK {
			t.Fatalf("GET: status %d, err %v", status, err)
		}
	})

	t.Run("wrong address never reaches interception", func(t *testing.T) {
		addr, ca, cleanup := setupForwardProxyWithTLS(t, func(cfg *config.Config) {
			cfg.DNS.HostOverrides = map[string][]string{name: {"127.0.0.9"}}
		}, upstreamRoots)
		defer cleanup()
		if _, err := get(t, pinnedClient(addr, ca), "/wrong", name+":"+port); err == nil {
			t.Fatal("tunnel to an address the name does not have should close")
		}
		if _, ok := hits.Load("/wrong"); ok {
			t.Fatal("request reached the upstream")
		}
	})
}

func TestConnectAddressReceiptsNameBothDecisions(t *testing.T) {
	echo := listenEcho(t)
	defer func() { _ = echo.Close() }()
	_, port, _ := net.SplitHostPort(echo.Addr().String())
	rph := newReceiptProxyHelper(t)
	addr, cleanup := setupForwardProxyWithReceipts(t, rph, func(cfg *config.Config) {
		addressHosts(cfg)
		cfg.FetchProxy.Monitoring.Blocklist = []string{addressHostBanned}
	})
	byAddress := net.JoinHostPort(addressLoopback, port)
	if got := connectHello(t, addr, byAddress, addressHostA); got != tunnelRelayed {
		t.Fatalf("tunnel = %q, want %q", got, tunnelRelayed)
	}
	if got := connectHello(t, addr, byAddress, addressHostBanned); got != tunnelClosed {
		t.Fatalf("blocked name = %q, want %q", got, tunnelClosed)
	}
	cleanup()

	var address, allowedName, blockedName bool
	for _, r := range rph.findReceipts(t) {
		rec := r.ActionRecord
		switch {
		case rec.Verdict == config.ActionAllow && strings.Contains(rec.Target, byAddress):
			address = true
		case rec.Verdict == config.ActionAllow && strings.Contains(rec.Target, addressHostA):
			allowedName = true
		case rec.Verdict == config.ActionBlock && strings.Contains(rec.Target, addressHostBanned):
			blockedName = true
		case rec.Verdict == config.ActionAllow && strings.Contains(rec.Target, addressHostBanned):
			t.Fatal("a refused name has an allow receipt")
		}
	}
	if !address || !allowedName || !blockedName {
		t.Fatalf("receipts: address=%v allowed name=%v blocked name=%v, want all", address, allowedName, blockedName)
	}
}

func TestConnectAddressMappedFormSharesAddressBudget(t *testing.T) {
	const name = addressHostTLS
	var hits atomic.Int32
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		_, _ = io.WriteString(w, "ok")
	}))
	defer upstream.Close()
	_, port, _ := net.SplitHostPort(upstream.Listener.Addr().String())
	upstreamRoots := x509.NewCertPool()
	upstreamRoots.AddCert(upstream.Certificate())
	var p *Proxy
	addr, ca, cleanup := setupForwardProxyWithTLSLoggerInstance(t, nil, func(cfg *config.Config) {
		cfg.DNS.HostOverrides = map[string][]string{name: {addressLoopback}}
		cfg.FetchProxy.Monitoring.MaxDataPerMinute = 1 << 20
	}, upstreamRoots, nil, func(created *Proxy) { p = created })
	defer cleanup()
	p.scannerPtr.Load().RecordRequest("::ffff:"+addressLoopback, 1<<20)

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet,
		"https://"+net.JoinHostPort(addressLoopback, port)+"/mapped-budget", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = name + ":" + port
	resp, err := pinnedClient(addr, ca).Do(req)
	if err != nil {
		if !strings.Contains(strings.ToLower(err.Error()), "forbidden") || hits.Load() != 0 {
			t.Fatalf("mapped-address request error=%v hits=%d, want a budget refusal before upstream", err, hits.Load())
		}
		return
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	if resp.StatusCode != http.StatusForbidden || hits.Load() != 0 {
		t.Fatalf("mapped-address request: status=%d hits=%d body=%q, want a budget refusal before upstream", resp.StatusCode, hits.Load(), body)
	}
}

// The address pass leaves an allow receipt, so every refusal of the name has to
// leave a block receipt, whichever check refused it.
func TestConnectAddressRefusedNameLeavesBlockReceipt(t *testing.T) {
	echo := listenEcho(t)
	defer func() { _ = echo.Close() }()
	_, port, _ := net.SplitHostPort(echo.Addr().String())
	byAddress := net.JoinHostPort(addressLoopback, port)
	for _, required := range []bool{false, true} {
		for _, tt := range []struct {
			name, sni string
			prepare   func(*Proxy)
		}{
			{name: "address mismatch", sni: "elsewhere.example"},
			{name: "name does not resolve", sni: "nowhere.invalid"},
			{name: "agent budget", sni: addressHostB, prepare: func(p *Proxy) {
				p.editionPtr.Store(&editionSnapshot{fixedBudgetEdition{
					cfg: p.cfgPtr.Load(), sc: p.scannerPtr.Load(),
					budget: &hostBudget{fixedRemainingBudget: newFixedRemainingBudget(1 << 20), deny: addressHostB},
				}})
			}},
			{name: "malformed name", sni: "api.vendor.example:443"},
			{name: "request policy", sni: addressHostA, prepare: func(p *Proxy) {
				cfg := p.cfgPtr.Load()
				cfg.RequestPolicy = config.RequestPolicy{Enabled: true, OnParseError: config.ActionBlock, Rules: []config.RequestPolicyRule{{
					Name: "no-tunnels", Action: config.ActionBlock, Reason: "fixture",
					Route: config.RequestPolicyRoute{Hosts: []string{addressHostA}, Methods: []string{http.MethodConnect}, PathPrefixes: []string{"/"}},
				}}}
				if err := p.setupRequestPolicy(cfg); err != nil {
					panic(err)
				}
			}},
		} {
			t.Run(fmt.Sprintf("%s, required=%v", tt.name, required), func(t *testing.T) {
				rph := newReceiptProxyHelper(t)
				addr, p, cleanup := setupForwardProxyWithInstance(t, func(cfg *config.Config) {
					addressHosts(cfg)
					cfg.FlightRecorder.RequireReceipts = required
				})
				stop := sync.OnceFunc(cleanup)
				defer stop()
				p.receiptEmitterPtr.Store(rph.emitter)
				if tt.prepare != nil {
					tt.prepare(p)
				}
				if got := connectHello(t, addr, byAddress, tt.sni); got != tunnelClosed {
					t.Fatalf("tunnel = %q, want %q", got, tunnelClosed)
				}
				stop()
				blocks := 0
				for _, r := range rph.findReceipts(t) {
					rec := r.ActionRecord
					if rec.Verdict == config.ActionBlock {
						blocks++
						// A URL that cannot be parsed is recorded redacted.
						if !strings.Contains(rec.Target, tt.sni) && rec.Target != "[redacted-url]" {
							t.Errorf("block receipt target = %q, want the refused name", rec.Target)
						}
					}
				}
				if blocks != 1 {
					t.Fatalf("block receipts = %d, want 1", blocks)
				}
			})
		}
	}
}

// A block receipt that could not be written is tried once more, not marked done.
func TestConnectAddressRetriesFailedBlockReceipt(t *testing.T) {
	echo := listenEcho(t)
	defer func() { _ = echo.Close() }()
	m := metrics.New()
	rph := newReceiptProxyHelperWithMetrics(t, m)
	addr, p, cleanup := setupForwardProxyWithInstance(t, addressHosts)
	stop := sync.OnceFunc(cleanup)
	defer stop()
	p.receiptEmitterPtr.Store(rph.emitter)
	got := connectHelloAfter(t, addr, echo.Addr().String(), "api.vendor.example:443", func() {
		if err := rph.rec.Close(); err != nil { // every later write fails
			t.Fatal(err)
		}
	})
	if got != tunnelClosed {
		t.Fatalf("tunnel = %q, want %q", got, tunnelClosed)
	}
	stop()
	// The address pass's allow, the refusal, and the refusal's second try.
	assertMetricsContain(t, m, `pipelock_receipt_emit_failures_total{reason="record"} 3`)
}

// The v3 log must close every effect it opened, claim the client's CONNECT reply
// once, and record the refusal of a name.
func TestConnectAddressV3Receipts(t *testing.T) {
	for _, required := range []bool{false, true} {
		for _, tt := range []struct {
			name, sni string
			want      string
			refusals  int
		}{
			{name: "served", sni: addressHostA, want: tunnelRelayed},
			{name: "address mismatch", sni: "elsewhere.example", want: tunnelClosed, refusals: 1},
			{name: "malformed name", sni: "api.vendor.example:443", want: tunnelClosed, refusals: 1},
		} {
			t.Run(fmt.Sprintf("%s, required=%v", tt.name, required), func(t *testing.T) {
				echo := listenEcho(t)
				defer func() { _ = echo.Close() }()
				p, writer, dir, keys := newTestV3HTTPProxy(t, TransportConnect, required, nil, addressHosts)
				server := httptest.NewUnstartedServer(p.buildHandler(http.NewServeMux()))
				done := make(chan struct{})
				inner := server.Config.Handler
				server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					defer close(done)
					inner.ServeHTTP(w, r)
				})
				server.Start()
				defer server.Close()
				if got := connectHello(t, strings.TrimPrefix(server.URL, "http://"), echo.Addr().String(), tt.sni); got != tt.want {
					t.Fatalf("tunnel = %q, want %q", got, tt.want)
				}
				waitForV3Transport(t, done)
				if err := writer.Close(t.Context(), nil); err != nil {
					t.Fatal(err)
				}
				result, err := v3.VerifyPaths(t.Context(), []string{dir}, v3.Options{Directory: true, Keys: keys})
				if err != nil || result.Verdict != "VALID" {
					t.Fatalf("verification: %+v (%v)", result, err)
				}
				open := map[string]string{}
				deliveries, refusals := 0, 0
				for _, action := range readV3TransportActions(t, dir) {
					switch action.Phase {
					case "intent":
						open[action.ActionID] = action.EffectBoundary
						if action.EffectBoundary == boundaryDownstreamDelivery {
							deliveries++
						}
					case "outcome":
						if _, ok := open[action.ActionID]; !ok {
							t.Errorf("outcome without an intent: %+v", action)
						}
						delete(open, action.ActionID)
					default:
						refusals++
					}
				}
				if len(open) != 0 {
					t.Errorf("effects left open: %v", open)
				}
				if deliveries != 1 {
					t.Errorf("CONNECT replies recorded = %d, want 1", deliveries)
				}
				if refusals != tt.refusals {
					t.Errorf("refusals recorded = %d, want %d", refusals, tt.refusals)
				}
			})
		}
	}
}

// The kill switch can be thrown while Pipelock waits for the ClientHello. The
// name must not be looked up or reach the upstream after that.
func TestConnectAddressKillSwitchBeforeName(t *testing.T) {
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp4", addressLoopback+":0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	received := make(chan int64, 1)
	go func() {
		conn, acceptErr := ln.Accept()
		if acceptErr != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_ = conn.SetReadDeadline(time.Now().Add(testwait.Deadline(10 * time.Second)))
		n, _ := io.Copy(io.Discard, conn)
		received <- n
	}()

	addr, p, cleanup := setupForwardProxyWithInstance(t, nil)
	stop := sync.OnceFunc(cleanup)
	defer stop()
	resolver := &recordingResolver{}
	sc, err := scanner.NewWithOptions(p.cfgPtr.Load(), scanner.Options{UpstreamResolver: resolver})
	if err != nil {
		t.Fatal(err)
	}
	previous := p.scannerPtr.Swap(sc)
	defer previous.Close()
	p.editionPtr.Store(&editionSnapshot{fixedBudgetEdition{cfg: p.cfgPtr.Load(), sc: sc, budget: newFixedRemainingBudget(1 << 20)}})
	p.ks = killswitch.New(p.cfgPtr.Load())
	rph := newReceiptProxyHelper(t)
	p.receiptEmitterPtr.Store(rph.emitter)

	conn := dialProxy(t, addr)
	defer func() { _ = conn.Close() }()
	target := ln.Addr().String()
	_, _ = fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT status = %d, want 200", resp.StatusCode)
	}
	p.ks.SetAPI(true)
	_, _ = conn.Write(buildClientHello(addressHostA))
	_ = conn.SetReadDeadline(time.Now().Add(testwait.Deadline(5 * time.Second)))
	if _, err := br.ReadByte(); err == nil {
		t.Fatal("tunnel relayed data after the kill switch was thrown")
	}
	select {
	case n := <-received:
		if n != 0 {
			t.Fatalf("upstream received %d client bytes after the kill switch", n)
		}
	case <-time.After(testwait.Deadline(5 * time.Second)):
		t.Fatal("upstream connection stayed open")
	}
	stop()
	resolver.mu.Lock()
	defer resolver.mu.Unlock()
	if slices.Contains(resolver.asked, addressHostA) {
		t.Fatal("the name was looked up after the kill switch was thrown")
	}
	blocks := 0
	for _, r := range rph.findReceipts(t) {
		if r.ActionRecord.Verdict == config.ActionBlock && r.ActionRecord.Layer == "kill_switch" {
			blocks++
		}
	}
	if blocks != 1 {
		t.Fatalf("kill switch block receipts = %d, want 1", blocks)
	}
}

// A reload can land while Pipelock waits for the ClientHello. The name is judged
// by the policy in force when it arrives, and an unrelated reload changes nothing.
func TestConnectAddressReloadBeforeName(t *testing.T) {
	tests := []struct {
		name string
		mod  func(*config.Config)
		want string
	}{
		{name: "unrelated change", mod: func(c *config.Config) { c.FetchProxy.Monitoring.Blocklist = []string{"other.example"} }, want: tunnelRelayed},
		{name: "host is now blocklisted", mod: func(c *config.Config) { c.FetchProxy.Monitoring.Blocklist = []string{addressHostA} }, want: tunnelClosed},
		{name: "host now has another address", mod: func(c *config.Config) { c.DNS.HostOverrides[addressHostA] = []string{"127.0.0.9"} }, want: tunnelClosed},
		{name: "address is now internal", mod: func(c *config.Config) {
			c.Internal = []string{"127.0.0.0/8"}
			c.SSRF.IPAllowlist = nil
		}, want: tunnelClosed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			echo := listenEcho(t)
			defer func() { _ = echo.Close() }()
			addr, p, cleanup := setupForwardProxyWithInstance(t, addressHosts)
			defer cleanup()
			reload := func() {
				next := p.cfgPtr.Load().Clone()
				tt.mod(next)
				sc, err := scanner.New(next)
				if err != nil {
					t.Fatal(err)
				}
				if !p.Reload(next, sc) {
					t.Fatal("reload was refused")
				}
			}
			if got := connectHelloAfter(t, addr, echo.Addr().String(), addressHostA, reload); got != tt.want {
				t.Fatalf("tunnel = %q, want %q", got, tt.want)
			}
		})
	}
}

// The address has to pass on its own under the policy that serves the tunnel. A
// trusted name may resolve to an internal address, so it can't vouch for one.
func TestConnectAddressReloadWithdrawsAddress(t *testing.T) {
	echo := listenEcho(t)
	defer func() { _ = echo.Close() }()
	addr, p, cleanup := setupForwardProxyWithInstance(t, func(cfg *config.Config) {
		addressHosts(cfg)
		cfg.Internal = []string{"127.0.0.0/8"}
		cfg.SSRF.IPAllowlist = []string{addressLoopback + "/32"}
		cfg.TrustedDomains = []string{addressHostA}
	})
	defer cleanup()
	target := echo.Addr().String()
	if got := connectHello(t, addr, target, addressHostA); got != tunnelRelayed {
		t.Fatalf("allowlisted address = %q, want %q", got, tunnelRelayed)
	}
	got := connectHelloAfter(t, addr, target, addressHostA, func() {
		next := p.cfgPtr.Load().Clone()
		next.SSRF.IPAllowlist = nil
		sc, err := scanner.New(next)
		if err != nil {
			t.Fatal(err)
		}
		if !p.Reload(next, sc) {
			t.Fatal("reload was refused")
		}
	})
	if got != tunnelClosed {
		t.Fatalf("address no longer allowed = %q, want %q", got, tunnelClosed)
	}
}

// overDataBudget reports whether the scanner now refuses host for its data budget.
// It opens no tunnel, so asking doesn't spend any of the budget.
func overDataBudget(t *testing.T, p *Proxy, host string) bool {
	t.Helper()
	res := p.scannerPtr.Load().Scan(t.Context(), "https://"+net.JoinHostPort(host, "443")+"/")
	return !res.Allowed && res.Scanner == scanner.ScannerDataBudget
}

// Bytes count against the address the client asked for and the host it named.
func TestConnectAddressChargesBothDataBudgets(t *testing.T) {
	echo := listenEcho(t)
	defer func() { _ = echo.Close() }()
	addr, p, cleanup := setupForwardProxyWithInstance(t, func(cfg *config.Config) {
		addressHosts(cfg)
		cfg.FetchProxy.Monitoring.MaxDataPerMinute = 64 // less than one relayed ClientHello
	})
	defer cleanup()
	if overDataBudget(t, p, addressLoopback) || overDataBudget(t, p, addressHostA) {
		t.Fatal("a budget is spent before any tunnel")
	}
	if got := connectHello(t, addr, echo.Addr().String(), addressHostA); got != tunnelRelayed {
		t.Fatalf("tunnel = %q, want %q", got, tunnelRelayed)
	}
	for _, host := range []string{addressHostA, addressLoopback} { // charged once the tunnel closes
		testwait.For(t, 5*time.Second, func() bool { return overDataBudget(t, p, host) }, "the data budget of %s was not charged", host)
	}
}

// The ClientHello reaches the upstream before the relay starts. It counts too, even
// when the upstream sends nothing back.
func TestConnectAddressChargesClientHello(t *testing.T) {
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp4", addressLoopback+":0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		conn, acceptErr := ln.Accept()
		if acceptErr != nil {
			return
		}
		_, _ = io.ReadFull(conn, make([]byte, len(buildClientHello(addressHostA))))
		_ = conn.Close()
	}()
	addr, p, cleanup := setupForwardProxyWithInstance(t, func(cfg *config.Config) {
		addressHosts(cfg)
		cfg.FetchProxy.Monitoring.MaxDataPerMinute = 16 // less than one ClientHello
	})
	defer cleanup()
	if got := connectHello(t, addr, ln.Addr().String(), addressHostA); got != tunnelClosed {
		t.Fatalf("tunnel = %q, want %q", got, tunnelClosed)
	}
	for _, host := range []string{addressHostA, addressLoopback} {
		testwait.For(t, 5*time.Second, func() bool { return overDataBudget(t, p, host) }, "the ClientHello was not charged to %s", host)
	}
}

type activateKillSwitchOnWriteDialer struct {
	base          contextDialer
	ks            *killswitch.Controller
	writeFinished chan error
}

func (d activateKillSwitchOnWriteDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	conn, err := d.base.DialContext(ctx, network, address)
	if err != nil {
		return nil, err
	}
	return activateKillSwitchOnWriteConn{Conn: conn, ks: d.ks, writeFinished: d.writeFinished}, nil
}

type activateKillSwitchOnWriteConn struct {
	net.Conn
	ks            *killswitch.Controller
	writeFinished chan error
}

func (c activateKillSwitchOnWriteConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 && len(p) > 0 && p[0] == 0x16 {
		c.ks.SetAPI(true)
		_ = c.SetReadDeadline(time.Now().Add(testwait.Deadline(5 * time.Second)))
		_, readErr := c.Read(make([]byte, 1))
		c.writeFinished <- readErr
	}
	return n, err
}

func TestConnectAddressChargesEarlyBytesBeforeKillSwitch(t *testing.T) {
	testConnectChargesEarlyBytesBeforeKillSwitch(t, true, []string{addressHostA, addressLoopback})
}

func TestConnectNameChargesEarlyBytesBeforeKillSwitch(t *testing.T) {
	testConnectChargesEarlyBytesBeforeKillSwitch(t, false, []string{addressHostA})
}

type killOnTunnelOpenWriter struct {
	ks        *killswitch.Controller
	activated chan struct{}
	onOpen    func()
	once      sync.Once
}

func (w *killOnTunnelOpenWriter) Write(p []byte) (int, error) {
	if bytes.Contains(p, []byte("tunnel opened")) {
		w.once.Do(func() {
			w.ks.SetAPI(true)
			if w.onOpen != nil {
				w.onOpen()
			}
			close(w.activated)
		})
	}
	return len(p), nil
}

func TestConnectAddressKillAfterSnapshotRecordsKillOutcome(t *testing.T) {
	for _, tt := range []struct{ required, failWriter, clearAfterClose bool }{
		{required: false}, {required: true}, {failWriter: true}, {required: true, clearAfterClose: true},
	} {
		t.Run(fmt.Sprintf("required=%v, fail_writer=%v, clear_after_close=%v", tt.required, tt.failWriter, tt.clearAfterClose), func(t *testing.T) {
			echo := listenEcho(t)
			defer func() { _ = echo.Close() }()
			parent, closeParent := setupForwardProxy(t, addressHosts)
			defer closeParent()
			writer := &killOnTunnelOpenWriter{activated: make(chan struct{})}
			logger, err := audit.NewWithStream("json", "stdout", "", true, true, writer)
			if err != nil {
				t.Fatal(err)
			}
			defer logger.Close()
			rph := newReceiptProxyHelper(t)
			if tt.failWriter {
				writer.onOpen = func() { _ = rph.rec.Close() }
			}
			addr, p, cleanup := setupForwardProxyWithLogger(t, logger, func(cfg *config.Config) {
				addressHosts(cfg)
				cfg.EgressProxy.URL = "http://" + parent
				cfg.FlightRecorder.RequireReceipts = tt.required
			})
			stop := sync.OnceFunc(cleanup)
			defer stop()
			resume := make(chan struct{})
			resumeRelay := sync.OnceFunc(func() { close(resume) })
			defer resumeRelay()
			if tt.clearAfterClose {
				// Keep the handler before relay startup until the pre-relay watcher
				// has closed the tunnel and the operator has cleared the switch.
				writer.onOpen = func() { <-resume }
			}
			writer.ks = killswitch.New(p.cfgPtr.Load())
			p.ks = writer.ks
			p.receiptEmitterPtr.Store(rph.emitter)
			if got := connectHello(t, addr, echo.Addr().String(), addressHostA); got != tunnelClosed {
				t.Fatalf("tunnel = %q, want %q", got, tunnelClosed)
			}
			if tt.clearAfterClose {
				writer.ks.SetAPI(false)
			}
			resumeRelay()
			select {
			case <-writer.activated:
			case <-time.After(testwait.Deadline(5 * time.Second)):
				t.Fatal("kill switch was not activated after tunnel-open logging")
			}
			stop()
			continued, killed, allows := 0, 0, 0
			for _, r := range rph.findReceipts(t) {
				if r.ActionRecord.Verdict == config.ActionAllow && (!tt.required || r.ActionRecord.DecisionPhase == "intent") {
					allows++
				}
				if !tt.required || r.ActionRecord.Layer != receiptOutcomeLayer {
					continue
				}
				switch {
				case strings.Contains(r.ActionRecord.Pattern, outcomeContinuedByName):
					continued++
				case strings.Contains(r.ActionRecord.Pattern, killSwitchActiveReason):
					killed++
				}
			}
			wantAllows := 2
			if tt.failWriter {
				wantAllows = 1
			}
			if allows != wantAllows {
				t.Errorf("allow receipts = %d, want %d", allows, wantAllows)
			}
			if tt.required && (continued != 1 || killed != 1) {
				t.Errorf("continued outcomes = %d, kill outcomes = %d, want one of each", continued, killed)
			}
		})
	}
}

func testConnectChargesEarlyBytesBeforeKillSwitch(t *testing.T, addressPinned bool, budgetHosts []string) {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp4", addressLoopback+":0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		conn, acceptErr := ln.Accept()
		if acceptErr != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_, _ = io.Copy(io.Discard, conn)
	}()

	parent, closeParent := setupForwardProxy(t, addressHosts)
	defer closeParent()
	addr, p, cleanup := setupForwardProxyWithInstance(t, func(cfg *config.Config) {
		addressHosts(cfg)
		cfg.EgressProxy.URL = "http://" + parent
		cfg.FetchProxy.Monitoring.MaxDataPerMinute = 16
	})
	defer cleanup()
	p.ks = killswitch.New(p.cfgPtr.Load())
	writeFinished := make(chan error, 1)
	p.dialer = activateKillSwitchOnWriteDialer{base: p.dialer, ks: p.ks, writeFinished: writeFinished}
	const agentBytes = 1 << 20
	budget := newFixedRemainingBudget(agentBytes)
	p.editionPtr.Store(&editionSnapshot{fixedBudgetEdition{cfg: p.cfgPtr.Load(), sc: p.scannerPtr.Load(), budget: budget}})

	target := ln.Addr().String()
	if !addressPinned {
		_, port, splitErr := net.SplitHostPort(target)
		if splitErr != nil {
			t.Fatal(splitErr)
		}
		target = net.JoinHostPort(addressHostA, port)
	}
	if got := connectHello(t, addr, target, addressHostA); got != tunnelClosed {
		t.Fatalf("tunnel = %q, want %q", got, tunnelClosed)
	}
	select {
	case readErr := <-writeFinished:
		var timeout net.Error
		if errors.As(readErr, &timeout) && timeout.Timeout() {
			t.Fatal("kill-switch watcher did not close the upstream after activation")
		}
	case <-time.After(testwait.Deadline(5 * time.Second)):
		t.Fatal("upstream write did not carry buffered tunnel bytes")
	}
	for _, host := range budgetHosts {
		testwait.For(t, 5*time.Second, func() bool { return overDataBudget(t, p, host) }, "early bytes were not charged to %s after the kill switch", host)
	}
	testwait.For(t, 5*time.Second, func() bool { return budget.RemainingBytes() < agentBytes }, "early bytes were not charged to the agent after the kill switch")
}

// Interception dials for each inner request, so it must not keep the address
// pass's connection open beside them.
func TestConnectAddressInterceptionReleasesUpstream(t *testing.T) {
	_, p, cleanup := setupForwardProxyWithInstance(t, addressHosts)
	defer cleanup()
	upstream, peer := net.Pipe()
	defer func() { _ = peer.Close() }()
	named := &namedConnect{address: addressLoopback + ":443", upstream: upstream}
	conn, err := p.openConnectTarget(t.Context(), addressHostA+":443", true, named)
	if err != nil || conn != nil {
		t.Fatalf("open = %v, %v; want no connection and no error", conn, err)
	}
	if named.upstream != nil {
		t.Fatal("the address connection is still held")
	}
	_ = peer.SetReadDeadline(time.Now().Add(testwait.Deadline(5 * time.Second)))
	if _, err := peer.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("peer read = %v, want EOF from a closed connection", err)
	}
}

// A refused second pass must not leave the upstream connection open.
func TestConnectAddressRefusalClosesUpstream(t *testing.T) {
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp4", addressLoopback+":0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	closed := make(chan int, 1)
	go func() {
		conn, acceptErr := ln.Accept()
		if acceptErr != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
		n, _ := io.Copy(io.Discard, conn)
		closed <- int(n)
	}()
	addr, cleanup := setupForwardProxy(t, addressHosts)
	defer cleanup()
	if got := connectHello(t, addr, ln.Addr().String(), "elsewhere.example"); got != tunnelClosed {
		t.Fatalf("tunnel = %q, want %q", got, tunnelClosed)
	}
	select {
	case n := <-closed:
		if n != 0 {
			t.Fatalf("upstream received %d client bytes from a refused tunnel", n)
		}
	case <-time.After(testwait.Deadline(5 * time.Second)):
		t.Fatal("upstream connection stayed open after the refusal")
	}
}

func TestConnectNameForAddress(t *testing.T) {
	tests := []struct{ host, sni, want string }{
		{"192.0.2.10", addressHostA, addressHostA},
		{"2001:db8::1", "API.Vendor.Example.", addressHostA},
		{"192.0.2.10", "", ""},
		{"192.0.2.10", ".", ""},
		{"192.0.2.10", "192.0.2.11", ""},
		{"192.0.2.10", "2001:db8::1", ""},
		{addressHostB, addressHostA, ""},
		{"0x7f000001", addressHostA, ""},
		{"2130706433", addressHostA, ""},
		{"fe80::1%eth0", addressHostA, ""},
	}
	for _, tt := range tests {
		t.Run(tt.host+" "+tt.sni, func(t *testing.T) {
			if got := connectNameForAddress(tt.host, tt.sni); got != tt.want {
				t.Fatalf("name = %q, want %q", got, tt.want)
			}
		})
	}
}

// addressSession is the fixture client's adaptive session.
func addressSession(p *Proxy) *SessionState {
	return p.sessionMgrPtr.Load().GetOrCreate(addressLoopback)
}

// quarantineScope raises one destination to a tier that cuts its connections.
func quarantineScope(s *SessionState, scope string) {
	_, _, _ = s.escalateAirlockForScope(scope, config.AirlockTierHard, airlockTriggerOnHigh)
}

// escalateScope raises one destination to the first threat level.
func escalateScope(s *SessionState, scope string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.getOrCreateScopeLocked(scope).escalationLevel = 1
}

func addressAdaptive(cfg *config.Config) {
	cfg.SessionProfiling.Enabled = true
	cfg.AdaptiveEnforcement.Enabled = true
	cfg.Airlock.Enabled = true
}

// A quarantine of the address still holds once the tunnel is served under the name.
func TestConnectAddressQuarantineAppliesToNamedTunnel(t *testing.T) {
	echo := listenEcho(t)
	defer func() { _ = echo.Close() }()
	for _, tt := range []struct {
		name, scope, want string
	}{
		{"address", addressLoopback, tunnelClosed},
		{"name", addressHostA, tunnelClosed},
		{"unrelated host", addressHostB, tunnelRelayed},
	} {
		t.Run(tt.name, func(t *testing.T) {
			addr, p, cleanup := setupForwardProxyWithInstance(t, func(cfg *config.Config) {
				addressHosts(cfg)
				addressAdaptive(cfg)
			})
			defer cleanup()
			got := connectHelloAfter(t, addr, echo.Addr().String(), addressHostA, func() {
				quarantineScope(addressSession(p), adaptiveScopeForHost(tt.scope))
			})
			if got != tt.want {
				t.Fatalf("tunnel = %q, want %q", got, tt.want)
			}
		})
	}
}

// The address can reach a blocking threat level while Pipelock waits for the
// name. The tunnel must not start under the name alone.
func TestConnectAddressEscalationAppliesToNamedTunnel(t *testing.T) {
	echo := listenEcho(t)
	defer func() { _ = echo.Close() }()
	for _, tt := range []struct {
		name, scope, want string
	}{
		{"address", addressLoopback, tunnelClosed},
		{"name", addressHostA, tunnelClosed},
		{"unrelated host", addressHostB, tunnelRelayed},
	} {
		t.Run(tt.name, func(t *testing.T) {
			addr, p, cleanup := setupForwardProxyWithInstance(t, func(cfg *config.Config) {
				addressHosts(cfg)
				addressAdaptive(cfg)
				blockAll := true
				cfg.AdaptiveEnforcement.Levels.Elevated.BlockAll = &blockAll
			})
			defer cleanup()
			got := connectHelloAfter(t, addr, echo.Addr().String(), addressHostA, func() {
				escalateScope(addressSession(p), adaptiveScopeForHost(tt.scope))
			})
			if got != tt.want {
				t.Fatalf("tunnel = %q, want %q", got, tt.want)
			}
		})
	}
}

// Quarantining the address cuts a relay that is already running under the name.
func TestConnectAddressQuarantineCutsOpenRelay(t *testing.T) {
	echo, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp4", addressLoopback+":0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = echo.Close() }()
	go func() {
		conn, acceptErr := echo.Accept()
		if acceptErr != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_, _ = io.Copy(conn, conn) // stays open until the relay is cut
	}()
	addr, p, cleanup := setupForwardProxyWithInstance(t, func(cfg *config.Config) {
		addressHosts(cfg)
		addressAdaptive(cfg)
		cfg.ForwardProxy.IdleTimeoutSeconds = 60 // only the quarantine may end the relay in time
		cfg.ForwardProxy.MaxTunnelSeconds = 60
	})
	defer cleanup()
	conn := dialProxy(t, addr)
	defer func() { _ = conn.Close() }()
	target := echo.Addr().String()
	_, _ = fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	hello := buildClientHello(addressHostA)
	if _, err := conn.Write(hello); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(testwait.Deadline(5 * time.Second)))
	if _, err := io.ReadFull(br, make([]byte, len(hello))); err != nil {
		t.Fatalf("relay did not start: %v", err)
	}
	quarantineScope(addressSession(p), adaptiveScopeForHost(addressLoopback))
	_, err = br.ReadByte()
	var timeout net.Error
	if err == nil || (errors.As(err, &timeout) && timeout.Timeout()) {
		t.Fatalf("read after the quarantine = %v, want the relay cut", err)
	}
}

// Decrypted requests are held to the address's quarantine and escalation too.
func TestConnectAddressAdaptiveStateAppliesToDecryptedRequests(t *testing.T) {
	const name = addressHostTLS
	var hits atomic.Int32
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		_, _ = io.WriteString(w, "ok")
	}))
	defer upstream.Close()
	_, port, _ := net.SplitHostPort(upstream.Listener.Addr().String())
	upstreamRoots := x509.NewCertPool()
	upstreamRoots.AddCert(upstream.Certificate())
	for _, tt := range []struct {
		name  string
		set   func(*SessionState, string)
		scope string
		want  bool // the second request reaches the upstream
	}{
		{"address quarantined", quarantineScope, addressLoopback, false},
		{"address escalated", escalateScope, addressLoopback, false},
		{"name escalated", escalateScope, name, false},
		{"unrelated host quarantined", quarantineScope, addressHostB, true},
		{"unrelated host escalated", escalateScope, addressHostB, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			hits.Store(0)
			var p *Proxy
			addr, ca, cleanup := setupForwardProxyWithTLSLoggerInstance(t, nil, func(cfg *config.Config) {
				cfg.DNS.HostOverrides = map[string][]string{name: {addressLoopback}}
				addressAdaptive(cfg)
				blockAll := true
				cfg.AdaptiveEnforcement.Levels.Elevated.BlockAll = &blockAll
			}, upstreamRoots, nil, func(created *Proxy) { p = created })
			defer cleanup()
			client := pinnedClient(addr, ca)
			client.Transport.(*http.Transport).DisableKeepAlives = false // one tunnel for both requests
			post := func() (int, error) {
				req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://"+net.JoinHostPort(addressLoopback, port)+"/", strings.NewReader("hello"))
				if err != nil {
					t.Fatal(err)
				}
				req.Host = name + ":" + port
				resp, err := client.Do(req)
				if err != nil {
					return 0, err
				}
				defer func() { _ = resp.Body.Close() }()
				_, _ = io.Copy(io.Discard, resp.Body)
				return resp.StatusCode, nil
			}
			if status, err := post(); err != nil || status != http.StatusOK {
				t.Fatalf("first POST: status %d, err %v", status, err)
			}
			tt.set(addressSession(p), adaptiveScopeForHost(tt.scope))
			status, err := post()
			if reached := hits.Load() == 2; reached != tt.want || (tt.want && (err != nil || status != http.StatusOK)) || (!tt.want && err == nil && status != http.StatusForbidden) {
				t.Fatalf("second POST: status %d, err %v, upstream hits %d; want it to reach the upstream: %t", status, err, hits.Load(), tt.want)
			}
		})
	}
}

// Audit mode lets a request through on a spent address budget. The exemption the
// URL scan applied still has to reach the signed evidence.
func TestConnectAddressBudgetKeepsScanEvidenceInAuditMode(t *testing.T) {
	for _, spent := range []bool{false, true} {
		t.Run(fmt.Sprintf("spent=%t", spent), func(t *testing.T) {
			p, handler, _, target, ic := newTaintInterceptFixture(t, func(cfg *config.Config) {
				cfg.Enforce = ptrBool(false)
				cfg.FetchProxy.Monitoring.MaxDataPerMinute = 1 << 20
				cfg.DLP.Patterns = append(cfg.DLP.Patterns, config.DLPPattern{Name: exemptMarkerRule, Regex: "BENIGN[_-]EGRESS[_-]MARKER", Severity: config.SeverityMedium, ExemptDomains: []string{interceptTaintHost}})
			})
			ic.Scanner = scanner.MustNew(ic.Config)
			t.Cleanup(ic.Scanner.Close)
			ic.RequestedAddress = "192.0.2.7"
			if spent {
				ic.Scanner.RecordRequest(ic.RequestedAddress, 1<<20)
			}
			if got := !ic.Scanner.CheckDataBudget(ic.RequestedAddress).Allowed; got != spent {
				t.Fatalf("address budget spent = %t, want %t", got, spent)
			}
			run, dir := attachHTTPTestRun(t, p, ic.Config, ic.Scanner, 10, false)
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, strings.TrimSuffix(target, "/")+"/?q="+httpMarker, nil))
			if w.Code != http.StatusOK {
				t.Fatalf("status = %d, body = %s", w.Code, w.Body)
			}
			got := httpDecisions(t, run, dir, 1)[0]
			if got.FindingDisposition != egressevidence.FindingExempt || got.RuleID != egressRuleID(exemptMarkerRule) || got.Authorization.Kind != egressevidence.AuthorizationExemption {
				t.Fatalf("decision = %+v, want the exemption for %s recorded", got, exemptMarkerRule)
			}
		})
	}
}

// Each decrypted request checks the address's quarantine itself, whether or not
// the tunnel has been cut yet.
func TestConnectAddressQuarantineCheckedPerDecryptedRequest(t *testing.T) {
	for _, tt := range []struct {
		scope string
		want  int
	}{
		{"192.0.2.7", http.StatusForbidden},
		{"192.0.2.8", http.StatusOK},
	} {
		t.Run(tt.scope, func(t *testing.T) {
			_, handler, sess, target, ic := newTaintInterceptFixture(t, addressAdaptive)
			ic.RequestedAddress = "192.0.2.7"
			quarantineScope(sess, adaptiveScopeForHost(tt.scope))
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodPost, target, strings.NewReader("hello")))
			if w.Code != tt.want {
				t.Fatalf("status = %d, want %d; body = %s", w.Code, tt.want, w.Body)
			}
		})
	}
}
