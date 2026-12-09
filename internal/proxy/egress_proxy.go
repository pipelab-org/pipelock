// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/dialfallback"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

const egressProxyHeaderLimit = 16 * 1024

type egressProxyError struct{ error }

func (e *egressProxyError) Unwrap() error { return e.error }

func egressDialErrorMessage(err error, fallback string) string {
	var parentErr *egressProxyError
	if errors.As(err, &parentErr) {
		return "egress proxy tunnel failed"
	}
	return fallback
}

type egressProxyRoute struct {
	addr string

	mu        sync.RWMutex
	listeners []netip.AddrPort
}

// RegisterEgressProxyListener publishes a bound local listener for parent
// self-loop prevention. Register before serving traffic, including on :0.
func (p *Proxy) RegisterEgressProxyListener(ln net.Listener) {
	addr, ok := ln.Addr().(*net.TCPAddr)
	if !ok || p.egressProxy.addr == "" {
		return
	}
	p.egressProxy.mu.Lock()
	defer p.egressProxy.mu.Unlock()
	p.egressProxy.listeners = append(p.egressProxy.listeners, addr.AddrPort())
}

func (r *egressProxyRoute) checkListener(ip netip.Addr, port uint16) error {
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, ln := range r.listeners {
		if ln.Port() != port {
			continue
		}
		bound := ln.Addr().Unmap().WithZone("")
		if bound == ip {
			return errors.New("egress proxy resolves to a Pipelock listener")
		}
		if bound.IsUnspecified() {
			local, err := isLocalInterfaceIP(ip.AsSlice())
			if err != nil {
				return fmt.Errorf("egress proxy cannot verify wildcard listener: %w", err)
			}
			if local {
				return errors.New("egress proxy resolves to a Pipelock listener")
			}
		}
	}
	return nil
}

// refuseLiteralEgressProxyTarget rejects a numeric parent on the
// non-overridable floor at startup, so the operator sees the mistake before any
// request instead of a failing tunnel on every one. Hostnames are still
// checked at each dial, where their current resolution is known.
func refuseLiteralEgressProxyTarget(addr string) error {
	if addr == "" {
		return nil
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("egress_proxy.url: %w", err)
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return nil
	}
	if scanner.IsNonOverridableSSRFTarget(ip.Unmap().AsSlice()) {
		return errors.New("egress_proxy.url must not point at a cloud metadata, link-local, multicast, or unspecified address")
	}
	return nil
}

func (p *Proxy) dialEgressProxy(ctx context.Context, network, target string) (net.Conn, error) {
	origin, err := netip.ParseAddrPort(target)
	if err != nil || origin.Port() == 0 {
		return nil, errors.New("egress proxy requires a validated numeric destination")
	}
	target = netip.AddrPortFrom(origin.Addr().Unmap(), origin.Port()).String()
	// Bound DNS, TCP setup and the CONNECT exchange even when the caller
	// (notably http.Transport) supplies a context with no deadline.
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	addrs, err := p.egressProxyAddresses(ctx)
	if err != nil {
		return nil, err
	}
	conn, err := dialfallback.Dial(ctx, addrs, func(ctx context.Context, addr string) (net.Conn, error) {
		return p.dialer.DialContext(ctx, network, addr)
	})
	if err != nil {
		return nil, fmt.Errorf("egress proxy dial: %w", err)
	}
	tunnel, err := openEgressProxyTunnel(ctx, conn, target)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	return tunnel, nil
}

func (p *Proxy) egressProxyAddresses(ctx context.Context) ([]string, error) {
	host, port, err := net.SplitHostPort(p.egressProxy.addr)
	if err != nil {
		return nil, fmt.Errorf("egress proxy address: %w", err)
	}
	dialPort, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		return nil, fmt.Errorf("egress proxy port: %w", err)
	}
	ips := []string{host}
	if _, err := netip.ParseAddr(host); err != nil {
		// Operator-level resolution only. A request's per-agent scanner and
		// scan-time DNS snapshot cannot change the configured parent.
		ips, err = p.scannerPtr.Load().HostResolver().LookupHost(ctx, host)
		if err != nil {
			return nil, fmt.Errorf("egress proxy DNS lookup: %w", err)
		}
	}
	if len(ips) == 0 {
		return nil, errors.New("egress proxy DNS returned no addresses")
	}
	addrs := make([]string, 0, len(ips))
	for _, ipStr := range ips {
		ip, parseErr := netip.ParseAddr(ipStr)
		if parseErr != nil || ip.Zone() != "" {
			return nil, errors.New("egress proxy DNS returned an invalid address")
		}
		ip = ip.Unmap()
		if scanner.IsNonOverridableSSRFTarget(ip.AsSlice()) {
			return nil, errors.New("egress proxy resolves to a prohibited address")
		}
		if err := p.blockIfConfiguredMetricsTarget(ctx, host, port, ip.AsSlice()); err != nil {
			return nil, errors.New("egress proxy resolves to a Pipelock metrics listener or its address could not be verified")
		}
		if err := p.egressProxy.checkListener(ip, uint16(dialPort)); err != nil {
			return nil, err
		}
		addrs = append(addrs, net.JoinHostPort(ip.String(), port))
	}
	return addrs, nil
}

func openEgressProxyTunnel(ctx context.Context, conn net.Conn, target string) (net.Conn, error) {
	deadline, _ := ctx.Deadline() // dialEgressProxy supplies a bounded context.
	if err := conn.SetDeadline(deadline); err != nil {
		return nil, fmt.Errorf("egress proxy handshake deadline: %w", err)
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	if _, err := fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target); err != nil {
		return nil, fmt.Errorf("egress proxy CONNECT write: %w", err)
	}
	limited := &io.LimitedReader{R: conn, N: egressProxyHeaderLimit + 1}
	br := bufio.NewReader(limited)
	// Parse headers only. A successful CONNECT switches to the byte stream
	// immediately after the header, regardless of HTTP body framing fields.
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodHead})
	if err == nil {
		defer func() { _ = resp.Body.Close() }()
	}
	if egressProxyHeaderLimit+1-limited.N-int64(br.Buffered()) > egressProxyHeaderLimit {
		return nil, errors.New("egress proxy CONNECT response headers exceed 16 KiB")
	}
	if err != nil {
		// A parent's reply, including parser errors quoting it, can carry
		// Proxy-Authenticate or other upstream credentials.
		return nil, errors.New("egress proxy CONNECT response incomplete or malformed")
	}
	if resp.ProtoMajor != 1 || resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("egress proxy CONNECT refused (HTTP %d)", resp.StatusCode)
	}
	if !stop() || ctx.Err() != nil {
		return nil, fmt.Errorf("egress proxy CONNECT interrupted: %w", ctx.Err())
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		return nil, fmt.Errorf("egress proxy clear handshake deadline: %w", err)
	}
	return wrapBuffered(conn, br), nil
}
