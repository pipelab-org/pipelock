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
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/http/httpguts"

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
	listeners map[*egressProxyListener]netip.AddrPort
}

type egressProxyListener struct {
	net.Listener

	mu     sync.Mutex
	closed bool
	routes []*egressProxyRoute
}

// TrackEgressProxyListener wraps a listener whose server starts before the
// proxy that will use it for self-loop checks. Serve and close the returned
// listener so registration can follow the socket's lifetime.
func TrackEgressProxyListener(ln net.Listener) net.Listener {
	if _, ok := ln.Addr().(*net.TCPAddr); !ok {
		return ln
	}
	if _, ok := ln.(*egressProxyListener); ok {
		return ln
	}
	return &egressProxyListener{Listener: ln}
}

// RegisterEgressProxyListener publishes a bound local listener for parent
// self-loop prevention. Serve and close the returned listener, even on :0.
func (p *Proxy) RegisterEgressProxyListener(ln net.Listener) net.Listener {
	if p.egressProxy.addr == "" {
		return ln
	}
	tracked, ok := TrackEgressProxyListener(ln).(*egressProxyListener)
	if !ok {
		return ln
	}
	tracked.mu.Lock()
	defer tracked.mu.Unlock()
	if !tracked.closed {
		route := &p.egressProxy
		route.mu.Lock()
		if route.listeners == nil {
			route.listeners = make(map[*egressProxyListener]netip.AddrPort)
		}
		if _, registered := route.listeners[tracked]; !registered {
			route.listeners[tracked] = tracked.Addr().(*net.TCPAddr).AddrPort()
			tracked.routes = append(tracked.routes, route)
		}
		route.mu.Unlock()
	}
	return tracked
}

func (ln *egressProxyListener) Close() error {
	ln.mu.Lock()
	defer ln.mu.Unlock()
	if ln.closed {
		return net.ErrClosed
	}
	err := ln.Listener.Close()
	ln.closed = true
	for _, route := range ln.routes {
		route.mu.Lock()
		delete(route.listeners, ln)
		route.mu.Unlock()
	}
	ln.routes = nil
	return err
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

func (p *Proxy) dialEgressProxy(ctx context.Context, network string, targets []string) (net.Conn, error) {
	// Bound parent DNS, TCP setup, and all CONNECT exchanges even when the
	// caller (notably http.Transport) supplies a context with no deadline.
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	addrs, err := p.egressProxyAddresses(ctx)
	if err != nil {
		return nil, err
	}

	remaining := dialfallback.MaxAttempts
	var lastErr error
	for _, target := range targets {
		if remaining == 0 || ctx.Err() != nil {
			break
		}
		origin, err := netip.ParseAddrPort(target)
		if err != nil || origin.Port() == 0 {
			return nil, errors.New("egress proxy requires a validated numeric destination")
		}
		target = netip.AddrPortFrom(origin.Addr().Unmap(), origin.Port()).String()

		// Parent TCP failures may try another validated parent address, but
		// consume the same attempt budget as CONNECT retries.
		var reached string
		conn, err := dialfallback.Dial(ctx, addrs[:min(len(addrs), remaining)], func(ctx context.Context, addr string) (net.Conn, error) {
			remaining--
			c, dialErr := p.dialer.DialContext(ctx, network, addr)
			if dialErr == nil {
				reached = addr
			}
			return c, dialErr
		})
		if err != nil {
			return nil, fmt.Errorf("egress proxy dial: %w", err)
		}
		// Try the parent address that accepted TCP first for the next origin,
		// so a dead earlier address cannot spend the remaining attempt.
		addrs = preferEgressProxyAddress(addrs, reached)
		tunnel, retry, err := openEgressProxyTunnel(ctx, conn, target)
		if err == nil {
			return tunnel, nil
		}
		_ = conn.Close()
		if !retry {
			return nil, err
		}
		lastErr = err
	}
	if lastErr != nil {
		return nil, lastErr
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return nil, errors.New("egress proxy requires a validated numeric destination")
}

// preferEgressProxyAddress returns addrs with first moved to the front,
// preserving the order of the rest. An unknown or empty address is a no-op.
func preferEgressProxyAddress(addrs []string, first string) []string {
	i := slices.Index(addrs, first)
	if i <= 0 {
		return addrs
	}
	out := make([]string, 0, len(addrs))
	out = append(out, addrs[i])
	out = append(out, addrs[:i]...)
	return append(out, addrs[i+1:]...)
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

func openEgressProxyTunnel(ctx context.Context, conn net.Conn, target string) (net.Conn, bool, error) {
	deadline, _ := ctx.Deadline() // dialEgressProxy supplies a bounded context.
	if err := conn.SetDeadline(deadline); err != nil {
		return nil, true, fmt.Errorf("egress proxy handshake deadline: %w", err)
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	if _, err := fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target); err != nil {
		return nil, true, fmt.Errorf("egress proxy CONNECT write: %w", err)
	}

	limited := &io.LimitedReader{R: conn, N: egressProxyHeaderLimit + 1}
	br := bufio.NewReader(limited)
	for {
		status, err := readEgressProxyResponse(br)
		informational := status >= 100 && status < 200 && status != http.StatusSwitchingProtocols
		success := status >= 200 && status < 300
		retry := status == 0 || informational || success ||
			status == http.StatusBadGateway || status == http.StatusServiceUnavailable || status == http.StatusGatewayTimeout
		if egressProxyHeaderLimit+1-limited.N-int64(br.Buffered()) > egressProxyHeaderLimit {
			return nil, retry, errors.New("egress proxy CONNECT response headers exceed 16 KiB")
		}
		if err != nil {
			return nil, retry, err
		}
		if informational {
			continue
		}
		if !success {
			return nil, retry, fmt.Errorf("egress proxy CONNECT refused (HTTP %d)", status)
		}
		break
	}

	if !stop() || ctx.Err() != nil {
		return nil, false, fmt.Errorf("egress proxy CONNECT interrupted: %w", ctx.Err())
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		return nil, true, fmt.Errorf("egress proxy clear handshake deadline: %w", err)
	}
	return wrapBuffered(conn, br), false, nil
}

// readEgressProxyResponse validates HTTP/1.x response syntax without applying
// body framing. Successful CONNECT starts the tunnel at the header terminator.
// Only the status code escapes the parser because headers can carry credentials.
func readEgressProxyResponse(br *bufio.Reader) (int, error) {
	invalid := errors.New("egress proxy CONNECT response incomplete or malformed")
	line, err := br.ReadString('\n')
	if err != nil || !strings.HasSuffix(line, "\r\n") {
		return 0, invalid
	}
	version, statusLine, _ := strings.Cut(strings.TrimSuffix(line, "\r\n"), " ")
	major, _, versionOK := http.ParseHTTPVersion(version)
	// RFC 9112 makes the reason phrase optional; accept a bare status code
	// as net/http does, so a terse parent is not refused for style.
	code, reason, _ := strings.Cut(statusLine, " ")
	if !versionOK || len(code) != 3 || !httpguts.ValidHeaderFieldValue(reason) {
		return 0, invalid
	}
	status, err := strconv.Atoi(code)
	if err != nil || status < 100 || status > 599 {
		return 0, invalid
	}
	if major != 1 {
		return status, fmt.Errorf("egress proxy CONNECT refused (HTTP %d)", status)
	}
	for {
		line, err = br.ReadString('\n')
		if err != nil || !strings.HasSuffix(line, "\r\n") {
			return status, invalid
		}
		if line == "\r\n" {
			return status, nil
		}
		key, value, ok := strings.Cut(strings.TrimSuffix(line, "\r\n"), ":")
		if !ok || !httpguts.ValidHeaderFieldName(key) || !httpguts.ValidHeaderFieldValue(value) {
			return status, invalid
		}
	}
}
