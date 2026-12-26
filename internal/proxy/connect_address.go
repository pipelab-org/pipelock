// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bufio"
	"context"
	"errors"
	"net"
	"net/http"
	"strings"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/receipt"
	"github.com/luckyPipewrench/pipelock/internal/session"
)

// Some clients look a host up, check the address, and then ask the proxy for a
// tunnel to that exact address so a second lookup cannot change it. Their TLS
// ClientHello still names the host. The CONNECT made no claim about a name, so
// the ClientHello is the first one, not a contradiction of an earlier one.
//
// Such a tunnel is admitted twice, in order. The address goes through the whole
// CONNECT path first, exactly as it does when no name follows. The same path
// then runs again for the name, on the same client connection, as if the client
// had asked for the name. Both must pass, and the name must resolve, through
// Pipelock's own checked lookup, to the address the client asked for. Running
// the path again, instead of repeating chosen checks here, is what keeps every
// host rule, present and future, applied to the name.

const (
	// sniCategoryAddress counts tunnels to an address whose ClientHello named a
	// host. The name's own pass then counts as a match or an address mismatch.
	sniCategoryAddress = "address"
	// sniCategoryAddressMismatch means the named host does not resolve to the
	// address the client asked for.
	sniCategoryAddressMismatch = "address_mismatch"
	// outcomeContinuedByName closes the address's own tunnel record. No client
	// bytes were relayed under it.
	outcomeContinuedByName = "continued_by_name"

	// blockLayerConnectName labels the refusal of a named host whose address had
	// already been allowed, when the refusing check records no receipt itself.
	blockLayerConnectName   = "connect_name"
	blockPatternConnectName = "named host refused after its address was allowed"
)

var errConnectNameAddress = errors.New("CONNECT address is not an address of the host named in the ClientHello")

// namedConnect carries an established client connection from the address pass
// to the name pass.
type namedConnect struct {
	name      string // normalized ClientHello host name
	port      string
	address   string // address:port the client asked for, already admitted
	requestID string
	authority string // authority reference the address pass consumed

	client   net.Conn // replays the ClientHello, then reads the client
	upstream net.Conn // open connection to address, or nil when intercepting

	// The address pass may have left an allow receipt. Unless the name pass goes
	// on to serve the tunnel, exactly one block receipt has to follow it.
	admitted       bool
	refusalLogged  bool // a block receipt for the name was already emitted
	refusalLayer   string
	refusalPattern string
}

// refuse names the check that stopped the name pass, for its block receipt.
func (n *namedConnect) refuse(layer, pattern string) {
	if n != nil {
		n.refusalLayer, n.refusalPattern = layer, pattern
	}
}

// refusalRecorded notes that the refusing check left its own block receipt. Call
// it only once that receipt is written, so a failed write is tried again.
func (n *namedConnect) refusalRecorded() {
	if n != nil {
		n.refusalLogged = true
	}
}

// requestedAddress is the host part of the address the client asked for, or ""
// for a tunnel it asked for by name.
func (n *namedConnect) requestedAddress() string {
	if n == nil {
		return ""
	}
	host, _, _ := net.SplitHostPort(n.address)
	return host
}

// tunnelAdaptiveScopes lists the destinations whose quarantine and escalation
// apply to a tunnel: its host and, when the client asked for an address and
// named the host only in its ClientHello, that address too.
func tunnelAdaptiveScopes(host, requestedAddress string) []string {
	scopes := []string{adaptiveScopeForHost(host)}
	if requestedAddress != "" {
		scopes = append(scopes, adaptiveScopeForHost(requestedAddress))
	}
	return scopes
}

// strongerScope returns whichever of a tunnel's host scope and requested address
// has the higher threat level, with that level. Each level is read once, so a
// concurrent change can't yield less than what was read for either.
func strongerScope(rec session.Recorder, scope string, level int, requestedAddress string) (string, int) {
	if requestedAddress == "" || rec == nil {
		return scope, level
	}
	address := adaptiveScopeForHost(requestedAddress)
	if _, addressLevel := adaptiveBlockState(rec, address); addressLevel > level {
		return address, addressLevel
	}
	return scope, level
}

// admit marks the point after which the tunnel is served under the name.
func (n *namedConnect) admit() {
	if n != nil {
		n.admitted = true
	}
}

// refusalReceipt returns the block receipt the name pass still owes, if any.
func (n *namedConnect) refusalReceipt(agent string) (receipt.EmitOpts, bool) {
	if n == nil || n.admitted || n.refusalLogged {
		return receipt.EmitOpts{}, false
	}
	layer, pattern := n.refusalLayer, n.refusalPattern
	if layer == "" {
		layer, pattern = blockLayerConnectName, blockPatternConnectName
	}
	return receipt.EmitOpts{
		ActionID:  receipt.NewActionID(),
		Verdict:   config.ActionBlock,
		Layer:     layer,
		Pattern:   pattern,
		Transport: TransportConnect,
		Method:    http.MethodConnect,
		Target:    "https://" + net.JoinHostPort(n.name, n.port) + "/",
		RequestID: n.requestID,
		Agent:     agent,
	}, true
}

// connectNameForAddress returns the host a ClientHello named when the CONNECT
// target was a bare address, or "" when the name must match the target instead.
// Only the canonical address forms net.ParseIP accepts count as an address:
// anything else reached policy as a name and is still held to it.
func connectNameForAddress(connectHost, sniHost string) string {
	name := strings.TrimSuffix(strings.ToLower(sniHost), ".")
	if net.ParseIP(connectHost) == nil || name == "" || net.ParseIP(name) != nil {
		return ""
	}
	return name
}

// openConnectTarget validates the CONNECT target and, for a tunnel that will not
// be intercepted, returns an open connection to it.
func (p *Proxy) openConnectTarget(ctx context.Context, target string, intercept bool, named *namedConnect) (net.Conn, error) {
	if named != nil {
		if err := p.confirmNamedAddress(ctx, target, named.address); err != nil {
			return nil, err
		}
		if intercept {
			// Interception dials for each inner request.
			if conn := named.upstream; conn != nil {
				named.upstream = nil
				safeClose(conn, "targetConn", p.logger)
			}
			return nil, nil
		}
		if conn := named.upstream; conn != nil {
			named.upstream = nil
			return conn, nil
		}
		// The address pass expected to intercept, but the name is a
		// passthrough host. Dial the address the client asked for.
		return p.ssrfSafeDialContext(ctx, "tcp", named.address)
	}
	if intercept {
		// Validate now, but let the intercept transport open and revalidate
		// the upstream only when an inner request actually needs it. Browser
		// preconnects need no speculative upstream TCP connection.
		_, err := p.resolveAndValidateDialTarget(ctx, target)
		return nil, err
	}
	return p.ssrfSafeDialContext(ctx, "tcp", target)
}

// confirmNamedAddress requires the checked lookup of target to include address.
// The address is checked again by itself first: a reload may have withdrawn it
// while Pipelock waited for the ClientHello, and a trusted name can't vouch for
// an internal address.
func (p *Proxy) confirmNamedAddress(ctx context.Context, target, address string) error {
	if _, err := p.resolveAndValidateDialTarget(ctx, address); err != nil {
		return err
	}
	resolved, err := p.resolveAndValidateDialTarget(ctx, target)
	if err != nil {
		return err
	}
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	want := net.ParseIP(host)
	for _, candidate := range resolved.addrs {
		got, _, splitErr := net.SplitHostPort(candidate)
		if ip := net.ParseIP(got); splitErr == nil && ip != nil && ip.Equal(want) {
			return nil
		}
	}
	return errConnectNameAddress
}

// namedConnectWriter stands in for the HTTP response of the name pass. The client
// already has its 200, so a refusal has no response to write and only closes the
// connection.
type namedConnectWriter struct {
	conn   net.Conn
	header http.Header
}

func (w *namedConnectWriter) Header() http.Header         { return w.header }
func (w *namedConnectWriter) Write(b []byte) (int, error) { return len(b), nil }
func (w *namedConnectWriter) WriteHeader(int)             {}
func (w *namedConnectWriter) Flush()                      {}

func (w *namedConnectWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	return w.conn, bufio.NewReadWriter(bufio.NewReader(w.conn), bufio.NewWriter(w.conn)), nil
}
