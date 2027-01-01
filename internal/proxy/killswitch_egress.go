// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/killswitch"
)

// killSwitchEgressEndpoint labels egress-time kill-switch denials in the audit
// event and the denial counter. It is fixed rather than the destination path so
// the counter's label set stays bounded.
const killSwitchEgressEndpoint = "egress"

func killSwitchIngressEndpoint(handler http.Handler, r *http.Request, forwarded bool) string {
	if forwarded || r.Method == http.MethodConnect {
		return killSwitchEgressEndpoint
	}
	if mux, ok := handler.(*http.ServeMux); ok {
		_, pattern := mux.Handler(r)
		if pattern != "" {
			return pattern
		}
	}
	return "unmatched"
}

var errConnectKillSwitch = errors.New("kill switch closed CONNECT tunnel")

func (p *Proxy) forwardKillSwitchDecision(r *http.Request) killswitch.Decision {
	if p.childForwardIdentity != nil {
		return p.ks.EnforcementDecision()
	}
	return p.ks.IsActiveHTTP(r)
}

// killSwitchEgressTransport repeats the kill-switch check at every outbound
// request made through the shared fetch and forward client. The handlers check
// the switch when a request arrives, but a fetch can spend seconds scanning,
// resolving and following redirects after that. Without this check, a switch
// thrown in that window still lets the next hop leave.
//
// It wraps the RoundTripper rather than the dialer: a redirect to the same host
// reuses a kept-alive connection and never dials, so a dial-time check would
// miss exactly the hop this exists to stop.
type killSwitchEgressTransport struct {
	next   http.RoundTripper
	ks     *killswitch.Controller
	strict bool
	// onDeny records the denial the same way arrival-time denials are
	// recorded (kill-switch audit event and denial counter). Optional.
	onDeny func(*http.Request, killswitch.Decision)
}

func (t killSwitchEgressTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if t.ks != nil {
		// The request path names the destination, not a pipelock endpoint,
		// so only the client-IP emergency exemption applies here, the same
		// rule intercepted CONNECT tunnels use. A missing client IP matches no
		// exemption and fails closed.
		clientIP, _ := req.Context().Value(ctxKeyClientIP).(string)
		if d := egressKillSwitchDecision(t.ks, clientIP, t.strict); d.Active {
			// RoundTripper must close the request body, including on error.
			if req.Body != nil {
				_ = req.Body.Close()
			}
			if t.onDeny != nil {
				t.onDeny(req, d)
			}
			blocked := newBlockedRequestError("kill_switch", killSwitchActiveReason,
				"kill switch active at egress (source "+d.Source+"): "+d.Message)
			if req.URL != nil {
				blocked.target = req.URL.String()
			}
			return nil, blocked
		}
	}
	return t.next.RoundTrip(req)
}

func egressKillSwitchDecision(ks *killswitch.Controller, clientIP string, strict bool) killswitch.Decision {
	if strict {
		return ks.EnforcementDecision()
	}
	return ks.IsActiveForIP(clientIP)
}

// watchEgressKillSwitch uses the raw relay's polling interval while a tunnel
// is waiting for its first bytes or remains open for TLS interception.
func watchEgressKillSwitch(ctx context.Context, ks *killswitch.Controller, clientIP string, strict bool, closeTunnel func()) func() {
	watchCtx, stop := context.WithCancel(ctx)
	if egressKillSwitchDecision(ks, clientIP, strict).Active {
		closeTunnel()
		stop()
		return stop
	}
	go func() {
		ticker := time.NewTicker(watchdogPollInterval)
		defer ticker.Stop()
		for {
			select {
			case <-watchCtx.Done():
				return
			case <-ticker.C:
				if egressKillSwitchDecision(ks, clientIP, strict).Active {
					closeTunnel()
					return
				}
			}
		}
	}()
	return stop
}

// recordEgressKillSwitchDeny emits the kill-switch audit event and counter for
// a denial at egress, labeled with the transport that admitted the request.
func (p *Proxy) recordEgressKillSwitchDeny(req *http.Request, d killswitch.Decision) {
	transport := TransportFetch
	if t, ok := req.Context().Value(ctxKeyRedirectTransport).(string); ok && t != "" {
		transport = t
	}
	clientIP, _ := req.Context().Value(ctxKeyClientIP).(string)
	requestID, _ := req.Context().Value(ctxKeyRequestID).(string)
	if p.logger != nil {
		p.logger.LogKillSwitchDeny(transport, killSwitchEgressEndpoint, d.Source, d.Message, clientIP, requestID)
	}
	if p.metrics != nil {
		p.metrics.RecordKillSwitchDenial(transport, killSwitchEgressEndpoint)
	}
}
