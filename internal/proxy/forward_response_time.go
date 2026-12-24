// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/httpstream"
	"github.com/luckyPipewrench/pipelock/internal/session"
)

// errForwardNoHeaders ends a request whose upstream sent no response headers
// in time.
var errForwardNoHeaders = errors.New("upstream sent no response headers in time")

// boundBodyStall returns a copy of client whose Timeout limits how long a
// response body may go without a byte, not the whole call, so a stream or a
// long download that keeps sending is not cut off.
func boundBodyStall(client *http.Client) *http.Client {
	if client.Timeout <= 0 {
		return client
	}
	base := client.Transport
	if base == nil {
		base = http.DefaultTransport
	}
	bounded := *client
	bounded.Transport = &upstreamBodyStallTransport{base: base, stall: client.Timeout}
	bounded.Timeout = 0
	return &bounded
}

// limitUntilHeaders calls stop if the returned func isn't called within limit.
// It covers sending the request too: the transport's own header timeout starts
// only once the whole request is written, so an upstream that never reads the
// body would otherwise have no limit.
func limitUntilHeaders(limit time.Duration, stop context.CancelCauseFunc) func() {
	if limit <= 0 {
		return func() {}
	}
	// Stop doesn't wait for a callback that has already started, so whichever
	// comes first decides: late headers, or a body that is never cut by this.
	var decided sync.Once
	timer := time.AfterFunc(limit, func() { decided.Do(func() { stop(errForwardNoHeaders) }) })
	return func() {
		decided.Do(func() {})
		timer.Stop()
	}
}

// lockdownOutcomeReason names the kill switch or airlock as the reason a
// response ended early when guardLongResponse stopped it. A completed response,
// a scan finding or a scanner failure keeps its own reason.
func lockdownOutcomeReason(ctx context.Context, reason string) string {
	switch reason {
	case httpstream.Incomplete, httpstream.Cancelled, receiptReasonSSEStreamCancelled, "response_read_error", string(sizeExemptReadFailureReadError):
	default:
		return reason
	}
	switch cause := context.Cause(ctx); {
	case errors.Is(cause, errConnectKillSwitch):
		return killSwitchActiveReason
	case errors.Is(cause, errAirlockTerminated):
		return "airlock"
	}
	return reason
}

// sessionCuts remembers whether an airlock or session termination has cut a
// request's sessions. It watches from admission, so a cut that lands while the
// request is still being read or approved isn't lost.
type sessionCuts struct {
	scope    string
	cut      chan struct{}
	fire     func()
	sessions []*SessionState
	release  []func()
}

func newSessionCuts(scope string) *sessionCuts {
	c := &sessionCuts{scope: scope, cut: make(chan struct{})}
	c.fire = sync.OnceFunc(func() { close(c.cut) })
	return c
}

// watch adds sessions it doesn't have yet. A watched session is also kept from
// idle expiry, which would leave a later airlock on a different one.
func (c *sessionCuts) watch(recorders ...session.Recorder) {
	known := len(c.sessions)
	c.sessions = retainAirlockSessions(c.sessions, recorders...)
	for _, sess := range c.sessions[known:] {
		c.release = append(c.release, sess.registerAirlockCancel(c.scope, c.fire))
	}
}

func (c *sessionCuts) stop() {
	for _, release := range c.release {
		release()
	}
}

// guardLongResponse calls stop once a response has run longer than limit and
// the kill switch is active or its sessions have been cut, then or later.
// Shorter responses finish under the checks made at admission. The caller calls
// the returned func when the request is done.
func (p *Proxy) guardLongResponse(ctx context.Context, limit time.Duration, clientIP string, sessions *sessionCuts, stop context.CancelCauseFunc) func() {
	if limit <= 0 {
		return func() {}
	}
	timer := time.AfterFunc(limit, func() {
		if ctx.Err() != nil {
			return
		}
		if p.ks != nil {
			watchEgressKillSwitch(ctx, p.ks, clientIP, p.childForwardIdentity != nil, func() { stop(errConnectKillSwitch) })
		}
		select {
		case <-sessions.cut:
			stop(errAirlockTerminated)
		case <-ctx.Done():
		}
	})
	return func() { timer.Stop() }
}
