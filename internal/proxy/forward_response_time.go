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

// guardLongResponse calls stop once a response has run longer than limit and
// the kill switch is active, or an airlock or session termination has cut the
// session's connections since the request was sent, then or later. Shorter
// responses finish under the checks made at admission. The caller calls the
// returned func when the request is done.
func (p *Proxy) guardLongResponse(ctx context.Context, limit time.Duration, clientIP, scope string, sessions []*SessionState, stop context.CancelCauseFunc) func() {
	if limit <= 0 {
		return func() {}
	}
	// Registering now, not at the limit, also keeps idle expiry from dropping
	// the sessions, which would leave a later airlock on a different one.
	quarantined := make(chan struct{})
	quarantine := sync.OnceFunc(func() { close(quarantined) })
	release := make([]func(), 0, len(sessions)+1)
	for _, sess := range sessions {
		release = append(release, sess.registerAirlockCancel(scope, quarantine))
	}
	timer := time.AfterFunc(limit, func() {
		if ctx.Err() != nil {
			return
		}
		if p.ks != nil {
			watchEgressKillSwitch(ctx, p.ks, clientIP, p.childForwardIdentity != nil, func() { stop(errConnectKillSwitch) })
		}
		select {
		case <-quarantined:
			stop(errAirlockTerminated)
		case <-ctx.Done():
		}
	})
	release = append(release, func() { timer.Stop() })
	return func() {
		for _, f := range release {
			f()
		}
	}
}
