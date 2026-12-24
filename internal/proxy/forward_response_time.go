// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"context"
	"net/http"
	"time"
)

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

// guardLongResponse calls stop once a response has run longer than limit and
// the kill switch or an airlock is active, then or later. Shorter responses
// finish under the checks made at admission. The guard ends with ctx.
func (p *Proxy) guardLongResponse(ctx context.Context, limit time.Duration, clientIP, scope string, sessions []*SessionState, stop context.CancelCauseFunc) {
	if limit <= 0 {
		return
	}
	timer := time.AfterFunc(limit, func() {
		if ctx.Err() != nil {
			return
		}
		if p.ks != nil {
			watchEgressKillSwitch(ctx, p.ks, clientIP, p.childForwardIdentity != nil, func() { stop(errConnectKillSwitch) })
		}
		for _, sess := range sessions {
			context.AfterFunc(ctx, sess.registerAirlockCancel(scope, func() { stop(errAirlockTerminated) }))
		}
	})
	context.AfterFunc(ctx, func() { timer.Stop() })
}
