// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/blockreason"
	"github.com/luckyPipewrench/pipelock/internal/config"
)

// DecisionCounts partitions handler entries by their observed disposition.
// A handler can exit before a verdict (for example on malformed input).
// Neither a successful HTTP status nor an upstream error is a policy decision.
type DecisionCounts struct {
	Allowed uint64 `json:"allowed"`
	Blocked uint64 `json:"blocked"`
	Unknown uint64 `json:"unknown"`
	Pending uint64 `json:"pending"`
}

// ListenerDecision contains no request or client data.
type ListenerDecision struct {
	At        time.Time `json:"at"`
	Transport string    `json:"transport"`
	Verdict   string    `json:"verdict"`
}

// ActivityStatus covers a single socket lifetime, including config reloads.
// CONNECT admission and WebSocket opens are separate from HTTP requests.
// Intercepted requests enter Requests. Opaque traffic and frames do not.
type ActivityStatus struct {
	Since        time.Time         `json:"since"`
	Through      time.Time         `json:"through"`
	Requests     DecisionCounts    `json:"requests"`
	Tunnels      DecisionCounts    `json:"tunnels"`
	WebSockets   DecisionCounts    `json:"websockets"`
	LastDecision *ListenerDecision `json:"last_decision,omitempty"`
}

// ListenerActivity is owned by one serving socket. Its size is independent
// of the number of clients, profile claims, sessions and requests.
type ListenerActivity struct {
	mu     sync.Mutex
	counts ActivityStatus
	last   ListenerDecision
}

type listenerActivityKey struct{}

// WithContext attaches the socket's counters to its server base context.
func (a *ListenerActivity) WithContext(ctx context.Context) context.Context {
	return context.WithValue(ctx, listenerActivityKey{}, a)
}

// Start marks entry into the accept loop, once per bound listener.
func (a *ListenerActivity) Start() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.counts.Since.IsZero() {
		a.counts.Since = time.Now().UTC()
	}
}

// Stop ends the accept window. Previously accepted connections can still
// report activity, but reading status alone must not extend the window.
func (a *ListenerActivity) Stop() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.counts.Through.IsZero() {
		a.counts.Through = time.Now().UTC()
	}
}

// Snapshot returns a detached copy. There is no observation window before
// serving, so an unstarted socket cannot report a reassuring zero.
func (a *ListenerActivity) Snapshot() *ActivityStatus {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.counts.Since.IsZero() {
		return nil
	}
	out := a.counts
	if out.Through.IsZero() {
		out.Through = time.Now().UTC()
	}
	if !a.last.At.IsZero() {
		last := a.last
		out.LastDecision = &last
	}
	return &out
}

type handlerDecision struct {
	activity  *ListenerActivity
	totals    *DecisionCounts
	transport string
}

func beginDecision(ctx context.Context, transport string) *handlerDecision {
	a, _ := ctx.Value(listenerActivityKey{}).(*ListenerActivity)
	if a == nil {
		return nil
	}
	totals := &a.counts.Requests
	switch transport {
	case TransportConnect:
		totals = &a.counts.Tunnels
	case TransportWS:
		totals = &a.counts.WebSockets
	}
	a.mu.Lock()
	totals.Pending++
	if !a.counts.Through.IsZero() {
		a.counts.Through = time.Now().UTC()
	}
	a.mu.Unlock()
	return &handlerDecision{activity: a, totals: totals, transport: transport}
}

// Record only an explicit refusal here. A pre-send allow can still be
// followed by a response refusal. Allow is observed at the handler's own
// allow counter or successful connection admission.
func (d *handlerDecision) observeRefusal(verdict string) {
	if verdict == config.ActionBlock {
		d.finish(verdict)
	}
}

// cancelBeforeDecision settles the request before the cancellation response.
// A receipt writer can refuse a write on a canceled context or close an
// earlier send intent as allowed. Neither settles the response inspection.
func (d *handlerDecision) cancelBeforeDecision(w http.ResponseWriter) {
	d.finish("")
	writeClientCanceled(w)
}

// refuseDelivery settles an entry when the response is withheld for want of a
// delivery receipt, before the handler can count the sent request as allowed.
// Admission that stopped only because the client left refused nothing.
func (d *handlerDecision) refuseDelivery(ctx context.Context, err error) {
	if errors.Is(err, context.Canceled) && requestClientCanceled(ctx) {
		d.finish("")
		return
	}
	d.finish(config.ActionBlock)
}

// finishResponse settles an entry on the handler's exit. Some refusals,
// including request budget and quarantine, carry only the reason this proxy
// gave the client. Upstream copies of that header are stripped before
// delivery. Malformed input and observe-only annotations are not refusals.
func (d *handlerDecision) finishResponse(h http.Header) {
	if d == nil {
		return
	}
	verdict := ""
	switch blockreason.Reason(h.Get(blockreason.HeaderReason)) {
	case "", blockreason.BadRequest, blockreason.ContractObservedOnly:
	default:
		verdict = config.ActionBlock
	}
	d.finish(verdict)
}

// Each entry is settled once. Deferred cleanup only accounts for exits
// without a known decision, regardless of receipt or logging settings.
func (d *handlerDecision) finish(verdict string) {
	if d == nil {
		return
	}
	a := d.activity
	a.mu.Lock()
	defer a.mu.Unlock()
	if d.totals == nil {
		return
	}
	t := d.totals
	d.totals = nil
	t.Pending--
	now := time.Now().UTC()
	if !a.counts.Through.IsZero() {
		a.counts.Through = now
	}
	switch verdict {
	case config.ActionAllow:
		t.Allowed++
	case config.ActionBlock:
		t.Blocked++
	default:
		t.Unknown++
		return
	}
	a.last = ListenerDecision{At: now, Transport: d.transport, Verdict: verdict}
}

// Front-door refusals do not enter their normal handlers. Exclude probes,
// control paths and unmatched URLs, even while the kill switch is active.
func recordFrontDoorBlock(r *http.Request) {
	var transport string
	switch {
	case r.Method == http.MethodConnect:
		transport = TransportConnect
	case r.URL.IsAbs() && r.URL.Host != "":
		transport = TransportForward
	case r.URL.Path == "/fetch":
		transport = TransportFetch
	case r.URL.Path == "/ws":
		transport = TransportWS
	default:
		return
	}
	beginDecision(r.Context(), transport).finish(config.ActionBlock)
}
