// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package httpstream

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/ael"
)

// Gate counts handlers and their asynchronous receipt-producing work. Its zero
// value is ready to use. Closing admission and observing work share one lock.
//
// Handlers and child work are counted apart so unread connections can be
// forgiven without losing receipt-producing work. Hijacked handlers remain
// counted until ServeHTTP returns, including its deferred outcome receipts.
type Gate struct {
	mu          sync.Mutex
	closed      bool
	failed      bool // an earlier drain of this server did not complete
	handlers    int
	children    int
	tail        int           // handlers that have only receipt emission left
	progress    chan struct{} // closed when counted work finishes, then replaced
	idle        chan struct{}
	draining    bool
	hijackCtx   context.Context
	stopHijacks context.CancelFunc
}

type gateContextKey struct{}

type handlerContextKey struct{}

// handlerRef is one counted handler's place in its gate. inTail and left are
// guarded by the gate's lock.
type handlerRef struct {
	gate   *Gate
	inTail bool
	left   bool
}

// Wrap fences the outermost handler and makes its gate available to child work.
// A nil handler retains net/http.Server's DefaultServeMux behavior.
func (g *Gate) Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !g.enterHandler() {
			w.Header().Set("Connection", "close")
			http.Error(w, "proxy shutting down", http.StatusServiceUnavailable)
			return
		}
		ref := &handlerRef{gate: g}
		defer g.leaveHandler(ref)
		handler := next
		if handler == nil {
			handler = http.DefaultServeMux
		}
		ctx := context.WithValue(r.Context(), gateContextKey{}, g)
		ctx = context.WithValue(ctx, handlerContextKey{}, ref)
		if hijacker := findHijacker(w); hijacker != nil {
			var cancel context.CancelFunc
			ctx, cancel = context.WithCancel(ctx)
			defer cancel()
			tracked := &hijackWriter{ResponseWriter: w, hijacker: hijacker, ctx: ctx, cancel: cancel}
			defer tracked.finish()
			w = tracked
			if flusher, ok := tracked.ResponseWriter.(http.Flusher); ok {
				w = struct {
					*hijackWriter
					http.Flusher
				}{tracked, flusher}
			}
		}
		handler.ServeHTTP(w, r.WithContext(ctx))
	})
}

// findHijacker follows the Unwrap chain that http.ResponseController follows,
// so a wrapper that hides Hijack behind Unwrap cannot take a protocol switch
// past the gate.
func findHijacker(w http.ResponseWriter) http.Hijacker {
	for {
		if hijacker, ok := w.(http.Hijacker); ok {
			return hijacker
		}
		unwrapper, ok := w.(interface{ Unwrap() http.ResponseWriter })
		if !ok {
			return nil
		}
		w = unwrapper.Unwrap()
	}
}

// hijackWriter tracks both direct and library-initiated protocol switches.
// Unwrap retains ResponseController access to the underlying writer's methods.
// Cancellation starts before Hijack, so a switch racing shutdown cannot escape.
type hijackWriter struct {
	http.ResponseWriter
	hijacker     http.Hijacker
	ctx          context.Context
	cancel       context.CancelFunc
	lifetime     context.Context
	stopLifetime context.CancelFunc
	stopCancel   func() bool
	stopClose    func() bool
}

func (w *hijackWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *hijackWriter) FlushError() error {
	return http.NewResponseController(w.ResponseWriter).Flush()
}

func (w *hijackWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	if w.lifetime == nil {
		w.lifetime, w.stopLifetime = hijackContext(w.ctx)
		w.stopCancel = context.AfterFunc(w.lifetime, w.cancel)
	}
	conn, buffered, err := w.hijacker.Hijack()
	if err != nil {
		// No protocol switch happened, so a handler that falls back to an
		// ordinary response keeps the normal drain grace.
		w.finish()
		w.lifetime, w.stopCancel, w.stopLifetime = nil, nil, nil
		return conn, buffered, err
	}
	w.stopClose = context.AfterFunc(w.lifetime, func() { _ = conn.Close() })
	return conn, buffered, err
}

func (w *hijackWriter) finish() {
	if w.stopClose != nil {
		w.stopClose()
	}
	if w.stopCancel != nil {
		w.stopCancel()
	}
	if w.stopLifetime != nil {
		w.stopLifetime()
	}
}

// Begin registers work before starting it. The returned function must run after
// its last possible receipt emission. A closed gate refuses registration; the
// caller must then start no work. Without a server gate, Begin is a no-op.
func Begin(ctx context.Context) (finish func(), admitted bool) {
	g, _ := ctx.Value(gateContextKey{}).(*Gate)
	if g == nil {
		return func() {}, true
	}
	if !g.enterChild() {
		return nil, false
	}
	return g.leaveChild, true
}

// BeginReceiptTail marks the calling handler as done with network I/O: from
// here it only scans, signs and appends local receipts until ServeHTTP returns.
// A drain that outlasts its grace period joins handlers that are all in this
// state instead of abandoning their receipts. The mark lasts until the handler
// leaves the gate, so trailing receipts and cleanup defers stay covered and
// cannot flicker out of tail state or reset the stall timer before the handler
// finishes. Outside a gated handler, after the handler has returned, and for a
// handler already marked, it is a no-op.
func BeginReceiptTail(ctx context.Context) {
	h, _ := ctx.Value(handlerContextKey{}).(*handlerRef)
	if h == nil {
		return
	}
	g := h.gate
	g.mu.Lock()
	defer g.mu.Unlock()
	if h.left || h.inTail {
		return
	}
	h.inTail = true
	g.tail++
}

func (g *Gate) enterHandler() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return false
	}
	g.handlers++
	return true
}

func (g *Gate) leaveHandler(h *handlerRef) {
	g.mu.Lock()
	defer g.mu.Unlock()
	h.left = true
	g.handlers--
	if h.inTail {
		h.inTail = false
		g.tail--
	}
	g.workFinishedLocked()
}

func (g *Gate) enterChild() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return false
	}
	g.children++
	return true
}

func (g *Gate) leaveChild() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.children--
	g.workFinishedLocked()
}

// workFinishedLocked wakes anything waiting on counted work. Callers hold g.mu.
func (g *Gate) workFinishedLocked() {
	if g.progress != nil {
		close(g.progress)
		g.progress = nil
	}
	if g.handlers+g.children == 0 && g.idle != nil {
		close(g.idle)
	}
}

// close stops admission and reports the handlers and child work still running,
// with a channel that closes once all work finishes.
func (g *Gate) close() (handlers, children int, idle <-chan struct{}) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.closed = true
	if g.handlers+g.children != 0 && g.idle == nil {
		g.idle = make(chan struct{})
	}
	return g.handlers, g.children, g.idle
}

// hijackContext derives a lifetime canceled when this listener starts draining.
// Call before hijacking, close both sockets on cancellation, and cancel the
// returned context when the handler returns. Without a gate it follows ctx.
func hijackContext(ctx context.Context) (context.Context, context.CancelFunc) {
	lifetime, cancel := context.WithCancel(ctx)
	g, _ := ctx.Value(gateContextKey{}).(*Gate)
	if g == nil {
		return lifetime, cancel
	}
	g.mu.Lock()
	if g.draining {
		g.mu.Unlock()
		cancel()
		return lifetime, cancel
	}
	if g.hijackCtx == nil {
		g.hijackCtx, g.stopHijacks = context.WithCancel(context.Background())
	}
	stop := context.AfterFunc(g.hijackCtx, cancel)
	g.mu.Unlock()
	return lifetime, func() { stop(); cancel() }
}

// StopHijacks cancels existing and future hijack lifetimes. Call it on every
// listener before joining any one of them when listeners share a grace period.
func (g *Gate) StopHijacks() {
	g.mu.Lock()
	g.draining = true
	cancel := g.stopHijacks
	g.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// WithCapacityGrace lets an admitted HTTP request settle after capacity stop.
// At the cutoff, cancel upstream I/O and expire socket reads and writes.
func WithCapacityGrace(ctx context.Context, w http.ResponseWriter, lease *ael.Lease, grace time.Duration) (context.Context, func()) {
	if lease == nil {
		return ctx, func() {}
	}
	return withCapacityGrace(ctx, w, grace, lease.OnStopAfter)
}

// WithCapacityStop bounds listener work that does not hold a native lease.
func WithCapacityStop(ctx context.Context, w http.ResponseWriter, capacity *ael.Capacity, grace time.Duration) (context.Context, func()) {
	if capacity == nil {
		return ctx, func() {}
	}
	return withCapacityGrace(ctx, w, grace, capacity.OnStopAfter)
}

func withCapacityGrace(ctx context.Context, w http.ResponseWriter, grace time.Duration, onStopAfter func(time.Duration, func()) func()) (context.Context, func()) {
	ctx, cancel := context.WithCancelCause(ctx)
	stop := onStopAfter(grace, func() {
		cancel(ael.ErrCapacity)
		if w != nil {
			controller := http.NewResponseController(w)
			deadline := time.Now()
			_ = controller.SetReadDeadline(deadline)
			_ = controller.SetWriteDeadline(deadline)
		}
	})
	return ctx, func() {
		stop()
		cancel(nil)
	}
}

// GatedServer pairs a server with the gate wrapping its outermost handler.
type GatedServer struct {
	Server *http.Server
	Gate   *Gate
}

// DrainContext times out ordinary shutdown. A native evidence capacity stop
// disarms the timeout so streams can close and the gate can join deferred
// evidence work before the recorder seals.
func DrainContext(timeout time.Duration, capacityStopped <-chan struct{}) (context.Context, context.CancelFunc) {
	if capacityStopped == nil {
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		return context.WithValue(ctx, drainGraceKey{}, timeout), cancel
	}
	select {
	case <-capacityStopped:
		return context.WithCancel(context.Background())
	default:
	}
	ctx, cancel := context.WithCancelCause(context.Background())
	timer := time.AfterFunc(timeout, func() {
		select {
		case <-capacityStopped:
		default:
			cancel(context.DeadlineExceeded)
		}
	})
	return context.WithValue(drainTimeoutContext{ctx}, drainGraceKey{}, timeout), func() {
		timer.Stop()
		cancel(context.Canceled)
	}
}

// drainGraceKey carries the grace period a DrainContext was built with, which
// also sizes how long a drain waits on receipts that are still being emitted.
type drainGraceKey struct{}

// receiptTailLimitGraces caps a drain's wait on in-flight receipts at this many
// grace periods after the initial one: 55 s in all with the 5 s default. A
// joined drain then gives connections at most one more grace period to finish
// writing their responses, normally milliseconds. One that stalls or hits the
// cap is incomplete either way; the scanner's own close wait can then add up
// to 30 s, still under systemd's 90 s default stop timeout.
const receiptTailLimitGraces = 10

// The timeout is conditional, so Deadline cannot promise a time. Preserve
// context.DeadlineExceeded for callers that distinguish timeouts from cancellation.
type drainTimeoutContext struct{ context.Context }

func (ctx drainTimeoutContext) Err() error {
	return context.Cause(ctx.Context)
}

// DrainServer joins handlers and registered child work within ctx. net/http
// keeps unread and partial-header connections in StateNew for five seconds
// (Go issue 22682). A deadline with no receipt-producing work is therefore a
// complete drain: close the stragglers after fencing any late handler entry.
// Hijack lifetimes are canceled before Shutdown; all handlers and registered
// child work must finish within ctx. Running work or any other
// shutdown error remains incomplete. Failed graceful shutdowns force-close
// connections, but never claim the outstanding work ended.
func DrainServer(ctx context.Context, gs GatedServer) error {
	gs.Gate.StopHijacks()
	return gs.Gate.settle(drainOnce(ctx, gs))
}

// DrainServers drains every server at once under ctx, so a listener still
// accepting while another drains cannot admit work the shared deadline then
// abandons. The result holds each server's error at its index.
func DrainServers(ctx context.Context, servers []GatedServer) []error {
	errs := make([]error, len(servers))
	var wg sync.WaitGroup
	for i, gs := range servers {
		wg.Go(func() { errs[i] = DrainServer(ctx, gs) })
	}
	wg.Wait()
	return errs
}

// ErrEarlierDrainIncomplete reports that an earlier drain of the same server
// gave up with work still running. A failed drain force-closes connections, so
// a later Shutdown can succeed while that work still owes receipts.
var ErrEarlierDrainIncomplete = errors.New("an earlier drain of this listener did not complete")

// drainStatus reports the counted work still running and whether every
// remaining handler has only receipt emission left with no child work running.
func (g *Gate) drainStatus() (remaining int, onlyTail bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.handlers + g.children, g.handlers > 0 && g.handlers == g.tail && g.children == 0
}

// joinReceiptTail waits for all counted work. Each finished handler restarts
// the stall timer, so a queue of slow receipts that keeps draining is waited
// on, while receipts that stop completing fail after one stall period. The
// limit bounds the whole wait. Admission is closed, so the work only shrinks.
func (g *Gate) joinReceiptTail(stall, limit time.Duration) error {
	stalled := time.NewTimer(stall)
	defer stalled.Stop()
	deadline := time.NewTimer(limit)
	defer deadline.Stop()
	start := time.Now()
	for {
		g.mu.Lock()
		remaining := g.handlers + g.children
		if remaining == 0 {
			g.mu.Unlock()
			return nil
		}
		if g.progress == nil {
			g.progress = make(chan struct{})
		}
		progress := g.progress
		g.mu.Unlock()
		select {
		case <-progress:
			stalled.Reset(stall)
		case <-stalled.C:
			// A handler may have finished as the timer fired, and select
			// picks among ready cases at random.
			select {
			case <-progress:
				stalled.Reset(stall)
				continue
			default:
			}
			if remaining = g.remaining(); remaining == 0 {
				return nil
			}
			return fmt.Errorf("%d handlers still emitting receipts after %s, none finished in the last %s: %w", remaining, time.Since(start).Round(time.Millisecond), stall, context.DeadlineExceeded)
		case <-deadline.C:
			if remaining = g.remaining(); remaining == 0 {
				return nil
			}
			return fmt.Errorf("%d handlers still emitting receipts at the %s limit: %w", remaining, limit, context.DeadlineExceeded)
		}
	}
}

// remaining reports the counted work still running.
func (g *Gate) remaining() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.handlers + g.children
}

// closeAfterJoin lets net/http finish responses whose handlers have already
// returned, such as the final chunk of a chunked body, which it writes after
// ServeHTTP and so after the gate stops counting the handler. The wait is
// bounded by one grace period; anything left is then force-closed.
func closeAfterJoin(srv *http.Server, grace time.Duration) {
	if grace > 0 {
		ctx, cancel := context.WithTimeout(context.Background(), grace)
		_ = srv.Shutdown(ctx)
		cancel()
	}
	_ = srv.Close()
}

// settle records a failed drain and keeps every later drain of the same server
// incomplete, so a retry cannot report a run complete that an earlier attempt
// could not finish.
func (g *Gate) settle(err error) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if err != nil {
		g.failed = true
		return err
	}
	if g.failed {
		return ErrEarlierDrainIncomplete
	}
	return nil
}

func drainOnce(ctx context.Context, gs GatedServer) error {
	err := gs.Server.Shutdown(ctx)
	handlers, children, idle := gs.Gate.close()
	if err == nil && handlers+children != 0 {
		select {
		case <-idle:
		case <-ctx.Done():
			err = ctx.Err()
		}
	}
	if errors.Is(err, context.DeadlineExceeded) {
		grace, _ := ctx.Value(drainGraceKey{}).(time.Duration)
		remaining, onlyTail := gs.Gate.drainStatus()
		if remaining == 0 {
			closeAfterJoin(gs.Server, grace)
			return nil
		}
		if grace > 0 && onlyTail {
			// The grace period bounds work that waits on a peer. These handlers
			// wait on nothing: their responses are delivered and each has only
			// its receipts left, so cutting them off would drop receipts the run
			// already owes. Keep their connections, join them, and fail closed
			// only if they stop making progress or exceed the limit.
			if err = gs.Gate.joinReceiptTail(grace, receiptTailLimitGraces*grace); err == nil {
				closeAfterJoin(gs.Server, grace)
				return nil
			}
		}
	}
	if err != nil {
		_ = gs.Server.Close()
	}
	return err
}
