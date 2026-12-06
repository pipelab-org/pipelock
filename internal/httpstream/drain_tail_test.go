// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package httpstream

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/testwait"
)

// tailHandlerPlan is one handler a drain meets: whether it has reached its
// receipt tail, whether it also has active child work, and when it returns
// (zero means it never does).
type tailHandlerPlan struct {
	tail     bool
	child    bool
	finishAt time.Duration
}

func TestDrainServerJoinsReceiptTail(t *testing.T) {
	const grace = time.Second
	steady := func(n int, every time.Duration) []tailHandlerPlan {
		plans := make([]tailHandlerPlan, n)
		for i := range plans {
			plans[i] = tailHandlerPlan{tail: true, finishAt: time.Duration(i+1) * every}
		}
		return plans
	}
	tests := []struct {
		name        string
		plans       []tailHandlerPlan
		graceOnCtx  bool
		wantErr     string // empty means the drain must succeed
		wantElapsed time.Duration
	}{
		{
			name: "slow tail that keeps finishing outlasts the grace period", plans: steady(5, 800*time.Millisecond),
			graceOnCtx: true, wantElapsed: 4 * time.Second,
		},
		{
			name:       "tail that stops finishing fails after one stall period",
			plans:      []tailHandlerPlan{{tail: true, finishAt: 500 * time.Millisecond}, {tail: true}, {tail: true}},
			graceOnCtx: true, wantErr: "2 handlers still emitting receipts after 1s, none finished in the last 1s", wantElapsed: 2 * time.Second,
		},
		{
			name: "tail that keeps finishing still stops at the limit", plans: steady(20, 900*time.Millisecond),
			graceOnCtx: true, wantErr: "8 handlers still emitting receipts at the 10s limit", wantElapsed: 11 * time.Second,
		},
		{
			name:       "handler still waiting on the network fails at the grace period",
			plans:      []tailHandlerPlan{{tail: false}},
			graceOnCtx: true, wantErr: context.DeadlineExceeded.Error(), wantElapsed: grace,
		},
		{
			name:       "one handler off the tail keeps the whole drain strict",
			plans:      []tailHandlerPlan{{tail: true, finishAt: 1500 * time.Millisecond}, {tail: false}},
			graceOnCtx: true, wantErr: context.DeadlineExceeded.Error(), wantElapsed: grace,
		},
		{
			name:       "active child work keeps the whole drain strict even when handlers are in tail",
			plans:      []tailHandlerPlan{{tail: true, child: true, finishAt: 1500 * time.Millisecond}},
			graceOnCtx: true, wantErr: context.DeadlineExceeded.Error(), wantElapsed: grace,
		},
		{
			name:       "a drain context without a grace period keeps the strict deadline",
			plans:      []tailHandlerPlan{{tail: true, finishAt: 1500 * time.Millisecond}},
			graceOnCtx: false, wantErr: context.DeadlineExceeded.Error(), wantElapsed: grace,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				gate := &Gate{}
				releases := make([]chan struct{}, len(tt.plans))
				for i := range releases {
					releases[i] = make(chan struct{})
				}
				handler := gate.Wrap(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
					index, err := strconv.Atoi(strings.TrimPrefix(r.URL.Path, "/"))
					if err != nil {
						t.Error(err)
						return
					}
					if tt.plans[index].child {
						finishChild, ok := Begin(r.Context())
						if !ok {
							t.Error("child refused before close")
							return
						}
						defer finishChild()
					}
					if tt.plans[index].tail {
						BeginReceiptTail(r.Context())
					}
					<-releases[index]
				}))
				var running sync.WaitGroup
				for i, plan := range tt.plans {
					running.Go(func() {
						handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/"+strconv.Itoa(i), nil))
					})
					if plan.finishAt > 0 {
						running.Go(func() {
							<-time.After(plan.finishAt) // virtual time inside synctest
							close(releases[i])
						})
					}
				}
				synctest.Wait()

				var ctx context.Context
				var cancel context.CancelFunc
				if tt.graceOnCtx {
					ctx, cancel = DrainContext(grace, nil)
				} else {
					ctx, cancel = context.WithTimeout(t.Context(), grace)
				}
				defer cancel()
				gs := GatedServer{Server: &http.Server{Handler: handler, ReadHeaderTimeout: time.Second}, Gate: gate}
				start := time.Now()
				err := DrainServer(ctx, gs)
				elapsed := time.Since(start)

				switch {
				case tt.wantErr == "" && err != nil:
					t.Fatalf("drain = %v, want success", err)
				case tt.wantErr != "" && err == nil:
					t.Fatalf("drain succeeded, want %q", tt.wantErr)
				case tt.wantErr != "":
					if !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), tt.wantErr) {
						t.Fatalf("drain = %v, want a deadline error containing %q", err, tt.wantErr)
					}
				}
				if elapsed != tt.wantElapsed {
					t.Errorf("drain took %s, want %s", elapsed, tt.wantElapsed)
				}
				for i, plan := range tt.plans {
					if plan.finishAt == 0 {
						close(releases[i])
					}
				}
				running.Wait()
			})
		})
	}
}

func TestBeginReceiptTailOutsideGateAndNested(t *testing.T) {
	// No gate: the mark is a harmless no-op.
	BeginReceiptTail(t.Context())

	gate := &Gate{}
	var staleCtx context.Context
	handler := gate.Wrap(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		staleCtx = r.Context()
		BeginReceiptTail(r.Context())
		BeginReceiptTail(r.Context())
		if got := gate.tailCount(); got != 1 {
			t.Errorf("repeated marks counted %d tails, want 1", got)
		}
		// Trailing work in the same handler (for example warning summaries or
		// WebSocket close receipts) stays marked until ServeHTTP returns.
		defer func() {
			if got := gate.tailCount(); got != 1 {
				t.Errorf("tails during trailing defer = %d, want 1", got)
			}
		}()
	}))
	handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil))
	if got := gate.tailCount(); got != 0 {
		t.Errorf("tails after handler return = %d, want 0", got)
	}
	// A stale context cannot re-mark or leak g.tail after the handler has left.
	BeginReceiptTail(staleCtx)
	if got := gate.tailCount(); got != 0 {
		t.Errorf("tails after stale mark = %d, want 0", got)
	}
}

func TestDrainServerReceiptTailRetryAfterFailureStaysIncomplete(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const grace = time.Second
		gate := &Gate{}
		release := make(chan struct{})
		handler := gate.Wrap(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			BeginReceiptTail(r.Context())
			<-release
		}))
		var running sync.WaitGroup
		running.Go(func() {
			handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil))
		})
		synctest.Wait()

		gs := GatedServer{Server: &http.Server{Handler: handler, ReadHeaderTimeout: time.Second}, Gate: gate}
		first, cancelFirst := DrainContext(grace, nil)
		defer cancelFirst()
		if err := DrainServer(first, gs); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("stalled tail drain = %v, want deadline", err)
		}

		// Even after the stalled handler finishes, a retry must stay incomplete.
		close(release)
		running.Wait()
		retry, cancelRetry := DrainContext(grace, nil)
		defer cancelRetry()
		if err := DrainServer(retry, gs); !errors.Is(err, ErrEarlierDrainIncomplete) {
			t.Fatalf("retry after stalled tail drain = %v, want %v", err, ErrEarlierDrainIncomplete)
		}
	})
}

func (g *Gate) tailCount() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.tail
}

// A join timer that fires after the last handler already finished must not
// report a timeout. White-box: the handler count is already zero and the
// progress channel closed when the stall timer fires.
func TestJoinReceiptTailRechecksWorkWhenTimerFires(t *testing.T) {
	cases := []struct {
		name         string
		stall, limit time.Duration
	}{
		{name: "stall timer", stall: time.Second, limit: 10 * time.Second},
		{name: "cap timer", stall: 10 * time.Second, limit: time.Second},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// The scheduler decides whether the join reaches its timer case
			// before the handler's exit is visible, so repeat to exercise both.
			for range 50 {
				synctest.Test(t, func(t *testing.T) {
					gate := &Gate{handlers: 1, tail: 1}
					ref := &handlerRef{gate: gate, inTail: true}
					errc := make(chan error, 1)
					go func() { errc <- gate.joinReceiptTail(tc.stall, tc.limit) }()
					synctest.Wait() // join is parked on progress, stall and cap
					// Hold the lock across the timer instant, then finish the
					// handler under that same lock (leaveHandler's body). The
					// timer has fired by then, so whichever case the join
					// picks, it can only learn the work is done by rechecking.
					gate.mu.Lock()
					<-time.After(time.Second) // virtual time inside synctest
					runtime.Gosched()
					ref.left = true
					gate.handlers--
					ref.inTail = false
					gate.tail--
					gate.workFinishedLocked()
					gate.mu.Unlock()
					if err := <-errc; err != nil {
						t.Fatalf("join = %v, want success once the last handler finished", err)
					}
				})
			}
		})
	}
}

// net/http writes a chunked body's final chunk and trailers after ServeHTTP
// returns, which is after the gate stops counting the handler. A drain that
// joined that handler must let the response finish before it closes the
// connection, or the client sees a truncated body while shutdown reports
// success.
func TestDrainServerJoinedTailFinishesChunkedResponse(t *testing.T) {
	const grace = 100 * time.Millisecond
	// atDeadline releases the handler as the grace period ends, the moment
	// a drain decides between closing and joining; that is where a missing
	// finish wait truncates the response. Otherwise the handler is released
	// only after the drain has entered the receipt-tail join.
	for _, atDeadline := range []bool{true, false} {
		for range 10 {
			drainJoinedChunkedResponse(t, grace, atDeadline)
		}
	}
}

func drainJoinedChunkedResponse(t *testing.T, grace time.Duration, atDeadline bool) {
	t.Helper()
	gate := &Gate{}
	started := make(chan struct{})
	release := make(chan struct{})
	handler := gate.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Trailer", "X-Receipt")
		_, _ = io.WriteString(w, "delivered")
		w.(http.Flusher).Flush()
		BeginReceiptTail(r.Context())
		close(started)
		<-release // outlast the grace period, as a queued receipt scan does
		w.Header().Set("X-Receipt", "done")
	}))
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: handler, ReadHeaderTimeout: time.Second}
	go func() { _ = srv.Serve(ln) }()

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+ln.Addr().String()+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	<-started
	// Start the grace period only once the handler is parked, so setup time
	// cannot use it up and let the handler finish before the drain begins.
	// Take the start time first so a stall here cannot shorten the
	// measured drain below the grace period.
	drainStart := time.Now()
	ctx, cancel := DrainContext(grace, nil)
	defer cancel()
	if atDeadline {
		go func() {
			<-ctx.Done()
			close(release)
		}()
	}
	drained := make(chan error, 1)
	go func() { drained <- DrainServer(ctx, GatedServer{Server: srv, Gate: gate}) }()
	if !atDeadline {
		// The join creates its progress channel; release the handler only
		// once the drain is waiting there, past the grace period.
		testwait.For(t, 10*time.Second, func() bool {
			gate.mu.Lock()
			defer gate.mu.Unlock()
			return gate.progress != nil
		}, "drain to enter the receipt-tail join")
		close(release)
	}
	body, readErr := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if drainErr := <-drained; drainErr != nil {
		t.Fatalf("drain = %v, want success", drainErr)
	}
	// The handler was still counted when the grace period ended, so the
	// drain had to outlast it; a drain that met no handler returns at once.
	if took := time.Since(drainStart); took < grace {
		t.Fatalf("drain took %s, want at least the %s grace period", took, grace)
	}
	if readErr != nil || string(body) != "delivered" || resp.Trailer.Get("X-Receipt") != "done" {
		t.Fatalf("response body %q trailer %q err %v, want the complete response", body, resp.Trailer.Get("X-Receipt"), readErr)
	}
}
