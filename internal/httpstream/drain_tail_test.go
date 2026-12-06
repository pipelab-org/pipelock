// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package httpstream

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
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
