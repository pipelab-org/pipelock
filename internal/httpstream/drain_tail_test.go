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
// receipt tail, and when it returns (zero means it never does).
type tailHandlerPlan struct {
	tail     bool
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
					if tt.plans[index].tail {
						defer BeginReceiptTail(r.Context())()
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
							time.Sleep(plan.finishAt)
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
	BeginReceiptTail(t.Context())()

	gate := &Gate{}
	handler := gate.Wrap(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		end := BeginReceiptTail(r.Context())
		inner := BeginReceiptTail(r.Context())
		if got := gate.tailCount(); got != 1 {
			t.Errorf("nested marks counted %d tails, want 1", got)
		}
		inner() // a no-op: only the outer mark ends the tail
		if got := gate.tailCount(); got != 1 {
			t.Errorf("inner end left %d tails, want 1", got)
		}
		end()
		end() // ending twice is harmless
		if got := gate.tailCount(); got != 0 {
			t.Errorf("tails after end = %d, want 0", got)
		}
	}))
	handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil))
}

func (g *Gate) tailCount() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.tail
}
