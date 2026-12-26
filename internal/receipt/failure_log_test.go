// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package receipt

import (
	"sync"
	"testing"
	"time"
)

func TestFailureLog_Observe(t *testing.T) {
	t.Parallel()
	now := time.Unix(1, 0)
	l := &FailureLog{Now: func() time.Time { return now }}

	if v, n := l.Observe("other"); v != LogFailureFull || n != 0 {
		t.Fatalf("first = (%v, %d), want full line", v, n)
	}
	for i := 0; i < 3; i++ {
		if v, _ := l.Observe("other"); v != SuppressFailure {
			t.Fatalf("repeat %d = %v, want suppressed", i, v)
		}
	}
	// A different cause is its own event and is never hidden by another's.
	if v, _ := l.Observe("durability"); v != LogFailureFull {
		t.Fatalf("new cause = %v, want full line", v)
	}

	now = now.Add(FailureSummaryInterval - time.Nanosecond)
	if v, _ := l.Observe("other"); v != SuppressFailure {
		t.Fatalf("just before the window closes = %v, want suppressed", v)
	}
	now = now.Add(time.Nanosecond)
	v, n := l.Observe("other")
	if v != LogFailureSummary || n != 5 {
		t.Fatalf("window closed = (%v, %d), want summary of 5 (3 + 1 + this one)", v, n)
	}
	// The summary restarts the window.
	if v, _ := l.Observe("other"); v != SuppressFailure {
		t.Fatalf("after summary = %v, want suppressed", v)
	}

	l.Reset()
	if v, _ := l.Observe("other"); v != LogFailureFull {
		t.Fatalf("after reset = %v, want a full line", v)
	}
}

func TestFailureLog_NilNeverSuppresses(t *testing.T) {
	t.Parallel()
	var l *FailureLog
	for i := 0; i < 3; i++ {
		if v, _ := l.Observe("other"); v != LogFailureFull {
			t.Fatalf("nil limiter call %d = %v, want full line", i, v)
		}
	}
	l.Reset()
}

func TestFailureLog_ConcurrentCountsEveryFailure(t *testing.T) {
	t.Parallel()
	now := time.Unix(1, 0)
	l := &FailureLog{Now: func() time.Time { return now }}
	const workers, perWorker = 16, 50

	var wg sync.WaitGroup
	var mu sync.Mutex
	full := 0
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < perWorker; j++ {
				if v, _ := l.Observe("other"); v == LogFailureFull {
					mu.Lock()
					full++
					mu.Unlock()
				}
			}
		}()
	}
	wg.Wait()
	if full != 1 {
		t.Fatalf("full lines = %d, want exactly 1 under concurrency", full)
	}
	now = now.Add(FailureSummaryInterval)
	v, n := l.Observe("other")
	if v != LogFailureSummary || n != workers*perWorker {
		t.Fatalf("summary = (%v, %d), want (%v, %d): the first failure was logged, every other counted once", v, n, LogFailureSummary, workers*perWorker)
	}
}

func TestFailureLog_Drain(t *testing.T) {
	var l FailureLog
	for _, cause := range []string{"first", "second", "third", "first", "second", "first"} {
		l.Observe(cause)
	}
	if got := l.Drain(); len(got) != 2 || got["first"] != 2 || got["second"] != 1 {
		t.Fatalf("pending repeats = %v", got)
	}
	if got := l.Drain(); len(got) != 0 {
		t.Fatalf("drained twice: %v", got)
	}
}
