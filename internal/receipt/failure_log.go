// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package receipt

import (
	"sync"
	"time"
)

// FailureSummaryInterval is the minimum time between summaries for one cause.
const FailureSummaryInterval = time.Minute

// FailureLog limits repeated diagnostics during a receipt writer outage.
// The first failure gets a full line. The first repeat after each interval
// reports the number of failures since the previous line.
//
// Keep one log per proxy or MCP log writer. The web proxy resets its log
// when a reload replaces the emitter. MCP writers are not reset, so repeat
// refusals from a replacement emitter share the previous window. The zero
// value is ready to use. A nil log never suppresses.
type FailureLog struct {
	mu  sync.Mutex
	Now func() time.Time // nil means time.Now; tests inject a fake clock
	// states is keyed by the cause label, a small fixed set, so it stays
	// bounded.
	states  map[string]*failureState
	drained bool
}

type failureState struct {
	lastLogged time.Time
	suppressed int
}

// FailureVerdict is what the caller must log for one failure.
type FailureVerdict int

const (
	LogFailureFull    FailureVerdict = iota // log the full line
	SuppressFailure                         // log nothing; counted
	LogFailureSummary                       // log a summary with the count
)

// Observe records a failure and says what to log. Use only fixed cause
// labels so the map stays bounded. A summary includes the current failure.
func (l *FailureLog) Observe(cause string) (FailureVerdict, int) {
	if l == nil {
		return LogFailureFull, 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.drained {
		return LogFailureFull, 0
	}
	now := time.Now
	if l.Now != nil {
		now = l.Now
	}
	t := now()
	st := l.states[cause]
	if st == nil {
		if l.states == nil {
			l.states = make(map[string]*failureState)
		}
		l.states[cause] = &failureState{lastLogged: t}
		return LogFailureFull, 0
	}
	st.suppressed++
	if t.Sub(st.lastLogged) < FailureSummaryInterval {
		return SuppressFailure, 0
	}
	count := st.suppressed
	st.lastLogged = t
	st.suppressed = 0
	return LogFailureSummary, count
}

// Reset forgets what was logged, so the next failure logs in full.
func (l *FailureLog) Reset() {
	if l == nil {
		return
	}
	l.mu.Lock()
	l.states = nil
	l.drained = false
	l.mu.Unlock()
}

// Drain returns only repeats that have not yet appeared in a summary.
// Atomically stop suppressing late failures when the writer leaves
// service. No handler can add a repeat to an already drained window.
func (l *FailureLog) Drain() map[string]int {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.drained = true
	var pending map[string]int
	for cause, state := range l.states {
		if state.suppressed > 0 {
			if pending == nil {
				pending = make(map[string]int)
			}
			pending[cause] = state.suppressed
			state.suppressed = 0
		}
	}
	return pending
}
