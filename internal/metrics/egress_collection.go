// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package metrics

import (
	"sync"
	"time"
)

// EgressResult describes the observation, independently of the action taken.
// Zero, unknown values and incomplete inspections cannot support a clean read.
type EgressResult uint8

const (
	EgressUnverified EgressResult = iota
	EgressClean
	EgressFinding
	EgressFindingIncomplete
)

type collectionCounts struct {
	Interrupted bool   `json:"interrupted"`
	Started     uint64 `json:"checks_started"`
	Finished    uint64 `json:"checks_finished"`
	Findings    uint64 `json:"findings"`
	Incomplete  uint64 `json:"incomplete"`
}

type collectionWindow struct {
	collectionCounts
	Start  time.Time `json:"start"`
	End    time.Time `json:"end"`
	Status string    `json:"status"`
}

type collectionReport struct {
	collectionWindow
	Scope    string            `json:"scope"`
	Previous *collectionWindow `json:"previous_minute,omitempty"`
}

// A local observation is neither proof of site coverage nor a receipt.
// Reserve an obligation before scanning so an absent result cannot look
// like an absence of findings. The collector retains no per-request data.
type egressCollection struct {
	mu             sync.Mutex
	start          time.Time
	now            func() time.Time
	total, current collectionCounts
	transitions    int
	index          time.Duration
	prior          collectionWindow
}

// EgressCheck belongs to one invocation. Copies share the same completion.
type (
	EgressCheck struct{ ticket *checkTicket }
	checkTicket struct {
		owner *egressCollection
		index time.Duration
		done  bool
	}
)

// BeginEgressCheck opens an observation on this metrics instance.
func (m *Metrics) BeginEgressCheck() EgressCheck {
	if m == nil {
		return EgressCheck{}
	}
	return EgressCheck{ticket: &checkTicket{owner: &m.collection, index: m.collection.begin()}}
}

// Keep the lock outside the ticket constructor so the compiler can inline
// BeginEgressCheck and stack-allocate tickets that stay with one caller.
func (c *egressCollection) begin() time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.advance()
	c.total.Started++
	c.current.Started++
	return c.index
}

// Finish records at most one outcome. A late result contributes to the run
// total without retroactively repairing the already closed interval.
func (check EgressCheck) Finish(result EgressResult) {
	t := check.ticket
	if t == nil {
		return
	}
	c := t.owner
	c.mu.Lock()
	defer c.mu.Unlock()
	if t.done {
		return
	}
	t.done = true
	c.advance()
	c.total.finish(result)
	if t.index == c.index {
		c.current.finish(result)
	}
}

func (n *collectionCounts) finish(result EgressResult) {
	n.Finished++
	if result == EgressFinding || result == EgressFindingIncomplete {
		n.Findings++
	}
	if result != EgressFinding && result != EgressClean {
		n.Incomplete++
	}
}

func (n collectionCounts) window(start, end time.Time) collectionWindow {
	status := "unverified"
	if !n.Interrupted && n.Started != 0 && n.Started == n.Finished && n.Incomplete == 0 && end.After(start) {
		status = "checked_no_findings"
		if n.Findings != 0 {
			status = "findings"
		}
	}
	return collectionWindow{collectionCounts: n, Start: start.UTC(), End: end.UTC(), Status: status}
}

// Minute windows are half-open, anchored to process-local initialization.
// Advance lazily in constant space, including across quiet periods.
func (c *egressCollection) advance() time.Time {
	now := time.Now()
	if c.now != nil {
		now = c.now()
	}
	if c.start.IsZero() {
		c.start = now
	}
	index := now.Sub(c.start) / time.Minute
	if index > c.index {
		// A pending check leaves its start minute unverified. The run
		// still owns that check and can account for its eventual result.
		end := c.start.Add(index * time.Minute)
		if index-c.index > 1 {
			c.current = collectionCounts{Interrupted: c.transitions > 0}
		}
		c.prior = c.current.window(end.Add(-time.Minute), end)
		c.index = index
		c.current = collectionCounts{Interrupted: c.transitions > 0}
	}
	return now
}

func (c *egressCollection) snapshot() collectionReport {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.advance()
	r := collectionReport{collectionWindow: c.total.window(c.start, now), Scope: "local_checks"}
	if c.index > 0 {
		previous := c.prior
		r.Previous = &previous
	}
	return r
}

// BeginEgressTransition marks each interval that intersects a configuration
// handoff. The caller defers the returned function across publication.
func (m *Metrics) BeginEgressTransition() func() {
	if m == nil {
		return func() {}
	}
	c := &m.collection
	c.mu.Lock()
	c.advance()
	c.transitions++
	c.total.Interrupted = true
	c.current.Interrupted = true
	c.mu.Unlock()
	return sync.OnceFunc(func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		c.advance()
		c.transitions--
	})
}
