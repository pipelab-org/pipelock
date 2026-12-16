// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package metrics

import (
	"math/rand/v2"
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
	shards         [32]collectionShard
	start          time.Time
	now            func() time.Time
	total, current collectionCounts
	transitions    int
	index          time.Duration
	prior          collectionWindow
}

// A check only touches its own shard. Changing the window or reading a
// snapshot takes all shards in order, so each operation sees one interval.
type collectionShard struct {
	mu             sync.Mutex
	total, current collectionCounts
}

func (c *egressCollection) lockAll() {
	for i := range c.shards {
		c.shards[i].mu.Lock()
	}
}

func (c *egressCollection) unlockExcept(keep *collectionShard) {
	for i := range c.shards {
		if &c.shards[i] != keep {
			c.shards[i].mu.Unlock()
		}
	}
}

// EgressCheck belongs to one invocation. Copies share the same completion.
type (
	EgressCheck struct{ ticket *checkTicket }
	checkTicket struct {
		owner *egressCollection
		shard *collectionShard
		index time.Duration
		done  bool
	}
)

// BeginEgressCheck opens an observation on this metrics instance.
func (m *Metrics) BeginEgressCheck() EgressCheck {
	if m == nil {
		return EgressCheck{}
	}
	t := m.collection.begin()
	return EgressCheck{ticket: &t}
}

// Keep the lock outside the ticket constructor so the compiler can inline
// BeginEgressCheck and stack-allocate tickets that stay with one caller.
func (c *egressCollection) begin() checkTicket {
	s := &c.shards[rand.IntN(len(c.shards))] // #nosec G404 -- load distribution only.
	c.lockCurrent(s)
	defer s.mu.Unlock()
	s.total.Started++
	s.current.Started++
	return checkTicket{owner: c, shard: s, index: c.index}
}

// Never upgrade a shard lock in place. On rollover, read the clock
// again under all locks and retain this shard until its update completes.
func (c *egressCollection) lockCurrent(s *collectionShard) {
	s.mu.Lock()
	if !c.start.IsZero() && c.clock().Sub(c.start)/time.Minute <= c.index {
		return
	}
	s.mu.Unlock()
	c.lockAll()
	c.advance()
	c.unlockExcept(s)
}

// Finish records at most one outcome. A late result contributes to the run
// total without retroactively repairing the already closed interval.
func (check EgressCheck) Finish(result EgressResult) {
	t := check.ticket
	if t == nil {
		return
	}
	c := t.owner
	c.lockCurrent(t.shard)
	defer t.shard.mu.Unlock()
	if t.done {
		return
	}
	t.done = true
	t.shard.total.finish(result)
	if t.index == c.index {
		t.shard.current.finish(result)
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

func (c *egressCollection) clock() time.Time {
	if c.now != nil {
		return c.now()
	}
	return time.Now()
}

func (n *collectionCounts) drain(delta *collectionCounts) {
	n.Started += delta.Started
	n.Finished += delta.Finished
	n.Incomplete += delta.Incomplete
	n.Findings += delta.Findings
	*delta = collectionCounts{}
}

// Minute windows are half-open, anchored to process-local initialization.
// Advance lazily in constant space, including across quiet periods.
func (c *egressCollection) advance() time.Time {
	now := c.clock()
	for i := range c.shards {
		c.total.drain(&c.shards[i].total)
		c.current.drain(&c.shards[i].current)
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
	c.lockAll()
	defer c.unlockExcept(nil)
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
	c.lockAll()
	c.advance()
	c.transitions++
	c.total.Interrupted = true
	c.current.Interrupted = true
	c.unlockExcept(nil)
	return sync.OnceFunc(func() {
		c.lockAll()
		defer c.unlockExcept(nil)
		c.advance()
		c.transitions--
	})
}
