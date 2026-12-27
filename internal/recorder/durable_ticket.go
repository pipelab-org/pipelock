// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package recorder

import (
	"errors"
	"sync"
)

// ErrDurabilityInherited means a durable append was refused or could not be
// confirmed because an earlier sync on the same evidence stream failed. After
// a failed File.Sync the kernel may report later syncs as successful even
// though the earlier pages were dropped, so nothing after the failure can be
// confirmed as part of an intact chain. It deliberately does not wrap
// ErrDurability: it is a consequence of one storage failure, not a new one,
// and counting it as such would break the fsync/block accounting invariant.
// The stream stays failed until the process starts a new run.
var ErrDurabilityInherited = errors.New("recorder stream durability failed earlier; restart to open a new run")

// DurableTicket is one appended entry whose durability has not yet been
// confirmed. The append position, file generation and chain advance are fixed
// when the ticket is issued; Wait confirms them. Every issued ticket must be
// waited exactly once: tickets on a stream finish in append order, so an
// abandoned ticket would hold back every later one.
type DurableTicket struct {
	r        *Recorder
	state    *SessionState // nil for a single-session (legacy) stream
	session  string
	pending  durableWrite
	prev     *DurableTicket
	next     *DurableTicket // guarded by r.mu; FIFO order of unnotified tickets
	notified bool           // guarded by r.mu
	// Buffered appends following this ticket must not overtake it at a
	// byte-limited observer. The next checkpoint bounds the pending span.
	following []Entry // guarded by r.mu

	// maintenanceDue is fixed at append. Only the append that reached a
	// checkpoint or rotation threshold runs that maintenance and reports its
	// failure, so it cannot fail an earlier confirmed entry.
	maintenanceDue bool

	once     sync.Once
	finished chan struct{}
	err      error
}

// AppendDurableWithReceiptScanPreAdvance appends e, advances the caller's
// chain through advance, and reserves a durability confirmation. It returns
// as soon as the bytes are written, so callers can release their own
// ordering locks before waiting. Wait on the returned ticket before treating
// the entry as recorded.
func (r *Recorder) AppendDurableWithReceiptScanPreAdvance(e Entry, scan *ReceiptScan, advance func()) (*DurableTicket, error) {
	if r.nop {
		if scan != nil && scan.Storage.required {
			return nil, ErrReservation
		}
		if advance != nil {
			advance()
		}
		return completedTicket(nil), nil
	}
	var err error
	scan, err = r.prepareReceiptScan(e, scan)
	if err != nil {
		return nil, err
	}
	r.groupMu.Lock()
	if r.groupSessions == nil {
		r.legacyStarted = true
		r.groupMu.Unlock()
		return r.appendDurableLegacy(e, scan, advance)
	}
	state := r.groupSessions[e.SessionID]
	r.groupMu.Unlock()
	if state == nil {
		return nil, errors.New("recorder: entry session is not an acquired group member")
	}
	// writeMu orders this shard's appends against its other writers; it is not
	// held across the confirmation, which the ticket chain orders instead.
	state.writeMu.Lock()
	defer state.writeMu.Unlock()
	r.groupMu.Lock()
	defer r.groupMu.Unlock()
	if r.groupClosing {
		return nil, errors.New("recorder: receipt group is closing")
	}
	// Reserve the writer before an early checkpoint can yield groupMu.
	// A successful append transfers this reservation to its ticket.
	r.groupWrites.Add(1)
	var ticket *DurableTicket
	defer func() {
		if ticket == nil {
			r.groupWrites.Done()
		}
	}()
	err = r.withGroupSessionLocked(e.SessionID, func() error {
		var appendErr error
		ticket, appendErr = r.appendDurableLocked(e, scan, advance, state)
		return appendErr
	})
	return ticket, err
}

func (r *Recorder) appendDurableLegacy(e Entry, scan *ReceiptScan, advance func()) (*DurableTicket, error) {
	return r.appendDurableLocked(e, scan, advance, nil)
}

// appendDurableLocked writes and reserves one entry on the active stream. For
// a group the caller holds groupMu with state loaded.
func (r *Recorder) appendDurableLocked(e Entry, scan *ReceiptScan, advance func(), state *SessionState) (*DurableTicket, error) {
	// The append, its reservation and the ticket's place in the completion
	// order are fixed in one critical section, so tickets finish in append
	// order even for writers that share no outer lock. The write path refuses
	// a stream whose sync already failed.
	r.mu.Lock()
	defer r.mu.Unlock()
	if state == nil {
		// Close refuses new appends under r.mu before it waits for the
		// outstanding tickets, so a ticket is registered under the same
		// lock, and only while the recorder is open: nothing can join the
		// drain after it started.
		if r.closed {
			return nil, errors.New("recorder is closed")
		}
		r.legacyTickets.Add(1)
	}
	pending, err := r.prepareDurableWriteLocked(e, scan, advance)
	if err != nil {
		if state == nil {
			r.legacyTickets.Done()
		}
		return nil, err
	}
	ticket := &DurableTicket{
		r: r, state: state, session: e.SessionID, pending: pending,
		prev: r.lastDurableTicket, finished: make(chan struct{}),
		maintenanceDue: r.sinceCheckpoint >= r.checkpointThreshold || r.fileEntryCount >= r.cfg.MaxEntriesPerFile,
	}
	if r.lastDurableTicket != nil && !r.lastDurableTicket.notified {
		r.lastDurableTicket.next = ticket
	}
	r.lastDurableTicket = ticket
	if r.firstUnnotifiedTicket == nil {
		r.firstUnnotifiedTicket = ticket
	}
	return ticket, nil
}

func completedTicket(err error) *DurableTicket {
	t := &DurableTicket{finished: make(chan struct{}), err: err}
	t.once.Do(func() { close(t.finished) })
	return t
}

// Wait confirms the ticket's durability, then runs post-record maintenance
// and observer notification in append order. Later calls return the first
// result. A confirmation failure is never turned into success, including for
// tickets that joined a batch whose sync failed or that follow one.
func (t *DurableTicket) Wait() error {
	if t == nil {
		return nil
	}
	t.once.Do(t.complete)
	<-t.finished
	return t.err
}

// afterDurableConfirm is a test seam between a ticket's confirmation and its
// post-record step. Production leaves it a no-op.
var afterDurableConfirm = func() {}

// MaintenanceDue reports that this append itself reached a checkpoint or
// rotation threshold, so Wait's result includes that maintenance.
func (t *DurableTicket) MaintenanceDue() bool { return t != nil && t.maintenanceDue }

func (t *DurableTicket) complete() {
	r := t.r
	err := r.confirmDurableWrite(t.pending)
	afterDurableConfirm()
	if t.prev != nil {
		// A ticket's maintenance and observer callback run after its
		// predecessor's, so observers see entries in chain order and a
		// rotation never runs ahead of an earlier entry's checkpoint.
		<-t.prev.finished
		t.prev = nil
	}
	// Retire every ticket in order, even on a failed sync. Buffered
	// appends behind it can still need an observer notification.
	if t.state == nil {
		err = r.finishDurableWrite(t, err)
	} else {
		r.groupMu.Lock()
		err = r.withGroupSessionLocked(t.session, func() error { return r.finishDurableWrite(t, err) })
		r.groupMu.Unlock()
	}
	if t.state != nil {
		r.groupWrites.Done()
	} else {
		r.legacyTickets.Done()
	}
	t.err = err
	close(t.finished)
}
