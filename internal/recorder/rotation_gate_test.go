//go:build (unix && !aix) || windows

// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package recorder

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/testwait"
)

// heldRotation is a size rotation stopped inside its wait for the old file's
// syncs: the rotating write holds its sequence and the append lock.
type heldRotation struct {
	rec         *Recorder
	session     string
	pending     *DurableTicket
	rotating    chan error
	gateEntered chan struct{}
	unblock     func()
}

// startHeldRotation fills a file, holds the sync of one pending entry on it
// (failing that sync with syncErr when set), and starts the write that must
// rotate. It returns once the rotating write holds the append lock.
func startHeldRotation(t *testing.T, syncErr error) *heldRotation {
	t.Helper()
	rec := newTestRecorderForAcquire(t)
	session, err := AcquireRunSession(rec, "proxy")
	if err != nil {
		t.Fatal(err)
	}
	pad := map[string]string{"pad": strings.Repeat("a", 900_000)}
	big := func() Entry { return Entry{SessionID: session, Type: "test", Detail: pad} }

	// Fill the first file until one more padded entry cannot fit.
	if err := rec.RecordDurable(big()); err != nil {
		t.Fatal(err)
	}
	line := currentFileSize(t, rec)
	for currentFileSize(t, rec)+line <= MaxEvidenceReadFileBytes {
		if err := rec.RecordDurable(big()); err != nil {
			t.Fatal(err)
		}
	}

	h := &heldRotation{rec: rec, session: session, rotating: make(chan error, 1), gateEntered: make(chan struct{}, 1)}
	release := make(chan struct{})
	released := false
	h.unblock = func() {
		if !released {
			released = true
			close(release)
		}
	}
	t.Cleanup(h.unblock)
	syncStarted := make(chan struct{}, 1)
	rec.mu.Lock()
	oldFile := rec.file
	rec.fileSync = func(f *os.File) error {
		if f == oldFile {
			select {
			case syncStarted <- struct{}{}:
			default:
			}
			<-release
			if syncErr != nil {
				return syncErr
			}
		}
		return f.Sync()
	}
	rec.rotationWaitHook = func() {
		select {
		case h.gateEntered <- struct{}{}:
		default:
		}
	}
	rec.mu.Unlock()

	h.pending, err = rec.AppendDurableWithReceiptScanPreAdvance(Entry{SessionID: session, Type: "test", Summary: "pending"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		h.unblock()
		_ = h.pending.Wait()
	})
	select {
	case <-syncStarted:
	case <-time.After(testwait.Deadline(5 * time.Second)):
		t.Fatal("old file sync never started")
	}
	go func() { h.rotating <- rec.RecordDurable(big()) }()
	probe, err := os.OpenFile(filepath.Join(rec.Dir(), AppendLockFileName), os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = probe.Close() })
	testwait.For(t, 5*time.Second, func() bool {
		lockErr := lockEvidenceAppend(probe)
		if lockErr == nil {
			_ = unlockEvidenceAppend(probe)
			return false
		}
		return errors.Is(lockErr, errAppendLockBusy)
	}, "the rotating write never held the append lock while waiting for the old file")
	return h
}

// startArriving starts a write during the held rotation and returns once it
// is waiting at the rotation gate. A write that finishes first took a
// sequence during the rotation.
func (h *heldRotation) startArriving(t *testing.T) chan error {
	t.Helper()
	arriving := make(chan error, 1)
	go func() {
		arriving <- h.rec.RecordDurable(Entry{SessionID: h.session, Type: "test", Summary: "after rotation"})
	}()
	select {
	case <-h.gateEntered:
	case err := <-arriving:
		// Tickets complete in append order, so the pending one is waited first.
		h.unblock()
		_ = h.pending.Wait()
		rotationErr := waitForDone(t, h.rotating, "rotating entry")
		t.Fatalf("a write arriving during the rotation finished before it: %v (rotation: %v)", err, rotationErr)
	case <-time.After(testwait.Deadline(30 * time.Second)):
		t.Fatal("a write arriving during the rotation neither waited nor finished")
	}
	return arriving
}

// A size rotation waits for the old file's syncs while holding the append
// lock, and the wait releases r.mu. A write that arrives then must wait for the
// rotation before it takes a sequence: otherwise it takes the rotating entry's
// sequence and fails at the bounded append lock after its caller advanced.
func TestSizeRotationHoldsArrivingWritesBeforeTheyTakeASequence(t *testing.T) {
	h := startHeldRotation(t, nil)
	arriving := h.startArriving(t)
	h.unblock()
	if err := h.pending.Wait(); err != nil {
		t.Fatalf("pending entry: %v", err)
	}
	if err := waitForDone(t, h.rotating, "rotating entry"); err != nil {
		t.Fatalf("rotating entry: %v", err)
	}
	if err := waitForDone(t, arriving, "arriving entry"); err != nil {
		t.Fatalf("arriving entry: %v", err)
	}

	entries, files := readSessionFiles(t, h.rec.Dir(), h.session)
	if files < 2 {
		t.Fatalf("expected a size rotation, found %d file(s)", files)
	}
	if err := VerifyChain(entries); err != nil {
		t.Fatalf("chain: %v", err)
	}
	if last := entries[len(entries)-1]; last.Summary != "after rotation" {
		t.Fatalf("last entry = %q, want the write that arrived during the rotation", last.Summary)
	}
}

// When the old file's sync fails during the rotation, a write waiting at the
// gate wakes and refuses with the inherited durability failure instead of
// hanging or chaining onto the unconfirmed prefix.
func TestFailedRotationSyncReleasesWaitingWritesWithAnError(t *testing.T) {
	h := startHeldRotation(t, errors.New("injected sync failure"))
	arriving := h.startArriving(t)
	h.unblock()
	if err := h.pending.Wait(); !errors.Is(err, ErrDurability) {
		t.Fatalf("pending entry: %v, want ErrDurability", err)
	}
	// The rotating write was appended before the failure surfaced, so it can
	// never be confirmed either.
	if err := waitForDone(t, h.rotating, "rotating entry"); !errors.Is(err, ErrDurability) && !errors.Is(err, ErrDurabilityInherited) {
		t.Fatalf("rotating entry: %v, want a durability failure", err)
	}
	if err := waitForDone(t, arriving, "arriving entry"); !errors.Is(err, ErrDurabilityInherited) {
		t.Fatalf("arriving entry: %v, want ErrDurabilityInherited", err)
	}
	entries, _ := readSessionFiles(t, h.rec.Dir(), h.session)
	for _, e := range entries {
		if e.Summary == "after rotation" {
			t.Fatal("a write was recorded after the stream's sync failed")
		}
	}
}

// A checkpoint takes a sequence too, so it waits for a rotation in progress.
func TestCheckpointWaitsForRotationInProgress(t *testing.T) {
	rec := newTestRecorderForAcquire(t)
	session, err := AcquireRunSession(rec, "proxy")
	if err != nil {
		t.Fatal(err)
	}
	if err := rec.Record(Entry{SessionID: session, Type: "test", Summary: "first"}); err != nil {
		t.Fatal(err)
	}
	gateEntered := make(chan struct{}, 1)
	endRotationOnCleanup(t, rec)
	rec.mu.Lock()
	rec.rotating = true
	rec.rotationWaitHook = func() {
		select {
		case gateEntered <- struct{}{}:
		default:
		}
	}
	rec.mu.Unlock()
	done := make(chan error, 1)
	go func() {
		rec.mu.Lock()
		defer rec.mu.Unlock()
		done <- rec.checkpointLocked()
	}()
	select {
	case <-gateEntered:
	case err := <-done:
		t.Fatalf("checkpoint ran during a rotation: %v", err)
	case <-time.After(testwait.Deadline(30 * time.Second)):
		t.Fatal("checkpoint neither waited nor finished")
	}
	rec.mu.Lock()
	rec.rotating = false
	rec.durableCond.Broadcast()
	rec.mu.Unlock()
	if err := waitForDone(t, done, "checkpoint after rotation"); err != nil {
		t.Fatal(err)
	}
	entries, _ := readSessionFiles(t, rec.Dir(), session)
	if err := VerifyChain(entries); err != nil {
		t.Fatalf("chain: %v", err)
	}
}

// The entry-count rotation after a write waits for a size rotation in
// progress, and does not rotate the file that rotation just opened.
func TestEntryCountRotationWaitsForSizeRotation(t *testing.T) {
	rec := newTestRecorderForAcquire(t)
	session, err := AcquireRunSession(rec, "proxy")
	if err != nil {
		t.Fatal(err)
	}
	if err := rec.Record(Entry{SessionID: session, Type: "test", Summary: "first"}); err != nil {
		t.Fatal(err)
	}
	gateEntered := make(chan struct{}, 1)
	endRotationOnCleanup(t, rec)
	rec.mu.Lock()
	file := rec.file
	rec.fileEntryCount = rec.cfg.MaxEntriesPerFile
	rec.rotating = true
	rec.rotationWaitHook = func() {
		select {
		case gateEntered <- struct{}{}:
		default:
		}
	}
	rec.mu.Unlock()
	done := make(chan error, 1)
	go func() {
		rec.mu.Lock()
		defer rec.mu.Unlock()
		done <- rec.runPostRecordMaintenanceLocked(session)
	}()
	select {
	case <-gateEntered:
	case err := <-done:
		t.Fatalf("entry-count rotation ran during a size rotation: %v", err)
	case <-time.After(testwait.Deadline(30 * time.Second)):
		t.Fatal("entry-count rotation neither waited nor finished")
	}
	// The size rotation finishes and its new file has one entry.
	rec.mu.Lock()
	rec.fileEntryCount = 1
	rec.rotating = false
	rec.durableCond.Broadcast()
	rec.mu.Unlock()
	if err := waitForDone(t, done, "maintenance after size rotation"); err != nil {
		t.Fatal(err)
	}
	rec.mu.Lock()
	defer rec.mu.Unlock()
	if rec.file != file {
		t.Fatal("entry-count rotation rotated the file the size rotation left open")
	}
}

// closeFile waits for the file's syncs and that wait releases mu. A second
// caller that closed the file meanwhile leaves nothing for the first to close.
func TestCloseFileSkipsAFileClosedDuringItsWait(t *testing.T) {
	rec := newTestRecorderForAcquire(t)
	session, err := AcquireRunSession(rec, "proxy")
	if err != nil {
		t.Fatal(err)
	}
	if err := rec.RecordDurable(Entry{SessionID: session, Type: "test", Summary: "first"}); err != nil {
		t.Fatal(err)
	}
	release := make(chan struct{})
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	t.Cleanup(unblock)
	syncStarted := make(chan struct{}, 1)
	rec.mu.Lock()
	rec.fileSync = func(f *os.File) error {
		select {
		case syncStarted <- struct{}{}:
		default:
		}
		<-release
		return f.Sync()
	}
	rec.mu.Unlock()
	ticket, err := rec.AppendDurableWithReceiptScanPreAdvance(Entry{SessionID: session, Type: "test", Summary: "pending"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		unblock()
		_ = ticket.Wait()
	})
	select {
	case <-syncStarted:
	case <-time.After(testwait.Deadline(5 * time.Second)):
		t.Fatal("sync never started")
	}
	closers := make(chan error, 2)
	for i := 0; i < 2; i++ {
		entered := make(chan struct{})
		go func() {
			rec.mu.Lock()
			close(entered)
			err := rec.closeFile()
			rec.mu.Unlock()
			closers <- err
		}()
		waitForDone(t, entered, "closer entered")
		// The closer holds mu until its wait for the pending sync releases it.
		testwait.For(t, 5*time.Second, func() bool {
			if rec.mu.TryLock() {
				rec.mu.Unlock()
				return true
			}
			return false
		}, "closer never started waiting for the pending sync")
	}
	unblock()
	if err := ticket.Wait(); err != nil {
		t.Fatalf("pending entry: %v", err)
	}
	for i := 0; i < 2; i++ {
		if err := waitForDone(t, closers, "closer completion"); err != nil {
			t.Fatalf("closer: %v", err)
		}
	}
	rec.mu.Lock()
	defer rec.mu.Unlock()
	if rec.file != nil {
		t.Fatal("file still open after both closers returned")
	}
}

// Two concurrent maintenance callers can both reach the checkpoint path while a
// size rotation holds the gate. When the rotation finishes, only the first
// writes the checkpoint; the second must observe sinceCheckpoint == 0 and skip
// rather than emitting an unverifiable 0-entry checkpoint [seq N-(N-1)].
func TestConcurrentCheckpointsWaitingForRotationEmitOneNonEmptyCheckpoint(t *testing.T) {
	rec := newTestRecorderForAcquire(t)
	session, err := AcquireRunSession(rec, "proxy")
	if err != nil {
		t.Fatal(err)
	}
	if err := rec.Record(Entry{SessionID: session, Type: "test", Summary: "first"}); err != nil {
		t.Fatal(err)
	}
	gateEntered := make(chan struct{}, 4)
	endRotationOnCleanup(t, rec)
	rec.mu.Lock()
	rec.checkpointThreshold = 1
	rec.rotating = true
	rec.rotationWaitHook = func() {
		select {
		case gateEntered <- struct{}{}:
		default:
		}
	}
	rec.mu.Unlock()

	results := make(chan error, 2)
	for range 2 {
		go func() {
			rec.mu.Lock()
			defer rec.mu.Unlock()
			results <- rec.runPostRecordMaintenanceLocked(session)
		}()
	}
	for range 2 {
		select {
		case <-gateEntered:
		case err := <-results:
			t.Fatalf("maintenance returned during rotation: %v", err)
		case <-time.After(testwait.Deadline(10 * time.Second)):
			t.Fatal("maintenance caller never entered rotation gate")
		}
	}
	rec.mu.Lock()
	rec.rotating = false
	rec.durableCond.Broadcast()
	rec.mu.Unlock()

	for range 2 {
		select {
		case err := <-results:
			if err != nil {
				t.Fatalf("maintenance: %v", err)
			}
		case <-time.After(testwait.Deadline(10 * time.Second)):
			t.Fatal("maintenance caller never finished")
		}
	}
	entries, _ := readSessionFiles(t, rec.Dir(), session)
	if err := VerifyChain(entries); err != nil {
		t.Fatalf("VerifyChain: %v", err)
	}
	var checkpoints int
	for _, e := range entries {
		if e.Type != checkpointType {
			continue
		}
		checkpoints++
		detailMap, ok := e.Detail.(map[string]any)
		if !ok {
			t.Fatalf("checkpoint at seq %d detail has unexpected type %T", e.Sequence, e.Detail)
		}
		entryCount, _ := detailMap["entry_count"].(float64)
		firstSeq, _ := detailMap["first_seq"].(float64)
		lastSeq, _ := detailMap["last_seq"].(float64)
		if entryCount <= 0 || firstSeq > lastSeq || lastSeq-firstSeq+1 != entryCount {
			t.Fatalf("invalid checkpoint at seq %d: summary=%q count=%v span=%v-%v",
				e.Sequence, e.Summary, entryCount, firstSeq, lastSeq)
		}
	}
	if checkpoints != 1 {
		t.Fatalf("checkpoints = %d, want 1", checkpoints)
	}
}

// Direct callers of checkpointLocked (such as shutdown/finalization) must also
// skip emitting an empty checkpoint if another caller cleared sinceCheckpoint
// while awaitRotationLocked released r.mu.
func TestDirectCheckpointLockedSkipsWhenClearedDuringRotationWait(t *testing.T) {
	rec := newTestRecorderForAcquire(t)
	session, err := AcquireRunSession(rec, "proxy")
	if err != nil {
		t.Fatal(err)
	}
	if err := rec.Record(Entry{SessionID: session, Type: "test", Summary: "first"}); err != nil {
		t.Fatal(err)
	}
	gateEntered := make(chan struct{}, 2)
	endRotationOnCleanup(t, rec)
	rec.mu.Lock()
	rec.rotating = true
	rec.rotationWaitHook = func() {
		select {
		case gateEntered <- struct{}{}:
		default:
		}
	}
	rec.mu.Unlock()

	done := make(chan error, 1)
	go func() {
		rec.mu.Lock()
		defer rec.mu.Unlock()
		done <- rec.checkpointLocked()
	}()
	select {
	case <-gateEntered:
	case err := <-done:
		t.Fatalf("checkpointLocked returned during rotation: %v", err)
	case <-time.After(testwait.Deadline(10 * time.Second)):
		t.Fatal("checkpointLocked never entered rotation gate")
	}
	// Simulate another caller finishing the checkpoint before this waiter wakes.
	rec.mu.Lock()
	rec.sinceCheckpoint = 0
	rec.firstSeqInSpan = rec.seq
	rec.rotating = false
	rec.durableCond.Broadcast()
	rec.mu.Unlock()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("checkpointLocked: %v", err)
		}
	case <-time.After(testwait.Deadline(10 * time.Second)):
		t.Fatal("checkpointLocked never finished")
	}
	entries, _ := readSessionFiles(t, rec.Dir(), session)
	for _, e := range entries {
		if e.Type == checkpointType {
			t.Fatalf("unexpected empty checkpoint written after span was already cleared: seq=%d summary=%q", e.Sequence, e.Summary)
		}
	}
}

// When a durable write becomes pending on the current file while a checkpoint
// waiter was blocked on rotation, checkpointLocked must wait for that sync
// (and fail closed if that sync fails) before signing a checkpoint.
func TestCheckpointWaitsForPendingDurabilityAfterRotation(t *testing.T) {
	rec := newTestRecorderForAcquire(t)
	session, err := AcquireRunSession(rec, "proxy")
	if err != nil {
		t.Fatal(err)
	}
	if err := rec.Record(Entry{SessionID: session, Type: "test", Summary: "first"}); err != nil {
		t.Fatal(err)
	}
	gateEntered := make(chan struct{}, 2)
	endRotationOnCleanup(t, rec)
	rec.mu.Lock()
	gen := rec.fileGeneration
	rec.rotating = true
	rec.rotationWaitHook = func() {
		select {
		case gateEntered <- struct{}{}:
		default:
		}
	}
	rec.mu.Unlock()

	done := make(chan error, 1)
	go func() {
		rec.mu.Lock()
		defer rec.mu.Unlock()
		done <- rec.checkpointLocked()
	}()
	select {
	case <-gateEntered:
	case err := <-done:
		t.Fatalf("checkpointLocked returned during rotation: %v", err)
	case <-time.After(testwait.Deadline(10 * time.Second)):
		t.Fatal("checkpointLocked never entered rotation gate")
	}

	// Clear rotation while a durable sync on the current file is still pending.
	durableEntered := make(chan struct{}, 2)
	rec.mu.Lock()
	rec.durableWaitHook = func() {
		select {
		case durableEntered <- struct{}{}:
		default:
		}
	}
	rec.durablePending[gen] = 1
	rec.rotating = false
	rec.durableCond.Broadcast()
	rec.mu.Unlock()
	t.Cleanup(func() {
		rec.mu.Lock()
		delete(rec.durablePending, gen)
		rec.durableCond.Broadcast()
		rec.mu.Unlock()
	})

	select {
	case <-durableEntered:
	case err := <-done:
		t.Fatalf("checkpointLocked returned before pending durable sync settled: %v", err)
	case <-time.After(testwait.Deadline(10 * time.Second)):
		t.Fatal("checkpointLocked never waited for pending durability after rotation")
	}

	// R8: latch durability failure while pending count is STILL > 0 and
	// verify checkpointLocked fails closed promptly without waiting for drain.
	rec.mu.Lock()
	rec.durableFailure = errors.New("post-rotation sync failed")
	rec.durableCond.Broadcast()
	rec.mu.Unlock()

	select {
	case err := <-done:
		if !errors.Is(err, ErrDurabilityInherited) {
			t.Fatalf("checkpointLocked err = %v, want ErrDurabilityInherited", err)
		}
	case <-time.After(testwait.Deadline(10 * time.Second)):
		t.Fatal("checkpointLocked did not fail closed promptly on durability failure")
	}
}

// A maintenance caller that woke from a rotation wait after another caller
// reset sinceCheckpoint (and a small number of new entries arrived below the
// threshold) must not write a premature checkpoint.
func TestPostRecordMaintenanceSkipsBelowThresholdAfterRotation(t *testing.T) {
	rec := newTestRecorderForAcquire(t)
	session, err := AcquireRunSession(rec, "proxy")
	if err != nil {
		t.Fatal(err)
	}
	rec.mu.Lock()
	rec.checkpointThreshold = 5
	rec.mu.Unlock()
	for range 4 {
		if err := rec.Record(Entry{SessionID: session, Type: "test", Summary: "entry"}); err != nil {
			t.Fatal(err)
		}
	}
	gateEntered := make(chan struct{}, 2)
	endRotationOnCleanup(t, rec)
	rec.mu.Lock()
	rec.sinceCheckpoint = 5
	rec.rotating = true
	rec.rotationWaitHook = func() {
		select {
		case gateEntered <- struct{}{}:
		default:
		}
	}
	rec.mu.Unlock()

	done := make(chan error, 1)
	go func() {
		rec.mu.Lock()
		defer rec.mu.Unlock()
		done <- rec.runPostRecordMaintenanceLocked(session)
	}()
	select {
	case <-gateEntered:
	case err := <-done:
		t.Fatalf("maintenance returned during rotation: %v", err)
	case <-time.After(testwait.Deadline(10 * time.Second)):
		t.Fatal("maintenance never entered rotation gate")
	}

	// Simulate another caller checkpointing and one new entry arriving below threshold.
	rec.mu.Lock()
	rec.sinceCheckpoint = 1
	rec.rotating = false
	rec.durableCond.Broadcast()
	rec.mu.Unlock()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("maintenance: %v", err)
		}
	case <-time.After(testwait.Deadline(10 * time.Second)):
		t.Fatal("maintenance never finished")
	}
	entries, _ := readSessionFiles(t, rec.Dir(), session)
	for _, e := range entries {
		if e.Type == checkpointType {
			t.Fatalf("wrote premature checkpoint below threshold after rotation: seq=%d summary=%q", e.Sequence, e.Summary)
		}
	}
}

// R1: If an old file's pending durable sync fails while a rotating ordinary
// Record waits in rotateFile -> closeFile, rotateFile must refuse with
// ErrDurabilityInherited before opening a second file or appending the entry.
func TestFailedRotationSyncRefusesOrdinaryRotatingWriter(t *testing.T) {
	rec := newTestRecorderForAcquire(t)
	session, err := AcquireRunSession(rec, "proxy")
	if err != nil {
		t.Fatal(err)
	}
	pad := map[string]string{"pad": strings.Repeat("a", 900_000)}
	big := func() Entry { return Entry{SessionID: session, Type: "test", Detail: pad} }
	if err := rec.RecordDurable(big()); err != nil {
		t.Fatal(err)
	}
	line := currentFileSize(t, rec)
	for currentFileSize(t, rec)+line <= MaxEvidenceReadFileBytes {
		if err := rec.RecordDurable(big()); err != nil {
			t.Fatal(err)
		}
	}

	release := make(chan struct{})
	released := false
	unblock := func() {
		if !released {
			released = true
			close(release)
		}
	}
	t.Cleanup(unblock)
	syncStarted := make(chan struct{}, 1)
	rec.mu.Lock()
	oldFile := rec.file
	rec.fileSync = func(f *os.File) error {
		if f == oldFile {
			select {
			case syncStarted <- struct{}{}:
			default:
			}
			<-release
			return errors.New("injected old-file sync failure")
		}
		return f.Sync()
	}
	rec.mu.Unlock()

	pending, err := rec.AppendDurableWithReceiptScanPreAdvance(Entry{SessionID: session, Type: "test", Summary: "pending"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		unblock()
		_ = pending.Wait()
	})
	select {
	case <-syncStarted:
	case <-time.After(testwait.Deadline(5 * time.Second)):
		t.Fatal("old file sync never started")
	}

	rotating := make(chan error, 1)
	go func() {
		rotating <- rec.Record(Entry{SessionID: session, Type: "test", Summary: "rotating-ordinary", Detail: pad})
	}()
	probe, err := os.OpenFile(filepath.Join(rec.Dir(), AppendLockFileName), os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = probe.Close() })
	testwait.For(t, 5*time.Second, func() bool {
		lockErr := lockEvidenceAppend(probe)
		if lockErr == nil {
			_ = unlockEvidenceAppend(probe)
			return false
		}
		return errors.Is(lockErr, errAppendLockBusy)
	}, "rotating ordinary writer never acquired the append lock")

	unblock()
	if err := pending.Wait(); !errors.Is(err, ErrDurability) {
		t.Fatalf("pending ticket err = %v, want ErrDurability", err)
	}
	select {
	case err := <-rotating:
		if !errors.Is(err, ErrDurabilityInherited) {
			t.Fatalf("rotating ordinary Record err = %v, want ErrDurabilityInherited", err)
		}
	case <-time.After(testwait.Deadline(10 * time.Second)):
		t.Fatal("rotating ordinary Record never finished")
	}
	entries, files := readSessionFiles(t, rec.Dir(), session)
	if files != 1 {
		t.Fatalf("files = %d, want 1 (no new shard opened on failed stream)", files)
	}
	for _, e := range entries {
		if e.Summary == "rotating-ordinary" {
			t.Fatal("ordinary rotating writer appended to a failed stream")
		}
	}
}

// R2: After awaitMaintenanceReadyLocked returns, runPostRecordMaintenanceLocked
// must fail closed with ErrDurabilityInherited even if another writer reset
// counters below threshold while this caller waited.
func TestPostRecordMaintenanceFailsClosedOnDurabilityFailureAfterCountReset(t *testing.T) {
	rec := newTestRecorderForAcquire(t)
	session, err := AcquireRunSession(rec, "proxy")
	if err != nil {
		t.Fatal(err)
	}
	if err := rec.Record(Entry{SessionID: session, Type: "test", Summary: "first"}); err != nil {
		t.Fatal(err)
	}
	gateEntered := make(chan struct{}, 2)
	endRotationOnCleanup(t, rec)
	rec.mu.Lock()
	rec.fileEntryCount = rec.cfg.MaxEntriesPerFile
	rec.rotating = true
	rec.rotationWaitHook = func() {
		select {
		case gateEntered <- struct{}{}:
		default:
		}
	}
	rec.mu.Unlock()

	done := make(chan error, 1)
	go func() {
		rec.mu.Lock()
		defer rec.mu.Unlock()
		done <- rec.runPostRecordMaintenanceLocked(session)
	}()
	select {
	case <-gateEntered:
	case err := <-done:
		t.Fatalf("maintenance returned during rotation: %v", err)
	case <-time.After(testwait.Deadline(10 * time.Second)):
		t.Fatal("maintenance never entered rotation gate")
	}

	rec.mu.Lock()
	rec.fileEntryCount = 0
	rec.sinceCheckpoint = 0
	rec.durableFailure = errors.New("successor sync failed")
	rec.rotating = false
	rec.durableCond.Broadcast()
	rec.mu.Unlock()

	select {
	case err := <-done:
		if !errors.Is(err, ErrDurabilityInherited) {
			t.Fatalf("maintenance err = %v, want ErrDurabilityInherited", err)
		}
	case <-time.After(testwait.Deadline(10 * time.Second)):
		t.Fatal("maintenance never finished")
	}
}

// R3: A direct sync failure during RecordGroupGate (before or after the gate
// checkpoint) must latch durableFailure on that shard so Close refuses to sign
// the failed gate and reports ErrDurabilityInherited while closing healthy shards.
func TestGroupGateSyncFailureLatchesAndRefusesCloseSigning(t *testing.T) {
	for _, failCall := range []int{1, 2} {
		t.Run("sync_"+strconv.Itoa(failCall), func(t *testing.T) {
			pub, priv, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			dir := t.TempDir()
			rec, err := New(Config{
				Enabled:            true,
				Dir:                dir,
				CheckpointInterval: 100,
				SignCheckpoints:    true,
			}, nil, priv)
			if err != nil {
				t.Fatal(err)
			}
			sessions := groupSessionIDs(t, 2)
			if err := rec.AcquireGroupSessions(sessions); err != nil {
				t.Fatal(err)
			}
			syncCalls := 0
			rec.mu.Lock()
			rec.fileSync = func(f *os.File) error {
				syncCalls++
				if syncCalls == failCall {
					return errors.New("injected group gate sync failure")
				}
				return f.Sync()
			}
			rec.mu.Unlock()

			gateErr := rec.RecordGroupGate(Entry{
				SessionID: sessions[0],
				Type:      GroupGateEntryType,
				Summary:   "gate",
				Detail:    map[string]any{"event": "group_open", "version": 1},
			})
			if gateErr == nil || !strings.Contains(gateErr.Error(), "injected group gate sync failure") {
				t.Fatalf("RecordGroupGate err = %v, want injected group gate sync failure", gateErr)
			}
			// Healthy sibling shard can still record and close cleanly.
			if err := rec.Record(Entry{SessionID: sessions[1], Type: "test", Summary: "healthy"}); err != nil {
				t.Fatalf("healthy sibling Record: %v", err)
			}
			closeErr := rec.Close()
			if !errors.Is(closeErr, ErrDurabilityInherited) {
				t.Fatalf("Close err = %v, want ErrDurabilityInherited", closeErr)
			}
			entries0, _ := readSessionFiles(t, dir, sessions[0])
			var cp0 int
			for _, e := range entries0 {
				if e.Type == checkpointType {
					cp0++
				}
			}
			if failCall == 1 && cp0 != 0 {
				t.Fatalf("failed gate shard had %d checkpoints after Close, want 0 (never sign unsynced gate)", cp0)
			}
			entries1, _ := readSessionFiles(t, dir, sessions[1])
			if err := VerifyChain(entries1, pub); err != nil {
				t.Fatalf("healthy sibling VerifyChain: %v", err)
			}
			var cp1 int
			for _, e := range entries1 {
				if e.Type != checkpointType {
					continue
				}
				cp1++
				detailMap, ok := e.Detail.(map[string]any)
				if !ok {
					t.Fatalf("healthy sibling checkpoint detail type = %T", e.Detail)
				}
				count, _ := detailMap["entry_count"].(float64)
				firstSeq, _ := detailMap["first_seq"].(float64)
				lastSeq, _ := detailMap["last_seq"].(float64)
				if count != 1 || firstSeq != 0 || lastSeq != 0 {
					t.Fatalf("healthy sibling checkpoint span = count:%v [%v-%v], want count:1 [0-0]", count, firstSeq, lastSeq)
				}
			}
			if cp1 != 1 {
				t.Fatalf("healthy sibling checkpoints = %d, want 1", cp1)
			}
		})
	}
}

// R5: Replacing the evidence directory while a durable sync is pending must
// hold arriving writers at the rotation gate while closing the stale file, so
// two concurrent writers cannot receive duplicate sequence numbers.
func TestDirectoryReplacementDuringSyncSerializesSequences(t *testing.T) {
	rec := newTestRecorderForAcquire(t)
	session, err := AcquireRunSession(rec, "proxy")
	if err != nil {
		t.Fatal(err)
	}
	if err := rec.RecordDurable(Entry{SessionID: session, Type: "test", Summary: "seed"}); err != nil {
		t.Fatal(err)
	}
	release := make(chan struct{})
	released := false
	unblock := func() {
		if !released {
			released = true
			close(release)
		}
	}
	t.Cleanup(unblock)
	syncStarted := make(chan struct{}, 1)
	gateEntered := make(chan struct{}, 2)
	rec.mu.Lock()
	oldFile := rec.file
	rec.fileSync = func(f *os.File) error {
		if f == oldFile {
			select {
			case syncStarted <- struct{}{}:
			default:
			}
			<-release
		}
		return f.Sync()
	}
	rec.rotationWaitHook = func() {
		select {
		case gateEntered <- struct{}{}:
		default:
		}
	}
	rec.mu.Unlock()

	pending, err := rec.AppendDurableWithReceiptScanPreAdvance(Entry{SessionID: session, Type: "test", Summary: "pending"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		unblock()
		_ = pending.Wait()
	})
	select {
	case <-syncStarted:
	case <-time.After(testwait.Deadline(5 * time.Second)):
		t.Fatal("old file sync never started")
	}

	// Atomically replace the evidence directory while the old file sync is held.
	origDir := rec.Dir()
	movedDir := origDir + ".moved"
	if err := os.Rename(origDir, movedDir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(movedDir) })
	if err := os.MkdirAll(origDir, dirPermissions); err != nil {
		t.Fatal(err)
	}

	first := make(chan error, 1)
	second := make(chan error, 1)
	go func() {
		first <- rec.Record(Entry{SessionID: session, Type: "test", Summary: "writer-A"})
	}()
	// Wait until writer-A has set r.rotating=true and entered closeFile wait.
	testwait.For(t, 5*time.Second, func() bool {
		rec.mu.Lock()
		rot := rec.rotating
		rec.mu.Unlock()
		return rot
	}, "first writer never entered directory-replacement rotation gate")

	go func() {
		second <- rec.Record(Entry{SessionID: session, Type: "test", Summary: "writer-B"})
	}()
	select {
	case <-gateEntered:
	case err := <-second:
		unblock()
		t.Fatalf("second writer bypassed rotation gate during directory replacement: %v", err)
	case <-time.After(testwait.Deadline(10 * time.Second)):
		unblock()
		t.Fatal("second writer never entered rotation gate")
	}

	unblock()
	if err := pending.Wait(); err != nil {
		t.Fatalf("pending: %v", err)
	}
	select {
	case err := <-first:
		if err != nil {
			t.Fatalf("first: %v", err)
		}
	case <-time.After(testwait.Deadline(10 * time.Second)):
		t.Fatal("first writer never finished")
	}
	select {
	case err := <-second:
		if err != nil {
			t.Fatalf("second: %v", err)
		}
	case <-time.After(testwait.Deadline(10 * time.Second)):
		t.Fatal("second writer never finished")
	}
	if err := rec.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	oldEntries, _ := readSessionFiles(t, movedDir, session)
	newEntries, _ := readSessionFiles(t, origDir, session)
	all := append(oldEntries, newEntries...)
	if err := VerifyChain(all); err != nil {
		t.Fatalf("VerifyChain across directory replacement: %v", err)
	}
}

// R6: Concurrent RecoverTornRunSession while a size rotation waits for a
// failing old-file sync must wait for the rotation to finish so the old writer
// always fails closed with ErrDurabilityInherited and never writes onto the
// successor session or creates an inverted checkpoint span.
func TestSizeRotationFailureSerializesWithConcurrentRecovery(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	rec, err := New(Config{
		Enabled:            true,
		Dir:                dir,
		CheckpointInterval: 100,
		SignCheckpoints:    true,
	}, nil, priv)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rec.Close() })
	session, err := AcquireRunSession(rec, "proxy")
	if err != nil {
		t.Fatal(err)
	}
	pad := map[string]string{"pad": strings.Repeat("a", 900_000)}
	big := func() Entry { return Entry{SessionID: session, Type: "test", Detail: pad} }
	if err := rec.RecordDurable(big()); err != nil {
		t.Fatal(err)
	}
	line := currentFileSize(t, rec)
	for currentFileSize(t, rec)+line <= MaxEvidenceReadFileBytes {
		if err := rec.RecordDurable(big()); err != nil {
			t.Fatal(err)
		}
	}

	release := make(chan struct{})
	released := false
	unblock := func() {
		if !released {
			released = true
			close(release)
		}
	}
	t.Cleanup(unblock)
	syncStarted := make(chan struct{}, 1)
	recWait := make(chan struct{}, 2)
	rec.mu.Lock()
	oldFile := rec.file
	rec.fileSync = func(f *os.File) error {
		if f == oldFile {
			select {
			case syncStarted <- struct{}{}:
			default:
			}
			<-release
			return errors.New("injected recovery race sync fault")
		}
		return f.Sync()
	}
	rec.rotationWaitHook = func() {
		select {
		case recWait <- struct{}{}:
		default:
		}
	}
	rec.mu.Unlock()

	pending, err := rec.AppendDurableWithReceiptScanPreAdvance(Entry{SessionID: session, Type: "test", Summary: "pending"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		unblock()
		_ = pending.Wait()
	})
	select {
	case <-syncStarted:
	case <-time.After(testwait.Deadline(5 * time.Second)):
		t.Fatal("old file sync never started")
	}

	writerDone := make(chan error, 1)
	go func() {
		writerDone <- rec.Record(Entry{SessionID: session, Type: "test", Summary: "stale-rotating", Detail: pad})
	}()
	testwait.For(t, 5*time.Second, func() bool {
		rec.mu.Lock()
		rot := rec.rotating
		rec.mu.Unlock()
		return rot
	}, "rotating writer never set r.rotating")

	// Start recovery concurrently while r.rotating is true; it must wait at the rotation gate.
	type recResult struct {
		next string
		err  error
	}
	recoverDone := make(chan recResult, 1)
	go func() {
		next, rerr := rec.RecoverTornRunSession("proxy")
		recoverDone <- recResult{next: next, err: rerr}
	}()
	select {
	case <-recWait:
	case res := <-recoverDone:
		unblock()
		t.Fatalf("RecoverTornRunSession bypassed rotation gate: next=%q err=%v", res.next, res.err)
	case <-time.After(testwait.Deadline(10 * time.Second)):
		unblock()
		t.Fatal("RecoverTornRunSession never entered rotation gate")
	}

	unblock()
	if err := pending.Wait(); !errors.Is(err, ErrDurability) {
		t.Fatalf("pending err = %v, want ErrDurability", err)
	}
	select {
	case err := <-writerDone:
		if !errors.Is(err, ErrDurabilityInherited) {
			t.Fatalf("stale rotating writer err = %v, want ErrDurabilityInherited", err)
		}
	case <-time.After(testwait.Deadline(10 * time.Second)):
		t.Fatal("rotating writer never finished")
	}
	var nextSession string
	select {
	case res := <-recoverDone:
		if res.err != nil {
			t.Fatalf("RecoverTornRunSession: %v", res.err)
		}
		nextSession = res.next
	case <-time.After(testwait.Deadline(10 * time.Second)):
		t.Fatal("RecoverTornRunSession never finished")
	}

	// Write a fresh entry in the recovered session and close cleanly.
	if err := rec.Record(Entry{SessionID: nextSession, Type: "test", Summary: "recovered-ok"}); err != nil {
		t.Fatalf("recovered Record: %v", err)
	}
	if err := rec.Close(); err != nil {
		t.Fatalf("Close after recovery: %v", err)
	}

	oldEntries, oldFiles := readSessionFiles(t, dir, session)
	if oldFiles != 1 {
		t.Fatalf("old session files = %d, want 1", oldFiles)
	}
	for _, e := range oldEntries {
		if e.Summary == "stale-rotating" || e.Type == checkpointType {
			t.Fatalf("unexpected entry in failed old session: seq=%d type=%s summary=%q", e.Sequence, e.Type, e.Summary)
		}
	}
	newEntries, _ := readSessionFiles(t, dir, nextSession)
	if err := VerifyChain(newEntries, pub); err != nil {
		t.Fatalf("recovered session VerifyChain: %v", err)
	}
	var newCheckpoints int
	for _, e := range newEntries {
		if e.SessionID != nextSession {
			t.Fatalf("cross-session entry in recovered file: %q != %q", e.SessionID, nextSession)
		}
		if e.Type == checkpointType {
			newCheckpoints++
			detailMap, _ := e.Detail.(map[string]any)
			count, _ := detailMap["entry_count"].(float64)
			firstSeq, _ := detailMap["first_seq"].(float64)
			lastSeq, _ := detailMap["last_seq"].(float64)
			if count != 1 || firstSeq != 0 || lastSeq != 0 {
				t.Fatalf("recovered checkpoint span = count:%v [%v-%v], want count:1 [0-0]", count, firstSeq, lastSeq)
			}
		}
	}
	if newCheckpoints != 1 {
		t.Fatalf("recovered session checkpoints = %d, want 1", newCheckpoints)
	}
}

// R7: When directory replacement encounters both a closeFile verifier error
// and a failed durable sync, ensureFile must join both errors so
// ErrDurabilityInherited is never hidden behind the close error.
func TestDirectoryReplacementJoinsCloseAndDurabilityErrors(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	rec, err := New(Config{
		Enabled:            true,
		Dir:                dir,
		CheckpointInterval: 100,
		SignCheckpoints:    true,
	}, nil, priv)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rec.Close() })
	sessions := groupSessionIDs(t, 2)
	if err := rec.AcquireGroupSessions(sessions); err != nil {
		t.Fatal(err)
	}
	if err := rec.SetGroupFileVerifier(func(string, string, os.FileInfo) error {
		return errors.New("seal fault")
	}, nil); err != nil {
		t.Fatal(err)
	}
	if err := rec.RecordDurable(Entry{SessionID: sessions[0], Type: "test", Summary: "seed"}); err != nil {
		t.Fatal(err)
	}

	release := make(chan struct{})
	released := false
	unblock := func() {
		if !released {
			released = true
			close(release)
		}
	}
	t.Cleanup(unblock)
	syncStarted := make(chan struct{}, 1)
	rec.SetSyncForTest(func(f *os.File) error {
		if strings.Contains(filepath.Base(f.Name()), sessions[0]) {
			select {
			case syncStarted <- struct{}{}:
			default:
			}
			<-release
			return errors.New("injected sync fault")
		}
		return f.Sync()
	})
	pending, err := rec.AppendDurableWithReceiptScanPreAdvance(Entry{SessionID: sessions[0], Type: "test", Summary: "pending"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		unblock()
		_ = pending.Wait()
	})
	select {
	case <-syncStarted:
	case <-time.After(testwait.Deadline(5 * time.Second)):
		t.Fatal("sync never started")
	}

	movedDir := dir + ".moved"
	if err := os.Rename(dir, movedDir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(movedDir) })
	if err := os.MkdirAll(dir, dirPermissions); err != nil {
		t.Fatal(err)
	}

	writeDone := make(chan error, 1)
	go func() {
		writeDone <- rec.Record(Entry{SessionID: sessions[0], Type: "test", Summary: "after-swap"})
	}()
	testwait.For(t, 5*time.Second, func() bool {
		rec.mu.Lock()
		rot := rec.rotating
		rec.mu.Unlock()
		return rot
	}, "writer never entered directory-replacement close")

	unblock()
	if err := pending.Wait(); !errors.Is(err, ErrDurability) {
		t.Fatalf("pending err = %v, want ErrDurability", err)
	}
	select {
	case err := <-writeDone:
		if !errors.Is(err, ErrDurabilityInherited) {
			t.Fatalf("write err = %v, want ErrDurabilityInherited joined with close error", err)
		}
		if !strings.Contains(err.Error(), "seal fault") {
			t.Fatalf("write err = %v, want preserved close error 'seal fault'", err)
		}
	case <-time.After(testwait.Deadline(10 * time.Second)):
		t.Fatal("writer never finished")
	}
}

// R10: FinalizeGroupSessions must latch per-shard durability failure on both
// pre-checkpoint and post-checkpoint sync errors while sealing healthy shards,
// and subsequent Close must stay cleanup-only with no extra evidence.
func TestFinalizeGroupSessionsLatchesPerShardSyncFailure(t *testing.T) {
	for _, failCall := range []int{1, 2} {
		t.Run("sync_"+strconv.Itoa(failCall), func(t *testing.T) {
			pub, priv, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			dir := t.TempDir()
			rec, err := New(Config{
				Enabled:            true,
				Dir:                dir,
				CheckpointInterval: 100,
				SignCheckpoints:    true,
			}, nil, priv)
			if err != nil {
				t.Fatal(err)
			}
			sessions := groupSessionIDs(t, 2)
			if err := rec.AcquireGroupSessions(sessions); err != nil {
				t.Fatal(err)
			}
			for _, s := range sessions {
				if err := rec.Record(Entry{SessionID: s, Type: "test", Summary: "entry"}); err != nil {
					t.Fatal(err)
				}
			}
			shard0Syncs := 0
			o := &abandonedSpanObserver{}
			rec.SetObserver(o)
			rec.SetSyncForTest(func(f *os.File) error {
				if strings.Contains(filepath.Base(f.Name()), sessions[0]) {
					shard0Syncs++
					if shard0Syncs == failCall {
						return errors.New("injected finalize sync failure")
					}
				}
				return f.Sync()
			})
			if err := rec.FinalizeGroupSessions(); err == nil || !strings.Contains(err.Error(), "injected finalize sync failure") {
				t.Fatalf("FinalizeGroupSessions err = %v, want injected finalize sync failure", err)
			}
			if len(o.sessions) != 1 || o.sessions[0] != sessions[0] {
				t.Fatalf("expected a notice only for the failed shard, got %v", o.sessions)
			}
			rec.mu.Lock()
			failed0 := rec.groupSessions[sessions[0]].durableFailure != nil
			failed1 := rec.groupSessions[sessions[1]].durableFailure != nil
			rec.mu.Unlock()
			if !failed0 || failed1 {
				t.Fatalf("durableFailure latched shard0=%v shard1=%v, want true/false", failed0, failed1)
			}
			if err := rec.Close(); err != nil {
				t.Fatalf("Close after failed finalization: %v", err)
			}
			entries1, _ := readSessionFiles(t, dir, sessions[1])
			if err := VerifyChain(entries1, pub); err != nil {
				t.Fatalf("healthy shard VerifyChain: %v", err)
			}
			var cp1 int
			for _, e := range entries1 {
				if e.Type == checkpointType {
					cp1++
				}
			}
			if cp1 != 1 {
				t.Fatalf("healthy shard checkpoints = %d, want 1", cp1)
			}
		})
	}
}

// parkRelockCondLocker wraps rec.mu for sync.Cond so a test can observe the
// waiter's Unlock and park only its Cond.Wait re-lock (simulating goroutine
// descheduling after Broadcast) without altering any recorder state.
type parkRelockCondLocker struct {
	mu          *sync.Mutex
	unlocked    chan struct{}
	unlockOnce  sync.Once
	relockGate  chan struct{}
	relockOnce  sync.Once
	releaseOnce sync.Once
}

func newParkRelockCondLocker(t *testing.T, mu *sync.Mutex) *parkRelockCondLocker {
	t.Helper()
	l := &parkRelockCondLocker{
		mu:         mu,
		unlocked:   make(chan struct{}),
		relockGate: make(chan struct{}),
	}
	t.Cleanup(l.Release)
	return l
}

func (l *parkRelockCondLocker) Unlock() {
	l.mu.Unlock()
	l.unlockOnce.Do(func() { close(l.unlocked) })
}

func (l *parkRelockCondLocker) Lock() {
	l.relockOnce.Do(func() { <-l.relockGate })
	l.mu.Lock()
}

func (l *parkRelockCondLocker) Release() {
	l.releaseOnce.Do(func() { close(l.relockGate) })
}

func countCheckpoints(entries []Entry) int {
	var n int
	for _, e := range entries {
		if e.Type == checkpointType {
			n++
		}
	}
	return n
}

// R11/R15 regression: a writer that entered maintenance before recovery switched
// sessions must still observe its abandoned session's ErrDurabilityInherited in
// both wake orders (writerFirst and recoverFirst via real Cond re-lock parking),
// and the recovered successor must write a verified signed checkpoint.
func TestMaintenanceRetainsFailureAcrossConcurrentRecovery(t *testing.T) {
	for _, order := range []string{"writerFirst", "recoverFirst"} {
		t.Run(order, func(t *testing.T) {
			dir := t.TempDir()
			pub, priv, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			rec, err := New(Config{
				Enabled:            true,
				Dir:                dir,
				CheckpointInterval: 3,
				SignCheckpoints:    true,
			}, nil, priv)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = rec.Close() })

			session, err := AcquireRunSession(rec, "proxy")
			if err != nil {
				t.Fatal(err)
			}
			if err := rec.Record(Entry{SessionID: session, Type: "test", Summary: "one"}); err != nil {
				t.Fatal(err)
			}

			syncFault := errors.New("held sync fault")
			release := make(chan struct{})
			var releaseOnce sync.Once
			unblock := func() { releaseOnce.Do(func() { close(release) }) }
			t.Cleanup(unblock)
			syncStarted := make(chan struct{}, 1)
			rec.mu.Lock()
			oldFile := rec.file
			rec.fileSync = func(f *os.File) error {
				if f == oldFile {
					select {
					case syncStarted <- struct{}{}:
					default:
					}
					<-release
					return syncFault
				}
				return f.Sync()
			}
			rec.mu.Unlock()

			pending, err := rec.AppendDurableWithReceiptScanPreAdvance(Entry{SessionID: session, Type: "test", Summary: "two"}, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				unblock()
				_ = pending.Wait()
			})
			waitForDone(t, syncStarted, "old file sync start")

			locker := newParkRelockCondLocker(t, &rec.mu)
			rec.mu.Lock()
			rec.durableCond = sync.NewCond(locker)
			rec.mu.Unlock()

			writerDone := make(chan error, 1)
			go func() {
				writerDone <- rec.Record(Entry{SessionID: session, Type: "test", Summary: "three"})
			}()
			waitForDone(t, locker.unlocked, "writer entered maintenance wait")

			unblock()
			if err := pending.Wait(); !errors.Is(err, ErrDurability) {
				t.Fatalf("pending err = %v, want ErrDurability", err)
			}

			var nextSession string
			if order == "writerFirst" {
				locker.Release()
				if err := waitForDone(t, writerDone, "writer completion"); !errors.Is(err, ErrDurabilityInherited) || !errors.Is(err, syncFault) {
					t.Fatalf("writerFirst err = %v, want ErrDurabilityInherited wrapping %v", err, syncFault)
				}
				nextSession, err = rec.RecoverTornRunSession("proxy")
				if err != nil {
					t.Fatalf("RecoverTornRunSession: %v", err)
				}
			} else {
				// Recovery completes while the waiting writer is parked at its
				// Cond.Wait re-lock; releasing it exercises the post-wait check.
				nextSession, err = rec.RecoverTornRunSession("proxy")
				if err != nil {
					t.Fatalf("RecoverTornRunSession: %v", err)
				}
				locker.Release()
				if err := waitForDone(t, writerDone, "post-recovery writer completion"); !errors.Is(err, ErrDurabilityInherited) || !errors.Is(err, syncFault) {
					t.Fatalf("recoverFirst err = %v, want ErrDurabilityInherited wrapping %v", err, syncFault)
				}
			}

			if err := rec.Record(Entry{SessionID: nextSession, Type: "test", Summary: "fresh"}); err != nil {
				t.Fatalf("fresh Record: %v", err)
			}
			if err := rec.Close(); err != nil {
				t.Fatalf("Close: %v", err)
			}
			newEntries, _ := readSessionFiles(t, dir, nextSession)
			if err := VerifyChain(newEntries, pub); err != nil {
				t.Fatalf("VerifyChain: %v", err)
			}
			if got := countCheckpoints(newEntries); got != 1 {
				t.Fatalf("recovered session checkpoints = %d, want 1", got)
			}
		})
	}
}

// R13 regression: an accepted ordinary Record waiting in post-record maintenance
// must drain before Close tears down the run and releases locks, and no late
// maintenance or checkpoint call may reopen files, reacquire locks, or sign
// evidence after terminal shutdown.
func TestOrdinaryRecordMaintenanceDrainsBeforeCloseAndNeverSignsAfterClose(t *testing.T) {
	t.Run("contended_close", func(t *testing.T) {
		dir := t.TempDir()
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		rec, err := New(Config{
			Enabled:            true,
			Dir:                dir,
			CheckpointInterval: 3,
			SignCheckpoints:    true,
		}, nil, priv)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = rec.Close() })

		session, err := AcquireRunSession(rec, "proxy")
		if err != nil {
			t.Fatal(err)
		}
		if err := rec.Record(Entry{SessionID: session, Type: "test", Summary: "one"}); err != nil {
			t.Fatal(err)
		}

		releaseSync := make(chan struct{})
		var syncOnce sync.Once
		unblockSync := func() { syncOnce.Do(func() { close(releaseSync) }) }
		t.Cleanup(unblockSync)
		syncStarted := make(chan struct{}, 1)
		rec.mu.Lock()
		rec.fileSync = func(f *os.File) error {
			select {
			case syncStarted <- struct{}{}:
			default:
			}
			<-releaseSync
			return f.Sync()
		}
		rec.mu.Unlock()

		pending, err := rec.AppendDurableWithReceiptScanPreAdvance(Entry{SessionID: session, Type: "test", Summary: "two"}, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			unblockSync()
			_ = pending.Wait()
		})
		waitForDone(t, syncStarted, "sync start")

		locker := newParkRelockCondLocker(t, &rec.mu)
		rec.mu.Lock()
		rec.durableCond = sync.NewCond(locker)
		rec.mu.Unlock()

		writerDone := make(chan error, 1)
		go func() {
			writerDone <- rec.Record(Entry{SessionID: session, Type: "test", Summary: "three"})
		}()
		waitForDone(t, locker.unlocked, "ordinary record entered maintenance wait")

		// Contend the real directory append lock so checkpoint writes fail.
		unlockAppend, err := acquireAppendLock(dir, 0)
		if err != nil {
			t.Fatalf("acquireAppendLock: %v", err)
		}
		var appendOnce sync.Once
		releaseAppend := func() { appendOnce.Do(unlockAppend) }
		t.Cleanup(releaseAppend)

		unblockSync()
		// Entry three made the checkpoint due, so its failure is three's.
		if err := pending.Wait(); err != nil {
			t.Fatalf("pending.Wait err = %v, want nil for a confirmed entry with nothing due", err)
		}

		closeDone := make(chan error, 1)
		go func() { closeDone <- rec.Close() }()
		testwait.For(t, 5*time.Second, func() bool {
			rec.mu.Lock()
			closed := rec.closed
			rec.mu.Unlock()
			return closed
		}, "Close never marked recorder closed")

		// Close must wait for the accepted ordinary writer before releasing locks.
		select {
		case err := <-closeDone:
			t.Fatalf("Close returned early (%v) while ordinary maintenance was still parked", err)
		default:
		}

		// Release the parked ordinary writer while the append lock is still held;
		// both its checkpoint and Close's final checkpoint fail closed cleanly.
		locker.Release()
		if err := waitForDone(t, writerDone, "late ordinary writer"); !errors.Is(err, ErrAppendLockTimeout) {
			t.Fatalf("late Record err = %v, want ErrAppendLockTimeout", err)
		}
		firstCloseErr := waitForDone(t, closeDone, "first Close")
		if !errors.Is(firstCloseErr, ErrAppendLockTimeout) {
			t.Fatalf("first Close err = %v, want ErrAppendLockTimeout", firstCloseErr)
		}

		releaseAppend()
		if secondCloseErr := rec.Close(); !errors.Is(secondCloseErr, ErrAppendLockTimeout) {
			t.Fatalf("repeated Close err = %v, want ErrAppendLockTimeout", secondCloseErr)
		}

		// Even direct internal maintenance or checkpoint retries after terminal
		// shutdown must refuse without reopening files or reacquiring locks.
		rec.mu.Lock()
		lateMaintErr := rec.runPostRecordMaintenanceLocked(session)
		lateCPErr := rec.checkpointLocked()
		closed := rec.closed
		shutdownDone := rec.shutdownDone
		openFD := rec.file != nil
		ceremony := rec.ceremonyLock != nil
		presence := rec.runPresence != nil
		rec.mu.Unlock()
		if lateMaintErr == nil || !strings.Contains(lateMaintErr.Error(), "closed") {
			t.Fatalf("post-shutdown runPostRecordMaintenanceLocked = %v, want closed error", lateMaintErr)
		}
		if lateCPErr == nil || !strings.Contains(lateCPErr.Error(), "closed") {
			t.Fatalf("post-shutdown checkpointLocked = %v, want closed error", lateCPErr)
		}
		if !closed || !shutdownDone || openFD || ceremony || presence {
			t.Fatalf("post-Close state closed=%v shutdownDone=%v openFD=%v ceremony=%v presence=%v", closed, shutdownDone, openFD, ceremony, presence)
		}

		entries, files := readSessionFiles(t, dir, session)
		if files != 1 {
			t.Fatalf("files = %d, want 1 (no file reopened after Close)", files)
		}
		if len(entries) != 3 {
			t.Fatalf("entries = %d, want 3 (no post-Close checkpoint)", len(entries))
		}
		if got := countCheckpoints(entries); got != 0 {
			t.Fatalf("checkpoints = %d, want 0", got)
		}
		if err := VerifyChain(entries, pub); err != nil {
			t.Fatalf("VerifyChain: %v", err)
		}
	})

	t.Run("uncontended_control", func(t *testing.T) {
		dir := t.TempDir()
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		rec, err := New(Config{
			Enabled:            true,
			Dir:                dir,
			CheckpointInterval: 3,
			SignCheckpoints:    true,
		}, nil, priv)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = rec.Close() })

		session, err := AcquireRunSession(rec, "proxy")
		if err != nil {
			t.Fatal(err)
		}
		if err := rec.Record(Entry{SessionID: session, Type: "test", Summary: "one"}); err != nil {
			t.Fatal(err)
		}

		releaseSync := make(chan struct{})
		var syncOnce sync.Once
		unblockSync := func() { syncOnce.Do(func() { close(releaseSync) }) }
		t.Cleanup(unblockSync)
		syncStarted := make(chan struct{}, 1)
		rec.mu.Lock()
		rec.fileSync = func(f *os.File) error {
			select {
			case syncStarted <- struct{}{}:
			default:
			}
			<-releaseSync
			return f.Sync()
		}
		rec.mu.Unlock()

		pending, err := rec.AppendDurableWithReceiptScanPreAdvance(Entry{SessionID: session, Type: "test", Summary: "two"}, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			unblockSync()
			_ = pending.Wait()
		})
		waitForDone(t, syncStarted, "sync start")

		locker := newParkRelockCondLocker(t, &rec.mu)
		rec.mu.Lock()
		rec.durableCond = sync.NewCond(locker)
		rec.mu.Unlock()

		writerDone := make(chan error, 1)
		go func() {
			writerDone <- rec.Record(Entry{SessionID: session, Type: "test", Summary: "three"})
		}()
		waitForDone(t, locker.unlocked, "ordinary record entered maintenance wait")

		unblockSync()
		if err := pending.Wait(); err != nil {
			t.Fatalf("pending.Wait: %v", err)
		}
		closeDone := make(chan error, 1)
		go func() { closeDone <- rec.Close() }()
		locker.Release()
		if err := waitForDone(t, writerDone, "ordinary writer"); err != nil {
			t.Fatalf("Record: %v", err)
		}
		if err := waitForDone(t, closeDone, "Close"); err != nil {
			t.Fatalf("Close: %v", err)
		}

		rec.mu.Lock()
		openFD := rec.file != nil
		ceremony := rec.ceremonyLock != nil
		presence := rec.runPresence != nil
		rec.mu.Unlock()
		if openFD || ceremony || presence {
			t.Fatalf("post-Close handles leaked openFD=%v ceremony=%v presence=%v", openFD, ceremony, presence)
		}
		entries, files := readSessionFiles(t, dir, session)
		if files != 1 || len(entries) != 4 || countCheckpoints(entries) != 1 {
			t.Fatalf("files=%d entries=%d checkpoints=%d, want 1/4/1", files, len(entries), countCheckpoints(entries))
		}
		if err := VerifyChain(entries, pub); err != nil {
			t.Fatalf("VerifyChain: %v", err)
		}
	})
}

// R14 regression: a failed run's maintenance caller (both ordinary Record and
// DurableTicket.Wait) must return its retained ErrDurabilityInherited promptly
// after recovery switches sessions, without waiting for the recovered
// successor's pending durability syncs.
func TestAbandonedRunMaintenanceRefusesPromptlyWhileSuccessorSyncPending(t *testing.T) {
	for _, mode := range []string{"ordinary_record", "durable_ticket_wait"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			pub, priv, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			rec, err := New(Config{
				Enabled:            true,
				Dir:                dir,
				CheckpointInterval: 3,
				SignCheckpoints:    true,
			}, nil, priv)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = rec.Close() })

			sessionA, err := AcquireRunSession(rec, "proxy")
			if err != nil {
				t.Fatal(err)
			}
			if err := rec.Record(Entry{SessionID: sessionA, Type: "test", Summary: "a1"}); err != nil {
				t.Fatal(err)
			}

			faultA := errors.New("run A sync fault")
			releaseA := make(chan struct{})
			var releaseAOnce sync.Once
			unblockA := func() { releaseAOnce.Do(func() { close(releaseA) }) }
			t.Cleanup(unblockA)

			releaseB := make(chan struct{})
			var releaseBOnce sync.Once
			unblockB := func() { releaseBOnce.Do(func() { close(releaseB) }) }
			t.Cleanup(unblockB)

			syncAStarted := make(chan struct{}, 1)
			syncBStarted := make(chan struct{}, 1)
			var holdAFile, holdBFile *os.File
			var syncMu sync.Mutex

			rec.mu.Lock()
			holdAFile = rec.file
			rec.fileSync = func(f *os.File) error {
				syncMu.Lock()
				isA := f == holdAFile
				isB := f == holdBFile
				syncMu.Unlock()
				if isA {
					select {
					case syncAStarted <- struct{}{}:
					default:
					}
					<-releaseA
					return faultA
				}
				if isB {
					select {
					case syncBStarted <- struct{}{}:
					default:
					}
					<-releaseB
					return f.Sync()
				}
				return f.Sync()
			}
			rec.mu.Unlock()

			callerDone := make(chan error, 1)
			var locker *parkRelockCondLocker
			var failTicket *DurableTicket

			if mode == "ordinary_record" {
				pendingA, err := rec.AppendDurableWithReceiptScanPreAdvance(Entry{SessionID: sessionA, Type: "test", Summary: "a2"}, nil, nil)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() {
					unblockA()
					_ = pendingA.Wait()
				})
				waitForDone(t, syncAStarted, "run A sync start")

				locker = newParkRelockCondLocker(t, &rec.mu)
				rec.mu.Lock()
				rec.durableCond = sync.NewCond(locker)
				rec.mu.Unlock()

				go func() {
					callerDone <- rec.Record(Entry{SessionID: sessionA, Type: "test", Summary: "a3"})
				}()
				waitForDone(t, locker.unlocked, "run A ordinary writer entered wait")

				unblockA()
				if err := pendingA.Wait(); !errors.Is(err, ErrDurability) {
					t.Fatalf("pendingA.Wait = %v, want ErrDurability", err)
				}
			} else {
				// First durable ticket succeeds (using a clean sync) while its
				// post-confirm maintenance hits the checkpoint threshold as the
				// latest durable ticket and parks on an in-flight rotation while
				// a subsequent failing durable batch in run A latches failure.
				syncMu.Lock()
				holdAFile = nil
				syncMu.Unlock()

				if err := rec.Record(Entry{SessionID: sessionA, Type: "test", Summary: "a1b"}); err != nil {
					t.Fatal(err)
				}

				goodTicket, err := rec.AppendDurableWithReceiptScanPreAdvance(Entry{SessionID: sessionA, Type: "test", Summary: "a2"}, nil, nil)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() {
					unblockA()
					_ = goodTicket.Wait()
				})
				// Wait for goodTicket's sync to complete before arming the wait
				// condition on run A, while holding goodTicket before Wait().
				testwait.For(t, 5*time.Second, func() bool {
					rec.mu.Lock()
					defer rec.mu.Unlock()
					return rec.durablePending[rec.fileGeneration] == 0
				}, "goodTicket sync completion")

				endRotationOnCleanup(t, rec)
				locker = newParkRelockCondLocker(t, &rec.mu)
				rec.mu.Lock()
				rec.rotating = true
				rec.durableCond = sync.NewCond(locker)
				rec.mu.Unlock()

				go func() {
					callerDone <- goodTicket.Wait()
				}()
				waitForDone(t, locker.unlocked, "run A ticket maintenance entered wait")

				// Clear the rotation gate and arm a failing durable batch on run A
				// while goodTicket stays parked on locker.
				rec.mu.Lock()
				rec.rotating = false
				syncMu.Lock()
				holdAFile = rec.file
				syncMu.Unlock()
				rec.durableCond.Broadcast()
				rec.mu.Unlock()

				failTicket, err = rec.AppendDurableWithReceiptScanPreAdvance(Entry{SessionID: sessionA, Type: "test", Summary: "a3"}, nil, nil)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() {
					locker.Release()
					unblockA()
					_ = goodTicket.Wait()
					_ = failTicket.Wait()
				})
				waitForDone(t, syncAStarted, "run A failing batch start")

				unblockA()
				// failTicket depends on goodTicket.finished, so wait for run A's
				// batch sync to finish and latch durableFailure before recovery.
				testwait.For(t, 5*time.Second, func() bool {
					rec.mu.Lock()
					defer rec.mu.Unlock()
					return rec.durableFailure != nil && rec.durablePending[rec.fileGeneration] == 0
				}, "run A failure latch")
			}

			// Recover into successor run B and hold a live pending sync on B.
			sessionB, err := rec.RecoverTornRunSession("proxy")
			if err != nil {
				t.Fatalf("RecoverTornRunSession: %v", err)
			}
			if err := rec.Record(Entry{SessionID: sessionB, Type: "test", Summary: "b1"}); err != nil {
				t.Fatalf("b1 Record: %v", err)
			}
			rec.mu.Lock()
			syncMu.Lock()
			holdBFile = rec.file
			syncMu.Unlock()
			var waitedOnB int
			rec.durableWaitHook = func() { waitedOnB++ }
			rec.mu.Unlock()

			pendingB, err := rec.AppendDurableWithReceiptScanPreAdvance(Entry{SessionID: sessionB, Type: "test", Summary: "b2"}, nil, nil)
			if err != nil {
				t.Fatalf("b2 AppendDurable: %v", err)
			}
			t.Cleanup(func() {
				unblockB()
				_ = pendingB.Wait()
			})
			waitForDone(t, syncBStarted, "run B sync start")

			// Release run A's parked caller WHILE run B's sync is still held.
			// Run A must return its inherited failure immediately without waiting on B.
			locker.Release()
			callerErr := waitForDone(t, callerDone, "abandoned run A caller prompt return")
			if !errors.Is(callerErr, ErrDurabilityInherited) || !errors.Is(callerErr, faultA) {
				t.Fatalf("abandoned run A err = %v, want ErrDurabilityInherited wrapping %v", callerErr, faultA)
			}

			rec.mu.Lock()
			gotWaitedOnB := waitedOnB
			rec.durableWaitHook = nil
			rec.mu.Unlock()
			if gotWaitedOnB != 0 {
				t.Fatalf("abandoned run A waited %d time(s) on successor B's pending sync, want 0", gotWaitedOnB)
			}

			// Unblock run B and drain any remaining run A ticket before Close.
			unblockB()
			if err := pendingB.Wait(); err != nil {
				t.Fatalf("pendingB.Wait: %v", err)
			}
			if failTicket != nil {
				if err := failTicket.Wait(); !errors.Is(err, ErrDurability) {
					t.Fatalf("failTicket.Wait = %v, want ErrDurability", err)
				}
			}
			if err := rec.Close(); err != nil {
				t.Fatalf("Close: %v", err)
			}
			entriesB, _ := readSessionFiles(t, dir, sessionB)
			if err := VerifyChain(entriesB, pub); err != nil {
				t.Fatalf("VerifyChain(B): %v", err)
			}
			if got := countCheckpoints(entriesB); got != 1 {
				t.Fatalf("run B checkpoints = %d, want 1", got)
			}
		})
	}
}

// R18 regression: RecordGroupGate must reject new shard gates once group
// shutdown or finalization has set groupClosing and started draining writers,
// matching Record and AppendDurableWithReceiptScanPreAdvance.
func TestRecordGroupGateRefusesWhileGroupClosing(t *testing.T) {
	for _, op := range []string{"close", "finalize"} {
		t.Run(op, func(t *testing.T) {
			dir := t.TempDir()
			_, priv, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			rec, err := New(Config{
				Enabled:            true,
				Dir:                dir,
				CheckpointInterval: 10,
				SignCheckpoints:    true,
			}, nil, priv)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = rec.Close() })

			sessions := groupSessionIDs(t, 2)
			if err := rec.AcquireGroupSessions(sessions); err != nil {
				t.Fatal(err)
			}
			gateDetail := map[string]any{"group_id": "g-closing", "shard": 0}
			if err := rec.RecordGroupGate(Entry{SessionID: sessions[0], Type: GroupGateEntryType, Summary: "gate-0", Detail: gateDetail}); err != nil {
				t.Fatalf("RecordGroupGate(shard 0): %v", err)
			}

			release := make(chan struct{})
			var releaseOnce sync.Once
			unblock := func() { releaseOnce.Do(func() { close(release) }) }
			t.Cleanup(unblock)
			syncStarted := make(chan struct{}, 1)
			rec.mu.Lock()
			heldFile := rec.file
			rec.fileSync = func(f *os.File) error {
				if f != heldFile {
					return f.Sync()
				}
				select {
				case syncStarted <- struct{}{}:
				default:
				}
				<-release
				return f.Sync()
			}
			rec.mu.Unlock()

			ticket, err := rec.AppendDurableWithReceiptScanPreAdvance(Entry{SessionID: sessions[0], Type: "test", Summary: "pending-0"}, nil, nil)
			if err != nil {
				t.Fatalf("AppendDurable(shard 0): %v", err)
			}
			t.Cleanup(func() {
				unblock()
				_ = ticket.Wait()
			})
			waitForDone(t, syncStarted, "shard 0 sync start")

			opDone := make(chan error, 1)
			go func() {
				if op == "close" {
					opDone <- rec.Close()
					return
				}
				opDone <- rec.FinalizeGroupSessions()
			}()
			testwait.For(t, 5*time.Second, func() bool {
				rec.groupMu.Lock()
				closing := rec.groupClosing
				rec.groupMu.Unlock()
				return closing
			}, "groupClosing never set during drain")

			lateGateErr := rec.RecordGroupGate(Entry{
				SessionID: sessions[1],
				Type:      GroupGateEntryType,
				Summary:   "gate-1-late",
				Detail:    map[string]any{"group_id": "g-closing", "shard": 1},
			})
			if lateGateErr == nil || !strings.Contains(lateGateErr.Error(), "fresh signed shard") {
				t.Fatalf("RecordGroupGate during %s drain = %v, want fresh signed shard error", op, lateGateErr)
			}

			unblock()
			if err := ticket.Wait(); err != nil {
				t.Fatalf("ticket.Wait: %v", err)
			}
			if err := waitForDone(t, opDone, op+" completion"); err != nil {
				t.Fatalf("%s: %v", op, err)
			}
			if op == "finalize" {
				if err := rec.Close(); err != nil {
					t.Fatalf("post-finalize Close: %v", err)
				}
			}
			matches, err := filepath.Glob(filepath.Join(dir, "evidence-"+sessions[1]+"-*.jsonl"))
			if err != nil {
				t.Fatal(err)
			}
			if len(matches) != 0 {
				t.Fatalf("late shard 1 files = %v, want none", matches)
			}
		})
	}
}

// R8 fast-path: below-threshold maintenance must still fail closed immediately
// when durableFailure is already latched.
func TestPostRecordMaintenanceFastFailsWhenDurabilityAlreadyFailed(t *testing.T) {
	rec := newTestRecorderForAcquire(t)
	session, err := AcquireRunSession(rec, "proxy")
	if err != nil {
		t.Fatal(err)
	}
	if err := rec.Record(Entry{SessionID: session, Type: "test", Summary: "one"}); err != nil {
		t.Fatal(err)
	}
	rec.mu.Lock()
	rec.durableFailure = errors.New("already failed")
	err = rec.runPostRecordMaintenanceLocked(session)
	rec.mu.Unlock()
	if !errors.Is(err, ErrDurabilityInherited) {
		t.Fatalf("below-threshold maintenance with latched failure err = %v, want ErrDurabilityInherited", err)
	}
}

// A durable ticket whose own batch already passed File.Sync must still notify
// the EntryObserver even when a later sibling batch fails before the earlier
// ticket runs finishDurableWrite. When below maintenance thresholds, that
// already-confirmed ticket must also return nil; when at a threshold, it must
// still refuse maintenance without writing a checkpoint over the failed batch.
func TestConfirmedDurableTicketSurvivesLaterBatchFailure(t *testing.T) {
	for _, tc := range []struct {
		name               string
		checkpointInterval int
		wantFirstErr       bool
	}{
		{name: "below_threshold", checkpointInterval: 10, wantFirstErr: false},
		{name: "at_threshold", checkpointInterval: 1, wantFirstErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			rec := newDurableTestRecorder(t, Config{
				Dir:                dir,
				CheckpointInterval: tc.checkpointInterval,
			})
			observer := newDurableTestObserver()
			rec.SetObserver(observer)

			var (
				syncMu    sync.Mutex
				failNext  bool
				batch2Err = errors.New("later sibling batch sync failure")
			)
			rec.SetSyncForTest(func(f *os.File) error {
				syncMu.Lock()
				fail := failNext
				syncMu.Unlock()
				if fail {
					return batch2Err
				}
				return f.Sync()
			})

			ticket1, err := rec.AppendDurableWithReceiptScanPreAdvance(Entry{
				SessionID: "durable-session",
				Type:      "request",
				Summary:   "confirmed-first",
			}, nil, nil)
			if err != nil {
				t.Fatalf("append ticket1: %v", err)
			}
			// Wait for ticket1's own batch sync to succeed before arming the
			// failing second batch, while leaving ticket1.Wait() uncalled.
			testwait.For(t, 5*time.Second, func() bool {
				rec.mu.Lock()
				defer rec.mu.Unlock()
				return rec.durablePending[rec.fileGeneration] == 0
			}, "ticket1 batch sync completion")

			syncMu.Lock()
			failNext = true
			syncMu.Unlock()

			ticket2, err := rec.AppendDurableWithReceiptScanPreAdvance(Entry{
				SessionID: "durable-session",
				Type:      "request",
				Summary:   "failing-second",
			}, nil, nil)
			if err != nil {
				t.Fatalf("append ticket2: %v", err)
			}
			testwait.For(t, 5*time.Second, func() bool {
				rec.mu.Lock()
				defer rec.mu.Unlock()
				return rec.durableFailure != nil && rec.durablePending[rec.fileGeneration] == 0
			}, "ticket2 batch failure latch")

			err1 := ticket1.Wait()
			if tc.wantFirstErr {
				if !errors.Is(err1, ErrDurabilityInherited) || !errors.Is(err1, batch2Err) {
					t.Fatalf("at-threshold ticket1.Wait() = %v, want ErrDurabilityInherited wrapping %v", err1, batch2Err)
				}
			} else if err1 != nil {
				t.Fatalf("below-threshold ticket1.Wait() = %v, want nil", err1)
			}

			if err2 := ticket2.Wait(); !errors.Is(err2, ErrDurability) || !errors.Is(err2, batch2Err) {
				t.Fatalf("ticket2.Wait() = %v, want ErrDurability wrapping %v", err2, batch2Err)
			}

			observer.mu.Lock()
			observed := append([]Entry(nil), observer.entries...)
			observer.mu.Unlock()
			if len(observed) != 1 || observed[0].Summary != "confirmed-first" {
				t.Fatalf("observer entries = %+v, want single confirmed-first entry", observed)
			}

			if closeErr := rec.Close(); !errors.Is(closeErr, ErrDurabilityInherited) {
				t.Fatalf("Close = %v, want ErrDurabilityInherited", closeErr)
			}
			for _, e := range readEntriesForSession(t, dir) {
				if e.Type == checkpointType {
					t.Fatalf("wrote checkpoint over failed stream: %+v", e)
				}
			}
		})
	}
}

// When several durable tickets are appended before Wait() runs and cross the
// checkpoint threshold, checkpointLocked must flush confirmed unnotified
// tickets in FIFO order before emitting the checkpoint, without duplicate
// deliveries when later tickets complete.
func TestDurableCheckpointWaitsForLaterTicketObserverNotification(t *testing.T) {
	dir := t.TempDir()
	rec := newDurableTestRecorder(t, Config{
		Dir:                dir,
		CheckpointInterval: 2,
	})
	observer := newDurableTestObserver()
	rec.SetObserver(observer)

	tickets := make([]*DurableTicket, 0, 3)
	for i := range 3 {
		ticket, err := rec.AppendDurableWithReceiptScanPreAdvance(Entry{
			SessionID: "durable-session",
			Type:      "request",
			Summary:   "entry-" + strconv.Itoa(i),
		}, nil, nil)
		if err != nil {
			t.Fatalf("append ticket %d: %v", i, err)
		}
		tickets = append(tickets, ticket)
	}

	for i, ticket := range tickets {
		if err := ticket.Wait(); err != nil {
			t.Fatalf("ticket[%d].Wait: %v", i, err)
		}
	}

	observer.mu.Lock()
	observed := append([]Entry(nil), observer.entries...)
	observer.mu.Unlock()

	if len(observed) != 4 {
		t.Fatalf("observer saw %d entries (%+v), want 4 (3 requests + 1 trailing checkpoint)", len(observed), observed)
	}
	for i, entry := range observed {
		if entry.Sequence != uint64(i) {
			t.Fatalf("observer entry[%d] seq = %d (type=%s), want monotonic seq %d", i, entry.Sequence, entry.Type, i)
		}
	}
	if observed[3].Type != checkpointType {
		t.Fatalf("observer entry[3].Type = %q, want %q", observed[3].Type, checkpointType)
	}
	if err := rec.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

// Under sustained pipelining where a successor durable ticket is already
// appended whenever the previous ticket completes, threshold checkpoints must
// still run on schedule (no starvation) while keeping observer deliveries in
// strict monotonic sequence order.
func TestDurableCheckpointUnderSustainedPipelining(t *testing.T) {
	dir := t.TempDir()
	rec := newDurableTestRecorder(t, Config{
		Dir:                dir,
		CheckpointInterval: 2,
	})
	observer := newDurableTestObserver()
	rec.SetObserver(observer)

	prev, err := rec.AppendDurableWithReceiptScanPreAdvance(Entry{
		SessionID: "durable-session",
		Type:      "request",
		Summary:   "pipe-0",
	}, nil, nil)
	if err != nil {
		t.Fatalf("append pipe-0: %v", err)
	}

	checkpointsMidStream := 0
	for i := 1; i <= 5; i++ {
		next, err := rec.AppendDurableWithReceiptScanPreAdvance(Entry{
			SessionID: "durable-session",
			Type:      "request",
			Summary:   "pipe-" + strconv.Itoa(i),
		}, nil, nil)
		if err != nil {
			t.Fatalf("append pipe-%d: %v", i, err)
		}
		if err := prev.Wait(); err != nil {
			t.Fatalf("wait pipe-%d: %v", i-1, err)
		}
		observer.mu.Lock()
		cpCount := 0
		for _, e := range observer.entries {
			if e.Type == checkpointType {
				cpCount++
			}
		}
		observer.mu.Unlock()
		if cpCount > checkpointsMidStream {
			checkpointsMidStream = cpCount
		}
		prev = next
	}
	if checkpointsMidStream == 0 {
		t.Fatal("checkpoints starved during sustained pipelining: 0 checkpoints written before final ticket")
	}
	if err := prev.Wait(); err != nil {
		t.Fatalf("wait final ticket: %v", err)
	}

	observer.mu.Lock()
	observed := append([]Entry(nil), observer.entries...)
	observer.mu.Unlock()
	for i, entry := range observed {
		if entry.Sequence != uint64(i) {
			t.Fatalf("observer entry[%d] seq = %d (type=%s), want monotonic seq %d", i, entry.Sequence, entry.Type, i)
		}
	}
	if err := rec.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

// When a legacy Record crosses the checkpoint threshold while a confirmed
// durable ticket has not yet completed Wait(), checkpointLocked must deliver
// that durable ticket to EntryObserver before emitting the checkpoint and must
// not duplicate it when the durable ticket later finishes Wait().
func TestLegacyMaintenanceFlushesConfirmedDurableTicketsBeforeCheckpoint(t *testing.T) {
	dir := t.TempDir()
	rec := newDurableTestRecorder(t, Config{
		Dir:                dir,
		CheckpointInterval: 2,
	})
	observer := newDurableTestObserver()
	rec.SetObserver(observer)

	ticket, err := rec.AppendDurableWithReceiptScanPreAdvance(Entry{
		SessionID: "durable-session",
		Type:      "request",
		Summary:   "durable-0",
	}, nil, nil)
	if err != nil {
		t.Fatalf("append durable-0: %v", err)
	}
	testwait.For(t, 5*time.Second, func() bool {
		rec.mu.Lock()
		pending := rec.durablePending[ticket.pending.generation]
		rec.mu.Unlock()
		return pending == 0
	}, "durable-0 sync never confirmed before legacy Record")
	if err := rec.Record(Entry{
		SessionID: "durable-session",
		Type:      "request",
		Summary:   "legacy-1",
	}); err != nil {
		t.Fatalf("legacy Record: %v", err)
	}
	// ticket was already notified by the checkpoint flush while still serving as
	// lastDurableTicket; appending a follow-up ticket before ticket.Wait() must
	// not attach a stale next link onto the already-notified ticket.
	ticket2, err := rec.AppendDurableWithReceiptScanPreAdvance(Entry{
		SessionID: "durable-session",
		Type:      "request",
		Summary:   "durable-2",
	}, nil, nil)
	if err != nil {
		t.Fatalf("append durable-2: %v", err)
	}
	if err := ticket.Wait(); err != nil {
		t.Fatalf("ticket.Wait: %v", err)
	}
	if err := ticket2.Wait(); err != nil {
		t.Fatalf("ticket2.Wait: %v", err)
	}
	rec.mu.Lock()
	staleNext := ticket.next
	rec.mu.Unlock()
	if staleNext != nil {
		t.Fatal("already-notified ticket retained a stale next pointer to a later ticket")
	}

	observer.mu.Lock()
	observed := append([]Entry(nil), observer.entries...)
	observer.mu.Unlock()

	if len(observed) != 4 {
		t.Fatalf("observer saw %d entries (%+v), want 4 (durable-0, legacy-1, checkpoint, durable-2 without duplicates)", len(observed), observed)
	}
	if observed[0].Summary != "durable-0" {
		t.Fatalf("observer entry[0].Summary = %q, want durable-0", observed[0].Summary)
	}
	if observed[1].Summary != "legacy-1" {
		t.Fatalf("observer entry[1].Summary = %q, want legacy-1", observed[1].Summary)
	}
	if observed[2].Type != checkpointType {
		t.Fatalf("observer entry[2].Type = %q, want %q before durable-2", observed[2].Type, checkpointType)
	}
	if observed[3].Summary != "durable-2" {
		t.Fatalf("observer entry[3].Summary = %q, want durable-2", observed[3].Summary)
	}
	if err := rec.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

// endRotationOnCleanup clears a simulated rotation before the recorder's own
// cleanup closes it, so a failing test cannot leave Close waiting at the gate.
func endRotationOnCleanup(t *testing.T, rec *Recorder) {
	t.Helper()
	t.Cleanup(func() {
		rec.mu.Lock()
		rec.rotating = false
		rec.durableCond.Broadcast()
		rec.mu.Unlock()
	})
}

func currentFileSize(t *testing.T, rec *Recorder) int64 {
	t.Helper()
	rec.mu.Lock()
	defer rec.mu.Unlock()
	info, err := rec.file.Stat()
	if err != nil {
		t.Fatal(err)
	}
	return info.Size()
}

// readSessionFiles reads every evidence file of session in sequence order.
func readSessionFiles(t *testing.T, dir, session string) ([]Entry, int) {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join(dir, "evidence-"+session+"-*.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	start := func(p string) int {
		n, _ := strconv.Atoi(strings.TrimSuffix(strings.TrimPrefix(filepath.Base(p), "evidence-"+session+"-"), ".jsonl"))
		return n
	}
	sort.Slice(paths, func(i, j int) bool { return start(paths[i]) < start(paths[j]) })
	var all []Entry
	for _, p := range paths {
		entries, err := ReadEntries(p)
		if err != nil {
			t.Fatalf("ReadEntries(%q): %v", p, err)
		}
		all = append(all, entries...)
	}
	return all, len(paths)
}
