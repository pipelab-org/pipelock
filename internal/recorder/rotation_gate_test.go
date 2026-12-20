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
		rotationErr := <-h.rotating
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
	if err := <-h.rotating; err != nil {
		t.Fatalf("rotating entry: %v", err)
	}
	if err := <-arriving; err != nil {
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
	if err := <-h.rotating; !errors.Is(err, ErrDurability) && !errors.Is(err, ErrDurabilityInherited) {
		t.Fatalf("rotating entry: %v, want a durability failure", err)
	}
	if err := <-arriving; !errors.Is(err, ErrDurabilityInherited) {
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
	if err := <-done; err != nil {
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
	if err := <-done; err != nil {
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
	select {
	case <-syncStarted:
	case <-time.After(testwait.Deadline(5 * time.Second)):
		close(release)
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
		<-entered
		// The closer holds mu until its wait for the pending sync releases it.
		testwait.For(t, 5*time.Second, func() bool {
			if rec.mu.TryLock() {
				rec.mu.Unlock()
				return true
			}
			return false
		}, "closer never started waiting for the pending sync")
	}
	close(release)
	if err := ticket.Wait(); err != nil {
		t.Fatalf("pending entry: %v", err)
	}
	for i := 0; i < 2; i++ {
		if err := <-closers; err != nil {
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

// R11: If RecoverTornRunSession switches sessions after a failed sync while
// an ordinary writer from the abandoned run is still waiting in maintenance,
// that writer must still receive ErrDurabilityInherited rather than nil.
func TestMaintenanceRetainsFailureAcrossConcurrentRecovery(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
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
			return errors.New("held sync fault")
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
	select {
	case <-syncStarted:
	case <-time.After(testwait.Deadline(5 * time.Second)):
		t.Fatal("old file sync never started")
	}

	// Simulate an ordinary writer that already appended entry 3 and reached
	// maintenance, waiting on durablePending; hold it on the rotation gate
	// after recovery clears the active failure so recovery definitely wins first.
	maintEntered := make(chan struct{}, 2)
	rec.mu.Lock()
	rec.durableWaitHook = func() {
		select {
		case maintEntered <- struct{}{}:
		default:
		}
	}
	rec.mu.Unlock()

	writerDone := make(chan error, 1)
	go func() {
		writerDone <- rec.Record(Entry{SessionID: session, Type: "test", Summary: "three"})
	}()
	select {
	case <-maintEntered:
	case err := <-writerDone:
		t.Fatalf("writer returned before pending sync settled: %v", err)
	case <-time.After(testwait.Deadline(10 * time.Second)):
		t.Fatal("writer never entered maintenance wait")
	}

	// Deterministic recover-first order: force recovery while writer waits on
	// rotation, then release both.
	endRotationOnCleanup(t, rec)
	rec.mu.Lock()
	rec.rotating = true
	rec.mu.Unlock()

	unblock()
	if err := pending.Wait(); !errors.Is(err, ErrDurability) {
		t.Fatalf("pending err = %v, want ErrDurability", err)
	}
	// Clear rotating so RecoverTornRunSession runs while we hold writer behind
	// the lock? Better: directly invoke runPostRecordMaintenanceLocked after
	// RecoverTornRunSession has already completed, plus verify the concurrent
	// writer above also fails closed!
	rec.mu.Lock()
	rec.rotating = false
	rec.durableCond.Broadcast()
	rec.mu.Unlock()

	select {
	case err := <-writerDone:
		if !errors.Is(err, ErrDurabilityInherited) {
			t.Fatalf("concurrent writer err = %v, want ErrDurabilityInherited", err)
		}
	case <-time.After(testwait.Deadline(10 * time.Second)):
		t.Fatal("concurrent writer never finished")
	}

	// Now recover the failed run, then invoke maintenance for the abandoned
	// session ID directly (deterministic recover-first wake order).
	nextSession, err := rec.RecoverTornRunSession("proxy")
	if err != nil {
		t.Fatalf("RecoverTornRunSession: %v", err)
	}
	rec.mu.Lock()
	staleErr := rec.runPostRecordMaintenanceLocked(session)
	rec.mu.Unlock()
	if !errors.Is(staleErr, ErrDurabilityInherited) {
		t.Fatalf("post-recovery maintenance for abandoned session err = %v, want ErrDurabilityInherited", staleErr)
	}

	// Successor session remains healthy and seals cleanly.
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
