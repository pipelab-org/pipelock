// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package ael

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/recorder"
	"github.com/luckyPipewrench/pipelock/internal/testwait"
)

func TestCapacityConcurrentAdmissionsLeaveVerifiableClose(t *testing.T) {
	e, dir, signer := newIncrementalRun(t)
	activity := Activity{Class: "read", Direction: "in", ID: "example"}
	recordLimit := ActivityRecordLimit(len(activity.Class), len(activity.ID))
	const admitted = 8
	limit := e.written + maxCloseBytes + admitted*recordLimit
	e.capacity = NewCapacity(limit)
	capacity := e.capacity

	const attempts = 128
	results := make(chan *Lease, attempts)
	var wg sync.WaitGroup
	for range attempts {
		wg.Go(func() {
			lease, err := e.Reserve(1, recordLimit)
			if errors.Is(err, ErrCapacity) {
				return
			}
			if err != nil {
				t.Error(err)
				return
			}
			results <- lease
		})
	}
	wg.Wait()
	close(results)
	if got := len(results); got != admitted {
		t.Fatalf("admitted %d units, want %d", got, admitted)
	}
	select {
	case <-capacity.Stopped():
	default:
		t.Fatal("first refusal did not stop admission")
	}
	select {
	case <-capacity.Drained():
		t.Fatal("drain completed before the admitted units")
	default:
	}

	for lease := range results {
		record, err := e.PrepareActivity(activity, lease)
		if err != nil {
			t.Fatal(err)
		}
		if err := record.Append(false); err != nil {
			t.Fatal(err)
		}
		lease.Release()
		lease.Release()
	}
	select {
	case <-capacity.Drained():
	default:
		t.Fatal("drain did not account for settled units")
	}
	if err := e.EmitClose(); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(filepath.Join(e.Dir(), "recorders", "pipelock.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Size() != e.written || info.Size() > limit {
		t.Fatalf("stream size = %d, accounted = %d, ceiling = %d", info.Size(), e.written, limit)
	}
	head, err := VerifyRun(dir, incrementalRunID, signer)
	if err != nil || head.RecordCount != admitted+2 {
		t.Fatalf("verifiable close: head=%+v err=%v", head, err)
	}
	t.Logf("admitted=%d refused=%d bytes=%d ceiling=%d verified_records=%d", admitted, attempts-admitted, info.Size(), limit, head.RecordCount)
}

func TestWaivedReservationRacesCapacityStop(t *testing.T) {
	e, _, _ := newIncrementalRun(t)
	sibling, _, _ := newIncrementalRun(t)
	const recordLimit = 1024
	failure := errors.New("storage unavailable")
	e.lastErr = failure
	for range 128 {
		capacity := NewCapacity(4096)
		e.capacity, sibling.capacity = capacity, capacity
		_, err := e.Reserve(1, recordLimit)
		if !errors.Is(err, ErrUnavailable) || !errors.Is(err, failure) {
			t.Fatalf("failed reservation = %v", err)
		}
		var waived *Lease
		var waiverErr, stopErr error
		start := make(chan struct{})
		var wg sync.WaitGroup
		wg.Go(func() {
			<-start
			waived, waiverErr = WaiveReservation(err)
		})
		wg.Go(func() {
			<-start
			_, stopErr = sibling.Reserve(100, recordLimit)
		})
		close(start)
		wg.Wait()
		if !errors.Is(stopErr, ErrCapacity) {
			t.Fatalf("sibling reservation = %v", stopErr)
		}
		if waiverErr != nil {
			if !errors.Is(waiverErr, ErrCapacity) || waived != nil {
				t.Fatalf("waiver racing stop = %v, %v", waived, waiverErr)
			}
		} else {
			if waived == nil || !waived.Stopping() {
				t.Fatal("waiver lost its capacity stop")
			}
			child, err := waived.Split(1)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := waived.Reserve(1); !errors.Is(err, ErrCapacity) {
				t.Fatalf("child after stop = %v", err)
			}
			waived.Release()
			waived.Release()
			select {
			case <-capacity.Drained():
				t.Fatal("drain passed an unsettled split")
			default:
			}
			child.Release()
			child.Release()
		}
		select {
		case <-capacity.Drained():
		default:
			t.Fatal("capacity did not drain")
		}
	}
}

func TestWaivedReservationDoesNotWriteNativeChain(t *testing.T) {
	e, _, _ := newIncrementalRun(t)
	sibling, _, _ := newIncrementalRun(t, e.capacity)
	path := filepath.Join(e.Dir(), "recorders", "pipelock.jsonl")
	before, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		t.Fatal(err)
	}
	sequence, head := e.seq, e.prev
	e.lastErr = errors.New("storage unavailable")
	activity := Activity{Class: "read", Direction: "in", ID: "example"}
	recordLimit := ActivityRecordLimit(len(activity.Class), len(activity.ID))
	_, err = e.Reserve(1, recordLimit)
	waived, err := WaiveReservation(err)
	if err != nil || waived == nil {
		t.Fatalf("waiving reservation = %v, %v", waived, err)
	}
	defer waived.Release()
	if _, err := waived.Reserve(1); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("child reservation on unavailable stream = %v", err)
	}
	// The old lease cannot write even if the emitter is otherwise healthy.
	e.lastErr = nil
	if _, err := e.PrepareActivity(activity, waived); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("emission with waived lease = %v", err)
	}
	if _, err := sibling.PrepareActivity(activity, waived); !errors.Is(err, ErrInvalidLease) {
		t.Fatalf("emission with foreign waived lease = %v", err)
	}
	after, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		t.Fatal(err)
	}
	if string(before) != string(after) || e.seq != sequence || e.prev != head || e.reserved != 0 {
		t.Error("waived emission changed the stream or its byte budget")
	}
	child, err := waived.Reserve(1)
	if err != nil || child == nil {
		t.Fatalf("child reservation on available stream = %v, %v", child, err)
	}
	child.Release()
	waived.Release()
	if _, err := e.PrepareActivity(activity, waived); !errors.Is(err, ErrInvalidLease) {
		t.Fatalf("emission with released waived lease = %v", err)
	}
}

func TestCapacityAccountsForPreparedRecordUntilCanceled(t *testing.T) {
	e, _, _ := newIncrementalRun(t)
	activity := Activity{Class: "read", Direction: "in", ID: "example"}
	bound := ActivityRecordLimit(len(activity.Class), len(activity.ID))
	e.capacity = NewCapacity(e.written + maxCloseBytes + bound)
	lease, err := e.Reserve(1, bound)
	if err != nil {
		t.Fatal(err)
	}
	pending, err := e.PrepareActivity(activity, lease)
	if err != nil {
		t.Fatal(err)
	}
	if competing, err := e.Reserve(1, 1); !errors.Is(err, ErrCapacity) {
		competing.Release()
		t.Fatalf("reserve against pending slot: %v, want %v", err, ErrCapacity)
	}
	pending.Cancel()
	pending.Cancel()
	if available := e.availableBytes(); available != 0 {
		t.Fatalf("available after cancel=%d, want 0", available)
	}
	if err := pending.Append(false); err == nil {
		t.Fatal("canceled record was appended")
	}
	lease.Release()
	if available := e.availableBytes(); available != bound {
		t.Fatalf("available after release=%d, want %d", available, bound)
	}
	if err := e.EmitClose(); err != nil {
		t.Fatal(err)
	}
}

func TestCapacityWriterRefusesOversizeBeforeAdvancing(t *testing.T) {
	e, dir, signer := newIncrementalRun(t)
	if err := e.EmitActivity(Activity{Class: "read", Direction: "in", ID: strings.Repeat("x", maxVerifyRecordBytes)}, false); !errors.Is(err, ErrRecordTooLarge) {
		t.Fatalf("oversized line: %v", err)
	}
	e.capacity = NewCapacity(e.written + maxCloseBytes)
	if err := e.EmitHeartbeat(); !errors.Is(err, ErrCapacity) {
		t.Fatalf("over-capacity heartbeat: %v", err)
	}
	if err := e.EmitClose(); err != nil {
		t.Fatal(err)
	}
	if head, err := VerifyRun(dir, incrementalRunID, signer); err != nil || head.RecordCount != 2 {
		t.Fatalf("close after refusal: head=%+v err=%v", head, err)
	}
}

func TestCapacityReleaseWaitsForPreparedRecord(t *testing.T) {
	for _, appendRecord := range []bool{true, false} {
		name := "cancel"
		if appendRecord {
			name = "append"
		}
		t.Run(name, func(t *testing.T) {
			e, _, _ := newIncrementalRun(t)
			activity := Activity{Class: "read", Direction: "in", ID: "example"}
			bound := ActivityRecordLimit(len(activity.Class), len(activity.ID))
			e.capacity = NewCapacity(e.written + maxCloseBytes + bound)
			lease, err := e.Reserve(1, bound)
			if err != nil {
				t.Fatal(err)
			}
			record, err := e.PrepareActivity(activity, lease)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := e.Reserve(1, bound); !errors.Is(err, ErrCapacity) {
				t.Fatalf("triggering stop: %v", err)
			}
			lease.Release()
			select {
			case <-e.capacity.Drained():
				t.Fatal("drain counted a pending record as settled")
			default:
			}
			if appendRecord {
				if err := record.Append(false); err != nil {
					t.Fatal(err)
				}
			} else {
				record.Cancel()
			}
			select {
			case <-e.capacity.Drained():
			default:
				t.Fatal("drain did not settle after resolving the pending record")
			}
			if err := e.EmitClose(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestCapacityRefusesInvalidReservations(t *testing.T) {
	e, _, _ := newIncrementalRun(t)
	other, _, _ := newIncrementalRun(t)
	activity := Activity{Class: "read", Direction: "in", ID: "example"}
	bound := ActivityRecordLimit(len(activity.Class), len(activity.ID))
	for _, invalid := range []struct {
		records int
		bytes   int64
	}{{0, bound}, {1, 0}, {1, maxVerifyRecordBytes + 1}} {
		if _, err := e.Reserve(invalid.records, invalid.bytes); err == nil {
			t.Fatalf("reserved invalid capacity: %+v", invalid)
		}
	}
	lease, err := e.Reserve(1, 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.PrepareActivity(activity, lease); !errors.Is(err, ErrRecordTooLarge) {
		t.Fatalf("oversized record in reservation: %v", err)
	}
	if _, err := other.PrepareActivity(activity, lease); !errors.Is(err, ErrInvalidLease) {
		t.Fatalf("used another stream's reservation: %v", err)
	}
	lease.Release()
	if _, err := e.PrepareActivity(activity, lease); !errors.Is(err, ErrInvalidLease) {
		t.Fatalf("used a released reservation: %v", err)
	}
	if err := e.EmitClose(); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Reserve(1, bound); err == nil {
		t.Fatal("closed stream admitted work")
	}
	if err := other.EmitClose(); err != nil {
		t.Fatal(err)
	}
}

func TestCapacityDrainIncludesUnreservedPreparedRecord(t *testing.T) {
	e, _, _ := newIncrementalRun(t)
	activity := Activity{Class: "read", Direction: "in", ID: "example"}
	bound := ActivityRecordLimit(len(activity.Class), len(activity.ID))
	e.capacity = NewCapacity(e.written + maxCloseBytes + bound)
	record, err := e.PrepareActivity(activity, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.Reserve(1, bound); !errors.Is(err, ErrCapacity) {
		t.Fatalf("expected the prepared write to consume capacity: %v", err)
	}
	select {
	case <-e.capacity.Drained():
		t.Fatal("drain completed before the prepared write")
	default:
	}
	if err := record.Append(false); err != nil {
		t.Fatal(err)
	}
	select {
	case <-e.capacity.Drained():
	default:
		t.Fatal("drain did not account for the appended record")
	}
	if err := e.EmitClose(); err != nil {
		t.Fatal(err)
	}
}

func TestCapacityPreparedRecordPreconditions(t *testing.T) {
	var absent *Emitter
	var released *Lease
	if absent.Capacity().Stopped() != nil {
		t.Fatal("absent emitter has a stop signal")
	}
	if lease, err := absent.Reserve(1, 1); lease != nil || err != nil {
		t.Fatalf("absent emitter reserved capacity: %v %v", lease, err)
	}
	released.Release()
	pending, err := absent.PrepareOpen()
	if err != nil || pending != nil {
		t.Fatalf("absent emitter prepared record: %v %v", pending, err)
	}
	pending.Cancel()
	if err := pending.Append(false); err != nil {
		t.Fatal(err)
	}

	e, _, _ := newIncrementalRun(t)
	if _, err := e.PrepareActivity(Activity{}, nil); err == nil {
		t.Fatal("invalid record accepted")
	}
	pending, err = e.PrepareHeartbeat()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.PrepareClose(); err == nil {
		t.Fatal("second record prepared before the first settled")
	}
	if err := e.Abort(); err != nil {
		t.Fatal(err)
	}
	if err := pending.Append(false); err == nil {
		t.Fatal("aborted record accepted")
	}
}

func TestCapacitySplitsAlreadyReservedRecordsAfterStop(t *testing.T) {
	e, dir, signer := newIncrementalRun(t)
	const records = 2
	activity := Activity{Class: "read", Direction: "in", ID: "fixture"}
	bound := ActivityRecordLimit(len(activity.Class), len(activity.ID))
	e.capacity = NewCapacity(e.written + maxCloseBytes + records*bound)
	parent, err := e.Reserve(records, bound)
	if err != nil {
		t.Fatal(err)
	}
	closed := make(chan struct{})
	finish := parent.OnStop(func() { close(closed) })
	if _, err := e.Reserve(1, bound); !errors.Is(err, ErrCapacity) {
		t.Fatalf("reserve past capacity: %v", err)
	}
	defer finish()
	select {
	case <-closed:
	case <-time.After(testwait.Deadline(time.Second)):
		t.Fatal("stop callback did not run")
	}
	child, err := parent.Split(1)
	if err != nil {
		t.Fatal(err)
	}
	for _, invalid := range []int{-1, 0, 2} {
		if _, err := parent.Split(invalid); !errors.Is(err, ErrInvalidLease) {
			t.Fatalf("split %d: %v", invalid, err)
		}
	}
	parent.Release()
	select {
	case <-e.capacity.Drained():
		t.Fatal("drained while split reservation was active")
	default:
	}
	if _, err := parent.Split(1); !errors.Is(err, ErrInvalidLease) {
		t.Fatalf("split released lease: %v", err)
	}
	record, err := e.PrepareActivity(activity, child)
	if err != nil {
		t.Fatal(err)
	}
	if err := record.Append(false); err != nil {
		t.Fatal(err)
	}
	child.Release()
	select {
	case <-e.capacity.Drained():
	default:
		t.Fatal("capacity did not drain after the final release")
	}
	if err := e.EmitClose(); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyRun(dir, e.run, signer); err != nil {
		t.Fatal(err)
	}
}

func TestCapacityLeaseCanDisarmStreamStop(t *testing.T) {
	e, _, _ := newIncrementalRun(t)
	var missing *Lease
	if lease, err := missing.Split(1); lease != nil || err != nil {
		t.Fatalf("split nil lease: %v, %v", lease, err)
	}
	if lease, err := missing.Reserve(1); lease != nil || err != nil {
		t.Fatalf("reserve with nil lease: %v, %v", lease, err)
	}
	missing.OnStop(func() { t.Error("nil lease closed a stream") })()
	if missing.Stopping() {
		t.Fatal("nil lease reports a stop")
	}
	bound := ActivityRecordLimit(4, 8)
	parent, err := e.Reserve(1, bound)
	if err != nil {
		t.Fatal(err)
	}
	if parent.Stopping() {
		t.Fatal("admission stopped before the limit")
	}
	finish := parent.OnStop(func() { t.Error("disarmed stream was closed") })
	finish()
	child, err := parent.Reserve(1)
	if err != nil {
		t.Fatal(err)
	}
	child.Release()
	e.capacity.mu.Lock()
	e.capacity.stopLocked()
	e.capacity.mu.Unlock()
	if !parent.Stopping() {
		t.Fatal("admitted lease did not see the capacity stop")
	}
	parent.Release()
	select {
	case <-e.capacity.Drained():
	default:
		t.Fatal("capacity did not drain after the final release")
	}
}

func TestCapacityRetirementRefusesOutstandingAdmission(t *testing.T) {
	capacity := NewCapacity(8192)
	e, dir, signer := newIncrementalRun(t, capacity)
	if got := e.Capacity(); got != capacity {
		t.Fatal("emitter did not use the supplied coordinator")
	}
	activity := Activity{Class: "fixture", Direction: "out", ID: "unit"}
	lease, err := e.Reserve(1, ActivityRecordLimit(len(activity.Class), len(activity.ID)))
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Release()
	record, err := e.PrepareActivity(activity, lease)
	if err != nil {
		t.Fatal(err)
	}
	if err := record.Append(true); err != nil {
		t.Fatal(err)
	}
	if err := e.EmitCloseIfIdle(); !errors.Is(err, ErrActiveAdmission) {
		t.Fatalf("retirement with spent lease = %v, want %v", err, ErrActiveAdmission)
	}
	lease.Release()
	if err := e.EmitCloseIfIdle(); err != nil {
		t.Fatal(err)
	}
	if head, err := VerifyRun(dir, incrementalRunID, signer); err != nil || head.RecordCount != 3 {
		t.Fatalf("verified retirement head=%+v error=%v", head, err)
	}
	if err := e.EmitCloseIfIdle(); err == nil || err.Error() != "native AEL run is closed" {
		t.Fatalf("second retirement = %v", err)
	}
}

func TestCapacityAdmissionRefusesUnhealthyEmitter(t *testing.T) {
	e, _, _ := newIncrementalRun(t)
	t.Cleanup(func() {
		if err := e.Abort(); err != nil {
			t.Error(err)
		}
	})
	e.fileSync = func(*os.File) error { return io.ErrClosedPipe }
	activity := Activity{Class: "fixture", Direction: "out", ID: "unit"}
	if err := e.EmitActivity(activity, true); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("durable append = %v, want %v", err, io.ErrClosedPipe)
	}
	if lease, err := e.Reserve(1, 1000); lease != nil || !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("admission lease=%v error=%v", lease, err)
	}
}

func TestCapacityWakeCutoffCanBeDisarmedDuringGrace(t *testing.T) {
	var absent *Capacity
	absent.OnStopAfter(0, func() { t.Error("absent capacity ran the cutoff") })()
	synctest.Test(t, func(t *testing.T) {
		const grace = time.Second
		c := NewCapacity(8192)
		reached := make(chan struct{})
		disarm := c.OnStopAfter(grace, func() { close(reached) })
		c.mu.Lock()
		c.stopLocked()
		c.mu.Unlock()
		synctest.Wait()
		select {
		case <-reached:
			t.Fatal("cutoff fired at the start of grace")
		default:
		}
		disarm()
		<-time.After(grace)
		synctest.Wait()
		select {
		case <-reached:
			t.Fatal("disarmed cutoff fired")
		default:
		}

		cutoff := make(chan time.Time, 1)
		join := c.OnStopAfter(grace, func() { cutoff <- time.Now() })
		defer join()
		synctest.Wait()
		select {
		case firedAt := <-cutoff:
			if want := c.stoppedAt.Add(grace); !firedAt.Equal(want) {
				t.Fatalf("cutoff at %s, want stop plus grace %s", firedAt, want)
			}
		default:
			t.Fatal("cutoff registered after grace did not run immediately")
		}
	})
}

func TestCapacityRefusesTimestampOutsideRFC3339(t *testing.T) {
	e, dir, signer := newIncrementalRun(t)
	now := e.now
	e.now = func() time.Time { return time.Date(10000, time.January, 1, 0, 0, 0, 0, time.UTC) }
	activity := Activity{Class: "fixture", Direction: "out", ID: "unit"}
	if err := e.EmitActivity(activity, true); err == nil || err.Error() != "native AEL timestamp is outside the RFC3339 year range" {
		t.Fatalf("activity timestamp refusal = %v", err)
	}
	e.now = now
	if err := e.EmitClose(); err != nil {
		t.Fatal(err)
	}
	if head, err := VerifyRun(dir, incrementalRunID, signer); err != nil || head.RecordCount != 2 {
		t.Fatalf("verified head after timestamp refusal=%+v error=%v", head, err)
	}
}

// Several shards can report a refusal as the shared run stops. The first
// one explains why admission closed, even if another cause follows.
func TestCapacityStopPreservesFirstCause(t *testing.T) {
	for _, first := range []error{nil, errors.New("storage refusal")} {
		c := NewCapacity(0)
		c.Stop(first)
		c.Stop(io.ErrClosedPipe)
		err := c.StopError()
		if !errors.Is(err, ErrCapacity) || errors.Is(err, io.ErrClosedPipe) {
			t.Fatalf("stop lost its original cause: %v", err)
		}
		if first != nil && !errors.Is(err, first) {
			t.Fatalf("missing storage refusal: %v", err)
		}
		if first == nil && err.Error() != ErrCapacity.Error() {
			t.Fatalf("unexpected stream limit diagnostic: %v", err)
		}
	}
}

func TestNativeUnleasedAppendReservesPastActiveLease(t *testing.T) {
	var missingLease *Lease
	if missingLease.ReceiptOwner() != nil {
		t.Fatal("nil lease returned a receipt owner")
	}
	var nilRecord *PreparedRecord
	if err := nilRecord.ReserveStorage(); err != nil {
		t.Fatalf("nil prepared record reserve = %v, want nil", err)
	}

	e, dir, signer := newIncrementalRun(t)
	activity := Activity{Class: "read", Direction: "in", ID: "example"}
	bound := ActivityRecordLimit(len(activity.Class), len(activity.ID))

	allowReserve := true
	e.SetReserveForTest(func(_ *os.File, _, _ int64) error {
		if !allowReserve {
			return syscall.ENOSPC
		}
		return nil
	})

	lease, err := e.Reserve(3, bound)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Release()
	owner := lease.ReceiptOwner()
	if owner == nil {
		t.Fatal("active lease missing receipt owner")
	}
	split, err := lease.Split(1)
	if err != nil {
		t.Fatal(err)
	}
	if split.ReceiptOwner() != owner {
		t.Fatal("split lease did not share its parent receipt owner")
	}
	split.Release()

	// Back the active lease on disk and append one slot so e.allocated > 0
	// and e.reserved > 0 while no prepared record is pending.
	leasedRec, err := e.PrepareActivity(activity, lease)
	if err != nil {
		t.Fatal(err)
	}
	if err := leasedRec.ReserveStorage(); err != nil {
		t.Fatalf("leased ReserveStorage: %v", err)
	}
	if err := leasedRec.Append(true); err != nil {
		t.Fatalf("first leased append: %v", err)
	}
	if err := leasedRec.ReserveStorage(); !errors.Is(err, ErrInvalidLease) {
		t.Fatalf("appended ReserveStorage = %v, want %v", err, ErrInvalidLease)
	}

	// An unleased record larger than the remaining slack past e.allocated must
	// reserve past e.written + e.reserved + size + maxCloseBytes and fail
	// closed with recorder.ErrReservation when storage is refused.
	unleasedActivity := Activity{Class: "read", Direction: "in", ID: strings.Repeat("u", 2048)}
	allowReserve = false
	if _, err := e.PrepareActivity(unleasedActivity, nil); !errors.Is(err, recorder.ErrReservation) || !errors.Is(err, syscall.ENOSPC) {
		t.Fatalf("unleased prepare with refused space = %v, want wrapped ErrReservation/ENOSPC", err)
	}

	allowReserve = true
	unleasedRec, err := e.PrepareActivity(unleasedActivity, nil)
	if err != nil {
		t.Fatalf("unleased prepare after space returned: %v", err)
	}
	if err := unleasedRec.Append(true); err != nil {
		t.Fatalf("unleased append: %v", err)
	}

	leasedRec, err = e.PrepareActivity(activity, lease)
	if err != nil {
		t.Fatalf("leased prepare after unleased refusal: %v", err)
	}
	if err := leasedRec.Append(true); err != nil {
		t.Fatalf("leased append: %v", err)
	}
	lease.Release()
	if err := e.EmitClose(); err != nil {
		t.Fatal(err)
	}
	if head, err := VerifyRun(dir, incrementalRunID, signer); err != nil || head.RecordCount != 5 {
		t.Fatalf("verified run head=%+v err=%v", head, err)
	}

	// Unleased ReserveStorage on a fresh run must include r.size and wrap
	// storage refusal as recorder.ErrReservation without closing the writer.
	e2, dir2, signer2 := newIncrementalRun(t)
	var requestedEnd int64
	e2.SetReserveForTest(func(_ *os.File, offset, length int64) error {
		requestedEnd = offset + length
		return syscall.ENOSPC
	})
	unleased2, err := e2.PrepareActivity(activity, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := unleased2.ReserveStorage(); !errors.Is(err, recorder.ErrReservation) || !errors.Is(err, syscall.ENOSPC) {
		t.Fatalf("unleased ReserveStorage refusal = %v, want wrapped ErrReservation/ENOSPC", err)
	}
	// The close allowance alone also forces an allocation, so check that
	// the request covers this record as well.
	if want := e2.written + unleased2.size + maxCloseBytes; requestedEnd != want {
		t.Fatalf("unleased reservation end = %d, want %d", requestedEnd, want)
	}
	e2.SetReserveForTest(func(_ *os.File, _, _ int64) error { return nil })
	if err := unleased2.ReserveStorage(); err != nil {
		t.Fatalf("unleased ReserveStorage after space returned: %v", err)
	}
	if err := unleased2.Append(true); err != nil {
		t.Fatal(err)
	}
	if err := e2.EmitClose(); err != nil {
		t.Fatal(err)
	}
	if head, err := VerifyRun(dir2, incrementalRunID, signer2); err != nil || head.RecordCount != 3 {
		t.Fatalf("second verified run head=%+v err=%v", head, err)
	}
}
