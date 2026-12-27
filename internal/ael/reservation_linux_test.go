// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package ael

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestNativeReservationReleasedAtClose(t *testing.T) {
	for _, tc := range []struct {
		name string
		end  func(*Emitter) error
	}{{"close", (*Emitter).EmitClose}, {"abort", (*Emitter).Abort}} {
		t.Run(tc.name, func(t *testing.T) {
			e, _, _ := newIncrementalRun(t)
			activity := Activity{Class: "read", Direction: "in", ID: "example"}
			lease, err := e.Reserve(1024, ActivityRecordLimit(len(activity.Class), len(activity.ID)))
			if err != nil {
				t.Fatal(err)
			}
			record, err := e.PrepareActivity(activity, lease)
			if err != nil {
				t.Fatal(err)
			}
			if err := record.ReserveStorage(); err != nil {
				t.Fatal(err)
			}
			if err := record.Append(true); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(e.Dir(), "recorders", "pipelock.jsonl")
			unused := func() int64 {
				info, err := os.Stat(path)
				if err != nil {
					t.Fatal(err)
				}
				stat, ok := info.Sys().(*syscall.Stat_t)
				if !ok {
					t.Fatal("missing block count")
				}
				return stat.Blocks*512 - info.Size()
			}
			if got := unused(); got < 512<<10 {
				t.Fatalf("live reservation = %d bytes", got)
			}
			lease.Release()
			if err := tc.end(e); err != nil {
				t.Fatal(err)
			}
			if got := unused(); got > 64<<10 {
				t.Fatalf("closed log keeps %d unused bytes", got)
			}
		})
	}
}

func TestNativeReservationCancelReturnsUnusedBlocks(t *testing.T) {
	e, _, _ := newIncrementalRun(t)
	defer func() { _ = e.Abort() }()
	activity := Activity{Class: "read", Direction: "in", ID: "example"}
	lease, err := e.Reserve(1024, ActivityRecordLimit(len(activity.Class), len(activity.ID)))
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Release()
	record, err := e.PrepareActivity(activity, lease)
	if err != nil {
		t.Fatal(err)
	}
	if err := record.ReserveStorage(); err != nil {
		t.Fatal(err)
	}
	record.Cancel()
	info, err := e.file.Stat()
	if err != nil {
		t.Fatal(err)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		t.Fatal("missing block count")
	}
	if excess := stat.Blocks*512 - info.Size(); excess > 64<<10 || e.allocated > e.written {
		t.Fatalf("cancelled record kept %d unused bytes, allocation end %d, written %d", excess, e.allocated, e.written)
	}
}

func TestNativeCancellationPreservesEarlierReservation(t *testing.T) {
	e, _, _ := newIncrementalRun(t)
	defer func() { _ = e.Abort() }()
	activity := Activity{Class: "read", Direction: "in", ID: "example"}
	prepare := func() *PreparedRecord {
		t.Helper()
		lease, err := e.Reserve(1024, ActivityRecordLimit(len(activity.Class), len(activity.ID)))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(lease.Release)
		record, err := e.PrepareActivity(activity, lease)
		if err != nil {
			t.Fatal(err)
		}
		if err := record.ReserveStorage(); err != nil {
			t.Fatal(err)
		}
		return record
	}
	if err := prepare().Append(true); err != nil {
		t.Fatal(err)
	}
	before := e.allocated
	second := prepare()
	if e.allocated <= before {
		t.Fatal("second reservation did not extend the first")
	}
	extended := e.allocated
	second.Cancel()
	if e.allocated != extended {
		t.Fatalf("allocation = %d, want %d", e.allocated, extended)
	}
	info, err := e.file.Stat()
	if err != nil {
		t.Fatal(err)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		t.Fatal("missing block count")
	}
	if allocated := stat.Blocks * 512; allocated < extended || info.Size() != e.written {
		t.Fatalf("reserved %d bytes for %d, log size %d, written %d", allocated, extended, info.Size(), e.written)
	}

	// A new admission of the same size can reuse the entire canceled tail.
	second.lease.Release()
	e.SetReserveForTest(func(*os.File, int64, int64) error { return syscall.ENOSPC })
	if err := prepare().Append(true); err != nil {
		t.Fatalf("reuse after cancellation: %v", err)
	}
}
