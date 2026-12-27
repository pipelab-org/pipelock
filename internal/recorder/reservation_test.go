// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package recorder

import (
	"cmp"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"
)

func TestReservationRefusesBeforeAdvance(t *testing.T) {
	r := newDurableTestRecorder(t, Config{})
	defer func() { _ = r.Close() }()
	e := Entry{SessionID: durableTestSession, Type: "test"}
	var scan ReceiptScan
	scan.Storage.RequireStorage(nil, "one", true)
	calls := 0
	for _, failure := range []error{syscall.ENOSPC, errors.ErrUnsupported} {
		r.reserveSpace = func(_ *os.File, offset, size int64) error {
			if offset != 0 || size <= MaxEntryLineBytes+1+2*int64(r.span.maxCheckpointBytes) {
				t.Fatalf("range %d + %d", offset, size)
			}
			calls++
			return failure
		}
		advanced := false
		err := r.recordPrepared(e, &scan, func() { advanced = true }, true)
		if !errors.Is(err, ErrReservation) || !errors.Is(err, failure) || advanced || r.span.storage.held != 0 || r.seq != 0 {
			t.Fatalf("err=%v advanced=%t held=%d seq=%d", err, advanced, r.span.storage.held, r.seq)
		}
	}
	if err := r.Record(e); err != nil || calls != 2 {
		t.Fatalf("optional write: calls=%d err=%v", calls, err)
	}
}

func TestReservationPreservesPending(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("requires physical allocation")
	}
	for _, tc := range []struct{ count, actions, interval int }{
		{10000, 1, 1000}, {10000, 10, 1}, {1, 2, 100}, {2, 3, 2}, {3, 4, 2}, {10000, 9, 1000},
	} {
		t.Run(fmt.Sprintf("rotate%d-pending%d-checkpoint%d", tc.count, tc.actions, tc.interval), func(t *testing.T) {
			r := newDurableTestRecorder(t, Config{MaxEntriesPerFile: tc.count, CheckpointInterval: tc.interval})
			defer func() { _ = r.Close() }()
			r.SetObserver(&byteLimitObserver{limit: 1024})
			e := Entry{SessionID: durableTestSession, Type: "test"}
			owner := new(ReceiptOwner)
			owner.Retain()
			owner.Retain()
			for i := range tc.actions {
				var scan ReceiptScan
				scan.Storage.RequireStorage(owner, fmt.Sprint(i), true)
				if err := r.recordPrepared(e, &scan, nil, true); err != nil {
					t.Fatalf("intent %d: %v", i, err)
				}
			}
			owner.Release()
			r.reserveSpace = func(f *os.File, off, size int64) error {
				t.Errorf("unexpected extension after send offset=%d size=%d", off, size)
				return syscall.ENOSPC
			}
			e.Detail = strings.Repeat("x", MaxEntryLineBytes-1024)
			for i := tc.actions - 1; i >= 0; i-- {
				var scan ReceiptScan
				scan.Storage.SettleStorage(owner, fmt.Sprint(i))
				if err := r.recordPrepared(e, &scan, nil, true); err != nil {
					t.Fatalf("outcome %d: %v", i, err)
				}
			}
			owner.Release()
			if r.span.storage.held != 0 {
				t.Fatal("held outcomes after settlement")
			}
			if err := r.Close(); err != nil {
				t.Fatal(err)
			}
			if len(r.span.storage.spares) != 0 {
				t.Fatal("unreleased rollover file")
			}
			files, err := filepath.Glob(filepath.Join(r.cfg.Dir, "evidence-*.jsonl"))
			if err != nil {
				t.Fatal(err)
			}
			var all []Entry
			for _, file := range files {
				entries, err := ReadEntries(file)
				if err != nil || len(entries) == 0 {
					t.Fatalf("read segment: %v", err)
				}
				all = append(all, entries...)
			}
			slices.SortFunc(all, func(a, b Entry) int { return cmp.Compare(a.Sequence, b.Sequence) })
			n := 0
			for _, entry := range all {
				if entry.Type == "test" {
					n++
				}
			}
			if n != 2*tc.actions {
				t.Fatalf("got %d entries", n)
			}
			if err := VerifyChain(all); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestReservationNeedsRecorder(t *testing.T) {
	r, err := New(Config{}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	var scan ReceiptScan
	scan.Storage.RequireStorage(nil, "one", true)
	advanced := false
	err = r.RecordDurableWithReceiptScanPreAdvance(Entry{}, &scan, func() { advanced = true })
	if !errors.Is(err, ErrReservation) || advanced {
		t.Fatalf("disabled recorder err=%v advanced=%t", err, advanced)
	}
}

func TestReservationCancellationAndFamilyOwnership(t *testing.T) {
	owner := new(ReceiptOwner)
	owner.Retain()
	owner.Retain()
	w := storageWindow{}
	var scan ReceiptScan
	scan.Storage.RequireStorage(owner, "a", true)
	for _, family := range []string{"action", "decision"} {
		scan.Storage.key.family = family
		w.appended(scan.Storage, false)
	}
	owner.Release()
	w.reap()
	if w.held != 2 {
		t.Fatal("terminal split lost a pending receipt")
	}
	scan.Storage.SettleStorage(owner, "a")
	scan.Storage.key.family = "action"
	w.appended(scan.Storage, false)
	w.appended(scan.Storage, false)
	if w.held != 1 {
		t.Fatal("duplicate outcome consumed another family's space")
	}
	owner.Release()
	w.reap()
	if w.held != 0 || len(w.pending) != 0 {
		t.Fatal("canceled request retained storage")
	}
}
