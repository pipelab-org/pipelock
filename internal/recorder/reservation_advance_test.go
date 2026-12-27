// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package recorder

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// A reservation refusal attempts no write. Only a result already owed for a
// sent action consumes the caller's chain position, both at the entry's own
// reservation and at the early checkpoint ahead of it.
func TestReservationRefusalChainPosition(t *testing.T) {
	requests := []struct {
		name     string
		storage  func(*StorageRequest)
		advances int
	}{
		{name: "ordinary", storage: func(*StorageRequest) {}},
		{name: "required", storage: func(s *StorageRequest) { s.RequireStorage(nil, "next", true) }},
		{name: "heartbeat", storage: func(s *StorageRequest) { *s = RequiredHeartbeat() }},
		{name: "owed outcome", storage: func(s *StorageRequest) { s.SettleStorage(nil, "unreserved") }, advances: 1},
	}
	for _, point := range []struct {
		name  string
		limit int
	}{
		{name: "entry"},
		{name: "early checkpoint", limit: 1024},
	} {
		for _, tc := range requests {
			t.Run(point.name+"/"+tc.name, func(t *testing.T) {
				r := newDurableTestRecorder(t, Config{})
				defer func() { _ = r.Close() }()
				r.SetObserver(&byteLimitObserver{limit: point.limit})
				r.SetReserveForTest(func(*os.File, int64, int64) error { return nil })
				e := Entry{SessionID: durableTestSession, Type: "test", Detail: strings.Repeat("x", 512)}
				held := &ReceiptScan{}
				held.Storage.RequireStorage(nil, "held", true)
				if err := r.recordPrepared(e, held, nil, true); err != nil {
					t.Fatal(err)
				}
				// A newly opened segment holds no reserved bytes yet.
				r.mu.Lock()
				r.span.storage.end = 0
				seq := r.seq
				r.mu.Unlock()
				r.SetReserveForTest(func(*os.File, int64, int64) error { return syscall.ENOSPC })

				scan := &ReceiptScan{}
				tc.storage(&scan.Storage)
				advances := 0
				err := r.recordPrepared(e, scan, func() { advances++ }, true)
				if !errors.Is(err, ErrReservation) || !errors.Is(err, syscall.ENOSPC) {
					t.Fatalf("err = %v, want ENOSPC reservation refusal", err)
				}
				if early := strings.Contains(err.Error(), "writing early checkpoint"); early != (point.limit != 0) {
					t.Fatalf("refused at the wrong point: %v", err)
				}
				if advances != tc.advances {
					t.Fatalf("advances = %d, want %d", advances, tc.advances)
				}
				r.mu.Lock()
				defer r.mu.Unlock()
				if r.seq != seq {
					t.Fatalf("refusal wrote an entry: seq %d, want %d", r.seq, seq)
				}
			})
		}
	}
}

// A storage failure before reservation loses the record, so the chain position
// is consumed unless the record is one that had not yet been admitted.
func TestPreReservationStorageFailureChainPosition(t *testing.T) {
	failures := []struct {
		name    string
		corrupt func(t *testing.T, r *Recorder)
	}{
		{name: "torn tail", corrupt: func(t *testing.T, r *Recorder) {
			f, err := os.OpenFile(filepath.Clean(r.file.Name()), os.O_WRONLY|os.O_APPEND, 0o600)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := f.WriteString("{"); err != nil {
				t.Fatal(err)
			}
			if err := f.Close(); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "capacity check", corrupt: func(t *testing.T, r *Recorder) {
			if err := r.file.Close(); err != nil {
				t.Fatal(err)
			}
		}},
	}
	for _, failure := range failures {
		for _, tc := range []struct {
			name     string
			storage  func(*StorageRequest)
			advances int
		}{
			{name: "ordinary", storage: func(*StorageRequest) {}, advances: 1},
			{name: "owed outcome", storage: func(s *StorageRequest) { s.SettleStorage(nil, "sent") }, advances: 1},
			{name: "required", storage: func(s *StorageRequest) { s.RequireStorage(nil, "next", true) }},
			{name: "heartbeat", storage: func(s *StorageRequest) { *s = RequiredHeartbeat() }},
		} {
			t.Run(failure.name+"/"+tc.name, func(t *testing.T) {
				r := newDurableTestRecorder(t, Config{})
				defer func() { _ = r.Close() }()
				r.SetReserveForTest(func(*os.File, int64, int64) error { return nil })
				e := Entry{SessionID: durableTestSession, Type: "test"}
				if err := r.recordPrepared(e, nil, nil, true); err != nil {
					t.Fatal(err)
				}
				failure.corrupt(t, r)
				scan := &ReceiptScan{}
				tc.storage(&scan.Storage)
				advances := 0
				err := r.recordPrepared(e, scan, func() { advances++ }, true)
				if err == nil || errors.Is(err, ErrReservation) {
					t.Fatalf("err = %v, want a storage failure", err)
				}
				if advances != tc.advances {
					t.Fatalf("advances = %d, want %d: %v", advances, tc.advances, err)
				}
			})
		}
	}
}
