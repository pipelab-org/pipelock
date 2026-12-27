// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package recorder

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func recordReserved(r *Recorder, session string, owner *ReceiptOwner, action string, outcome bool, size int) error {
	var scan ReceiptScan
	if outcome {
		scan.Storage.SettleStorage(owner, action)
	} else {
		scan.Storage.RequireStorage(owner, action, true)
	}
	e := Entry{SessionID: session, Type: "test", Detail: strings.Repeat("x", size)}
	if r.groupSessions == nil {
		return r.recordPrepared(e, &scan, nil, true)
	}
	r.groupMu.Lock()
	defer r.groupMu.Unlock()
	return r.withGroupSessionLocked(session, func() error { return r.recordPrepared(e, &scan, nil, false) })
}

func heldOwner() *ReceiptOwner {
	owner := new(ReceiptOwner)
	owner.Retain()
	return owner
}

// The checkpoint due with a file's last counted entry lands in that same
// file, ahead of rotation, so a spare alone does not back it.
func TestReservationCoversCheckpointAtCountBoundary(t *testing.T) {
	for limit := 2; limit <= 5; limit++ {
		t.Run(fmt.Sprint(limit), func(t *testing.T) {
			r := newDurableTestRecorder(t, Config{MaxEntriesPerFile: limit, CheckpointInterval: limit})
			defer func() { _ = r.Close() }()
			owner := heldOwner()
			defer owner.Release()
			for i := range limit - 1 {
				if err := r.Record(Entry{SessionID: durableTestSession, Type: "test", Detail: i}); err != nil {
					t.Fatal(err)
				}
			}
			// Admission is the last allocation. The checkpoint follows it.
			admitted := false
			r.SetReserveForTest(func(f *os.File, off, size int64) error {
				if admitted {
					return syscall.ENOSPC
				}
				return ReserveFileSpace(f, off, size)
			})
			var scan ReceiptScan
			scan.Storage.RequireStorage(owner, "a", true)
			err := r.recordPrepared(Entry{SessionID: durableTestSession, Type: "test"}, &scan, func() { admitted = true }, true)
			if err != nil {
				t.Fatalf("checkpoint after admission: %v", err)
			}
			if err := recordReserved(r, durableTestSession, owner, "a", true, MaxEntryLineBytes-1024); err != nil {
				t.Fatal(err)
			}
			if err := r.Close(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// A failure after the spare is named must not strand later records behind
// the name it left.
func TestReservationRotationRecoversFromFailedActivation(t *testing.T) {
	r := newDurableTestRecorder(t, Config{MaxEntriesPerFile: 2})
	defer func() { _ = r.Close() }()
	owner := heldOwner()
	defer owner.Release()
	for _, id := range []string{"a", "b"} {
		if err := recordReserved(r, durableTestSession, owner, id, false, 1); err != nil {
			t.Fatal(err)
		}
	}
	sync := r.dirSync
	r.dirSync = func(string) error { return errors.New("transient") }
	if err := recordReserved(r, durableTestSession, owner, "a", true, 1); err == nil {
		t.Fatal("directory sync failure was hidden")
	}
	r.dirSync = sync
	for _, id := range []string{"a", "b"} {
		if err := recordReserved(r, durableTestSession, owner, id, true, 1); err != nil {
			t.Fatalf("outcome %s after recovery: %v", id, err)
		}
	}
}

func TestReservationReleasesUnusedBlocks(t *testing.T) {
	r := newDurableTestRecorder(t, Config{MaxEntriesPerFile: 4})
	owner := heldOwner()
	for i := range 6 {
		id := fmt.Sprint(i)
		if err := errors.Join(recordReserved(r, durableTestSession, owner, id, false, 1), recordReserved(r, durableTestSession, owner, id, true, 1)); err != nil {
			t.Fatal(err)
		}
	}
	owner.Release()
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	files, err := filepath.Glob(filepath.Join(r.cfg.Dir, "evidence-*.jsonl"))
	if err != nil || len(files) < 3 {
		t.Fatalf("segments = %d, error = %v", len(files), err)
	}
	for _, file := range files {
		info, err := os.Stat(file)
		if err != nil {
			t.Fatal(err)
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			t.Fatal("missing block count")
		}
		if unused := stat.Blocks*512 - info.Size(); unused > 64<<10 {
			t.Errorf("%s keeps %d unused bytes after close", filepath.Base(file), unused)
		}
		if entries, err := ReadEntries(file); err != nil || len(entries) == 0 {
			t.Errorf("read closed segment: %d entries, %v", len(entries), err)
		}
	}
}

// Another writer attached to the segment may still be appending.
func TestReservationKeepsBlocksOfSharedSegment(t *testing.T) {
	r := newDurableTestRecorder(t, Config{})
	owner := heldOwner()
	defer owner.Release()
	if err := recordReserved(r, durableTestSession, owner, "a", false, 1); err != nil {
		t.Fatal(err)
	}
	other, err := os.Open(r.file.Name())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = other.Close() }()
	if err := lockEvidenceFileForWrite(other); err != nil {
		t.Fatal(err)
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	info, err := other.Stat()
	if err != nil {
		t.Fatal(err)
	}
	if stat, ok := info.Sys().(*syscall.Stat_t); !ok || stat.Blocks*512 < MaxEntryLineBytes {
		t.Fatal("close resized a segment another writer holds")
	}
}

func TestGroupCloseReleasesSpares(t *testing.T) {
	r, _, _ := newGroupRecorder(t)
	r.cfg.MaxEntriesPerFile = 2
	sessions := groupSessionIDs(t, 2)
	if err := r.AcquireGroupSessions(sessions); err != nil {
		t.Fatal(err)
	}
	owner := heldOwner()
	defer owner.Release()
	if err := recordReserved(r, sessions[1], owner, "a", false, 1); err != nil {
		t.Fatal(err)
	}
	spares := r.groupSessions[sessions[1]].span.storage.spares
	if len(spares) == 0 {
		t.Fatal("no spare to release")
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := spares[0].Stat(); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("spare still open after group close: %v", err)
	}
}

func TestReservationAccountsForCheckpointSize(t *testing.T) {
	r := newDurableTestRecorder(t, Config{})
	defer func() { _ = r.Close() }()
	owner := heldOwner()
	defer owner.Release()
	const pending = 14
	for i := range pending {
		if err := recordReserved(r, durableTestSession, owner, fmt.Sprint(i), false, 1); err != nil {
			t.Fatal(err)
		}
	}
	// Fourteen maximum lines and their checkpoints fit across two
	// eight-MiB files even with a partial line of space lost at rotation.
	if n := len(r.span.storage.spares); n != 1 {
		t.Errorf("reserved %d extra files, want one", n)
	}
	r.SetReserveForTest(func(*os.File, int64, int64) error { return syscall.ENOSPC })
	for i := range pending {
		if err := recordReserved(r, durableTestSession, owner, fmt.Sprint(i), true, MaxEntryLineBytes-1024); err != nil {
			t.Fatalf("outcome %d: %v", i, err)
		}
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
}

// Count rotation waits for pending syncs without holding back other
// writers, so settled outcomes can land past the entry limit first.
func TestReservationCoversOutcomesBeforeCountRotation(t *testing.T) {
	for _, limit := range []int{4, 9} {
		t.Run(fmt.Sprint(limit), func(t *testing.T) {
			r := newDurableTestRecorder(t, Config{MaxEntriesPerFile: limit})
			t.Cleanup(func() { _ = r.Close() })
			owner := heldOwner()
			defer owner.Release()
			var tickets []*DurableTicket
			// Close waits for every issued ticket.
			defer func() {
				for _, ticket := range tickets {
					_ = ticket.Wait()
				}
			}()
			add := func(action string, outcome bool, size int) {
				t.Helper()
				var scan ReceiptScan
				if outcome {
					scan.Storage.SettleStorage(owner, action)
				} else {
					scan.Storage.RequireStorage(owner, action, true)
				}
				ticket, err := r.appendDurableLegacy(Entry{
					SessionID: durableTestSession, Type: "test", Detail: strings.Repeat("x", size),
				}, &scan, nil)
				if err != nil {
					t.Fatalf("action %s outcome=%t entries=%d: %v", action, outcome, r.fileEntryCount, err)
				}
				tickets = append(tickets, ticket)
			}
			for i := range limit {
				add(fmt.Sprint(i), false, 1)
			}
			r.SetReserveForTest(func(*os.File, int64, int64) error { return syscall.ENOSPC })
			for i := range limit {
				add(fmt.Sprint(i), true, MaxEntryLineBytes-1024)
			}
			for _, ticket := range tickets {
				if err := ticket.Wait(); err != nil {
					t.Fatal(err)
				}
			}
			if err := r.Close(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestSpareRefusalDoesNotGrowCurrentAllocation(t *testing.T) {
	r := newDurableTestRecorder(t, Config{MaxEntriesPerFile: 2})
	defer func() { _ = r.Close() }()
	var current bool
	r.SetReserveForTest(func(f *os.File, _, _ int64) error {
		if f != r.file {
			return syscall.ENOSPC
		}
		current = true
		return nil
	})
	err := recordReserved(r, durableTestSession, nil, "one", false, 1)
	if !errors.Is(err, syscall.ENOSPC) || current || r.span.storage.end != 0 || len(r.span.storage.spares) != 0 {
		t.Fatalf("refused append: err=%v current=%t window=%+v", err, current, r.span.storage)
	}
}

func TestReleaseFileSpacePreservesWrittenRecords(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "reserved")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	const entry = "recorded\n"
	if _, err := f.WriteString(entry); err != nil {
		t.Fatal(err)
	}
	if err := ReserveFileSpace(f, int64(len(entry)), MaxEntryLineBytes); err != nil {
		t.Fatal(err)
	}
	if !ReleaseFileSpace(f) {
		t.Fatal("release failed")
	}
	data, err := os.ReadFile(filepath.Clean(f.Name()))
	if err != nil || string(data) != entry {
		t.Fatalf("record changed after release: %q, %v", data, err)
	}
}

// Damaged and failed segments are kept as evidence, not as disk reservations.
func TestRetiredSegmentReleasesUnusedBlocks(t *testing.T) {
	for _, tc := range []struct {
		name   string
		shared bool
		retire func(*testing.T, *Recorder)
	}{
		{"torn recovery", false, recoverTornReservation},
		{"torn recovery beside another writer", true, recoverTornReservation},
		{"failed flush", false, func(t *testing.T, r *Recorder) {
			r.writer = bufio.NewWriter(failedWriter{})
			if err := r.writer.WriteByte('x'); err != nil {
				t.Fatal(err)
			}
			if err := r.Close(); !errors.Is(err, syscall.EIO) {
				t.Fatalf("close = %v, want flush failure", err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newDurableTestRecorder(t, Config{})
			defer func() { _ = r.Close() }()
			owner := heldOwner()
			defer owner.Release()
			if err := recordReserved(r, durableTestSession, owner, "a", false, 1); err != nil {
				t.Fatal(err)
			}
			path := filepath.Clean(r.file.Name())
			f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = f.Close() }()
			if tc.shared {
				if err := lockEvidenceFileForWrite(f); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := f.WriteString("\x00\x00"); err != nil {
				t.Fatal(err)
			}
			before, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}

			tc.retire(t, r)

			after, err := os.ReadFile(path)
			if err != nil || !bytes.Equal(before, after) {
				t.Fatalf("retired segment changed, read error = %v", err)
			}
			info, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			stat, ok := info.Sys().(*syscall.Stat_t)
			if !ok {
				t.Fatal("missing block count")
			}
			unused := stat.Blocks*512 - info.Size()
			if released := unused <= 64<<10; released == tc.shared {
				t.Fatalf("shared=%t segment keeps %d unused bytes", tc.shared, unused)
			}
		})
	}
}

type failedWriter struct{}

func (failedWriter) Write([]byte) (int, error) { return 0, syscall.EIO }

func recoverTornReservation(t *testing.T, r *Recorder) {
	t.Helper()
	if _, err := r.RecoverTornRunSession("proxy"); err != nil {
		t.Fatal(err)
	}
}

// A single outcome and its checkpoints fit within two maximum lines, even
// when the next file has to be reserved before the count boundary.
func TestReservationGrowsSpareOnlyForAdmittedWork(t *testing.T) {
	r := newDurableTestRecorder(t, Config{MaxEntriesPerFile: 3})
	defer func() { _ = r.Close() }()
	owner := heldOwner()
	defer owner.Release()
	var spareEnd int64
	const budget = 2 * MaxEntryLineBytes
	r.SetReserveForTest(func(f *os.File, off, size int64) error {
		if f != r.file {
			if off+size > budget {
				return syscall.ENOSPC
			}
			spareEnd = off + size
		}
		return ReserveFileSpace(f, off, size)
	})
	if err := recordReserved(r, durableTestSession, owner, "a", false, 1); err != nil {
		t.Fatalf("one outcome fits: %v", err)
	}
	if spareEnd < MaxEntryLineBytes+1 {
		t.Fatalf("spare covers only %d bytes", spareEnd)
	}
	if err := recordReserved(r, durableTestSession, owner, "b", false, 1); !errors.Is(err, syscall.ENOSPC) {
		t.Fatalf("second outcome exceeds spare allowance: %v", err)
	}
	if r.span.storage.held != 1 || r.seq != 1 {
		t.Fatalf("refusal changed held=%d seq=%d", r.span.storage.held, r.seq)
	}

	// Let the second intent extend the first spare. No more allocation
	// is available while the outcomes cross the rotation boundary.
	r.SetReserveForTest(ReserveFileSpace)
	if err := recordReserved(r, durableTestSession, owner, "b", false, 1); err != nil {
		t.Fatal(err)
	}
	r.SetReserveForTest(func(*os.File, int64, int64) error { return syscall.ENOSPC })
	for _, id := range []string{"a", "b"} {
		if err := recordReserved(r, durableTestSession, owner, id, true, MaxEntryLineBytes-1024); err != nil {
			t.Fatalf("reserved outcome %s: %v", id, err)
		}
	}
	if end := r.span.storage.end; end <= budget || end >= MaxEvidenceReadFileBytes {
		t.Fatalf("activated spare claims %d bytes", end)
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
}
