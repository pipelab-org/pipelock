// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package recorder

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/crypto/nacl/box"

	"github.com/luckyPipewrench/pipelock/internal/testwait"
)

type byteLimitObserver struct {
	limit   int
	entries []Entry
}

func (o *byteLimitObserver) CheckpointByteLimit() int { return o.limit }

func (o *byteLimitObserver) ObserveRecorderEntry(e Entry) {
	o.entries = append(o.entries, e)
}

func TestCheckpointByteLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		// All entries, including the checkpoint, have nine fractional
		// timestamp digits. Measure a real signed span including framing.
		<-time.After(time.Nanosecond)
		record := func(limit int) []Entry {
			r, key, _ := newGroupRecorder(t)
			o := &byteLimitObserver{limit: limit}
			r.SetObserver(o)
			for _, detail := range []string{"first", "escaped <>&\n"} {
				if err := r.Record(Entry{SessionID: "size", Type: "test", Detail: detail}); err != nil {
					t.Fatal(err)
				}
			}
			if err := r.Close(); err != nil {
				t.Fatal(err)
			}
			if err := VerifyChain(o.entries, key.Public().(ed25519.PublicKey)); err != nil {
				t.Fatal(err)
			}
			return o.entries
		}
		var size int
		for _, e := range record(0) {
			data, err := json.Marshal(e)
			if err != nil {
				t.Fatal(err)
			}
			size += len(data) + 1
		}
		for _, delta := range []int{-1, 0, 1} {
			entries := record(size + delta)
			want := 3
			if delta < 0 {
				want = 4
			}
			if len(entries) != want || entries[want-1].Type != checkpointType ||
				(entries[1].Type == checkpointType) != (delta < 0) {
				t.Fatalf("limit %d for %d bytes: %d entries, want %d with closing checkpoints", size+delta, size, len(entries), want)
			}
		}
	})
}

func TestCheckpointByteLimitWaitsForDurability(t *testing.T) {
	for _, tc := range []struct {
		name string
		fail bool
	}{{"confirmed", false}, {"failed", true}} {
		t.Run(tc.name, func(t *testing.T) {
			r := newDurableTestRecorder(t, Config{MaxEntriesPerFile: 2})
			defer func() { _ = r.Close() }()
			o := &byteLimitObserver{limit: 1024}
			r.SetObserver(o)
			gate := make(chan struct{})
			release := sync.OnceFunc(func() { close(gate) })
			defer release()
			r.SetSyncForTest(func(*os.File) error {
				<-gate
				if tc.fail {
					return errors.New("sync failed")
				}
				return nil
			})
			waiting := make(chan struct{})
			r.durableWaitHook = sync.OnceFunc(func() { close(waiting) })
			first := appendTestTicket(t, r, strings.Repeat("a", 512))
			done := make(chan error, 1)
			advanced := 0
			go func() {
				e := Entry{Type: "test", SessionID: durableTestSession, Detail: strings.Repeat("b", 512)}
				done <- r.RecordWithReceiptScanPreAdvance(e, nil, func() { advanced++ })
			}()
			waitForDone(t, waiting, "checkpoint waiting on prior sync")
			release()
			err := waitForDone(t, done, "next record")
			firstErr := first.Wait()
			if tc.fail {
				if !errors.Is(err, ErrDurabilityInherited) || !errors.Is(firstErr, ErrDurability) || advanced != 0 || len(o.entries) != 0 {
					t.Fatalf("failed sync: first=%v next=%v advances=%d observed=%d", firstErr, err, advanced, len(o.entries))
				}
				return
			}
			if firstErr != nil || err != nil || advanced != 1 {
				t.Fatalf("first=%v next=%v advances=%d", firstErr, err, advanced)
			}
			if err := r.Close(); err != nil {
				t.Fatal(err)
			}
			if len(o.entries) != 4 || o.entries[1].Type != checkpointType || o.entries[3].Type != checkpointType {
				t.Fatalf("observer did not receive two complete spans: %d entries", len(o.entries))
			}
			if err := VerifyChain(o.entries); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// A failed append never reaches the observer. The other writes must be
// accounted for in order, even if recovery wins the race with Wait.
func TestCheckpointByteLimitFailedSyncHeldOrder(t *testing.T) {
	for _, tc := range []struct {
		name    string
		recover bool
		prefix  bool
		want    []uint64
	}{
		{name: "same run", want: []uint64{1, 3}},
		{name: "fresh run", recover: true, want: []uint64{1, 3, 0}},
		{name: "confirmed before failure", recover: true, prefix: true, want: []uint64{0, 2, 4, 0}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newDurableTestRecorder(t, Config{})
			defer func() { _ = r.Close() }()
			o := &byteLimitObserver{limit: MaxEntryLineBytes}
			r.SetObserver(o)
			gate := make(chan struct{})
			release := sync.OnceFunc(func() { close(gate) })
			var prefix *DurableTicket
			var tickets []*DurableTicket
			defer func() {
				release()
				_ = prefix.Wait()
				for _, ticket := range tickets {
					_ = ticket.Wait()
				}
			}()
			if tc.prefix {
				// Settle the first sync, but delay the caller's Wait until
				// a later batch has failed and recovery has changed runs.
				prefix = appendTestTicket(t, r, "confirmed")
				waitForDone(t, prefix.pending.reservation.batch.done, "confirmed prefix")
			}
			r.SetSyncForTest(func(*os.File) error {
				<-gate
				return errors.New("sync failed")
			})
			for range 2 {
				tickets = append(tickets, appendTestTicket(t, r, "unconfirmed"))
				if err := r.Record(Entry{SessionID: durableTestSession, Type: "test"}); err != nil {
					t.Fatal(err)
				}
			}
			release()
			if tc.recover {
				next, err := r.RecoverTornRunSession(durableTestSession)
				if err != nil {
					t.Fatal(err)
				}
				if err := r.Record(Entry{SessionID: next, Type: "test"}); err != nil {
					t.Fatal(err)
				}
			}
			if prefix != nil {
				if err := prefix.Wait(); err != nil {
					t.Fatal(err)
				}
			}
			for _, ticket := range tickets {
				if err := ticket.Wait(); err == nil {
					t.Fatal("ticket confirmed despite failed sync")
				}
			}
			var got []uint64
			for i, e := range o.entries {
				wantOld := !tc.recover || i < len(tc.want)-1
				if (e.SessionID == durableTestSession) != wantOld {
					t.Errorf("entry %d attributed to wrong run", i)
				}
				got = append(got, e.Sequence)
			}
			if !slices.Equal(got, tc.want) {
				t.Fatalf("observed sequences %v, want %v", got, tc.want)
			}
		})
	}
}

// A byte-triggered checkpoint may wait for an earlier sync on its own
// shard. Other shards must still append and confirm. Closing the group
// must drain the admitted writer before sealing the healthy shards.
func TestCheckpointByteLimitGroupProgress(t *testing.T) {
	for _, tc := range []struct {
		name                    string
		slow                    int
		durable, fail, finalize bool
	}{
		{"buffered close", 0, false, false, false},
		{"durable finalize", 1, true, false, true},
		{"buffered failed sync", 1, false, true, true},
		{"durable failed sync", 0, true, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, key, _ := newGroupRecorder(t)
			sessions := groupSessionIDs(t, 2)
			if err := r.AcquireGroupSessions(sessions); err != nil {
				t.Fatal(err)
			}
			slow, healthy := sessions[tc.slow], sessions[1-tc.slow]
			o := &byteLimitObserver{limit: 2400}
			r.SetObserver(o)
			held := make(chan struct{})
			release := sync.OnceFunc(func() { close(held) })
			defer release()
			waiting := make(chan struct{})
			r.durableWaitHook = sync.OnceFunc(func() { close(waiting) })
			r.SetSyncForTest(func(f *os.File) error {
				if strings.Contains(filepath.Base(f.Name()), slow) {
					<-held
					if tc.fail {
						return errors.New("sync failed")
					}
				}
				return f.Sync()
			})
			e := Entry{SessionID: slow, Type: "test", Detail: strings.Repeat("x", 1000)}
			first, err := r.AppendDurableWithReceiptScanPreAdvance(e, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				release()
				_ = first.Wait()
			}()
			// This second append crosses the byte target alone. No count
			// checkpoint, file rotation or shutdown is pending.
			second := make(chan error, 1)
			go func() {
				if tc.durable {
					second <- r.RecordDurable(e)
				} else {
					second <- r.Record(e)
				}
			}()
			waitForDone(t, waiting, "early checkpoint waiting on its own shard")
			sibling := make(chan error, 1)
			go func() {
				sibling <- r.RecordDurable(Entry{SessionID: healthy, Type: "test", Detail: "independent"})
			}()
			if err := waitForDone(t, sibling, "independent sibling sync"); err != nil {
				t.Fatal(err)
			}
			closed := make(chan error, 1)
			go func() {
				if tc.finalize {
					closed <- r.FinalizeGroupSessions()
				} else {
					closed <- r.Close()
				}
			}()
			testwait.For(t, 5*time.Second, func() bool {
				r.groupMu.Lock()
				defer r.groupMu.Unlock()
				return r.groupClosing
			}, "group did not begin draining")
			if err := r.Record(Entry{SessionID: healthy, Type: "test"}); err == nil {
				t.Fatal("accepted a late append")
			}
			release()
			firstErr := first.Wait()
			secondErr := waitForDone(t, second, "admitted append")
			closeErr := waitForDone(t, closed, "group drain")
			if tc.fail {
				if !errors.Is(firstErr, ErrDurability) || !errors.Is(secondErr, ErrDurabilityInherited) || !errors.Is(closeErr, ErrDurabilityInherited) {
					t.Fatalf("failed sync: first=%v second=%v drain=%v", firstErr, secondErr, closeErr)
				}
			} else if err := errors.Join(firstErr, secondErr, closeErr); err != nil {
				t.Fatal(err)
			}
			for _, session := range sessions {
				var chain []Entry
				for _, entry := range o.entries {
					if entry.SessionID == session {
						chain = append(chain, entry)
					}
				}
				if session == slow && tc.fail {
					if len(chain) != 0 {
						t.Fatal("failed shard published evidence")
					}
					continue
				}
				want := 2
				if session == slow {
					want = 4
				}
				if len(chain) != want || chain[len(chain)-1].Type != checkpointType {
					t.Fatalf("got %d entries, want %d including final checkpoint", len(chain), want)
				}
				if err := VerifyChain(chain, key.Public().(ed25519.PublicKey)); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}

// A parked writer must hold up closing even when no durable ticket does.
// The pending count stands in for an unfinished sync, leaving the writer's
// own reservation as the only thing that can hold the group open.
func TestCheckpointByteLimitParkedWriterHoldsClose(t *testing.T) {
	for _, tc := range []struct {
		name   string
		record func(*Recorder, Entry) error
		finish func(*Recorder) error
	}{
		{"buffered close", (*Recorder).Record, (*Recorder).Close},
		{"buffered finalize", (*Recorder).Record, (*Recorder).FinalizeGroupSessions},
		{"durable close", (*Recorder).RecordDurable, (*Recorder).Close},
		{"durable finalize", (*Recorder).RecordDurable, (*Recorder).FinalizeGroupSessions},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r, _, _ := newGroupRecorder(t)
				sessions := groupSessionIDs(t, 2)
				if err := r.AcquireGroupSessions(sessions); err != nil {
					t.Fatal(err)
				}
				r.SetObserver(&byteLimitObserver{limit: 2400})
				e := Entry{SessionID: sessions[1], Type: "test", Detail: strings.Repeat("x", 1000)}
				if err := r.Record(e); err != nil {
					t.Fatal(err)
				}
				state := r.groupSessions[sessions[1]]
				r.mu.Lock()
				state.durablePending[state.fileGeneration]++
				r.mu.Unlock()
				written, finished := make(chan error, 1), make(chan error, 1)
				go func() { written <- tc.record(r, e) }()
				synctest.Wait()
				go func() { finished <- tc.finish(r) }()
				synctest.Wait()
				r.mu.Lock()
				sealed := r.closed
				delete(state.durablePending, state.fileGeneration)
				r.durableCond.Broadcast()
				r.mu.Unlock()
				writeErr, finishErr := <-written, <-finished
				if sealed {
					t.Fatal("group did not wait for the parked writer")
				}
				if err := errors.Join(writeErr, finishErr); err != nil {
					t.Fatal(err)
				}
			})
		})
	}
}

func TestCheckpointByteLimitPerSession(t *testing.T) {
	r, key, _ := newGroupRecorder(t)
	sessions := groupSessionIDs(t, 2)
	if err := r.AcquireGroupSessions(sessions); err != nil {
		t.Fatal(err)
	}
	o := &byteLimitObserver{limit: 2400}
	r.SetObserver(o)
	for range 2 {
		for i, id := range sessions {
			size := 1000
			if i == 1 {
				size = 8
			}
			if err := r.RecordDurable(Entry{SessionID: id, Type: "test", Detail: strings.Repeat("x", size)}); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	for i, id := range sessions {
		var chain []Entry
		for _, e := range o.entries {
			if e.SessionID == id {
				chain = append(chain, e)
			}
		}
		if len(chain) != 4-i {
			t.Fatalf("session %d received %d entries, want %d", i, len(chain), 4-i)
		}
		if err := VerifyChain(chain, key.Public().(ed25519.PublicKey)); err != nil {
			t.Fatal(err)
		}
	}
}

func TestCheckpointByteLimitMixedWrites(t *testing.T) {
	for _, fail := range []bool{false, true} {
		t.Run(fmt.Sprintf("sync_failure=%t", fail), func(t *testing.T) {
			r := newDurableTestRecorder(t, Config{})
			defer func() { _ = r.Close() }()
			o := &byteLimitObserver{limit: 8192}
			r.SetObserver(o)
			gate := make(chan struct{})
			release := sync.OnceFunc(func() { close(gate) })
			defer release()
			r.SetSyncForTest(func(*os.File) error {
				<-gate
				if fail {
					return errors.New("sync failed")
				}
				return nil
			})
			first := appendTestTicket(t, r, "first")
			// Buffered writes should return without waiting for File.Sync.
			// Their notifications must not pass an unconfirmed predecessor.
			done := make(chan error, 1)
			go func() {
				for range 2 {
					if err := r.Record(Entry{SessionID: durableTestSession, Type: "decision"}); err != nil {
						done <- err
						return
					}
				}
				done <- nil
			}()
			defer func() {
				release()
				_ = first.Wait()
			}()
			if err := waitForDone(t, done, "buffered writes during sync"); err != nil {
				t.Fatal(err)
			}
			early := len(o.entries)
			release()
			err := first.Wait()
			if early != 0 {
				t.Fatalf("observer saw %d entries before prior sync completed", early)
			}
			if fail {
				// The buffered writes succeeded, so the observer still has
				// to account for them. The unconfirmed entry is withheld.
				if !errors.Is(err, ErrDurability) || len(o.entries) != 2 ||
					o.entries[0].Sequence != 1 || o.entries[1].Sequence != 2 {
					t.Fatalf("failed sync: err=%v, observed %+v", err, o.entries)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if err := r.Close(); err != nil {
				t.Fatal(err)
			}
			if len(o.entries) != 4 || o.entries[3].Type != checkpointType {
				t.Fatalf("expected one complete span, got %d entries", len(o.entries))
			}
			if err := VerifyChain(o.entries); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestCheckpointByteLimitDetach(t *testing.T) {
	r, key, dir := newGroupRecorder(t)
	o := &byteLimitObserver{limit: 1}
	r.SetObserver(o)
	e := Entry{SessionID: "size", Type: "test"}
	if err := r.Record(e); err != nil {
		t.Fatal(err)
	}
	r.SetObserver(nil)
	if err := r.Record(e); err != nil {
		t.Fatal(err)
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	files, err := filepath.Glob(filepath.Join(dir, "*.jsonl"))
	if err != nil || len(files) != 1 {
		t.Fatalf("files = %d, err = %v", len(files), err)
	}
	entries, err := ReadEntries(files[0])
	if err != nil {
		t.Fatal(err)
	}
	if len(o.entries) != 1 || len(entries) != 3 || entries[1].Type == checkpointType {
		t.Fatalf("detached observer: observed %d, recorded %d", len(o.entries), len(entries))
	}
	if err := VerifyChain(entries, key.Public().(ed25519.PublicKey)); err != nil {
		t.Fatal(err)
	}
}

func TestCheckpointByteLimitPreAdvance(t *testing.T) {
	pub, _, err := box.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	r := newDurableTestRecorder(t, Config{RawEscrow: true, EscrowPublicKey: hex.EncodeToString(pub[:])})
	defer func() { _ = r.Close() }()
	o := &byteLimitObserver{limit: 8192}
	r.SetObserver(o)
	e := Entry{SessionID: durableTestSession, Type: "test"}
	if err := r.Record(e); err != nil {
		t.Fatal(err)
	}
	advances := 0
	advance := func() { advances++ }
	e.Detail = strings.Repeat("x", MaxEntryLineBytes)
	err = r.RecordWithReceiptScanPreAdvance(e, nil, advance)
	if !errors.Is(err, ErrSerializedEntryTooLarge) || advances != 0 || len(o.entries) != 1 {
		t.Fatalf("invalid input: err=%v, advances=%d, observed=%d", err, advances, len(o.entries))
	}
	// The input fits, but the encrypted sidecar cannot be written. Keep
	// the emitter's detectable gap on an uncertain storage failure.
	e.Detail = "small"
	dir := r.cfg.Dir
	r.cfg.Dir = filepath.Join(dir, "missing")
	err = r.RecordWithReceiptScanPreAdvance(e, nil, advance)
	r.cfg.Dir = dir
	if !errors.Is(err, os.ErrNotExist) || advances != 1 || len(o.entries) != 1 {
		t.Fatalf("escrow write: err=%v, advances=%d, observed=%d", err, advances, len(o.entries))
	}
}

// An early checkpoint is the first write to meet a storage failure. The
// entry behind it is lost, so the emitter must keep the same detectable gap
// that a failed entry write leaves without a byte limit.
func TestCheckpointByteLimitStorageFailure(t *testing.T) {
	for _, limit := range []int{0, 1024} {
		t.Run(fmt.Sprintf("limit=%d", limit), func(t *testing.T) {
			r := newDurableTestRecorder(t, Config{})
			defer func() { _ = r.Close() }()
			o := &byteLimitObserver{limit: limit}
			r.SetObserver(o)
			e := Entry{SessionID: durableTestSession, Type: "test", Detail: strings.Repeat("x", 512)}
			if err := r.Record(e); err != nil {
				t.Fatal(err)
			}
			advances := 0
			advance := func() { advances++ }
			// A regular file in the directory path fails every write.
			dir := r.cfg.Dir
			r.cfg.Dir = filepath.Join(r.file.Name(), "blocked")
			err := r.RecordWithReceiptScanPreAdvance(e, nil, advance)
			r.cfg.Dir = dir
			if err == nil || advances != 1 || len(o.entries) != 1 {
				t.Fatalf("storage failure: err=%v, advances=%d, observed=%d", err, advances, len(o.entries))
			}
			if err := r.RecordWithReceiptScanPreAdvance(e, nil, advance); err != nil || advances != 2 {
				t.Fatalf("after recovery: err=%v, advances=%d", err, advances)
			}
			if err := r.Close(); err != nil {
				t.Fatal(err)
			}
			if err := VerifyChain(o.entries); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestCheckpointByteLimitEscrow(t *testing.T) {
	pub, _, err := box.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	r, err := New(Config{
		Enabled: true, Dir: dir, RawEscrow: true, EscrowPublicKey: hex.EncodeToString(pub[:]),
	}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	o := &byteLimitObserver{limit: 1400}
	r.SetObserver(o)
	for range 2 {
		if err := r.Record(Entry{SessionID: "size", Type: "test", Detail: strings.Repeat("x", 480)}); err != nil {
			t.Fatal(err)
		}
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	if err := VerifyChain(o.entries); err != nil {
		t.Fatal(err)
	}
	paths, err := filepath.Glob(filepath.Join(dir, "*.raw.enc"))
	if err != nil || len(paths) != 2 || len(o.entries) != 4 {
		t.Fatalf("got %d sidecars, %d entries, err=%v", len(paths), len(o.entries), err)
	}
	for _, seq := range []int{0, 2} {
		ref := o.entries[seq].RawRef
		if !strings.HasPrefix(ref, fmt.Sprintf("evidence-size-%d-raw-", seq)) {
			t.Fatalf("sidecar does not identify entry %d", seq)
		}
		if _, err := os.Stat(filepath.Join(dir, ref)); err != nil {
			t.Fatal(err)
		}
	}
}
