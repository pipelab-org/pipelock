// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package receipt

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/ael"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/recorder"
	"github.com/luckyPipewrench/pipelock/internal/verification"
)

func TestVerifyPredecessorAELAllowsVerifiedOpenPrefix(t *testing.T) {
	_, key := generateTestKey(t)
	dir := t.TempDir()
	rec := newTestRecorder(t, dir, key)
	t.Cleanup(func() { _ = rec.Close() })
	session, err := recorder.AcquireRunSession(rec, recorder.DefaultSessionBase)
	if err != nil {
		t.Fatal(err)
	}
	emitter := NewEmitter(EmitterConfig{Recorder: rec, PrivKey: key, Session: session})
	if err := emitter.EmitSessionOpen(); err != nil {
		t.Fatal(err)
	}
	if err := emitter.EmitDurable(EmitOpts{ActionID: NewActionID(), Verdict: config.ActionAllow, Transport: "fetch", Target: "https://api.vendor.example/data"}); err != nil {
		t.Fatal(err)
	}
	if err := VerifyPredecessorAEL(dir, recorder.DefaultSessionBase, verification.Options{}, nil); err != nil {
		t.Fatalf("live writer blocked startup: %v", err)
	}
	if err := emitter.AbortNativeAEL(); err != nil {
		t.Fatal(err)
	}
	if err := rec.Close(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := VerifyPredecessorAEL(dir, recorder.DefaultSessionBase, verification.Options{Context: ctx}, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled verification: %v", err)
	}
	if err := VerifyPredecessorAEL(dir, recorder.DefaultSessionBase, verification.Options{}, nil); err != nil {
		t.Fatalf("valid open prefix: %v", err)
	}
}

func TestVerifyPredecessorAELPreservesLegacyContinuity(t *testing.T) {
	dir := t.TempDir()
	_, key := generateTestKey(t)
	seedTamperedTail(t, dir, key)

	if err := VerifyPredecessorAEL(dir, recorder.DefaultSessionBase, verification.Options{}, nil); err != nil {
		t.Fatalf("a legacy tail previously skipped by the linker blocked startup: %v", err)
	}
	if err := VerifyPredecessorAEL(filepath.Join(dir, "missing"), recorder.DefaultSessionBase, verification.Options{}, nil); err == nil {
		t.Fatal("accepted a missing recorder directory")
	}
}

func TestVerifyPredecessorAELRefusesOversizedSealedRun(t *testing.T) {
	_, key := generateTestKey(t)
	dir := t.TempDir()
	rec := newTestRecorder(t, dir, key)
	t.Cleanup(func() {
		if err := rec.Close(); err != nil {
			t.Error(err)
		}
	})
	session, err := recorder.AcquireRunSession(rec, recorder.DefaultSessionBase)
	if err != nil {
		t.Fatal(err)
	}
	emitter := NewEmitter(EmitterConfig{Recorder: rec, PrivKey: key, Session: session})
	if err := emitter.EmitSessionOpen(); err != nil {
		t.Fatal(err)
	}
	if err := emitter.EmitSessionClose("fixture complete"); err != nil {
		t.Fatal(err)
	}
	if err := emitter.EmitTranscriptRoot(session); err != nil {
		t.Fatal(err)
	}
	if err := rec.Close(); err != nil {
		t.Fatal(err)
	}
	if err := VerifyPredecessorAEL(dir, recorder.DefaultSessionBase, verification.Options{}, nil); err != nil {
		t.Fatalf("sealed predecessor = %v", err)
	}
	if err := os.Truncate(filepath.Join(emitter.nativeAEL.Dir(), "recorders", "pipelock.jsonl"), (256<<20)+1); err != nil {
		t.Fatal(err)
	}
	if err := VerifyPredecessorAEL(dir, recorder.DefaultSessionBase, verification.Options{}, nil); !errors.Is(err, ael.ErrStreamTooLarge) {
		t.Fatalf("oversized predecessor = %v, want %v", err, ael.ErrStreamTooLarge)
	}
}

// walkStopped walks one stopped session of dir.
func walkStopped(dir string) recorder.SessionHistoryWalk {
	return func(session string, consume func(recorder.Entry) error) error {
		return recorder.WalkSessionHistory(dir, session, consume)
	}
}

// Every start re-verifies the stopped runs nobody continued yet. That work may
// grow with those runs and, separately, with the files in the folder, but
// never with their product: listing the folder once per run made a start take
// seconds after a busy day. Allocations stand in for time so a loaded machine
// cannot change the result.
func TestVerifyPredecessorAELListsFolderOncePerStart(t *testing.T) {
	_, key := generateTestKey(t)
	cost := func(stopped, unrelated int) float64 {
		dir := t.TempDir()
		for range stopped {
			rec := newTestRecorder(t, dir, key)
			session, err := recorder.AcquireRunSession(rec, recorder.DefaultSessionBase)
			if err != nil {
				t.Fatal(err)
			}
			// Built directly so no run links another: each stays unverified.
			emitter := NewEmitter(EmitterConfig{Recorder: rec, PrivKey: key, Session: session})
			emitter.linked = true
			if err := errors.Join(emitter.EmitSessionOpen(), emitter.EmitSessionClose("fixture complete"), emitter.EmitTranscriptRoot(session), rec.Close()); err != nil {
				t.Fatal(err)
			}
		}
		for i := range unrelated {
			name := fmt.Sprintf("evidence-other-%d-0.jsonl", i)
			if err := os.WriteFile(filepath.Join(dir, name), []byte("{}\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		verified := make(map[string]bool)
		options := verification.Options{Progress: func(p verification.Progress) error {
			if p.Kind == "native_ael" {
				verified[p.Session] = true
			}
			return nil
		}}
		allocs := testing.AllocsPerRun(3, func() {
			if err := VerifyPredecessorAEL(dir, recorder.DefaultSessionBase, options, nil); err != nil {
				t.Fatal(err)
			}
		})
		if len(verified) != stopped {
			t.Fatalf("verified %d native runs, want all %d", len(verified), stopped)
		}
		return allocs
	}
	const unrelated = 150
	one := cost(1, unrelated) - cost(1, 0)
	many := cost(8, unrelated) - cost(8, 0)
	if one <= 0 || many > 2*one {
		t.Fatalf("%d unrelated files cost %.0f allocations with 1 stopped run and %.0f with 8; the folder is listed per run", unrelated, one, many)
	}
}

// A start holds the recorder lock, under which every log's format was already
// checked. A finished log must then cost it a name in a listing, not another
// open. The same check without the lock is the yardstick, so the bound does not
// depend on absolute numbers.
func TestVerifyPredecessorAELDoesNotReopenFinishedLogs(t *testing.T) {
	_, key := generateTestKey(t)
	const finished = 200
	cost := func(finished int, held bool) float64 {
		dir := t.TempDir()
		rec := newTestRecorder(t, dir, key)
		session, err := recorder.AcquireRunSession(rec, recorder.DefaultSessionBase)
		if err != nil {
			t.Fatal(err)
		}
		emitter := NewEmitter(EmitterConfig{Recorder: rec, PrivKey: key, Session: session})
		if err := errors.Join(emitter.EmitSessionOpen(), emitter.EmitSessionClose("fixture complete"), emitter.EmitTranscriptRoot(session), rec.Close()); err != nil {
			t.Fatal(err)
		}
		for i := range finished {
			done := fmt.Sprintf("%s.run.%032x", recorder.DefaultSessionBase, i)
			for _, name := range []string{fmt.Sprintf("evidence-%s-0.jsonl", done), ChainLinkFileName(done)} {
				if err := os.WriteFile(filepath.Join(dir, name), []byte("{}\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
		}
		if held {
			holder := newTestRecorder(t, dir, key)
			defer func() { _ = holder.Close() }()
		}
		return testing.AllocsPerRun(3, func() {
			if err := VerifyPredecessorAEL(dir, recorder.DefaultSessionBase, verification.Options{}, nil); err != nil {
				t.Fatal(err)
			}
		})
	}
	start := cost(finished, true) - cost(0, true)
	reopened := cost(finished, false) - cost(0, false)
	t.Logf("%d finished logs: %.0f allocations under the lock, %.0f without", finished, start, reopened)
	if start > reopened/2 {
		t.Fatalf("%d finished logs cost %.0f allocations under the lock and %.0f without it; they are opened again", finished, start, reopened)
	}
}

// gappedPredecessor stops a run that lost one receipt the way production does:
// another writer holds the directory's append lock past the bounded wait, after
// the receipt position was already used.
func gappedPredecessor(t *testing.T, heartbeat bool, finish ...func(*Emitter) error) (dir, session string, key ed25519.PrivateKey) {
	t.Helper()
	_, key = generateTestKey(t)
	dir = t.TempDir()
	rec := newTestRecorder(t, dir, key)
	t.Cleanup(func() { _ = rec.Close() })
	session, err := recorder.AcquireRunSession(rec, recorder.DefaultSessionBase)
	if err != nil {
		t.Fatal(err)
	}
	emitter := NewEmitter(EmitterConfig{Recorder: rec, PrivKey: key, Session: session})
	emit := func() error {
		return emitter.Emit(EmitOpts{ActionID: NewActionID(), Verdict: config.ActionAllow, Transport: "fetch", Target: "https://api.vendor.example/data"})
	}
	if err := errors.Join(emitter.EmitSessionOpen(), emit()); err != nil {
		t.Fatal(err)
	}
	other := newTestRecorder(t, dir, key)
	t.Cleanup(func() { _ = other.Close() })
	if err := other.InspectSession("", func() error {
		lostEmit := emit
		if heartbeat {
			lostEmit = emitter.EmitHeartbeat
		}
		if lost := lostEmit(); !errors.Is(lost, recorder.ErrAppendLockTimeout) || !errors.Is(lost, ErrReceiptPostAdvance) {
			t.Fatalf("lost receipt error = %v", lost)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if !heartbeat {
		if err := errors.Join(emit(), emit()); err != nil {
			t.Fatal(err)
		}
	}
	if len(finish) != 0 {
		if err := errors.Join(finish[0](emitter), rec.Close()); err != nil {
			t.Fatal(err)
		}
		return dir, session, key
	}
	if err := errors.Join(emitter.EmitSessionClose("fixture complete"), emitter.EmitTranscriptRoot(session), rec.Close()); err != nil {
		t.Fatal(err)
	}
	return dir, session, key
}

// rewriteReceipts edits a stopped run's receipts and rebuilds the outer entry
// hashes, so only the receipt checks can notice.
func rewriteReceipts(t *testing.T, dir, session string, edit func([]recorder.Entry) []recorder.Entry) {
	t.Helper()
	path := filepath.Join(dir, "evidence-"+session+"-0.jsonl")
	entries, err := recorder.ReadEntries(path)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	prev := recorder.GenesisHash
	var seq uint64
	for _, e := range edit(entries) {
		if e.Type == "checkpoint" {
			continue
		}
		e.Sequence, e.PrevHash, e.RawDetail = seq, prev, nil
		seq++
		e.Hash = recorder.ComputeHash(e)
		prev = e.Hash
		line, err := json.Marshal(e)
		if err != nil {
			t.Fatal(err)
		}
		out.Write(append(line, '\n'))
	}
	if err := os.WriteFile(path, out.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestVerifyPredecessorAELStartsPastMissingReceipt(t *testing.T) {
	dir, session, _ := gappedPredecessor(t, false)
	receipts, err := ExtractReceipts(filepath.Join(dir, "evidence-"+session+"-0.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if result := VerifyChain(receipts, ""); result.Valid || !strings.Contains(result.Error, "seq gap") {
		t.Fatalf("verification hides the missing receipt: %+v", result)
	}
	var notice bytes.Buffer
	if err := VerifyPredecessorAEL(dir, recorder.DefaultSessionBase, verification.Options{}, &notice); err != nil {
		t.Fatalf("one missing receipt blocked the next start: %v", err)
	}
	if got := notice.String(); !strings.Contains(got, session+" is missing 1 receipt(s)") || !strings.Contains(got, "verify-receipt --chain") || strings.Count(got, "\n") != 1 {
		t.Fatalf("notice = %q", got)
	}
}

func TestVerifyPredecessorAELLostHeartbeat(t *testing.T) {
	dir, session, _ := gappedPredecessor(t, true)
	var notice bytes.Buffer
	if err := VerifyPredecessorAEL(dir, recorder.DefaultSessionBase, verification.Options{}, &notice); err != nil || !strings.Contains(notice.String(), session+" is missing 1 receipt(s)") {
		t.Fatalf("lost heartbeat: %v, notice %q", err, notice.String())
	}
	other := session + "-other"
	rewriteReceipts(t, dir, session, func(entries []recorder.Entry) []recorder.Entry {
		for i := range entries {
			entries[i].SessionID = other
		}
		return entries
	})
	if err := os.Rename(filepath.Join(dir, "evidence-"+session+"-0.jsonl"), filepath.Join(dir, "evidence-"+other+"-0.jsonl")); err != nil {
		t.Fatal(err)
	}
	if _, err := missingReceipts(other, walkStopped(dir)); err == nil || !strings.Contains(err.Error(), "recorder_session") {
		t.Fatalf("wrong session: %v", err)
	}
}

// A signer change closes the native run without a receipt close, so stopping
// before the replacement opens is not a removed receipt.
func TestVerifyPredecessorAELStartsPastGapInRetiredRun(t *testing.T) {
	dir, session, _ := gappedPredecessor(t, false, func(e *Emitter) error { return e.RetireNativeAEL() })
	var notice bytes.Buffer
	if err := VerifyPredecessorAEL(dir, recorder.DefaultSessionBase, verification.Options{}, &notice); err != nil || !strings.Contains(notice.String(), session+" is missing 1 receipt(s)") {
		t.Fatalf("retired run with a lost receipt: %v, notice %q", err, notice.String())
	}
}

// A client that kills its proxy during shutdown can land between the receipt
// close and the native close.
func TestVerifyPredecessorAELStartsPastMissingNativeClose(t *testing.T) {
	_, key := generateTestKey(t)
	dir := t.TempDir()
	rec := newTestRecorder(t, dir, key)
	t.Cleanup(func() { _ = rec.Close() })
	session, err := recorder.AcquireRunSession(rec, recorder.DefaultSessionBase)
	if err != nil {
		t.Fatal(err)
	}
	emitter := NewEmitter(EmitterConfig{Recorder: rec, PrivKey: key, Session: session})
	if err := errors.Join(emitter.EmitSessionOpen(), emitter.EmitHeartbeat(), emitter.EmitSessionClose("fixture complete"), rec.Close()); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(emitter.nativeAEL.Dir(), "recorders", "pipelock.jsonl")
	raw, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		t.Fatal(err)
	}
	lines := bytes.SplitAfter(bytes.TrimSuffix(raw, []byte("\n")), []byte("\n"))
	prefix := bytes.Join(lines[:len(lines)-1], nil)
	if err := os.WriteFile(path, prefix, 0o600); err != nil {
		t.Fatal(err)
	}
	var notice bytes.Buffer
	if err := VerifyPredecessorAEL(dir, recorder.DefaultSessionBase, verification.Options{}, &notice); err != nil {
		t.Fatalf("a missing native close blocked the next start: %v", err)
	}
	if !strings.Contains(notice.String(), "has no signed native close") {
		t.Fatalf("notice = %q", notice.String())
	}
	last := lines[len(lines)-1]
	if err := os.WriteFile(path, append(bytes.Clone(prefix), last[:len(last)/2]...), 0o600); err != nil {
		t.Fatal(err)
	}
	notice.Reset()
	if err := VerifyPredecessorAEL(dir, recorder.DefaultSessionBase, verification.Options{}, &notice); err != nil || !strings.Contains(notice.String(), "has no signed native close") {
		t.Fatalf("a crash during the native close blocked the next start: %v, notice %q", err, notice.String())
	}
	for name, short := range map[string][]byte{"empty": nil, "open only": lines[0]} {
		t.Run(name, func(t *testing.T) {
			if err := os.WriteFile(path, short, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := VerifyPredecessorAEL(dir, recorder.DefaultSessionBase, verification.Options{}, nil); !errors.Is(err, ael.ErrNoSignedClose) {
				t.Fatalf("short native prefix: %v", err)
			}
		})
	}
	altered := bytes.Clone(prefix)
	altered[len(altered)/2] ^= 1
	if err := os.WriteFile(path, altered, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := VerifyPredecessorAEL(dir, recorder.DefaultSessionBase, verification.Options{}, nil); err == nil {
		t.Fatal("started past an altered native record")
	}
}

// A stored receipt also has a native record, so removing it is not mistaken for
// a failed write, whether or not the native close is there.
func TestVerifyPredecessorAELRefusesRemovedReceipt(t *testing.T) {
	_, key := generateTestKey(t)
	dir := t.TempDir()
	rec := newTestRecorder(t, dir, key)
	t.Cleanup(func() { _ = rec.Close() })
	session, err := recorder.AcquireRunSession(rec, recorder.DefaultSessionBase)
	if err != nil {
		t.Fatal(err)
	}
	emitter := NewEmitter(EmitterConfig{Recorder: rec, PrivKey: key, Session: session})
	if err := errors.Join(emitter.EmitSessionOpen(), emitter.EmitHeartbeat(), emitter.EmitHeartbeat(), emitter.EmitSessionClose("fixture complete"), rec.Close()); err != nil {
		t.Fatal(err)
	}
	rewriteReceipts(t, dir, session, func(e []recorder.Entry) []recorder.Entry { return append(e[:1:1], e[2:]...) })
	if missing, err := missingReceipts(session, walkStopped(dir)); err != nil || missing != 1 {
		t.Fatalf("fixture gap = %d, %v", missing, err)
	}
	if err := VerifyPredecessorAEL(dir, recorder.DefaultSessionBase, verification.Options{}, nil); !errors.Is(err, errReceiptRemoved) {
		t.Fatalf("removed receipt: %v", err)
	}
	evidencePath := filepath.Join(dir, "evidence-"+session+"-0.jsonl")
	withClose, err := os.ReadFile(filepath.Clean(evidencePath))
	if err != nil {
		t.Fatal(err)
	}
	rewriteReceipts(t, dir, session, func(e []recorder.Entry) []recorder.Entry {
		for i := range e {
			if r, err := receiptFromEntry(e[i]); err == nil && sessionClose(r.ActionRecord.SessionControl) != nil {
				return e[:i]
			}
		}
		t.Fatal("fixture has no receipt close")
		return nil
	})
	if err := VerifyPredecessorAEL(dir, recorder.DefaultSessionBase, verification.Options{}, nil); !errors.Is(err, errReceiptRemoved) {
		t.Fatalf("removed receipt and receipt close: %v", err)
	}
	if err := os.WriteFile(evidencePath, withClose, 0o600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(emitter.nativeAEL.Dir(), "recorders", "pipelock.jsonl")
	raw, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		t.Fatal(err)
	}
	cut := bytes.LastIndexByte(bytes.TrimSuffix(raw, []byte("\n")), '\n') + 1
	if err := os.WriteFile(path, raw[:cut], 0o600); err != nil {
		t.Fatal(err)
	}
	if err := VerifyPredecessorAEL(dir, recorder.DefaultSessionBase, verification.Options{}, nil); !errors.Is(err, ael.ErrNoSignedClose) {
		t.Fatalf("removed receipt and native close: %v", err)
	}
}

func rewriteReceiptDetail(t *testing.T, entries []recorder.Entry, at int, edit func(*Receipt)) []recorder.Entry {
	t.Helper()
	r, err := receiptFromEntry(entries[at])
	if err != nil {
		t.Fatal(err)
	}
	edit(r)
	raw, err := Marshal(*r)
	if err != nil {
		t.Fatal(err)
	}
	entries[at].Detail = json.RawMessage(raw)
	return entries
}

func TestVerifyPredecessorAELNamesGapAndMissingNativeClose(t *testing.T) {
	dir, session, _ := gappedPredecessor(t, true)
	matches, err := filepath.Glob(filepath.Join(dir, "ael", "*", "recorders", "pipelock.jsonl"))
	if err != nil || len(matches) != 1 {
		t.Fatalf("native stream: %v %v", matches, err)
	}
	raw, err := os.ReadFile(matches[0])
	if err != nil {
		t.Fatal(err)
	}
	lines := bytes.SplitAfter(bytes.TrimSuffix(raw, []byte("\n")), []byte("\n"))
	if len(lines) < 2 {
		t.Fatalf("native lines = %d", len(lines))
	}
	if err := os.WriteFile(matches[0], bytes.Join(lines[:len(lines)-1], nil), 0o600); err != nil {
		t.Fatal(err)
	}
	var notice bytes.Buffer
	if err := VerifyPredecessorAEL(dir, recorder.DefaultSessionBase, verification.Options{}, &notice); err != nil {
		t.Fatalf("gap plus missing native close: %v", err)
	}
	got := notice.String()
	if !strings.Contains(got, session+" is missing 1 receipt(s)") || !strings.Contains(got, "has no signed native close") {
		t.Fatalf("notice = %q", got)
	}
}

func TestVerifyPredecessorAELRefusesResignedBrokenLink(t *testing.T) {
	dir, session, key := gappedPredecessor(t, false)
	rewriteReceipts(t, dir, session, func(entries []recorder.Entry) []recorder.Entry {
		at := 0
		n := 0
		for i, e := range entries {
			if e.Type != recorderEntryType {
				continue
			}
			n++
			if n == 4 {
				at = i
			}
		}
		r, err := receiptFromEntry(entries[at])
		if err != nil {
			t.Fatal(err)
		}
		r.ActionRecord.ChainPrevHash = strings.Repeat("ab", 32)
		signed, err := Sign(r.ActionRecord, key)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := Marshal(signed)
		if err != nil {
			t.Fatal(err)
		}
		entries[at].Detail = json.RawMessage(raw)
		return entries
	})
	err := VerifyPredecessorAEL(dir, recorder.DefaultSessionBase, verification.Options{}, nil)
	if err == nil || !strings.Contains(err.Error(), "chain_prev_hash") {
		t.Fatalf("resigned broken link: %v", err)
	}
}

func TestGappedPredecessorLinkNamesTailAndChainStaysBroken(t *testing.T) {
	dir, session, _ := gappedPredecessor(t, false)
	_, key := generateTestKey(t)
	rec := newTestRecorder(t, dir, key)
	t.Cleanup(func() { _ = rec.Close() })
	self, err := recorder.AcquireRunSession(rec, recorder.DefaultSessionBase)
	if err != nil {
		t.Fatal(err)
	}
	var notice bytes.Buffer
	link, err := publishPredecessorLink(linkRequest{
		dir: dir, base: recorder.DefaultSessionBase, self: self, privKey: key, now: time.Now().UTC(), notice: &notice,
	})
	if err != nil {
		t.Fatal(err)
	}
	if link == nil || link.PredecessorSession != session {
		t.Fatalf("link = %+v, notice %q", link, notice.String())
	}
	receipts, err := ExtractReceipts(filepath.Join(dir, "evidence-"+session+"-0.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if result := VerifyChain(receipts, ""); result.Valid || !strings.Contains(result.Error, "seq gap") {
		t.Fatalf("linked predecessor no longer reports the gap: %+v", result)
	}
	tail, err := sessionReceiptTail([]string{filepath.Join(dir, "evidence-"+session+"-0.jsonl")})
	if err != nil || tail == nil {
		t.Fatalf("tail: %v", err)
	}
	hash, err := ReceiptHash(*tail)
	if err != nil {
		t.Fatal(err)
	}
	if link.PredecessorTailSeq != tail.ActionRecord.ChainSeq || link.PredecessorTailHash != hash {
		t.Fatalf("link tail seq %d hash %s, receipt seq %d hash %s", link.PredecessorTailSeq, link.PredecessorTailHash, tail.ActionRecord.ChainSeq, hash)
	}
}

func TestVerifyPredecessorAELRefusesDamageBeyondMissingReceipts(t *testing.T) {
	receipts := func(entries []recorder.Entry) (at []int) {
		for i, e := range entries {
			if e.Type == recorderEntryType {
				at = append(at, i)
			}
		}
		return at
	}
	for name, tc := range map[string]struct {
		edit func(*testing.T, []recorder.Entry) []recorder.Entry
		want string
	}{
		"altered after the gap": {func(t *testing.T, e []recorder.Entry) []recorder.Entry {
			at := receipts(e)[3]
			r, err := receiptFromEntry(e[at])
			if err != nil {
				t.Fatal(err)
			}
			r.ActionRecord.Verdict = config.ActionBlock
			raw, err := Marshal(*r)
			if err != nil {
				t.Fatal(err)
			}
			e[at].Detail = json.RawMessage(raw)
			return e
		}, "signature"},
		"repeated after the gap": {func(_ *testing.T, e []recorder.Entry) []recorder.Entry {
			at := receipts(e)[3]
			return append(e[:at+1:at+1], e[at:]...)
		}, "repeated position"},
		"signed by another key after the gap": {func(t *testing.T, e []recorder.Entry) []recorder.Entry {
			at := receipts(e)[3]
			r, err := receiptFromEntry(e[at])
			if err != nil {
				t.Fatal(err)
			}
			_, other := generateTestKey(t)
			forged, err := Sign(r.ActionRecord, other)
			if err != nil {
				t.Fatal(err)
			}
			raw, err := Marshal(forged)
			if err != nil {
				t.Fatal(err)
			}
			e[at].Detail = json.RawMessage(raw)
			return e
		}, "signature"},
		"key transition after the gap": {func(t *testing.T, e []recorder.Entry) []recorder.Entry {
			return rewriteReceiptDetail(t, e, receipts(e)[3], func(r *Receipt) {
				r.ActionRecord.KeyTransition = &KeyTransition{PriorSignerKey: r.SignerKey, PriorChainSeq: 1, PriorChainHash: "anchor"}
			})
		}, "session or signer change"},
		"session open after the gap": {func(t *testing.T, e []recorder.Entry) []recorder.Entry {
			return rewriteReceiptDetail(t, e, receipts(e)[3], func(r *Receipt) {
				r.ActionRecord.SessionControl = &SessionControl{Kind: SessionControlOpen, Open: &SessionOpen{RunNonce: "other-run", RecorderSession: "other"}}
			})
		}, "session or signer change"},
		"run nonce changed after the gap": {func(t *testing.T, e []recorder.Entry) []recorder.Entry {
			return rewriteReceiptDetail(t, e, receipts(e)[3], func(r *Receipt) {
				r.ActionRecord.RunNonce = "not-the-active-run"
			})
		}, "no matching active run_nonce"},
	} {
		t.Run(name, func(t *testing.T) {
			dir, session, _ := gappedPredecessor(t, false)
			rewriteReceipts(t, dir, session, func(e []recorder.Entry) []recorder.Entry { return tc.edit(t, e) })
			err := VerifyPredecessorAEL(dir, recorder.DefaultSessionBase, verification.Options{}, nil)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want %q", err, tc.want)
			}
		})
	}
}
