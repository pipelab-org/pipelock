// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package receipt

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/crypto/nacl/box"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/recorder"
)

type earlyCheckpointObserver struct{}

func (earlyCheckpointObserver) ObserveRecorderEntry(recorder.Entry) {}
func (earlyCheckpointObserver) CheckpointByteLimit() int            { return 1024 }

func TestEmitter_EarlyCheckpointFailure(t *testing.T) {
	t.Run("already owed", func(t *testing.T) { testEarlyCheckpointFailure(t, false) })
	t.Run("required before forwarding", func(t *testing.T) { testEarlyCheckpointFailure(t, true) })
}

func testEarlyCheckpointFailure(t *testing.T, required bool) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows cannot portably rename an active evidence directory")
	}
	root := t.TempDir()
	parent := filepath.Join(root, "active")
	dir := filepath.Join(parent, "evidence")
	pub, priv := generateTestKey(t)
	rec, err := recorder.New(recorder.Config{
		Enabled: true, Dir: dir, CheckpointInterval: 1000, SignCheckpoints: true,
	}, nil, priv)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rec.Close() }()
	rec.SetObserver(earlyCheckpointObserver{})
	rec.SetReserveForTest(func(*os.File, int64, int64) error { return nil })
	e := NewEmitter(EmitterConfig{
		Recorder: rec, PrivKey: priv, ConfigHash: testConfigHash, Principal: testPrincipal, Actor: testActor,
	})
	emit := func() error {
		return e.EmitDurable(EmitOpts{
			RequireStorage: required, ActionID: NewActionID(), Target: testTarget, Verdict: config.ActionAllow,
			Transport: testTransport, Method: http.MethodGet,
		})
	}
	if required {
		if err := e.EmitSessionOpen(); err != nil {
			t.Fatal(err)
		}
		e.nativeAEL.SetReserveForTest(func(*os.File, int64, int64) error { return nil })
	} else if err := emit(); err != nil {
		t.Fatal(err)
	}
	// Make the first span's closing checkpoint fail before the next
	// receipt can be written. Restore the original directory for recovery.
	saved := filepath.Join(root, "saved")
	if err := os.Rename(parent, saved); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(parent, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	failed := emit()
	if err := os.Rename(parent, filepath.Join(root, "blocker")); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(saved, parent); err != nil {
		t.Fatal(err)
	}
	wantErr := ErrReceiptPostAdvance
	if required {
		wantErr = ErrReceiptNotAppended
	}
	if !errors.Is(failed, wantErr) || !strings.Contains(failed.Error(), "early checkpoint") {
		t.Fatalf("want early checkpoint failure with %v, got %v", wantErr, failed)
	}
	if err := emit(); err != nil {
		t.Fatal(err)
	}
	if required {
		if err := e.EmitSessionClose("graceful_shutdown"); err != nil {
			t.Fatal(err)
		}
	}
	if err := rec.Close(); err != nil {
		t.Fatal(err)
	}
	receipts := readAllReceiptsFromDir(t, dir, pub)
	if required {
		if len(receipts) != 3 || receipts[0].ActionRecord.ChainSeq != 0 || receipts[1].ActionRecord.ChainSeq != 1 || receipts[2].ActionRecord.ChainSeq != 2 {
			t.Fatal("refused admission consumed a position")
		}
		if result := VerifyChain(receipts, hex.EncodeToString(pub)); !result.Valid {
			t.Fatalf("after recovery: %s", result.Error)
		}
		return
	}
	if len(receipts) != 2 || receipts[0].ActionRecord.ChainSeq != 0 || receipts[1].ActionRecord.ChainSeq != 2 {
		t.Fatal("want only signed positions 0 and 2")
	}
	if result := VerifyChain(receipts, hex.EncodeToString(pub)); result.Valid || !strings.Contains(result.Error, "seq gap") {
		t.Fatalf("expected a detectable receipt gap, got %q", result.Error)
	}
}

func TestEmitter_EmitDurable_HappyPath(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	pub, priv := generateTestKey(t)
	rec := newTestRecorder(t, dir, priv)

	e := NewEmitter(EmitterConfig{
		Recorder:   rec,
		PrivKey:    priv,
		ConfigHash: testConfigHash,
		Principal:  testPrincipal,
		Actor:      testActor,
	})
	if e == nil {
		t.Fatal("NewEmitter() returned nil")
	}
	if err := e.EmitDurable(EmitOpts{
		ActionID:  NewActionID(),
		Target:    testTarget,
		Verdict:   config.ActionAllow,
		Transport: testTransport,
		Method:    http.MethodGet,
	}); err != nil {
		t.Fatalf("EmitDurable(): %v", err)
	}
	if err := rec.Close(); err != nil {
		t.Fatalf("recorder.Close(): %v", err)
	}

	got := readReceiptFromDir(t, dir, pub)
	if got.ActionRecord.ChainSeq != 0 {
		t.Fatalf("chain_seq = %d, want 0", got.ActionRecord.ChainSeq)
	}
}

func TestEmitter_EmitDurable_SyncFailureLeavesReceiptGapNotFork(t *testing.T) {
	dir := t.TempDir()
	_, priv := generateTestKey(t)
	rec := newTestRecorder(t, dir, priv)
	defer func() { _ = rec.Close() }()

	syncErr := errors.New("injected sync failure")
	var calls int
	rec.SetSyncForTest(func(*os.File) error {
		calls++
		if calls == 1 {
			return syncErr
		}
		return nil
	})

	metrics := &stubMetrics{}
	e := NewEmitter(EmitterConfig{
		Recorder:   rec,
		PrivKey:    priv,
		ConfigHash: testConfigHash,
		Principal:  testPrincipal,
		Actor:      testActor,
		Metrics:    metrics,
	})
	if e == nil {
		t.Fatal("NewEmitter() returned nil")
	}

	err := e.EmitDurable(EmitOpts{
		ActionID:  NewActionID(),
		Target:    testTarget,
		Verdict:   config.ActionAllow,
		Transport: testTransport,
		Method:    http.MethodGet,
	})
	if !errors.Is(err, recorder.ErrDurability) {
		t.Fatalf("first EmitDurable error = %v, want ErrDurability", err)
	}
	if !errors.Is(err, ErrReceiptPostAdvance) {
		t.Fatalf("first EmitDurable error = %v, want post-advance classification", err)
	}
	if got := metrics.snapshot(); len(got) != 1 || got[0] != FailReasonSync {
		t.Fatalf("emit failure reasons = %v, want [%q]", got, FailReasonSync)
	}

	// The stream stays failed: a later receipt is refused before it takes a
	// chain position, rather than confirmed over an unconfirmed prefix.
	err = e.EmitDurable(EmitOpts{
		ActionID:  NewActionID(),
		Target:    testTarget,
		Verdict:   config.ActionAllow,
		Transport: testTransport,
		Method:    http.MethodGet,
	})
	if !errors.Is(err, recorder.ErrDurabilityInherited) || errors.Is(err, recorder.ErrDurability) {
		t.Fatalf("second EmitDurable = %v, want ErrDurabilityInherited and not ErrDurability", err)
	}
	if got := metrics.snapshot(); len(got) != 2 || got[1] != FailReasonDurabilityInherited {
		t.Fatalf("emit failure reasons = %v, want [%q %q]", got, FailReasonSync, FailReasonDurabilityInherited)
	}
	if got := e.DurabilityBlocks(); got != 1 {
		t.Fatalf("durability blocks = %d, want 1; an inherited refusal is not a new storage failure", got)
	}

	receipts := allReceiptsRaw(t, dir)
	if len(receipts) != 1 || receipts[0].ActionRecord.ChainSeq != 0 {
		t.Fatalf("receipts = %d, want only the failed seq 0 receipt (gap kept, no fork, no reuse)", len(receipts))
	}
}

// A heartbeat that cannot get space of its own must leave the writer usable
// for the outcome whose space is already reserved.
func TestEmitter_RefusedHeartbeatKeepsPendingOutcome(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("requires physical allocation")
	}
	e, _ := newDeferredTestEmitter(t, nil)
	emitSessionOpenForTest(t, e)
	opts, err := e.AdmitNative(deferredTestOpts("https://api.vendor.example/pending"), 4)
	if err != nil {
		t.Fatal(err)
	}
	defer opts.ReleaseNativeAdmission()
	opts.RequireStorage = true
	opts.DecisionPhase = DecisionPhaseIntent
	if err := e.EmitDurable(opts); err != nil {
		t.Fatal(err)
	}
	e.nativeAEL.SetReserveForTest(func(*os.File, int64, int64) error { return syscall.ENOSPC })
	if err := e.EmitHeartbeat(); !errors.Is(err, recorder.ErrReservation) {
		t.Fatalf("heartbeat = %v, want ErrReservation", err)
	}
	if err := e.HealthError(); err != nil {
		t.Fatalf("refused heartbeat quarantined the writer: %v", err)
	}
	opts.DecisionPhase = DecisionPhaseOutcome
	if err := e.Emit(opts); err != nil {
		t.Fatalf("pending outcome: %v", err)
	}
}

func TestEmitter_RefusedNativeResultMarksLoss(t *testing.T) {
	e, rec := newDeferredTestEmitter(t, nil)
	emitSessionOpenForTest(t, e)
	allow := func(*os.File, int64, int64) error { return nil }
	rec.SetReserveForTest(allow)
	e.nativeAEL.SetReserveForTest(allow)

	// A compatibility caller recorded its intent without a native lease.
	first := deferredTestOpts("https://api.vendor.example/first")
	first.DecisionPhase, first.RequireStorage = DecisionPhaseIntent, true
	if err := e.EmitDurable(first); err != nil {
		t.Fatal(err)
	}
	pending, err := e.AdmitNative(deferredTestOpts("https://api.vendor.example/pending"), 4)
	if err != nil {
		t.Fatal(err)
	}
	defer pending.ReleaseNativeAdmission()
	pending.DecisionPhase, pending.RequireStorage = DecisionPhaseIntent, true
	if err := e.EmitDurable(pending); err != nil {
		t.Fatal(err)
	}

	// The result needs room beyond the other action's reserved space.
	e.nativeAEL.SetReserveForTest(func(*os.File, int64, int64) error { return syscall.ENOSPC })
	first.DecisionPhase, first.RequireStorage = DecisionPhaseOutcome, false
	// A best-effort result reports the refusal without stopping the writer.
	if err := e.Emit(first); !errors.Is(err, recorder.ErrReservation) || e.HealthError() != nil {
		t.Fatalf("best-effort result = %v, writer health = %v", err, e.HealthError())
	}
	if err := e.EmitDurable(first); !errors.Is(err, recorder.ErrReservation) {
		t.Fatalf("result = %v, want storage refusal", err)
	}
	if !errors.Is(e.HealthError(), syscall.ENOSPC) {
		t.Fatalf("lost required result left writer health = %v", e.HealthError())
	}
}

func TestEmitter_ReservationRefusalLeavesNoEscrow(t *testing.T) {
	recipient, recipientPriv, err := box.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	pub, priv := generateTestKey(t)
	rec, err := recorder.New(recorder.Config{
		Enabled: true, Dir: dir, SignCheckpoints: true, CheckpointInterval: 1000,
		RawEscrow: true, EscrowPublicKey: hex.EncodeToString(recipient[:]),
	}, nil, priv)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rec.Close() }()
	rec.SetObserver(earlyCheckpointObserver{})
	e := NewEmitter(EmitterConfig{
		Recorder: rec, PrivKey: priv, ConfigHash: testConfigHash, Principal: testPrincipal, Actor: testActor,
	})
	emitSessionOpenForTest(t, e)
	allow := func(*os.File, int64, int64) error { return nil }
	e.nativeAEL.SetReserveForTest(allow)
	emit := func() error {
		return e.EmitDurable(EmitOpts{
			RequireStorage: true, ActionID: NewActionID(), Target: testTarget, Verdict: config.ActionAllow,
			Transport: testTransport, Method: http.MethodGet,
		})
	}
	check := func(want int) {
		t.Helper()
		paths, err := filepath.Glob(filepath.Join(dir, "*.raw.enc"))
		if err != nil || len(paths) != want {
			t.Fatalf("got %d sidecars, want %d: %v", len(paths), want, err)
		}
	}
	check(1)
	for _, failure := range []error{syscall.ENOSPC, errors.ErrUnsupported} {
		rec.SetReserveForTest(func(*os.File, int64, int64) error { return failure })
		if err := emit(); !errors.Is(err, failure) || !errors.Is(err, ErrReceiptNotAppended) {
			t.Fatalf("expected refusal before recording: %v", err)
		}
	}
	check(1)
	rec.SetReserveForTest(allow)
	pending, err := e.AdmitNative(EmitOpts{
		RequireStorage: true, ActionID: NewActionID(), Target: testTarget, Verdict: config.ActionAllow,
		Transport: testTransport, Method: http.MethodGet, DecisionPhase: DecisionPhaseIntent,
	}, 4)
	if err != nil {
		t.Fatal(err)
	}
	defer pending.ReleaseNativeAdmission()
	pending.RequireStorage = true
	pending.DecisionPhase = DecisionPhaseIntent
	if err := e.EmitDurable(pending); err != nil {
		t.Fatal(err)
	}
	check(2)
	// A refused required heartbeat while an outcome hold is active must leave no sidecar.
	rec.SetReserveForTest(func(*os.File, int64, int64) error { return syscall.ENOSPC })
	if err := e.EmitRequiredHeartbeat(); !errors.Is(err, syscall.ENOSPC) || !errors.Is(err, recorder.ErrReservation) {
		t.Fatalf("required heartbeat = %v, want ENOSPC reservation refusal", err)
	}
	check(2)
	// The admitted outcome still records with its reserved space and writes its sidecar.
	pending.DecisionPhase = DecisionPhaseOutcome
	if err := e.Emit(pending); err != nil {
		t.Fatalf("pending outcome: %v", err)
	}
	check(3)
	rec.SetReserveForTest(allow)
	if err := e.EmitSessionClose("graceful_shutdown"); err != nil {
		t.Fatal(err)
	}
	if err := rec.Close(); err != nil {
		t.Fatal(err)
	}
	check(4)
	entries := readAllEntriesFromDir(t, dir)
	if err := recorder.VerifyChain(entries, pub); err != nil {
		t.Fatal(err)
	}
	placeholderToken := strings.Repeat("0", 32)
	for _, entry := range entries {
		if entry.Type == "checkpoint" {
			continue
		}
		if strings.Contains(entry.RawRef, placeholderToken) {
			t.Fatalf("entry %d kept placeholder raw_ref %q", entry.Sequence, entry.RawRef)
		}
		sidecarPath := filepath.Clean(filepath.Join(dir, entry.RawRef))
		payload, err := os.ReadFile(sidecarPath)
		if err != nil {
			t.Fatalf("missing sidecar for entry %d: %v", entry.Sequence, err)
		}
		if len(payload) < 32+24+box.Overhead {
			t.Fatalf("sidecar for entry %d too short: %d bytes", entry.Sequence, len(payload))
		}
		var ephPub [32]byte
		copy(ephPub[:], payload[:32])
		var nonce [24]byte
		copy(nonce[:], payload[32:56])
		if _, ok := box.Open(nil, payload[56:], &nonce, &ephPub, recipientPriv); !ok {
			t.Fatalf("failed to decrypt sidecar for entry %d", entry.Sequence)
		}
	}
	if result := VerifyChain(readAllReceiptsFromDir(t, dir, pub), hex.EncodeToString(pub)); !result.Valid {
		t.Fatal(result.Error)
	}
}

func TestEmitter_BestEffortReservationRefusalLeavesNoGap(t *testing.T) {
	dir := t.TempDir()
	pub, priv := generateTestKey(t)
	rec, err := recorder.New(recorder.Config{
		Enabled: true, Dir: dir, SignCheckpoints: true, CheckpointInterval: 1000,
	}, nil, priv)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rec.Close() }()
	e := NewEmitter(EmitterConfig{
		Recorder: rec, PrivKey: priv, ConfigHash: testConfigHash, Principal: testPrincipal, Actor: testActor,
	})
	emitSessionOpenForTest(t, e)
	allow := func(*os.File, int64, int64) error { return nil }
	e.nativeAEL.SetReserveForTest(allow)
	rec.SetReserveForTest(allow)

	pending, err := e.AdmitNative(EmitOpts{
		RequireStorage: true, ActionID: NewActionID(), Target: testTarget, Verdict: config.ActionAllow,
		Transport: testTransport, Method: http.MethodGet, DecisionPhase: DecisionPhaseIntent,
	}, 4)
	if err != nil {
		t.Fatal(err)
	}
	defer pending.ReleaseNativeAdmission()
	pending.RequireStorage = true
	pending.DecisionPhase = DecisionPhaseIntent
	if err := e.EmitDurable(pending); err != nil {
		t.Fatal(err)
	}

	// With Conductor disabled and no checkpoint due, refuse new reservations
	// while the admitted outcome holds space. Best-effort receipts and heartbeats
	// sharing this chain must fail before advancing the signed sequence.
	rec.SetReserveForTest(func(*os.File, int64, int64) error { return syscall.ENOSPC })
	bestEffort := EmitOpts{
		RequireStorage: false, ActionID: NewActionID(), Target: testTarget, Verdict: config.ActionBlock,
		Transport: testTransport, Method: http.MethodGet,
	}
	for _, tc := range []struct {
		name string
		fn   func() error
	}{
		{name: "best-effort emit", fn: func() error { return e.Emit(bestEffort) }},
		{name: "best-effort durable", fn: func() error { return e.EmitDurable(bestEffort) }},
		{name: "best-effort heartbeat", fn: e.EmitHeartbeat},
	} {
		err := tc.fn()
		if !errors.Is(err, syscall.ENOSPC) || !errors.Is(err, recorder.ErrReservation) || !errors.Is(err, ErrReceiptNotAppended) || errors.Is(err, ErrReceiptPostAdvance) {
			t.Fatalf("%s = %v, want pre-advance ENOSPC reservation refusal", tc.name, err)
		}
		if e.HealthError() != nil {
			t.Fatalf("%s marked writer unhealthy: %v", tc.name, e.HealthError())
		}
	}

	// The admitted outcome still records with its reserved space and extends
	// the chain with no missing sequence position.
	pending.DecisionPhase = DecisionPhaseOutcome
	if err := e.Emit(pending); err != nil {
		t.Fatalf("pending outcome: %v", err)
	}
	rec.SetReserveForTest(allow)
	if err := e.EmitSessionClose("graceful_shutdown"); err != nil {
		t.Fatal(err)
	}
	if err := rec.Close(); err != nil {
		t.Fatal(err)
	}
	if err := recorder.VerifyChain(readAllEntriesFromDir(t, dir), pub); err != nil {
		t.Fatal(err)
	}
	receipts := readAllReceiptsFromDir(t, dir, pub)
	if len(receipts) != 4 {
		t.Fatalf("got %d receipts, want 4", len(receipts))
	}
	for i, r := range receipts {
		if r.ActionRecord.ChainSeq != uint64(i) {
			t.Fatalf("receipt %d chain_seq = %d, want %d", i, r.ActionRecord.ChainSeq, i)
		}
	}
	if result := VerifyChain(receipts, hex.EncodeToString(pub)); !result.Valid {
		t.Fatalf("shared chain should remain unbroken: %s", result.Error)
	}
}

func TestEmitter_PostReservationEscrowFailureLeavesGap(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows cannot portably rename an active evidence directory")
	}
	recipient, _, err := box.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	parent := filepath.Join(root, "active")
	dir := filepath.Join(parent, "evidence")
	pub, priv := generateTestKey(t)
	rec, err := recorder.New(recorder.Config{
		Enabled: true, Dir: dir, SignCheckpoints: true, CheckpointInterval: 1000,
		RawEscrow: true, EscrowPublicKey: hex.EncodeToString(recipient[:]),
	}, nil, priv)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rec.Close() }()
	e := NewEmitter(EmitterConfig{
		Recorder: rec, PrivKey: priv, ConfigHash: testConfigHash, Principal: testPrincipal, Actor: testActor,
	})
	emitSessionOpenForTest(t, e)
	allow := func(*os.File, int64, int64) error { return nil }
	e.nativeAEL.SetReserveForTest(allow)

	emit := func() error {
		return e.EmitDurable(EmitOpts{
			RequireStorage: true, ActionID: NewActionID(), Target: testTarget, Verdict: config.ActionAllow,
			Transport: testTransport, Method: http.MethodGet,
		})
	}
	// Permit reservation on the open file, then replace the evidence parent
	// before attachEscrow opens the directory to write the sidecar.
	saved := filepath.Join(root, "saved")
	swapped := false
	rec.SetReserveForTest(func(*os.File, int64, int64) error {
		if !swapped {
			swapped = true
			if err := os.Rename(parent, saved); err != nil {
				return err
			}
			if err := os.WriteFile(parent, nil, 0o600); err != nil {
				return err
			}
		}
		return nil
	})
	err = emit()
	if renameErr := os.Rename(parent, filepath.Join(root, "blocker")); renameErr != nil {
		t.Fatal(renameErr)
	}
	if renameErr := os.Rename(saved, parent); renameErr != nil {
		t.Fatal(renameErr)
	}
	if !swapped {
		t.Fatal("reservation hook did not run")
	}
	if !errors.Is(err, ErrReceiptPostAdvance) || errors.Is(err, ErrReceiptNotAppended) || errors.Is(err, recorder.ErrReservation) {
		t.Fatalf("post-reservation escrow failure = %v, want ErrReceiptPostAdvance", err)
	}
	paths, err := filepath.Glob(filepath.Join(dir, "*.raw.enc"))
	if err != nil || len(paths) != 1 {
		t.Fatalf("got %d sidecars after failed escrow write, want 1: %v", len(paths), err)
	}
	rec.SetReserveForTest(allow)
	if err := emit(); err != nil {
		t.Fatalf("recovery emit: %v", err)
	}
	if err := rec.Close(); err != nil {
		t.Fatal(err)
	}
	receipts := readAllReceiptsFromDir(t, dir, pub)
	if len(receipts) != 2 || receipts[0].ActionRecord.ChainSeq != 0 || receipts[1].ActionRecord.ChainSeq != 2 {
		t.Fatalf("got %d receipts, want seqs [0, 2]", len(receipts))
	}
	if result := VerifyChain(receipts, hex.EncodeToString(pub)); result.Valid || !strings.Contains(result.Error, "seq gap") {
		t.Fatalf("expected detectable seq gap after post-reservation escrow failure, got valid=%t err=%q", result.Valid, result.Error)
	}
}

func TestEmitter_RequiredAdmissionFailsClosedOnBrokenNativeWriter(t *testing.T) {
	dir := t.TempDir()
	pub, priv := generateTestKey(t)
	rec, err := recorder.New(recorder.Config{
		Enabled: true, Dir: dir, CheckpointInterval: 1000, SignCheckpoints: true,
	}, nil, priv)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rec.Close() }()
	rec.SetReserveForTest(func(*os.File, int64, int64) error { return nil })
	e := NewEmitter(EmitterConfig{
		Recorder: rec, PrivKey: priv, ConfigHash: testConfigHash, Principal: testPrincipal, Actor: testActor,
	})
	emitSessionOpenForTest(t, e)
	if err := e.nativeAEL.Abort(); err != nil {
		t.Fatalf("abort native AEL: %v", err)
	}

	err = e.EmitDurable(EmitOpts{
		RequireStorage: true, ActionID: NewActionID(), Target: testTarget, Verdict: config.ActionAllow,
		Transport: testTransport, Method: http.MethodGet,
	})
	if err == nil || !strings.Contains(err.Error(), "preparing required native evidence") {
		t.Fatalf("broken native writer emit = %v, want preparing required native evidence", err)
	}
	if e.HealthError() == nil {
		t.Fatal("broken native writer did not latch emitter unhealthy")
	}
	if err := e.EmitDurable(EmitOpts{
		RequireStorage: true, ActionID: NewActionID(), Target: testTarget, Verdict: config.ActionAllow,
		Transport: testTransport, Method: http.MethodGet,
	}); !errors.Is(err, ErrEmitterUnhealthy) {
		t.Fatalf("subsequent emit = %v, want ErrEmitterUnhealthy", err)
	}
	if err := rec.Close(); err != nil {
		t.Fatal(err)
	}
	receipts := readAllReceiptsFromDir(t, dir, pub)
	if len(receipts) != 1 {
		t.Fatalf("got %d receipts after broken native writer refusal, want only session_open (1)", len(receipts))
	}
}

func TestEmitter_RequiredAdmissionNativeReserveStorageFailureRecovers(t *testing.T) {
	dir := t.TempDir()
	pub, priv := generateTestKey(t)
	rec, err := recorder.New(recorder.Config{
		Enabled: true, Dir: dir, CheckpointInterval: 1000, SignCheckpoints: true,
	}, nil, priv)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rec.Close() }()
	allow := func(*os.File, int64, int64) error { return nil }
	rec.SetReserveForTest(allow)
	e := NewEmitter(EmitterConfig{
		Recorder: rec, PrivKey: priv, ConfigHash: testConfigHash, Principal: testPrincipal, Actor: testActor,
	})
	emitSessionOpenForTest(t, e)
	e.SetNativeReserveForTest(func(*os.File, int64, int64) error { return syscall.ENOSPC })

	opts := EmitOpts{
		RequireStorage: true, ActionID: NewActionID(), Target: testTarget, Verdict: config.ActionAllow,
		Transport: testTransport, Method: http.MethodGet,
	}
	err = e.EmitDurable(opts)
	if !errors.Is(err, ErrReceiptNotAppended) || !errors.Is(err, recorder.ErrReservation) || !errors.Is(err, syscall.ENOSPC) {
		t.Fatalf("native ReserveStorage refusal = %v, want ErrReceiptNotAppended/ErrReservation/ENOSPC", err)
	}
	if e.HealthError() != nil {
		t.Fatalf("recoverable native reservation refusal latched emitter unhealthy: %v", e.HealthError())
	}

	e.SetNativeReserveForTest(allow)
	if err := e.EmitDurable(opts); err != nil {
		t.Fatalf("emit after native space returned: %v", err)
	}
	if err := rec.Close(); err != nil {
		t.Fatal(err)
	}
	receipts := readAllReceiptsFromDir(t, dir, pub)
	if len(receipts) != 2 || receipts[0].ActionRecord.ChainSeq != 0 || receipts[1].ActionRecord.ChainSeq != 1 {
		t.Fatalf("got %d receipts after native recovery, want seqs [0, 1]", len(receipts))
	}
	if result := VerifyChain(receipts, hex.EncodeToString(pub)); !result.Valid {
		t.Fatalf("chain invalid after native reservation recovery: %s", result.Error)
	}
}

func TestEmitOpts_WithResultOwnerAndStorageRequest(t *testing.T) {
	dir := t.TempDir()
	pub, priv := generateTestKey(t)
	rec, err := recorder.New(recorder.Config{
		Enabled: true, Dir: dir, CheckpointInterval: 1000, SignCheckpoints: true,
	}, nil, priv)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rec.Close() }()
	allow := func(*os.File, int64, int64) error { return nil }
	rec.SetReserveForTest(allow)
	e := NewEmitter(EmitterConfig{
		Recorder: rec, PrivKey: priv, ConfigHash: testConfigHash, Principal: testPrincipal, Actor: testActor,
	})
	e.SetNativeReserveForTest(allow)
	emitSessionOpenForTest(t, e)

	actionID := NewActionID()
	admission := EmitOpts{
		RequireStorage: true,
		ReserveResult:  true,
		ActionID:       actionID,
		Target:         testTarget,
		Verdict:        config.ActionAllow,
		Transport:      testTransport,
		Method:         http.MethodPost,
	}.WithResultOwner()
	defer admission.ReleaseNativeAdmission()
	if admission.resultOwner == nil {
		t.Fatal("WithResultOwner did not allocate resultOwner")
	}
	if same := admission.WithResultOwner(); same.resultOwner != admission.resultOwner {
		t.Fatal("repeated WithResultOwner replaced existing owner")
	}
	// The hold is keyed to this owner, not only to the action ID.
	var wantAdmission recorder.StorageRequest
	wantAdmission.RequireStorage(admission.resultOwner, actionID, true)
	if got := admission.StorageRequest(); got != wantAdmission {
		t.Fatalf("admission StorageRequest = %+v, want %+v", got, wantAdmission)
	}

	if err := e.EmitDurable(admission); err != nil {
		t.Fatalf("admit paired single-phase receipt: %v", err)
	}
	// Refuse any fresh space allocation so the paired settlement must use
	// the reservation held by admission.resultOwner.
	rec.SetReserveForTest(func(*os.File, int64, int64) error { return syscall.ENOSPC })
	e.SetNativeReserveForTest(func(*os.File, int64, int64) error { return syscall.ENOSPC })

	settlement := EmitOpts{
		SettleResultFor: actionID,
		ActionID:        NewActionID(),
		Target:          testTarget,
		Verdict:         config.ActionAllow,
		Transport:       testTransport,
		Method:          http.MethodPost,
	}.InheritAdmission(admission)
	if settlement.resultOwner != admission.resultOwner {
		t.Fatal("InheritAdmission did not propagate resultOwner")
	}
	var wantSettlement recorder.StorageRequest
	wantSettlement.SettleStorage(admission.resultOwner, actionID)
	if got := settlement.StorageRequest(); got != wantSettlement {
		t.Fatalf("settlement StorageRequest = %+v, want %+v", got, wantSettlement)
	}
	if err := e.Emit(settlement); err != nil {
		t.Fatalf("settle paired result under ENOSPC: %v", err)
	}
	admission.ReleaseNativeAdmission()

	if err := rec.Close(); err != nil {
		t.Fatal(err)
	}
	receipts := readAllReceiptsFromDir(t, dir, pub)
	if len(receipts) != 3 {
		t.Fatalf("got %d receipts, want 3", len(receipts))
	}
	if result := VerifyChain(receipts, hex.EncodeToString(pub)); !result.Valid {
		t.Fatalf("paired result chain invalid: %s", result.Error)
	}
}

func TestEmitOpts_ReleaseNativeAdmissionCancelsUnsettledResultHold(t *testing.T) {
	// reservationGrowth admits two paired actions and reports how much
	// further the second one had to reserve than the first.
	reservationGrowth := func(t *testing.T, releaseFirst bool) int64 {
		t.Helper()
		_, priv := generateTestKey(t)
		rec, err := recorder.New(recorder.Config{
			Enabled: true, Dir: t.TempDir(), CheckpointInterval: 1000, SignCheckpoints: true,
		}, nil, priv)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = rec.Close() })
		var reservedEnd int64
		rec.SetReserveForTest(func(_ *os.File, offset, length int64) error {
			reservedEnd = max(reservedEnd, offset+length)
			return nil
		})
		e := NewEmitter(EmitterConfig{
			Recorder: rec, PrivKey: priv, ConfigHash: testConfigHash, Principal: testPrincipal, Actor: testActor,
		})
		e.SetNativeReserveForTest(func(*os.File, int64, int64) error { return nil })
		emitSessionOpenForTest(t, e)

		admit := func() EmitOpts {
			opts := EmitOpts{
				RequireStorage: true, ReserveResult: true, ActionID: NewActionID(), Target: testTarget,
				Verdict: config.ActionAllow, Transport: testTransport, Method: http.MethodPost,
			}.WithResultOwner()
			t.Cleanup(opts.ReleaseNativeAdmission)
			if err := e.EmitDurable(opts); err != nil {
				t.Fatalf("admit: %v", err)
			}
			return opts
		}
		first := admit()
		firstEnd := reservedEnd
		if releaseFirst {
			first.ReleaseNativeAdmission()
		}
		admit()
		return reservedEnd - firstEnd
	}

	// An outstanding result keeps at least one worst-case line on hold.
	if growth := reservationGrowth(t, false); growth < recorder.MaxEntryLineBytes {
		t.Fatalf("growth with the first result outstanding = %d, want >= %d", growth, recorder.MaxEntryLineBytes)
	}
	if growth := reservationGrowth(t, true); growth >= recorder.MaxEntryLineBytes {
		t.Fatalf("growth after releasing the first admission = %d, want < %d", growth, recorder.MaxEntryLineBytes)
	}
}
