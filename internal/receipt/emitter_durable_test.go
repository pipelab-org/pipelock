// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package receipt

import (
	"encoding/hex"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"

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
