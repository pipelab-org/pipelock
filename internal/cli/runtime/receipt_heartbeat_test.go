// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package runtime

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/ael"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/receipt"
	"github.com/luckyPipewrench/pipelock/internal/recorder"
	"github.com/luckyPipewrench/pipelock/internal/signing"
	"github.com/luckyPipewrench/pipelock/internal/testwait"
)

type heartbeatFailureLog struct {
	mu      sync.Mutex
	entries []string
	seen    chan string
}

func newHeartbeatFailureLog() *heartbeatFailureLog {
	return &heartbeatFailureLog{seen: make(chan string, 4)}
}

func (l *heartbeatFailureLog) Write(p []byte) (int, error) {
	msg := string(p)
	l.mu.Lock()
	l.entries = append(l.entries, msg)
	l.mu.Unlock()
	select {
	case l.seen <- msg:
	default:
	}
	return len(p), nil
}

func TestReceiptHeartbeatTickerStopsBeforeSeal(t *testing.T) {
	dir := t.TempDir()
	pub, priv, err := signing.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	rec, err := recorder.New(recorder.Config{
		Enabled:            true,
		Dir:                dir,
		CheckpointInterval: 1000,
	}, nil, priv)
	if err != nil {
		t.Fatalf("recorder.New: %v", err)
	}
	defer func() { _ = rec.Close() }()

	s, _ := newTestServer(t, nil)
	rotation := s.proxy.ReloadLock()
	checkRotation := func(stage string) {
		if rotation.TryLock() {
			rotation.Unlock()
			t.Errorf("signer could retire during heartbeat %s", stage)
		}
	}
	seen := make(chan receipt.Receipt, 8)
	e := receipt.NewEmitter(receipt.EmitterConfig{
		Recorder: rec,
		PrivKey:  priv,
		OnReceipt: func(rcpt *receipt.Receipt) {
			if ctrl := rcpt.ActionRecord.SessionControl; ctrl != nil && ctrl.Heartbeat != nil {
				checkRotation("write")
			}
			select {
			case seen <- *rcpt:
			default:
			}
		},
	})
	if err := e.EmitSessionOpen(); err != nil {
		t.Fatalf("EmitSessionOpen: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	var log bytes.Buffer
	// A one-hour cadence proves this is the immediate startup beat, not a
	// ticker event. The durable session_open above must still be first.
	src := s.heartbeatSource(func() *receipt.Emitter {
		checkRotation("selection")
		return e
	})
	startReceiptHeartbeat(ctx, &wg, time.Hour, src, &log, nil)
	if !rotation.TryLock() {
		t.Fatal("heartbeat blocked subsequent rotation")
	}
	rotation.Unlock()
	waitForHeartbeatReceipt(t, seen)
	cancel()
	wg.Wait()

	if err := emitSessionCloseAndTranscriptRoot(e, transcriptRootSessionID); err != nil {
		t.Fatalf("emitSessionCloseAndTranscriptRoot: %v", err)
	}
	if log.Len() != 0 {
		t.Fatalf("heartbeat logged unexpected error: %s", log.String())
	}

	receipts := readRuntimeReceipts(t, dir, hex.EncodeToString(pub))
	if len(receipts) != 3 {
		t.Fatalf("receipts = %d, want exactly open heartbeat close", len(receipts))
	}
	wantKinds := []receipt.SessionControlKind{receipt.SessionControlOpen, receipt.SessionControlHeartbeat, receipt.SessionControlClose}
	for i, want := range wantKinds {
		if receipts[i].ActionRecord.SessionControl == nil || receipts[i].ActionRecord.SessionControl.Kind != want {
			t.Fatalf("receipt %d control = %#v, want %q", i, receipts[i].ActionRecord.SessionControl, want)
		}
	}
	last := receipts[len(receipts)-1].ActionRecord.SessionControl
	if last == nil || last.Close == nil {
		t.Fatalf("last receipt before root is not session_close: %#v", last)
	}
	root := readRuntimeTranscriptRoot(t, dir)
	closeHash, err := receipt.ReceiptHash(receipts[len(receipts)-1])
	if err != nil {
		t.Fatalf("ReceiptHash(close): %v", err)
	}
	if root.RootHash != closeHash {
		t.Fatalf("root hash = %s, want close hash %s", root.RootHash, closeHash)
	}
}

func TestReceiptHeartbeatCadenceStillBeatsAfterTheFirst(t *testing.T) {
	// The immediate-beat test above runs a one-hour cadence on purpose, so it
	// cannot exercise the ticker at all. Without this test the periodic path, the
	// ORIGINAL heartbeat mechanism, would have no coverage: proving the new beat
	// is immediate must not cost the proof that the old one repeats.
	dir := t.TempDir()
	pub, priv, err := signing.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	rec, err := recorder.New(recorder.Config{
		Enabled:            true,
		Dir:                dir,
		CheckpointInterval: 1000,
	}, nil, priv)
	if err != nil {
		t.Fatalf("recorder.New: %v", err)
	}
	defer func() { _ = rec.Close() }()

	seen := make(chan receipt.Receipt, 16)
	e := receipt.NewEmitter(receipt.EmitterConfig{
		Recorder: rec,
		PrivKey:  priv,
		OnReceipt: func(rcpt *receipt.Receipt) {
			select {
			case seen <- *rcpt:
			default:
			}
		},
	})
	if err := e.EmitSessionOpen(); err != nil {
		t.Fatalf("EmitSessionOpen: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var wg sync.WaitGroup
	var log bytes.Buffer
	startReceiptHeartbeat(ctx, &wg, time.Millisecond, fixedHeartbeatSource(e, false), &log, nil)

	// Two beats: the immediate one, then at least one from the ticker. Waiting for
	// the second is what proves the cadence loop ran.
	waitForHeartbeatReceipt(t, seen)
	waitForHeartbeatReceipt(t, seen)
	cancel()
	wg.Wait()

	receipts := readRuntimeReceipts(t, dir, hex.EncodeToString(pub))
	heartbeats := 0
	for _, r := range receipts {
		if sc := r.ActionRecord.SessionControl; sc != nil && sc.Heartbeat != nil {
			heartbeats++
		}
	}
	if heartbeats < 2 {
		t.Fatalf("heartbeat receipts = %d, want at least the immediate beat plus one cadence beat", heartbeats)
	}
}

func TestReceiptHeartbeatWithoutAnEmitterStaysQuiet(t *testing.T) {
	// The emitter's nil receiver is the quiet pre-session and post-teardown state.
	// Required recording must not turn that state into a failure.
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	var log bytes.Buffer
	failures := make(chan error, 1)
	observedCadence := make(chan struct{}, 1)
	var calls atomic.Int32
	src := fixedHeartbeatSource(nil, true)
	src.emitter = func() *receipt.Emitter {
		if calls.Add(1) >= 3 {
			select {
			case observedCadence <- struct{}{}:
			default:
			}
		}
		return nil
	}
	startReceiptHeartbeat(ctx, &wg, time.Millisecond, src, &log, func(err error) {
		select {
		case failures <- err:
		default:
		}
	})
	select {
	case <-observedCadence:
	case err := <-failures:
		t.Fatalf("a nil emitter reported a required-receipt failure: %v", err)
	case <-time.After(testwait.Deadline(5 * time.Second)):
		t.Fatal("timed out waiting for cadence heartbeat calls")
	}
	cancel()
	wg.Wait()
	if log.Len() != 0 {
		t.Fatalf("log = %q, want nothing written for a nil emitter", log.String())
	}
}

func TestReceiptHeartbeatPreCanceledContextDoesNotEmit(t *testing.T) {
	dir := t.TempDir()
	_, priv, err := signing.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	rec, err := recorder.New(recorder.Config{Enabled: true, Dir: dir, CheckpointInterval: 1000}, nil, priv)
	if err != nil {
		t.Fatalf("recorder.New: %v", err)
	}
	defer func() { _ = rec.Close() }()
	e := receipt.NewEmitter(receipt.EmitterConfig{Recorder: rec, PrivKey: priv})
	if err := e.EmitSessionOpen(); err != nil {
		t.Fatalf("EmitSessionOpen: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var wg sync.WaitGroup
	var log bytes.Buffer
	startReceiptHeartbeat(ctx, &wg, time.Hour, fixedHeartbeatSource(e, true), &log, func(err error) {
		t.Fatalf("pre-canceled heartbeat reported required failure: %v", err)
	})
	wg.Wait()
	if log.Len() != 0 {
		t.Fatalf("log = %q, want no startup heartbeat attempt", log.String())
	}
	entries, err := recorder.ReadEntries(filepath.Join(dir, "evidence-proxy-0.jsonl"))
	if err != nil {
		t.Fatalf("ReadEntries: %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("entries = %d, want only session_open", len(entries))
	}
}

func TestReceiptHeartbeatSealedChainIsQuiet(t *testing.T) {
	dir := t.TempDir()
	_, priv, err := signing.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	rec, err := recorder.New(recorder.Config{Enabled: true, Dir: dir, CheckpointInterval: 1000}, nil, priv)
	if err != nil {
		t.Fatalf("recorder.New: %v", err)
	}
	defer func() { _ = rec.Close() }()
	e := receipt.NewEmitter(receipt.EmitterConfig{Recorder: rec, PrivKey: priv})
	if err := e.EmitTranscriptRoot("sealed-before-heartbeat"); err != nil {
		t.Fatalf("EmitTranscriptRoot: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	var log bytes.Buffer
	startReceiptHeartbeat(ctx, &wg, time.Hour, fixedHeartbeatSource(e, true), &log, func(err error) {
		t.Fatalf("sealed chain reported required failure: %v", err)
	})
	cancel()
	wg.Wait()
	if log.Len() != 0 {
		t.Fatalf("log = %q, want ErrChainSealed suppressed", log.String())
	}
	if err := e.HealthError(); err != nil {
		t.Fatalf("HealthError() = %v, want sealed chain to remain healthy", err)
	}
}

func TestRequiredReceiptHeartbeatFailureMarksEmitterUnhealthy(t *testing.T) {
	dir := t.TempDir()
	_, priv, err := signing.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	rec, err := recorder.New(recorder.Config{
		Enabled:            true,
		Dir:                dir,
		CheckpointInterval: 1000,
	}, nil, priv)
	if err != nil {
		t.Fatalf("recorder.New: %v", err)
	}

	e := receipt.NewEmitter(receipt.EmitterConfig{
		Recorder: rec,
		PrivKey:  priv,
	})
	if err := e.EmitSessionOpen(); err != nil {
		t.Fatalf("EmitSessionOpen: %v", err)
	}
	if err := rec.Close(); err != nil {
		t.Fatalf("recorder.Close: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	var log bytes.Buffer
	requiredFailure := make(chan error, 1)
	startReceiptHeartbeat(ctx, &wg, time.Millisecond, fixedHeartbeatSource(e, true), &log, func(err error) {
		requiredFailure <- err
		cancel()
	})
	defer wg.Wait()
	defer cancel()

	select {
	case err := <-requiredFailure:
		if err == nil {
			t.Fatal("required heartbeat failure callback received nil error")
		}
	case <-time.After(testwait.Deadline(5 * time.Second)):
		t.Fatal("timed out waiting for required heartbeat failure")
	}
	if e.HealthError() == nil {
		t.Fatal("emitter health error was not marked after required heartbeat failure")
	}
	err = e.Emit(receipt.EmitOpts{
		ActionID:  receipt.NewActionID(),
		Verdict:   "allow",
		Transport: "fetch",
		Target:    "https://api.vendor.example/after-heartbeat-failure",
	})
	if err == nil || !strings.Contains(err.Error(), "receipt emitter unhealthy") {
		t.Fatalf("Emit after required heartbeat failure error = %v, want unhealthy", err)
	}
}

func TestRequiredCadenceHeartbeatFailureAfterAHealthyStartFailsClosed(t *testing.T) {
	// The sibling required-failure test closes the recorder BEFORE the scheduler
	// starts, so its failure now lands on the immediate beat and the cadence
	// branch it used to cover became unreachable from it. This covers the
	// remaining direction: a session that starts healthy and loses its recorder
	// later, which is what a full disk or a revoked key looks like in production.
	// It must fail closed there too, not just at startup.
	dir := t.TempDir()
	_, priv, err := signing.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	rec, err := recorder.New(recorder.Config{
		Enabled:            true,
		Dir:                dir,
		CheckpointInterval: 1000,
	}, nil, priv)
	if err != nil {
		t.Fatalf("recorder.New: %v", err)
	}

	beats := make(chan struct{}, 8)
	e := receipt.NewEmitter(receipt.EmitterConfig{
		Recorder: rec,
		PrivKey:  priv,
		OnReceipt: func(rcpt *receipt.Receipt) {
			if sc := rcpt.ActionRecord.SessionControl; sc != nil && sc.Heartbeat != nil {
				select {
				case beats <- struct{}{}:
				default:
				}
			}
		},
	})
	if err := e.EmitSessionOpen(); err != nil {
		t.Fatalf("EmitSessionOpen: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	var log bytes.Buffer
	requiredFailure := make(chan error, 1)
	startReceiptHeartbeat(ctx, &wg, time.Millisecond, fixedHeartbeatSource(e, true), &log, func(err error) {
		select {
		case requiredFailure <- err:
		default:
		}
		cancel()
	})
	defer wg.Wait()
	defer cancel()

	// The immediate beat must land first: without it, closing the recorder below
	// would race the startup emission and this could pass on the wrong branch.
	select {
	case <-beats:
	case <-time.After(testwait.Deadline(5 * time.Second)):
		t.Fatal("timed out waiting for the immediate heartbeat")
	}

	if err := rec.Close(); err != nil {
		t.Fatalf("recorder.Close: %v", err)
	}

	select {
	case err := <-requiredFailure:
		if err == nil {
			t.Fatal("cadence heartbeat failure callback received nil error")
		}
	case <-time.After(testwait.Deadline(5 * time.Second)):
		t.Fatal("timed out waiting for a required cadence heartbeat failure")
	}
	if e.HealthError() == nil {
		t.Fatal("emitter health error was not marked after a required cadence heartbeat failure")
	}
}

func TestOptionalReceiptHeartbeatFailureKeepsEmitterHealthy(t *testing.T) {
	dir := t.TempDir()
	_, priv, err := signing.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	rec, err := recorder.New(recorder.Config{
		Enabled:            true,
		Dir:                dir,
		CheckpointInterval: 1000,
	}, nil, priv)
	if err != nil {
		t.Fatalf("recorder.New: %v", err)
	}

	e := receipt.NewEmitter(receipt.EmitterConfig{
		Recorder: rec,
		PrivKey:  priv,
	})
	if err := e.EmitSessionOpen(); err != nil {
		t.Fatalf("EmitSessionOpen: %v", err)
	}
	if err := rec.Close(); err != nil {
		t.Fatalf("recorder.Close: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	log := newHeartbeatFailureLog()
	requiredFailure := make(chan error, 1)
	startReceiptHeartbeat(ctx, &wg, time.Millisecond, fixedHeartbeatSource(e, false), log, func(err error) {
		requiredFailure <- err
	})
	defer wg.Wait()
	defer cancel()

	first := waitForHeartbeatFailureLog(t, log.seen)
	second := waitForHeartbeatFailureLog(t, log.seen)
	cancel()

	if !strings.Contains(first, "receipt heartbeat emit failed") || !strings.Contains(second, "receipt heartbeat emit failed") {
		t.Fatalf("heartbeat logs = %q, %q; want repeated failure logs", first, second)
	}
	if err := e.HealthError(); err != nil {
		t.Fatalf("HealthError() = %v, want nil for optional heartbeat failure", err)
	}
	select {
	case err := <-requiredFailure:
		t.Fatalf("required failure callback called for optional heartbeat failure: %v", err)
	default:
	}
}

func waitForHeartbeatReceipt(t *testing.T, seen <-chan receipt.Receipt) {
	t.Helper()
	for {
		select {
		case r := <-seen:
			sc := r.ActionRecord.SessionControl
			if sc != nil && sc.Heartbeat != nil {
				return
			}
		case <-time.After(testwait.Deadline(5 * time.Second)):
			t.Fatal("timed out waiting for heartbeat receipt")
		}
	}
}

func waitForHeartbeatFailureLog(t *testing.T, seen <-chan string) string {
	t.Helper()
	select {
	case msg := <-seen:
		return msg
	case <-time.After(testwait.Deadline(5 * time.Second)):
		t.Fatal("timed out waiting for heartbeat failure log")
		return ""
	}
}

func readRuntimeReceipts(t *testing.T, dir, expectedKey string) []receipt.Receipt {
	t.Helper()
	return readRuntimeReceiptFile(t, filepath.Join(dir, "evidence-proxy-0.jsonl"), expectedKey)
}

func readRuntimeReceiptFile(t *testing.T, path, expectedKey string) []receipt.Receipt {
	t.Helper()
	entries, err := recorder.ReadEntries(path)
	if err != nil {
		t.Fatalf("ReadEntries: %v", err)
	}
	var out []receipt.Receipt
	for _, entry := range entries {
		if entry.Type != "action_receipt" {
			continue
		}
		raw, err := json.Marshal(entry.Detail)
		if err != nil {
			t.Fatalf("json.Marshal(receipt): %v", err)
		}
		r, err := receipt.Unmarshal(raw)
		if err != nil {
			t.Fatalf("receipt.Unmarshal: %v", err)
		}
		if err := receipt.VerifyWithKey(r, expectedKey); err != nil {
			t.Fatalf("VerifyWithKey: %v", err)
		}
		out = append(out, r)
	}
	return out
}

func readRuntimeTranscriptRoot(t *testing.T, dir string) receipt.TranscriptRoot {
	t.Helper()
	entries, err := recorder.ReadEntries(filepath.Join(dir, "evidence-proxy-0.jsonl"))
	if err != nil {
		t.Fatalf("ReadEntries: %v", err)
	}
	for _, entry := range entries {
		if entry.Type != "transcript_root" {
			continue
		}
		raw, err := json.Marshal(entry.Detail)
		if err != nil {
			t.Fatalf("json.Marshal(root): %v", err)
		}
		var root receipt.TranscriptRoot
		if err := json.Unmarshal(raw, &root); err != nil {
			t.Fatalf("json.Unmarshal(root): %v", err)
		}
		return root
	}
	t.Fatal("transcript root not found")
	return receipt.TranscriptRoot{}
}

// oneEntrySpan asks for a checkpoint before every later entry.
type oneEntrySpan struct{}

func (oneEntrySpan) CheckpointByteLimit() int            { return 1 }
func (oneEntrySpan) ObserveRecorderEntry(recorder.Entry) {}

func TestRequiredHeartbeatReservationDrains(t *testing.T) {
	for _, site := range []string{"native", "recorder", "early checkpoint", "failed sync"} {
		t.Run(site, func(t *testing.T) {
			dir := t.TempDir()
			pub, priv, err := signing.GenerateKeyPair()
			if err != nil {
				t.Fatal(err)
			}
			rec, err := recorder.New(recorder.Config{
				Enabled: true, Dir: dir, CheckpointInterval: 1000, SignCheckpoints: true,
			}, nil, priv)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = rec.Close() }()
			if site == "early checkpoint" {
				rec.SetObserver(oneEntrySpan{})
			}
			e := receipt.NewEmitter(receipt.EmitterConfig{Recorder: rec, PrivKey: priv})
			defer func() { _ = e.AbortNativeAEL() }()
			if err := e.EmitSessionOpen(); err != nil {
				t.Fatal(err)
			}
			allow := func(*os.File, int64, int64) error { return nil }
			e.SetNativeReserveForTest(allow)
			rec.SetReserveForTest(allow)
			opts, err := e.AdmitNative(receipt.EmitOpts{
				ActionID: receipt.NewActionID(), Target: "https://api.vendor.example/data",
				Transport: "forward", Method: http.MethodGet, Verdict: config.ActionAllow,
				DecisionPhase: receipt.DecisionPhaseIntent, RequireStorage: true,
			}, 4)
			if err != nil {
				t.Fatal(err)
			}
			defer opts.ReleaseNativeAdmission()
			if err := e.EmitDurable(opts); err != nil {
				t.Fatal(err)
			}
			full := func(*os.File, int64, int64) error { return syscall.ENOSPC }
			firstDir := dir
			switch site {
			case "native":
				e.SetNativeReserveForTest(full)
			case "recorder":
				rec.SetReserveForTest(full)
			case "early checkpoint":
				// The export limit closes the span before the heartbeat. A
				// replaced directory has none of the reserved blocks.
				if goruntime.GOOS == "windows" {
					t.Skip("cannot rename a directory with an open file")
				}
				moved := filepath.Join(t.TempDir(), "moved")
				if err := errors.Join(os.Rename(dir, moved), os.Mkdir(dir, 0o750)); err != nil {
					t.Fatal(err)
				}
				rec.SetReserveForTest(full)
				firstDir = moved
			case "failed sync":
				rec.SetSyncForTest(func(*os.File) error { return syscall.ENOSPC })
				if err := rec.RecordDurable(recorder.Entry{SessionID: e.Session(), Type: "request"}); !errors.Is(err, syscall.ENOSPC) {
					t.Fatalf("sync = %v", err)
				}
			}
			ctx, cancel := context.WithCancel(t.Context())
			var wg sync.WaitGroup
			defer wg.Wait()
			defer cancel()
			capacity := e.NativeCapacity()
			watchNativeCapacity(ctx, &wg, capacity, cancel, nil)
			var failed atomic.Bool
			startReceiptHeartbeat(ctx, &wg, time.Hour, fixedHeartbeatSource(e, true), nil, func(error) { failed.Store(true) })
			if site == "failed sync" {
				if !failed.Load() || !errors.Is(e.HealthError(), recorder.ErrDurabilityInherited) {
					t.Fatalf("failed sync must stop the writer immediately: %v", e.HealthError())
				}
				return
			}
			if failed.Load() || e.HealthError() != nil || ctx.Err() != nil {
				t.Fatalf("premature failure while draining: %v", e.HealthError())
			}
			if _, err := e.AdmitNative(receipt.EmitOpts{}, 1); !errors.Is(err, ael.ErrCapacity) {
				t.Fatalf("admission during drain = %v", err)
			}
			if site == "early checkpoint" {
				// Space can return while the run drains.
				rec.SetReserveForTest(allow)
			}
			opts.DecisionPhase, opts.RequireStorage = receipt.DecisionPhaseOutcome, false
			if err := e.Emit(opts); err != nil {
				t.Fatalf("reserved outcome: %v", err)
			}
			opts.ReleaseNativeAdmission()
			select {
			case <-ctx.Done():
			case <-time.After(testwait.Deadline(5 * time.Second)):
				t.Fatal("runtime did not stop after the outcome")
			}
			key := hex.EncodeToString(pub)
			records := readRuntimeReceipts(t, firstDir, key)
			if firstDir != dir {
				files, err := filepath.Glob(filepath.Join(dir, "evidence-*.jsonl"))
				if err != nil || len(files) != 1 {
					t.Fatalf("replacement segments = %v, %v", files, err)
				}
				records = append(records, readRuntimeReceiptFile(t, files[0], key)...)
			}
			if len(records) != 3 || records[2].ActionRecord.ActionID != opts.ActionID ||
				records[2].ActionRecord.DecisionPhase != receipt.DecisionPhaseOutcome {
				t.Fatalf("want open, intent and matching outcome, got %d records", len(records))
			}
			if chain := receipt.VerifyChain(records, key); !chain.Valid {
				t.Fatal(chain.Error)
			}
		})
	}
}

// The heartbeat loop outlives a reload that starts requiring receipts. A
// refused heartbeat must then drain instead of leaving a gap in the chain.
func TestRequiredHeartbeatFollowsReload(t *testing.T) {
	dir, configPath := drainReceiptConfig(t, 1)
	data, err := os.ReadFile(filepath.Clean(configPath))
	if err != nil {
		t.Fatal(err)
	}
	data = append(data, "  completeness:\n    heartbeat_interval: 25ms\n"...)
	if err := os.WriteFile(configPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	s, logs := newTestServerForStart(t, func(o *ServerOpts) {
		o.ConfigFile = configPath
		o.Listen, o.ListenChanged = serverTestEphemeralListen, true
	})
	ctx, cancel := context.WithTimeout(t.Context(), testwait.Deadline(10*time.Second))
	defer cancel()
	run := runJoined(t, ctx, s.Start, cancel)
	waitForServerOutput(t, logs, "Listen:")

	required := s.proxy.CurrentConfig().Clone()
	required.FlightRecorder.RequireReceipts = true
	if err := s.Reload(required); err != nil {
		t.Fatal(err)
	}
	e := s.liveReceiptEmitter()
	allow := func(*os.File, int64, int64) error { return nil }
	e.SetNativeReserveForTest(allow)
	s.recorder.SetReserveForTest(allow)
	opts, err := e.AdmitNative(receipt.EmitOpts{
		ActionID: receipt.NewActionID(), Target: "https://api.vendor.example/data",
		Transport: "forward", Method: http.MethodGet, Verdict: config.ActionAllow,
		DecisionPhase: receipt.DecisionPhaseIntent, RequireStorage: true,
	}, 4)
	if err != nil {
		t.Fatal(err)
	}
	defer opts.ReleaseNativeAdmission()
	if err := e.EmitDurable(opts); err != nil {
		t.Fatal(err)
	}
	s.recorder.SetReserveForTest(func(*os.File, int64, int64) error { return syscall.ENOSPC })
	select {
	case <-e.NativeCapacity().Stopped():
	case <-ctx.Done():
		t.Fatal("refused heartbeat kept admitting work")
	}
	opts.DecisionPhase, opts.RequireStorage = receipt.DecisionPhaseOutcome, false
	if err := e.Emit(opts); err != nil {
		t.Fatalf("reserved outcome: %v", err)
	}
	opts.ReleaseNativeAdmission()
	select {
	case err := <-run:
		if !errors.Is(err, ael.ErrCapacity) || !errors.Is(err, recorder.ErrReservation) || !errors.Is(err, syscall.ENOSPC) {
			t.Fatalf("server exit missing reservation cause: %v", err)
		}
	case <-ctx.Done():
		t.Fatal("server did not stop after the outcome")
	}
	files, err := filepath.Glob(filepath.Join(dir, "evidence-proxy*.jsonl"))
	if err != nil || len(files) != 1 {
		t.Fatalf("segments = %v, %v", files, err)
	}
	key := e.SignerKeyHex()
	if chain := receipt.VerifyChain(readRuntimeReceiptFile(t, files[0], key), key); !chain.Valid {
		t.Fatal(chain.Error)
	}
}
