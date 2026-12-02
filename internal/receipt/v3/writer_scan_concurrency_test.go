// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package v3

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/scanner"
	"github.com/luckyPipewrench/pipelock/internal/testwait"
)

func TestStreamWriterScansContentOutsideGate(t *testing.T) {
	for _, batch := range []bool{false, true} {
		name := "action"
		if batch {
			name = "batch"
		}
		t.Run(name, func(t *testing.T) {
			entered, release := make(chan struct{}), make(chan struct{})
			var once sync.Once
			opts := writerTestOptions(t.TempDir())
			opts.Coverage.ContentScan = true
			opts.Detector = func(ctx context.Context, text string) scanner.TextDLPResult {
				if strings.Contains(text, "paused-catalog") {
					once.Do(func() { close(entered) })
					select {
					case <-release:
					case <-ctx.Done():
						return scanner.TextDLPResult{Incomplete: true}
					}
				}
				return scanner.TextDLPResult{Clean: true}
			}
			w := requireWriter(t, opts, localWriterStorage())
			// Registered after the writer cleanup so a failed assertion unblocks it first.
			var releaseOnce sync.Once
			unblock := func() { releaseOnce.Do(func() { close(release) }) }
			defer unblock()
			action := writerTestIntent("paused-catalog")
			action.Target = "https://api.vendor.example/paused-catalog"
			done := make(chan error, 1)
			go func() {
				if batch {
					done <- w.WriteAdmissionBatch(t.Context(), []Action{action}, CapturePolicy(opts.PolicyHash))
				} else {
					done <- w.WriteAction(t.Context(), action, CapturePolicy(opts.PolicyHash))
				}
			}()
			select {
			case <-entered:
			case <-time.After(testwait.Deadline(5 * time.Second)):
				t.Fatal("detector did not start")
			}
			ctx, cancel := context.WithTimeout(t.Context(), testwait.Deadline(time.Second))
			defer cancel()
			if err := w.WriteHeartbeat(ctx); err != nil {
				t.Fatalf("heartbeat blocked by content scan: %v", err)
			}
			unblock()
			if err := <-done; err != nil {
				t.Fatalf("action: %v", err)
			}
		})
	}
}

func TestPreparedActionBindsScannedBytes(t *testing.T) {
	opts := writerTestOptions(t.TempDir())
	var calls atomic.Int64
	opts.Coverage.ContentScan = true
	opts.Detector = func(context.Context, string) scanner.TextDLPResult {
		calls.Add(1)
		return scanner.TextDLPResult{Clean: true}
	}
	w := requireWriter(t, opts, localWriterStorage())
	action := writerTestIntent("snapshot")
	action.Policy = CapturePolicy(opts.PolicyHash).ActionPolicy()
	prepared, err := w.prepareAction(t.Context(), action)
	if err != nil {
		t.Fatal(err)
	}
	scanned := calls.Load()
	action.Target = "https://changed.example"
	common := w.common(kindAction, w.active.id, w.active.appended.Record, 1)
	line, _, err := w.encode(t.Context(), common, prepared)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(line, []byte(prepared.detail)) || bytes.Contains(line, []byte(action.Target)) {
		t.Fatal("signed body differs from prepared snapshot")
	}
	common.Seq++
	if _, _, err := w.encode(t.Context(), common, prepared); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != scanned {
		t.Fatal("prepared body rescanned during retry")
	}
	for _, invalid := range []scannedAction{{}, {writer: &StreamWriter{}, detail: prepared.detail}, {writer: w, detail: "{}"}} {
		if _, _, err := w.encode(t.Context(), common, invalid); err == nil {
			t.Fatal("accepted invalid prepared body")
		}
	}
	common.Kind = kindHeartbeat
	if _, _, err := w.encode(t.Context(), common, prepared); err == nil {
		t.Fatal("accepted prepared action as heartbeat")
	}
}

func TestPreparedActionRefusesIncompleteWithoutAppend(t *testing.T) {
	for _, batch := range []bool{false, true} {
		opts := writerTestOptions(t.TempDir())
		opts.Coverage.ContentScan = true
		opts.Detector = func(_ context.Context, text string) scanner.TextDLPResult {
			if strings.Contains(text, "unfinished-catalog") {
				return scanner.TextDLPResult{Incomplete: true}
			}
			return scanner.TextDLPResult{Clean: true}
		}
		w := requireWriter(t, opts, localWriterStorage())
		before := w.active.appended
		action := writerTestIntent("unfinished-catalog")
		action.Target = "https://api.vendor.example/unfinished-catalog"
		var err error
		if batch {
			err = w.WriteAdmissionBatch(t.Context(), []Action{writerTestIntent("complete-first"), action}, CapturePolicy(opts.PolicyHash))
		} else {
			err = w.WriteAction(t.Context(), action, CapturePolicy(opts.PolicyHash))
		}
		if !errors.Is(err, scanner.ErrTextDLPIncomplete) {
			t.Fatalf("incomplete scan: %v", err)
		}
		if w.active.appended != before {
			t.Fatal("incomplete scan appended a record")
		}
	}
}

func TestPreparedActionSlotCancellation(t *testing.T) {
	opts := writerTestOptions(t.TempDir())
	opts.Coverage.ContentScan = true
	opts.Detector = func(context.Context, string) scanner.TextDLPResult { return scanner.TextDLPResult{Clean: true} }
	w := requireWriter(t, opts, localWriterStorage())
	for i := 0; i < cap(w.scanSlots); i++ {
		w.scanSlots <- struct{}{}
	}
	defer func() {
		for len(w.scanSlots) > 0 {
			<-w.scanSlots
		}
	}()
	action := writerTestIntent("slot")
	action.Policy = CapturePolicy(opts.PolicyHash).ActionPolicy()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := w.prepareAction(ctx, action); !errors.Is(err, context.Canceled) || !errors.Is(err, scanner.ErrTextDLPIncomplete) {
		t.Fatalf("slot cancellation: %v", err)
	}
}

func TestStreamWriterCloseDuringScan(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	var once, releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	opts := writerTestOptions(t.TempDir())
	opts.Coverage.ContentScan = true
	opts.Detector = func(ctx context.Context, text string) scanner.TextDLPResult {
		if strings.Contains(text, "closing-catalog") {
			once.Do(func() { close(entered) })
			select {
			case <-release:
			case <-ctx.Done():
				return scanner.TextDLPResult{Incomplete: true}
			}
		}
		return scanner.TextDLPResult{Clean: true}
	}
	w := requireWriter(t, opts, localWriterStorage())
	defer unblock()
	done := make(chan error, 1)
	go func() {
		done <- w.WriteAction(t.Context(), writerTestIntent("closing-catalog"), CapturePolicy(opts.PolicyHash))
	}()
	select {
	case <-entered:
	case <-time.After(testwait.Deadline(5 * time.Second)):
		t.Fatal("scan did not start")
	}
	ctx, cancel := context.WithTimeout(t.Context(), testwait.Deadline(time.Second))
	defer cancel()
	if err := w.Close(ctx, nil); err != nil {
		t.Fatal(err)
	}
	before := w.active.appended
	unblock()
	if err := <-done; !errors.Is(err, ErrWriterUnavailable) {
		t.Fatalf("late scan: %v", err)
	}
	if w.active.appended != before {
		t.Fatal("closed writer appended a late scan")
	}
}

func TestOptionalAdmissionRetainsFatalDuringPreparation(t *testing.T) {
	for _, batch := range []bool{false, true} {
		for _, incomplete := range []bool{false, true} {
			t.Run(fmt.Sprintf("batch=%t/incomplete=%t", batch, incomplete), func(t *testing.T) {
				entered, release := make(chan struct{}), make(chan struct{})
				var once, releaseOnce sync.Once
				unblock := func() { releaseOnce.Do(func() { close(release) }) }
				opts := writerTestOptions(t.TempDir())
				opts.Coverage.ReceiptsRequired = false
				opts.Coverage.ContentScan = true
				opts.Detector = func(ctx context.Context, text string) scanner.TextDLPResult {
					if strings.Contains(text, "paused-admission") {
						once.Do(func() { close(entered) })
						select {
						case <-release:
						case <-ctx.Done():
						}
						return scanner.TextDLPResult{Incomplete: incomplete}
					}
					return scanner.TextDLPResult{Clean: true}
				}
				w := requireWriter(t, opts, localWriterStorage())
				defer unblock()
				done := make(chan error, 1)
				go func() {
					gate := NewEffectGate(w)
					var err error
					if batch {
						_, err = gate.AdmitBatch(t.Context(), []Action{writerTestIntent("first"), writerTestIntent("paused-admission")}, CapturePolicy(opts.PolicyHash))
					} else {
						_, err = gate.Admit(t.Context(), writerTestIntent("paused-admission"), CapturePolicy(opts.PolicyHash))
					}
					done <- err
				}()
				select {
				case <-entered:
				case <-time.After(testwait.Deadline(5 * time.Second)):
					t.Fatal("scan not entered")
				}
				if err := w.acquire(t.Context()); err != nil {
					t.Fatal(err)
				}
				w.fatal = errors.New("injected storage failure")
				w.release()
				unblock()
				if err := <-done; !errors.Is(err, errWriterNeedsRestart) {
					t.Fatalf("fatal admission released: %v", err)
				}
			})
		}
	}
}

func TestPreparedActionSlotWaitWakesOnClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		opts := writerTestOptions(t.TempDir())
		opts.Coverage.ContentScan = true
		var calls atomic.Int64
		opts.Detector = func(context.Context, string) scanner.TextDLPResult {
			calls.Add(1)
			return scanner.TextDLPResult{Clean: true}
		}
		w := requireWriter(t, opts, localWriterStorage())
		for i := 0; i < cap(w.scanSlots); i++ {
			w.scanSlots <- struct{}{}
		}
		defer func() {
			for len(w.scanSlots) > 0 {
				<-w.scanSlots
			}
		}()
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		done := make(chan error, 1)
		action := writerTestIntent("queued")
		action.Policy = CapturePolicy(opts.PolicyHash).ActionPolicy()
		go func() { _, err := w.prepareAction(ctx, action); done <- err }()
		synctest.Wait()
		if err := w.Close(t.Context(), nil); err != nil {
			t.Fatal(err)
		}
		before := calls.Load()
		select {
		case err := <-done:
			if !errors.Is(err, ErrWriterUnavailable) {
				t.Fatalf("closed waiter: %v", err)
			}
		case <-time.After(testwait.Deadline(time.Second)):
			cancel()
			if err := <-done; !errors.Is(err, context.Canceled) {
				t.Errorf("cancel queued scan: %v", err)
			}
			t.Fatal("slot waiter did not wake on close")
		}
		if calls.Load() != before {
			t.Fatal("closed writer scanned queued action")
		}
	})
}

func TestStreamWriterUnavailableDoesNotScan(t *testing.T) {
	for _, fatal := range []bool{false, true} {
		t.Run(fmt.Sprintf("fatal=%t", fatal), func(t *testing.T) {
			opts := writerTestOptions(t.TempDir())
			opts.Coverage.ContentScan = true
			var calls atomic.Int64
			opts.Detector = func(context.Context, string) scanner.TextDLPResult {
				calls.Add(1)
				return scanner.TextDLPResult{Clean: true}
			}
			w := requireWriter(t, opts, localWriterStorage())
			if fatal {
				if err := w.acquire(t.Context()); err != nil {
					t.Fatal(err)
				}
				w.fatal = errors.New("injected failure")
				w.release()
			} else if err := w.Close(t.Context(), nil); err != nil {
				t.Fatal(err)
			}
			before := calls.Load()
			for _, batch := range []bool{false, true} {
				var err error
				if batch {
					err = w.WriteAdmissionBatch(t.Context(), []Action{writerTestIntent("first"), writerTestIntent("second")}, PolicySnapshot{})
				} else {
					err = w.WriteAction(t.Context(), writerTestIntent("first"), PolicySnapshot{})
				}
				if !errors.Is(err, ErrWriterUnavailable) {
					t.Fatalf("unavailable writer: %v", err)
				}
				if fatal && !errors.Is(err, errWriterNeedsRestart) {
					t.Fatalf("lost fatal state: %v", err)
				}
			}
			if calls.Load() != before {
				t.Fatal("unavailable writer scanned content")
			}
		})
	}
}

func TestStreamWriterConcurrentActionScans(t *testing.T) {
	if runtime.GOMAXPROCS(0) < 2 {
		t.Skip("requires at least two scan slots")
	}
	entered := make(chan struct{}, 2)
	release := make(chan struct{})
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	opts := writerTestOptions(t.TempDir())
	opts.Coverage.ContentScan = true
	opts.Detector = func(ctx context.Context, text string) scanner.TextDLPResult {
		if text == "parallel-first" || text == "parallel-second" {
			entered <- struct{}{}
			select {
			case <-release:
			case <-ctx.Done():
				return scanner.TextDLPResult{Incomplete: true}
			}
		}
		return scanner.TextDLPResult{Clean: true}
	}
	w := requireWriter(t, opts, localWriterStorage())
	defer unblock()
	first := asyncWriterResult(func() error { return w.WriteAction(t.Context(), writerTestIntent("parallel-first"), PolicySnapshot{}) })
	second := asyncWriterResult(func() error { return w.WriteAction(t.Context(), writerTestIntent("parallel-second"), PolicySnapshot{}) })
	awaitFlushEvent(t, entered)
	awaitFlushEvent(t, entered)
	unblock()
	if err := errors.Join(awaitFlushEvent(t, first), awaitFlushEvent(t, second)); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(t.Context(), nil); err != nil {
		t.Fatal(err)
	}
	result := verifyWritten(t, opts.Dir, opts.SigningKey.Public().(ed25519.PublicKey))
	if result.Verdict != "VALID" {
		t.Fatalf("concurrent signatures: %+v", result)
	}
}

func TestPreparedActionSegmentDrainDoesNotRescan(t *testing.T) {
	opts := writerTestOptions(t.TempDir())
	opts.Coverage.ContentScan = true
	var scans atomic.Int64
	opts.Detector = func(_ context.Context, text string) scanner.TextDLPResult {
		if text == "segment-target" {
			scans.Add(1)
		}
		return scanner.TextDLPResult{Clean: true}
	}
	w := requireWriter(t, opts, localWriterStorage())
	f := controlWriterFlushes(t, w)
	first := appendTestIntent(t, w, f, t.Context(), "preceding")
	flush := awaitFlushEvent(t, f.syncs)
	waiting := make(chan struct{}, 1)
	var once sync.Once
	if err := w.acquire(t.Context()); err != nil {
		t.Fatal(err)
	}
	w.fileBytes = w.active.bytes + maxLineBytes
	w.onWaitState = func(context.Context) { once.Do(func() { waiting <- struct{}{} }) }
	w.release()
	second := asyncWriterResult(func() error { return w.WriteAction(t.Context(), writerTestIntent("segment-target"), PolicySnapshot{}) })
	awaitFlushEvent(t, waiting)
	scanned := scans.Load()
	if scanned != 1 {
		t.Fatalf("target scan count before drain = %d, want 1", scanned)
	}
	flush <- nil
	if err := errors.Join(awaitFlushEvent(t, first), awaitFlushEvent(t, second)); err != nil {
		t.Fatal(err)
	}
	if scans.Load() != scanned {
		t.Fatal("segment drain rescanned action")
	}
	if err := w.Close(t.Context(), nil); err != nil {
		t.Fatal(err)
	}
	result := verifyWritten(t, opts.Dir, opts.SigningKey.Public().(ed25519.PublicKey))
	if result.Verdict != "VALID" {
		t.Fatalf("segmented signatures: %+v", result)
	}
}

func TestPreparationErrorWaitsForRecovery(t *testing.T) {
	for _, fatal := range []bool{false, true} {
		t.Run(fmt.Sprintf("fatal=%t", fatal), func(t *testing.T) {
			w := &StreamWriter{gate: make(chan struct{}, 1), changed: make(chan struct{}), closeRequested: make(chan struct{}), repairs: []Action{writerTestIntent("repair")}}
			waiting := make(chan struct{}, 1)
			w.onWaitState = func(context.Context) { waiting <- struct{}{} }
			cause := scanner.ErrTextDLPIncomplete
			done := asyncWriterResult(func() error { return w.preparationError(t.Context(), cause) })
			select {
			case <-waiting:
			case err := <-done:
				t.Fatalf("preparation returned before recovery: %v", err)
			case <-time.After(testwait.Deadline(time.Second)):
				t.Fatal("recovery wait not entered")
			}
			w.gate <- struct{}{}
			w.repairs = nil
			// A healthy stream is already open; this test exercises the state barrier.
			w.active.file = &errorWriterFile{}
			if fatal {
				w.fatal = errors.New("injected recovery failure")
			}
			w.notifyChange()
			w.release()
			err := awaitFlushEvent(t, done)
			if !errors.Is(err, cause) {
				t.Fatalf("lost scan error: %v", err)
			}
			if errors.Is(err, errWriterNeedsRestart) != fatal {
				t.Fatalf("recovery disposition: %v", err)
			}
		})
	}
}

func TestPreparationErrorClosedState(t *testing.T) {
	w := &StreamWriter{gate: make(chan struct{}, 1), changed: make(chan struct{}), closeRequested: make(chan struct{})}
	close(w.closeRequested)
	if err := w.preparationError(t.Context(), errWriterClosed); err == nil || err.Error() != errWriterClosed.Error() {
		t.Fatalf("closed error duplicated: %v", err)
	}
	w.fatal = errors.New("injected recovery failure")
	err := w.preparationError(t.Context(), errWriterClosed)
	if !errors.Is(err, errWriterNeedsRestart) || strings.Count(err.Error(), w.fatal.Error()) != 1 {
		t.Fatalf("fatal close disposition: %v", err)
	}
}

func TestPreparedAdmissionBatchStopsAtSegmentBudget(t *testing.T) {
	opts := writerTestOptions(t.TempDir())
	opts.Coverage.ContentScan = true
	var laterScans atomic.Int64
	opts.Detector = func(_ context.Context, text string) scanner.TextDLPResult {
		if strings.Contains(text, "later-batch-action") {
			laterScans.Add(1)
		}
		return scanner.TextDLPResult{Clean: true}
	}
	w := requireWriter(t, opts, localWriterStorage())
	before := w.active.appended
	policy := CapturePolicy(opts.PolicyHash)
	first := writerTestIntent("first")
	first.Policy = policy.ActionPolicy()
	detail, err := encodeWriterJSON(first)
	if err != nil {
		t.Fatal(err)
	}
	w.fileBytes = maxLineBytes + len(detail)
	err = w.WriteAdmissionBatch(t.Context(), []Action{first, writerTestIntent("other"), writerTestIntent("later-batch-action")}, policy)
	w.fileBytes = writerFileBytes
	if err == nil || !strings.Contains(err.Error(), "exceeds the segment limit") {
		t.Fatalf("batch error = %v", err)
	}
	if got := laterScans.Load(); got != 0 {
		t.Fatalf("later action scanned %d times after batch exceeded budget", got)
	}
	if w.active.appended != before {
		t.Fatal("oversized batch appended records")
	}
}

func TestPreparedActionBoundaryErrors(t *testing.T) {
	opts := writerTestOptions(t.TempDir())
	w := requireWriter(t, opts, localWriterStorage())
	action := writerTestIntent("oversized")
	action.Target = strings.Repeat("x", maxLineBytes)
	if _, err := w.prepareAction(t.Context(), action); !errors.Is(err, errWriterLineLimit) {
		t.Fatalf("oversized action: %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := w.preparationError(ctx, errWriterBatchLimit); !errors.Is(err, context.Canceled) || !errors.Is(err, errWriterBatchLimit) {
		t.Fatalf("cancelled preparation: %v", err)
	}
	if err := w.Close(t.Context(), nil); err != nil {
		t.Fatal(err)
	}
	if _, err := w.prepareAction(t.Context(), writerTestIntent("closed")); !errors.Is(err, errWriterClosed) {
		t.Fatalf("closed preparation: %v", err)
	}
}

func TestPreparedAdmissionBatchRetainsWireBudget(t *testing.T) {
	opts := writerTestOptions(t.TempDir())
	w := requireWriter(t, opts, localWriterStorage())
	policy := CapturePolicy(opts.PolicyHash)
	action := writerTestIntent("first")
	action.Policy = policy.ActionPolicy()
	detail, err := encodeWriterJSON(action)
	if err != nil {
		t.Fatal(err)
	}
	before := w.active.appended
	w.fileBytes = maxLineBytes + len(detail)
	err = w.WriteAdmissionBatch(t.Context(), []Action{action}, policy)
	w.fileBytes = writerFileBytes
	if !errors.Is(err, errWriterBatchLimit) {
		t.Fatalf("wire budget error = %v", err)
	}
	if w.active.appended != before {
		t.Fatal("wire-oversized batch appended records")
	}
}
