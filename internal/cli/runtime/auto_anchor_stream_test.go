// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package runtime

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/testwait"

	anchorpkg "github.com/luckyPipewrench/pipelock/internal/anchor"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/receipt"
	"github.com/luckyPipewrench/pipelock/internal/recorder"
)

// Keep the old materialized extractor and BuildCheckpoint as the compatibility
// oracle. The production implementation must not call either of them.
func materializedAutoAnchorTestWalk(dir, sessionID string, bound recorder.SessionHistoryPrefix, consume func(receipt.Receipt) error) error {
	receipts, err := receipt.ExtractReceiptsFromSessionDir(dir, sessionID)
	if err != nil {
		return err
	}
	return walkAutoAnchorTestReceipts(receipts)(dir, sessionID, bound, consume)
}

func TestAutoAnchorStreamingCheckpointBytes(t *testing.T) {
	for _, size := range []int{1, 17, 205} {
		t.Run(fmt.Sprintf("size_%d", size), func(t *testing.T) {
			rig := newAutoAnchorTestRig(t)
			for range size {
				emitAutoAnchorReceipt(t, rig.emitter, "https://api.vendor.example/action")
			}
			assertStreamingCheckpointOracle(t, rig.monitor, rig.emitter.SignerKeyHex(), 1)
		})
	}
	t.Run("rotation", func(t *testing.T) {
		rec, emitter, _, cfg, m, logs, receipts := newRotatedAutoAnchorChain(t)
		monitor := newAutoAnchorMonitor(rec, m, func() *receipt.Emitter { return emitter }, func() *config.Config { return cfg }, logs)
		var boundary uint64
		for _, r := range receipts {
			if r.ActionRecord.KeyTransition != nil {
				break
			}
			boundary++
		}
		if boundary == uint64(len(receipts)) {
			t.Fatal("rotation boundary is missing")
		}
		for _, prefix := range []uint64{1, boundary, uint64(len(receipts))} {
			assertStreamingCheckpointOracle(t, monitor, emitter.SignerKeyHex(), prefix)
		}
	})
}

func assertStreamingCheckpointOracle(t *testing.T, monitor *autoAnchorMonitor, headKey string, prefixCount uint64) {
	t.Helper()
	receipts, err := receipt.ExtractReceiptsFromSessionDir(monitor.recorder.Dir(), monitor.sessionID)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := autoAnchorTrustedKeys(receipts, headKey)
	if err != nil {
		t.Fatal(err)
	}
	want, err := anchorpkg.BuildCheckpoint(monitor.sessionID, receipts, keys)
	if err != nil {
		t.Fatal(err)
	}
	wantPrefix, err := anchorpkg.BuildCheckpoint(monitor.sessionID, receipts[:prefixCount], keys)
	if err != nil {
		t.Fatal(err)
	}
	got, prefix, err := monitor.buildCheckpoint(monitor.emitter(), prefixCount)
	if err != nil {
		t.Fatal(err)
	}
	for _, pair := range [][2]anchorpkg.Checkpoint{{got, want}, {prefix, wantPrefix}} {
		gotBytes, err := json.Marshal(pair[0])
		if err != nil {
			t.Fatal(err)
		}
		wantBytes, err := json.Marshal(pair[1])
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(gotBytes, wantBytes) {
			t.Fatalf("checkpoint bytes differ:\ngot  %s\nwant %s", gotBytes, wantBytes)
		}
	}
}

func TestAutoAnchorStreamingTamperedMiddle(t *testing.T) {
	rig := newAutoAnchorTestRig(t)
	for range 17 {
		emitAutoAnchorReceipt(t, rig.emitter, "https://api.vendor.example/action")
	}
	receipts, err := receipt.ExtractReceiptsFromSessionDir(rig.recorder.Dir(), rig.monitor.sessionID)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := rig.monitor.buildCheckpoint(rig.emitter, 1); err != nil {
		t.Fatalf("positive control: %v", err)
	}
	receipts[len(receipts)/2].ActionRecord.Target = "https://api.vendor.example/changed"
	rig.monitor.walkFn = walkAutoAnchorTestReceipts(receipts)
	backend := &countingAnchorBackend{}
	rig.monitor.backendFn = func(config.FlightRecorderAnchor) (anchorpkg.Backend, error) { return backend, nil }
	rig.monitor.runPass()
	if backend.submits.Load() != 0 {
		t.Fatal("tampered middle reached anchor backend")
	}
	assertAutoAnchorStats(t, rig.metrics, 1, 0, 1, "signature")
	// Seed rebuild must reject a corrupt suffix even when the prefix matches.
	if _, _, err := rig.monitor.buildCheckpoint(rig.emitter, 1); err == nil || !strings.Contains(err.Error(), "signature") {
		t.Fatalf("seed walk accepted corrupt suffix: %v", err)
	}
}

func TestAutoAnchorStreamingMemoryBound(t *testing.T) {
	// Heap accounting is process-wide, so work left by earlier tests moves the
	// numbers. Measure in a fresh process that runs only this test.
	const helperEnv = "PIPELOCK_TEST_AUTO_ANCHOR_MEMORY"
	if os.Getenv(helperEnv) != "1" {
		ctx, cancel := context.WithTimeout(t.Context(), testwait.Deadline(2*time.Minute))
		defer cancel()
		child := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestAutoAnchorStreamingMemoryBound$", "-test.v") // #nosec G204 G702 -- test re-execs its own binary with fixed arguments
		child.Env = append(os.Environ(), helperEnv+"=1")
		output, err := child.CombinedOutput()
		if err != nil {
			t.Fatalf("memory measurement: %v\n%s", err, output)
		}
		if !bytes.Contains(output, []byte("materialized_peak=")) {
			t.Fatalf("child process did not measure anything:\n%s", output)
		}
		return
	}
	// Measure live
	// heap after GC at fixed intervals, not TotalAlloc (streaming still allocates
	// transient parsing/signature buffers per receipt). Larger receipt payloads
	// keep the retained chain above 4 MiB without thousands of signatures. The
	// old extractor is a positive control for both the measurement and fixture.
	const size = 512
	const liveHeapLimit = uint64(4 << 20)
	rig := newAutoAnchorTestRig(t)
	// A bare identifier keeps its length in the signed receipt; a URL target would
	// be reduced to its destination and could not grow the chain.
	target := "opaque-" + strings.Repeat("x", 16<<10)
	for range size {
		emitAutoAnchorReceipt(t, rig.emitter, target)
	}
	productionWalk := rig.monitor.walkFn
	measure := func(walk func(string, string, recorder.SessionHistoryPrefix, func(receipt.Receipt) error) error, prefix uint64) (overBefore, overAfter uint64) {
		// The first GC moves pooled buffers into the sync.Pool victim cache.
		// Drop them before the baseline so their later release cannot offset
		// the live bytes retained by the walk.
		runtime.GC()
		runtime.GC()
		var base runtime.MemStats
		runtime.ReadMemStats(&base)
		var top uint64
		count := 0
		rig.monitor.walkFn = func(dir, sessionID string, bound recorder.SessionHistoryPrefix, consume func(receipt.Receipt) error) error {
			return walk(dir, sessionID, bound, func(r receipt.Receipt) error {
				count++
				if count%512 == 0 || count == size+1 {
					runtime.GC()
					var sample runtime.MemStats
					runtime.ReadMemStats(&sample)
					top = max(top, sample.HeapAlloc)
				}
				return consume(r)
			})
		}
		checkpoint, _, err := rig.monitor.buildCheckpoint(rig.emitter, prefix)
		if err != nil {
			t.Fatal(err)
		}
		if count != size+1 || checkpoint.ReceiptCount != size+1 {
			t.Fatalf("walked %d receipts, checkpoint count %d", count, checkpoint.ReceiptCount)
		}
		runtime.GC()
		var after runtime.MemStats
		runtime.ReadMemStats(&after)
		over := func(baseline uint64) uint64 { return max(top, baseline) - baseline }
		return over(base.HeapAlloc), over(after.HeapAlloc)
	}
	// Work left by earlier tests can free its memory during a walk and hide
	// growth against the baseline. Compare the sample with the heap after the
	// walk as well, for the control and for both streaming walks. The sample
	// is taken while the walk still holds its receipts, and the later read is
	// after that walk has returned. Using the later read only on the control
	// lets a streaming walk that holds the chain until it returns report a
	// peak of 0 while the control still passes.
	oldPeak, oldRetained := measure(materializedAutoAnchorTestWalk, 0)
	oldPeak = max(oldPeak, oldRetained)
	newPeak, newRetained := measure(productionWalk, 0)
	newPeak = max(newPeak, newRetained)
	seedPeak, seedRetained := measure(productionWalk, size/2)
	seedPeak = max(seedPeak, seedRetained)
	t.Logf("receipts=%d materialized_peak=%d streaming_peak=%d seed_peak=%d limit=%d bytes", size+1, oldPeak, newPeak, seedPeak, liveHeapLimit)
	if oldPeak <= liveHeapLimit {
		t.Fatal("measurement failed to detect materialized chain")
	}
	if newPeak > liveHeapLimit || seedPeak > liveHeapLimit {
		t.Fatalf("streaming live heap exceeds %d bytes: anchor=%d seed=%d", liveHeapLimit, newPeak, seedPeak)
	}
}
