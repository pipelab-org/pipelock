// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package v3

import (
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/evidencewitness"
	"github.com/luckyPipewrench/pipelock/internal/pqsig"
)

func TestStreamWriterRetriesRecoveryAfterWriteErrorWitnessesAllStreams(t *testing.T) {
	dir := t.TempDir()
	seed := filepath.Join(t.TempDir(), "witness.seed")
	if _, err := pqsig.GenerateKeyFile(seed, evidencewitness.KeyPurpose); err != nil {
		t.Fatal(err)
	}
	witnessKey, err := pqsig.LoadKeyFile(seed, evidencewitness.KeyPurpose)
	if err != nil {
		t.Fatal(err)
	}
	opts := writerTestOptions(dir)
	opts.Heartbeat = 0
	opts.WitnessKeyPath = seed
	w, err := OpenStreamWriter(t.Context(), opts)
	if err != nil {
		t.Fatal(err)
	}
	hold := writerTestHold("pending")
	policy := CapturePolicy(Digest([]byte("request config")))
	writeErr := w.WriteAction(t.Context(), hold, policy)
	if err := errors.Join(writeErr, abandonWriterReplay(w)); err != nil {
		t.Fatal(err)
	}

	// Re-flush the predecessor, publish the startup stream, then fail the
	// recovery append before it writes any bytes.
	const faultAt = 7
	fault := writerReplayFault{step: writerReplayStep{FaultAt: faultAt}}
	recovered, err := openStreamWriter(t.Context(), opts, fault.storage(opts.Dir))
	if err != nil {
		t.Fatal(err)
	}
	if err := recovered.Close(t.Context(), nil); err != nil {
		t.Fatal(err)
	}

	result := verifyWritten(t, opts.Dir, opts.SigningKey.Public().(ed25519.PublicKey))
	streams := result.Histories[0].Streams
	if len(streams) != 3 {
		t.Fatalf("expected three streams, got %+v", streams)
	}
	for _, stream := range streams {
		sidecar := filepath.Join(opts.Dir, evidencewitness.Filename(evidencewitness.V3, stream.Stream))
		// #nosec G304 -- witness sidecar in test temp dir.
		data, err := os.ReadFile(sidecar)
		if err != nil {
			t.Fatalf("missing witness sidecar for stream %s (end=%s): %v", stream.Stream, stream.End, err)
		}
		if _, err := evidencewitness.Verify(data, []*pqsig.PublicKey{witnessKey.PublicKey()}); err != nil {
			t.Fatalf("invalid witness sidecar for stream %s: %v", stream.Stream, err)
		}
	}
}

func TestStreamWriterRecoveryWitnessesConfirmedSequenceBeforeClose(t *testing.T) {
	dir := t.TempDir()
	seed := filepath.Join(t.TempDir(), "witness.seed")
	if _, err := pqsig.GenerateKeyFile(seed, evidencewitness.KeyPurpose); err != nil {
		t.Fatal(err)
	}
	witnessKey, err := pqsig.LoadKeyFile(seed, evidencewitness.KeyPurpose)
	if err != nil {
		t.Fatal(err)
	}
	opts := writerTestOptions(dir)
	opts.Heartbeat = 0
	opts.WitnessKeyPath = seed
	w, err := OpenStreamWriter(t.Context(), opts)
	if err != nil {
		t.Fatal(err)
	}
	hold := writerTestHold("pending")
	policy := CapturePolicy(Digest([]byte("request config")))
	if err := errors.Join(w.WriteAction(t.Context(), hold, policy), abandonWriterReplay(w)); err != nil {
		t.Fatal(err)
	}

	recovered, err := openStreamWriter(t.Context(), opts, localWriterStorage())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = abandonWriterReplay(recovered) })
	// Drain the witness worker without calling recovered.Close so we observe
	// what startup recovery itself witnessed.
	recovered.witness.Close()

	sidecar := filepath.Join(opts.Dir, evidencewitness.Filename(evidencewitness.V3, recovered.active.id))
	// #nosec G304 -- witness sidecar in test temp dir.
	data, err := os.ReadFile(sidecar)
	if err != nil {
		t.Fatalf("missing witness sidecar for recovered stream %s: %v", recovered.active.id, err)
	}
	head, err := evidencewitness.Verify(data, []*pqsig.PublicKey{witnessKey.PublicKey()})
	if err != nil {
		t.Fatalf("invalid witness sidecar: %v", err)
	}
	if head.Sequence < 1 {
		t.Fatalf("startup recovery witnessed seq %d, want >= 1 covering replayed resolution", head.Sequence)
	}
}

type faultWitnessStreamFile struct {
	*os.File
	fail *atomic.Bool
}

func (f *faultWitnessStreamFile) Write(p []byte) (int, error) {
	if f.fail.Swap(false) {
		return 0, errWriterReplay
	}
	return f.File.Write(p)
}

func TestStreamWriterFailGenerationWitnessesConfirmedTip(t *testing.T) {
	dir := t.TempDir()
	seed := filepath.Join(t.TempDir(), "witness.seed")
	if _, err := pqsig.GenerateKeyFile(seed, evidencewitness.KeyPurpose); err != nil {
		t.Fatal(err)
	}
	witnessKey, err := pqsig.LoadKeyFile(seed, evidencewitness.KeyPurpose)
	if err != nil {
		t.Fatal(err)
	}
	opts := writerTestOptions(dir)
	opts.Heartbeat = 0
	opts.WitnessKeyPath = seed

	var failWrite atomic.Bool
	opts.CreateTempFile = func(dir, pattern string) (StreamFile, error) {
		f, err := os.CreateTemp(dir, pattern)
		if err != nil {
			return nil, err
		}
		return &faultWitnessStreamFile{File: f, fail: &failWrite}, nil
	}
	w, err := OpenStreamWriter(t.Context(), opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = abandonWriterReplay(w) })

	// Confirm a record within the 1-minute sampling window after opening.
	policy := CapturePolicy(Digest([]byte("request config")))
	if err := w.WriteAction(t.Context(), writerTestHold("first"), policy); err != nil {
		t.Fatal(err)
	}
	retiredID := w.active.id

	// Inject a write error to trigger failGeneration -> retire(endedWriteError).
	failWrite.Store(true)
	if err := w.WriteAction(t.Context(), writerTestHold("second"), policy); err == nil {
		t.Fatal("expected write error on faulted append")
	}
	failWrite.Store(false)
	if err := w.Close(t.Context(), nil); err != nil {
		t.Fatal(err)
	}

	sidecar := filepath.Join(opts.Dir, evidencewitness.Filename(evidencewitness.V3, retiredID))
	// #nosec G304 -- witness sidecar in test temp dir.
	data, err := os.ReadFile(sidecar)
	if err != nil {
		t.Fatalf("missing witness sidecar for retired stream %s: %v", retiredID, err)
	}
	head, err := evidencewitness.Verify(data, []*pqsig.PublicKey{witnessKey.PublicKey()})
	if err != nil {
		t.Fatalf("invalid witness sidecar for retired stream %s: %v", retiredID, err)
	}
	if head.Sequence < 1 {
		t.Fatalf("retired stream %s witnessed seq %d, want >= 1 covering confirmed record before write error", retiredID, head.Sequence)
	}
}
