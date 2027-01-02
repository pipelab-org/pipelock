// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package v3

import (
	"crypto/ed25519"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/evidencewitness"
	"github.com/luckyPipewrench/pipelock/internal/pqsig"
	"github.com/luckyPipewrench/pipelock/internal/testwait"
)

func TestWriterWitnessClosedStreams(t *testing.T) {
	opts := writerTestOptions(t.TempDir())
	opts.WitnessKeyPath = filepath.Join(t.TempDir(), "seed")
	public, err := pqsig.GenerateKeyFile(opts.WitnessKeyPath, evidencewitness.KeyPurpose)
	if err != nil {
		t.Fatal(err)
	}
	pins, err := pqsig.ParseKeys([]string{public})
	if err != nil {
		t.Fatal(err)
	}
	w := requireWriter(t, opts, localWriterStorage())
	if err := w.WriteHeartbeat(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := w.Rollover(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(t.Context(), nil); err != nil {
		t.Fatal(err)
	}
	result := verifyWritten(t, opts.Dir, opts.SigningKey.Public().(ed25519.PublicKey))
	if len(result.Histories[0].Streams) != 2 {
		t.Fatalf("expected two streams: %+v", result)
	}
	for _, stream := range result.Histories[0].Streams {
		raw, err := os.ReadFile(filepath.Join(opts.Dir, evidencewitness.Filename(evidencewitness.V3, stream.Stream)))
		if err != nil {
			t.Fatal(err)
		}
		head, err := evidencewitness.Verify(raw, pins)
		if err != nil {
			t.Fatal(err)
		}
		if seq := stream.Tip.Seq; seq < 0 || head.Record != stream.Tip.Record || head.Sequence != uint64(seq) || head.State != evidencewitness.Closed {
			t.Fatalf("witness %+v, stream %+v", head, stream)
		}
	}
}

func TestWriterWitnessRecoveredUnsealedStream(t *testing.T) {
	const crashEnvironment = "PIPELOCK_TEST_WITNESS_CRASH_DIR"
	if dir := os.Getenv(crashEnvironment); dir != "" {
		opts := writerTestOptions(filepath.Join(dir, "evidence"))
		opts.WitnessKeyPath = filepath.Join(dir, "seed")
		w := requireWriter(t, opts, localWriterStorage())
		if err := w.WriteHeartbeat(t.Context()); err != nil {
			t.Fatal(err)
		}
		os.Exit(17)
	}
	root := t.TempDir()
	opts := writerTestOptions(filepath.Join(root, "evidence"))
	opts.WitnessKeyPath = filepath.Join(root, "seed")
	public, err := pqsig.GenerateKeyFile(opts.WitnessKeyPath, evidencewitness.KeyPurpose)
	if err != nil {
		t.Fatal(err)
	}
	pins, err := pqsig.ParseKeys([]string{public})
	if err != nil {
		t.Fatal(err)
	}
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	// #nosec G204 G702 -- only the current test executable and a fixed argument.
	cmd := exec.CommandContext(t.Context(), binary, "-test.run=^TestWriterWitnessRecoveredUnsealedStream$")
	cmd.Env = append(os.Environ(), crashEnvironment+"="+root)
	output, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 17 {
		t.Fatalf("writer subprocess did not reach the simulated crash: %v, %s", err, output)
	}
	baseline := verifyWritten(t, opts.Dir, opts.SigningKey.Public().(ed25519.PublicKey))
	stream := baseline.Histories[0].Streams[0].Stream
	next := requireWriter(t, opts, localWriterStorage())
	if err := next.Close(t.Context(), nil); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(opts.Dir, evidencewitness.Filename(evidencewitness.V3, stream))
	// #nosec G304 -- automatic witness packet in the test temporary directory.
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	head, err := evidencewitness.Verify(data, pins)
	if err != nil || head.State != evidencewitness.Unsealed || head.Sequence != 1 {
		t.Fatalf("recovered head: %+v, %v", head, err)
	}
	result, checked, err := VerifyWitnessHeads(t.Context(), []string{opts.Dir}, Options{
		Directory: true, Keys: []ed25519.PublicKey{opts.SigningKey.Public().(ed25519.PublicKey)},
	}, map[string]evidencewitness.Head{stream: head})
	if why, ok := checked[stream]; err != nil || !ok || why != "" {
		t.Fatalf("recover witness verifier: %+v, %v, %v", result, checked, err)
	}
}

func TestWriterWitnessRolloverSubmitsOpeningPrefix(t *testing.T) {
	opts := writerTestOptions(t.TempDir())
	opts.WitnessKeyPath = filepath.Join(t.TempDir(), "seed")
	public, err := pqsig.GenerateKeyFile(opts.WitnessKeyPath, evidencewitness.KeyPurpose)
	if err != nil {
		t.Fatal(err)
	}
	pins, err := pqsig.ParseKeys([]string{public})
	if err != nil {
		t.Fatal(err)
	}
	w := requireWriter(t, opts, localWriterStorage())
	t.Cleanup(func() { _ = w.Close(t.Context(), nil) })

	if err := w.Rollover(t.Context()); err != nil {
		t.Fatal(err)
	}
	successor := w.active.id
	if successor == "" {
		t.Fatal("expected active successor stream after rollover")
	}

	// Verify the successor stream's opening prefix witness is written before
	// any heartbeat, additional record, or writer close.
	path := filepath.Join(opts.Dir, evidencewitness.Filename(evidencewitness.V3, successor))
	deadline := time.After(testwait.Deadline(5 * time.Second))
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	var raw []byte
	for {
		// #nosec G304 -- automatic witness packet in the test temporary directory.
		raw, err = os.ReadFile(path)
		if err == nil {
			break
		}
		select {
		case <-deadline:
			t.Fatalf("successor stream %s opening prefix witness not written before close: %v", successor, err)
		case <-ticker.C:
		}
	}
	head, err := evidencewitness.Verify(raw, pins)
	if err != nil {
		t.Fatalf("verify successor opening prefix witness: %v", err)
	}
	if head.Sequence != 0 || head.State != evidencewitness.Prefix {
		t.Fatalf("successor opening witness = %+v, want sequence 0 prefix", head)
	}
}
