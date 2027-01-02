// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package recorder

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/evidencewitness"
	"github.com/luckyPipewrench/pipelock/internal/pqsig"
)

func TestRecorderWitnessFinalCheckpoint(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(t.TempDir(), "seed")
	pin, err := pqsig.GenerateKeyFile(path, evidencewitness.KeyPurpose)
	if err != nil {
		t.Fatal(err)
	}
	pins, err := pqsig.ParseKeys([]string{pin})
	if err != nil {
		t.Fatal(err)
	}
	public, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	r, err := New(Config{Enabled: true, Dir: dir, SignCheckpoints: true, WitnessKeyPath: path}, nil, key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Close() })
	if err := r.Record(Entry{SessionID: "example", Type: "audit"}); err != nil {
		t.Fatal(err)
	}
	session := r.SessionID()
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	// #nosec G304 -- automatic witness packet in the test temporary directory.
	data, err := os.ReadFile(filepath.Join(dir, evidencewitness.Filename(evidencewitness.Legacy, session)))
	if err != nil {
		t.Fatal(err)
	}
	head, err := evidencewitness.Verify(data, pins)
	if err != nil {
		t.Fatal(err)
	}
	var entries []Entry
	if err := WalkSessionHistory(dir, session, func(e Entry) error {
		entries = append(entries, e)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := VerifyChain(entries, public); err != nil {
		t.Fatal(err)
	}
	last := entries[len(entries)-1]
	if head.Sequence != last.Sequence || head.Record != "sha256:"+last.Hash || head.Signer != evidencewitness.Digest(public) {
		t.Fatalf("witness head %+v, final checkpoint %+v", head, last)
	}
}

// A restart must not replace a witness with one for a log that lost its end.
func TestRecorderWitnessSurvivesALostTail(t *testing.T) {
	t.Run("shortened", func(t *testing.T) { checkLostHistory(t, 2) })
	t.Run("all evidence removed", func(t *testing.T) { checkLostHistory(t, 0) })
}

func checkLostHistory(t *testing.T, keep int) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(t.TempDir(), "seed")
	if _, err := pqsig.GenerateKeyFile(path, evidencewitness.KeyPurpose); err != nil {
		t.Fatal(err)
	}
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const session = "example"
	run := func(entries int) (failures []error) {
		t.Helper()
		r, err := New(Config{Enabled: true, Dir: dir, SignCheckpoints: true, WitnessKeyPath: path, OnWitnessError: func(err error) { failures = append(failures, err) }}, nil, key)
		if err != nil {
			t.Fatal(err)
		}
		for range entries {
			if err := r.Record(Entry{SessionID: session, Type: "audit"}); err != nil {
				t.Fatal(err)
			}
		}
		if err := r.Close(); err != nil {
			t.Fatal(err)
		}
		return failures
	}
	if failures := run(5); len(failures) != 0 {
		t.Fatal(failures)
	}
	if failures := run(1); len(failures) != 0 {
		t.Fatalf("an ordinary restart was refused: %v", failures)
	}
	witness := filepath.Join(dir, evidencewitness.Filename(evidencewitness.Legacy, session))
	before, err := os.ReadFile(filepath.Clean(witness))
	if err != nil {
		t.Fatal(err)
	}
	shards, err := filepath.Glob(filepath.Join(dir, "evidence-"+session+"-*.jsonl"))
	if err != nil || len(shards) == 0 {
		t.Fatalf("shards %v, error %v", shards, err)
	}
	data, err := os.ReadFile(filepath.Clean(shards[0]))
	if err != nil {
		t.Fatal(err)
	}
	drop := shards[1:]
	if keep == 0 {
		drop = shards
	}
	for _, shard := range drop {
		if err := os.Remove(shard); err != nil {
			t.Fatal(err)
		}
	}
	if keep > 0 {
		lines := bytes.SplitAfter(data, []byte("\n"))
		if err := os.WriteFile(shards[0], bytes.Join(lines[:keep], nil), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	failures := run(20)
	after, err := os.ReadFile(filepath.Clean(witness))
	if err != nil {
		t.Fatal(err)
	}
	if len(failures) == 0 || !errors.Is(failures[0], evidencewitness.ErrHistoryLost) || !bytes.Equal(before, after) {
		t.Fatalf("lost history was witnessed again: failures %v, kept %t", failures, bytes.Equal(before, after))
	}
}

func TestRecorderWitnessUnset(t *testing.T) {
	dir := t.TempDir()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	r, err := New(Config{Enabled: true, Dir: dir, SignCheckpoints: true}, nil, key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Close() })
	const session = "example"
	if err := r.Record(Entry{SessionID: session, Type: "audit"}); err != nil {
		t.Fatal(err)
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, evidencewitness.Filename(evidencewitness.Legacy, session))); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unexpected witness without configuration: %v", err)
	}
}

func TestRecorderWitnessFailureDoesNotGateDurableWrites(t *testing.T) {
	dir := t.TempDir()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	failed := make(chan struct{}, 1)
	unblock := make(chan struct{})
	r, err := New(Config{
		Enabled: true, Dir: dir, SignCheckpoints: true, CheckpointInterval: 1,
		WitnessKeyPath: filepath.Join(dir, "missing.seed"),
		OnWitnessError: func(error) {
			select {
			case failed <- struct{}{}:
			default:
			}
			<-unblock
		},
	}, nil, key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { close(unblock); _ = r.Close() })
	deadline, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	select {
	case <-failed:
	case <-deadline.Done():
		t.Fatal("witness failure was not reported")
	}
	done := make(chan error, 1)
	go func() { done <- r.RecordDurable(Entry{SessionID: "example", Type: "audit"}) }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("witness failure affected receipt durability: %v", err)
		}
	case <-deadline.Done():
		t.Fatal("a blocked witness worker stalled durable recording")
	}
}
