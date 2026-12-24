// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package ael

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/recorder"
	"github.com/luckyPipewrench/pipelock/internal/verification"
)

// The manifest is checked before the stream is read. A change made during that
// read must not pass, even though the stream itself is untouched.
func TestVerifyRunRechecksManifestAfterStream(t *testing.T) {
	dir, run, signer := closedRunForReread(t)
	manifestPath := filepath.Join(dir, "ael", run, "manifest.json")
	_, err := verifyRunWithOptions(dir, run, signer, true, verification.Options{}, func(f *os.File) (os.FileInfo, error) {
		if err := os.WriteFile(manifestPath, []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
		return f.Stat()
	})
	if err == nil {
		t.Fatal("accepted a manifest replaced during verification")
	}
}

// A file that changes while it is read reaches no verdict, so callers have to
// be able to tell it from damage.
func TestVerifyRunReportsChangedStreamAsUnavailable(t *testing.T) {
	dir, run, signer := closedRunForReread(t)
	stream := filepath.Join(dir, "ael", run, "recorders", "pipelock.jsonl")
	_, err := verifyRunWithOptions(dir, run, signer, true, verification.Options{}, func(f *os.File) (os.FileInfo, error) {
		w, openErr := os.OpenFile(filepath.Clean(stream), os.O_WRONLY|os.O_APPEND, 0)
		if openErr != nil {
			t.Fatal(openErr)
		}
		if _, writeErr := w.Write([]byte("x")); errors.Join(writeErr, w.Close()) != nil {
			t.Fatal(writeErr)
		}
		return f.Stat()
	})
	if !errors.Is(err, recorder.ErrEvidenceChanged) || !recorder.IsEvidenceUnavailable(err) {
		t.Fatalf("changed stream: %v", err)
	}
}

func closedRunForReread(t *testing.T) (dir, run, signer string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	dir, run = t.TempDir(), "0123456789abcdef0123456789abcdef"
	rec, err := recorder.New(recorder.Config{Enabled: true, Dir: dir, CheckpointInterval: 1000}, nil, priv)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rec.Close() })
	emitter := NewEmitter(rec, priv, run, 30)
	if emitter == nil || emitter.EmitOpen() != nil || emitter.EmitClose() != nil {
		t.Fatal("emit a closed run")
	}
	return dir, run, hex.EncodeToString(pub)
}

func TestValidRunID(t *testing.T) {
	for run, want := range map[string]bool{
		"0123456789abcdef0123456789abcdef":  true,
		"0123456789ABCDEF0123456789abcdef":  false,
		"0123456789abcdef0123456789abcde":   false,
		"0123456789abcdef0123456789abcdef0": false,
		"../../../../../../../../../../etc": false,
		"":                                  false,
	} {
		if ValidRunID(run) != want {
			t.Errorf("ValidRunID(%q) = %v", run, !want)
		}
	}
}
