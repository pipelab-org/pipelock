// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package ael

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/recorder"
	"github.com/luckyPipewrench/pipelock/internal/verification"
)

func TestVerifyRunRejectsSameSizeRewriteWithRestoredMtime(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	rec, err := recorder.New(recorder.Config{Enabled: true, Dir: dir, CheckpointInterval: 1000}, nil, priv)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rec.Close() }()
	const run = "0123456789abcdef0123456789abcdef"
	emitter := NewEmitter(rec, priv, run, 30)
	if emitter == nil || emitter.EmitOpen() != nil || emitter.EmitClose() != nil {
		t.Fatal("emit")
	}
	path := filepath.Join(emitter.Dir(), "recorders", "pipelock.jsonl")
	signer := hex.EncodeToString(pub)
	head, err := verifyRunWithOptions(dir, run, signer, true, verification.Options{}, func(f *os.File) (os.FileInfo, error) {
		info, err := os.Lstat(path)
		if err != nil {
			return nil, err
		}
		raw, err := os.ReadFile(filepath.Clean(path))
		if err != nil {
			return nil, err
		}
		raw[len(raw)/2] ^= 0x01
		if err := os.WriteFile(path, raw, info.Mode().Perm()); err != nil {
			return nil, err
		}
		if err := os.Chtimes(path, info.ModTime(), info.ModTime()); err != nil {
			return nil, err
		}
		return f.Stat()
	})
	if err == nil || !strings.Contains(err.Error(), "changed during verification") {
		t.Fatalf("VerifyRun accepted a same-size rewrite whose mtime was restored before the restat: head=%+v err=%v", head, err)
	}
}
