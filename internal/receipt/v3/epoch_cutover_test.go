// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package v3

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	legacy "github.com/luckyPipewrench/pipelock/internal/receipt"
	"github.com/luckyPipewrench/pipelock/internal/recorder"
)

func emitSignedLegacyRunForV3(t *testing.T, dir string, priv ed25519.PrivateKey) string {
	t.Helper()
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	rec, err := recorder.New(recorder.Config{Enabled: true, Dir: dir, SignCheckpoints: true}, nil, priv)
	if err != nil {
		t.Fatalf("recorder.New(%s): %v", dir, err)
	}
	sess, err := recorder.AcquireRunSession(rec, recorder.DefaultSessionBase)
	if err != nil {
		_ = rec.Close()
		t.Fatalf("AcquireRunSession(%s): %v", dir, err)
	}
	em := legacy.NewEmitter(legacy.EmitterConfig{
		Recorder:   rec,
		PrivKey:    priv,
		ConfigHash: strings.Repeat("a", 64),
		Principal:  "local",
		Actor:      "pipelock",
		Session:    sess,
	})
	if err := em.InitError(); err != nil {
		_ = rec.Close()
		t.Fatalf("InitError(%s): %v", dir, err)
	}
	if err := em.EmitSessionOpen(); err != nil {
		_ = rec.Close()
		t.Fatalf("EmitSessionOpen(%s): %v", dir, err)
	}
	if err := em.EmitSessionClose("shutdown"); err != nil {
		_ = rec.Close()
		t.Fatalf("EmitSessionClose(%s): %v", dir, err)
	}
	if err := rec.Close(); err != nil {
		t.Fatalf("rec.Close(%s): %v", dir, err)
	}
	return sess
}

func TestStreamWriterCutoverAcrossManagedEpochs(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	ep1 := filepath.Join(root, recorder.EpochsDirName, "000001")

	_ = emitSignedLegacyRunForV3(t, root, priv)
	_ = emitSignedLegacyRunForV3(t, ep1, priv)

	opts := writerTestOptions(root)
	opts.SigningKey = priv
	w, err := OpenStreamWriter(context.Background(), opts)
	if err != nil {
		t.Fatalf("OpenStreamWriter across managed epochs: %v", err)
	}
	if err := w.Close(context.Background(), nil); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if w.open.LegacyCutover == nil || w.open.LegacyCutover.Chains != 2 {
		t.Fatalf("LegacyCutover = %+v, want 2 chains", w.open.LegacyCutover)
	}
	// Legacy restart must now fail closed in O(1) via epochs/.v3-switched.
	if _, err := recorder.ResolveActiveEpochDir(root, 4); !errors.Is(err, recorder.ErrLegacyEvidenceFormat) {
		t.Fatalf("ResolveActiveEpochDir after v3 cutover = %v, want ErrLegacyEvidenceFormat", err)
	}
	// Whole-directory v3 verification must accept the post-cutover multi-epoch tree.
	res, err := VerifyPaths(context.Background(), []string{root}, Options{Directory: true, Keys: []ed25519.PublicKey{pub}})
	if err != nil {
		t.Fatalf("v3.VerifyPaths: %v", err)
	}
	if res.ExitCode != 0 {
		t.Fatalf("v3.VerifyPaths verdict=%s exit=%d findings=%+v", res.Verdict, res.ExitCode, res.Findings)
	}
}

func TestStreamWriterRefusesCutoverOnEpochAnomalies(t *testing.T) {
	t.Run("tampered historical epoch shard refuses without creating v3 marker", func(t *testing.T) {
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		root := t.TempDir()
		ep1 := filepath.Join(root, recorder.EpochsDirName, "000001")
		_ = emitSignedLegacyRunForV3(t, root, priv)
		sessEp1 := emitSignedLegacyRunForV3(t, ep1, priv)

		shardPath := filepath.Join(ep1, "evidence-"+sessEp1+"-0.jsonl")
		raw, err := os.ReadFile(filepath.Clean(shardPath))
		if err != nil {
			t.Fatal(err)
		}
		tampered := strings.Replace(string(raw), `"shutdown"`, `"tampered"`, 1)
		if err := os.WriteFile(shardPath, []byte(tampered), 0o600); err != nil {
			t.Fatal(err)
		}

		opts := writerTestOptions(root)
		opts.SigningKey = priv
		if _, err := OpenStreamWriter(context.Background(), opts); err == nil || !strings.Contains(err.Error(), "LEGACY_INVALID") {
			t.Fatalf("OpenStreamWriter on tampered epoch = %v, want LEGACY_INVALID", err)
		}
		if _, err := os.Lstat(filepath.Join(root, recorder.EpochsDirName, ".v3-switched")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("v3 marker must not exist after refused cutover: %v", err)
		}
	})

	t.Run("duplicate session across root and epoch rejected during discovery", func(t *testing.T) {
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		root := t.TempDir()
		ep1 := filepath.Join(root, recorder.EpochsDirName, "000001")
		sessRoot := emitSignedLegacyRunForV3(t, root, priv)
		if err := os.MkdirAll(ep1, 0o750); err != nil {
			t.Fatal(err)
		}
		src := filepath.Join(root, "evidence-"+sessRoot+"-0.jsonl")
		data, err := os.ReadFile(filepath.Clean(src))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(ep1, filepath.Base(src)), data, 0o600); err != nil {
			t.Fatal(err)
		}

		if _, _, _, _, err := discover([]string{root}, Options{Directory: true}, ""); err == nil || !strings.Contains(err.Error(), "duplicate session") {
			t.Fatalf("discover duplicate session err = %v, want duplicate session error", err)
		}
	})

	t.Run("non-regular legacy candidate in epoch rejected during discovery", func(t *testing.T) {
		root := t.TempDir()
		ep1 := filepath.Join(root, recorder.EpochsDirName, "000001")
		if err := os.MkdirAll(filepath.Join(ep1, "evidence-proxy-0.jsonl"), 0o750); err != nil {
			t.Fatal(err)
		}
		if _, _, _, _, err := discover([]string{root}, Options{Directory: true}, ""); err == nil || !strings.Contains(err.Error(), "not a regular file") {
			t.Fatalf("discover non-regular epoch entry err = %v, want not a regular file error", err)
		}
	})
}
