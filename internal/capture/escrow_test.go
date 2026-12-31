// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package capture

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/nacl/box"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/escrow"
	"github.com/luckyPipewrench/pipelock/internal/recorder"
)

func TestHybridEscrowReplayMixedAndSwap(t *testing.T) {
	dir := t.TempDir()
	public, private, err := escrow.Generate()
	if err != nil {
		t.Fatal(err)
	}
	legacyPub, legacyPriv, err := box.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const oldSession = "legacy-session"
	const hybridSession = "hybrid-session"
	for _, tc := range []struct {
		session, pub string
		count        int
	}{
		{oldSession, hex.EncodeToString(legacyPub[:]), 1},
		{hybridSession, public, 2},
	} {
		w, err := NewWriter(WriterConfig{
			RecorderConfig:  recorder.Config{Enabled: true, Dir: dir},
			EscrowPublicKey: tc.pub,
		})
		if err != nil {
			t.Fatal(err)
		}
		for range tc.count {
			w.ObserveDLPVerdict(context.Background(), &DLPVerdictRecord{
				SessionID: tc.session, ScannerInput: "identical sample", EffectiveAction: config.ActionAllow,
				Subsurface: testSubsurface, Transport: testSubsurface, TransformKind: TransformRaw, Outcome: OutcomeClean,
			})
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
	}

	// The loader must use stored metadata even when the session folder is renamed.
	moved := filepath.Join(dir, "archived-session")
	if err := os.Rename(filepath.Join(dir, hybridSession), moved); err != nil {
		t.Fatal(err)
	}
	keys, err := escrow.ParseKeys(private, hex.EncodeToString(legacyPriv[:]))
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Defaults()
	cfg.Internal = nil
	cfg.DLP.ScanEnv = false
	records, _, _, _, err := LoadAndReplayWithOptions(cfg, dir, ReplayOptions{EscrowKeys: keys})
	if err != nil || len(records) != 3 {
		t.Fatalf("mixed replay: %d records, %v", len(records), err)
	}
	for _, record := range records {
		if !record.Result.SidecarDecrypted {
			t.Fatal("replay skipped sidecar")
		}
	}
	sidecars, err := filepath.Glob(filepath.Join(moved, "*.payload.enc"))
	if err != nil || len(sidecars) != 2 {
		t.Fatalf("sidecars = %v, %v", sidecars, err)
	}
	ciphertext, err := os.ReadFile(sidecars[0])
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sidecars[1], ciphertext, 0o600); err != nil {
		t.Fatal(err)
	}
	_, _, _, _, err = LoadAndReplayWithOptions(cfg, dir, ReplayOptions{EscrowKeys: keys})
	if !errors.Is(err, escrow.ErrAuthentication) {
		t.Fatalf("swapped sidecar replay = %v, want authentication failure", err)
	}
}

func TestHybridSidecarFailureKeepsTheSummaryAndIsReported(t *testing.T) {
	var logged bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logged, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })

	dir := t.TempDir()
	public, private, err := escrow.Generate()
	if err != nil {
		t.Fatal(err)
	}
	w, err := NewWriter(WriterConfig{RecorderConfig: recorder.Config{Enabled: true, Dir: dir}, EscrowPublicKey: public})
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	w.writeSidecar = func(path string, data []byte, mode os.FileMode) error {
		if calls++; calls == 1 {
			return errors.New("disk refused")
		}
		return writeNewSidecar(path, data, mode)
	}
	const session, sample = "hybrid-session", "unusual sample text"
	for range 2 {
		w.ObserveDLPVerdict(context.Background(), &DLPVerdictRecord{
			SessionID: session, ScannerInput: sample, EffectiveAction: config.ActionAllow,
			Subsurface: testSubsurface, Transport: testSubsurface, TransformKind: TransformRaw, Outcome: OutcomeClean,
		})
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if got := logged.String(); strings.Count(got, "wasn't saved") != 1 || !strings.Contains(got, "disk refused") || strings.Contains(got, sample) {
		t.Fatalf("log = %q", got)
	}

	keys, err := escrow.ParseKeys(private)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Defaults()
	cfg.Internal = nil
	cfg.DLP.ScanEnv = false
	records, _, _, _, err := LoadAndReplayWithOptions(cfg, dir, ReplayOptions{EscrowKeys: keys})
	if err != nil || len(records) != 2 {
		t.Fatalf("replay: %d records, %v", len(records), err)
	}
	if first := records[0]; first.Summary.PayloadComplete || first.Summary.PayloadRef != "" || first.Result.SidecarDecrypted {
		t.Fatalf("the failed payload was recorded as saved: %+v", first.Summary)
	}
	if second := records[1]; !second.Summary.PayloadComplete || !second.Result.SidecarDecrypted {
		t.Fatalf("the next payload wasn't saved: %+v", second.Summary)
	}
	files, err := os.ReadDir(filepath.Join(dir, session))
	if err != nil {
		t.Fatal(err)
	}
	sidecars := 0
	for _, file := range files {
		if strings.HasSuffix(file.Name(), ".payload.enc") {
			sidecars++
		} else if !strings.HasSuffix(file.Name(), ".jsonl") && !strings.HasSuffix(file.Name(), ".lock") && !file.IsDir() {
			t.Fatalf("left %s behind", file.Name())
		}
	}
	if sidecars != 1 {
		t.Fatalf("%d sidecars, want 1", sidecars)
	}
}

func TestWriteNewSidecarNeverReplacesAFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "payload.enc")
	if err := writeNewSidecar(path, []byte("first"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := writeNewSidecar(path, []byte("second"), 0o600); !errors.Is(err, os.ErrExist) {
		t.Fatalf("error = %v, want %v", err, os.ErrExist)
	}
	if data, err := os.ReadFile(filepath.Clean(path)); err != nil || string(data) != "first" {
		t.Fatalf("file = %q, %v", data, err)
	}
}
