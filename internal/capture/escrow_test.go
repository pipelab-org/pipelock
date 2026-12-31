// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package capture

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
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
