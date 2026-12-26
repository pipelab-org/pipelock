// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package runtime

import (
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/evidencename"
	"github.com/luckyPipewrench/pipelock/internal/recorder"
	"github.com/luckyPipewrench/pipelock/internal/signing"
)

func TestOpenRuntimeRecorderEpochsAndV3Parity(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(t.TempDir(), "signing.key")
	if err := signing.SavePrivateKey(priv, keyPath); err != nil {
		t.Fatal(err)
	}

	makeCfg := func(dir, format string) (*config.Config, recorder.Config) {
		cfg := config.Defaults()
		cfg.FlightRecorder.Enabled = true
		cfg.FlightRecorder.Dir = dir
		cfg.FlightRecorder.ReceiptFormat = format
		cfg.FlightRecorder.SigningKeyPath = keyPath
		recCfg := recorder.Config{
			Enabled:         true,
			Dir:             dir,
			SignCheckpoints: true,
		}
		return cfg, recCfg
	}

	t.Run("v3-switched dir with legacy format refuses", func(t *testing.T) {
		dir := t.TempDir()
		v3File := filepath.Join(dir, "11111111111111111111111111111111-0000000000000000.receipt-v3.jsonl")
		if err := os.WriteFile(v3File, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		cfg, recCfg := makeCfg(dir, config.ReceiptFormatLegacy)
		if rec, _, err := openRuntimeRecorder(cfg, recCfg, nil, priv); err == nil || !strings.Contains(err.Error(), "requires a new evidence directory") {
			if rec != nil {
				_ = rec.Close()
			}
			t.Fatalf("got err=%v, want legacy-after-v3 refusal", err)
		}
	})

	t.Run("v3-switched dir with empty format auto-selects v3 operational dir", func(t *testing.T) {
		dir := t.TempDir()
		v3File := filepath.Join(dir, "11111111111111111111111111111111-0000000000000000.receipt-v3.jsonl")
		if err := os.WriteFile(v3File, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		cfg, recCfg := makeCfg(dir, "")
		rec, useV3, err := openRuntimeRecorder(cfg, recCfg, nil, priv)
		if err != nil {
			t.Fatalf("openRuntimeRecorder: %v", err)
		}
		defer func() { _ = rec.Close() }()
		if !useV3 {
			t.Fatal("useV3 = false, want true")
		}
		if filepath.Base(rec.Dir()) != receiptOperationalDirectory {
			t.Fatalf("rec.Dir() = %q, want operational subdir", rec.Dir())
		}
	})

	t.Run("disguised v3 content in flat legacy shard refuses legacy", func(t *testing.T) {
		dir := t.TempDir()
		shard := filepath.Join(dir, "evidence-disguised-0.jsonl")
		if err := os.WriteFile(shard, []byte(evidencename.ReceiptProfilePrefix+"v3+json\"}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg, recCfg := makeCfg(dir, config.ReceiptFormatLegacy)
		if rec, _, err := openRuntimeRecorder(cfg, recCfg, nil, priv); err == nil || !strings.Contains(err.Error(), "requires a new evidence directory") {
			if rec != nil {
				_ = rec.Close()
			}
			t.Fatalf("got err=%v, want legacy refusal on disguised shard", err)
		}
	})

	t.Run("legacy dir at bound upgrades to epochs/000001", func(t *testing.T) {
		dir := t.TempDir()
		for i := range recorder.DefaultEpochMaxShards {
			p := filepath.Join(dir, fmt.Sprintf("evidence-old%d-0.jsonl", i))
			if err := os.WriteFile(p, []byte("{}\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		cfg, recCfg := makeCfg(dir, "")
		rec, useV3, err := openRuntimeRecorder(cfg, recCfg, nil, priv)
		if err != nil {
			t.Fatalf("openRuntimeRecorder: %v", err)
		}
		defer func() { _ = rec.Close() }()
		if useV3 {
			t.Fatal("useV3 = true, want false")
		}
		if filepath.Base(rec.Dir()) != "000001" || filepath.Base(filepath.Dir(rec.Dir())) != recorder.EpochsDirName {
			t.Fatalf("rec.Dir() = %q, want .../epochs/000001", rec.Dir())
		}
	})
}
