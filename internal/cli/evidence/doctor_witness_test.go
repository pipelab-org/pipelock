// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package evidence

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	contractreceipt "github.com/luckyPipewrench/pipelock/internal/contract/receipt"
	"github.com/luckyPipewrench/pipelock/internal/evidencewitness"
	"github.com/luckyPipewrench/pipelock/internal/pqsig"
	"github.com/luckyPipewrench/pipelock/internal/recorder"
)

func TestDoctorWitnessMode(t *testing.T) {
	t.Run("rejects invalid receipt public key", func(t *testing.T) {
		cmd := doctorCmd()
		cmd.SetOut(&bytes.Buffer{})
		cmd.SetErr(&bytes.Buffer{})
		cmd.SetArgs([]string{"--receipt-key", "not-hex", "--witness-key", filepath.Join(t.TempDir(), "unused.pub"), t.TempDir()})
		err := cmd.Execute()
		if err == nil || !strings.Contains(err.Error(), "decode public key") {
			t.Fatalf("expected invalid receipt-key decode error, got %v", err)
		}
	})

	t.Run("verifies witnessed evidence directory", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "evidence")
		seed := filepath.Join(t.TempDir(), "witness.seed")
		pinHex, err := pqsig.GenerateKeyFile(seed, evidencewitness.KeyPurpose)
		if err != nil {
			t.Fatal(err)
		}
		pubFile := filepath.Join(t.TempDir(), "witness.pub")
		if err := os.WriteFile(pubFile, []byte(pinHex+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		rec, err := recorder.New(recorder.Config{Enabled: true, Dir: dir, SignCheckpoints: true, WitnessKeyPath: seed}, nil, priv)
		if err != nil {
			t.Fatal(err)
		}
		action := compactSignedReceipt(t, priv, 0, contractreceipt.GenesisHash)
		if err := rec.Record(recorder.Entry{
			SessionID: "doctor-witness",
			Type:      contractreceipt.EvidenceEntryType,
			EventKind: "proxy_decision",
			Transport: "fetch",
			Detail:    action,
		}); err != nil {
			t.Fatal(err)
		}
		if err := rec.Close(); err != nil {
			t.Fatal(err)
		}

		cmd := doctorCmd()
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetErr(&bytes.Buffer{})
		cmd.SetArgs([]string{"--receipt-key", hex.EncodeToString(pub), "--witness-key", pubFile, dir})
		if err := cmd.Execute(); err != nil {
			t.Fatalf("doctor witness verify failed: %v\noutput:\n%s", err, out.String())
		}
		if !strings.Contains(out.String(), "witness") {
			t.Fatalf("expected witness report output, got:\n%s", out.String())
		}
	})

	t.Run("fails when witness coverage is missing", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "evidence")
		seed := filepath.Join(t.TempDir(), "witness.seed")
		pinHex, err := pqsig.GenerateKeyFile(seed, evidencewitness.KeyPurpose)
		if err != nil {
			t.Fatal(err)
		}
		pubFile := filepath.Join(t.TempDir(), "witness.pub")
		if err := os.WriteFile(pubFile, []byte(pinHex+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		rec, err := recorder.New(recorder.Config{Enabled: true, Dir: dir, SignCheckpoints: true}, nil, priv)
		if err != nil {
			t.Fatal(err)
		}
		action := compactSignedReceipt(t, priv, 0, contractreceipt.GenesisHash)
		if err := rec.Record(recorder.Entry{
			SessionID: "doctor-unwitnessed",
			Type:      contractreceipt.EvidenceEntryType,
			EventKind: "proxy_decision",
			Transport: "fetch",
			Detail:    action,
		}); err != nil {
			t.Fatal(err)
		}
		if err := rec.Close(); err != nil {
			t.Fatal(err)
		}

		cmd := doctorCmd()
		cmd.SetOut(&bytes.Buffer{})
		cmd.SetErr(&bytes.Buffer{})
		cmd.SetArgs([]string{"--receipt-key", hex.EncodeToString(pub), "--witness-key", pubFile, dir})
		err = cmd.Execute()
		if err == nil || strings.Contains(err.Error(), "unknown flag") {
			t.Fatalf("expected nonzero witness coverage error, got %v", err)
		}
	})
}
