// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package signing

import (
	"bytes"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/evidencewitness"
	"github.com/luckyPipewrench/pipelock/internal/pqsig"
)

type witnessErrWriter struct{}

func (witnessErrWriter) Write([]byte) (int, error) { return 0, errors.New("broken stdout") }

func TestKeyGenerateWitnessCmd(t *testing.T) {
	t.Run("generates key and prints public pin", func(t *testing.T) {
		outPath := filepath.Join(t.TempDir(), "receipt-witness.key")
		cmd := keyGenerateWitnessCmd()
		var stdout bytes.Buffer
		cmd.SetOut(&stdout)
		cmd.SetArgs([]string{"--out", outPath})
		if err := cmd.Execute(); err != nil {
			t.Fatalf("Execute: %v", err)
		}
		pin := strings.TrimSpace(stdout.String())
		loaded, err := pqsig.LoadKeyFile(outPath, evidencewitness.KeyPurpose)
		if err != nil {
			t.Fatalf("LoadKeyFile: %v", err)
		}
		wantPin := hex.EncodeToString(loaded.PublicKey().Bytes())
		if pin != wantPin {
			t.Fatalf("printed pin mismatch: got %d chars, want %d chars", len(pin), len(wantPin))
		}
	})

	t.Run("refuses existing output file", func(t *testing.T) {
		outPath := filepath.Join(t.TempDir(), "existing.key")
		if err := os.WriteFile(outPath, []byte("keep"), 0o600); err != nil {
			t.Fatal(err)
		}
		cmd := keyGenerateWitnessCmd()
		cmd.SetOut(&bytes.Buffer{})
		cmd.SetArgs([]string{"--out", outPath})
		if err := cmd.Execute(); err == nil {
			t.Fatal("expected refusal when output file already exists")
		}
	})

	t.Run("requires out flag", func(t *testing.T) {
		cmd := keyGenerateWitnessCmd()
		cmd.SetOut(&bytes.Buffer{})
		cmd.SetErr(&bytes.Buffer{})
		cmd.SetArgs(nil)
		if err := cmd.Execute(); err == nil {
			t.Fatal("expected error when --out is omitted")
		}
	})

	t.Run("returns stdout write error", func(t *testing.T) {
		outPath := filepath.Join(t.TempDir(), "receipt-witness.key")
		cmd := keyGenerateWitnessCmd()
		cmd.SetOut(witnessErrWriter{})
		cmd.SetErr(&bytes.Buffer{})
		cmd.SetArgs([]string{"--out", outPath})
		err := cmd.Execute()
		if err == nil || !strings.Contains(err.Error(), "write public witness pin") {
			t.Fatalf("expected stdout write error, got %v", err)
		}
	})
}
