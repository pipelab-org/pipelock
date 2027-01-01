// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package evidence

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/crypto/nacl/box"

	"github.com/luckyPipewrench/pipelock/internal/escrow"
	"github.com/luckyPipewrench/pipelock/internal/recorder"
)

func TestDecryptEscrowFromRecorder(t *testing.T) {
	hybridPub, hybridPriv, err := escrow.Generate()
	if err != nil {
		t.Fatal(err)
	}
	legacyPub, legacyPriv, err := box.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, public, private, other string }{
		{"legacy", hex.EncodeToString(legacyPub[:]), hex.EncodeToString(legacyPriv[:]), hybridPriv},
		{"hybrid", hybridPub, hybridPriv, hex.EncodeToString(legacyPriv[:])},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root, archive := t.TempDir(), t.TempDir()
			rec, err := recorder.New(recorder.Config{
				Enabled: true, Dir: root, Redact: true, RawEscrow: true, EscrowPublicKey: tc.public,
			}, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			const detail = "original detail"
			if err := rec.Record(recorder.Entry{SessionID: "local", Type: "decision", Detail: detail}); err != nil {
				t.Fatal(err)
			}
			if err := rec.Close(); err != nil {
				t.Fatal(err)
			}
			files, err := filepath.Glob(filepath.Join(root, "*.raw.enc"))
			if err != nil || len(files) != 1 {
				t.Fatalf("raw files = %v, %v", files, err)
			}
			in := filepath.Join(archive, filepath.Base(files[0]))
			if err := os.Rename(files[0], in); err != nil {
				t.Fatal(err)
			}
			keyFile, out := filepath.Join(archive, "key"), filepath.Join(archive, "clear.json")
			for _, key := range []string{tc.other, tc.private} {
				if err := os.WriteFile(keyFile, []byte(key+"\n"), 0o600); err != nil {
					t.Fatal(err)
				}
				err := runEscrowRecovery(in, keyFile, out)
				if key == tc.other {
					if !errors.Is(err, escrow.ErrHybridKeyRequired) && !errors.Is(err, escrow.ErrLegacyKeyRequired) {
						t.Fatalf("incorrect key error = %v", err)
					}
					if _, err := os.Stat(out); !errors.Is(err, os.ErrNotExist) {
						t.Fatalf("unexpected output after failure: %v", err)
					}
				} else if err != nil {
					t.Fatal(err)
				}
			}
			got, err := os.ReadFile(filepath.Clean(out))
			if err != nil || string(got) != `"original detail"` {
				t.Fatalf("recovery = %q, %v", got, err)
			}
			if err := runEscrowRecovery(in, keyFile, out); !errors.Is(err, os.ErrExist) {
				t.Fatalf("overwriting recovery output: %v", err)
			}
		})
	}
}

func runEscrowRecovery(input, keyFile, out string) error {
	cmd := Cmd()
	cmd.SilenceErrors, cmd.SilenceUsage = true, true
	cmd.SetArgs([]string{"decrypt-escrow", input, "--key-file", keyFile, "--out", out})
	return cmd.Execute()
}
