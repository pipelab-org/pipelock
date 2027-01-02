// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package witness

import (
	"bytes"
	"crypto/ed25519"
	"os"
	"path/filepath"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/evidencewitness"
	"github.com/luckyPipewrench/pipelock/internal/pqsig"
)

func TestVerifyV3FilesEdgeCases(t *testing.T) {
	paths, receipt := fixture(t, "g01-explicit-v3")
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "witness.key")
	if _, err := GenerateKey(keyPath); err != nil {
		t.Fatal(err)
	}
	k, err := pqsig.LoadKeyFile(keyPath, evidencewitness.KeyPurpose)
	if err != nil {
		t.Fatal(err)
	}
	pubKey := k.PublicKey()
	otherKeyPath := filepath.Join(dir, "other.key")
	if _, err := GenerateKey(otherKeyPath); err != nil {
		t.Fatal(err)
	}
	ok, err := pqsig.LoadKeyFile(otherKeyPath, evidencewitness.KeyPurpose)
	if err != nil {
		t.Fatal(err)
	}
	otherPub := ok.PublicKey()

	closedPacketPath := filepath.Join(dir, "closed.json")
	if signed := Sign(t.Context(), paths, receipt, keyPath, closedPacketPath); signed.ExitCode != 0 {
		t.Fatalf("sign closed witness: %+v", signed)
	}
	closedBytes := read(t, closedPacketPath)

	// Input validation errors.
	if got := VerifyV3Files(t.Context(), nil, receipt, []*pqsig.PublicKey{pubKey}, closedBytes); got.ExitCode != inputError {
		t.Fatalf("empty paths = %+v, want inputError", got)
	}
	if got := VerifyV3Files(t.Context(), paths, ed25519.PublicKey("short"), []*pqsig.PublicKey{pubKey}, closedBytes); got.ExitCode != inputError {
		t.Fatalf("short receipt key = %+v, want inputError", got)
	}
	if got := VerifyV3Files(t.Context(), paths, receipt, []*pqsig.PublicKey{nil}, closedBytes); got.ExitCode != inputError {
		t.Fatalf("nil witness pin = %+v, want inputError", got)
	}
	if got := VerifyV3Files(t.Context(), paths, receipt, []*pqsig.PublicKey{pubKey}, bytes.Repeat([]byte("x"), maxDocument+1)); got.ExitCode != invalid {
		t.Fatalf("oversized packet = %+v, want invalid", got)
	}

	// Head-packet branches: unsupported version, malformed, missing path, directory path.
	if got := VerifyV3Files(t.Context(), paths, receipt, []*pqsig.PublicKey{pubKey}, []byte(`{"kind":"receipt-head-witness","version":3}`)); got.ExitCode != unsupported || got.Witness != "unsupported" {
		t.Fatalf("unsupported head packet = %+v, want unsupported", got)
	}
	if got := VerifyV3Files(t.Context(), paths, receipt, []*pqsig.PublicKey{pubKey}, []byte(`{"kind":"receipt-head-witness","version":2,"head":{}}`)); got.ExitCode != invalid {
		t.Fatalf("malformed head packet = %+v, want invalid", got)
	}
	prefixBytes := read(t, filepath.Join("..", "..", "..", "sdk", "conformance", "testdata", "witness-v2", "prefix.json"))
	if got := VerifyV3Files(t.Context(), []string{filepath.Join(dir, "missing.jsonl")}, receipt, []*pqsig.PublicKey{pubKey}, prefixBytes); got.ExitCode != inputError {
		t.Fatalf("head missing path = %+v, want inputError", got)
	}
	if got := VerifyV3Files(t.Context(), []string{dir}, receipt, []*pqsig.PublicKey{pubKey}, prefixBytes); got.ExitCode != unsupported {
		t.Fatalf("head directory path = %+v, want unsupported", got)
	}

	// Closed-packet branches: bad json, unsupported version, missing path, directory path, wrong pin, valid pin.
	if got := VerifyV3Files(t.Context(), paths, receipt, []*pqsig.PublicKey{pubKey}, []byte(`{`)); got.ExitCode != invalid {
		t.Fatalf("malformed closed packet = %+v, want invalid", got)
	}
	if got := VerifyV3Files(t.Context(), paths, receipt, []*pqsig.PublicKey{pubKey}, []byte(`{"version":99,"algorithm":"ml-dsa-87","signature":"AA=="}`)); got.ExitCode != unsupported || got.Witness != "unsupported" {
		t.Fatalf("unsupported closed packet = %+v, want unsupported", got)
	}
	if got := VerifyV3Files(t.Context(), []string{filepath.Join(dir, "missing.jsonl")}, receipt, []*pqsig.PublicKey{pubKey}, closedBytes); got.ExitCode != inputError {
		t.Fatalf("closed missing path = %+v, want inputError", got)
	}
	if got := VerifyV3Files(t.Context(), []string{dir}, receipt, []*pqsig.PublicKey{pubKey}, closedBytes); got.ExitCode != unsupported {
		t.Fatalf("closed directory path = %+v, want unsupported", got)
	}
	if got := VerifyV3Files(t.Context(), paths, receipt, []*pqsig.PublicKey{otherPub}, closedBytes); got.ExitCode != invalid {
		t.Fatalf("closed wrong pin = %+v, want invalid", got)
	}
	if got := VerifyV3Files(t.Context(), paths, receipt, []*pqsig.PublicKey{pubKey}, closedBytes); got.ExitCode != 0 || got.Witness != "verified" {
		t.Fatalf("closed valid pin = %+v, want verified", got)
	}
	_ = os.Remove(closedPacketPath)
}
