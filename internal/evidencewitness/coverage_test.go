// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package evidencewitness

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/pqsig"
)

func TestInspectV3AndDecodeEdgeCases(t *testing.T) {
	seed := filepath.Join(t.TempDir(), "witness.seed")
	if _, err := pqsig.GenerateKeyFile(seed, KeyPurpose); err != nil {
		t.Fatal(err)
	}
	key, err := pqsig.LoadKeyFile(seed, KeyPurpose)
	if err != nil {
		t.Fatal(err)
	}
	validHash := "sha256:" + strings.Repeat("a", 64)
	validHead := Head{
		Format: V3, Chain: "stream-1", Sequence: 1, Record: validHash, Signer: validHash, State: Prefix,
	}
	signedBytes, err := sign(validHead, key)
	if err != nil {
		t.Fatalf("Sign baseline: %v", err)
	}
	var signedPacket packet
	if err := json.Unmarshal(signedBytes, &signedPacket); err != nil {
		t.Fatal(err)
	}
	// Baseline valid packet must pass InspectV3.
	if got, err := InspectV3(signedBytes); err != nil || got != validHead {
		t.Fatalf("InspectV3 valid baseline = (%+v, %v), want %+v", got, err, validHead)
	}

	makePacket := func(h Head, sig string) []byte {
		t.Helper()
		b, err := json.Marshal(packet{Kind: PacketKind, Version: 2, Head: h, Signature: sig})
		if err != nil {
			t.Fatal(err)
		}
		return b
	}

	// Non-V3 format must return ErrUnsupported.
	legacyHead := validHead
	legacyHead.Format = Legacy
	if _, err := InspectV3(makePacket(legacyHead, signedPacket.Signature)); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("legacy format = %v, want ErrUnsupported", err)
	}

	// Invalid statement (bad record hash) with valid signature must fail statement validation.
	badHead := validHead
	badHead.Record = "short"
	if _, err := InspectV3(makePacket(badHead, signedPacket.Signature)); err == nil || strings.Contains(err.Error(), "inspect head witness") {
		t.Fatalf("bad record hash = %v, want statement error", err)
	}

	// Signature with control character on valid head fails ValidateLine.
	if _, err := InspectV3(makePacket(validHead, signedPacket.Signature+"\nline2")); err == nil || !strings.Contains(err.Error(), "inspect head witness") {
		t.Fatalf("multiline signature = %v, want inspect head witness error", err)
	}

	// Oversized and invalid UTF-8 inputs fail decode.
	if _, err := InspectV3(bytes.Repeat([]byte("x"), MaxPacketBytes+1)); err == nil || !strings.Contains(err.Error(), "size limit") {
		t.Fatalf("oversized = %v, want size limit error", err)
	}
	if _, err := InspectV3([]byte{0xff, 0xfe}); err == nil || !strings.Contains(err.Error(), "UTF-8") {
		t.Fatalf("invalid utf-8 = %v, want UTF-8 error", err)
	}
}

func TestWorkerStartAndObserveEdgeCases(t *testing.T) {
	var nilWorker *Worker
	nilWorker.Observe(Head{Format: V3, Chain: "c"})
	nilWorker.Submit(Head{Format: V3, Chain: "c"})
	nilWorker.Close()

	dir := t.TempDir()
	// Start with nil report callback uses default slog reporter cleanly.
	w := Start(dir, filepath.Join(dir, "missing.key"), nil)
	if w == nil {
		t.Fatal("expected non-nil worker")
	}
	validHash := "sha256:" + strings.Repeat("a", 64)
	h1 := Head{Format: V3, Chain: "stream-obs", Sequence: 1, Record: validHash, Signer: validHash, State: Prefix}
	h2 := Head{Format: V3, Chain: "stream-obs", Sequence: 2, Record: validHash, Signer: validHash, State: Prefix}

	// Missing sidecar returns early without populating w.pending.
	w.Observe(h1)
	w.mu.Lock()
	gotAfterMissing := len(w.pending)
	w.mu.Unlock()
	if gotAfterMissing != 0 {
		t.Fatalf("pending after missing sidecar = %d, want 0", gotAfterMissing)
	}

	// Existing sidecar records first observation; second Observe preserves first.
	if err := os.WriteFile(filepath.Join(dir, h1.Filename()), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	w.Observe(h1)
	w.Observe(h2)
	w.mu.Lock()
	gotEntry, ok := w.pending[h1.Filename()]
	w.mu.Unlock()
	if !ok || gotEntry.first.Sequence != 1 {
		t.Fatalf("pending entry = (%+v, %v), want first.Sequence == 1", gotEntry, ok)
	}
	w.Close()
}
