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
)

func TestInspectV3AndDecodeEdgeCases(t *testing.T) {
	validHash := strings.Repeat("a", 64)
	validHead := Head{
		Format: V3, Chain: "stream-1", Sequence: 1, Record: validHash, Signer: validHash, State: Prefix,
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
	if _, err := InspectV3(makePacket(legacyHead, "sig")); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("legacy format = %v, want ErrUnsupported", err)
	}

	// Invalid statement (bad record hash) must fail.
	badHead := validHead
	badHead.Record = "short"
	if _, err := InspectV3(makePacket(badHead, "sig")); err == nil {
		t.Fatal("expected error for invalid head record hash")
	}

	// Signature with control character fails ValidateLine.
	if _, err := InspectV3(makePacket(validHead, "sig\nline2")); err == nil {
		t.Fatal("expected ValidateLine error for multiline signature")
	}

	// Oversized and invalid UTF-8 inputs fail decode.
	if _, err := InspectV3(bytes.Repeat([]byte("x"), MaxPacketBytes+1)); err == nil {
		t.Fatal("expected size error")
	}
	if _, err := InspectV3([]byte{0xff, 0xfe}); err == nil {
		t.Fatal("expected UTF-8 error")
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
	validHash := strings.Repeat("a", 64)
	h := Head{Format: V3, Chain: "stream-obs", Sequence: 1, Record: validHash, Signer: validHash, State: Prefix}
	// Missing sidecar returns early.
	w.Observe(h)
	// Existing sidecar records first observation; second Observe is a no-op.
	if err := os.WriteFile(filepath.Join(dir, h.Filename()), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	w.Observe(h)
	w.Observe(h)
	w.Close()
}
