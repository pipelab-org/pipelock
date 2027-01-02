// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package license

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/pqsig"
)

// v390Sidecar is the JSON shape a 3.9.0 consumer wrote: generation, context
// and digest, and no version field. The digest input matches a non-v2 record.
func v390Sidecar(t *testing.T, crlFile string, generation uint64) []byte {
	t.Helper()
	body, err := json.Marshal(struct {
		Generation uint64 `json:"generation"`
		Context    string `json:"context"`
		Digest     string `json:"digest"`
	}{
		Generation: generation,
		Context:    crlHighWaterContextID(crlFile),
		Digest:     crlHighWaterDigest(crlFile, generation),
	})
	if err != nil {
		t.Fatal(err)
	}
	return body
}

func v390Context(t *testing.T, crlFile string) []byte {
	t.Helper()
	body, err := json.Marshal(struct {
		Context string `json:"context"`
	}{Context: crlHighWaterContextID(crlFile)})
	if err != nil {
		t.Fatal(err)
	}
	return body
}

func plantV390State(t *testing.T, crlFile string, generation uint64) {
	t.Helper()
	if err := os.MkdirAll(crlHighWaterProtectedDir(crlFile), 0o750); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{CRLHighWaterPath(crlFile), CRLHighWaterAnchorPath(crlFile)} {
		if err := os.WriteFile(path, v390Sidecar(t, crlFile, generation), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(crlHighWaterContextPath(crlFile), v390Context(t, crlFile), 0o600); err != nil {
		t.Fatal(err)
	}
}

func requireContextRecovery(t *testing.T, crlFile string, err error) {
	t.Helper()
	if err == nil {
		t.Fatal("v1 CRL high-water accepted a context that could not be read")
	}
	text := err.Error()
	path := crlHighWaterContextPath(crlFile)
	for _, want := range []string{path, "pipelock license crl reset-highwater " + crlFile + " --generation N", "fetching the latest CRL"} {
		if !strings.Contains(text, want) {
			t.Fatalf("recovery hint missing %q in %v", want, err)
		}
	}
}

func TestV390CRLContextDoesNotLockOutHealthyState(t *testing.T) {
	dir := t.TempDir()
	crlFile := filepath.Join(dir, "license.crl.json")
	plantV390State(t, crlFile, 7)
	got, err := AdvanceCRLHighWater(crlFile, 7)
	if err != nil || got != 7 {
		t.Fatalf("same-path 3.9.0 state: gen=%d err=%v", got, err)
	}

	restored := filepath.Join(dir, "restored", "license.crl.json")
	plantV390State(t, restored, 4)
	got, err = AdvanceCRLHighWater(restored, 4)
	if err != nil || got != 4 {
		t.Fatalf("restored same-path backup: gen=%d err=%v", got, err)
	}

	dropped := filepath.Join(dir, "absent-context", "license.crl.json")
	plantV390State(t, dropped, 2)
	if err := os.Remove(crlHighWaterContextPath(dropped)); err != nil {
		t.Fatal(err)
	}
	got, err = AdvanceCRLHighWater(dropped, 2)
	if err != nil || got != 2 {
		t.Fatalf("absent context with v1 sidecars: gen=%d err=%v", got, err)
	}
	if contextFound, err := readCRLHighWaterContext(dropped); err != nil || !contextFound {
		t.Fatalf("absent context was not backfilled alongside v1 sidecars: found=%v err=%v", contextFound, err)
	}
}

func TestV390CRLContextReadErrorNamesRecovery(t *testing.T) {
	dir := t.TempDir()

	t.Run("permission", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root bypasses file permissions")
		}
		crlFile := filepath.Join(dir, "locked", "license.crl.json")
		plantV390State(t, crlFile, 9)
		if err := os.Chmod(crlHighWaterContextPath(crlFile), 0); err != nil {
			t.Fatal(err)
		}
		_, err := AdvanceCRLHighWater(crlFile, 9)
		requireContextRecovery(t, crlFile, err)
		if err := os.Chmod(crlHighWaterContextPath(crlFile), 0o600); err != nil {
			t.Fatal(err)
		}
		got, err := AdvanceCRLHighWater(crlFile, 9)
		if err != nil || got != 9 {
			t.Fatalf("chmod restore: gen=%d err=%v", got, err)
		}
	})

	t.Run("corrupt", func(t *testing.T) {
		crlFile := filepath.Join(dir, "corrupt", "license.crl.json")
		plantV390State(t, crlFile, 3)
		if err := os.WriteFile(crlHighWaterContextPath(crlFile), []byte("{corrupt"), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := AdvanceCRLHighWater(crlFile, 3)
		requireContextRecovery(t, crlFile, err)
		if err := ResetCRLHighWater(crlFile, 3); err != nil {
			t.Fatalf("reset: %v", err)
		}
		got, err := AdvanceCRLHighWater(crlFile, 3)
		if err != nil || got != 3 {
			t.Fatalf("advance after reset: gen=%d err=%v", got, err)
		}
	})
}

func TestMovedV390CRLResetsOntoNewPath(t *testing.T) {
	dir := t.TempDir()
	original := filepath.Join(dir, "original", "license.crl.json")
	plantV390State(t, original, 7)
	moved := filepath.Join(dir, "moved", "license.crl.json")
	if err := os.MkdirAll(crlHighWaterProtectedDir(moved), 0o750); err != nil {
		t.Fatal(err)
	}
	// The files keep the original path binding, which is what a directory
	// move produces when the state directory is copied to the new hash path.
	for _, path := range []string{CRLHighWaterPath(moved), CRLHighWaterAnchorPath(moved)} {
		if err := os.WriteFile(path, v390Sidecar(t, original, 7), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(crlHighWaterContextPath(moved), v390Context(t, original), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := AdvanceCRLHighWater(moved, 7); err == nil || !strings.Contains(err.Error(), "context mismatch") || !strings.Contains(err.Error(), "pipelock license crl reset-highwater "+moved+" --generation N") {
		t.Fatalf("copied 3.9.0 state: %v", err)
	}
	siblingOnly := filepath.Join(dir, "sibling-only", "license.crl.json")
	if err := os.MkdirAll(filepath.Dir(siblingOnly), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(CRLHighWaterPath(siblingOnly), v390Sidecar(t, original, 7), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := AdvanceCRLHighWater(siblingOnly, 7); err == nil || !strings.Contains(err.Error(), "context mismatch") || !strings.Contains(err.Error(), "pipelock license crl reset-highwater "+siblingOnly+" --generation N") {
		t.Fatalf("moved sidecar without its state directory: %v", err)
	}
	contextOnly := filepath.Join(dir, "context-only", "license.crl.json")
	if err := os.MkdirAll(crlHighWaterProtectedDir(contextOnly), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(crlHighWaterContextPath(contextOnly), v390Context(t, original), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := AdvanceCRLHighWater(contextOnly, 7); err == nil || !strings.Contains(err.Error(), "context mismatch") || !strings.Contains(err.Error(), "pipelock license crl reset-highwater "+contextOnly+" --generation N") {
		t.Fatalf("moved context without sidecars: %v", err)
	}
	if err := ResetCRLHighWater(siblingOnly, 7); err != nil {
		t.Fatalf("reset sibling-only move: %v", err)
	}
	got, err := AdvanceCRLHighWater(siblingOnly, 7)
	if err != nil || got != 7 {
		t.Fatalf("advance after sibling-only reset: gen=%d err=%v", got, err)
	}
	if err := ResetCRLHighWater(moved, 7); err != nil {
		t.Fatalf("reset moved state: %v", err)
	}
	got, err = AdvanceCRLHighWater(moved, 7)
	if err != nil || got != 7 {
		t.Fatalf("advance after moving reset: gen=%d err=%v", got, err)
	}
}

func TestResetCRLHighWaterPreservesV2Floor(t *testing.T) {
	t.Run("unreadable v2 context with v1 sidecars refuses downgrade", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root bypasses file read permissions")
		}
		dir := t.TempDir()
		crlFile := filepath.Join(dir, "license.crl.json")
		if err := writeCRLHighWater(crlFile, 5, dualVersion); err != nil {
			t.Fatal(err)
		}
		for _, p := range []string{CRLHighWaterPath(crlFile), CRLHighWaterAnchorPath(crlFile)} {
			if err := writeCRLHighWaterFileForCRL(p, crlFile, 4); err != nil {
				t.Fatal(err)
			}
		}
		ctxPath := crlHighWaterContextPath(crlFile)
		if err := os.Chmod(ctxPath, 0); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(ctxPath, 0o600) })

		err := ResetCRLHighWater(crlFile, 5)
		if err == nil || !strings.Contains(err.Error(), ctxPath) || !strings.Contains(err.Error(), "v2 floor") {
			t.Fatalf("reset over unreadable v2 context = %v, want fail-closed refusal", err)
		}
		if err := os.Chmod(ctxPath, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := ResetCRLHighWater(crlFile, 5); err != nil {
			t.Fatalf("reset after restoring read access: %v", err)
		}
		if _, err := AdvanceCRLHighWater(crlFile, 6); err == nil || !strings.Contains(err.Error(), "downgrade rejected") {
			t.Fatalf("v1 advance after restored reset = %v, want downgrade rejected", err)
		}
	})

	t.Run("unreadable v2 context with readable v2 sidecar preserves v2", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root bypasses file read permissions")
		}
		dir := t.TempDir()
		crlFile := filepath.Join(dir, "license.crl.json")
		if err := writeCRLHighWater(crlFile, 5, dualVersion); err != nil {
			t.Fatal(err)
		}
		ctxPath := crlHighWaterContextPath(crlFile)
		if err := os.Chmod(ctxPath, 0); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(ctxPath, 0o600) })

		if err := ResetCRLHighWater(crlFile, 5); err != nil {
			t.Fatalf("reset with readable v2 sidecars: %v", err)
		}
		if _, err := AdvanceCRLHighWater(crlFile, 6); err == nil || !strings.Contains(err.Error(), "downgrade rejected") {
			t.Fatalf("v1 advance after reset = %v, want downgrade rejected", err)
		}
	})

	t.Run("moved v2 state preserves v2 floor on reset", func(t *testing.T) {
		dir := t.TempDir()
		original := filepath.Join(dir, "original", "license.crl.json")
		if err := writeCRLHighWater(original, 8, dualVersion); err != nil {
			t.Fatal(err)
		}
		moved := filepath.Join(dir, "moved", "license.crl.json")
		if err := os.MkdirAll(crlHighWaterProtectedDir(moved), 0o750); err != nil {
			t.Fatal(err)
		}
		for _, pair := range [][2]string{
			{CRLHighWaterPath(original), CRLHighWaterPath(moved)},
			{CRLHighWaterAnchorPath(original), CRLHighWaterAnchorPath(moved)},
			{crlHighWaterContextPath(original), crlHighWaterContextPath(moved)},
		} {
			raw, err := os.ReadFile(filepath.Clean(pair[0]))
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(pair[1], raw, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := AdvanceCRLHighWater(moved, 8); err == nil || !strings.Contains(err.Error(), "pipelock license crl reset-highwater "+moved+" --generation N") {
			t.Fatalf("moved v2 state advance = %v, want recovery hint", err)
		}
		if err := ResetCRLHighWater(moved, 8); err != nil {
			t.Fatalf("reset moved v2 state: %v", err)
		}
		if _, err := AdvanceCRLHighWater(moved, 9); err == nil || !strings.Contains(err.Error(), "downgrade rejected") {
			t.Fatalf("v1 advance after moved v2 reset = %v, want downgrade rejected", err)
		}
	})

	t.Run("v1 state reset after fetching v2 CRL accepts same generation", func(t *testing.T) {
		dir := t.TempDir()
		crlFile := filepath.Join(dir, "license.crl.json")
		if err := writeCRLHighWater(crlFile, 4); err != nil {
			t.Fatal(err)
		}
		root, rootKey := newDualTestKeys(t)
		now := time.Now().UTC()
		v2CRL, err := SignCRLDual(CRLPayload{
			Generation: 5,
			IssuedAt:   now.Add(-time.Minute).Unix(),
			ExpiresAt:  now.Add(time.Hour).Unix(),
		}, rootKey.ed, rootKey.pq)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(crlFile, mustMarshal(t, v2CRL), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := ResetCRLHighWater(crlFile, 5); err != nil {
			t.Fatalf("reset after fetching v2 CRL: %v", err)
		}
		opts := VerifyOptions{RootPub: root.ed, RootMLDSA: []*pqsig.PublicKey{root.pq}}
		if _, err := LoadAndVerifyCRLForToken(crlFile, dualTokenPrefix, opts); err != nil {
			t.Fatalf("LoadAndVerifyCRLForToken after reset with real v2 CRL: %v", err)
		}
		if _, err := AdvanceCRLHighWater(crlFile, 6); err == nil || !strings.Contains(err.Error(), "downgrade rejected") {
			t.Fatalf("v1 advance after v2 reset = %v, want downgrade rejected", err)
		}
	})
}
