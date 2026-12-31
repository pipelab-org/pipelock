// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package cliutil

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/escrow"
)

func TestReadEscrowKeysEnforcesPrivateFileBoundaries(t *testing.T) {
	_, hybridPriv, err := escrow.Generate()
	if err != nil {
		t.Fatal(err)
	}
	legacyPriv := strings.Repeat("05", 32)

	t.Run("accepts 0600 and 0640 key files", func(t *testing.T) {
		dir := t.TempDir()
		hybridPath := filepath.Join(dir, "hybrid.key")
		legacyPath := filepath.Join(dir, "legacy.key")
		if err := os.WriteFile(hybridPath, []byte(hybridPriv+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(legacyPath, []byte(legacyPriv+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(legacyPath, 0o640); err != nil { //nolint:gosec // test: a group-readable key file is allowed
			t.Fatal(err)
		}
		keys, err := ReadEscrowKeys("", []string{hybridPath, legacyPath})
		if err != nil {
			t.Fatalf("ReadEscrowKeys(0600, 0640) = %v", err)
		}
		if keys.Empty() {
			t.Fatal("ReadEscrowKeys returned empty key set")
		}
	})

	t.Run("rejects loose permissions on unix", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("unix permissions only")
		}
		for _, mode := range []os.FileMode{0o644, 0o660, 0o666, 0o610} {
			dir := t.TempDir()
			path := filepath.Join(dir, "escrow.key")
			if err := os.WriteFile(path, []byte(hybridPriv+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(path, mode); err != nil {
				t.Fatal(err)
			}
			if _, err := ReadEscrowKeys("", []string{path}); err == nil || !strings.Contains(err.Error(), "insecure permissions") {
				t.Fatalf("mode %04o error = %v, want insecure permissions rejection", mode, err)
			}
		}
	})

	t.Run("rejects symlink escaping directory", func(t *testing.T) {
		outside := t.TempDir()
		target := filepath.Join(outside, "real.key")
		if err := os.WriteFile(target, []byte(hybridPriv+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		linkDir := t.TempDir()
		link := filepath.Join(linkDir, "escrow.key")
		if err := os.Symlink(target, link); err != nil {
			t.Skipf("symlink unavailable: %v", err)
		}
		if _, err := ReadEscrowKeys("", []string{link}); err == nil || !strings.Contains(err.Error(), "escapes") {
			t.Fatalf("escaping symlink error = %v, want escape rejection", err)
		}
	})

	t.Run("rejects oversized key file", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "big.key")
		content := hybridPriv + strings.Repeat(" ", 4097)
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadEscrowKeys("", []string{path}); err == nil || !strings.Contains(err.Error(), "exceeds") {
			t.Fatalf("oversized key file error = %v, want size rejection", err)
		}
	})
}
