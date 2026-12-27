// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package setup

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/secperm"
)

func TestPiLockError(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, piLockFilename)
	settings := filepath.Join(dir, piSettingsFilename)
	for _, tc := range []struct {
		name string
		err  error
		want string
	}{
		{"publish", &os.LinkError{Op: "link", Old: "staged", New: path, Err: errors.ErrUnsupported}, "hard link support"},
		{"unsupported", errors.ErrUnsupported, "support file locking"},
		{"reopen", os.ErrNotExist, "settings directory and retry"},
		{"permissions", os.ErrPermission, "Check permissions"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := piLockError(path, tc.err)
			if !errors.Is(got, tc.err) || !strings.Contains(got.Error(), path) || !strings.Contains(got.Error(), tc.want) {
				t.Fatalf("lock error lost cause, path or remedy: %v", got)
			}
			if piLockDirMissing(settings, got) {
				t.Fatalf("lock error misreported as missing state: %v", got)
			}
		})
	}
}

func TestPiLockLeavesExistingFileAlone(t *testing.T) {
	dir := t.TempDir()
	t.Setenv(piConfigDirEnv, dir)
	path := filepath.Join(dir, ".pipelock-pi.lock")
	const original = "existing file"
	if err := os.WriteFile(path, []byte(original), 0o600); err != nil {
		t.Fatal(err)
	}
	configPath := writePiPipelockConfig(t, piTestProxyURL)
	for _, args := range [][]string{{"install", "--config", configPath, "--proxy", piTestProxyURL}, {"remove"}} {
		if _, _, err := runPiCommand(t, args...); err == nil || !strings.Contains(err.Error(), path) {
			t.Fatalf("%s: expected error naming lock path, got %v", args[0], err)
		}
	}
	if got, err := os.ReadFile(filepath.Clean(path)); err != nil || string(got) != original {
		t.Fatalf("lock path changed: %v", err)
	}
	settings := filepath.Join(dir, piSettingsFilename)
	for _, f := range []string{settings, piStatePath(settings)} {
		if _, err := os.Stat(f); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("unexpected file %s: %v", f, err)
		}
	}
}

func TestPiLockReusesIdleMarker(t *testing.T) {
	dir := t.TempDir()
	t.Setenv(piConfigDirEnv, dir)
	path := filepath.Join(dir, ".pipelock-pi.lock")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	initial, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	settings := filepath.Join(dir, piSettingsFilename)
	const prior = "http://prior.vendor.example:8080"
	if err := os.WriteFile(settings, []byte(`{"httpProxy":"`+prior+`"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := runPiCommand(t, "install", "--config", writePiPipelockConfig(t, piTestProxyURL), "--proxy", piTestProxyURL); err != nil {
		t.Fatalf("install with idle marker: %v", err)
	}
	state, found, err := readPiState(piStatePath(settings))
	if err != nil || !found {
		t.Fatalf("read installed state: found=%t, err=%v", found, err)
	}
	state.Phase = piStatePhaseRemoving
	if err := writePiState(piStatePath(settings), state); err != nil {
		t.Fatal(err)
	}
	if _, _, err := runPiCommand(t, "remove"); err != nil {
		t.Fatalf("resume remove with idle marker: %v", err)
	}
	if got := stringValue(t, readPiSettingsForTest(t, settings)[piHTTPProxyKey]); got != prior {
		t.Fatalf("restore after interruption: got %q", got)
	}
	if info, err := os.Stat(path); err != nil || !os.SameFile(initial, info) || info.Size() != 0 {
		t.Fatalf("idle marker changed: %v", err)
	}
}

func TestPiRemoveWithoutDirectoryListing(t *testing.T) {
	if !secperm.Enforced || os.Geteuid() == 0 {
		t.Skip("requires Unix directory permissions")
	}
	dir := t.TempDir()
	t.Setenv(piConfigDirEnv, dir)
	settings := filepath.Join(dir, piSettingsFilename)
	if err := os.WriteFile(settings, []byte(`{"httpProxy":"`+piTestProxyURL+`"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	// An earlier installation has a recovery record but no lock file.
	state := piState{Version: piStateVersion, Phase: piStatePhaseActive, Proxy: piTestProxyURL}
	if err := writePiState(piStatePath(settings), state); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, os.ModeDir|0o300); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { restoreDirPerms(dir) })
	if _, _, err := runPiCommand(t, "remove"); err != nil {
		t.Fatalf("remove without listing: %v", err)
	}
	for _, path := range []string{settings, piStatePath(settings)} {
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected %s removed: %v", path, err)
		}
	}
}
