// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package setup

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPiLockLeavesExistingFileAlone(t *testing.T) {
	dir := t.TempDir()
	t.Setenv(piConfigDirEnv, dir)
	path := filepath.Join(dir, ".pipelock-pi.lock")
	const original = "existing file"
	if err := os.WriteFile(path, []byte(original), 0o600); err != nil {
		t.Fatal(err)
	}
	configPath := writePiPipelockConfig(t, piTestProxyURL)
	if _, _, err := runPiCommand(t, "install", "--config", configPath, "--proxy", piTestProxyURL); err == nil || !strings.Contains(err.Error(), "lock Pi settings") {
		t.Fatalf("expected lock refusal, got %v", err)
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
