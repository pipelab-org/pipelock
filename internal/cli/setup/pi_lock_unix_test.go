// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

//go:build darwin || dragonfly || freebsd || linux || netbsd || openbsd || solaris

package setup

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/luckyPipewrench/pipelock/internal/testwait"
)

func TestPiLockOwnerAccessSurvivesUmask(t *testing.T) {
	dir := t.TempDir()
	t.Setenv(piConfigDirEnv, dir)
	configPath := writePiPipelockConfig(t, piTestProxyURL)
	// open can succeed on creation even when the next open would fail.
	old := unix.Umask(0o677)
	t.Cleanup(func() { unix.Umask(old) })
	if _, _, err := runPiCommand(t, "install", "--config", configPath, "--proxy", piTestProxyURL); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(filepath.Join(dir, piLockFilename))
	if err != nil {
		t.Fatal(err)
	}
	if mode := info.Mode().Perm(); mode != 0o600 {
		t.Fatalf("lock mode = %o, want 600 for the next update", mode)
	}
	if _, _, err := runPiCommand(t, "remove"); err != nil {
		t.Fatalf("remove after masked install: %v", err)
	}
}

func TestPiLockRefusesNonRegularFiles(t *testing.T) {
	for _, kind := range []string{"symlink", "directory", "fifo"} {
		t.Run(kind, func(t *testing.T) {
			dir := t.TempDir()
			t.Setenv(piConfigDirEnv, dir)
			settings := filepath.Join(dir, piSettingsFilename)
			state := piStatePath(settings)
			if err := os.WriteFile(settings, []byte(`{"httpProxy":"`+piTestProxyURL+`"}`), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := writePiState(state, piState{Version: piStateVersion, Phase: piStatePhaseActive, Proxy: piTestProxyURL}); err != nil {
				t.Fatal(err)
			}
			files := map[string][]byte{settings: readFileT(t, settings), state: readFileT(t, state)}
			path := filepath.Join(dir, piLockFilename)
			var err error
			switch kind {
			case "symlink":
				target := filepath.Join(dir, "empty")
				if err := os.WriteFile(target, nil, 0o600); err != nil {
					t.Fatal(err)
				}
				files[target] = nil
				err = os.Symlink(target, path)
			case "directory":
				err = os.Mkdir(path, 0o700)
			case "fifo":
				err = unix.Mkfifo(path, 0o600)
			}
			if err != nil {
				t.Fatal(err)
			}
			before, err := os.Lstat(path)
			if err != nil {
				t.Fatal(err)
			}
			install := []string{"install", "--config", writePiPipelockConfig(t, piTestProxyURL), "--proxy", piTestProxyURL}
			for _, args := range [][]string{install, {"remove"}} {
				// A regression opening a pipe must not stall the test suite.
				done := make(chan error, 1)
				go func() {
					_, _, err := runPiCommand(t, args...)
					done <- err
				}()
				select {
				case err := <-done:
					if err == nil || !strings.Contains(err.Error(), path) {
						t.Fatalf("%s: expected refusal naming %s, got %v", args[0], path, err)
					}
				case <-time.After(testwait.Deadline(10 * time.Second)):
					t.Fatalf("%s blocked on %s", args[0], kind)
				}
				after, err := os.Lstat(path)
				if err != nil || !os.SameFile(before, after) || before.Mode() != after.Mode() {
					t.Fatalf("%s changed the lock path: %v", args[0], err)
				}
				for name, data := range files {
					if !bytes.Equal(readFileT(t, name), data) {
						t.Fatalf("%s changed %s", args[0], name)
					}
				}
			}
		})
	}
}
