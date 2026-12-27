// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

//go:build darwin || dragonfly || freebsd || linux || netbsd || openbsd || solaris

package setup

import (
	"bytes"
	"errors"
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

func TestPiLockInterruptedCreation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, piLockFilename)
	// An earlier process stopped after creating the temporary file with
	// owner access masked out, before it could finish preparing the lock.
	orphan := path + ".tmp-interrupted"
	if err := os.WriteFile(orphan, nil, 0); err != nil {
		t.Fatal(err)
	}
	unlock, err := lockPiFile(path)
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	initial, err := os.Stat(path)
	if err != nil || initial.Mode().Perm() != 0o600 {
		t.Fatalf("expected a private lock, got %v, %v", initial, err)
	}
	// A second command had also observed a missing marker. Finishing its
	// staging step cannot replace the marker that the first command holds.
	if err := publishPiLock(path); err != nil {
		t.Fatal(err)
	}
	if other, err := lockPiFile(path); err == nil {
		other()
		t.Fatal("a second command acquired the held lock")
	}
	if got, err := os.Stat(path); err != nil || !os.SameFile(initial, got) {
		t.Fatalf("lock was replaced: %v", err)
	}
	if got, err := os.Stat(orphan); err != nil || got.Mode().Perm() != 0 {
		t.Fatalf("abandoned temporary file was changed: %v", err)
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 2 {
		t.Fatalf("unexpected staging files: %v, %v", entries, err)
	}
}

func TestPiLockRefusesInaccessibleMarker(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("requires Unix file permissions")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, piLockFilename)
	if err := os.WriteFile(path, nil, 0); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	// An existing empty file might have another purpose. Never change
	// permissions on it, even if its owner is running the command.
	if unlock, err := lockPiFile(path); err == nil {
		unlock()
		t.Fatal("unexpected access to mode 000 file")
	} else if !errors.Is(err, os.ErrPermission) {
		t.Fatalf("expected permission error, got %v", err)
	}
	if got, err := os.Stat(path); err != nil || !os.SameFile(before, got) || got.Mode().Perm() != 0 {
		t.Fatalf("inaccessible marker was changed: %v", err)
	}
}

func TestPiLockStagingFailure(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("requires Unix directory permissions")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, piLockFilename)
	if err := os.Chmod(dir, os.ModeDir|0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { restoreDirPerms(dir) })
	if unlock, err := lockPiFile(path); err == nil {
		unlock()
		t.Fatal("created a lock in a read-only directory")
	} else if !errors.Is(err, os.ErrPermission) {
		t.Fatalf("expected staging permission error, got %v", err)
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Fatalf("failed staging published a file: %v, %v", entries, err)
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
