// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package selfupdate

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// Anyone can open the folder a system-wide binary is in. That must not let them
// hold the update lock.
func TestReplacementLockIgnoresOtherUsersLocks(t *testing.T) {
	target := writeTargetBinary(t, "OLD")
	for _, path := range []string{filepath.Dir(target), target} {
		f, err := os.Open(filepath.Clean(path))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = f.Close() })
		if err := syscall.Flock(int(f.Fd()), syscall.LOCK_SH); err != nil {
			t.Fatal(err)
		}
	}
	for range 2 {
		unlock, err := acquireReplacementLock(target)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := acquireReplacementLock(target); !errors.Is(err, errReplacementBusy) {
			t.Fatalf("second lock: %v", err)
		}
		unlock()
	}
	info, err := os.Lstat(target + replacementSuffix + ".lock")
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("lock file = %v, %v", info, err)
	}
}

func TestReplacementLockRefusesWhatIsNotItsFile(t *testing.T) {
	for name, tc := range map[string]struct {
		make func(path string) error
		want string
	}{
		"symlink": {func(path string) error { return os.Symlink("elsewhere", path) }, "opening self-update lock"},
		"folder":  {func(path string) error { return os.Mkdir(path, 0o700) }, "opening self-update lock"},
		"pipe":    {func(path string) error { return syscall.Mkfifo(path, 0o600) }, "not a regular file"},
		"another user's file": {func(path string) error {
			if os.Geteuid() == 0 {
				return os.Symlink("elsewhere", path)
			}
			return os.WriteFile(path, nil, 0o000)
		}, "self-update lock"},
	} {
		t.Run(name, func(t *testing.T) {
			target := writeTargetBinary(t, "OLD")
			path := target + replacementSuffix + ".lock"
			if err := tc.make(path); err != nil {
				t.Fatal(err)
			}
			if name == "another user's file" && os.Geteuid() != 0 {
				tc.want = "delete it if no update is running"
			}
			if _, err := acquireReplacementLock(target); err == nil || !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), path) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
			if _, err := os.Lstat(filepath.Join(filepath.Dir(target), "elsewhere")); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("followed the link: %v", err)
			}
		})
	}
}

// worldReadable is the wrong mode for a lock file.
var worldReadable = os.FileMode(0o644)

func TestReplacementLockRefusesHardLinkWithoutChmod(t *testing.T) {
	target := writeTargetBinary(t, "OLD")
	victim := filepath.Join(filepath.Dir(target), "victim")
	if err := os.WriteFile(victim, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(victim, worldReadable); err != nil {
		t.Fatal(err)
	}
	path := target + replacementSuffix + ".lock"
	if err := os.Link(victim, path); err != nil {
		t.Fatal(err)
	}
	if _, err := acquireReplacementLock(target); err == nil || !strings.Contains(err.Error(), "links, expected 1") {
		t.Fatalf("err = %v, want link-count refusal", err)
	}
	info, err := os.Lstat(victim)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != worldReadable {
		t.Fatalf("hard-linked victim perm = %#o, want 0644 (must not chmod)", got)
	}
}

func TestReplacementLockRefusesOtherOwnerAndSwappedFile(t *testing.T) {
	t.Run("foreign owner not chmodded", func(t *testing.T) {
		target := writeTargetBinary(t, "OLD")
		path := target + replacementSuffix + ".lock"
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, worldReadable); err != nil {
			t.Fatal(err)
		}
		// Simulate a different effective UID (such as root opening a user's lock file).
		otherEUID := os.Geteuid() + 1
		if os.Geteuid() != 0 {
			otherEUID = 0
		}
		_, err := acquireReplacementLockFor(target, otherEUID, nil)
		if err == nil || !strings.Contains(err.Error(), "belongs to another user") || !strings.Contains(err.Error(), "delete it if no update is running") {
			t.Fatalf("err = %v, want foreign-owner refusal", err)
		}
		info, statErr := os.Lstat(path)
		if statErr != nil {
			t.Fatal(statErr)
		}
		if got := info.Mode().Perm(); got != worldReadable {
			t.Fatalf("other user's file perm = %#o, want 0644 (must not chmod)", got)
		}
	})

	t.Run("sticky directory advice", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.Chmod(dir, os.ModeSticky|0o777); err != nil {
			t.Fatal(err)
		}
		target := filepath.Join(dir, "pipelock")
		if err := os.WriteFile(target, []byte("OLD"), 0o600); err != nil {
			t.Fatal(err)
		}
		path := target + replacementSuffix + ".lock"
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		// Non-root user who owns neither the sticky directory nor the lock file
		// cannot delete it themselves.
		otherNonRoot := os.Geteuid() + 1
		_, err := acquireReplacementLockFor(target, otherNonRoot, nil)
		if err == nil || !strings.Contains(err.Error(), "ask its owner or an administrator to delete it") {
			t.Fatalf("err = %v, want sticky-dir owner/admin advice", err)
		}
	})

	t.Run("swapped file before flock", func(t *testing.T) {
		target := writeTargetBinary(t, "OLD")
		path := target + replacementSuffix + ".lock"
		_, err := acquireReplacementLockFor(target, os.Geteuid(), func() {
			_ = os.Remove(path)
			_ = os.WriteFile(path, nil, 0o600)
		})
		if err == nil || !strings.Contains(err.Error(), "changed while locking") {
			t.Fatalf("err = %v, want swapped-file refusal", err)
		}
	})

	t.Run("hard link added before flock", func(t *testing.T) {
		target := writeTargetBinary(t, "OLD")
		path := target + replacementSuffix + ".lock"
		extra := filepath.Join(filepath.Dir(target), "extra-link")
		_, err := acquireReplacementLockFor(target, os.Geteuid(), func() {
			_ = os.Link(path, extra)
		})
		if err == nil || !strings.Contains(err.Error(), "links, expected 1") {
			t.Fatalf("err = %v, want post-lock link-count refusal", err)
		}
	})

	t.Run("own wide lock file tightened to 0600", func(t *testing.T) {
		target := writeTargetBinary(t, "OLD")
		path := target + replacementSuffix + ".lock"
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, worldReadable); err != nil {
			t.Fatal(err)
		}
		unlock, err := acquireReplacementLock(target)
		if err != nil {
			t.Fatalf("acquireReplacementLock: %v", err)
		}
		unlock()
		info, err := os.Lstat(path)
		if err != nil {
			t.Fatal(err)
		}
		if got := info.Mode().Perm(); got != 0o600 {
			t.Fatalf("lock perm = %#o, want 0600", got)
		}
	})
}
