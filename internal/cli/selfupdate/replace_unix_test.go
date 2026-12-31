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
