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
	other := func(path string) string { return filepath.Join(filepath.Dir(path), "other") }
	for name, tc := range map[string]struct {
		before, during func(path string) error
		want           string
	}{
		"symlink": {before: func(path string) error { return os.Symlink(other(path), path) }},
		"folder":  {before: func(path string) error { return os.Mkdir(path, 0o700) }},
		"pipe":    {before: func(path string) error { return syscall.Mkfifo(path, 0o600) }, want: "not a regular file"},
		"unreadable file": {before: func(path string) error {
			if os.Geteuid() == 0 {
				return os.Symlink(other(path), path) // root can open any file
			}
			return os.WriteFile(path, nil, 0o000)
		}},
		"hard link": {before: func(path string) error { return os.Link(other(path), path) }, want: "another name"},
		"hard link added before locking": {
			during: func(path string) error { return os.Link(path, path+".2") }, want: "another name",
		},
		"file removed before locking": {during: os.Remove, want: "was removed"},
		"file replaced before locking": {during: func(path string) error {
			if err := os.Rename(path, path+".2"); err != nil {
				return err
			}
			return os.WriteFile(path, nil, 0o600)
		}, want: "was replaced"},
	} {
		t.Run(name, func(t *testing.T) {
			target := writeTargetBinary(t, "OLD")
			path := target + replacementSuffix + ".lock"
			writeWorldReadable(t, other(path))
			if tc.before != nil {
				if err := tc.before(path); err != nil {
					t.Fatal(err)
				}
			}
			_, err := acquireReplacementLockWith(target, func() {
				if tc.during != nil {
					if err := tc.during(path); err != nil {
						t.Error(err)
					}
				}
			})
			if err == nil {
				t.Fatal("the lock was accepted")
			}
			for _, want := range []string{tc.want, path, "delete it", "original unchanged"} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("err = %v, want %q", err, want)
				}
			}
			if info, err := os.Lstat(other(path)); err != nil || info.Mode().Perm() != worldReadable {
				t.Fatalf("the other file changed: %v, %v", info, err)
			}
		})
	}
}

// An update that ran before under another setup can leave a file others can open.
func TestReplacementLockTightensTheMode(t *testing.T) {
	target := writeTargetBinary(t, "OLD")
	path := target + replacementSuffix + ".lock"
	writeWorldReadable(t, path)
	unlock, err := acquireReplacementLock(target)
	if err != nil {
		t.Fatal(err)
	}
	unlock()
	if info, err := os.Lstat(path); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("lock file = %v, %v", info, err)
	}
}

func TestLocksUnsupported(t *testing.T) {
	for _, err := range []error{syscall.EOPNOTSUPP, syscall.ENOSYS, syscall.EINVAL, syscall.ENOLCK} {
		if !locksUnsupported(err) {
			t.Errorf("%v stops the update", err)
		}
	}
	for _, err := range []error{syscall.EIO, syscall.EBADF} {
		if locksUnsupported(err) {
			t.Errorf("%v lets the update go on without a lock", err)
		}
	}
}

var worldReadable = os.FileMode(0o644)

func writeWorldReadable(t *testing.T, path string) {
	t.Helper()
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, worldReadable); err != nil {
		t.Fatal(err)
	}
}
