// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package contain

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"

	"golang.org/x/sys/unix"
)

func TestBackupUndoKeepsFileAccess(t *testing.T) {
	for _, tc := range []struct {
		name         string
		live, backup string
		wantReuse    bool
	}{
		{"ACL only on original", "acl", "", false},
		{"ACL only on backup", "", "acl", false},
		{"same ACL", "acl", "acl", true},
		{"different ACLs", "acl", "masked", false},
		{"same attribute name and size", "first", "other", false},
		{"same attribute", "first", "first", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env, _, _ := newFakeEnv(t)
			path := filepath.Join(t.TempDir(), "host.conf")
			paths := []string{path, path + ".bak"}
			var before [2]os.FileInfo
			for i, value := range []string{tc.live, tc.backup} {
				p := paths[i]
				mustWriteFile(t, p, "original")
				switch value {
				case "acl", "masked":
					if _, err := exec.LookPath("setfacl"); err != nil {
						t.Skip("setfacl not installed")
					}
					entry := "u:" + strconv.Itoa(os.Geteuid()) + ":r--"
					if value == "masked" {
						entry = "u:" + strconv.Itoa(os.Geteuid()) + ":---"
					}
					if out, code, err := realRunCommand(t.Context(), "setfacl", "-m", entry, p); err != nil || code != 0 {
						t.Skipf("ACL unavailable: %s (%d, %v)", out, code, err)
					}
				case "":
				default:
					if err := unix.Lsetxattr(p, "user.pipelock_test", []byte(value), 0); errors.Is(err, unix.ENOTSUP) {
						t.Skip("extended attributes unavailable")
					} else if err != nil {
						t.Fatal(err)
					}
				}
				// A named reader's mask and a plain group permission can look identical.
				if err := os.Chmod(p, 0o640); err != nil { // #nosec G302 -- temp files need identical group bits to exercise differing access lists.
					t.Fatal(err)
				}
				info, err := os.Lstat(p)
				if err != nil {
					t.Fatal(err)
				}
				before[i] = info
			}
			if before[0].Mode() != before[1].Mode() {
				t.Fatal("test setup requires identical mode bits")
			}
			if err := backupAndWrite(env, path, []byte("new"), 0o600); err != nil {
				t.Fatal(err)
			}
			if reused := len(backupArchives(t, path)) == 0; reused != tc.wantReuse {
				t.Errorf("backup reused = %t, want %t", reused, tc.wantReuse)
			}
			if err := restoreBackup(env, path); err != nil {
				t.Fatal(err)
			}
			assertFileContents(t, path, []byte("original"))
			if !tc.wantReuse {
				for i, p := range paths {
					info, err := os.Lstat(p)
					if err != nil || !os.SameFile(info, before[i]) {
						t.Errorf("did not restore original file at %s: %v", p, err)
					}
				}
			}
		})
	}
}

func TestBackupAttributeComparison(t *testing.T) {
	dir := t.TempDir()
	a, b := filepath.Join(dir, "a"), filepath.Join(dir, "b")
	mustWriteFile(t, a, "original")
	if sameBackupAttributes(a, b) || sameBackupAttributes(b, a) {
		t.Fatal("missing file treated as having matching attributes")
	}
	mustWriteFile(t, b, "original")
	for i, p := range []string{a, b} {
		for j := range 2 {
			n := strconv.Itoa((i + j) % 2)
			if err := unix.Lsetxattr(p, "user.test"+n, []byte(n), 0); errors.Is(err, unix.ENOTSUP) {
				t.Skip("extended attributes unavailable")
			} else if err != nil {
				t.Fatal(err)
			}
		}
	}
	if !sameBackupAttributes(a, b) {
		t.Fatal("identical attributes written in reverse order should match")
	}
	if _, ok := backupAttribute(a, "user.missing"); ok {
		t.Fatal("a missing value cannot confirm access")
	}
}
