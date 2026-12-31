// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package contain

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestOpenNoFollowDirRejectsIntermediateSymlink(t *testing.T) {
	base := writableSymlinkFreeDir(t)
	realDir := filepath.Join(base, "real")
	if err := os.Mkdir(realDir, 0o750); err != nil {
		t.Fatal(err)
	}
	child := filepath.Join(realDir, "child")
	if err := os.Mkdir(child, 0o750); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(realDir, link); err != nil {
		t.Fatal(err)
	}
	relative := filepath.Join(base, "relative")
	if err := os.Symlink("real", relative); err != nil {
		t.Fatal(err)
	}

	opened, err := openNoFollowDir(child)
	if err != nil {
		t.Fatalf("real directory: %v", err)
	}
	opened.close()

	if _, err := openNoFollowDir(filepath.Join(link, "child")); err == nil {
		t.Fatal("absolute intermediate symlink was followed")
	}
	if _, err := openNoFollowDir(filepath.Join(relative, "child")); err == nil {
		t.Fatal("relative intermediate symlink was followed")
	}
}

func TestWalkNoSymlinkDir(t *testing.T) {
	base := writableSymlinkFreeDir(t)
	child := filepath.Join(base, "real", "child")
	if err := os.MkdirAll(child, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(base, "real", "file"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for name, target := range map[string]string{"absolute": filepath.Join(base, "real"), "relative": "real", "final": child} {
		if err := os.Symlink(target, filepath.Join(base, name)); err != nil {
			t.Fatal(err)
		}
	}
	root, err := os.Open(filepath.Clean(base))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	dirfd := int(root.Fd())
	fd, err := walkNoSymlinkDir(dirfd, "real/child")
	if err != nil {
		t.Fatalf("real directory: %v", err)
	}
	opened := os.NewFile(uintptr(fd), child)
	defer func() { _ = opened.Close() }()
	got, err := opened.Stat()
	if err != nil {
		t.Fatal(err)
	}
	want, err := os.Stat(child)
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(got, want) {
		t.Fatal("opened a different directory")
	}
	if _, err := opened.ReadDir(-1); err != nil {
		t.Errorf("final directory is not readable: %v", err)
	}
	for _, rel := range []string{"absolute/child", "relative/child", "final", "real/file", "real/missing", "real/../real", "real//child", "/real", "."} {
		if fd, err := walkNoSymlinkDir(dirfd, rel); err == nil {
			_ = unix.Close(fd)
			t.Errorf("opened %q", rel)
		}
	}
	if _, err := root.Stat(); err != nil {
		t.Errorf("closed the caller's directory: %v", err)
	}
}

func writableSymlinkFreeDir(t *testing.T) string {
	t.Helper()
	candidates := []string{t.TempDir(), "/var/tmp", "/dev/shm"}
	if home, err := os.UserHomeDir(); err == nil {
		candidates = append(candidates, home)
	}
	var reasons []string
	for _, dir := range candidates {
		if err := pathSymlink(dir); err != nil {
			reasons = append(reasons, dir+": "+err.Error())
			continue
		}
		sub, err := os.MkdirTemp(dir, "plk-nofollow-")
		if err != nil {
			reasons = append(reasons, dir+": "+err.Error())
			continue
		}
		t.Cleanup(func() { _ = os.RemoveAll(sub) })
		if err := pathSymlink(sub); err != nil {
			reasons = append(reasons, sub+": "+err.Error())
			continue
		}
		return sub
	}
	t.Fatalf("no writable directory without a symlink component: %s", strings.Join(reasons, "; "))
	return ""
}

func pathSymlink(path string) error {
	cleaned := filepath.Clean(path)
	if !filepath.IsAbs(cleaned) {
		return errors.New("path is not absolute")
	}
	cur := "/"
	rest := strings.TrimPrefix(cleaned, "/")
	for _, name := range strings.Split(rest, "/") {
		if name == "" {
			continue
		}
		cur = filepath.Join(cur, name)
		info, err := os.Lstat(cur)
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return errors.New("symlink component " + cur)
		}
	}
	return nil
}
