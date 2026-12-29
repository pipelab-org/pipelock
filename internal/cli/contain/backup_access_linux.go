// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package contain

import (
	"bytes"
	"errors"
	"slices"
	"strings"

	"golang.org/x/sys/unix"
)

// Equal mode bits can hide different named readers. Compare the visible
// extended attributes, including POSIX access ACLs and security labels.
// If the comparison is inconclusive, preserve both files by rotating the
// backup as usual. Never copy permissions from one file to another.
func sameBackupAttributes(live, backup string) bool {
	names, ok := backupAttributeNames(live)
	if !ok {
		return false
	}
	other, ok := backupAttributeNames(backup)
	if !ok || !slices.Equal(names, other) {
		return false
	}
	for _, name := range names {
		a, ok := backupAttribute(live, name)
		if !ok {
			return false
		}
		b, ok := backupAttribute(backup, name)
		if !ok || !bytes.Equal(a, b) {
			return false
		}
	}
	return true
}

func backupAttributeNames(path string) ([]string, bool) {
	raw, ok := backupAttribute(path, "")
	if !ok || len(raw) == 0 {
		return nil, ok
	}
	names := strings.Split(strings.TrimSuffix(string(raw), "\x00"), "\x00")
	slices.Sort(names)
	return names, true
}

// An empty name requests the NUL-separated list of names. Neither call
// follows a symlink. Don't retry a changing value or print its contents.
func backupAttribute(path, name string) ([]byte, bool) {
	read := func(dst []byte) (int, error) {
		if name == "" {
			return unix.Llistxattr(path, dst)
		}
		return unix.Lgetxattr(path, name, dst)
	}
	size, err := read(nil)
	if name == "" && errors.Is(err, unix.ENOTSUP) {
		return nil, true
	}
	if err != nil || size == 0 {
		return nil, err == nil
	}
	buf := make([]byte, size)
	n, err := read(buf)
	return buf, err == nil && n == size
}
