// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package recorder

import (
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// ReserveFileSpace allocates blocks without extending the signed JSONL file.
// A free-space query cannot keep another writer from spending the same blocks.
func ReserveFileSpace(f *os.File, start, length int64) error {
	return unix.Fallocate(int(f.Fd()), unix.FALLOC_FL_KEEP_SIZE, start, length)
}

// A size or count rotation may be due before a pending outcome. Its sequence
// is not known yet. Keep the preallocated inode unnamed until the normal
// rotation path assigns the next sequence. Closing it discards unused space.
func newSpare(dir string) (*os.File, error) {
	fd, err := unix.Open(filepath.Clean(dir), unix.O_TMPFILE|unix.O_WRONLY|unix.O_CLOEXEC|unix.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), dir), nil
}

func linkSpare(f *os.File, path string) error {
	return unix.Linkat(int(f.Fd()), "", unix.AT_FDCWD, path, unix.AT_EMPTY_PATH)
}
