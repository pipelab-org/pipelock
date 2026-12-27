// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package recorder

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// ReserveFileSpace allocates blocks without extending the signed JSONL file.
// A free-space query cannot keep another writer from spending the same blocks.
func ReserveFileSpace(f *os.File, start, length int64) error {
	for {
		// The runtime's own signals can interrupt a large allocation.
		err := unix.Fallocate(int(f.Fd()), unix.FALLOC_FL_KEEP_SIZE, start, length)
		if !errors.Is(err, unix.EINTR) {
			return err
		}
	}
}

// A size or count rotation may be due before a pending outcome. Its sequence
// is not known yet. Keep the preallocated inode unnamed until the normal
// rotation path assigns the next sequence. Closing it discards unused space.
func newSpare(dir string) (*os.File, error) {
	fd, err := unix.Open(filepath.Clean(dir), unix.O_TMPFILE|unix.O_WRONLY|unix.O_CLOEXEC|unix.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), dir)
	// Refuse now if linking could not find the file at rotation, when the
	// action it backs has already been sent.
	info, err := f.Stat()
	if err == nil {
		var linked os.FileInfo
		if linked, err = os.Stat(spareLink(f)); err == nil && !os.SameFile(info, linked) {
			err = errors.New("descriptor path names another file")
		}
	}
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("link through /proc: %w", err)
	}
	return f, nil
}

func spareLink(f *os.File) string { return fmt.Sprintf("/proc/self/fd/%d", f.Fd()) }

// linkSpare names the file through /proc. Linking the descriptor directly
// with AT_EMPTY_PATH needs CAP_DAC_READ_SEARCH on many supported kernels.
func linkSpare(f *os.File, path string) error {
	return unix.Linkat(unix.AT_FDCWD, spareLink(f), unix.AT_FDCWD, path, unix.AT_SYMLINK_FOLLOW)
}

// ReleaseReservation returns unwritten blocks on an exclusively owned file.
// Never release bytes below the current file size, even on a stale request.
func ReleaseReservation(f *os.File, start, end int64) error {
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if start < info.Size() || end <= start {
		return os.ErrInvalid
	}
	if start == info.Size() {
		return f.Truncate(start)
	}
	return unix.Fallocate(int(f.Fd()), unix.FALLOC_FL_PUNCH_HOLE|unix.FALLOC_FL_KEEP_SIZE, start, end-start)
}
