// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package selfupdate

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

func replaceBinary(tmpPath, target string) error {
	if err := os.Rename(tmpPath, target); err != nil {
		return fmt.Errorf("original unchanged: %w", err)
	}
	return nil
}

// CleanupOnStart is a no-op on systems that can replace a running executable.
func CleanupOnStart(_ io.Writer) {}

// acquireReplacementLock keeps two updates of one install from interleaving. It
// locks the directory that holds the binary, so no lock file is left behind. A
// filesystem that can't lock a directory still allows the update: the replacement
// itself is atomic, and the next release repeats every revocation.
func acquireReplacementLock(target string) (func(), error) {
	dir, err := os.Open(filepath.Dir(target))
	if err != nil {
		return nil, fmt.Errorf("opening self-update lock; original unchanged: %w", err)
	}
	err = syscall.Flock(int(dir.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
	if errors.Is(err, syscall.EWOULDBLOCK) {
		_ = dir.Close()
		return nil, fmt.Errorf("%w; retry after it finishes; original unchanged", errReplacementBusy)
	}
	return func() { _ = dir.Close() }, nil
}

func checkReplacementReady(_ string) error { return nil }

func restoreBinary(tmpPath, target string) error { return replaceBinary(tmpPath, target) }
