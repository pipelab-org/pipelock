// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package sandbox

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

// auditReachLinks rejects a logging.file that is not a regular file with one
// directory entry. The parent checks this when it opens the file; the child
// checks again after late grants exist and before it confines itself.
func auditReachLinks(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("stat logging.file: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return errors.New("set logging.file to a canonical path outside sandbox filesystem grants")
	}
	if !info.Mode().IsRegular() {
		return errors.New("set logging.file to a private regular file without hard links")
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Nlink != 1 {
		return errors.New("set logging.file to a private regular file without hard links")
	}
	return nil
}
