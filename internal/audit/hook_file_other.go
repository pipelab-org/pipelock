// Copyright 2026 Pipelab
// SPDX-License-Identifier: Apache-2.0

//go:build !unix

package audit

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
)

func openHookAuditFile(cleanPath string) (*os.File, error) {
	info, err := os.Lstat(cleanPath)
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return nil, fmt.Errorf("check audit log: %w", err)
	case info.Mode()&os.ModeSymlink != 0:
		return nil, errors.New("audit log must not be a symbolic link")
	case !info.Mode().IsRegular():
		return nil, errors.New("audit log is not a regular file")
	}
	file, err := os.OpenFile(cleanPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open audit log: %w", err)
	}
	openInfo, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return nil, fmt.Errorf("check audit log: %w", err)
	}
	if !openInfo.Mode().IsRegular() {
		_ = file.Close()
		return nil, errors.New("audit log is not a regular file")
	}
	return file, nil
}
