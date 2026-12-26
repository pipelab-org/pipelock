// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package setup

import (
	"path/filepath"

	"golang.org/x/sys/windows"
)

// Create an exclusive, empty marker for the duration of this command. CREATE_NEW
// never opens an existing file. Only the new file gets delete-on-close.
func lockPiDirectory(dir string) (func(), error) {
	path, err := windows.UTF16PtrFromString(filepath.Join(dir, ".pipelock-pi.lock"))
	if err != nil {
		return nil, err
	}
	handle, err := windows.CreateFile(path, windows.GENERIC_WRITE|windows.DELETE, 0, nil, windows.CREATE_NEW,
		windows.FILE_ATTRIBUTE_TEMPORARY|windows.FILE_FLAG_DELETE_ON_CLOSE|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, err
	}
	return func() { _ = windows.CloseHandle(handle) }, nil
}
