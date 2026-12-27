// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package setup

import (
	"errors"

	"golang.org/x/sys/windows"
)

// Share mode zero makes the open handle exclusive. OPEN_ALWAYS reuses
// an idle marker without truncating it, including after an interruption.
func lockPiFile(name string) (func(), error) {
	path, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return nil, err
	}
	handle, err := windows.CreateFile(path, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil,
		windows.OPEN_ALWAYS, windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, err
	}
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(handle, &info); err != nil {
		_ = windows.CloseHandle(handle)
		return nil, err
	}
	if info.FileAttributes&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DIRECTORY) != 0 || info.FileSizeHigh != 0 || info.FileSizeLow != 0 {
		_ = windows.CloseHandle(handle)
		return nil, errors.New("expected an empty regular lock file")
	}
	return func() { _ = windows.CloseHandle(handle) }, nil
}
