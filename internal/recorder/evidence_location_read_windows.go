// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package recorder

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

func openEvidenceLocationDirectory(location EvidenceLocation) (*os.File, error) {
	if err := validateEvidenceLocation(location); err != nil {
		return nil, err
	}
	root, err := filepath.Abs(filepath.Clean(location.Root))
	if err != nil {
		return nil, fmt.Errorf("resolve evidence root: %w", err)
	}
	anchor := filepath.VolumeName(root) + string(filepath.Separator)
	parts := strings.Split(strings.TrimPrefix(root, anchor), string(filepath.Separator))
	parts = append(parts, strings.Split(filepath.FromSlash(location.ID), string(filepath.Separator))...)
	remaining := 0
	for _, part := range parts {
		if part != "" && part != "." {
			remaining++
		}
	}
	pointer, err := windows.UTF16PtrFromString(anchor)
	if err != nil {
		return nil, err
	}
	access := uint32(windows.FILE_TRAVERSE | windows.FILE_READ_ATTRIBUTES | windows.SYNCHRONIZE)
	if remaining == 0 {
		access = windows.GENERIC_READ
	}
	handle, err := windows.CreateFile(pointer, access, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, fmt.Errorf("open evidence volume: %w", err)
	}
	current := os.NewFile(uintptr(handle), anchor)
	if current == nil {
		_ = windows.CloseHandle(handle)
		return nil, errors.New("open evidence root: invalid handle")
	}
	if err := validateWindowsHandle(current, true); err != nil {
		_ = current.Close()
		return nil, fmt.Errorf("validate evidence root: %w", err)
	}
	// A full-path CreateFile can follow a replaced ancestor even with
	// FILE_FLAG_OPEN_REPARSE_POINT. Walk root and location from the volume
	// handle, rejecting every reparse point through openWindowsRelative.
	for _, part := range parts {
		if part == "" || part == "." {
			continue
		}
		remaining--
		next, openErr := openWindowsRelative(current, part, true, remaining == 0, filepath.Join(root, filepath.FromSlash(location.ID)))
		_ = current.Close()
		if openErr != nil {
			return nil, fmt.Errorf("open evidence location component %q: %w", part, openErr)
		}
		current = next
	}
	return current, nil
}

// openEvidenceFileIn opens a regular file by base name in a directory that
// openEvidenceLocationDirectory opened.
func openEvidenceFileIn(directory *os.File, name string) (*os.File, os.FileInfo, error) {
	if name != filepath.Base(name) || name == "." || name == ".." {
		return nil, nil, errors.New("evidence filename must be a base name")
	}
	file, err := openWindowsRelative(directory, name, false, true, filepath.Join(directory.Name(), name))
	if err != nil {
		return nil, nil, fmt.Errorf("open evidence file %q: %w", name, err)
	}
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		_ = file.Close()
		return nil, nil, errors.New("opened evidence file is non-regular")
	}
	return file, info, nil
}

type windowsFileAttributeTagInfo struct {
	FileAttributes uint32
	ReparseTag     uint32
}

func validateWindowsHandle(file *os.File, wantDirectory bool) error {
	var tagInfo windowsFileAttributeTagInfo
	if err := windows.GetFileInformationByHandleEx(
		windows.Handle(file.Fd()),
		windows.FileAttributeTagInfo,
		(*byte)(unsafe.Pointer(&tagInfo)),
		uint32(unsafe.Sizeof(tagInfo)),
	); err != nil {
		return err
	}
	if tagInfo.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return errors.New("opened evidence path is a reparse point")
	}
	info, err := file.Stat()
	if err != nil {
		return err
	}
	if wantDirectory && !info.IsDir() {
		return errors.New("opened evidence path is not a directory")
	}
	if !wantDirectory && !info.Mode().IsRegular() {
		return errors.New("opened evidence path is not a regular file")
	}
	return nil
}

func openWindowsRelative(parent *os.File, name string, directory, readAccess bool, displayPath string) (*os.File, error) {
	objectName, err := windows.NewNTUnicodeString(name)
	if err != nil {
		return nil, err
	}
	attributes := windows.OBJECT_ATTRIBUTES{
		RootDirectory: windows.Handle(parent.Fd()),
		ObjectName:    objectName,
		Attributes:    windows.OBJ_CASE_INSENSITIVE | windows.OBJ_DONT_REPARSE,
	}
	attributes.Length = uint32(unsafe.Sizeof(attributes))
	options := uint32(windows.FILE_OPEN_REPARSE_POINT | windows.FILE_SYNCHRONOUS_IO_NONALERT)
	if directory {
		options |= windows.FILE_DIRECTORY_FILE
	} else {
		options |= windows.FILE_NON_DIRECTORY_FILE
	}
	var handle windows.Handle
	var status windows.IO_STATUS_BLOCK
	access := uint32(windows.FILE_TRAVERSE | windows.FILE_READ_ATTRIBUTES | windows.SYNCHRONIZE)
	if readAccess {
		access = windows.FILE_GENERIC_READ
	}
	err = windows.NtCreateFile(
		&handle,
		access,
		&attributes,
		&status,
		nil,
		0,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		windows.FILE_OPEN,
		options,
		0,
		0,
	)
	if err != nil {
		// A raw NTSTATUS never matches fs.ErrNotExist, so a missing optional
		// file would read as damage. The Win32 code keeps that meaning.
		var ntStatus windows.NTStatus
		if errors.As(err, &ntStatus) {
			// Win32 reports a directory in a file's place as access denied, which
			// would downgrade replaced evidence to evidence that can't be read.
			if ntStatus == windows.STATUS_FILE_IS_A_DIRECTORY {
				return nil, errors.New("evidence path is a directory, not a regular file")
			}
			return nil, ntStatus.Errno()
		}
		return nil, err
	}
	file := os.NewFile(uintptr(handle), displayPath)
	if file == nil {
		_ = windows.CloseHandle(handle)
		return nil, errors.New("open evidence path: invalid handle")
	}
	if err := validateWindowsHandle(file, directory); err != nil {
		_ = file.Close()
		return nil, err
	}
	return file, nil
}
