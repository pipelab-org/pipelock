// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package v3

import (
	"errors"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
)

func syncWriterDirectoryParent(parent string, created bool, syncDir func(string) error) error {
	// A directory we just created changed its parent, so every flush failure
	// is fatal. Existing ancestors need not grant us write access to the
	// volume root: without FILE_ADD_SUBDIRECTORY we could not create their
	// child directory. Probe access separately; never suppress a flush error.
	if !created {
		info, err := os.Stat(parent)
		if err != nil {
			return err
		}
		if !info.IsDir() {
			return errors.New("receipt directory parent is not a directory")
		}
		name, err := windows.UTF16PtrFromString(parent)
		if err != nil {
			return err
		}
		h, err := windows.CreateFile(name, windows.FILE_APPEND_DATA,
			windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
			nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
		if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
			return nil
		}
		if err != nil {
			return err
		}
		if err := windows.CloseHandle(h); err != nil {
			return err
		}
	}
	return syncDir(parent)
}

func syncOpenedWriterEvidence(file *os.File) error {
	// A verifier opens read-only. FlushFileBuffers needs a write-capable
	// handle, but reopening must not flush a different file swapped by name.
	before, err := file.Stat()
	if err != nil {
		return err
	}
	writable, err := os.OpenFile(filepath.Clean(file.Name()), os.O_RDWR, 0)
	if err != nil {
		return err
	}
	defer func() { _ = writable.Close() }()
	after, err := writable.Stat()
	if err != nil {
		return err
	}
	if !os.SameFile(before, after) {
		return errors.New("receipt evidence changed before flush")
	}
	return writable.Sync()
}

func createWriterTemp(dir, pattern string) (*os.File, error) {
	original, err := os.CreateTemp(dir, pattern)
	if err != nil {
		return nil, err
	}
	path := original.Name()
	var replacement *os.File
	defer func() {
		_ = original.Close()
		if replacement == nil {
			_ = os.Remove(path)
		}
	}()
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(name, windows.GENERIC_READ|windows.GENERIC_WRITE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return nil, err
	}
	opened := os.NewFile(uintptr(h), path)
	before, beforeErr := original.Stat()
	after, afterErr := opened.Stat()
	if beforeErr != nil || afterErr != nil || !os.SameFile(before, after) {
		_ = opened.Close()
		return nil, errors.Join(errors.New("receipt temporary file changed while reopening"), beforeErr, afterErr)
	}
	if err := original.Close(); err != nil {
		_ = opened.Close()
		return nil, err
	}
	replacement = opened
	return replacement, nil
}
