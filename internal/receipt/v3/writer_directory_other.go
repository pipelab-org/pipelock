// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package v3

import "os"

func syncWriterDirectoryParent(parent string, _ bool, syncDir func(string) error) error {
	return syncDir(parent)
}

func syncOpenedWriterEvidence(file *os.File) error { return file.Sync() }

func createWriterTemp(dir, pattern string) (*os.File, error) { return os.CreateTemp(dir, pattern) }
