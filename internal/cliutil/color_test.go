// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package cliutil

import (
	"os"
	"testing"
)

func TestStderrIsTerminalRejectsNullDevice(t *testing.T) {
	devNull, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = devNull.Close() })
	original := os.Stderr
	t.Cleanup(func() { os.Stderr = original })
	os.Stderr = devNull
	if StderrIsTerminal() {
		t.Fatal("the null device is not an interactive terminal")
	}
}
