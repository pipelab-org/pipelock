// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

//go:build linux || darwin

package hitl

import (
	"os"
	"testing"
)

func TestIsFileTerminalRejectsNonTerminalCharDevices(t *testing.T) {
	t.Parallel()
	check := func(name string, f *os.File, err error) {
		t.Helper()
		if err != nil {
			t.Skipf("open %s: %v", name, err)
		}
		got := isFileTerminal(f)
		_ = f.Close()
		if got {
			t.Errorf("isFileTerminal(%s) = true, want false", name)
		}
	}
	devNull, err := os.Open(os.DevNull)
	check(os.DevNull, devNull, err)
	devZero, err := os.Open("/dev/zero")
	check("/dev/zero", devZero, err)
	if isFileTerminal(nil) {
		t.Error("isFileTerminal(nil) = true, want false")
	}
}
