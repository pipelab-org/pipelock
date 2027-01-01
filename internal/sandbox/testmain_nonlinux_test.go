// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

//go:build !linux

package sandbox

import (
	"fmt"
	"os"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/testsocket"
)

func TestMain(m *testing.M) {
	shortTmpCleanup, err := testsocket.EnsureShortTempDir()
	if err != nil {
		shortTmpCleanup()
		fmt.Fprintf(os.Stderr, "pinning short test TMPDIR: %v\n", err)
		os.Exit(1)
	}
	code := m.Run()
	shortTmpCleanup()
	os.Exit(code)
}
