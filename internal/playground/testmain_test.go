// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package playground

import (
	"fmt"
	"os"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/testsocket"
)

func TestMain(m *testing.M) {
	cleanup, err := testsocket.EnsureShortTempDir()
	if err != nil {
		cleanup()
		fmt.Fprintf(os.Stderr, "pinning short test TMPDIR: %v\n", err)
		os.Exit(1)
	}
	code := m.Run()
	cleanup()
	os.Exit(code)
}
