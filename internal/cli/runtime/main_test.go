// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package runtime

import (
	"os"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/sandbox"
	"github.com/luckyPipewrench/pipelock/internal/testposture"
	"github.com/luckyPipewrench/pipelock/internal/testsocket"
)

// TestMain isolates this package's tests from the host's containment posture
// state. Server and guard construction here call posturebinding.LoadRuntime;
// testposture.PinAbsent documents why an absent proof is the state under test.
func TestMain(m *testing.M) {
	// Real sandbox tests re-execute this binary as the sandbox init. Handle
	// those entries before test setup, as the CLI entry point does.
	if sandbox.IsInitMode() {
		sandbox.RunInit()
		return
	}
	if sandbox.IsStandaloneInitMode() {
		sandbox.RunStandaloneInit()
		return
	}

	shortTmpCleanup, err := testsocket.EnsureShortTempDir()
	if err != nil {
		shortTmpCleanup()
		panic(err)
	}

	cleanup, err := testposture.PinAbsent()
	if err != nil {
		cleanup()
		shortTmpCleanup()
		panic(err)
	}

	code := m.Run()
	cleanup()
	shortTmpCleanup()
	os.Exit(code)
}
