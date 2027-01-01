// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/testsocket"
)

// TestMain isolates the rules directory for the cli package's tests so they
// don't inherit whatever rule bundles the developer has installed under
// ~/.local/share/pipelock/rules/. Without this, tests that exercise
// rules.MergeIntoConfig pick up the operator's installed bundles and fail
// when a bundle's min_pipelock requirement exceeds the dev-build version
// constant ("0.0.0-dev.unknown" from cliutil/version.go) - a coupling between the
// test binary and the developer's machine state.
//
// XDG_DATA_HOME must be an absolute path: rules.ResolveRulesDir only
// honors it when filepath.IsAbs returns true (merge.go:21). A relative
// $TMPDIR would silently fall back to $HOME and defeat the isolation.
func TestMain(m *testing.M) {
	// This binary re-execs itself to exercise CLI stream routing against a real
	// process. When that environment variable is set it runs the CLI and exits
	// rather than running the suite. See stdout_routing_test.go.
	runCLIHelper()

	shortTmpCleanup, err := testsocket.EnsureShortTempDir()
	if err != nil {
		shortTmpCleanup()
		_, _ = fmt.Fprintf(os.Stderr, "TestMain: pin short TMPDIR: %v\n", err)
		os.Exit(1)
	}

	tmp, err := os.MkdirTemp("", "pipelock-cli-test-xdg-*")
	if err != nil {
		shortTmpCleanup()
		_, _ = fmt.Fprintf(os.Stderr, "TestMain: create temp dir: %v\n", err)
		os.Exit(1)
	}
	dataHome, err := filepath.Abs(tmp)
	if err != nil {
		_ = os.RemoveAll(tmp)
		shortTmpCleanup()
		_, _ = fmt.Fprintf(os.Stderr, "TestMain: resolve absolute path: %v\n", err)
		os.Exit(1)
	}
	if err := os.Setenv("XDG_DATA_HOME", dataHome); err != nil {
		_ = os.RemoveAll(tmp)
		shortTmpCleanup()
		_, _ = fmt.Fprintf(os.Stderr, "TestMain: set XDG_DATA_HOME: %v\n", err)
		os.Exit(1)
	}
	// Read-only commands describe the saved config when none is named. Tests
	// must not pick up the developer's own; discovery tests opt back in.
	resolveInspectionConfig = func(path string) (string, error) { return path, nil }
	code := m.Run()
	_ = os.RemoveAll(tmp)
	shortTmpCleanup()
	os.Exit(code)
}
