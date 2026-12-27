// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package setup

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestMain(m *testing.M) {
	// Global hook tests must never edit the caller's Claude settings.
	if err := os.Unsetenv("CLAUDE_CONFIG_DIR"); err != nil {
		panic(err)
	}
	dir, err := os.MkdirTemp("", "pipelock-setup-test-config-*")
	if err != nil {
		panic(err)
	}
	cfgPath := filepath.Join(dir, "pipelock.yaml")
	if err := os.WriteFile(cfgPath, []byte("mode: balanced\n"), 0o600); err != nil {
		panic(err)
	}
	if err := os.Setenv("PIPELOCK_CONFIG", cfgPath); err != nil {
		panic(err)
	}
	// Hook tests must not load installed bundles or share their freshness state.
	// Set this before m.Run so parallel rows need no process environment changes.
	if err := os.Setenv("XDG_DATA_HOME", dir); err != nil {
		panic(err)
	}
	// The stubbed user service manager is available even on headless hosts.
	// Tests of an absent session explicitly clear this variable.
	if err := os.Setenv("XDG_RUNTIME_DIR", dir); err != nil {
		panic(err)
	}
	// Each init command needs its own auditor directory. Sharing one directory
	// makes independent test configs look like attempts to replace a durable
	// auditor target, which is precisely what production must reject.
	initUserConfigDir = func() (string, error) { return filepath.Join(dir, "init-user-config"), nil }
	evidenceAuditorUserConfigDir = func() (string, error) { return os.MkdirTemp(dir, "user-config-") }
	evidenceAuditorExecutable = func() (string, error) { return "/usr/bin/pipelock", nil }
	evidenceAuditorSystemctl = func(_ context.Context, _ systemctlOp) error { return nil }

	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}
