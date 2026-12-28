// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package setup

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"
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

func TestMCPInstallersRefuseManagedMetrics(t *testing.T) {
	t.Chdir(t.TempDir())
	t.Setenv("CODEX_HOME", t.TempDir())
	policy := filepath.Join(t.TempDir(), "managed.yaml")
	if err := os.WriteFile(policy, []byte("metrics_listen: 127.0.0.1:9091\ncontainment:\n  metrics_exposure:\n    owner: private-owner\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name             string
		cmd              *cobra.Command
		args             []string
		target, original string
	}{
		// The refusal comes before Codex runs, so this only has to exist.
		{"codex", CodexCmd(), []string{"install", "--dry-run", "--codex-path", policy}, "", ""},
		{"jetbrains", JetbrainsCmd(), []string{"install", "--project"}, filepath.Join(".junie", "mcp", "mcp.json"), `{"mcpServers":{"demo":{"command":"demo"}}}`},
		{"vscode", VscodeCmd(), []string{"install", "--project"}, filepath.Join(".vscode", "mcp.json"), `{"servers":{"demo":{"command":"demo"}}}`},
		{"cline", ClineCmd(), []string{"install", "--path", "cline.json"}, "cline.json", `{"mcpServers":{"demo":{"command":"demo"}}}`},
		{"zed", ZedCmd(), []string{"install", "--path", "settings.json"}, "settings.json", `{"context_servers":{"demo":{"command":"demo"}}}`},
		{"opencode", OpenCodeCmd(), []string{"install", "--path", "opencode.json"}, "opencode.json", `{"mcp":{"demo":{"type":"local","command":["demo"]}}}`},
		{"continue", ContinueCmd(), []string{"install", "--path", "config.yaml", "--mcp-dir", "blocks"}, "config.yaml", "mcpServers:\n  - name: demo\n    command: demo\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.target != "" {
				if err := os.MkdirAll(filepath.Dir(tc.target), 0o750); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(tc.target, []byte(tc.original), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			tc.cmd.SetOut(io.Discard)
			tc.cmd.SetErr(io.Discard)
			tc.cmd.SetArgs(append(tc.args, "--config", policy))
			if err := tc.cmd.Execute(); err == nil || !strings.Contains(err.Error(), "standalone MCP wrappers cannot enforce") {
				t.Errorf("expected the managed metrics refusal, got %v", err)
			}
			if tc.target != "" {
				if got, err := os.ReadFile(filepath.Clean(tc.target)); err != nil || string(got) != tc.original {
					t.Errorf("refused install changed %s: %v", tc.target, err)
				}
			}
		})
	}
}
