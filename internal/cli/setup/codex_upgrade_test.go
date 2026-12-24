// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package setup

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/mcpwrap"
)

func TestCodexInstallForeignUpgradeAndRefusal(t *testing.T) {
	for _, tc := range []struct {
		name   string
		args   []string
		want   []string
		refuse bool
	}{
		{"stdio", []string{"mcp", "proxy", "--", "node", "server.js"}, []string{"--env", "EXAMPLE_MODE", "--", "node", "server.js"}, false},
		{"upstream", []string{"mcp", "proxy", "--upstream", "https://api.vendor.example/mcp"}, []string{"--upstream", "https://api.vendor.example/mcp"}, false},
		{"sidecar", []string{"mcp", "proxy", "--header-file", "credentials.headers", "--upstream", "https://api.vendor.example/mcp"}, nil, true},
		{"missing upstream URL", []string{"mcp", "proxy", "--upstream", "--header-file"}, nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			exe, err := resolvePipelockBinary()
			if err != nil {
				t.Fatal(err)
			}
			servers := []codexMCPServer{
				{Name: "fresh", Transport: codexMCPTransport{Type: codexTransportStdio, Command: exe, Args: []string{"mcp", "proxy", "--", "node", "fresh.js"}}},
				{Name: "upgrading", Transport: codexMCPTransport{Type: codexTransportStdio, Command: foreignBinary, Args: tc.args, Env: map[string]string{"EXAMPLE_MODE": "local"}}},
			}
			list, err := json.Marshal(servers)
			if err != nil {
				t.Fatal(err)
			}
			bin, logPath := fakeCodex(t, string(list))
			before := codexEntry(t, "upgrading")
			freshBefore := codexEntry(t, "fresh")

			cfgPath := filepath.Join(t.TempDir(), "pipelock.yaml")
			if err := os.WriteFile(cfgPath, []byte("version: 1\nmode: balanced\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			cmd := newCodexTestRoot()
			cmd.SetArgs([]string{"codex", "install", "--codex-path", bin, "--config", cfgPath})
			var output bytes.Buffer
			cmd.SetOut(&output)
			cmd.SetErr(&output)
			installErr := cmd.Execute()
			assertCodexOnlyListed(t, logPath)
			if !reflect.DeepEqual(freshBefore, codexEntry(t, "fresh")) {
				t.Fatal("already wrapped server changed")
			}
			if tc.refuse {
				if !errors.Is(installErr, mcpwrap.ErrCannotNormalize) {
					t.Fatalf("install error = %v, want refusal; output: %s", installErr, output.String())
				}
				if !reflect.DeepEqual(before, codexEntry(t, "upgrading")) {
					t.Fatal("refusal modified a server")
				}
				return
			}
			if installErr != nil {
				t.Fatal(installErr)
			}
			want := append([]string{"mcp", "proxy", "--config", cfgPath}, tc.want...)
			if got := codexEntryArgs(t, "upgrading"); codexEntry(t, "upgrading")["command"] != exe || !slices.Equal(got, want) {
				t.Fatalf("upgraded args = %q, want %q", got, want)
			}
		})
	}
}

func TestPlanCodexForeignAuthRefused(t *testing.T) {
	for _, transport := range []codexMCPTransport{
		{HTTPHeaders: json.RawMessage(`{"X-Example-Auth":"test-only-value"}`)},
		{EnvHTTPHeaders: json.RawMessage(`{"X-Example-Auth":"EXAMPLE_AUTH"}`)},
		{BearerTokenEnvVar: "EXAMPLE_AUTH"},
	} {
		transport.Type = codexTransportStdio
		transport.Command = foreignBinary
		transport.Args = []string{"mcp", "proxy", "--upstream", "https://api.vendor.example/mcp"}
		plans, err := planCodexInstall([]codexMCPServer{{Name: "example", Transport: transport}}, "/current/proxy", "config.yaml")
		if !errors.Is(err, mcpwrap.ErrCannotNormalize) || plans != nil {
			t.Fatalf("ambiguous authentication produced a replacement plan: %v %v", plans, err)
		}
	}
}
