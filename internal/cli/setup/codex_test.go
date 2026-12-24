// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package setup

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

const (
	pipelockBin    = "/usr/local/bin/pipelock"
	pipelockBinAlt = "/opt/pipelock/bin/pipelock"
	cfgPath        = "/etc/pipelock/cfg.yaml"
	osWindows      = "windows"
)

// writeShellScript writes a shell-script fixture to t.TempDir(). G306 wants
// ≤0o600, but a shell script needs the owner-execute bit. Helper localizes
// the suppression.
func writeShellScript(t *testing.T, path, content string) {
	t.Helper()
	//nolint:gosec // G306: test fixture under t.TempDir(); exec bit needed for fork+exec
	if err := os.WriteFile(path, []byte(content), 0o700); err != nil {
		t.Fatalf("writing %s: %v", path, err)
	}
}

func codexBoolPtr(v bool) *bool {
	return &v
}

func TestParseCodexMCPList(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		want    []codexMCPServer
		wantErr bool
	}{
		{
			name:  "empty input is empty list",
			input: "",
			want:  nil,
		},
		{
			name:  "whitespace-only input is empty list",
			input: "   \n\t  ",
			want:  nil,
		},
		{
			name: "single stdio server with env",
			input: `[{
				"name": "claude-peers",
				"enabled": true,
				"transport": {
					"type": "stdio",
					"command": "/usr/local/bin/pipelock",
					"args": ["mcp", "proxy", "--env", "TOKEN", "--", "/usr/bin/bun", "server.ts"],
					"env": {"TOKEN": "abc"}
				}
			}]`,
			want: []codexMCPServer{{
				Name:    "claude-peers",
				Enabled: codexBoolPtr(true),
				Transport: codexMCPTransport{
					Type:    "stdio",
					Command: "/usr/local/bin/pipelock",
					Args:    []string{"mcp", "proxy", "--env", "TOKEN", "--", "/usr/bin/bun", "server.ts"},
					Env:     map[string]string{"TOKEN": "abc"},
				},
			}},
		},
		{
			name:    "malformed JSON returns error",
			input:   `[{"name":`,
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parseCodexMCPList([]byte(tt.input))
			if tt.wantErr {
				if err == nil {
					t.Fatalf("expected error, got nil")
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("got %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestCodexMCPListCommandStreams(t *testing.T) {
	if runtime.GOOS == osWindows {
		t.Skip("shell helper not supported on Windows")
	}

	const validList = `[{"name":"demo","transport":{"type":"stdio","command":"node"}}]`
	tests := []struct {
		name       string
		stdout     string
		stderr     string
		exitCode   int
		wantErr    bool
		wantErrSub string
		wantNames  []string
	}{
		{
			name:      "valid stdout ignores stderr warning",
			stdout:    validList,
			stderr:    "warning: helper alias is unavailable",
			wantNames: []string{"demo"},
		},
		{
			name:       "malformed stdout remains an error",
			stdout:     `[{"name":`,
			stderr:     "warning: helper alias is unavailable",
			wantErr:    true,
			wantErrSub: "parsing codex mcp list JSON",
		},
		{
			name:       "nonzero command withholds stderr diagnostic",
			stdout:     validList,
			stderr:     "Error: Codex configuration is unavailable",
			exitCode:   1,
			wantErr:    true,
			wantErrSub: "parser details withheld",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			codexBin := filepath.Join(dir, "codex")
			script := fmt.Sprintf(`#!/bin/sh
printf '%%s' %q
printf '%%s' %q >&2
exit %d
`, tt.stdout, tt.stderr, tt.exitCode)
			writeShellScript(t, codexBin, script)

			servers, err := codexMCPList(context.Background(), codexBin)
			if tt.wantErr {
				if err == nil {
					t.Fatal("expected error, got nil")
				}
				if !strings.Contains(err.Error(), tt.wantErrSub) {
					t.Errorf("error = %v, want it to contain %q", err, tt.wantErrSub)
				}
				return
			}
			if err != nil {
				t.Fatalf("codexMCPList: %v", err)
			}
			gotNames := make([]string, 0, len(servers))
			for _, server := range servers {
				gotNames = append(gotNames, server.Name)
			}
			if !reflect.DeepEqual(gotNames, tt.wantNames) {
				t.Errorf("server names = %v, want %v", gotNames, tt.wantNames)
			}
		})
	}
}

func TestClassifyCodexWrapper(t *testing.T) {
	// The binary that is genuinely mediating is the one running this test, since
	// that is what an install writes into the config. A path merely NAMED pipelock
	// is not: that basename check was the bypass this replaced.
	self, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}

	for _, tc := range []struct {
		name   string
		server codexMCPServer
		want   wrapperState
	}{
		{
			name: "this binary with the proxy subcommand is mediated",
			server: codexMCPServer{Transport: codexMCPTransport{
				Type: "stdio", Command: self,
				Args: []string{"mcp", "proxy", "--", "node", "x.js"},
			}},
			want: stateSelf,
		},
		{
			name: "a binary merely named pipelock is a foreign wrapper, never mediated",
			server: codexMCPServer{Transport: codexMCPTransport{
				Type: "stdio", Command: "/usr/local/bin/pipelock",
				Args: []string{"mcp", "proxy", "--", "node", "x.js"},
			}},
			want: stateForeignWrapper,
		},
		{
			name: "an attacker binary named pipelock in the project is a foreign wrapper",
			server: codexMCPServer{Transport: codexMCPTransport{
				Type: "stdio", Command: "./tools/pipelock",
				Args: []string{"mcp", "proxy", "--", "whoami"},
			}},
			want: stateForeignWrapper,
		},
		{
			name: "this binary with the wrong subcommand is not a wrapper",
			server: codexMCPServer{Transport: codexMCPTransport{
				Type: "stdio", Command: self,
				Args: []string{"run", "--config", "x.yaml"},
			}},
			want: stateNotWrapper,
		},
		{
			name: "a path containing pipelock as a substring is a foreign wrapper",
			server: codexMCPServer{Transport: codexMCPTransport{
				Type: "stdio", Command: "/some/path/with-pipelock-in-name/run.sh",
				Args: []string{"mcp", "proxy"},
			}},
			want: stateForeignWrapper,
		},
		{
			name: "a URL transport is not a wrapper",
			server: codexMCPServer{Transport: codexMCPTransport{
				Type: "streamable_http", URL: "https://api.vendor.example/mcp",
			}},
			want: stateNotWrapper,
		},
		{
			name: "too-short args are not a wrapper",
			server: codexMCPServer{Transport: codexMCPTransport{
				Type: "stdio", Command: self, Args: []string{"mcp"},
			}},
			want: stateNotWrapper,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := classifyCodexWrapper(tc.server); got != tc.want {
				t.Fatalf("classifyCodexWrapper = %v, want %v", got, tc.want)
			}
			// Only this binary may be skipped by an installer; a foreign wrapper
			// must still be restorable so an upgrade can remove it.
			if got := isCodexWrappedBySelf(tc.server); got != (tc.want == stateSelf) {
				t.Fatalf("isCodexWrappedBySelf = %v, want %v", got, tc.want == stateSelf)
			}
			if got := isCodexRestorableWrapper(tc.server); got != (tc.want != stateNotWrapper) {
				t.Fatalf("isCodexRestorableWrapper = %v, want %v", got, tc.want != stateNotWrapper)
			}
		})
	}
}

func TestWrapCodexArgs(t *testing.T) {
	tests := []struct {
		name       string
		origCmd    string
		origArgs   []string
		env        map[string]string
		configFile string
		want       []string
	}{
		{
			name:     "no env, no config",
			origCmd:  "node",
			origArgs: []string{"server.js"},
			want:     []string{"mcp", "proxy", "--", "node", "server.js"},
		},
		{
			name:       "with config",
			origCmd:    "node",
			origArgs:   []string{"server.js"},
			configFile: cfgPath,
			want:       []string{"mcp", "proxy", "--config", cfgPath, "--", "node", "server.js"},
		},
		{
			name:     "with env keys, sorted deterministically",
			origCmd:  "node",
			origArgs: []string{"server.js"},
			env:      map[string]string{"BANANA": "y", "APPLE": "x"},
			want:     []string{"mcp", "proxy", "--env", "APPLE", "--env", "BANANA", "--", "node", "server.js"},
		},
		{
			name:       "config + env + args together",
			origCmd:    "/usr/bin/bun",
			origArgs:   []string{"--quiet", "server.ts"},
			env:        map[string]string{"TOKEN": "x"},
			configFile: cfgPath,
			want:       []string{"mcp", "proxy", "--config", cfgPath, "--env", "TOKEN", "--", "/usr/bin/bun", "--quiet", "server.ts"},
		},
		{
			name:    "no orig args, just command",
			origCmd: "/bin/foo",
			want:    []string{"mcp", "proxy", "--", "/bin/foo"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := wrapCodexArgs(tt.origCmd, tt.origArgs, tt.env, tt.configFile)
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("got %v, want %v", got, tt.want)
			}
		})
	}
}

func TestWrapCodexURL(t *testing.T) {
	got := wrapCodexURL("https://example.com/mcp", "")
	want := []string{"mcp", "proxy", "--upstream", "https://example.com/mcp"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}

	gotCfg := wrapCodexURL("https://example.com/mcp", cfgPath)
	wantCfg := []string{"mcp", "proxy", "--config", cfgPath, "--upstream", "https://example.com/mcp"}
	if !reflect.DeepEqual(gotCfg, wantCfg) {
		t.Errorf("got %v, want %v", gotCfg, wantCfg)
	}
}

func TestUnwrapCodexArgs(t *testing.T) {
	tests := []struct {
		name        string
		args        []string
		wantCmd     string
		wantArgs    []string
		wantURL     string
		wantErr     bool
		errContains string
	}{
		{
			name:     "stdio: just command after separator",
			args:     []string{"mcp", "proxy", "--", "/bin/foo"},
			wantCmd:  "/bin/foo",
			wantArgs: []string{},
		},
		{
			name:     "stdio: command + args",
			args:     []string{"mcp", "proxy", "--", "node", "server.js", "--quiet"},
			wantCmd:  "node",
			wantArgs: []string{"server.js", "--quiet"},
		},
		{
			name:     "stdio: with --config and --env preceding separator",
			args:     []string{"mcp", "proxy", "--config", cfgPath, "--env", "TOKEN", "--env", "OTHER", "--", "/bin/bun", "x.ts"},
			wantCmd:  "/bin/bun",
			wantArgs: []string{"x.ts"},
		},
		{
			name:    "url: --upstream URL",
			args:    []string{"mcp", "proxy", "--upstream", "https://example.com/mcp"},
			wantURL: "https://example.com/mcp",
		},
		{
			name:    "url: --config + --upstream",
			args:    []string{"mcp", "proxy", "--config", cfgPath, "--upstream", "https://example.com/mcp"},
			wantURL: "https://example.com/mcp",
		},
		{
			name:        "not wrapped: missing prefix",
			args:        []string{"run", "--config", "x.yaml"},
			wantErr:     true,
			errContains: "not a pipelock-wrapped",
		},
		{
			name:        "malformed: trailing --config",
			args:        []string{"mcp", "proxy", "--config"},
			wantErr:     true,
			errContains: "trailing --config",
		},
		{
			name:        "malformed: trailing --upstream",
			args:        []string{"mcp", "proxy", "--upstream"},
			wantErr:     true,
			errContains: "trailing --upstream",
		},
		{
			name:        "malformed: separator with no command",
			args:        []string{"mcp", "proxy", "--"},
			wantErr:     true,
			errContains: "no command",
		},
		{
			name:        "malformed: unknown token before separator",
			args:        []string{"mcp", "proxy", "--bogus", "x"},
			wantErr:     true,
			errContains: "unexpected token",
		},
		{
			name:        "malformed: no command or upstream found",
			args:        []string{"mcp", "proxy", "--config", cfgPath},
			wantErr:     true,
			errContains: "no command or upstream",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cmd, args, url, err := unwrapCodexArgs(tt.args)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("expected error, got nil")
				}
				if !strings.Contains(err.Error(), tt.errContains) {
					t.Errorf("error %q does not contain %q", err.Error(), tt.errContains)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if cmd != tt.wantCmd {
				t.Errorf("cmd: got %q, want %q", cmd, tt.wantCmd)
			}
			// Treat nil and empty as equivalent for args.
			if len(args) != len(tt.wantArgs) {
				t.Errorf("args: got %v, want %v", args, tt.wantArgs)
			} else {
				for i := range args {
					if args[i] != tt.wantArgs[i] {
						t.Errorf("args[%d]: got %q, want %q", i, args[i], tt.wantArgs[i])
					}
				}
			}
			if url != tt.wantURL {
				t.Errorf("url: got %q, want %q", url, tt.wantURL)
			}
		})
	}
}

func TestPlanCodexInstall(t *testing.T) {
	servers := []codexMCPServer{
		{
			Name: "already-wrapped",
			Transport: codexMCPTransport{
				Type:    "stdio",
				Command: testSelfExe(t),
				Args:    []string{"mcp", "proxy", "--", "node", "x.js"},
			},
		},
		{
			Name: "fresh-stdio",
			Transport: codexMCPTransport{
				Type:    "stdio",
				Command: "/usr/bin/node",
				Args:    []string{"server.js"},
				Env:     map[string]string{"PORT": "3000"},
			},
		},
		{
			Name: "fresh-url",
			Transport: codexMCPTransport{
				Type: "streamable_http",
				URL:  "https://example.com/mcp",
			},
		},
		{
			Name: "weird-no-command",
			Transport: codexMCPTransport{
				Type: "stdio",
				// Command empty: skip-unsupported.
			},
		},
	}
	plans, err := planCodexInstall(servers, pipelockBin, cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(plans) != 4 {
		t.Fatalf("expected 4 plans, got %d", len(plans))
	}

	if plans[0].Server != "already-wrapped" || plans[0].Action != "skip-already-wrapped" {
		t.Errorf("plan[0]: got %+v", plans[0])
	}
	if plans[1].Server != "fresh-stdio" || plans[1].Action != codexActionWrapStdio {
		t.Errorf("plan[1]: got %+v", plans[1])
	}
	if plans[1].NewCmd != pipelockBin {
		t.Errorf("plan[1] NewCmd: got %q, want %q", plans[1].NewCmd, pipelockBin)
	}
	wantArgs := []string{"mcp", "proxy", "--config", cfgPath, "--env", "PORT", "--", "/usr/bin/node", "server.js"}
	if !reflect.DeepEqual(plans[1].NewArgs, wantArgs) {
		t.Errorf("plan[1] NewArgs: got %v, want %v", plans[1].NewArgs, wantArgs)
	}
	if plans[1].Env["PORT"] != "3000" {
		t.Errorf("plan[1] Env: lost PORT, got %v", plans[1].Env)
	}

	if plans[2].Server != "fresh-url" || plans[2].Action != "wrap-url" {
		t.Errorf("plan[2]: got %+v", plans[2])
	}
	wantURLArgs := []string{"mcp", "proxy", "--config", cfgPath, "--upstream", "https://example.com/mcp"}
	if !reflect.DeepEqual(plans[2].NewArgs, wantURLArgs) {
		t.Errorf("plan[2] NewArgs: got %v, want %v", plans[2].NewArgs, wantURLArgs)
	}

	if plans[3].Server != "weird-no-command" || plans[3].Action != "skip-unsupported" {
		t.Errorf("plan[3]: got %+v", plans[3])
	}
}

func TestPlanCodexInstall_DifferentPipelockBinIsWrapped(t *testing.T) {
	// Recover the invocation child without trusting the old binary or marker.
	servers := []codexMCPServer{{
		Name: "old-wrap",
		Transport: codexMCPTransport{
			Type:    "stdio",
			Command: pipelockBinAlt,
			Args:    []string{"mcp", "proxy", "--", "node", "x.js"},
		},
	}}
	plans, err := planCodexInstall(servers, pipelockBin, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(plans) != 1 {
		t.Fatalf("expected 1 plan, got %d", len(plans))
	}
	if !reflect.DeepEqual(plans[0].NewArgs, []string{"mcp", "proxy", "--", "node", "x.js"}) {
		t.Fatalf("foreign wrapper survived: %v", plans[0].NewArgs)
	}
	if !reflect.DeepEqual(plans[0].Original, servers[0].Transport) {
		t.Fatal("upgrade changed the rollback transport")
	}
	if plans[0].Action == codexActionSkipWrapped {
		t.Errorf("a pipelock at another path was skipped; it cannot be proven to be pipelock, so it must be wrapped")
	}
}

func TestPlanCodexInstall_SkipsUnsupportedCodexState(t *testing.T) {
	servers := []codexMCPServer{
		{
			Name:    "disabled",
			Enabled: codexBoolPtr(false),
			Transport: codexMCPTransport{
				Type:    "stdio",
				Command: "/usr/bin/node",
				Args:    []string{"server.js"},
			},
		},
		{
			Name: "with-unsafe-env",
			Transport: codexMCPTransport{
				Type:    "stdio",
				Command: "/usr/bin/node",
				Args:    []string{"server.js"},
				Env:     map[string]string{"--config": "evil"},
			},
		},
		{
			Name: "url-with-bearer",
			Transport: codexMCPTransport{
				Type:              "streamable_http",
				URL:               "https://api.example.com/mcp",
				BearerTokenEnvVar: "MCP_TOKEN",
			},
		},
		{
			Name: "url-with-headers",
			Transport: codexMCPTransport{
				Type:           "streamable_http",
				URL:            "https://api.example.com/mcp",
				EnvHTTPHeaders: json.RawMessage(`{"Authorization":"MCP_TOKEN"}`),
			},
		},
		{
			Name:       "signed-in",
			AuthStatus: codexSignedIn,
			Transport:  codexMCPTransport{Type: "streamable_http", URL: "https://api.example.com/mcp"},
		},
	}

	plans, err := planCodexInstall(servers, pipelockBin, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(plans) != len(servers) {
		t.Fatalf("expected %d plans, got %d", len(servers), len(plans))
	}
	for _, plan := range plans {
		if plan.Action != codexActionSkipUnsupported {
			t.Errorf("%s action = %q, want %q", plan.Server, plan.Action, codexActionSkipUnsupported)
		}
		if plan.Reason == "" {
			t.Errorf("%s missing skip reason", plan.Server)
		}
	}
}

func TestPlanCodexRemove(t *testing.T) {
	servers := []codexMCPServer{
		{
			Name: "wrapped-stdio",
			Transport: codexMCPTransport{
				Type:    "stdio",
				Command: pipelockBin,
				Args:    []string{"mcp", "proxy", "--config", cfgPath, "--env", "TOKEN", "--", "/usr/bin/bun", "x.ts"},
				Env:     map[string]string{"TOKEN": "secret"},
			},
		},
		{
			Name: "wrapped-url",
			Transport: codexMCPTransport{
				Type:    "stdio",
				Command: pipelockBin,
				Args:    []string{"mcp", "proxy", "--upstream", "https://example.com/mcp"},
			},
		},
		{
			Name: "not-wrapped",
			Transport: codexMCPTransport{
				Type:    "stdio",
				Command: "/usr/bin/node",
				Args:    []string{"server.js"},
			},
		},
	}
	plans, err := planCodexRemove(servers)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(plans) != 3 {
		t.Fatalf("expected 3 plans, got %d", len(plans))
	}

	if plans[0].Action != "unwrap-stdio" {
		t.Errorf("plan[0]: got %+v", plans[0])
	}
	if plans[0].NewCmd != "/usr/bin/bun" {
		t.Errorf("plan[0] NewCmd: got %q", plans[0].NewCmd)
	}
	if !reflect.DeepEqual(plans[0].NewArgs, []string{"x.ts"}) {
		t.Errorf("plan[0] NewArgs: got %v", plans[0].NewArgs)
	}
	if plans[0].Env["TOKEN"] != "secret" {
		t.Errorf("plan[0] env preservation: got %v", plans[0].Env)
	}

	if plans[1].Action != "unwrap-url" || plans[1].NewURL != "https://example.com/mcp" {
		t.Errorf("plan[1]: got %+v", plans[1])
	}

	if plans[2].Action != "skip-not-wrapped" {
		t.Errorf("plan[2]: got %+v", plans[2])
	}
}

func TestPlanCodexRemove_MalformedWrapErrors(t *testing.T) {
	// Wrapped command pointing at pipelock but with malformed args after the
	// prefix should propagate the unwrap error rather than silently skipping.
	servers := []codexMCPServer{{
		Name: "bad",
		Transport: codexMCPTransport{
			Type:    "stdio",
			Command: pipelockBin,
			Args:    []string{"mcp", "proxy", "--config"}, // trailing flag
		},
	}}
	_, err := planCodexRemove(servers)
	if err == nil {
		t.Fatalf("expected error, got nil")
	}
	if !strings.Contains(err.Error(), `"bad"`) {
		t.Errorf("error should reference server name: %v", err)
	}
}

func TestPlanCodexRemove_UnsafeEnvKeyErrors(t *testing.T) {
	_, err := planCodexRemove([]codexMCPServer{{Name: "x", Transport: codexMCPTransport{
		Type: "stdio", Command: pipelockBin, Args: []string{"mcp", "proxy", "--", "node", "x.js"},
		Env: map[string]string{"--config": "evil"},
	}}})
	if err == nil || !strings.Contains(err.Error(), "unsafe env key") {
		t.Errorf("got %v", err)
	}
}

func TestRawJSONHasValue(t *testing.T) {
	tests := []struct {
		raw  string
		want bool
	}{
		{"", false},
		{"null", false},
		{"{}", false},
		{"[]", false},
		{`""`, false},
		{"  null  ", false},
		{"42", true},
		{`"hello"`, true},
		{`{"k":1}`, true},
	}
	for _, tt := range tests {
		t.Run(tt.raw, func(t *testing.T) {
			if got := rawJSONHasValue(json.RawMessage(tt.raw)); got != tt.want {
				t.Errorf("rawJSONHasValue(%q) = %v, want %v", tt.raw, got, tt.want)
			}
		})
	}
}

func TestResolveCodexBinary(t *testing.T) {
	// Override path that exists.
	tmp := t.TempDir()
	bin := filepath.Join(tmp, "codex")
	writeShellScript(t, bin, "#!/bin/sh\nexit 0\n")
	got, err := resolveCodexBinary(bin)
	if err != nil {
		t.Fatalf("expected success, got %v", err)
	}
	if got != bin {
		t.Errorf("got %q, want %q", got, bin)
	}

	// Override path that doesn't exist.
	if _, err := resolveCodexBinary(filepath.Join(tmp, "nope")); err == nil {
		t.Errorf("expected error for missing override, got nil")
	}

	// PATH lookup: ensure the function compiles in this code path. We don't
	// assert success because the test environment may or may not have codex
	// installed; we only assert that "no override + not on PATH" produces a
	// clear error.
	t.Setenv("PATH", tmp) // tmp has 'codex' from above, so this should succeed
	if _, err := resolveCodexBinary(""); err != nil {
		t.Errorf("expected PATH lookup to find tmp/codex: %v", err)
	}
	t.Setenv("PATH", filepath.Join(tmp, "definitely-not-here"))
	if _, err := resolveCodexBinary(""); err == nil {
		t.Errorf("expected PATH lookup to fail with no codex on PATH")
	}
}

// fakeCodex is a small helper that synthesizes a `codex` binary in a tempdir
// for end-to-end tests of runCodexInstall / runCodexRemove. It writes a shell
// script that:
//   - For `mcp list --json`, prints the canned JSON from listJSON.
//   - For `mcp add` and `mcp remove`, appends the full argv to invokeLog.
//   - Returns `0` always (success).
//
// The script is portable to the test machines we care about (Linux/macOS).
// On Windows we skip the helper.
func fakeCodex(t *testing.T, listJSON string) (binPath, invokeLog string) {
	t.Helper()
	if runtime.GOOS == osWindows {
		t.Skip("fakeCodex shell helper not supported on Windows")
	}
	seedCodexTestConfig(t, listJSON)
	dir := t.TempDir()
	binPath = filepath.Join(dir, "codex")
	invokeLog = filepath.Join(dir, "invocations.log")
	listFile := filepath.Join(dir, "list.json")
	if err := os.WriteFile(listFile, []byte(listJSON), 0o600); err != nil {
		t.Fatalf("writing list.json: %v", err)
	}
	script := fmt.Sprintf(`#!/bin/sh
case "$1 $2" in
"mcp list")
  cat %q
  exit 0
  ;;
esac
echo "$@" >> %q
exit 0
`, listFile, invokeLog)
	writeShellScript(t, binPath, script)
	return binPath, invokeLog
}

func TestRunCodexInstall_DryRun(t *testing.T) {
	listJSON := `[{
		"name": "demo",
		"enabled": true,
		"transport": {
			"type": "stdio",
			"command": "/usr/bin/node",
			"args": ["server.js"],
			"env": {"PORT": "3000"}
		}
	}]`
	codexBin, invokeLog := fakeCodex(t, listJSON)
	config := filepath.Join(os.Getenv("CODEX_HOME"), "config.toml")
	before := readCodexFile(t, config)

	root := newCodexTestRoot()
	root.SetArgs([]string{"codex", "install", "--dry-run", "--codex-path", codexBin})
	var out bytes.Buffer
	root.SetOut(&out)
	root.SetErr(&out)

	if err := root.ExecuteContext(context.Background()); err != nil {
		t.Fatalf("execute: %v", err)
	}

	if !strings.Contains(out.String(), "would wrap demo") {
		t.Errorf("expected dry-run plan in output, got: %s", out.String())
	}
	if !strings.Contains(out.String(), "Plan: 1 to wrap") {
		t.Errorf("expected summary in output, got: %s", out.String())
	}
	leakedEnv := regexp.MustCompile(`PORT=3000|"PORT"\s*:\s*"3000"`)
	if leakedEnv.MatchString(out.String()) {
		t.Errorf("dry-run output leaked env value: %s", out.String())
	}
	if !strings.Contains(out.String(), "Codex env_vars: PORT") {
		t.Errorf("expected redacted env preview, got: %s", out.String())
	}

	// Dry-run must NOT have called codex mcp add or remove.
	if data, err := os.ReadFile(filepath.Clean(invokeLog)); err == nil && len(bytes.TrimSpace(data)) > 0 {
		t.Errorf("dry-run invoked codex: %s", data)
	}
	if readCodexFile(t, config) != before {
		t.Error("dry-run changed config.toml")
	}
}

func TestRunCodexInstall_RealInstall(t *testing.T) {
	listJSON := `[{
		"name": "demo",
		"enabled": true,
		"transport": {
			"type": "stdio",
			"command": "/usr/bin/node",
			"args": ["server.js"],
			"env": {"PORT": "3000"}
		}
	}]`
	codexBin, invokeLog := fakeCodex(t, listJSON)
	installCfgPath := filepath.Join(t.TempDir(), "pipelock.yaml")
	if err := os.WriteFile(installCfgPath, []byte("mode: balanced\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	root := newCodexTestRoot()
	root.SetArgs([]string{"codex", "install", "--codex-path", codexBin, "--config", installCfgPath})
	var out bytes.Buffer
	root.SetOut(&out)
	root.SetErr(&out)

	if err := root.ExecuteContext(context.Background()); err != nil {
		t.Fatalf("execute: %v", err)
	}

	if !strings.Contains(out.String(), "wrapped demo") {
		t.Errorf("expected 'wrapped demo' in output, got: %s", out.String())
	}

	assertCodexOnlyListed(t, invokeLog)
	assertCodexEnvNames(t, "demo", []string{"PORT"})
	if args := strings.Join(codexEntryArgs(t, "demo"), " "); args != "mcp proxy --config "+installCfgPath+" --env PORT -- /usr/bin/node server.js" {
		t.Errorf("wrapped args = %s", args)
	}
}

func TestRunCodexInstall_AlreadyWrappedSkipped(t *testing.T) {
	// An already-wrapped server is one this binary actually mediates, so the
	// fixture names the running executable. Detection is no longer
	// location-independent: a "pipelock" basename at any path was forgeable, and a
	// config naming an attacker binary that way was skipped and left unmediated.
	listJSON := `[{
		"name": "preWrapped",
		"enabled": true,
		"transport": {
			"type": "stdio",
			"command": ` + selfCommandJSON(t) + `,
			"args": ["mcp", "proxy", "--", "node", "x.js"]
		}
	}]`
	codexBin, invokeLog := fakeCodex(t, listJSON)

	root := newCodexTestRoot()
	root.SetArgs([]string{"codex", "install", "--codex-path", codexBin})
	var out bytes.Buffer
	root.SetOut(&out)
	root.SetErr(&out)
	if err := root.ExecuteContext(context.Background()); err != nil {
		t.Fatalf("execute: %v", err)
	}

	if !strings.Contains(out.String(), "skip preWrapped") {
		t.Errorf("expected skip line in output: %s", out.String())
	}
	if data, err := os.ReadFile(filepath.Clean(invokeLog)); err == nil && len(bytes.TrimSpace(data)) > 0 {
		t.Errorf("idempotent install should not have called codex add/remove: %s", data)
	}
}

func TestRunCodexInstall_URLServer(t *testing.T) {
	listJSON := `[{
		"name": "remote",
		"enabled": true,
		"transport": {
			"type": "streamable_http",
			"url": "https://api.example.com/mcp"
		}
	}]`
	codexBin, invokeLog := fakeCodex(t, listJSON)

	root := newCodexTestRoot()
	root.SetArgs([]string{"codex", "install", "--codex-path", codexBin})
	var out bytes.Buffer
	root.SetOut(&out)
	root.SetErr(&out)
	if err := root.ExecuteContext(context.Background()); err != nil {
		t.Fatalf("execute: %v", err)
	}
	if !strings.Contains(out.String(), "wrapped remote") {
		t.Errorf("expected 'wrapped remote' in output: %s", out.String())
	}
	assertCodexOnlyListed(t, invokeLog)
	entry := codexEntry(t, "remote")
	if _, ok := entry["url"]; ok || !strings.HasSuffix(strings.Join(codexEntryArgs(t, "remote"), " "), "--upstream https://api.example.com/mcp") {
		t.Errorf("URL server not wrapped: %v", entry)
	}
}

func TestRunCodexInstall_UnsupportedTransport(t *testing.T) {
	// Stdio transport with empty command - falls through to skip-unsupported.
	listJSON := `[{
		"name": "weird",
		"enabled": true,
		"transport": {
			"type": "stdio",
			"command": ""
		}
	}]`
	codexBin, invokeLog := fakeCodex(t, listJSON)

	root := newCodexTestRoot()
	root.SetArgs([]string{"codex", "install", "--codex-path", codexBin})
	var out bytes.Buffer
	root.SetOut(&out)
	root.SetErr(&out)
	if err := root.ExecuteContext(context.Background()); err != nil {
		t.Fatalf("execute: %v", err)
	}
	if !strings.Contains(out.String(), "skip weird") {
		t.Errorf("expected skip line for unsupported transport: %s", out.String())
	}
	if data, err := os.ReadFile(filepath.Clean(invokeLog)); err == nil && len(bytes.TrimSpace(data)) > 0 {
		t.Errorf("unsupported server should not have triggered codex calls: %s", data)
	}
}

func TestRunCodexRemove_DryRun(t *testing.T) {
	listJSON := `[{
		"name": "wrapped",
		"enabled": true,
		"transport": {
			"type": "stdio",
			"command": "/usr/local/bin/pipelock",
			"args": ["mcp", "proxy", "--", "/bin/foo"]
		}
	}]`
	codexBin, invokeLog := fakeCodex(t, listJSON)
	config := filepath.Join(os.Getenv("CODEX_HOME"), "config.toml")
	before := readCodexFile(t, config)

	root := newCodexTestRoot()
	root.SetArgs([]string{"codex", "remove", "--dry-run", "--codex-path", codexBin})
	var out bytes.Buffer
	root.SetOut(&out)
	root.SetErr(&out)
	if err := root.ExecuteContext(context.Background()); err != nil {
		t.Fatalf("execute: %v", err)
	}
	if !strings.Contains(out.String(), "would unwrap wrapped") {
		t.Errorf("expected dry-run preview line: %s", out.String())
	}
	if !strings.Contains(out.String(), "Plan: 1 to unwrap") {
		t.Errorf("expected plan summary: %s", out.String())
	}
	if data, err := os.ReadFile(filepath.Clean(invokeLog)); err == nil && len(bytes.TrimSpace(data)) > 0 {
		t.Errorf("dry-run should not invoke codex: %s", data)
	}
	if readCodexFile(t, config) != before {
		t.Error("dry-run changed config.toml")
	}
}

func TestRunCodexRemove_URLServer(t *testing.T) {
	listJSON := `[{
		"name": "wrappedURL",
		"enabled": true,
		"transport": {
			"type": "stdio",
			"command": "/usr/local/bin/pipelock",
			"args": ["mcp", "proxy", "--upstream", "https://api.example.com/mcp"]
		}
	}]`
	codexBin, invokeLog := fakeCodex(t, listJSON)

	root := newCodexTestRoot()
	root.SetArgs([]string{"codex", "remove", "--codex-path", codexBin})
	var out bytes.Buffer
	root.SetOut(&out)
	root.SetErr(&out)
	if err := root.ExecuteContext(context.Background()); err != nil {
		t.Fatalf("execute: %v", err)
	}
	if !strings.Contains(out.String(), "unwrapped wrappedURL") {
		t.Errorf("expected unwrap line: %s", out.String())
	}
	assertCodexOnlyListed(t, invokeLog)
	if entry := codexEntry(t, "wrappedURL"); len(entry) != 1 || entry["url"] != "https://api.example.com/mcp" {
		t.Errorf("URL server not restored: %v", entry)
	}
}

func TestRunCodexRemove_NotWrapped(t *testing.T) {
	listJSON := `[{
		"name": "plain",
		"enabled": true,
		"transport": {
			"type": "stdio",
			"command": "/usr/bin/node",
			"args": ["server.js"]
		}
	}]`
	codexBin, invokeLog := fakeCodex(t, listJSON)

	root := newCodexTestRoot()
	root.SetArgs([]string{"codex", "remove", "--codex-path", codexBin})
	var out bytes.Buffer
	root.SetOut(&out)
	root.SetErr(&out)
	if err := root.ExecuteContext(context.Background()); err != nil {
		t.Fatalf("execute: %v", err)
	}
	if !strings.Contains(out.String(), "skip plain") {
		t.Errorf("expected skip line: %s", out.String())
	}
	if data, err := os.ReadFile(filepath.Clean(invokeLog)); err == nil && len(bytes.TrimSpace(data)) > 0 {
		t.Errorf("non-wrapped server should not invoke codex: %s", data)
	}
}

func TestRunCodexRemove_CodexBinaryMissing(t *testing.T) {
	root := newCodexTestRoot()
	root.SetArgs([]string{"codex", "remove", "--codex-path", "/definitely/not/here/codex"})
	var out bytes.Buffer
	root.SetOut(&out)
	root.SetErr(&out)
	if err := root.ExecuteContext(context.Background()); err == nil {
		t.Fatalf("expected error, got nil")
	}
}

func TestRunCodexInstall_CodexBinaryMissing(t *testing.T) {
	root := newCodexTestRoot()
	root.SetArgs([]string{"codex", "install", "--codex-path", "/definitely/not/here/codex"})
	var out bytes.Buffer
	root.SetOut(&out)
	root.SetErr(&out)
	err := root.ExecuteContext(context.Background())
	if err == nil {
		t.Fatalf("expected error, got nil")
	}
	if !strings.Contains(err.Error(), "/definitely/not/here/codex") {
		t.Errorf("error should reference path: %v", err)
	}
}

func TestRunCodexRemove_RoundTrip(t *testing.T) {
	listJSON := `[{
		"name": "wrapped",
		"enabled": true,
		"transport": {
			"type": "stdio",
			"command": "/usr/local/bin/pipelock",
			"args": ["mcp", "proxy", "--env", "TOKEN", "--", "/usr/bin/bun", "x.ts"],
			"env": {"TOKEN": "abc"}
		}
	}]`
	codexBin, invokeLog := fakeCodex(t, listJSON)

	root := newCodexTestRoot()
	root.SetArgs([]string{"codex", "remove", "--codex-path", codexBin})
	var out bytes.Buffer
	root.SetOut(&out)
	root.SetErr(&out)
	if err := root.ExecuteContext(context.Background()); err != nil {
		t.Fatalf("execute: %v", err)
	}
	if !strings.Contains(out.String(), "unwrapped wrapped") {
		t.Errorf("expected unwrap line in output: %s", out.String())
	}

	assertCodexOnlyListed(t, invokeLog)
	if entry := codexEntry(t, "wrapped"); entry["command"] != "/usr/bin/bun" || !slices.Equal(codexEntryArgs(t, "wrapped"), []string{"x.ts"}) {
		t.Errorf("original command not restored: %v", entry)
	}
	assertCodexEnvNames(t, "wrapped", []string{"TOKEN"})
}

// alwaysFailingCodex fails on every call (used to exercise `codex mcp list`
// error path).
func alwaysFailingCodex(t *testing.T) string {
	t.Helper()
	if runtime.GOOS == osWindows {
		t.Skip("alwaysFailingCodex shell helper not supported on Windows")
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "codex")
	writeShellScript(t, bin, `#!/bin/sh
echo "Error: codex broken" >&2
exit 1
`)
	return bin
}

func TestRunCodexInstall_MCPListFails(t *testing.T) {
	codexBin := alwaysFailingCodex(t)
	root := newCodexTestRoot()
	root.SetArgs([]string{"codex", "install", "--codex-path", codexBin})
	var out bytes.Buffer
	root.SetOut(&out)
	root.SetErr(&out)
	if err := root.ExecuteContext(context.Background()); err == nil {
		t.Fatalf("expected error from failing mcp list, got nil")
	} else if !strings.Contains(err.Error(), "codex mcp list") {
		t.Errorf("error should reference mcp list, got: %v", err)
	}
}

func TestRunCodexRemove_MCPListFails(t *testing.T) {
	codexBin := alwaysFailingCodex(t)
	root := newCodexTestRoot()
	root.SetArgs([]string{"codex", "remove", "--codex-path", codexBin})
	var out bytes.Buffer
	root.SetOut(&out)
	root.SetErr(&out)
	if err := root.ExecuteContext(context.Background()); err == nil {
		t.Fatalf("expected error from failing mcp list, got nil")
	}
}

func TestCopyStringMap(t *testing.T) {
	if got := copyStringMap(nil); got != nil {
		t.Errorf("nil input should return nil, got %v", got)
	}
	in := map[string]string{"a": "1", "b": "2"}
	got := copyStringMap(in)
	if !reflect.DeepEqual(got, in) {
		t.Errorf("copy mismatch: got %v, want %v", got, in)
	}
	got["a"] = "mutated"
	if in["a"] == "mutated" {
		t.Errorf("copy is not deep — mutating result mutated source")
	}
}

func TestFormatEnvFlagsRedactsValues(t *testing.T) {
	got := formatEnvFlags(map[string]string{
		"TOKEN": "secret value",
	}, nil)
	if strings.Contains(got, "secret value") {
		t.Fatalf("formatEnvFlags leaked env value: %s", got)
	}
	if got != " (Codex env_vars: TOKEN)" {
		t.Fatalf("got %q, want redacted env flag", got)
	}
}

func TestJoinArgsQuotesTokenBoundaries(t *testing.T) {
	got := joinArgs([]string{"mcp", "proxy", "--", "node", "server with spaces.js"})
	want := `"mcp" "proxy" "--" "node" "server with spaces.js"`
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestUnwrapCodexArgs_NilArgsErrors(t *testing.T) {
	_, _, _, err := unwrapCodexArgs(nil)
	if err == nil {
		t.Fatalf("expected error for nil args, got nil")
	}
}

// newCodexTestRoot constructs a minimal cobra root with the codex command
// attached, so end-to-end tests don't pull in the full pipelock root command
// graph.
func newCodexTestRoot() *cobra.Command {
	root := &cobra.Command{Use: "pipelock"}
	root.AddCommand(CodexCmd())
	return root
}

// testSelfExe is the binary running the test, which is what an install writes into
// a config. A fixture that means "already mediated" must name this, because a path
// merely NAMED pipelock is a foreign wrapper and gets wrapped rather than skipped.
func testSelfExe(t *testing.T) string {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	return self
}

// selfCommandJSON encodes this test binary's path as a JSON string. Go's quoting
// and JSON's diverge on non-ASCII and non-printable bytes, so a JSON fixture uses
// the JSON encoder even where a temp path happens to be plain ASCII.
func selfCommandJSON(t *testing.T) string {
	t.Helper()
	encoded, err := json.Marshal(testSelfExe(t))
	if err != nil {
		t.Fatalf("marshal exe path: %v", err)
	}
	return string(encoded)
}
