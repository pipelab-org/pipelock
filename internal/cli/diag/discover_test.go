// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package diag

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/cli/setup"
	"github.com/luckyPipewrench/pipelock/internal/cliutil"
	"github.com/luckyPipewrench/pipelock/internal/discover"
)

func TestDiscoverCmd_JSONEmptyHome(t *testing.T) {
	var buf bytes.Buffer
	cmd := DiscoverCmd()
	cmd.SetOut(&buf)
	cmd.SetErr(&buf)
	cmd.SetArgs([]string{"--json", "--home", t.TempDir()})
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	// Should produce valid JSON with zero servers
	var report discover.Report
	if err := json.Unmarshal(buf.Bytes(), &report); err != nil {
		t.Fatalf("invalid JSON output: %v\n%s", err, buf.String())
	}
	if report.Summary.TotalServers != 0 {
		t.Errorf("expected 0 servers, got %d", report.Summary.TotalServers)
	}
}

func TestDiscoverCmd_SOPSSubsetInHumanAndJSON(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	home := t.TempDir()
	if err := os.Mkdir(filepath.Join(home, ".codex"), 0o750); err != nil {
		t.Fatal(err)
	}
	content := "[mcp_servers.nested]\ncommand = 'sops'\nargs = ['exec-env', 'secrets.yaml', 'exec " + self + " mcp proxy']\n"
	if err := os.WriteFile(filepath.Join(home, ".codex", "config.toml"), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		args []string
	}{
		{name: "human", args: []string{"--home", home}},
		{name: "JSON", args: []string{"--json", "--home", home}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var output bytes.Buffer
			cmd := DiscoverCmd()
			cmd.SetOut(&output)
			cmd.SetErr(&bytes.Buffer{})
			cmd.SilenceUsage = true
			cmd.SilenceErrors = true
			cmd.SetArgs(tc.args)
			var exitErr *cliutil.ExitError
			if err := cmd.Execute(); !errors.As(err, &exitErr) || exitErr.Code != 1 {
				t.Fatalf("Execute() error = %v, want exit 1", err)
			}
			if tc.name == "human" {
				if !strings.Contains(output.String(), "Unprotected:           1") || !strings.Contains(output.String(), "via sops exec-env:   1") {
					t.Fatalf("human summary = %s", output.String())
				}
				return
			}
			var report discover.Report
			if err := json.Unmarshal(output.Bytes(), &report); err != nil {
				t.Fatal(err)
			}
			var raw struct {
				Summary struct {
					SOPSExecEnv int `json:"sops_exec_env"`
				} `json:"summary"`
			}
			if err := json.Unmarshal(output.Bytes(), &raw); err != nil {
				t.Fatal(err)
			}
			if report.Summary.Unprotected != 1 || raw.Summary.SOPSExecEnv != 1 {
				t.Fatalf("JSON summary = %+v", report.Summary)
			}
		})
	}
}

// TestDiscoverCmdDisabledCodexServerStillFails proves an unwrapped Codex server
// marked enabled = false still fails discover, because a trusted project layer
// or a -c override re-enables it when Codex runs.
func TestDiscoverCmdDisabledCodexServerStillFails(t *testing.T) {
	home := t.TempDir()
	dir := filepath.Join(home, ".codex")
	if err := os.Mkdir(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "config.toml"), []byte("[mcp_servers.off]\ncommand = 'npx'\nenabled = false\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"--home", home}, {"--json", "--home", home}} {
		var output bytes.Buffer
		cmd := DiscoverCmd()
		cmd.SetOut(&output)
		cmd.SetErr(&bytes.Buffer{})
		cmd.SetArgs(args)
		var exitErr *cliutil.ExitError
		if err := cmd.Execute(); !errors.As(err, &exitErr) || exitErr.Code != 1 {
			t.Fatalf("Execute(%v) = %v, want exit 1", args, err)
		}
		if args[0] == "--json" {
			var report discover.Report
			if err := json.NewDecoder(&output).Decode(&report); err != nil {
				t.Fatal(err)
			}
			if report.Summary.TotalServers != 1 || report.Summary.Disabled != 1 || report.Summary.Unprotected != 1 || len(report.Servers) != 1 || report.Servers[0].Protection != discover.Unprotected || !report.Servers[0].Disabled {
				t.Fatalf("JSON report = %+v", report)
			}
		} else if !strings.Contains(output.String(), "Servers needing attention:") || !strings.Contains(output.String(), "off") || !strings.Contains(output.String(), "so it is still counted") {
			t.Fatalf("human report = %s", output.String())
		}
	}
}

func TestDiscoverComplianceGuideNamesTOMLClients(t *testing.T) {
	const guide = "../../../docs/compliance/owasp-mcp-top10.md"
	data, err := os.ReadFile(guide)
	if err != nil {
		t.Fatal(err)
	}
	var discoveryLine string
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "- **Discovery:**") {
			discoveryLine = line
			break
		}
	}
	for _, client := range []string{"Codex", "Grok"} {
		if !strings.Contains(discoveryLine, client) {
			t.Fatalf("compliance discovery list omits %s", client)
		}
	}
}

func TestDiscoverCmd_TOMLRedactsSecrets(t *testing.T) {
	home := t.TempDir()
	for _, tc := range []struct {
		dir     string
		content string
	}{
		{dir: ".codex", content: "[mcp_servers.local]\ncommand = 'npx'\nenv = { API_TOKEN = 'secret-env-value' }\n"},
		{dir: ".grok", content: "[mcp_servers.remote]\nurl = 'https://api.vendor.example/mcp?" + "token=secret-url-value'\nheaders = { Authorization = 'secret-header-value' }\n"},
	} {
		dir := filepath.Join(home, tc.dir)
		if err := os.Mkdir(dir, 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "config.toml"), []byte(tc.content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var output bytes.Buffer
	cmd := DiscoverCmd()
	cmd.SetOut(&output)
	cmd.SetErr(&bytes.Buffer{})
	cmd.SilenceUsage = true
	cmd.SilenceErrors = true
	cmd.SetArgs([]string{"--json", "--home", home})
	var exitErr *cliutil.ExitError
	if err := cmd.Execute(); !errors.As(err, &exitErr) || exitErr.Code != 1 {
		t.Fatalf("Execute() error = %v, want exit 1", err)
	}
	for _, secret := range []string{"secret-env-value", "secret-url-value", "secret-header-value"} {
		if strings.Contains(output.String(), secret) {
			t.Fatalf("JSON output leaked %q: %s", secret, output.String())
		}
	}
	var report discover.Report
	if err := json.Unmarshal(output.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	if report.Summary.TotalServers != 2 || report.Summary.Unprotected != 2 {
		t.Fatalf("summary = %+v", report.Summary)
	}
}

func TestDiscoverCmd_JSONWithServers(t *testing.T) {
	home := t.TempDir()

	content := `{"mcpServers":{
		"brain":{"command":"pipelock","args":["mcp","proxy","--","node","brain.js"]},
		"raw":{"command":"npx","args":["-y","@modelcontextprotocol/server-filesystem"]}
	}}`
	if err := os.WriteFile(filepath.Join(home, ".claude.json"), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	cmd := DiscoverCmd()
	cmd.SetOut(&stdout)
	cmd.SetErr(&stderr)
	cmd.SilenceUsage = true
	cmd.SilenceErrors = true
	cmd.SetArgs([]string{"--json", "--home", home})

	err := cmd.Execute()

	// Should exit 1 because unprotected servers exist
	var exitErr *cliutil.ExitError
	if !errors.As(err, &exitErr) {
		t.Fatalf("expected ExitError, got %v", err)
	}
	if exitErr.Code != 1 {
		t.Errorf("exit code = %d, want 1", exitErr.Code)
	}

	var report discover.Report
	if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, stdout.String())
	}
	if report.Summary.TotalServers != 2 {
		t.Errorf("total_servers = %d, want 2", report.Summary.TotalServers)
	}
}

func TestDiscoverCmd_JSONRedactsSensitiveValues(t *testing.T) {
	home := t.TempDir()

	dbURL := "postgresql://postgres:" + "postgres@127.0.0.1:5432/app"
	content := `{"mcpServers":{"db":{
		"command":"npx",
		"args":["-y","@modelcontextprotocol/server-postgres","` + dbURL + `","--token=abc123"],
		"env":{"API_TOKEN":"secret-token","BRAIN_DIR":"/data"}
	}}}`
	if err := os.WriteFile(filepath.Join(home, ".claude.json"), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	cmd := DiscoverCmd()
	cmd.SetOut(&stdout)
	cmd.SetErr(&stderr)
	cmd.SilenceUsage = true
	cmd.SilenceErrors = true
	cmd.SetArgs([]string{"--json", "--home", home})

	err := cmd.Execute()
	var exitErr *cliutil.ExitError
	if !errors.As(err, &exitErr) {
		t.Fatalf("expected ExitError, got %v", err)
	}
	if exitErr.Code != 1 {
		t.Fatalf("exit code = %d, want 1", exitErr.Code)
	}

	out := stdout.String()
	for _, leaked := range []string{"postgres:postgres", "abc123", "secret-token", `"/data"`} {
		if strings.Contains(out, leaked) {
			t.Fatalf("discover JSON leaked %q in:\n%s", leaked, out)
		}
	}

	var report discover.Report
	if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, out)
	}
	if len(report.Servers) != 1 {
		t.Fatalf("servers = %d, want 1", len(report.Servers))
	}
	if report.Servers[0].Env["API_TOKEN"] != "[REDACTED]" {
		t.Fatalf("env value not redacted: %#v", report.Servers[0].Env)
	}
}

func TestDiscoverCmd_HumanAndGenerateRedactSensitiveValues(t *testing.T) {
	home := t.TempDir()
	dbURL := "postgresql://postgres:" + "postgres@127.0.0.1:5432/app"
	content := `{"mcpServers":{"db":{
		"command":"npx",
		"args":["-y","@modelcontextprotocol/server-postgres","` + dbURL + `","--password=hunter2"],
		"env":{"API_TOKEN":"secret-token"}
	}}}`
	if err := os.WriteFile(filepath.Join(home, ".claude.json"), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	var buf bytes.Buffer
	cmd := DiscoverCmd()
	cmd.SetOut(&buf)
	cmd.SetErr(&buf)
	cmd.SilenceUsage = true
	cmd.SilenceErrors = true
	cmd.SetArgs([]string{"--generate", "--config", writeWrapperPolicy(t), "--home", home})

	err := cmd.Execute()
	var exitErr *cliutil.ExitError
	if !errors.As(err, &exitErr) {
		t.Fatalf("expected ExitError, got %v", err)
	}
	if exitErr.Code != 1 {
		t.Fatalf("exit code = %d, want 1", exitErr.Code)
	}

	output := buf.String()
	for _, leaked := range []string{"postgres:postgres", "hunter2", "secret-token"} {
		if strings.Contains(output, leaked) {
			t.Fatalf("discover output leaked %q in:\n%s", leaked, output)
		}
	}
	if !strings.Contains(output, "[REDACTED]") && !strings.Contains(output, "%5BREDACTED%5D") {
		t.Fatalf("discover output did not show redaction marker:\n%s", output)
	}
}

func TestDiscoverCmd_HumanOutput(t *testing.T) {
	home := t.TempDir()
	content := protectedDiscoveryConfig(t)
	if err := os.WriteFile(filepath.Join(home, ".claude.json"), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	var buf bytes.Buffer
	cmd := DiscoverCmd()
	cmd.SetOut(&buf)
	cmd.SetErr(&buf)
	cmd.SetArgs([]string{"--home", home})
	var exitErr *cliutil.ExitError
	if err := cmd.Execute(); !errors.As(err, &exitErr) || exitErr.Code != 1 {
		t.Fatalf("expected exit 1, got %v", err)
	}

	output := buf.String()
	if !bytes.Contains([]byte(output), []byte("Pipelock Discovery")) {
		t.Error("expected 'Pipelock Discovery' header")
	}
	if !bytes.Contains([]byte(output), []byte("whether the client actually launches it is unconfirmed")) {
		t.Errorf("expected 'whether the client actually launches it is unconfirmed', got:\n%s", output)
	}
}

func TestDiscoverCmd_ExitCodeOneUnconfirmed(t *testing.T) {
	home := t.TempDir()
	content := protectedDiscoveryConfig(t)
	if err := os.WriteFile(filepath.Join(home, ".claude.json"), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	var buf bytes.Buffer
	cmd := DiscoverCmd()
	cmd.SetOut(&buf)
	cmd.SetErr(&buf)
	cmd.SetArgs([]string{"--home", home})
	err := cmd.Execute()
	var exitErr *cliutil.ExitError
	if !errors.As(err, &exitErr) || exitErr.Code != 1 {
		t.Fatalf("expected exit 1, got %v", err)
	}

	// A server with an existing wrapper needs no policy selection.
	buf.Reset()
	cmd = DiscoverCmd()
	cmd.SetOut(&buf)
	cmd.SilenceErrors, cmd.SilenceUsage = true, true
	cmd.SetArgs([]string{"--home", home, "--generate"})
	if err := cmd.Execute(); !errors.As(err, &exitErr) || exitErr.Code != 1 || !strings.Contains(buf.String(), "already contain a wrapper") || strings.Contains(buf.String(), "After:") {
		t.Fatalf("expected unconfirmed wrapper guidance, got %v\n%s", err, &buf)
	}
}

func protectedDiscoveryConfig(t *testing.T) string {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatalf("resolve current executable: %v", err)
	}
	return fmt.Sprintf(`{"mcpServers":{"brain":{"command":%q,"args":["mcp","proxy","--","node","brain.js"]}}}`, self)
}

func TestDiscoverCmd_ExitCodeOneUnprotected(t *testing.T) {
	home := t.TempDir()
	content := `{"mcpServers":{"raw":{"command":"npx","args":["-y","@mcp/server-fs"]}}}`
	if err := os.WriteFile(filepath.Join(home, ".claude.json"), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	var buf bytes.Buffer
	cmd := DiscoverCmd()
	cmd.SetOut(&buf)
	cmd.SetErr(&buf)
	cmd.SetArgs([]string{"--home", home})
	err := cmd.Execute()

	var exitErr *cliutil.ExitError
	if !errors.As(err, &exitErr) {
		t.Fatalf("expected ExitError, got %v", err)
	}
	if exitErr.Code != 1 {
		t.Errorf("exit code = %d, want 1", exitErr.Code)
	}
}

func TestDiscoverCmd_GenerateFlag(t *testing.T) {
	home := t.TempDir()
	content := `{"mcpServers":{"fs":{"command":"npx","args":["-y","@modelcontextprotocol/server-filesystem"]}}}`
	if err := os.WriteFile(filepath.Join(home, ".claude.json"), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	var buf bytes.Buffer
	cmd := DiscoverCmd()
	cmd.SetOut(&buf)
	cmd.SetErr(&buf)
	cmd.SetArgs([]string{"--generate", "--config", writeWrapperPolicy(t), "--home", home})
	_ = cmd.Execute() // exit 1 expected

	output := buf.String()
	if !bytes.Contains([]byte(output), []byte("Wrapper suggestions")) {
		t.Errorf("expected wrapper suggestions, got:\n%s", output)
	}
	if !bytes.Contains([]byte(output), []byte("pipelock")) {
		t.Error("suggestion should mention pipelock")
	}
}

func TestDiscoverCmd_NoConfigs(t *testing.T) {
	var buf bytes.Buffer
	cmd := DiscoverCmd()
	cmd.SetOut(&buf)
	cmd.SetErr(&buf)
	cmd.SetArgs([]string{"--home", t.TempDir()})
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}

	output := buf.String()
	if !bytes.Contains([]byte(output), []byte("No AI agent configs found")) {
		t.Errorf("expected 'No AI agent configs found', got:\n%s", output)
	}
}

func TestDiscoverCmd_MalformedConfigExitOne(t *testing.T) {
	home := t.TempDir()
	if err := os.WriteFile(filepath.Join(home, ".claude.json"), []byte(`{broken`), 0o600); err != nil {
		t.Fatal(err)
	}

	var buf bytes.Buffer
	cmd := DiscoverCmd()
	cmd.SetOut(&buf)
	cmd.SetErr(&buf)
	cmd.SilenceUsage = true
	cmd.SilenceErrors = true
	cmd.SetArgs([]string{"--home", home})
	err := cmd.Execute()

	var exitErr *cliutil.ExitError
	if !errors.As(err, &exitErr) {
		t.Fatalf("expected ExitError for malformed config, got %v", err)
	}
	if exitErr.Code != 1 {
		t.Errorf("exit code = %d, want 1", exitErr.Code)
	}

	output := buf.String()
	if !bytes.Contains([]byte(output), []byte("PARSE ERROR")) {
		t.Errorf("expected PARSE ERROR in output, got:\n%s", output)
	}
}

func TestDiscoverCmd_ProjectPathInOutput(t *testing.T) {
	home := t.TempDir()
	content := `{
		"projects": {
			"/home/user/myproject": {
				"mcpServers": {"fs": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem"]}}
			}
		}
	}`
	if err := os.WriteFile(filepath.Join(home, ".claude.json"), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	var buf bytes.Buffer
	cmd := DiscoverCmd()
	cmd.SetOut(&buf)
	cmd.SetErr(&buf)
	cmd.SetArgs([]string{"--home", home})
	_ = cmd.Execute() // exit 1 expected

	output := buf.String()
	if !bytes.Contains([]byte(output), []byte("/home/user/myproject")) {
		t.Errorf("expected project path in output, got:\n%s", output)
	}
}

func TestDiscoverCmd_ProjectPathInGenerate(t *testing.T) {
	home := t.TempDir()
	content := `{
		"projects": {
			"/home/user/myproject": {
				"mcpServers": {"fs": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem"]}}
			}
		}
	}`
	if err := os.WriteFile(filepath.Join(home, ".claude.json"), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	var buf bytes.Buffer
	cmd := DiscoverCmd()
	cmd.SetOut(&buf)
	cmd.SetErr(&buf)
	cmd.SetArgs([]string{"--generate", "--config", writeWrapperPolicy(t), "--home", home})
	_ = cmd.Execute() // exit 1 expected

	output := buf.String()
	if !bytes.Contains([]byte(output), []byte("project: /home/user/myproject")) {
		t.Errorf("expected project path in wrapper suggestion, got:\n%s", output)
	}
}

func TestDiscoverCmd_GenerateNamesCommandConfig(t *testing.T) {
	for _, tc := range []struct {
		name, client, parent, child string
		wantParent                  bool
	}{
		{name: "project command", client: "codex", child: "command='node'"},
		{name: "enabled inherits parent command", client: "codex", parent: "command='node'", child: "enabled=true", wantParent: true},
		{name: "Grok project command", client: "grok", child: "command='node'"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home, project := t.TempDir(), t.TempDir()
			nested := filepath.Join(project, "nested")
			writeConfig := func(path, text string) {
				t.Helper()
				if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.Mkdir(filepath.Join(project, ".git"), 0o750); err != nil {
				t.Fatal(err)
			}
			writeConfig(filepath.Join(home, "."+tc.client, "config.toml"),
				fmt.Sprintf("[projects.%q]\ntrust_level='trusted'\n", project))
			parentPath := filepath.Join(project, "."+tc.client, "config.toml")
			childPath := filepath.Join(nested, "."+tc.client, "config.toml")
			if tc.parent != "" {
				writeConfig(parentPath, "[mcp_servers.local]\n"+tc.parent+"\n")
			}
			writeConfig(childPath, "[mcp_servers.local]\n"+tc.child+"\n")
			var output, errOutput bytes.Buffer
			cmd := DiscoverCmd()
			cmd.SetOut(&output)
			cmd.SetErr(&errOutput)
			cmd.SetArgs([]string{"--generate", "--config", writeWrapperPolicy(t), "--home", home, "--project", nested})
			var exitErr *cliutil.ExitError
			if err := cmd.Execute(); !errors.As(err, &exitErr) || exitErr.Code != 1 {
				t.Fatalf("discover error = %v, want exit 1", err)
			}
			wantPath := childPath
			if tc.wantParent {
				wantPath = parentPath
			}
			// Check the suggestion for the requested directory itself: the
			// inventory can also contain a registered parent project view.
			header := fmt.Sprintf("Server: local (%s, project: %s)\nConfig: %s\n", tc.client, nested, wantPath)
			if !strings.Contains(output.String(), header) {
				t.Fatalf("suggestion does not name command config %s: %s", wantPath, output.String())
			}
		})
	}
}

func TestDiscoverCmd_PartialParseFailureSurfaced(t *testing.T) {
	home := t.TempDir()
	content := `{
		"mcpServers": {"global": {"command": "pipelock", "args": ["mcp", "proxy", "--", "node", "s.js"]}},
		"projects": {
			"/good": {"mcpServers": {"s1": {"command": "node", "args": ["a.js"]}}},
			"/bad": "not_an_object"
		}
	}`
	if err := os.WriteFile(filepath.Join(home, ".claude.json"), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	cmd := DiscoverCmd()
	cmd.SetOut(&stdout)
	cmd.SetErr(&stderr)
	cmd.SilenceUsage = true
	cmd.SilenceErrors = true
	cmd.SetArgs([]string{"--json", "--home", home})
	_ = cmd.Execute()

	var report discover.Report
	if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, stdout.String())
	}

	// Should have 3 servers: global + s1 from /good + placeholder for /bad
	if report.Summary.TotalServers != 3 {
		t.Errorf("total_servers = %d, want 3", report.Summary.TotalServers)
	}

	// Find the placeholder server
	found := false
	for _, s := range report.Servers {
		if s.ServerName == "(malformed project)" {
			found = true
			if len(s.ParseWarnings) == 0 {
				t.Error("expected parse_warnings on placeholder server")
			}
			if s.ProjectPath != "/bad" {
				t.Errorf("placeholder ProjectPath = %q, want /bad", s.ProjectPath)
			}
		}
	}
	if !found {
		t.Error("expected placeholder server for malformed project entry")
	}
}

func TestDiscoverCmd_MalformedConfigJSON(t *testing.T) {
	home := t.TempDir()
	if err := os.WriteFile(filepath.Join(home, ".claude.json"), []byte(`{broken`), 0o600); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	cmd := DiscoverCmd()
	cmd.SetOut(&stdout)
	cmd.SetErr(&stderr)
	cmd.SilenceUsage = true
	cmd.SilenceErrors = true
	cmd.SetArgs([]string{"--json", "--home", home})
	_ = cmd.Execute()

	var report discover.Report
	if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, stdout.String())
	}
	if report.Summary.ParseErrors != 1 {
		t.Errorf("parse_errors = %d, want 1", report.Summary.ParseErrors)
	}
	if report.Clients[0].ParseError == "" {
		t.Error("expected non-empty parse_error on client")
	}
}

func TestServerDescription(t *testing.T) {
	tests := []struct {
		name   string
		server discover.MCPServer
		want   string
	}{
		{
			name: "command with args",
			server: discover.MCPServer{
				Command: "npx",
				Args:    []string{"-y", "@example/server"},
			},
			want: "npx -y @example/server",
		},
		{
			name: "command without args",
			server: discover.MCPServer{
				Command: "my-server",
			},
			want: "my-server",
		},
		{
			name: "url only",
			server: discover.MCPServer{
				URL: "https://api.example.com/mcp",
			},
			want: "https://api.example.com/mcp",
		},
		{
			name:   "unknown (empty)",
			server: discover.MCPServer{},
			want:   "(unknown)",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := serverDescription(tc.server); got != tc.want {
				t.Errorf("serverDescription() = %q, want %q", got, tc.want)
			}
		})
	}
}

// TestDiscoverCmd_ClaudeConfigDirSources proves the CLI boundary owns override
// resolution: --home ignores the running user's CLAUDE_CONFIG_DIR, while an
// explicit --claude-config-dir is always inspected.
func TestDiscoverCmd_ClaudeConfigDirSources(t *testing.T) {
	altDir := t.TempDir()
	content := `{"mcpServers":{"alt":{"command":"node","args":["alt.js"]}}}`
	if err := os.WriteFile(filepath.Join(altDir, ".claude.json"), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(discover.EnvClaudeConfigDir, altDir)
	t.Setenv(discover.EnvCodexHome, "") // an operator's own value must not add servers

	run := func(args ...string) discover.Report {
		t.Helper()
		var buf, errBuf bytes.Buffer
		cmd := DiscoverCmd()
		cmd.SetOut(&buf)
		cmd.SetErr(&errBuf)
		cmd.SetArgs(append([]string{"--json"}, args...))
		_ = cmd.Execute() // exit code 1 is expected when servers are unprotected
		var report discover.Report
		// The report is the first JSON value; an unprotected result also
		// returns exit code 1, whose message may follow it.
		if err := json.NewDecoder(&buf).Decode(&report); err != nil {
			t.Fatalf("invalid JSON output: %v\n%s", err, buf.String())
		}
		return report
	}

	t.Setenv("HOME", t.TempDir())
	t.Chdir(t.TempDir())
	if got := run(); got.Summary.TotalServers != 1 {
		t.Fatalf("default run ignored the ambient CLAUDE_CONFIG_DIR: %+v", got.Summary)
	}
	if got := run("--home", t.TempDir()); got.Summary.TotalServers != 0 {
		t.Fatalf("--home inspected the ambient CLAUDE_CONFIG_DIR: %+v", got.Summary)
	}
	if got := run("--home", t.TempDir(), "--claude-config-dir", altDir); got.Summary.TotalServers != 1 {
		t.Fatalf("--claude-config-dir not inspected: %+v", got.Summary)
	}
}

// Ambient-source fixtures must choose their own working directory, even when
// invoked from a project that supplies additional MCP servers.
func TestDiscoverCmd_AmbientSourceFixturesIgnoreCallerProject(t *testing.T) {
	project := t.TempDir()
	if err := os.Mkdir(filepath.Join(project, ".git"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(project, ".grok"), 0o750); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(project, ".grok", "config.toml")
	if err := os.WriteFile(path, []byte("[mcp_servers.caller]\ncommand='node'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(project)
	t.Run("Claude config directory", TestDiscoverCmd_ClaudeConfigDirSources)
	t.Run("Codex home", TestDiscoverCmd_CodexHomeSource)
}

// TestDiscoverCmd_CodexHomeSource proves the CLI boundary applies the same
// rule to CODEX_HOME: the default run inspects it, --home does not.
func TestDiscoverCmd_CodexHomeSource(t *testing.T) {
	altDir := t.TempDir()
	content := "[mcp_servers.alt]\ncommand = 'node'\nargs = ['alt.js']\n"
	if err := os.WriteFile(filepath.Join(altDir, "config.toml"), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(discover.EnvCodexHome, altDir)
	t.Setenv(discover.EnvClaudeConfigDir, "")

	run := func(args ...string) discover.Report {
		t.Helper()
		var buf, errBuf bytes.Buffer
		cmd := DiscoverCmd()
		cmd.SetOut(&buf)
		cmd.SetErr(&errBuf)
		cmd.SetArgs(append([]string{"--json"}, args...))
		_ = cmd.Execute() // exit code 1 is expected when servers are unprotected
		var report discover.Report
		if err := json.NewDecoder(&buf).Decode(&report); err != nil {
			t.Fatalf("invalid JSON output: %v\n%s", err, buf.String())
		}
		return report
	}

	t.Setenv("HOME", t.TempDir())
	t.Chdir(t.TempDir())
	if got := run(); got.Summary.TotalServers != 1 {
		t.Fatalf("default run ignored the ambient CODEX_HOME: %+v", got.Summary)
	}
	if got := run("--home", t.TempDir()); got.Summary.TotalServers != 0 {
		t.Fatalf("--home inspected the ambient CODEX_HOME: %+v", got.Summary)
	}
}

func writeWrapperPolicy(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "my policy.yaml")
	if err := os.WriteFile(path, []byte("mode: balanced\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func requireUnprotectedExit(t *testing.T, err error) {
	t.Helper()
	var exit *cliutil.ExitError
	if !errors.As(err, &exit) || exit.Code != 1 {
		t.Fatalf("expected exit 1 for unprotected server, got %v", err)
	}
}

func TestDiscoverGenerateAfterInit(t *testing.T) {
	home := filepath.Join(t.TempDir(), "Fresh home")
	if err := os.Mkdir(home, 0o750); err != nil {
		t.Fatal(err)
	}
	t.Chdir(home)
	for _, key := range []string{"HOME", "USERPROFILE"} {
		t.Setenv(key, home)
	}
	for _, key := range []string{"XDG_CONFIG_HOME", "AppData", "CODEX_HOME", "CLAUDE_CONFIG_DIR"} {
		t.Setenv(key, filepath.Join(home, key))
	}
	t.Setenv("PIPELOCK_CONFIG", "")
	client := filepath.Join(home, ".claude.json")
	if err := os.WriteFile(client, []byte(`{"mcpServers":{"demo":{"command":"demo","args":["two words"]}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	configDir, err := os.UserConfigDir()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(configDir, "pipelock", "pipelock.yaml")
	var buf bytes.Buffer
	initCmd := setup.InitCmd()
	initCmd.SetOut(&buf)
	initCmd.SetErr(&buf)
	initCmd.SetArgs([]string{"--no-auditor"})
	if err := initCmd.Execute(); err != nil {
		t.Fatalf("init: %v\n%s", err, &buf)
	}
	if got := buf.String(); strings.Count(got, "pipelock discover --generate") != 1 || !strings.Contains(got, "pipelock discover --generate --config ") || strings.Contains(got, " --project ") {
		t.Errorf("expected one follow-up naming the saved file:\n%s", got)
	}
	buf.Reset()
	cmd := DiscoverCmd()
	cmd.SetOut(&buf)
	cmd.SilenceErrors, cmd.SilenceUsage = true, true
	cmd.SetArgs([]string{"--generate"})
	requireUnprotectedExit(t, cmd.Execute())
	_, after, ok := strings.Cut(buf.String(), "  After:\n")
	if !ok {
		t.Fatalf("missing suggestion:\n%s", &buf)
	}
	var entry struct{ Args []string }
	if err := json.Unmarshal([]byte("{"+after+"}"), &entry); err != nil {
		t.Fatalf("decode generated entry: %v\n%s", err, after)
	}
	if want := []string{"mcp", "proxy", "--config", path, "--", "demo", "two words"}; !slices.Equal(entry.Args, want) {
		t.Errorf("args = %q, want %q", entry.Args, want)
	}
}

func TestDiscoverGenerateConfigChoice(t *testing.T) {
	home := t.TempDir()
	t.Chdir(home)
	for _, key := range []string{"HOME", "USERPROFILE", "AppData", "XDG_CONFIG_HOME"} {
		t.Setenv(key, home)
	}
	t.Setenv("CLAUDE_CONFIG_DIR", "")
	t.Setenv("CODEX_HOME", "")
	if err := os.WriteFile(".claude.json", []byte(`{"mcpServers":{"demo":{"url":"https://api.vendor.example/mcp"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	policy := writeWrapperPolicy(t)
	// A missing override must not silently select this valid fallback.
	if err := os.Mkdir("pipelock", 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join("pipelock", "pipelock.yaml"), []byte("mode: balanced\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile("chosen policy.yaml", []byte("mode: balanced\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile("invalid.yaml", []byte("mode: do-not-print-this\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// A directory where the saved config belongs stops the search.
	badXDG := t.TempDir()
	if err := os.MkdirAll(filepath.Join(badXDG, "pipelock", "pipelock.yaml"), 0o750); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, env, xdg      string
		args                []string
		wantPath, wantError string
	}{
		{name: "environment", env: policy, wantPath: policy},
		{name: "relative overrides environment", env: "missing", args: []string{"--config", "chosen policy.yaml"}, wantPath: filepath.Join(home, "chosen policy.yaml")},
		{name: "missing override", env: "missing", wantError: "not found"},
		{name: "alternate home", env: policy, args: []string{"--home", home}, wantError: "--config"},
		{name: "missing explicit", env: policy, args: []string{"--config", "missing"}, wantError: "missing"},
		{name: "empty explicit", env: policy, args: []string{"--config="}, wantError: "--config"},
		{name: "directory", env: policy, args: []string{"--config", home}, wantError: "permissions"},
		{name: "invalid", env: policy, args: []string{"--config", "invalid.yaml"}, wantError: "invalid or unreadable"},
		{name: "unusable saved config", xdg: badXDG, wantError: filepath.Join(badXDG, "pipelock", "pipelock.yaml")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.xdg != "" {
				t.Setenv("XDG_CONFIG_HOME", tc.xdg)
			}
			t.Setenv("PIPELOCK_CONFIG", tc.env)
			var out bytes.Buffer
			cmd := DiscoverCmd()
			cmd.SetOut(&out)
			cmd.SilenceErrors, cmd.SilenceUsage = true, true
			cmd.SetArgs(append([]string{"--generate"}, tc.args...))
			err := cmd.Execute()
			if err == nil {
				t.Fatal("expected nonzero exit for unprotected server")
			}
			if tc.wantError != "" {
				if cliutil.ExitCodeOf(err) != 2 || !strings.Contains(err.Error(), tc.wantError) || strings.Contains(out.String(), "After:") || strings.Contains(out.String(), "Once a wrapper is in place") || strings.Contains(out.String()+err.Error(), "do-not-print-this") {
					t.Fatalf("unexpected generation error: %v\n%s", err, &out)
				}
				return
			}
			_, after, ok := strings.Cut(out.String(), "  After:\n")
			var entry struct{ Args []string }
			requireUnprotectedExit(t, err)
			if !ok || json.Unmarshal([]byte("{"+after+"}"), &entry) != nil || !slices.Equal(entry.Args, []string{"mcp", "proxy", "--config", tc.wantPath, "--upstream", "https://api.vendor.example/mcp"}) {
				t.Fatalf("unexpected HTTP wrapper: %v\n%s", err, &out)
			}
		})
	}
}

func TestDiscoverGenerateWithoutSavedConfig(t *testing.T) {
	home := t.TempDir()
	t.Chdir(home)
	for _, key := range []string{"HOME", "USERPROFILE", "AppData", "XDG_CONFIG_HOME"} {
		t.Setenv(key, home)
	}
	t.Setenv("CODEX_HOME", "")
	t.Setenv("CLAUDE_CONFIG_DIR", "")
	t.Setenv("PIPELOCK_CONFIG", "")
	if err := os.WriteFile(".claude.json", []byte(`{"mcpServers":{"demo":{"command":"demo"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"--generate"}, "pipelock init"},
		{[]string{"--config", "test.yaml"}, "--generate"},
		{[]string{"--config", "test.yaml", "--generate", "--json"}, "omit --json"},
	} {
		var out bytes.Buffer
		cmd := discoverCmd(func() (string, error) { return "", nil })
		cmd.SetOut(&out)
		cmd.SilenceErrors, cmd.SilenceUsage = true, true
		cmd.SetArgs(tc.args)
		if err := cmd.Execute(); cliutil.ExitCodeOf(err) != 2 || !strings.Contains(err.Error(), tc.want) || strings.Contains(out.String(), "After:") {
			t.Fatalf("%v: got %v, output %s", tc.args, err, &out)
		}
	}
}

func TestDiscoverGenerateMixedRepairs(t *testing.T) {
	home := t.TempDir()
	if err := os.Mkdir(filepath.Join(home, ".codex"), 0o750); err != nil {
		t.Fatal(err)
	}
	const client = `{"mcpServers":{"old":{"command":"missing-pipelock","args":["mcp","proxy","--","demo"]},"new":{"url":"https://tools.example/mcp"}}}`
	const tomlClient = `[mcp_servers.existing]
command = "missing-pipelock"
args = ["mcp", "proxy", "--config", "old policy.yaml", "--", "demo"]
[mcp_servers.fresh]
command = "demo"
`
	for path, content := range map[string]string{".claude.json": client, ".codex/config.toml": tomlClient} {
		if err := os.WriteFile(filepath.Join(home, path), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var out bytes.Buffer
	cmd := DiscoverCmd()
	cmd.SetOut(&out)
	cmd.SilenceErrors, cmd.SilenceUsage = true, true
	cmd.SetArgs([]string{"--generate", "--home", home, "--config", filepath.Join(home, "missing.yaml")})
	err := cmd.Execute()
	got := out.String()
	if cliutil.ExitCodeOf(err) != 2 || !strings.Contains(err.Error(), "not found") ||
		strings.Count(got, "After:") != 2 || !strings.Contains(got, "Server: old ") ||
		!strings.Contains(got, "Server: existing ") || !strings.Contains(got, "Existing wrappers only") ||
		strings.Contains(got, "Server: new ") || strings.Contains(got, "Server: fresh ") ||
		strings.Contains(got, "missing.yaml") {
		t.Fatalf("expected only command repairs and a config error, got %v\n%s", err, got)
	}
}

func mixedWrapperHome(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	if err := os.WriteFile(filepath.Join(home, ".claude.json"), []byte(`{"mcpServers":{"local":{"command":"demo"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(home, ".codex"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".codex", "config.toml"), []byte("[mcp_servers.remote]\nurl = \"https://tools.example/mcp\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return home
}

func TestDiscoverGenerateRejectsManagedMetrics(t *testing.T) {
	home := mixedWrapperHome(t)
	policy := writeWrapperPolicy(t)
	const exposure = `containment:
  metrics_exposure:
    allow_full_metrics: true
    allowed_source_cidrs: [192.0.2.0/24]
    owner: operations
    reason: managed scraper
    expires_at: %q
`
	managed := "metrics_listen: 192.0.2.10:9091\n" + fmt.Sprintf(exposure, time.Now().UTC().Add(time.Hour).Format(time.RFC3339))
	if err := os.WriteFile(policy, []byte(managed), 0o600); err != nil {
		t.Fatal(err)
	}
	preview := func(path string) (string, error) {
		var out bytes.Buffer
		cmd := DiscoverCmd()
		cmd.SetOut(&out)
		cmd.SilenceErrors, cmd.SilenceUsage = true, true
		cmd.SetArgs([]string{"--generate", "--home", home, "--config", path})
		err := cmd.Execute()
		return out.String(), err
	}
	out, err := preview(policy)
	if err == nil || cliutil.ExitCodeOf(err) != 2 || !strings.Contains(err.Error(), "containment.metrics_exposure") ||
		!strings.Contains(err.Error(), "--config PATH") || !strings.Contains(err.Error(), "metrics_listen") ||
		strings.Contains(err.Error(), "managed scraper") || !strings.Contains(out, "MCP Servers: 2 total") || strings.Contains(out, "After:") {
		t.Fatalf("expected inventory and safe recovery without replacements, got %v\n%s", err, out)
	}
	out, err = preview(writeWrapperPolicy(t))
	requireUnprotectedExit(t, err)
	if strings.Count(out, "After:") != 2 {
		t.Fatalf("expected both replacements with a separate config, got %s", out)
	}
	if got, err := os.ReadFile(filepath.Clean(policy)); err != nil || string(got) != managed {
		t.Fatalf("managed config changed or unreadable: %v", err)
	}
}

func TestDiscoverGenerateRejectsListenerOnlyConfig(t *testing.T) {
	home := mixedWrapperHome(t)
	policy := writeWrapperPolicy(t)
	door := fmt.Sprintf("mcp_door:\n  enabled: true\n  issuer: https://issuer.example\n  audience: https://resource.example/mcp\n  mode: jwt\n  jwks_file: %q\n", filepath.Join(home, "keys.json"))
	if err := os.WriteFile(policy, []byte(door), 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	cmd := DiscoverCmd()
	cmd.SetOut(&out)
	cmd.SilenceErrors, cmd.SilenceUsage = true, true
	cmd.SetArgs([]string{"--generate", "--home", home, "--config", policy})
	err := cmd.Execute()
	if cliutil.ExitCodeOf(err) != 2 || !strings.Contains(err.Error(), "mcp_door") ||
		!strings.Contains(err.Error(), "--listen") || !strings.Contains(err.Error(), "--config PATH") ||
		!strings.Contains(out.String(), "MCP Servers: 2 total") || strings.Contains(out.String(), "After:") {
		t.Fatalf("expected inventory and guidance without replacements, got %v\n%s", err, out.String())
	}
}

func TestDiscoverGenerateSharedConfigWarnings(t *testing.T) {
	home := t.TempDir()
	if err := os.WriteFile(filepath.Join(home, ".claude.json"), []byte(`{"mcpServers":{"one":{"command":"demo"},"two":{"command":"demo"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	policy := writeWrapperPolicy(t)
	dir := filepath.Join(home, "recorder")
	key := filepath.Join(home, "signing.key")
	recorder := func(dir, key string) string {
		return fmt.Sprintf("flight_recorder:\n  enabled: true\n  dir: %q\n  signing_key_path: %q\n", dir, key)
	}
	const operatorAPI = "kill_switch:\n  api_listen: 127.0.0.1:9090\n  api_token: fixture\n"
	const noDefer = "defer:\n  enabled: false\n"
	for _, tc := range []struct {
		yaml                                                        string
		metrics, api, v3, auto, chains, relative, journal, recovery int
	}{
		{yaml: "mode: balanced\n"},
		{yaml: "metrics_listen: 127.0.0.1:9091\n", metrics: 1},
		{yaml: operatorAPI, api: 1},
		{yaml: operatorAPI + noDefer},
		{yaml: operatorAPI + noDefer + "session_profiling:\n  enabled: true\n", api: 1},
		{yaml: recorder(dir, key), auto: 1},
		{yaml: recorder(dir, key) + "mcp_tool_policy:\n  enabled: true\n  action: defer\n  defer_resolver_profiles:\n    approve:\n      exec: [\"/bin/echo\", \"allow\"]\n  rules:\n    - name: hold\n      tool_pattern: ^echo$\n      resolution_policy:\n        resolver_profile: approve\n        allow_on:\n          approval: true\n", auto: 1, journal: 1},
		{yaml: recorder("recorder", key), relative: 1, auto: 1},
		{yaml: recorder(dir, "signing.key"), relative: 1, auto: 1},
		{yaml: recorder("recorder", "signing.key") + "  receipt_format: v3\n", v3: 1, relative: 1},
		{yaml: recorder(dir, key) + "  receipt_format: legacy\n"},
		{yaml: "flight_recorder:\n  enabled: false\n"},
		{yaml: "flight_recorder:\n  enabled: false\n  dir: recorder\n" + noDefer, relative: 1, recovery: 1},
		{yaml: fmt.Sprintf("flight_recorder:\n  enabled: false\n  dir: %q\n  receipt_format: legacy\n", dir), recovery: 1},
		{yaml: recorder(dir, key) + "  receipt_chains: 1\n", auto: 1},
		{yaml: recorder(dir, key) + "  receipt_chains: 2\n", chains: 1},
	} {
		if err := os.WriteFile(policy, []byte(tc.yaml), 0o600); err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		cmd := DiscoverCmd()
		cmd.SetOut(&out)
		cmd.SilenceErrors, cmd.SilenceUsage = true, true
		cmd.SetArgs([]string{"--generate", "--home", home, "--config", policy})
		requireUnprotectedExit(t, cmd.Execute())
		got := out.String()
		if strings.Count(got, "After:") != 2 || !strings.Contains(got, "read the config at launch") ||
			strings.Count(got, "already uses v3") != tc.auto ||
			strings.Count(got, "This policy can hold calls") != tc.journal ||
			strings.Count(got, "pending calls can prevent startup") != tc.recovery ||
			strings.Count(got, "original recorder and signing key") != tc.recovery ||
			strings.Count(got, "unauthenticated listener") != tc.metrics || strings.Count(got, "only one proxy") != tc.v3 ||
			strings.Count(got, "even if startup fails") != tc.v3 || strings.Count(got, "working directory") != tc.relative ||
			strings.Count(got, "Once a wrapper is in place") != 1 ||
			strings.Count(got, "kill_switch.api_listen") != tc.api || strings.Count(got, "flight_recorder.receipt_chains") != tc.chains {
			t.Fatalf("config %q:\n%s", tc.yaml, got)
		}
	}
}

func TestDiscoverGenerateNamesRelativePaths(t *testing.T) {
	home := t.TempDir()
	if err := os.WriteFile(filepath.Join(home, ".claude.json"), []byte(`{"mcpServers":{"demo":{"command":"demo"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	policy := writeWrapperPolicy(t)
	for _, tc := range []struct {
		name, yaml string // %s is the directory prefix for each path.
		settings   []string
	}{
		{"recorder", "flight_recorder:\n  dir: '%[1]srec'\n  signing_key_path: '%[1]skey'\n", []string{"flight_recorder.dir", "flight_recorder.signing_key_path"}},
		{"recorder off", "flight_recorder:\n  enabled: false\n  dir: '%[1]srec'\n", []string{"flight_recorder.dir"}},
		{"kill switch", "kill_switch:\n  sentinel_file: '%[1]skill'\n", []string{"kill_switch.sentinel_file"}},
		{"rules", "rules:\n  rules_dir: '%[1]srules'\n", []string{"rules.rules_dir"}},
		{"integrity", "mcp_binary_integrity:\n  enabled: true\n  manifest_path: '%[1]sm.json'\n  signature_path: '%[1]sm.sig'\n", []string{"mcp_binary_integrity.manifest_path"}},
		{"signed integrity", "mcp_binary_integrity:\n  enabled: true\n  require_signature: true\n  trusted_signer: ops\n  manifest_path: '%[1]sm.json'\n  signature_path: '%[1]sm.sig'\n  keystore: '%[1]skeys'\n", []string{"mcp_binary_integrity.manifest_path", "mcp_binary_integrity.signature_path", "mcp_binary_integrity.keystore"}},
		{"baseline", "session_profiling:\n  enabled: true\nbehavioral_baseline:\n  enabled: true\n  profile_dir: '%[1]sprofiles'\n", []string{"behavioral_baseline.profile_dir"}},
		{"quarantine", "mcp_tool_policy:\n  quarantine_dir: '%[1]squarantine'\n", []string{"mcp_tool_policy.quarantine_dir"}},
		{"sandbox", "sandbox:\n  enabled: true\n  workspace: '%[1]swork'\n", []string{"sandbox.workspace"}},
		{"beside config", "dlp:\n  secrets_file: '%[1]ssecrets.txt'\n", nil}, // Load resolves this one.
	} {
		for _, prefix := range []string{"", home + string(filepath.Separator)} {
			t.Run(fmt.Sprintf("%s/absolute=%t", tc.name, prefix != ""), func(t *testing.T) {
				if err := os.WriteFile(filepath.Join(filepath.Dir(policy), "secrets.txt"), []byte("fixture-value\n"), 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(home, "secrets.txt"), []byte("fixture-value\n"), 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(policy, []byte(fmt.Sprintf(tc.yaml, prefix)), 0o600); err != nil {
					t.Fatal(err)
				}
				var out bytes.Buffer
				cmd := DiscoverCmd()
				cmd.SetOut(&out)
				cmd.SilenceErrors, cmd.SilenceUsage = true, true
				cmd.SetArgs([]string{"--generate", "--home", home, "--config", policy})
				requireUnprotectedExit(t, cmd.Execute())
				if !strings.Contains(out.String(), "After:") {
					t.Fatalf("expected a preview, got\n%s", &out)
				}
				if prefix != "" || tc.settings == nil {
					if strings.Contains(out.String(), "working directory") {
						t.Fatalf("unexpected relative path warning:\n%s", &out)
					}
					return
				}
				if !strings.Contains(out.String(), "Use absolute paths for "+strings.Join(tc.settings, ", ")+".\n") {
					t.Fatalf("warning does not name %v:\n%s", tc.settings, &out)
				}
			})
		}
	}
}

func TestDiscoverGenerateRejectsNonUTF8ConfigPath(t *testing.T) {
	home := t.TempDir()
	if err := os.WriteFile(filepath.Join(home, ".claude.json"), []byte(`{"mcpServers":{"demo":{"command":"demo"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	policy := filepath.Join(home, "policy\xff.yaml")
	if err := os.WriteFile(policy, []byte("mode: balanced\n"), 0o600); err != nil {
		t.Skipf("filesystem rejects non-UTF-8 names: %v", err)
	}
	var out bytes.Buffer
	cmd := DiscoverCmd()
	cmd.SetOut(&out)
	cmd.SilenceErrors, cmd.SilenceUsage = true, true
	cmd.SetArgs([]string{"--generate", "--home", home, "--config", policy})
	if err := cmd.Execute(); cliutil.ExitCodeOf(err) != 2 || !strings.Contains(err.Error(), "UTF-8") || strings.Contains(out.String(), "After:") {
		t.Fatalf("expected a UTF-8 path error, got %v\n%s", err, &out)
	}
}
