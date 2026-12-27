// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package discover

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/BurntSushi/toml"
)

const testWrapperPolicy = "C:\\User Files\\MCP policy.yaml"

// TestGenerateTOMLWrapperSuggestionsComposeIntoOneConfig applies every After
// snippet the way an operator would, replacing each server's table in one
// config.toml, and requires the result to load. Each snippet parsing alone is
// not enough: a bare [mcp_servers] header in every snippet is valid once and
// a duplicate table declaration the second time, which makes the client
// refuse the whole file.
func TestGenerateTOMLWrapperSuggestionsComposeIntoOneConfig(t *testing.T) {
	servers := []MCPServer{
		{Client: clientCodex, ServerName: "api.vendor.example", Transport: TransportStdio, Command: "npx", Args: []string{"-y", "server"}},
		{Client: clientCodex, ServerName: `odd "name" = 0`, Transport: TransportStdio, Command: "uvx", Args: []string{"tool"}},
		{Client: clientCodex, ServerName: "remote", Transport: TransportHTTP, URL: "https://api.vendor.example/mcp"},
	}
	config := "[mcp_servers.untouched]\ncommand = \"node\"\n"
	for _, s := range servers {
		suggestion := generateWrapper(s, "/opt/pipelock", testWrapperPolicy)
		_, after, ok := strings.Cut(suggestion, "  After:\n")
		if !ok {
			t.Fatalf("no After snippet for %q: %s", s.ServerName, suggestion)
		}
		for _, line := range strings.Split(after, "\n") {
			if strings.TrimSpace(line) == "["+tomlKeyServers+"]" {
				t.Fatalf("snippet for %q declares the shared parent table:\n%s", s.ServerName, after)
			}
		}
		config += "\n" + after
	}
	var document map[string]map[string]map[string]any
	if _, err := toml.Decode(config, &document); err != nil {
		t.Fatalf("config with every suggestion applied does not load: %v\n%s", err, config)
	}
	entries := document[tomlKeyServers]
	if len(entries) != len(servers)+1 || entries["untouched"]["command"] != "node" {
		t.Fatalf("entries = %+v", entries)
	}
	for _, s := range servers {
		if got := entries[s.ServerName]["command"]; got != "/opt/pipelock" {
			t.Fatalf("server %q command = %v, want /opt/pipelock", s.ServerName, got)
		}
	}
}

func TestGenerateTOMLWrapperProducesParseableClientEntries(t *testing.T) {
	for _, tc := range []struct {
		name   string
		server MCPServer
		want   []string
	}{
		{"Codex stdio", MCPServer{Client: clientCodex, ServerName: "api.vendor.example", Transport: TransportStdio, Command: "npx", Args: []string{"-y", "server"}, Env: map[string]string{"API_KEY": "secret"}}, []string{"mcp", "proxy", flagConfig, testWrapperPolicy, "--env", "API_KEY", "--", "npx", "-y", "server"}},
		{"Grok HTTP", MCPServer{Client: clientGrok, ServerName: "remote", Transport: TransportHTTP, URL: "https://api.vendor.example/mcp"}, []string{"mcp", "proxy", flagConfig, testWrapperPolicy, "--upstream", "https://api.vendor.example/mcp"}},
		{"Codex repoint", MCPServer{Client: clientCodex, ServerName: "old", Transport: TransportStdio, Command: "/tmp/old", Args: []string{"mcp", "proxy", "--", "node", "server.js"}}, []string{"mcp", "proxy", "--", "node", "server.js"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			suggestion := generateWrapper(tc.server, "/opt/pipelock", testWrapperPolicy)
			_, rest, ok := strings.Cut(suggestion, "  Before:\n")
			if !ok {
				t.Fatalf("no Before snippet: %s", suggestion)
			}
			before, _, ok := strings.Cut(rest, "\n  After:\n")
			if !ok {
				t.Fatalf("no After boundary: %s", suggestion)
			}
			if _, err := toml.Decode(before, &map[string]any{}); err != nil {
				t.Fatalf("invalid Before TOML: %v\n%s", err, before)
			}
			_, after, ok := strings.Cut(suggestion, "  After:\n")
			if !ok {
				t.Fatalf("no After snippet: %s", suggestion)
			}
			var document map[string]any
			if _, err := toml.Decode(after, &document); err != nil {
				t.Fatalf("invalid TOML: %v\n%s", err, after)
			}
			servers, ok := document["mcp_servers"].(map[string]any)
			if !ok {
				t.Fatalf("no mcp_servers table: %+v", document)
			}
			entry, ok := servers[tc.server.ServerName].(map[string]any)
			if !ok || entry["command"] != "/opt/pipelock" {
				t.Fatalf("entry = %+v", entry)
			}
			args, ok := entry["args"].([]any)
			if !ok || len(args) != len(tc.want) {
				t.Fatalf("args = %+v, want %v", entry["args"], tc.want)
			}
			for i, want := range tc.want {
				if args[i] != want {
					t.Fatalf("args[%d] = %v, want %q", i, args[i], want)
				}
			}
			if strings.Contains(after, `"command":`) {
				t.Fatalf("JSON syntax in TOML: %s", after)
			}
		})
	}
}

func TestGenerateWrapperStdio(t *testing.T) {
	server := MCPServer{
		ServerName: kwFilesystem,
		Client:     clientCursor,
		Command:    testCmdNpx,
		Args:       []string{"-y", testServerFilesystemPkg, "/tmp"},
		Transport:  TransportStdio,
		Protection: Unprotected,
	}

	suggestion := generateWrapper(server, "/opt/pipelock", testWrapperPolicy)
	if suggestion == "" {
		t.Fatal("expected non-empty suggestion")
	}
	if got := generateWrapper(server, "/opt/pipelock", ""); strings.Contains(got, "After:") || !strings.Contains(got, "--config") {
		t.Fatalf("missing policy should offer recovery only: %s", got)
	}
	if !strings.Contains(suggestion, wrapperCommand) {
		t.Error("suggestion should contain pipelock")
	}
	if !strings.Contains(suggestion, wrapperArgMCP) {
		t.Error("suggestion should contain mcp")
	}
	if !strings.Contains(suggestion, wrapperArgProxy) {
		t.Error("suggestion should contain proxy")
	}
	if !strings.Contains(suggestion, testCmdNpx) {
		t.Error("suggestion should contain original command")
	}
}

func TestGenerateWrapperHTTP(t *testing.T) {
	server := MCPServer{
		ServerName: "remote",
		Client:     clientCursor,
		URL:        testHTTPMCPURL,
		Transport:  TransportHTTP,
		Protection: Unprotected,
	}

	suggestion := generateWrapper(server, "/opt/pipelock", testWrapperPolicy)
	if !strings.Contains(suggestion, "--upstream") {
		t.Error("HTTP suggestion should contain --upstream")
	}
	if !strings.Contains(suggestion, testHTTPMCPURL) {
		t.Error("suggestion should contain original URL")
	}
}

func TestGenerateWrapperJSONStaysReadable(t *testing.T) {
	const url = "https://api.vendor.example/mcp?a=1&b=2"
	const script = "echo <a> && printf '\x1f'"
	for _, tc := range []struct {
		name   string
		server MCPServer
		want   string
		last   string
	}{
		{"HTTP", MCPServer{Client: "cursor", Transport: TransportHTTP, URL: url}, url, url},
		{"stdio", MCPServer{Client: "cursor", Transport: TransportStdio, Command: "sh", Args: []string{"-c", script}}, "echo <a> && printf", script},
	} {
		t.Run(tc.name, func(t *testing.T) {
			suggestion := generateWrapper(tc.server, "/opt/pipelock", testWrapperPolicy)
			before, after, ok := strings.Cut(suggestion, "  After:\n")
			if !ok || !strings.Contains(before, tc.want) || !strings.Contains(after, tc.want) {
				t.Fatalf("value is not shown as written: %s", suggestion)
			}
			var entry struct{ Args []string }
			if err := json.Unmarshal([]byte("{"+after+"}"), &entry); err != nil {
				t.Fatalf("suggestion is not JSON: %v\n%s", err, after)
			}
			if len(entry.Args) == 0 || entry.Args[len(entry.Args)-1] != tc.last {
				t.Fatalf("args = %q, want last %q", entry.Args, tc.last)
			}
		})
	}
}

func TestGenerateWrapperUnknown(t *testing.T) {
	server := MCPServer{
		ServerName: "mystery",
		Transport:  "unknown",
		Protection: Unprotected,
	}

	suggestion := generateWrapper(server, "/opt/pipelock", testWrapperPolicy)
	if !strings.Contains(suggestion, "no suggestion") {
		t.Error("should indicate no suggestion available")
	}
}

func TestGenerateWrapperStdioWithEnv(t *testing.T) {
	server := MCPServer{
		ServerName: "brain",
		Client:     clientClaudeCode,
		Command:    testCmdNode,
		Args:       []string{testServerJS},
		Env:        map[string]string{"BRAIN_DIR": testDataDir, "API_KEY": secretMarker},
		Transport:  TransportStdio,
		Protection: Unprotected,
	}

	suggestion := generateWrapper(server, "/opt/pipelock", testWrapperPolicy)
	if !strings.Contains(suggestion, `"--env"`) {
		t.Error("suggestion should contain --env flags for env vars")
	}
	if !strings.Contains(suggestion, `"API_KEY"`) {
		t.Error("suggestion should contain API_KEY env var name")
	}
	if !strings.Contains(suggestion, `"BRAIN_DIR"`) {
		t.Error("suggestion should contain BRAIN_DIR env var name")
	}
	// Verify --env flags come before the -- separator
	envIdx := strings.Index(suggestion, `"--env"`)
	sepIdx := strings.Index(suggestion, `"--"`)
	if envIdx > sepIdx {
		t.Error("--env flags should appear before -- separator")
	}
}

func TestGenerateWrapperNoArgs(t *testing.T) {
	server := MCPServer{
		ServerName: "simple",
		Client:     clientCursor,
		Command:    "myserver",
		Args:       []string{},
		Transport:  TransportStdio,
		Protection: Unprotected,
	}

	suggestion := generateWrapper(server, "/opt/pipelock", testWrapperPolicy)
	if !strings.Contains(suggestion, wrapperCommand) {
		t.Error("suggestion should contain pipelock")
	}
	if !strings.Contains(suggestion, "myserver") {
		t.Error("suggestion should contain original command")
	}
}

func TestGenerateWrapperUnavailableExecutable(t *testing.T) {
	for _, server := range []MCPServer{
		{Client: "cursor", Transport: TransportStdio, Command: "demo"},
		{Client: clientCodex, Transport: TransportHTTP, URL: "https://api.vendor.example/mcp"},
		{Client: clientGrok, Transport: TransportStdio, Command: "old", Args: []string{"mcp", "proxy"}},
	} {
		if got := generateWrapper(server, "/bad\xff/path", testWrapperPolicy); !strings.Contains(got, "UTF-8") || strings.Contains(got, "After:") {
			t.Fatalf("invalid executable path produced %q", got)
		}
	}
	if got := generateWrapper(MCPServer{Transport: TransportStdio, Command: "server"}, "", testWrapperPolicy); !strings.Contains(got, "path is unavailable") {
		t.Fatalf("generateWrapper unavailable executable = %q", got)
	}
	resolver := func() (string, error) { return "/untrusted/partial/path", errors.New("unsupported") }
	if got := generateWrapperForCurrent(MCPServer{Transport: TransportStdio, Command: "server"}, testWrapperPolicy, resolver); !strings.Contains(got, "path is unavailable") {
		t.Fatalf("generateWrapper resolver error = %q", got)
	}
}

// TestGenerateWrapperRepointsBrokenWrapper proves a proxy-shaped entry whose
// executable is not this one gets a command repair, not a second wrap that
// would launch the same broken executable as its child.
func TestGenerateWrapperRepointsBrokenWrapper(t *testing.T) {
	server := MCPServer{
		ServerName: "everything",
		Client:     clientCursor,
		Command:    "/tmp/pipelock-dev",
		Args:       []string{wrapperArgMCP, wrapperArgProxy, flagConfig, "/tmp/pipelock.yaml", "--", testCmdNpx, "-y", "server-everything"},
		Transport:  TransportStdio,
		Protection: Unprotected,
	}

	suggestion := generateWrapper(server, "/opt/pipelock", testWrapperPolicy)
	if strings.Count(suggestion, "/tmp/pipelock-dev") != 1 {
		t.Fatalf("broken executable should appear only in Before, got:\n%s", suggestion)
	}
	if !strings.Contains(suggestion, `"command": "/opt/pipelock"`) {
		t.Fatalf("suggestion should point command at this executable:\n%s", suggestion)
	}
	if strings.Contains(suggestion, `"--", "/tmp/pipelock-dev"`) {
		t.Fatalf("suggestion double-wraps the broken wrapper:\n%s", suggestion)
	}
}
