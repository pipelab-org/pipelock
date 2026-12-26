// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package setup

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// An entry with a url and no type is a remote server the installer can't
// classify. It must stay as it was, and the warning must say what that means.
func TestJetbrainsInstall_ExplainsRemoteServerWithoutType(t *testing.T) {
	const remoteURL = "https://api.vendor.example/workspace-4821/mcp"
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Chdir(home)
	path := filepath.Join(home, filepath.Join(".junie", "mcp", "mcp.json"))
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(`{"`+junieServersKey+`":{"remote":{"url":"`+remoteURL+`"},"local":{"command":"node"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := JetbrainsCmd()
	var warnings bytes.Buffer
	cmd.SetOut(io.Discard)
	cmd.SetErr(&warnings)
	cmd.SetArgs([]string{"install"})
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	cfg, _, err := readMCPConfig(path, junieServersKey)
	if err != nil {
		t.Fatal(err)
	}
	if remote := cfg.Servers["remote"]; len(remote) != 1 || remote[mcpFieldURL] != remoteURL {
		t.Errorf("remote entry changed: %v", remote)
	}
	if !isWrappedBySelf(cfg.Servers["local"]) {
		t.Errorf("local entry not wrapped: %v", cfg.Servers["local"])
	}
	got := warnings.String()
	for _, want := range []string{`skipping server "remote"`, "doesn't check its traffic", "pipelock mcp proxy --upstream"} {
		if !strings.Contains(got, want) {
			t.Errorf("warning lacks %q: %s", want, got)
		}
	}
	// A url can hold an account name or token, so it isn't repeated.
	if strings.Contains(got, "missing command") || strings.Contains(got, "workspace-4821") {
		t.Errorf("warning names the wrong problem or prints the url: %s", got)
	}
}

// When an untyped remote entry also carries static headers, the manual proxy
// hint must mention --header-file without printing the URL or header values.
func TestJetbrainsInstall_ExplainsRemoteServerWithHeaders(t *testing.T) {
	const remoteURL = "https://api.vendor.example/workspace-4821/mcp"
	const headerSecret = "example-header-token-9911"
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Chdir(home)
	path := filepath.Join(home, filepath.Join(".junie", "mcp", "mcp.json"))
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	content := `{"` + junieServersKey + `":{"remote":{"url":"` + remoteURL + `","headers":{"Authorization":"Bearer ` + headerSecret + `"}}}}`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(home, "pipelock.yaml")
	if err := os.WriteFile(configPath, []byte("mode: balanced\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := JetbrainsCmd()
	var warnings bytes.Buffer
	cmd.SetOut(io.Discard)
	cmd.SetErr(&warnings)
	cmd.SetArgs([]string{"install", "--config", configPath})
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	got := warnings.String()
	// The hand-written command must name the config the installer selected.
	wantHint := `pipelock mcp proxy --upstream URL --header-file PATH --config "` + configPath + `"`
	for _, want := range []string{`skipping server "remote"`, wantHint} {
		if !strings.Contains(got, want) {
			t.Errorf("warning lacks %q: %s", want, got)
		}
	}
	if strings.Contains(got, "workspace-4821") || strings.Contains(got, headerSecret) {
		t.Errorf("warning leaked url or header secret: %s", got)
	}
}
