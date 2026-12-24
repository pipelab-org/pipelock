// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package setup

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/BurntSushi/toml"
)

func TestCodexEnvironmentValueNotWrittenOrShown(t *testing.T) {
	value := "sk-" + strings.Repeat("synthetic", 5)
	bin, log := fakeCodex(t, fmt.Sprintf(`[{"name":"example","transport":{"type":"stdio","command":"node","env":{"EXAMPLE_TOKEN":%q}}}]`, value))
	output, err := executeCodexRepair(t, bin, "install")
	if err != nil {
		t.Fatal(err)
	}
	config, err := os.ReadFile(filepath.Join(os.Getenv("CODEX_HOME"), "config.toml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(config)+output, value) {
		t.Error("the configured value stayed in the config or was printed")
	}
	if args := strings.Join(codexEntryArgs(t, "example"), " "); !strings.Contains(args, "--env EXAMPLE_TOKEN -- node") {
		t.Errorf("wrapper did not forward the name: %s", args)
	}
	assertCodexEnvNames(t, "example", []string{"EXAMPLE_TOKEN"})
	assertCodexOnlyListed(t, log)
}

// All fixture literals are synthetic. Never consult the developer's Codex home.
func seedCodexTestConfig(t *testing.T, listJSON string) {
	t.Helper()
	t.Setenv("CODEX_HOME", t.TempDir())
	var servers []codexMCPServer
	if err := json.Unmarshal([]byte(listJSON), &servers); err != nil {
		t.Fatal(err)
	}
	entries := make(map[string]any)
	for _, server := range servers {
		entry := map[string]any{"command": server.Transport.Command, "args": server.Transport.Args}
		if server.Transport.URL != "" {
			entry = map[string]any{"url": server.Transport.URL}
		}
		if len(server.Transport.Env) > 0 {
			entry["env"] = server.Transport.Env
		}
		if len(server.Transport.EnvVars) > 0 {
			entry["env_vars"] = server.Transport.EnvVars
		}
		entries[server.Name] = entry
		for key, value := range server.Transport.Env {
			if key != "" && !strings.ContainsAny(key, "=\x00") {
				t.Setenv(key, value)
			}
		}
	}
	var output bytes.Buffer
	if err := toml.NewEncoder(&output).Encode(map[string]any{"mcp_servers": entries}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(os.Getenv("CODEX_HOME"), "config.toml"), output.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
}

// codexEntry reads one server's entry back from the config on disk.
func codexEntry(t *testing.T, name string) map[string]any {
	t.Helper()
	var document struct {
		Servers map[string]map[string]any `toml:"mcp_servers"`
	}
	if _, err := toml.DecodeFile(filepath.Join(os.Getenv("CODEX_HOME"), "config.toml"), &document); err != nil {
		t.Fatal(err)
	}
	return document.Servers[name]
}

func codexEntryArgs(t *testing.T, name string) []string {
	t.Helper()
	var args []string
	items, _ := codexEntry(t, name)["args"].([]any)
	for _, item := range items {
		args = append(args, item.(string))
	}
	return args
}

// assertCodexOnlyListed fails if setup ran any codex command except mcp list,
// which fakeCodex doesn't log.
func assertCodexOnlyListed(t *testing.T, log string) {
	t.Helper()
	if data, err := os.ReadFile(filepath.Clean(log)); err == nil && len(data) > 0 {
		t.Errorf("setup changed servers through the Codex CLI: %q", data)
	}
}

func assertCodexEnvNames(t *testing.T, name string, want []string) {
	t.Helper()
	path := filepath.Join(os.Getenv("CODEX_HOME"), "config.toml")
	var document struct {
		Servers map[string]struct {
			Env     map[string]string `toml:"env"`
			EnvVars []string          `toml:"env_vars"`
		} `toml:"mcp_servers"`
	}
	if _, err := toml.DecodeFile(path, &document); err != nil {
		t.Fatal(err)
	}
	server, found := document.Servers[name]
	if !found || len(server.Env) != 0 || !reflect.DeepEqual(server.EnvVars, want) {
		t.Fatalf("server %q did not persist exactly the expected environment names", name)
	}
	if runtime.GOOS != osWindows {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("config mode = %o", info.Mode().Perm())
		}
	}
}

func TestCodexEnvironmentRefusalBeforeMutation(t *testing.T) {
	for _, tc := range []struct{ name, inherited string }{
		{"missing", ""}, {"mismatched", "another-value"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const key = "EXAMPLE_TOKEN"
			value := "sk-" + strings.Repeat("synthetic", 5)
			bin, _ := fakeCodex(t, fmt.Sprintf(`[{"name":"example","transport":{"type":"stdio","command":"node","env":{%q:%q}}}]`, key, value))
			before := codexEntry(t, "example")
			t.Setenv(key, tc.inherited)
			if tc.name == "missing" {
				if err := os.Unsetenv(key); err != nil {
					t.Fatal(err)
				}
			}
			_, err := executeCodexRepair(t, bin, "install")
			if err == nil || !strings.Contains(err.Error(), key) || !strings.Contains(err.Error(), "export") || strings.Contains(err.Error(), value) {
				t.Fatalf("expected refusal naming only key and remedy, got %v", err)
			}
			if !reflect.DeepEqual(before, codexEntry(t, "example")) {
				t.Fatal("refusal changed the server")
			}
		})
	}
}

func TestCodexEnvironmentMalformedNames(t *testing.T) {
	for _, key := range []string{"", "--config", "A=B", "A\x00B"} {
		t.Run(key, func(t *testing.T) {
			for _, transport := range []codexMCPTransport{
				{Env: map[string]string{key: "test-only-value"}}, {EnvVars: []string{key}},
			} {
				if err := validateCodexEnv(transport); err == nil || !strings.Contains(err.Error(), "name") {
					t.Fatal("malformed name accepted")
				}
				server := codexMCPServer{Transport: transport}
				if unsupportedCodexInstallReason(server) == "" || unsupportedCodexRemoveReason(server) == "" {
					t.Fatal("malformed name reached a plan")
				}
			}
		})
	}
}

func TestCodexEnvironmentWhitelistLifecycle(t *testing.T) {
	bin, _ := fakeCodex(t, `[{"name":"example","transport":{"type":"stdio","command":"node","env":{"EXAMPLE_EMPTY":""},"env_vars":["EXAMPLE_NAME","EXAMPLE_EMPTY","EXAMPLE_NAME"]}}]`)
	if _, err := executeCodexRepair(t, bin, "install"); err != nil {
		t.Fatal(err)
	}
	want := []string{"EXAMPLE_EMPTY", "EXAMPLE_NAME"}
	assertCodexEnvNames(t, "example", want)
	if args := strings.Join(codexEntryArgs(t, "example"), " "); !strings.Contains(args, "--env EXAMPLE_EMPTY --env EXAMPLE_NAME -- node") {
		t.Fatalf("whitelist not passed to inner proxy: %s", args)
	}
	// Codex now reports only names; remove must retain them too.
	wrapped, err := json.Marshal([]codexMCPServer{{Name: "example", Transport: codexMCPTransport{
		Type: codexTransportStdio, Command: codexEntry(t, "example")["command"].(string), Args: codexEntryArgs(t, "example"), EnvVars: want,
	}}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(filepath.Dir(bin), "list.json"), wrapped, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := executeCodexRepair(t, bin, "remove"); err != nil {
		t.Fatal(err)
	}
	if entry := codexEntry(t, "example"); entry["command"] != "node" || len(codexEntryArgs(t, "example")) != 0 {
		t.Fatalf("original command not restored: %v", entry)
	}
	assertCodexEnvNames(t, "example", want)
}

func TestCodexEnvironmentConfigErrors(t *testing.T) {
	t.Run("malformed", func(t *testing.T) {
		t.Setenv("CODEX_HOME", t.TempDir())
		if err := os.WriteFile(filepath.Join(os.Getenv("CODEX_HOME"), "config.toml"), []byte("bad = [sensitive-literal"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := readCodexConfig(); err == nil || !strings.Contains(err.Error(), "cannot parse") || strings.Contains(err.Error(), "sensitive-literal") {
			t.Fatalf("unexpected error: %v", err)
		}
	})
	t.Run("relative home", func(t *testing.T) {
		dir := t.TempDir()
		t.Chdir(dir)
		if err := os.Mkdir("codex", 0o750); err != nil {
			t.Fatal(err)
		}
		t.Setenv("CODEX_HOME", "codex")
		resolved, err := filepath.EvalSymlinks(dir)
		if err != nil {
			t.Fatal(err)
		}
		if path, err := codexConfigPath(); err != nil || path != filepath.Join(resolved, "codex", "config.toml") {
			t.Fatalf("got %q, %v", path, err)
		}
	})
	t.Run("home through a link and its parent", func(t *testing.T) {
		if runtime.GOOS == osWindows {
			t.Skip("symlink creation needs privileges on Windows")
		}
		dir, err := filepath.EvalSymlinks(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(dir, "real", "deep"), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(dir, "real", "deep"), filepath.Join(dir, "link")); err != nil {
			t.Fatal(err)
		}
		// Codex follows the link before "..", so this is dir/real, not dir.
		t.Setenv("CODEX_HOME", dir+"/link/..")
		if path, err := codexConfigPath(); err != nil || path != filepath.Join(dir, "real", "config.toml") {
			t.Fatalf("got %q, %v", path, err)
		}
	})
	t.Run("default home", func(t *testing.T) {
		t.Setenv("CODEX_HOME", "")
		home, err := filepath.EvalSymlinks(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		t.Setenv("HOME", home)
		if runtime.GOOS == osWindows {
			t.Setenv("USERPROFILE", home)
		}
		if err := os.Mkdir(filepath.Join(home, ".codex"), 0o750); err != nil {
			t.Fatal(err)
		}
		if path, err := codexConfigPath(); err != nil || path != filepath.Join(home, ".codex", "config.toml") {
			t.Fatalf("wrong default home: %q, %v", path, err)
		}
	})
	t.Run("missing config", func(t *testing.T) {
		t.Setenv("CODEX_HOME", t.TempDir())
		config, err := readCodexConfig()
		if err != nil || config.unwritableReason("example", codexMCPTransport{Command: "node"}) == "" {
			t.Fatalf("a server with no config entry looked editable: %v", err)
		}
	})
}

func replaceCodexForTest(t *testing.T, transport codexMCPTransport) error {
	t.Helper()
	config, err := readCodexConfig()
	if err != nil {
		t.Fatal(err)
	}
	if err := config.replace("example", transport); err != nil {
		return err
	}
	return config.save(io.Discard, false)
}

func TestCodexEnvironmentPreservesUnrelatedConfig(t *testing.T) {
	t.Setenv("CODEX_HOME", t.TempDir())
	path := filepath.Join(os.Getenv("CODEX_HOME"), "config.toml")
	content := "model = 'example'\n[profiles.work]\nmodel = 'other'\n[mcp_servers.example]\ncommand = 'node'\nargs = ['with spaces']\n[mcp_servers.example.env]\nEXAMPLE_NAME = 'old-value'\n[mcp_servers.other]\nurl = 'https://api.vendor.example/mcp'\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := replaceCodexForTest(t, codexMCPTransport{Command: "node", Args: []string{"with spaces"}, EnvVars: []string{"EXAMPLE_NAME"}}); err != nil {
		t.Fatal(err)
	}
	assertCodexEnvNames(t, "example", []string{"EXAMPLE_NAME"})
	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		t.Fatal(err)
	}
	var before, after map[string]any
	if _, err := toml.Decode(content, &before); err != nil {
		t.Fatal(err)
	}
	if _, err := toml.Decode(string(data), &after); err != nil {
		t.Fatal(err)
	}
	oldServer := before["mcp_servers"].(map[string]any)["example"].(map[string]any)
	delete(oldServer, "env")
	// Compare the semantic document, allowing only the intended whitelist change.
	delete(after["mcp_servers"].(map[string]any)["example"].(map[string]any), "env_vars")
	if !reflect.DeepEqual(before, after) {
		t.Fatal("unrelated TOML data changed")
	}
}

func TestCodexEnvironmentURLCannotDropWhitelist(t *testing.T) {
	server := codexMCPServer{Name: "example", Transport: codexMCPTransport{
		Type: codexTransportStdio, Command: pipelockBin,
		Args: wrapCodexURL("https://api.vendor.example/mcp", ""), EnvVars: []string{"EXAMPLE_NAME"},
	}}
	if _, err := planCodexRemove([]codexMCPServer{server}); err == nil || !strings.Contains(err.Error(), "environment cannot be preserved") {
		t.Fatalf("URL unwrap silently dropped whitelist: %v", err)
	}
}

func TestCodexEnvironmentAtomicWriteFailure(t *testing.T) {
	if runtime.GOOS == osWindows {
		t.Skip("Unix directory permissions required")
	}
	home := t.TempDir()
	t.Setenv("CODEX_HOME", home)
	path := filepath.Join(home, "config.toml")
	content := []byte("[mcp_servers.example]\ncommand = 'node'\n")
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(home, os.ModeDir|0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(home, os.ModeDir|0o750) })
	err := replaceCodexForTest(t, codexMCPTransport{Command: "node", EnvVars: []string{"EXAMPLE_NAME"}})
	if err == nil {
		t.Fatal("unwritable config directory accepted")
	}
	data, readErr := os.ReadFile(filepath.Clean(path))
	if readErr != nil || !bytes.Equal(data, content) {
		t.Fatal("failed atomic write damaged original")
	}
}

func TestCodexEnvironmentMissingHome(t *testing.T) {
	t.Setenv("CODEX_HOME", "")
	t.Setenv("HOME", "")
	if runtime.GOOS == osWindows {
		t.Setenv("USERPROFILE", "")
	}
	if _, err := readCodexConfig(); err == nil {
		t.Fatal("accepted an unavailable home")
	}
}

const codexLocalTimeChildEnv = "PIPELOCK_TEST_CODEX_LOCAL_TIME_CHILD"

// The TOML library fixes its local-time offset at package init, and Go names the
// local zone differently when TZ=UTC is explicit. Rerun this test in child
// processes for a non-UTC zone and for explicit UTC.
func TestCodexEnvironmentPreservesLocalTimes(t *testing.T) {
	if os.Getenv(codexLocalTimeChildEnv) == "" {
		for _, zone := range []string{"America/New_York", "UTC"} {
			t.Run(zone, func(t *testing.T) {
				if _, err := time.LoadLocation(zone); err != nil {
					t.Skip("zoneinfo unavailable")
				}
				self, err := os.Executable()
				if err != nil {
					t.Fatal(err)
				}
				cmd := exec.CommandContext(t.Context(), self, "-test.run=^TestCodexEnvironmentPreservesLocalTimes$", "-test.count=1", "-test.v") // #nosec G204 -- reruns this test binary with a fixed test filter.
				cmd.Env = append(os.Environ(), "TZ="+zone, codexLocalTimeChildEnv+"="+zone)
				out, err := cmd.CombinedOutput()
				if err != nil || !strings.Contains(string(out), "--- PASS: TestCodexEnvironmentPreservesLocalTimes") {
					t.Fatalf("child run failed: %v\n%s", err, out)
				}
			})
		}
		return
	}
	if _, offset := time.Now().Zone(); offset == 0 && os.Getenv(codexLocalTimeChildEnv) != "UTC" {
		t.Fatal("child process did not run with a non-UTC offset")
	}
	t.Setenv("CODEX_HOME", t.TempDir())
	path := filepath.Join(os.Getenv("CODEX_HOME"), "config.toml")
	content := "wake = 07:32:00\nstamp = 2026-01-02T03:04:05\nday = 2026-01-02\nzoned = 2026-01-02T03:04:05+02:00\n" +
		"utc = 2026-01-02T03:04:05Z\nnumeric = 2026-01-02T03:04:05+00:00\nunknown = 2026-01-02T03:04:05-00:00\n" +
		"[mcp_servers.example]\ncommand = 'node'\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := replaceCodexForTest(t, codexMCPTransport{Command: "node", EnvVars: []string{"EXAMPLE_NAME"}}); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		t.Fatal(err)
	}
	// -00:00 has no distinct decoded form, so it is written as the same zero offset.
	for _, want := range []string{
		"wake = 07:32:00\n", "stamp = 2026-01-02T03:04:05\n", "day = 2026-01-02\n", "zoned = 2026-01-02T03:04:05+02:00\n",
		"utc = 2026-01-02T03:04:05Z\n", "numeric = 2026-01-02T03:04:05+00:00\n", "unknown = 2026-01-02T03:04:05+00:00\n",
	} {
		if !strings.Contains(string(data), want) {
			t.Errorf("rewrite changed %q:\n%s", strings.TrimSpace(want), data)
		}
	}
}

func TestCodexEnvironmentRefusesLossyRewrite(t *testing.T) {
	// A zone the encoder cannot name reparses as an anonymous offset.
	lossy := map[string]any{"when": time.Date(2026, 1, 2, 3, 4, 5, 0, time.FixedZone("example-zone", 3600))}
	if _, err := encodeCodexConfig(lossy); err == nil || !strings.Contains(err.Error(), "without changing other settings") {
		t.Fatalf("lossy rewrite accepted: %v", err)
	}
	faithful := map[string]any{"nan": math.NaN(), "tables": []any{map[string]any{"a": int64(1)}}}
	if _, err := encodeCodexConfig(faithful); err != nil {
		t.Fatalf("faithful rewrite refused: %v", err)
	}
}

func TestCodexEnvironmentWritesThroughSymlink(t *testing.T) {
	if runtime.GOOS == osWindows {
		t.Skip("symlink creation needs privileges on Windows")
	}
	t.Setenv("CODEX_HOME", t.TempDir())
	target := filepath.Join(t.TempDir(), "managed.toml")
	if err := os.WriteFile(target, []byte("[mcp_servers.example]\ncommand = 'node'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(os.Getenv("CODEX_HOME"), "config.toml")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if err := replaceCodexForTest(t, codexMCPTransport{Command: "node", EnvVars: []string{"EXAMPLE_NAME"}}); err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(link)
	if err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatal("config symlink was replaced by a regular file")
	}
	assertCodexEnvNames(t, "example", []string{"EXAMPLE_NAME"})
}
