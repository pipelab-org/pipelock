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

func TestCodexEnvironmentNeverInArgv(t *testing.T) {
	for _, rollback := range []bool{false, true} {
		name := "add"
		if rollback {
			name = "rollback"
		}
		t.Run(name, func(t *testing.T) {
			value := "sk-" + strings.Repeat("synthetic", 5)
			t.Setenv("EXAMPLE_TOKEN", value)
			bin, log := fakeCodex(t, "[]")
			writeShellScript(t, bin, fmt.Sprintf("#!/bin/sh\nprintf '%%s\\000' \"$@\" >> %q\n", log))
			path := filepath.Join(os.Getenv("CODEX_HOME"), "config.toml")
			if err := os.WriteFile(path, []byte("[mcp_servers.example]\ncommand = 'node'\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			original := codexMCPTransport{Type: codexTransportStdio, Command: "node", Env: map[string]string{"EXAMPLE_TOKEN": value}}
			var err error
			if rollback {
				err = rollbackCodexAdd(t.Context(), bin, "example", original)
			} else {
				err = codexReplaceServer(t.Context(), io.Discard, bin, "example", codexMCPTransport{Command: "pipelock", Args: wrapCodexArgs("node", nil, original.Env, ""), Env: original.Env}, original)
			}
			if err != nil {
				t.Fatal(err)
			}
			data, err := os.ReadFile(filepath.Clean(log))
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(data), value) {
				t.Error("configured value appeared in captured subprocess argv")
			}
			if !strings.Contains(string(data), "mcp\x00add") {
				t.Error("positive control: no add invocation captured")
			}
			if !rollback && !strings.Contains(string(data), "--env\x00EXAMPLE_TOKEN") {
				t.Error("inner wrapper did not forward the name")
			}
			assertCodexEnvNames(t, "example", []string{"EXAMPLE_TOKEN"})
		})
	}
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
		entries[server.Name] = map[string]any{"command": server.Transport.Command, "args": server.Transport.Args}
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
			bin, log := fakeCodex(t, "[]")
			const key = "EXAMPLE_TOKEN"
			value := "sk-" + strings.Repeat("synthetic", 5)
			t.Setenv(key, tc.inherited)
			if tc.name == "missing" {
				if err := os.Unsetenv(key); err != nil {
					t.Fatal(err)
				}
			}
			transport := codexMCPTransport{Type: codexTransportStdio, Command: "node", Env: map[string]string{key: value}}
			err := codexReplaceServer(t.Context(), io.Discard, bin, "example", transport, transport)
			if err == nil || !strings.Contains(err.Error(), key) || !strings.Contains(err.Error(), "export") || strings.Contains(err.Error(), value) {
				t.Fatalf("expected refusal naming only key and remedy, got %v", err)
			}
			if data, _ := os.ReadFile(filepath.Clean(log)); len(data) != 0 {
				t.Fatal("refusal spawned a mutating command")
			}
			if err := rollbackCodexAdd(t.Context(), bin, "example", transport); err == nil {
				t.Fatal("rollback accepted unavailable value")
			}
			if data, _ := os.ReadFile(filepath.Clean(log)); len(data) != 0 {
				t.Fatal("rollback refusal spawned a command")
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
	bin, log := fakeCodex(t, `[{"name":"example","transport":{"command":"node"}}]`)
	t.Setenv("EXAMPLE_EMPTY", "")
	original := codexMCPTransport{Type: codexTransportStdio, Command: "node", Env: map[string]string{"EXAMPLE_EMPTY": ""}, EnvVars: []string{"EXAMPLE_NAME", "EXAMPLE_EMPTY", "EXAMPLE_NAME"}}
	plans, err := planCodexInstall([]codexMCPServer{{Name: "example", Transport: original}}, pipelockBin, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(plans) != 1 || plans[0].Action != codexActionWrapStdio {
		t.Fatal("name-only server skipped")
	}
	wrapped := codexMCPTransport{Type: codexTransportStdio, Command: pipelockBin, Args: plans[0].NewArgs, Env: plans[0].Env, EnvVars: plans[0].EnvVars}
	if err := codexReplaceServer(t.Context(), io.Discard, bin, "example", wrapped, original); err != nil {
		t.Fatal(err)
	}
	want := []string{"EXAMPLE_EMPTY", "EXAMPLE_NAME"}
	assertCodexEnvNames(t, "example", want)
	data, err := os.ReadFile(filepath.Clean(log))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "--env EXAMPLE_EMPTY --env EXAMPLE_NAME -- node") {
		t.Fatal("whitelist not passed to inner proxy")
	}
	// Codex now reports only names; remove must retain them too.
	wrapped.Env = nil
	wrapped.EnvVars = want
	removed, err := planCodexRemove([]codexMCPServer{{Name: "example", Transport: wrapped}})
	if err != nil {
		t.Fatal(err)
	}
	if len(removed) != 1 || removed[0].Action != codexActionUnwrapStdio {
		t.Fatal("name-only server could not be removed")
	}
	replacement := codexMCPTransport{Type: codexTransportStdio, Command: removed[0].NewCmd, Args: removed[0].NewArgs, EnvVars: removed[0].EnvVars}
	if err := codexReplaceServer(t.Context(), io.Discard, bin, "example", replacement, wrapped); err != nil {
		t.Fatal(err)
	}
	assertCodexEnvNames(t, "example", want)
}

func TestCodexEnvironmentConfigErrors(t *testing.T) {
	for _, tc := range []struct{ name, content, want string }{
		{"malformed", "bad = [sensitive-literal", "cannot parse"},
		{"missing servers", "model = 'example'", "mcp_servers"},
		{"missing server", "[mcp_servers.other]\ncommand = 'node'", "no server"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("CODEX_HOME", t.TempDir())
			path := filepath.Join(os.Getenv("CODEX_HOME"), "config.toml")
			if err := os.WriteFile(path, []byte(tc.content), 0o600); err != nil {
				t.Fatal(err)
			}
			err := persistCodexEntry("example", codexMCPTransport{EnvVars: []string{"EXAMPLE_NAME"}})
			if err == nil || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), "sensitive-literal") {
				t.Fatalf("unexpected error: %v", err)
			}
			data, err := os.ReadFile(filepath.Clean(path))
			if err != nil || string(data) != tc.content {
				t.Fatal("failed update changed the config")
			}
		})
	}
	t.Run("relative home", func(t *testing.T) {
		t.Chdir(t.TempDir())
		t.Setenv("CODEX_HOME", "relative")
		dir, err := os.Getwd() // a linked temporary directory reads back resolved
		if err != nil {
			t.Fatal(err)
		}
		if path, err := codexConfigPath(); err != nil || path != filepath.Join(dir, "relative", "config.toml") {
			t.Fatalf("relative home resolved to %q: %v", path, err)
		}
	})
	// Reading the wrong folder would drop an entry's tool limits when it is wrapped.
	t.Run("home beside a link target", func(t *testing.T) {
		root := t.TempDir()
		for _, dir := range []string{"work", filepath.Join("elsewhere", "target"), filepath.Join("elsewhere", "codex")} {
			if err := os.MkdirAll(filepath.Join(root, dir), 0o750); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.Symlink(filepath.Join(root, "elsewhere", "target"), filepath.Join(root, "work", "link")); err != nil {
			t.Skipf("symlinks unavailable: %v", err)
		}
		config := "[mcp_servers.example]\ncommand = \"node\"\nenabled_tools = [\"read\"]\n"
		if err := os.WriteFile(filepath.Join(root, "elsewhere", "codex", "config.toml"), []byte(config), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("CODEX_HOME", strings.Join([]string{root, "work", "link", "..", "codex"}, string(filepath.Separator)))
		servers, err := loadCodexSettings([]codexMCPServer{{Name: "example"}})
		if err != nil || len(servers) != 1 || servers[0].Transport.Settings["enabled_tools"] == nil {
			t.Fatalf("tool limits not read: %+v %v", servers, err)
		}
	})
	t.Run("default home", func(t *testing.T) {
		t.Setenv("CODEX_HOME", "")
		t.Setenv("HOME", t.TempDir())
		if runtime.GOOS == osWindows {
			t.Setenv("USERPROFILE", t.TempDir())
		}
		path, err := codexConfigPath()
		home, homeErr := os.UserHomeDir()
		if err != nil || homeErr != nil || path != filepath.Join(home, ".codex", "config.toml") {
			t.Fatal("wrong default home")
		}
	})
	t.Run("missing config", func(t *testing.T) {
		t.Setenv("CODEX_HOME", t.TempDir())
		if err := preflightCodexEnv(codexMCPTransport{EnvVars: []string{"EXAMPLE_NAME"}}); err == nil {
			t.Fatal("missing config accepted")
		}
	})
}

func TestCodexEnvironmentPreservesUnrelatedConfig(t *testing.T) {
	t.Setenv("CODEX_HOME", t.TempDir())
	path := filepath.Join(os.Getenv("CODEX_HOME"), "config.toml")
	content := "model = 'example'\n[profiles.work]\nmodel = 'other'\n[mcp_servers.example]\ncommand = 'node'\nargs = ['with spaces']\n[mcp_servers.example.env]\nEXAMPLE_NAME = 'old-value'\n[mcp_servers.other]\nurl = 'https://api.vendor.example/mcp'\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := persistCodexEntry("example", codexMCPTransport{EnvVars: []string{"EXAMPLE_NAME"}}); err != nil {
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

func TestCodexEnvironmentConfigFailureRollsBack(t *testing.T) {
	bin, log := fakeCodex(t, `[{"name":"example","transport":{"command":"node"}}]`)
	home := os.Getenv("CODEX_HOME")
	configPath := filepath.Join(home, "config.toml")
	countPath := filepath.Join(home, "add-count")
	// The first add succeeds but produces no matching config entry. Rollback's
	// add restores it, and the shared persistence path must restore the names.
	script := fmt.Sprintf(`#!/bin/sh
printf '%%s\000' "$@" >> %q
if [ "$1 $2" = "mcp add" ]; then
 if [ ! -e %q ]; then
  : > %q
  printf 'model = "example"\n' > %q
 else
  printf '[mcp_servers.example]\ncommand = "node"\n' > %q
 fi
fi
`, log, countPath, countPath, configPath, configPath)
	writeShellScript(t, bin, script)
	original := codexMCPTransport{Type: codexTransportStdio, Command: "node", EnvVars: []string{"EXAMPLE_NAME"}}
	err := codexReplaceServer(t.Context(), io.Discard, bin, "example", original, original)
	if err == nil || !strings.Contains(err.Error(), "rolled back to original config") {
		t.Fatalf("wrong rollback outcome: %v", err)
	}
	assertCodexEnvNames(t, "example", []string{"EXAMPLE_NAME"})
	data, readErr := os.ReadFile(filepath.Clean(log))
	if readErr != nil || strings.Count(string(data), "mcp\x00add") != 2 {
		t.Fatal("did not observe both add attempts")
	}
}

// Recording an entry's settings can fail for the replacement and again for the
// original. The user must still be able to recover the entry.
func TestCodexFailedRollbackKeepsOriginalConfig(t *testing.T) {
	const entry = "[mcp_servers.example]\nenabled_tools = [\"read\"]\n"
	stdio := codexMCPTransport{Type: codexTransportStdio, Command: "node", Settings: map[string]any{"enabled_tools": []any{"read"}}}
	url := codexMCPTransport{Type: "streamable_http", URL: "https://api.vendor.example/mcp", Settings: stdio.Settings}
	toStdio := func(bin string, original codexMCPTransport) error {
		return codexReplaceServer(t.Context(), io.Discard, bin, "example", codexMCPTransport{Command: "pipelock", Settings: original.Settings}, original)
	}
	toURL := func(bin string, original codexMCPTransport) error {
		return codexReplaceURL(t.Context(), io.Discard, bin, "example", url.URL, original)
	}
	for _, tc := range []struct {
		name     string
		contents string
		original codexMCPTransport
		replace  func(string, codexMCPTransport) error
	}{
		{"wrap url", entry + "url = \"https://api.vendor.example/mcp\"\n", url, toStdio},
		{"wrap stdio", entry + "command = \"node\"\n", stdio, toStdio},
		{"unwrap url", entry + "command = \"node\"\n", stdio, toURL},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bin, log := fakeCodex(t, "[]")
			path := filepath.Join(os.Getenv("CODEX_HOME"), "config.toml")
			reset := func(add string) {
				t.Helper()
				if err := os.WriteFile(path, []byte(tc.contents), 0o600); err != nil {
					t.Fatal(err)
				}
				writeShellScript(t, bin, fmt.Sprintf("#!/bin/sh\necho \"$@\" >> %q\n[ \"$2\" = add ] || exec sh -c ': > %s'\n%s\n", log, path, add))
			}
			copies := func() []string {
				t.Helper()
				found, err := filepath.Glob(path + ".pipelock-*")
				if err != nil {
					t.Fatal(err)
				}
				return found
			}

			reset(fmt.Sprintf("printf '[mcp_servers.example]\\n' > %q", path))
			if err := tc.replace(bin, tc.original); err != nil || len(copies()) != 0 {
				t.Fatalf("successful replace: %v, copies %v", err, copies())
			}

			// Every add leaves no entry to record the settings in.
			reset("exit 0")
			for want := 1; want <= 2; want++ { // a retry keeps the first copy
				err := tc.replace(bin, tc.original)
				found := copies()
				if err == nil || !strings.Contains(err.Error(), "rollback also failed") || len(found) != want {
					t.Fatalf("failed rollback: %v, copies %v", err, found)
				}
				named := false
				for _, saved := range found {
					named = named || strings.Contains(err.Error(), saved)
				}
				if !named {
					t.Fatalf("error does not name the copy: %v", err)
				}
				if want == 1 {
					data, readErr := os.ReadFile(filepath.Clean(found[0]))
					info, statErr := os.Stat(found[0])
					if readErr != nil || statErr != nil || string(data) != tc.contents || info.Mode().Perm() != 0o600 {
						t.Fatalf("copy %q does not hold the original: %v %v", data, readErr, statErr)
					}
				}
			}
		})
	}

	for _, changed := range []bool{false, true} {
		t.Run(fmt.Sprintf("failed remove, config changed %t", changed), func(t *testing.T) {
			bin, _ := fakeCodex(t, "[]")
			path := filepath.Join(os.Getenv("CODEX_HOME"), "config.toml")
			if err := os.WriteFile(path, []byte(entry), 0o600); err != nil {
				t.Fatal(err)
			}
			script := "#!/bin/sh\n"
			if changed {
				script += fmt.Sprintf(": > %q\n", path)
			}
			writeShellScript(t, bin, script+"exit 1\n")
			err := toStdio(bin, stdio)
			copies, globErr := filepath.Glob(path + ".pipelock-*")
			if err == nil || globErr != nil || (len(copies) == 1) != changed || strings.Contains(err.Error(), "saved at") != changed {
				t.Fatalf("remove failure: %v, copies %v", err, copies)
			}
		})
	}

	t.Run("no copy, no change", func(t *testing.T) {
		bin, log := fakeCodex(t, "[]")
		home := os.Getenv("CODEX_HOME")
		if err := os.WriteFile(filepath.Join(home, "config.toml"), []byte(entry), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(home, os.ModeDir|0o500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(home, os.ModeDir|0o750) })
		if err := toStdio(bin, stdio); err == nil {
			t.Fatal("replaced an entry without saving it")
		}
		if data, _ := os.ReadFile(filepath.Clean(log)); len(data) != 0 {
			t.Fatalf("ran codex before saving a copy: %s", data)
		}
	})
}

func TestCodexEnvironmentPreflightKeepsOriginal(t *testing.T) {
	bin, log := fakeCodex(t, `[{"name":"example","transport":{"command":"node"}}]`)
	t.Setenv("EXAMPLE_TOKEN", "")
	if err := os.Unsetenv("EXAMPLE_TOKEN"); err != nil {
		t.Fatal(err)
	}
	original := codexMCPTransport{Type: codexTransportStdio, Command: "node", Env: map[string]string{"EXAMPLE_TOKEN": "test-only-value"}}
	for _, replaceURL := range []bool{false, true} {
		var err error
		if replaceURL {
			err = codexReplaceURL(t.Context(), io.Discard, bin, "example", "https://api.vendor.example/mcp", original)
		} else {
			err = codexReplaceServer(t.Context(), io.Discard, bin, "example", codexMCPTransport{Command: "node"}, original)
		}
		if err == nil || !strings.Contains(err.Error(), "EXAMPLE_TOKEN") {
			t.Fatal("unrestorable original accepted")
		}
	}
	if data, _ := os.ReadFile(filepath.Clean(log)); len(data) != 0 {
		t.Fatal("preflight removed original server")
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
	err := persistCodexEntry("example", codexMCPTransport{EnvVars: []string{"EXAMPLE_NAME"}})
	if err == nil {
		t.Fatal("unwritable config directory accepted")
	}
	data, readErr := os.ReadFile(filepath.Clean(path))
	if readErr != nil || !bytes.Equal(data, content) {
		t.Fatal("failed atomic write damaged original")
	}
}

func TestCodexEnvironmentErrorGuards(t *testing.T) {
	t.Run("invalid persistence name", func(t *testing.T) {
		err := persistCodexEntry("example", codexMCPTransport{EnvVars: []string{"A=B"}})
		if err == nil || !strings.Contains(err.Error(), "name") {
			t.Fatal("persistence accepted an invalid name")
		}
	})
	t.Run("missing home", func(t *testing.T) {
		t.Setenv("CODEX_HOME", "")
		t.Setenv("HOME", "")
		if runtime.GOOS == osWindows {
			t.Setenv("USERPROFILE", "")
		}
		if err := preflightCodexEnv(codexMCPTransport{EnvVars: []string{"EXAMPLE_NAME"}}); err == nil {
			t.Fatal("preflight accepted an unavailable home")
		}
	})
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
	if err := persistCodexEntry("example", codexMCPTransport{EnvVars: []string{"EXAMPLE_NAME"}}); err != nil {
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
	if err := persistCodexEntry("example", codexMCPTransport{EnvVars: []string{"EXAMPLE_NAME"}}); err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(link)
	if err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatal("config symlink was replaced by a regular file")
	}
	assertCodexEnvNames(t, "example", []string{"EXAMPLE_NAME"})
}

func TestCodexAddRemovesRegistrationWhenEnvNamesNotPersisted(t *testing.T) {
	if runtime.GOOS == osWindows {
		t.Skip("shell helper not supported on Windows")
	}
	dir := t.TempDir()
	t.Setenv("CODEX_HOME", dir)
	// The add "succeeds" but writes no server entry, so persisting env_vars fails.
	if err := os.WriteFile(filepath.Join(dir, "config.toml"), []byte("[mcp_servers.other]\ncommand = 'node'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	invokeLog := filepath.Join(dir, "invocations.log")
	codexBin := filepath.Join(dir, "codex")
	writeShellScript(t, codexBin, fmt.Sprintf("#!/bin/sh\necho \"$@\" >> %q\nexit 0\n", invokeLog))
	t.Setenv("EXAMPLE_NAME", "x")

	err := addCodexStdio(t.Context(), codexBin, "example", codexMCPTransport{
		Type: codexTransportStdio, Command: "/usr/bin/node", Args: []string{"server.js"}, EnvVars: []string{"EXAMPLE_NAME"},
	})
	if err == nil || !strings.Contains(err.Error(), "no server") {
		t.Fatalf("addCodexStdio error = %v, want persistence failure", err)
	}
	data, readErr := os.ReadFile(filepath.Clean(invokeLog))
	if readErr != nil {
		t.Fatal(readErr)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != 2 || !strings.HasPrefix(lines[0], "mcp add example ") || lines[1] != "mcp remove example" {
		t.Fatalf("invocations = %q, want add then remove of the incomplete registration", lines)
	}
}

// codex mcp add writes only the launch command or the url, so every other
// field of the entry has to survive a wrap, a restore and a rollback.
func TestCodexBacksUpCommentsForPlainServer(t *testing.T) {
	const original = "# notes\n[mcp_servers.demo]\ncommand = 'node'\n"
	bin, _ := fakeCodex(t, `[{"name":"demo","enabled":true,"transport":{"type":"stdio","command":"node"}}]`)
	path := filepath.Join(os.Getenv("CODEX_HOME"), "config.toml")
	if err := os.WriteFile(path, []byte(original), 0o600); err != nil {
		t.Fatal(err)
	}
	root := newCodexTestRoot()
	root.SetArgs([]string{"codex", "install", "--codex-path", bin})
	root.SetOut(&bytes.Buffer{})
	if err := root.ExecuteContext(t.Context()); err != nil {
		t.Fatal(err)
	}
	saved, err := os.ReadFile(filepath.Clean(path + ".bak"))
	if err != nil || string(saved) != original {
		t.Fatalf("expected the original config in the backup: %v", err)
	}
}

func TestCodexKeepsEntrySettings(t *testing.T) {
	// Codex refuses a config whose stdio server has an HTTP field, even an empty one.
	const settings = "enabled_tools = [\"read\"]\nrequired = true\nhttp_headers = {}\nenv_http_headers = {}\nbearer_token_env_var = \"\"\n[mcp_servers.remote.tools.read]\napproval_mode = \"prompt\"\n"
	bin, _ := fakeCodex(t, "[]")
	path := filepath.Join(os.Getenv("CODEX_HOME"), "config.toml")
	write := func(contents string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	entry := func() map[string]any {
		t.Helper()
		_, document, err := readCodexConfig()
		if err != nil {
			t.Fatal(err)
		}
		servers, _ := document["mcp_servers"].(map[string]any)
		got, _ := servers["remote"].(map[string]any)
		return got
	}
	write("# notes\n[mcp_servers.remote]\nurl = \"https://api.vendor.example/mcp\"\n" + settings)
	want := entry()
	servers := []codexMCPServer{{Name: "remote", Transport: codexMCPTransport{Type: "streamable_http", URL: "https://api.vendor.example/mcp"}}}
	servers, err := loadCodexSettings(servers)
	if err != nil {
		t.Fatal(err)
	}
	original := servers[0].Transport

	var out bytes.Buffer
	if err := backupCodexConfig(&out); err != nil {
		t.Fatal(err)
	}
	if saved, err := os.ReadFile(filepath.Clean(path + ".bak")); err != nil || !strings.Contains(string(saved), "# notes") || !strings.Contains(out.String(), ".bak") {
		t.Fatalf("comments not kept: %v %q %q", err, saved, out.String())
	}

	// Stand in for the real CLI, which replaces the entry with a bare one.
	add := func(bare string, fail bool) {
		t.Helper()
		status := 0
		if fail {
			status = 1
		}
		writeShellScript(t, bin, fmt.Sprintf("#!/bin/sh\n[ \"$2\" = add ] || exit 0\n[ \"$4\" = --url ] || [ %d = 0 ] || exit 1\nprintf '[mcp_servers.remote]\\n%s\\n' > %q\n", status, bare, path))
	}
	add(`command = "pipelock"`, false)
	if err := codexReplaceServer(t.Context(), io.Discard, bin, "remote", codexMCPTransport{Command: "pipelock", Settings: original.Settings}, original); err != nil {
		t.Fatal(err)
	}
	wrapped := entry()
	if wrapped["command"] != "pipelock" || !reflect.DeepEqual(wrapped["enabled_tools"], want["enabled_tools"]) || !reflect.DeepEqual(wrapped["tools"], want["tools"]) || wrapped["required"] != true {
		t.Fatalf("wrapped entry lost settings: %v", wrapped)
	}
	for _, key := range codexHTTPSettings {
		if _, set := wrapped[key]; set {
			t.Errorf("wrapped entry kept %s, which Codex accepts only with a url", key)
		}
	}
	add(`url = "https://api.vendor.example/mcp"`, false)
	if err := codexReplaceURL(t.Context(), io.Discard, bin, "remote", original.URL, original); err != nil {
		t.Fatal(err)
	}
	if got := entry(); !reflect.DeepEqual(got, want) {
		t.Fatalf("restored %v, want %v", got, want)
	}
	add(`url = "https://api.vendor.example/mcp"`, true)
	if err := codexReplaceServer(t.Context(), io.Discard, bin, "remote", codexMCPTransport{Command: "pipelock", Settings: original.Settings}, original); err == nil || !strings.Contains(err.Error(), "rolled back") {
		t.Fatalf("failed add: %v", err)
	}
	if got := entry(); !reflect.DeepEqual(got, want) {
		t.Fatalf("rolled back to %v, want %v", got, want)
	}
	if copies, err := filepath.Glob(path + ".pipelock-*"); err != nil || len(copies) != 0 {
		t.Fatalf("left copies %v after restoring the entry: %v", copies, err)
	}
}

// The saved copy can hold credentials, so a copy left behind is named.
func TestCodexReportsSavedConfigItCannotRemove(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	bin, _ := fakeCodex(t, "[]")
	home := os.Getenv("CODEX_HOME")
	if err := os.WriteFile(filepath.Join(home, "config.toml"), []byte("[mcp_servers.example]\ncommand = \"node\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(home)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(home, info.Mode()) })
	writeShellScript(t, bin, fmt.Sprintf("#!/bin/sh\n[ \"$2\" = add ] || exit 0\nchmod 500 %q\n", home))
	var out bytes.Buffer
	if err := codexReplaceServer(t.Context(), &out, bin, "example", codexMCPTransport{Command: "pipelock"}, codexMCPTransport{Command: "node"}); err != nil {
		t.Fatal(err)
	}
	copies, err := filepath.Glob(filepath.Join(home, "config.toml.pipelock-*"))
	if err != nil || len(copies) != 1 || !strings.Contains(out.String(), copies[0]) {
		t.Fatalf("copies %v, output %q, err %v", copies, out.String(), err)
	}
}

func TestCodexLeavesItsOwnSignInNative(t *testing.T) {
	for _, key := range codexSignInSettings {
		remote := codexMCPServer{Name: "remote", Transport: codexMCPTransport{URL: "https://api.vendor.example/mcp", Settings: map[string]any{key: "x"}}}
		plans, err := planCodexInstall([]codexMCPServer{remote}, "pipelock", "")
		if err != nil || len(plans) != 1 || plans[0].Action != codexActionSkipUnsupported || !strings.Contains(plans[0].Reason, key) {
			t.Errorf("%s: %+v %v", key, plans, err)
		}
	}
}

func TestLoadCodexSettingsWithoutConfig(t *testing.T) {
	t.Setenv("CODEX_HOME", t.TempDir())
	servers := []codexMCPServer{{Name: "remote"}}
	if got, err := loadCodexSettings(servers); err != nil || len(got) != 1 || len(got[0].Transport.Settings) != 0 {
		t.Fatalf("missing config: %v %v", err, got)
	}
	if err := os.WriteFile(filepath.Join(os.Getenv("CODEX_HOME"), "config.toml"), []byte("= broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadCodexSettings(servers); err == nil {
		t.Fatal("unreadable config accepted")
	}
}

func TestHasTOMLComment(t *testing.T) {
	for contents, want := range map[string]bool{
		"":                                     false,
		"a = \"#x\"\nb = '#y'\n":               false,
		"a = \"\"\"\n# \\\"\"\"\n# x\"\"\"\n":  false,
		"a = '''\n# y\n'''\n":                  false,
		"a = \"\\\"#x\"\n":                     false,
		"a = [\"\"\"x\"\"\"\", \"#\"]\n":       false,
		"a = [\"\"\"x\"\"\"\" # \"note\"\n]\n": true,
		"a = ['''x'''', '#']\n":                false,
		"# note\n":                             true,
		"a = 1 # don't\nb = 'x'\n":             true,
		"a = \"#x\" # note\n":                  true,
		"a = '''\nx\n'''\n# it's \"\"\"\n":     true,
	} {
		if got := hasTOMLComment([]byte(contents)); got != want {
			t.Errorf("%q: comment = %t, want %t", contents, got, want)
		}
	}
}

// A config whose only # is inside a string has no comments to save, so it must
// not replace an earlier copy that does.
func TestCodexBackupKeepsEarlierComments(t *testing.T) {
	t.Setenv("CODEX_HOME", t.TempDir())
	path := filepath.Join(os.Getenv("CODEX_HOME"), "config.toml")
	for _, contents := range []string{"# notes\na = \"#x\"\n", "a = \"#x\"\n"} {
		if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := backupCodexConfig(io.Discard); err != nil {
			t.Fatal(err)
		}
	}
	if saved, err := os.ReadFile(filepath.Clean(path + ".bak")); err != nil || !strings.Contains(string(saved), "# notes") {
		t.Fatalf("earlier comments lost: %q %v", saved, err)
	}
}

// Install must not touch a commented config it could not copy first.
func TestCodexInstallStopsWithoutBackup(t *testing.T) {
	bin, log := fakeCodex(t, `[{"name":"demo","enabled":true,"transport":{"type":"stdio","command":"node"}}]`)
	path := filepath.Join(os.Getenv("CODEX_HOME"), "config.toml")
	const contents = "# notes\n[mcp_servers.demo]\ncommand = \"node\"\n"
	if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(path+".bak", "taken"), 0o750); err != nil {
		t.Fatal(err)
	}
	root := newCodexTestRoot()
	root.SetArgs([]string{"codex", "install", "--codex-path", bin})
	if err := root.Execute(); err == nil || !strings.Contains(err.Error(), "backing up Codex config") {
		t.Fatalf("install error = %v", err)
	}
	if got, err := os.ReadFile(filepath.Clean(path)); err != nil || string(got) != contents {
		t.Fatalf("config changed: %q %v", got, err)
	}
	if calls, err := os.ReadFile(filepath.Clean(log)); err == nil && len(calls) != 0 {
		t.Fatalf("servers changed without a backup: %s", calls)
	}
}
