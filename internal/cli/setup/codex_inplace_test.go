// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package setup

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/BurntSushi/toml"
)

// codexTestSettings are entry settings that aren't about how Codex reaches a
// server. Losing one can widen what the agent may do.
const codexTestSettings = `enabled_tools = ["read_file", "search"]
disabled_tools = ["delete_file"]
default_tools_approval_mode = "prompt"
startup_timeout_sec = 20.0
tool_timeout_sec = 90.0
required = true
`

const codexTestToolMode = `[mcp_servers.example.tools.read_file]
approval_mode = "approve"
`

// useCodexConfig points Codex and setup at config, and makes the fake Codex list
// the one server it holds.
func useCodexConfig(t *testing.T, config, listed string) (bin, path string) {
	t.Helper()
	bin, _ = fakeCodex(t, listed)
	path = filepath.Join(os.Getenv("CODEX_HOME"), "config.toml")
	if err := os.WriteFile(path, []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	return bin, path
}

func readCodexFile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func decodeCodexFile(t *testing.T, data string) map[string]any {
	t.Helper()
	var document map[string]any
	if _, err := toml.Decode(data, &document); err != nil {
		t.Fatal(err)
	}
	return document
}

func TestCodexKeepsServerSettings(t *testing.T) {
	for _, tc := range []struct{ name, reach, listed string }{
		{"stdio", "command = \"node\"\nargs = [\"server.js\"]\ncwd = \"/srv/mcp\"\n", `{"type":"stdio","command":"node","args":["server.js"],"cwd":"/srv/mcp"}`},
		{"url", "url = \"https://api.vendor.example/mcp\"\n", `{"type":"streamable_http","url":"https://api.vendor.example/mcp"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			original := "[mcp_servers.example]\n" + tc.reach + codexTestSettings + codexTestToolMode + "[mcp_servers.other]\ncommand = \"other\"\nenabled_tools = [\"one\"]\n"
			bin, path := useCodexConfig(t, original, `[{"name":"example","startup_timeout_sec":20.0,"tool_timeout_sec":90.0,"transport":`+tc.listed+`}]`)
			if output, err := executeCodexRepair(t, bin, "install"); err != nil || !strings.Contains(output, "wrapped example") {
				t.Fatalf("install: %v; %s", err, output)
			}
			want := decodeCodexFile(t, original)["mcp_servers"].(map[string]any)["example"].(map[string]any)
			got := codexEntry(t, "example")
			args := strings.Join(codexEntryArgs(t, "example"), " ")
			if !strings.HasPrefix(args, "mcp proxy ") {
				t.Fatalf("not wrapped: %v", got)
			}
			for _, entry := range []map[string]any{want, got} {
				for _, key := range []string{"command", "args", "url"} {
					delete(entry, key)
				}
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("install changed other settings:\n got %v\nwant %v", got, want)
			}

			wrapped := codexEntry(t, "example")
			listed := fmt.Sprintf(`[{"name":"example","transport":{"type":"stdio","command":%q,"args":["%s"]}}]`, wrapped["command"], strings.Join(codexEntryArgs(t, "example"), `","`))
			if err := os.WriteFile(filepath.Join(filepath.Dir(bin), "list.json"), []byte(listed), 0o600); err != nil {
				t.Fatal(err)
			}
			if output, err := executeCodexRepair(t, bin, "remove"); err != nil {
				t.Fatalf("remove: %v; %s", err, output)
			}
			if !reflect.DeepEqual(decodeCodexFile(t, readCodexFile(t, path)), decodeCodexFile(t, original)) {
				t.Fatalf("remove didn't restore the original:\n%s", readCodexFile(t, path))
			}
		})
	}
}

// Codex refuses its whole config if a server with a command keeps one of these,
// and a wrapped server can't use the user's sign-in.
func TestCodexInstallKeepsOwnSignInNative(t *testing.T) {
	listed := `"transport":{"type":"streamable_http","url":"https://api.vendor.example/mcp"}`
	for _, tc := range []struct{ name, setting, status string }{
		{"signed in", "", "o_auth"},
		{"auth", `auth = "oauth"`, "unknown"},
		{"oauth", `oauth = { client_id = "example" }`, "unknown"},
		{"oauth_resource", `oauth_resource = "https://api.vendor.example"`, "unknown"},
		{"scopes", `scopes = ["read"]`, "unknown"},
		{"empty headers", `http_headers = {}`, "unknown"},
		{"empty env headers", `env_http_headers = {}`, "unknown"},
		{"empty token name", `bearer_token_env_var = ""`, "unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config := "# keep me\n[mcp_servers.example]\nurl = \"https://api.vendor.example/mcp\"\n" + tc.setting + "\n"
			bin, path := useCodexConfig(t, config, `[{"name":"example","auth_status":"`+tc.status+`",`+listed+`}]`)
			output, err := executeCodexRepair(t, bin, "install")
			if err != nil || !strings.Contains(output, "skip example (") || !strings.Contains(output, "isn't scanned") {
				t.Fatalf("install: %v; %s", err, output)
			}
			if got := readCodexFile(t, path); got != config {
				t.Fatalf("config changed:\n%s", got)
			}
		})
	}
	// Offering a sign-in isn't having one: the server is still wrapped.
	t.Run("not signed in", func(t *testing.T) {
		bin, _ := useCodexConfig(t, "[mcp_servers.example]\nurl = \"https://api.vendor.example/mcp\"\n", `[{"name":"example","auth_status":"not_logged_in",`+listed+`}]`)
		if output, err := executeCodexRepair(t, bin, "install"); err != nil || !strings.Contains(output, "wrapped example") {
			t.Fatalf("install: %v; %s", err, output)
		}
	})
}

// Codex merges other files over the user's, so its list can name a server that
// this file doesn't have or reaches another way.
func TestCodexLeavesServersFromOtherFiles(t *testing.T) {
	self, err := resolvePipelockBinary()
	if err != nil {
		t.Fatal(err)
	}
	wrapped := fmt.Sprintf(`"command":%q,"args":["mcp","proxy","--","node"]`, self)
	for _, tc := range []struct{ name, config, reason string }{
		{"absent", "[mcp_servers.other]\ncommand = \"node\"\n", "not in your config.toml"},
		{"no servers", "model = \"example\"\n", "not in your config.toml"},
		{"other command", "[mcp_servers.example]\ncommand = \"python\"\n", "doesn't match"},
		{"other args", "[mcp_servers.example]\ncommand = \"node\"\nargs = [\"x\"]\n", "doesn't match"},
		{"url here", "[mcp_servers.example]\nurl = \"https://api.vendor.example/mcp\"\n", "doesn't match"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bin, path := useCodexConfig(t, tc.config, `[{"name":"example","transport":{"type":"stdio","command":"node"}}]`)
			output, err := executeCodexRepair(t, bin, "install")
			if err != nil || !strings.Contains(output, "skip example (") || !strings.Contains(output, tc.reason) {
				t.Fatalf("install: %v; %s", err, output)
			}
			if err := os.WriteFile(filepath.Join(filepath.Dir(bin), "list.json"), []byte(`[{"name":"example","transport":{"type":"stdio",`+wrapped+`}}]`), 0o600); err != nil {
				t.Fatal(err)
			}
			// Remove must not claim success while the wrapper stays elsewhere.
			if _, err := executeCodexRepair(t, bin, "remove"); err == nil || !strings.Contains(err.Error(), tc.reason) {
				t.Fatalf("remove error = %v", err)
			}
			if got := readCodexFile(t, path); got != tc.config {
				t.Fatalf("config changed:\n%s", got)
			}
		})
	}
	t.Run("no config file", func(t *testing.T) {
		bin, path := useCodexConfig(t, "", `[{"name":"example","transport":{"type":"stdio","command":"node"}}]`)
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		if output, err := executeCodexRepair(t, bin, "install"); err != nil || !strings.Contains(output, "not in your config.toml") {
			t.Fatalf("install: %v; %s", err, output)
		}
	})
}

// One wrapper setup can't reach must not keep the user from unwrapping the rest.
func TestCodexRemoveUnwrapsWhatItCan(t *testing.T) {
	wrapped := `"command":"/usr/local/bin/pipelock","args":["mcp","proxy","--","node"]`
	config := "[mcp_servers.mine]\ncommand = \"/usr/local/bin/pipelock\"\nargs = [\"mcp\", \"proxy\", \"--\", \"node\"]\n"
	bin, _ := useCodexConfig(t, config, `[{"name":"elsewhere","transport":{"type":"stdio",`+wrapped+`}},{"name":"mine","transport":{"type":"stdio",`+wrapped+`}}]`)
	output, err := executeCodexRepair(t, bin, "remove")
	if err == nil || !strings.Contains(err.Error(), `"elsewhere": not in your config.toml`) || strings.Contains(err.Error(), `"mine"`) {
		t.Fatalf("remove error = %v", err)
	}
	if !strings.Contains(output, "unwrapped mine") || !strings.Contains(output, "skip elsewhere (still wrapped") {
		t.Errorf("output = %s", output)
	}
	if entry := codexEntry(t, "mine"); entry["command"] != "node" {
		t.Errorf("mine wasn't unwrapped: %v", entry)
	}
}

func TestCodexKeepsCopyOfComments(t *testing.T) {
	original := "# why this server exists\nmodel = 'example#1'\n[mcp_servers.example]\ncommand = \"node\"\n"
	bin, path := useCodexConfig(t, original, `[{"name":"example","transport":{"type":"stdio","command":"node"}}]`)
	output, err := executeCodexRepair(t, bin, "install")
	if err != nil || !strings.Contains(output, path+".bak") && !strings.Contains(output, "config.toml.bak") {
		t.Fatalf("install: %v; %s", err, output)
	}
	// A hand edit in between changes the layout and adds no comment.
	edited := strings.Replace(readCodexFile(t, path), `"example#1"`, `'example#1'`, 1)
	if !strings.Contains(edited, "'example#1'") {
		t.Fatalf("no value to edit:\n%s", edited)
	}
	if err := os.WriteFile(path, []byte(edited), 0o600); err != nil {
		t.Fatal(err)
	}
	listed := fmt.Sprintf(`[{"name":"example","transport":{"type":"stdio","command":%q,"args":["%s"]}}]`, codexEntry(t, "example")["command"], strings.Join(codexEntryArgs(t, "example"), `","`))
	if err := os.WriteFile(filepath.Join(filepath.Dir(bin), "list.json"), []byte(listed), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := executeCodexRepair(t, bin, "remove"); err != nil {
		t.Fatal(err)
	}
	if got := readCodexFile(t, path+".bak"); got != original {
		t.Fatalf("remove replaced the copy that had comments:\n%s", got)
	}
}

func TestCodexStopsWithoutBackup(t *testing.T) {
	original := "# why this server exists\n[mcp_servers.example]\ncommand = \"node\"\n"
	bin, path := useCodexConfig(t, original, `[{"name":"example","transport":{"type":"stdio","command":"node"}}]`)
	if err := os.Mkdir(path+".bak", 0o750); err != nil {
		t.Fatal(err)
	}
	output, err := executeCodexRepair(t, bin, "install")
	if err == nil || strings.Contains(output, "wrapped example") {
		t.Fatalf("install went on without a backup: %v; %s", err, output)
	}
	if readCodexFile(t, path) != original {
		t.Fatal("config changed although its comments couldn't be saved")
	}
}

func TestCodexURLUnwrapRefusesWorkingDirectory(t *testing.T) {
	// Codex won't load a config with cwd on a URL server.
	config := fmt.Sprintf("[mcp_servers.example]\ncommand = %q\nargs = [\"mcp\", \"proxy\", \"--upstream\", \"https://api.vendor.example/mcp\"]\ncwd = \"/srv\"\n", pipelockBin)
	bin, path := useCodexConfig(t, config, fmt.Sprintf(`[{"name":"example","transport":{"type":"stdio","command":%q,"args":["mcp","proxy","--upstream","https://api.vendor.example/mcp"],"cwd":"/srv"}}]`, pipelockBin))
	if _, err := executeCodexRepair(t, bin, "remove"); err == nil || !strings.Contains(err.Error(), "cwd") {
		t.Fatalf("remove error = %v", err)
	}
	if got := readCodexFile(t, path); !bytes.Equal([]byte(got), []byte(config)) {
		t.Fatal("refusal changed the config")
	}
}

func TestCodexChangedEnvironment(t *testing.T) {
	for _, action := range []string{"install", "remove"} {
		for _, setting := range []string{`env = { MODE = "blue" }`, `env_vars = ["MODE"]`} {
			t.Run(action+"/"+setting, func(t *testing.T) {
				command, args := "node", "[]"
				if action == "remove" {
					command = pipelockBin
					args = `["mcp","proxy","--","node"]`
				}
				config := fmt.Sprintf("[mcp_servers.example]\ncommand = %q\nargs = %s\n%s\n", command, args, setting)
				bin, path := useCodexConfig(t, config, fmt.Sprintf(`[{"name":"example","transport":{"type":"stdio","command":%q,"args":%s}}]`, command, args))
				output, err := executeCodexRepair(t, bin, action)
				if action == "install" && (err != nil || !strings.Contains(output, "doesn't match")) ||
					action == "remove" && (err == nil || !strings.Contains(err.Error(), "doesn't match")) {
					t.Fatalf("expected mismatch: %v %s", err, output)
				}
				if readCodexFile(t, path) != config {
					t.Fatal("changed environment overwritten")
				}
			})
		}
	}
}

func TestCodexSaveAfterEdit(t *testing.T) {
	_, path := useCodexConfig(t, "model = 'before'\n", "[]")
	c, err := readCodexConfig()
	if err != nil {
		t.Fatal(err)
	}
	c.changed = true
	const edited = "model = 'after'\n"
	if err := os.WriteFile(path, []byte(edited), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := c.save(&bytes.Buffer{}, false); err == nil || readCodexFile(t, path) != edited {
		t.Fatal("save did not protect a concurrent edit")
	}
}

func TestCodexConflictKeepsPreviousBackup(t *testing.T) {
	original := "# keep\nmodel = 'before'\n[mcp_servers.example]\ncommand = 'node'\n"
	_, path := useCodexConfig(t, original, "[]")
	const previous = "previous backup\n"
	if err := os.WriteFile(path+".bak", []byte(previous), 0o600); err != nil {
		t.Fatal(err)
	}
	config, err := readCodexConfig()
	if err != nil || !config.backup {
		t.Fatalf("commented config was not staged for backup: %v", err)
	}
	config.changed = true
	const edited = "model = 'after'\n"
	if err := os.WriteFile(path, []byte(edited), 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	err = config.save(&out, false)
	if err == nil || !strings.Contains(err.Error(), "changed during setup") {
		t.Fatalf("save error = %v", err)
	}
	if got := readCodexFile(t, path); got != edited {
		t.Fatalf("live file = %q", got)
	}
	if got := readCodexFile(t, path+".bak"); got != previous {
		t.Fatalf("previous backup replaced:\n%s", got)
	}
	if strings.Contains(out.String(), ".bak") {
		t.Fatalf("conflict reported a backup save: %s", out.String())
	}
}

// A hand edit that adds a '#' only inside a value isn't a comment to save.
func TestCodexCommentDetection(t *testing.T) {
	for text, want := range map[string]bool{
		"":                                      false,
		"a = 1 # note":                          true,
		"# note\na = 1":                         true,
		`a = "#1"`:                              false,
		`args = ['--tag=#1', "x\"#"]`:           false,
		`a = "x\\" # note`:                      true,
		`a = 'x\' # note`:                       true,
		`"#key" = 1`:                            false,
		"a = \"\"\"\n# text \"quoted\"\n\"\"\"": false,
		`a = """x""""" # note`:                  true,
		`a = """x"""""`:                         false,
		"a = '''\n# it's\n'''\nb = 2":           false,
		`a = "" # note`:                         true,
		`a = ['', "", '#']`:                     false,
	} {
		var document map[string]any
		if _, err := toml.Decode(text, &document); err != nil {
			t.Fatalf("%q isn't valid TOML: %v", text, err)
		}
		if got := hasTOMLComment(text); got != want {
			t.Errorf("hasTOMLComment(%q) = %v", text, got)
		}
	}
}

func TestCodexSaveWithoutLiveConfig(t *testing.T) {
	_, path := useCodexConfig(t, "# keep\nmodel = 'x'\n", `[]`)
	config, err := readCodexConfig()
	if err != nil {
		t.Fatal(err)
	}
	config.changed = true
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := config.save(&bytes.Buffer{}, false); err == nil || !strings.Contains(err.Error(), "rechecking") {
		t.Fatalf("a config removed during setup was recreated: %v", err)
	}
	if left, err := os.ReadDir(filepath.Dir(path)); err != nil || len(left) != 0 {
		t.Fatalf("files left behind: %v, %v", left, err)
	}
}

func TestReadCodexConfigStates(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "none")
	t.Setenv("CODEX_HOME", missing)
	if config, err := readCodexConfig(); err != nil || config.path != "" {
		t.Fatalf("no Codex home: %+v, %v", config, err)
	}
	if err := os.MkdirAll(filepath.Join(missing, "config.toml"), 0o750); err != nil {
		t.Fatal(err)
	}
	if _, err := readCodexConfig(); err == nil || !strings.Contains(err.Error(), "reading Codex config") {
		t.Fatalf("an unreadable config was treated as empty: %v", err)
	}
}
