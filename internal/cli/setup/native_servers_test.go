// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package setup

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"
)

func TestInstallSkipServer(t *testing.T) {
	for _, tc := range []struct {
		name, key, path, serverType string
		command                     func() *cobra.Command
	}{
		{"cline", "mcpServers", "mcp.json", "", ClineCmd},
		{"continue", "mcpServers", "config.yaml", "", ContinueCmd},
		{"jetbrains", "mcpServers", ".junie/mcp/mcp.json", "http", JetbrainsCmd},
		{"opencode", "mcp", "opencode.json", "remote", OpenCodeCmd},
		{"vscode", "servers", ".vscode/mcp.json", "http", VscodeCmd},
		{"zed", "context_servers", "settings.json", "", ZedCmd},
	} {
		t.Run(tc.name, func(t *testing.T) {
			isolateHome(t)
			dir := chdirIsolated(t)
			path := filepath.Join(dir, tc.path)
			if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
				t.Fatal(err)
			}
			entry := `{"url":"https://mcp.vendor.example/mcp","extra":"preserve"`
			if tc.serverType != "" {
				entry += `,"type":"` + tc.serverType + `"`
			}
			entry += "}"
			initial := []byte(`{"` + tc.key + `":{"Native":` + entry + `,"other":` + entry + "}}")
			if tc.name == "continue" {
				initial = []byte("mcpServers:\n  - " + strings.Replace(entry, "{", "{\"name\":\"Native\",", 1) +
					"\n  - " + strings.Replace(entry, "{", "{\"name\":\"other\",", 1) + "\n")
			}
			if err := os.WriteFile(path, initial, 0o600); err != nil {
				t.Fatal(err)
			}
			run := func(verb string, args ...string) (string, error) {
				t.Helper()
				cmd := tc.command()
				switch tc.name {
				case "vscode", "jetbrains":
					args = append(args, "--project")
				default:
					args = append(args, "--path", path)
				}
				cmd.SetArgs(append([]string{verb}, args...))
				var out bytes.Buffer
				cmd.SetOut(&out)
				cmd.SetErr(&out)
				err := cmd.Execute()
				return out.String(), err
			}
			mustRun := func(verb string, args ...string) string {
				t.Helper()
				out, err := run(verb, args...)
				if err != nil {
					t.Fatalf("%s %v: %v\n%s", verb, args, err, out)
				}
				return out
			}
			read := func() []byte {
				t.Helper()
				b, err := os.ReadFile(filepath.Clean(path))
				if err != nil {
					t.Fatal(err)
				}
				return b
			}
			entries := func(b []byte) map[string]any {
				t.Helper()
				var root map[string]any
				if err := yaml.Unmarshal(b, &root); err != nil {
					t.Fatal(err)
				}
				if tc.name != "continue" {
					return root[tc.key].(map[string]any)
				}
				byName := make(map[string]any)
				for _, e := range root[tc.key].([]any) {
					byName[e.(map[string]any)["name"].(string)] = e
				}
				return byName
			}
			flags := []string{"--skip-server", "Native"}
			if out, err := run("install", "--skip-server", "native"); err == nil ||
				!strings.Contains(err.Error(), `available servers: "Native", "other"`) || !bytes.Equal(initial, read()) {
				t.Errorf("unknown name must list choices and leave the file alone. Output: %s, error: %v", out, err)
			}
			dryOutput := mustRun("install", append([]string{"--dry-run"}, flags...)...)
			if !bytes.Equal(initial, read()) || !strings.Contains(dryOutput, "Native") {
				t.Fatal("dry run should describe the exclusion without changing the file")
			}
			out := mustRun("install", flags...)
			if !strings.Contains(out, "left native") || !strings.Contains(out, "does not scan") || strings.Count(out, "own sign-in") != 1 {
				t.Errorf("missing coverage or sign-in guidance: %s", out)
			}
			wrapped := read()
			want := entries(initial)
			got := entries(wrapped)
			if !reflect.DeepEqual(got["Native"], want["Native"]) || got["other"].(map[string]any)["_pipelock"] == nil {
				t.Fatal("expected the named server to stay native and the other to be wrapped")
			}
			mustRun("install", flags...)
			if !bytes.Equal(wrapped, read()) {
				t.Fatal("second install changed the config")
			}
			mustRun("install")
			fullyWrapped := read()
			if entries(fullyWrapped)["Native"].(map[string]any)["_pipelock"] == nil {
				t.Fatal("expected the native entry to be wrapped without the flag")
			}
			mustRun("install", "--dry-run", "--skip-server", "Native", "--skip-server", "other")
			if !bytes.Equal(fullyWrapped, read()) {
				t.Fatal("dry run restored a wrapper on disk")
			}
			mustRun("install", flags...)
			if !reflect.DeepEqual(entries(read())["Native"], want["Native"]) {
				t.Fatal("install did not restore the original named entry")
			}
			mustRun("remove")
			if !reflect.DeepEqual(entries(read()), want) {
				t.Fatal("remove did not restore the original entries")
			}
		})
	}
}

func TestInstallSkipServerAcrossFiles(t *testing.T) {
	for _, tc := range []struct {
		name    string
		command func() *cobra.Command
	}{
		{"continue", ContinueCmd},
		{"zed", ZedCmd},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := isolateHome(t)
			project := chdirIsolated(t)
			first, second := filepath.Join(project, ".zed/settings.json"), filepath.Join(home, ".config/zed/settings.json")
			firstBody := `{"context_servers":{"other":{"url":"https://mcp.vendor.example/other"}}}`
			secondBody := `{"context_servers":{"Native":{"url":"https://mcp.vendor.example/native"}}}`
			args := []string{"install", "--skip-server", "Native"}
			if tc.name == "continue" {
				first, second = filepath.Join(project, "config.yaml"), filepath.Join(project, "mcpServers/block.yaml")
				firstBody = "mcpServers:\n  - name: other\n    url: https://mcp.vendor.example/other\n"
				secondBody = "mcpServers:\n  - name: Native\n    url: https://mcp.vendor.example/native\n"
				args = append(args, "--path", first, "--mcp-dir", filepath.Dir(second))
			}
			for path, content := range map[string]string{first: firstBody, second: secondBody} {
				if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			run := func(args []string) (string, error) {
				t.Helper()
				cmd := tc.command()
				var out bytes.Buffer
				cmd.SetArgs(args)
				cmd.SetOut(&out)
				cmd.SetErr(&out)
				err := cmd.Execute()
				return out.String(), err
			}
			read := func(path string) string {
				t.Helper()
				b, err := os.ReadFile(filepath.Clean(path))
				if err != nil {
					t.Fatal(err)
				}
				return string(b)
			}
			if _, err := run(append(append([]string(nil), args...), "--skip-server", "missing")); err == nil ||
				!strings.Contains(err.Error(), `available servers: "Native", "other"`) {
				t.Fatalf("expected names from both files, got %v", err)
			}
			if read(first) != firstBody || read(second) != secondBody {
				t.Fatal("unknown name modified a config")
			}
			out, err := run(args)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(read(first), "_pipelock") || read(second) != secondBody || strings.Count(out, "own sign-in") != 1 {
				t.Fatalf("unexpected cross-file install: %s", out)
			}
		})
	}
}

// A named server that can't be restored stops install before any write.
func TestInstallSkipServerRefusesUnknownOriginal(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if exe, err = filepath.EvalSymlinks(exe); err != nil {
		t.Fatal(err)
	}
	for _, client := range []string{"jetbrains", "vscode", "continue"} {
		for _, meta := range []string{"", `,"_pipelock":{"original_type":""}`} {
			t.Run(client+meta, func(t *testing.T) {
				isolateHome(t)
				dir := chdirIsolated(t)
				entry := `{"command":` + strconv.Quote(exe) + `,"args":["mcp","proxy","--upstream","https://api.vendor.example/mcp"]` + meta + `}`
				var cmd *cobra.Command
				var path, contents string
				args := []string{"install", "--skip-server", "hand"}
				switch client {
				case "jetbrains":
					cmd, path = JetbrainsCmd(), filepath.Join(dir, ".junie", "mcp", "mcp.json")
					contents, args = `{"mcpServers":{"hand":`+entry+`,"other":{"command":"node"}}}`, append(args, "--project")
				case "vscode":
					cmd, path = VscodeCmd(), filepath.Join(dir, ".vscode", "mcp.json")
					contents, args = `{"servers":{"hand":`+entry+`,"other":{"command":"node"}}}`, append(args, "--project")
				default:
					cmd, path = ContinueCmd(), filepath.Join(dir, "config.yaml")
					contents = "mcpServers:\n  - " + strings.Replace(entry, "{", `{"name":"hand",`, 1) + "\n  - {\"name\":\"other\",\"command\":\"node\"}\n"
					args = append(args, "--path", path)
				}
				if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
					t.Fatal(err)
				}
				var out bytes.Buffer
				cmd.SetOut(&out)
				cmd.SetErr(&out)
				cmd.SetArgs(args)
				if err := cmd.Execute(); err == nil || !strings.Contains(err.Error(), "hand") && !strings.Contains(err.Error(), "mcpServers[0]") {
					t.Fatalf("install error = %v\n%s", err, out.String())
				}
				if got, err := os.ReadFile(filepath.Clean(path)); err != nil || string(got) != contents {
					t.Fatalf("config changed: %s %v", got, err)
				}
				if files, err := os.ReadDir(filepath.Dir(path)); err != nil || len(files) != 1 {
					t.Fatalf("files left beside the config: %v %v", files, err)
				}
			})
		}
	}
}

// Zed keeps one settings file per channel. If a later one fails, the operator
// still has to learn which servers are already unwrapped.
func TestZedInstallReportsRestoredBeforeError(t *testing.T) {
	isolateHome(t)
	chdirIsolated(t)
	paths, err := zedDefaultCandidates()
	if err != nil || len(paths) < 2 {
		t.Fatalf("candidates %v: %v", paths, err)
	}
	write := func(path, contents string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	run := func(args ...string) (string, error) {
		cmd := ZedCmd()
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetErr(&out)
		cmd.SetArgs(append([]string{"install"}, args...))
		err := cmd.Execute()
		return out.String(), err
	}
	write(paths[0], `{"context_servers":{"Native":{"url":"https://api.vendor.example/mcp"}}}`)
	if out, err := run(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if exe, err = filepath.EvalSymlinks(exe); err != nil {
		t.Fatal(err)
	}
	// Written by hand, so its original is unknown.
	write(paths[1], `{"context_servers":{"Hand":{"command":`+strconv.Quote(exe)+`,"args":["mcp","proxy","--upstream","https://api.vendor.example/mcp"]}}}`)
	out, err := run("--skip-server", "Native", "--skip-server", "Hand")
	if err == nil {
		t.Fatalf("install succeeded:\n%s", out)
	}
	if !strings.Contains(out, `server "Native" in `+paths[0]+` was left native`) || strings.Contains(out, "Hand") {
		t.Fatalf("restored server not reported:\n%s", out)
	}
}

// A file edited after it was read must not be overwritten with the old copy.
func TestInstallZedPathRefusesAChangedFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "settings.json")
	if err := os.WriteFile(path, []byte(`{"context_servers":{"docs":{"command":"docs"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, data, err := readZedConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	edited := []byte(`{"context_servers":{}}`)
	if err := os.WriteFile(path, edited, 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := zedInstallCmd()
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)
	err = installZedPath(cmd, zedTarget{path: path, config: cfg, data: data}, "/usr/bin/pipelock", "", false, newNativeServers(cmd))
	got, readErr := os.ReadFile(filepath.Clean(path))
	backups, _ := filepath.Glob(path + ".*")
	if err == nil || !strings.Contains(err.Error(), "changed during the install") || readErr != nil || string(got) != string(edited) || len(backups) != 0 {
		t.Fatalf("err = %v, file = %s, backups = %v", err, got, backups)
	}
}

func TestUnwrapCodexArgsRefusesOptionsAfterURL(t *testing.T) {
	const url = "https://mcp.vendor.example/mcp"
	for _, extra := range [][]string{{"--header-file", "/etc/creds"}, {"--header=X-Key: value"}} {
		_, _, got, err := unwrapCodexArgs(append([]string{codexMCP, codexMCPProxy, codexFlagUpstream, url}, extra...))
		if err == nil || got != "" || !strings.Contains(err.Error(), "--header") || strings.Contains(err.Error(), "value") || strings.Contains(err.Error(), "/etc/creds") {
			t.Fatalf("url = %q, err = %v", got, err)
		}
	}
	if _, _, got, err := unwrapCodexArgs(wrapCodexURL(url, "/etc/pipelock.yaml")); err != nil || got != url {
		t.Fatalf("own wrapper: url = %q, err = %v", got, err)
	}
}

// Candidates in one linked folder are one file; a linked file is replaced, so
// the file it pointed at still needs its own wrap.
func TestZedInstallHandlesLinkedCandidates(t *testing.T) {
	const contents = `{"context_servers":{"docs":{"command":"docs"}}}`
	for _, linkFolder := range []bool{true, false} {
		isolateHome(t)
		chdirIsolated(t)
		paths, err := zedDefaultCandidates()
		if err != nil || len(paths) < 2 {
			t.Fatalf("candidates %v: %v", paths, err)
		}
		link, target := paths[0], paths[1]
		if err := os.MkdirAll(filepath.Dir(target), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(target, []byte(contents), 0o600); err != nil {
			t.Fatal(err)
		}
		if linkFolder {
			link, target = filepath.Dir(link), filepath.Dir(target)
		} else if err := os.MkdirAll(filepath.Dir(link), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, link); err != nil {
			t.Skipf("symlinks unavailable: %v", err)
		}
		cmd := ZedCmd()
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetErr(&out)
		cmd.SetArgs([]string{"install"})
		if err := cmd.Execute(); err != nil {
			t.Fatalf("linked folder %t: %v\n%s", linkFolder, err, out.String())
		}
		for _, path := range paths[:2] {
			cfg, _, err := readZedConfig(path)
			if err != nil || !isWrappedBySelf(cfg.Servers["docs"]) {
				t.Fatalf("linked folder %t: %s not wrapped: %v", linkFolder, path, err)
			}
		}
	}
}
