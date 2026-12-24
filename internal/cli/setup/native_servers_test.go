// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package setup

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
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
	after := []string{codexMCP, codexMCPProxy, codexFlagUpstream, url, codexFlagConfig, "/etc/pipelock.yaml"}
	if _, _, got, err := unwrapCodexArgs(after); err != nil || got != url {
		t.Errorf("config after the URL: %q %v", got, err)
	}
	if _, _, _, err := unwrapCodexArgs(append(after, "--header", "X-Test: 1")); err == nil {
		t.Error("an option after the config was dropped silently")
	}
	if _, _, _, err := unwrapCodexArgs(after[:5]); err == nil {
		t.Error("accepted a config option without its file")
	}
	if _, _, got, err := unwrapCodexArgs(wrapCodexURL(url, "/etc/pipelock.yaml")); err != nil || got != url {
		t.Fatalf("own wrapper: url = %q, err = %v", got, err)
	}
}

// Candidates in one linked folder are one file; a linked file is replaced, so
// the file it pointed at still needs its own wrap.
func TestZedInstallHandlesLinkedCandidates(t *testing.T) {
	const contents = `{"context_servers":{"docs":{"command":"docs"}}}`
	for _, tc := range []struct {
		name       string
		linkFolder bool
		order      []int // each candidate links to the next one
	}{
		{name: "folder link first", linkFolder: true, order: []int{0, 1}},
		{name: "folder link last", linkFolder: true, order: []int{1, 0}},
		{name: "file link first", order: []int{0, 1}},
		{name: "file link last", order: []int{1, 0}},
		{name: "chain of file links", order: []int{1, 2, 0}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			isolateHome(t)
			chdirIsolated(t)
			candidates, err := zedDefaultCandidates()
			if err != nil {
				t.Fatal(err)
			}
			var paths []string
			for _, i := range tc.order {
				if i >= len(candidates) {
					t.Skipf("only %d candidates here", len(candidates))
				}
				path, err := filepath.Abs(candidates[i])
				if err != nil {
					t.Fatal(err)
				}
				paths = append(paths, path)
			}
			last := paths[len(paths)-1]
			if err := os.MkdirAll(filepath.Dir(last), 0o750); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(last, []byte(contents), 0o600); err != nil {
				t.Fatal(err)
			}
			for i := len(paths) - 2; i >= 0; i-- {
				link, target := paths[i], paths[i+1]
				if tc.linkFolder {
					link, target = filepath.Dir(link), filepath.Dir(target)
				}
				if err := os.MkdirAll(filepath.Dir(link), 0o750); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(target, link); err != nil {
					skipWindowsLinkError(t, err)
				}
			}
			cmd := ZedCmd()
			var out bytes.Buffer
			cmd.SetOut(&out)
			cmd.SetErr(&out)
			cmd.SetArgs([]string{"install"})
			if err := cmd.Execute(); err != nil {
				t.Fatalf("%v\n%s", err, out.String())
			}
			for _, path := range paths {
				cfg, _, err := readZedConfig(path)
				if err != nil || !isWrappedBySelf(cfg.Servers["docs"]) {
					t.Fatalf("%s not wrapped: %v", path, err)
				}
			}
		})
	}
}

// skipWindowsLinkError fails except on Windows, where making a link needs a
// privilege the test user may not have.
func skipWindowsLinkError(t *testing.T, err error) {
	t.Helper()
	if runtime.GOOS != "windows" {
		t.Fatal(err)
	}
	t.Skipf("symlinks unavailable: %v", err)
}

// A server that already went native must be named when a later step fails.
func TestFailedInstallNamesNativeServers(t *testing.T) {
	const warning = `Before the error, server "docs"`
	t.Run("codex", func(t *testing.T) {
		codexBin, _ := rollbackFakeCodex(t, `[
			{"name":"docs","enabled":true,"transport":{"type":"stdio","command":"/usr/local/bin/pipelock","args":["mcp","proxy","--upstream","https://mcp.vendor.example/mcp"]}},
			{"name":"local","enabled":true,"transport":{"type":"stdio","command":"/usr/bin/node","args":["server.js"]}}
		]`)
		root := newCodexTestRoot()
		var out bytes.Buffer
		root.SetOut(&out)
		root.SetErr(&out)
		root.SetArgs([]string{"codex", "install", "--codex-path", codexBin, "--skip-server", "docs"})
		if err := root.ExecuteContext(t.Context()); err == nil || !strings.Contains(out.String(), warning) {
			t.Fatalf("err %v, output is missing %q:\n%s", err, warning, out.String())
		}
	})
	t.Run("continue", func(t *testing.T) {
		dir := filepath.Join(isolateHome(t), ".continue")
		block := filepath.Join(dir, "mcpServers", "local.yaml")
		if err := os.MkdirAll(filepath.Dir(block), 0o750); err != nil {
			t.Fatal(err)
		}
		install := func(args ...string) (string, error) {
			cmd := ContinueCmd()
			var out bytes.Buffer
			cmd.SetOut(&out)
			cmd.SetErr(&out)
			cmd.SetArgs(append([]string{"install"}, args...))
			err := cmd.Execute()
			return out.String(), err
		}
		config := filepath.Join(dir, "config.yaml")
		if err := os.WriteFile(config, []byte("mcpServers:\n  - name: docs\n    command: docs\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if out, err := install(); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		if err := os.WriteFile(block, []byte("mcpServers:\n  - name: local\n    command: local\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		// A folder in the backup's place makes the second file fail.
		if err := os.MkdirAll(filepath.Join(block+".bak", "x"), 0o750); err != nil {
			t.Fatal(err)
		}
		if out, err := install("--skip-server", "docs"); err == nil || !strings.Contains(out, warning) {
			t.Fatalf("err %v, output is missing %q:\n%s", err, warning, out)
		}
	})
	for _, tc := range []struct {
		name, file, contents string
		cmd                  func() *cobra.Command
	}{
		{"cline", ".cline/mcp.json", `{"mcpServers":{"docs":{"type":"streamableHttp",%s}}}`, ClineCmd},
		{"opencode", ".config/opencode/opencode.json", `{"mcp":{"docs":{"type":"remote",%s}}}`, OpenCodeCmd},
		{"vscode", ".vscode/mcp.json", `{"servers":{"docs":{"type":"http",%s}}}`, VscodeCmd},
	} {
		t.Run(tc.name+" cleanup", func(t *testing.T) {
			home := isolateHome(t)
			t.Setenv("USERPROFILE", home) // Windows
			t.Setenv("OPENCODE_CONFIG", "")
			t.Chdir(home)
			path := filepath.Join(home, filepath.FromSlash(tc.file))
			if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
				t.Fatal(err)
			}
			server := `"url":"https://mcp.vendor.example/mcp","headers":{"X-Team":"docs"}`
			if err := os.WriteFile(path, fmt.Appendf(nil, tc.contents, server), 0o600); err != nil {
				t.Fatal(err)
			}
			install := func(args ...string) (string, error) {
				cmd := tc.cmd()
				var out bytes.Buffer
				cmd.SetOut(&out)
				cmd.SetErr(&out)
				cmd.SetArgs(append([]string{"install"}, args...))
				err := cmd.Execute()
				return out.String(), err
			}
			if out, err := install(); err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			sidecars, err := filepath.Glob(filepath.Join(home, ".config", "pipelock", "wrap-headers", "*"))
			if err != nil || len(sidecars) != 1 {
				t.Fatalf("header files %v: %v", sidecars, err)
			}
			// A folder with a file in it can't be removed as a header file.
			if err := os.Remove(sidecars[0]); err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(filepath.Join(sidecars[0], "x"), 0o750); err != nil {
				t.Fatal(err)
			}
			out, err := install("--skip-server", "docs")
			if err == nil || !strings.Contains(out, `Server "docs" left native.`) {
				t.Fatalf("err %v, the native server isn't named:\n%s", err, out)
			}
			after, err := os.ReadFile(filepath.Clean(path))
			if err != nil {
				t.Fatal(err)
			}
			var got, want any
			if err := errors.Join(json.Unmarshal(after, &got), json.Unmarshal(fmt.Appendf(nil, tc.contents, server), &want)); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("server not restored:\n%s", after)
			}
		})
	}
}

// A ".." after a folder link leaves the folder the link points to.
func TestZedInstallFollowsFolderLinkBeforeParent(t *testing.T) {
	home := isolateHome(t)
	project := t.TempDir()
	t.Chdir(project)
	const contents = `{"context_servers":{"docs":{"command":"docs"}}}`
	first := filepath.Join(project, ".zed", "settings.json")
	candidates, err := zedDefaultCandidates()
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(candidates, func(p string) bool { return strings.HasPrefix(p, home) })
	if i < 0 {
		t.Skipf("no candidate under %s: %v", home, candidates)
	}
	second := candidates[i]
	source := filepath.Join(project, "source.json")
	for _, dir := range []string{filepath.Dir(first), filepath.Dir(second), filepath.Join(project, "subdir")} {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(source, []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}
	for link, target := range map[string]string{
		first: source,
		filepath.Join(filepath.Dir(second), "jump"): filepath.Join(project, "subdir"),
		second: filepath.FromSlash("jump/../.zed/settings.json"),
	} {
		if err := os.Symlink(target, link); err != nil {
			skipWindowsLinkError(t, err)
		}
	}
	if _, err := os.Stat(second); err != nil {
		skipWindowsLinkError(t, err) // Windows resolves the parent by name
	}
	cmd := ZedCmd()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetArgs([]string{"install"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	for _, path := range []string{first, second} {
		cfg, _, err := readZedConfig(path)
		if err != nil || !isWrappedBySelf(cfg.Servers["docs"]) {
			t.Fatalf("%s not wrapped: %v", path, err)
		}
	}
}

// Leaving a server native also drops the sandbox its wrapper ran it in, which
// the notice about scanning doesn't cover.
func TestSkipServerNamesLostSandbox(t *testing.T) {
	const lost = `Server "docs" also loses the sandbox`
	configWith := func(contents string) string {
		path := filepath.Join(t.TempDir(), "pipelock.yaml")
		if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	for _, tc := range []struct {
		name string
		wrap []string
		want bool
	}{
		{"sandboxed", []string{"--sandbox"}, true},
		{"not sandboxed", nil, false},
		{"sandboxed by its config", []string{"--config", configWith("sandbox:\n  enabled: true\n")}, true},
		{"config without a sandbox", []string{"--config", configWith("mode: balanced\n")}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Chdir(t.TempDir())
			t.Setenv("HOME", t.TempDir())
			path := filepath.Join(".junie", "mcp", "mcp.json")
			if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
				t.Fatal(err)
			}
			// The server's own option of the same name isn't Pipelock's.
			if err := os.WriteFile(path, []byte(`{"mcpServers":{"docs":{"command":"docs-server","args":["--sandbox"]}}}`), 0o600); err != nil {
				t.Fatal(err)
			}
			install := func(args ...string) string {
				t.Helper()
				cmd := JetbrainsCmd()
				var out bytes.Buffer
				cmd.SetOut(&out)
				cmd.SetErr(&out)
				cmd.SetArgs(append([]string{"install", "--project"}, args...))
				if err := cmd.Execute(); err != nil {
					t.Fatalf("%v: %v\n%s", args, err, out.String())
				}
				return out.String()
			}
			install(tc.wrap...)
			for _, args := range [][]string{{"--skip-server", "docs", "--dry-run"}, {"--skip-server", "docs"}} {
				if out := install(args...); strings.Contains(out, lost) != tc.want {
					t.Errorf("%v: lost sandbox named = %t, want %t:\n%s", args, !tc.want, tc.want, out)
				}
			}
			if out := install("--skip-server", "docs"); strings.Contains(out, lost) {
				t.Errorf("a server that was already native lost nothing:\n%s", out)
			}
		})
	}
}

// Every installer says so, whatever shape its wrapper takes, and a config that
// no longer loads doesn't stop the server going native.
func TestEveryInstallerNamesLostSandbox(t *testing.T) {
	const lost = `Server "docs" also loses the sandbox`
	for _, tc := range []struct {
		name, file, contents string
		cmd                  func() *cobra.Command
	}{
		{"cline", ".cline/mcp.json", `{"mcpServers":{"docs":{"command":"docs-server"}}}`, ClineCmd},
		{"continue", ".continue/config.yaml", "mcpServers:\n  - name: docs\n    command: docs-server\n", ContinueCmd},
		{"jetbrains", ".junie/mcp/mcp.json", `{"mcpServers":{"docs":{"command":"docs-server"}}}`, JetbrainsCmd},
		{"opencode", ".config/opencode/opencode.json", `{"mcp":{"docs":{"type":"local","command":["docs-server"]}}}`, OpenCodeCmd},
		{"vscode", ".vscode/mcp.json", `{"servers":{"docs":{"type":"stdio","command":"docs-server"}}}`, VscodeCmd},
		{"zed", ".zed/settings.json", `{"context_servers":{"docs":{"command":"docs-server"}}}`, ZedCmd},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := isolateHome(t)
			t.Setenv("USERPROFILE", home) // Windows
			t.Setenv("OPENCODE_CONFIG", "")
			t.Chdir(home)
			path := filepath.Join(home, filepath.FromSlash(tc.file))
			if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
				t.Fatal(err)
			}
			write := func(path string, contents []byte) {
				t.Helper()
				if err := os.WriteFile(path, contents, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			read := func() []byte {
				t.Helper()
				data, err := os.ReadFile(filepath.Clean(path))
				if err != nil {
					t.Fatal(err)
				}
				return data
			}
			install := func(args ...string) string {
				t.Helper()
				out, err := runInstall(tc.cmd(), append([]string{"install"}, args...)...)
				if err != nil {
					t.Fatalf("%v: %v\n%s", args, err, out)
				}
				return out
			}
			config := filepath.Join(home, "pipelock.yaml")
			write(config, []byte("sandbox:\n  enabled: true\n"))
			write(path, []byte(tc.contents))
			install("--config", config)
			wrapped := read()
			for _, args := range [][]string{{"--skip-server", "docs", "--dry-run"}, {"--skip-server", "docs"}} {
				if out := install(args...); !strings.Contains(out, lost) {
					t.Errorf("%v: output is missing %q:\n%s", args, lost, out)
				}
			}
			native := read()

			write(path, wrapped)
			if err := os.Remove(config); err != nil {
				t.Fatal(err)
			}
			if out := install("--skip-server", "docs"); strings.Contains(out, lost) {
				t.Errorf("a wrapper whose config is gone ran no sandbox:\n%s", out)
			}
			if got := read(); !bytes.Equal(got, native) || bytes.Contains(got, []byte("proxy")) {
				t.Errorf("server not restored:\n%s", got)
			}
		})
	}
	t.Run("codex", func(t *testing.T) {
		config := filepath.Join(t.TempDir(), "pipelock.yaml")
		if err := os.WriteFile(config, []byte("sandbox:\n  enabled: true\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		codexBin, _ := fakeCodex(t, fmt.Sprintf(`[{"name":"docs","enabled":true,"transport":{"type":"stdio","command":"/usr/local/bin/pipelock","args":["mcp","proxy","--config",%q,"--","docs-server"]}}]`, config))
		for _, extra := range [][]string{{"--dry-run"}, nil} {
			args := append([]string{"codex", "install", "--codex-path", codexBin, "--skip-server", "docs"}, extra...)
			if out, err := runInstall(newCodexTestRoot(), args...); err != nil || !strings.Contains(out, lost) {
				t.Errorf("%v: err %v, output is missing %q:\n%s", args, err, lost, out)
			}
		}
	})
}

// When a later file fails, only a server already written is named, along with
// the sandbox it lost.
func TestFailedInstallNamesLostSandbox(t *testing.T) {
	for _, tc := range []struct {
		name, first, second string
		contents            string
		cmd                 func() *cobra.Command
	}{
		{"continue", ".continue/config.yaml", ".continue/mcpServers/local.yaml", "mcpServers:\n  - name: %s\n    command: server\n", ContinueCmd},
		{"zed", ".zed/settings.json", "", `{"context_servers":{%q:{"command":"server"}}}`, ZedCmd},
	} {
		for _, blocked := range []string{"first", "second"} {
			t.Run(tc.name+" "+blocked+" file fails", func(t *testing.T) {
				home := isolateHome(t)
				project := t.TempDir()
				t.Chdir(project)
				files := []string{filepath.Join(home, filepath.FromSlash(tc.first)), filepath.Join(home, filepath.FromSlash(tc.second))}
				if tc.second == "" {
					candidates, err := zedDefaultCandidates()
					if err != nil {
						t.Fatal(err)
					}
					i := slices.IndexFunc(candidates, func(p string) bool { return strings.HasPrefix(p, home) })
					if i < 0 {
						t.Skipf("no candidate under %s: %v", home, candidates)
					}
					files = []string{filepath.Join(project, filepath.FromSlash(tc.first)), candidates[i]}
				}
				for i, name := range []string{"docs", "local"} {
					if err := os.MkdirAll(filepath.Dir(files[i]), 0o750); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(files[i], fmt.Appendf(nil, tc.contents, name), 0o600); err != nil {
						t.Fatal(err)
					}
				}
				config := filepath.Join(home, "pipelock.yaml")
				if err := os.WriteFile(config, []byte("sandbox:\n  enabled: true\n"), 0o600); err != nil {
					t.Fatal(err)
				}
				if out, err := runInstall(tc.cmd(), "install", "--config", config); err != nil {
					t.Fatalf("%v\n%s", err, out)
				}
				target := files[0]
				if blocked == "second" {
					target = files[1]
				}
				// A folder in the backup's place makes the file fail.
				if err := os.RemoveAll(target + ".bak"); err != nil {
					t.Fatal(err)
				}
				if err := os.MkdirAll(filepath.Join(target+".bak", "x"), 0o750); err != nil {
					t.Fatal(err)
				}
				out, err := runInstall(tc.cmd(), "install", "--skip-server", "docs", "--skip-server", "local")
				if err == nil {
					t.Fatalf("install succeeded:\n%s", out)
				}
				for _, notice := range []string{`Before the error, server "docs" in `, `Server "docs" in ` + files[0] + " also loses the sandbox"} {
					if strings.Contains(out, notice) != (blocked == "second") {
						t.Errorf("%q shown = %t:\n%s", notice, strings.Contains(out, notice), out)
					}
				}
				if strings.Contains(out, `"local"`) {
					t.Errorf("a server that wasn't written is named:\n%s", out)
				}
			})
		}
	}
}

func runInstall(cmd *cobra.Command, args ...string) (string, error) {
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetArgs(args)
	err := cmd.Execute()
	return out.String(), err
}
