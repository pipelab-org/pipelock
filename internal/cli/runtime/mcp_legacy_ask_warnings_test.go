// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package runtime

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/mcp/jsonrpc"
)

func TestMCPCommandsLegacyAskDeprecationWarnings(t *testing.T) {
	wantWarnings := []string{
		`pipelock: warning: response_scanning.action: legacy "ask" action is deprecated`,
		`pipelock: warning: behavioral_baseline.deviation_action: legacy "ask" action is deprecated`,
	}

	for _, enforce := range []bool{true, false} {
		t.Run(fmt.Sprintf("enforce_%t", enforce), func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "legacy-ask.yaml")
			profileDir := filepath.ToSlash(filepath.Join(dir, "profiles"))
			body := fmt.Sprintf("version: 1\nenforce: %t\nflight_recorder: {enabled: false}\nsession_profiling: {enabled: true}\nresponse_scanning:\n  enabled: true\n  action: ask\nbehavioral_baseline:\n  enabled: true\n  profile_dir: %q\n  deviation_action: ask\n", enforce, profileDir)
			if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}

			t.Run("scan", func(t *testing.T) {
				cmd := McpCmd()
				var out, errOut bytes.Buffer
				cmd.SetOut(&out)
				cmd.SetErr(&errOut)
				cmd.SetIn(strings.NewReader(cliBenignToolsListLine))
				cmd.SetArgs([]string{"scan", "--json", "--config", path})
				if err := cmd.Execute(); err != nil {
					t.Fatalf("scan: %v; stderr=%s", err, errOut.String())
				}
				var verdict jsonrpc.ScanVerdict
				if err := json.Unmarshal([]byte(strings.SplitN(out.String(), "\n", 2)[0]), &verdict); err != nil {
					t.Fatalf("decode scan stdout JSON: %v; stdout=%q", err, out.String())
				}
				for _, want := range wantWarnings {
					if got := strings.Count(errOut.String(), want); got != 1 {
						t.Errorf("mcp scan stderr count for %q = %d, want 1:\n%s", want, got, errOut.String())
					}
				}
			})

			t.Run("proxy", func(t *testing.T) {
				if runtime.GOOS == "windows" {
					t.Skip("subprocess fixture requires /bin/true")
				}
				cmd := McpCmd()
				var out, errOut bytes.Buffer
				cmd.SetOut(&out)
				cmd.SetErr(&errOut)
				cmd.SetIn(strings.NewReader(""))
				cmd.SetArgs([]string{"proxy", "--config", path, "--", "/bin/true"})
				if err := cmd.Execute(); err != nil {
					t.Fatalf("proxy: %v; stderr=%s", err, errOut.String())
				}
				for _, want := range wantWarnings {
					if got := strings.Count(errOut.String(), want); got != 1 {
						t.Errorf("mcp proxy stderr count for %q = %d, want 1:\n%s", want, got, errOut.String())
					}
				}
				if gotAudit := strings.Contains(errOut.String(), mcpRequestAuditModeWarning); gotAudit == enforce {
					t.Errorf("mcp proxy audit warning present = %t, want %t; stderr:\n%s", gotAudit, !enforce, errOut.String())
				}
			})
		})
	}
}

func TestServerLegacyAskWarningsOnce(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server-legacy-ask.yaml")
	profileDir := filepath.ToSlash(filepath.Join(dir, "profiles"))
	body := fmt.Sprintf("version: 1\nflight_recorder: {enabled: false}\nsession_profiling: {enabled: true}\nresponse_scanning:\n  enabled: true\n  action: ask\nbehavioral_baseline:\n  enabled: true\n  profile_dir: %q\n  deviation_action: ask\n", profileDir)
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	s, output := newTestServer(t, func(o *ServerOpts) { o.ConfigFile = path })
	check := func(t *testing.T, log string) {
		t.Helper()
		for _, field := range []string{"response_scanning.action", "behavioral_baseline.deviation_action"} {
			needle := field + `: legacy "ask" action is deprecated`
			if got := strings.Count(log, needle); got != 1 {
				t.Errorf("%s warning count = %d, want 1; output=%s", field, got, log)
			}
		}
	}
	check(t, output.String())
	s.lastReloadAt = time.Time{}
	updated, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	before := len(output.String())
	if err := s.Reload(updated); err != nil {
		t.Fatal(err)
	}
	check(t, output.String()[before:])
}

func TestMCPProxyHelpMarksLegacyAskDeprecated(t *testing.T) {
	cmd := McpCmd()
	var out, errOut bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&errOut)
	cmd.SetArgs([]string{"proxy", "--help"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("proxy --help: %v", err)
	}
	help := out.String()
	if strings.Contains(help, "(warn/block/strip/ask)") {
		t.Fatalf("mcp proxy help still lists ask as a peer supported action:\n%s", help)
	}
	if !strings.Contains(help, "legacy ask is deprecated") {
		t.Fatalf("mcp proxy help missing legacy ask deprecation note:\n%s", help)
	}
	if !strings.Contains(help, "fails closed as block") {
		t.Fatalf("mcp proxy help missing legacy ask fail-closed explanation:\n%s", help)
	}
}
