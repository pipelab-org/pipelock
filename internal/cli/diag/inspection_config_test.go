// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package diag

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/luckyPipewrench/pipelock/internal/cliutil"
)

func useInspectionResolver(t *testing.T, resolve func(string) (string, error)) {
	t.Helper()
	old := resolveInspectionConfig
	resolveInspectionConfig = resolve
	t.Cleanup(func() { resolveInspectionConfig = old })
}

// discovered stands in for discovery: an explicit path wins, else found.
func discovered(found string) func(string) (string, error) {
	return func(path string) (string, error) {
		if path != "" {
			return path, nil
		}
		return found, nil
	}
}

func writeDiagFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func runDiag(t *testing.T, cmd *cobra.Command, args ...string) (string, error) {
	t.Helper()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetArgs(args)
	cmd.SilenceErrors = true
	cmd.SilenceUsage = true
	err := cmd.Execute()
	return out.String(), err
}

func TestLogsCmdReadsTheConfiguredAuditLog(t *testing.T) {
	const (
		configuredLine = `{"event":"allowed","url":"https://configured.vendor.example"}`
		otherLine      = `{"event":"allowed","url":"https://other.vendor.example"}`
	)
	for _, output := range []string{"file", "both"} {
		t.Run(output, func(t *testing.T) {
			dir := t.TempDir()
			cfgPath := filepath.Join(dir, "pipelock.yaml")
			// Relative, so this also proves it resolves beside the config.
			writeDiagFile(t, cfgPath, "mode: balanced\nlogging:\n  output: "+output+"\n  file: audit.jsonl\n")
			writeDiagFile(t, filepath.Join(dir, "audit.jsonl"), configuredLine+"\n")
			other := filepath.Join(dir, "other.jsonl")
			writeDiagFile(t, other, otherLine+"\n")

			t.Setenv("PIPELOCK_CONFIG", cfgPath)
			useInspectionResolver(t, productionResolveInspectionConfig)

			for _, tc := range []struct {
				name string
				args []string
				want string
			}{
				{"discovered", nil, configuredLine},
				{"explicit config", []string{"--config", cfgPath}, configuredLine},
				{"explicit file wins", []string{"--file", other}, otherLine},
				{"explicit file wins over config", []string{"--config", cfgPath, "--file", other}, otherLine},
			} {
				got, err := runDiag(t, LogsCmd(), tc.args...)
				if err != nil {
					t.Fatalf("%s: %v", tc.name, err)
				}
				if strings.TrimSpace(got) != tc.want {
					t.Errorf("%s: output = %q, want %q", tc.name, got, tc.want)
				}
			}
		})
	}
}

func TestLogsCmdWithoutAUsableAuditLog(t *testing.T) {
	sentinel := errors.New("saved config cannot be used")
	for _, tc := range []struct {
		name    string
		config  string // empty means discovery finds nothing
		resolve error
		want    []string
		wantErr error
	}{
		{name: "no config", want: []string{"--file is required"}, wantErr: errLogFileRequired},
		{
			name:    "config logs to stdout only",
			config:  "mode: balanced\nlogging:\n  output: stdout\n",
			want:    []string{"writes no audit log file", "pipelock.yaml"},
			wantErr: errLogFileRequired,
		},
		{
			name:    "file named but output is stdout",
			config:  "mode: balanced\nlogging:\n  output: stdout\n  file: audit.jsonl\n",
			want:    []string{"writes no audit log file"},
			wantErr: errLogFileRequired,
		},
		{name: "config does not load", config: "mode: [\n", want: []string{"config load error"}},
		{name: "resolver error", resolve: sentinel, want: []string{sentinel.Error()}, wantErr: sentinel},
	} {
		t.Run(tc.name, func(t *testing.T) {
			found := ""
			if tc.config != "" {
				found = filepath.Join(t.TempDir(), "pipelock.yaml")
				writeDiagFile(t, found, tc.config)
				// A log beside the config must not be read on this path.
				writeDiagFile(t, filepath.Join(filepath.Dir(found), "audit.jsonl"), "must-not-print\n")
			}
			resolve := discovered(found)
			if tc.resolve != nil {
				resolve = func(string) (string, error) { return "", tc.resolve }
			}
			useInspectionResolver(t, resolve)
			got, err := runDiag(t, LogsCmd())
			if err == nil {
				t.Fatalf("expected an error, output %q", got)
			}
			if tc.wantErr != nil && !errors.Is(err, tc.wantErr) {
				t.Errorf("error = %v, want it to wrap %v", err, tc.wantErr)
			}
			for _, want := range tc.want {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("error %q does not mention %q", err, want)
				}
			}
			if strings.Contains(got, "must-not-print") {
				t.Errorf("read a log the config does not write: %q", got)
			}
		})
	}
}

func TestDoctorCmdDescribesTheDiscoveredConfig(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "pipelock.yaml")
	writeDiagFile(t, cfgPath, "mode: strict\napi_allowlist:\n  - api.vendor.example\n")
	useInspectionResolver(t, discovered(cfgPath))

	// Doctor's exit status reflects findings; only the description matters here.
	got, _ := runDiag(t, DoctorCmd(), "--no-color")
	var configLine string
	for _, line := range strings.Split(got, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "Config:") {
			configLine = line
			break
		}
	}
	if !strings.Contains(configLine, cfgPath) {
		t.Fatalf("Config line = %q, want it to name %s\n%s", configLine, cfgPath, got)
	}
}

func TestDoctorCmdResolverErrorIsAFailure(t *testing.T) {
	sentinel := errors.New("saved config cannot be used")
	useInspectionResolver(t, func(string) (string, error) { return "", sentinel })
	for _, args := range [][]string{{"--no-color"}, {"--json"}} {
		got, err := runDiag(t, DoctorCmd(), args...)
		if !errors.Is(err, sentinel) {
			t.Fatalf("%v: error = %v, want %v", args, err, sentinel)
		}
		if code := cliutil.ExitCodeOf(err); code != 2 {
			t.Errorf("%v: exit code = %d, want 2", args, code)
		}
		if got != "" {
			t.Errorf("%v: described a config despite the error: %q", args, got)
		}
	}
}
