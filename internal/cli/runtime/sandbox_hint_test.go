// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package runtime

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/cliutil"
	"github.com/luckyPipewrench/pipelock/internal/sandbox"
)

func TestSandboxLookupHint(t *testing.T) {
	origTTY := sandboxStderrIsTerminal
	t.Cleanup(func() { sandboxStderrIsTerminal = origTTY })

	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	cfgYAML := fmt.Sprintf("logging:\n  format: json\n  output: file\n  file: %q\n  include_blocked: true\n", auditPath)
	cfgFile := writeServerTestConfig(t, cfgYAML)

	noBlockedYAML := fmt.Sprintf("logging:\n  format: json\n  output: file\n  file: %q\n  include_blocked: false\n", auditPath)
	noBlockedFile := writeServerTestConfig(t, noBlockedYAML)

	for _, tt := range []struct {
		name     string
		cfgPath  string
		terminal bool
		wantHint bool
	}{
		{"interactive with blocked file log", cfgFile, true, true},
		{"non-interactive stderr", cfgFile, false, false},
		{"blocked logging off", noBlockedFile, true, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			sandboxStderrIsTerminal = func() bool { return tt.terminal }
			var stderr bytes.Buffer
			cmd := sandboxCmd(func(sandbox.StandaloneLaunchConfig) error { return nil })
			cmd.SetOut(&stderr)
			cmd.SetErr(&stderr)
			cmd.SetArgs([]string{"--config", tt.cfgPath, "--workspace", t.TempDir(), "--", "/usr/bin/true"})
			if err := cmd.ExecuteContext(t.Context()); err != nil {
				t.Fatalf("sandbox: %v\n%s", err, stderr.String())
			}
			got := strings.Contains(stderr.String(), "pipelock explain event --blocked --last --config ")
			if got != tt.wantHint {
				t.Fatalf("hint present = %v, want %v\nstderr:\n%s", got, tt.wantHint, stderr.String())
			}
			if tt.wantHint && !strings.Contains(stderr.String(), "Landlock/seccomp/netns") {
				t.Errorf("hint missing OS/sandbox denial distinction:\n%s", stderr.String())
			}
		})
	}
}

func TestSandboxLookupHint_StdinConfigNamesAuditLog(t *testing.T) {
	origTTY, origStdin := sandboxStderrIsTerminal, os.Stdin
	t.Cleanup(func() { sandboxStderrIsTerminal, os.Stdin = origTTY, origStdin })
	sandboxStderrIsTerminal = func() bool { return true }

	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	cfgFile := writeServerTestConfig(t, fmt.Sprintf("logging:\n  format: json\n  output: file\n  file: %q\n  include_blocked: true\n", auditPath))
	stdin, err := os.Open(filepath.Clean(cfgFile))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = stdin.Close() })
	os.Stdin = stdin

	var stderr bytes.Buffer
	cmd := sandboxCmd(func(sandbox.StandaloneLaunchConfig) error { return nil })
	cmd.SetOut(&stderr)
	cmd.SetErr(&stderr)
	cmd.SetArgs([]string{"--config", "-", "--workspace", t.TempDir(), "--", "/usr/bin/true"})
	if err := cmd.ExecuteContext(t.Context()); err != nil {
		t.Fatalf("sandbox: %v\n%s", err, stderr.String())
	}
	want := "pipelock explain event --blocked --last --log " + cliutil.QuoteCommandArg(auditPath, runtime.GOOS)
	if !strings.Contains(stderr.String(), want) {
		t.Fatalf("stderr missing %q:\n%s", want, stderr.String())
	}
}
