// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package setup

import (
	"bytes"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// A write that fails after the commented copy is staged must not replace an
// older backup or announce that copy. The child process caps each file at the
// size of the current config, which is enough for that copy and not for the
// larger replacement.
func TestCodexFailedWriteKeepsPreviousBackup(t *testing.T) {
	if os.Getenv("PIPELOCK_TEST_CODEX_WRITE_LIMIT") == "" {
		self, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.CommandContext(t.Context(), self, "-test.run=^TestCodexFailedWriteKeepsPreviousBackup$", "-test.count=1", "-test.v") // #nosec G204 -- reruns this test binary with a fixed test filter.
		cmd.Env = append(os.Environ(), "PIPELOCK_TEST_CODEX_WRITE_LIMIT=1")
		out, err := cmd.CombinedOutput()
		if err != nil || !strings.Contains(string(out), "--- PASS: TestCodexFailedWriteKeepsPreviousBackup") {
			t.Fatalf("child run failed: %v\n%s", err, out)
		}
		return
	}

	original := "# keep\nmodel = 'x'\n[mcp_servers.example]\ncommand = 'node'\n"
	const previous = "previous backup\n"
	home := t.TempDir()
	t.Setenv("CODEX_HOME", home)
	path := filepath.Join(home, "config.toml")
	if err := os.WriteFile(path, []byte(original), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path+".bak", []byte(previous), 0o600); err != nil {
		t.Fatal(err)
	}
	config, err := readCodexConfig()
	if err != nil || !config.backup {
		t.Fatalf("commented config was not staged for backup: %v", err)
	}
	config.changed = true
	config.document["model"] = strings.Repeat("y", 8192)

	signal.Ignore(syscall.SIGXFSZ)
	t.Cleanup(func() { signal.Reset(syscall.SIGXFSZ) })
	var old syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_FSIZE, &old); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = syscall.Setrlimit(syscall.RLIMIT_FSIZE, &old) })
	limited := old
	limited.Cur = uint64(len(original))
	if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &limited); err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	err = config.save(&out, false)
	if err == nil {
		t.Fatal("oversized replacement was written")
	}
	if got := readCodexFile(t, path); got != original {
		t.Fatalf("live file = %q", got)
	}
	if got := readCodexFile(t, path+".bak"); got != previous {
		t.Fatalf("previous backup replaced:\n%s", got)
	}
	if strings.Contains(out.String(), ".bak") {
		t.Fatalf("failed write reported a backup: %s", out.String())
	}
}
