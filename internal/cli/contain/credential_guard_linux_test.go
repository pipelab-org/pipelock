// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package contain

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
)

func TestCredentialGuardPreservesLockedFileChangeTime(t *testing.T) {
	if _, err := exec.LookPath("setfacl"); err != nil {
		t.Skip("setfacl unavailable")
	}
	home := t.TempDir()
	path := filepath.Join(home, "auth.json")
	if err := os.WriteFile(path, []byte("test"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Widen the temporary credential so the first guard run must repair it.
	if err := syscall.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	scriptPath := filepath.Join(t.TempDir(), "plk-cred-guard")
	script := renderCredentialGuardScript(strconv.Itoa(os.Getuid()), home, "/bin/bash")
	if err := os.WriteFile(scriptPath, []byte(script), 0o600); err != nil {
		t.Fatal(err)
	}
	var stats [2]os.FileInfo
	for i := range stats {
		cmd := exec.CommandContext(t.Context(), "bash", scriptPath)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("credential guard run %d: %v: %s", i+1, err, out)
		}
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		stats[i] = info
	}
	if stats[0].Mode().Perm() != 0o600 {
		t.Fatalf("mode = %o, want 0600", stats[0].Mode().Perm())
	}
	if stats[0].Sys().(*syscall.Stat_t).Ctim != stats[1].Sys().(*syscall.Stat_t).Ctim {
		t.Fatal("credential change time changed on second guard run")
	}
}
