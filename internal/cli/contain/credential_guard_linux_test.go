// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package contain

import (
	"context"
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
	if err := os.Chmod(path, 0o644); err != nil { //nolint:gosec // Exercise a widened temporary credential.
		t.Fatal(err)
	}
	script := renderCredentialGuardScript(strconv.Itoa(os.Getuid()), home, "/bin/bash")
	run := func() {
		t.Helper()
		cmd := exec.CommandContext(context.Background(), "bash", "-c", script) //nolint:gosec // Script is generated from test-owned inputs.
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("credential guard: %v: %s", err, out)
		}
	}
	run()
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if before.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %o, want 0600", before.Mode().Perm())
	}
	run()
	after, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if before.Sys().(*syscall.Stat_t).Ctim != after.Sys().(*syscall.Stat_t).Ctim {
		t.Fatal("credential change time changed on second guard run")
	}
}
