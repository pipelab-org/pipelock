// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package capture

import (
	"errors"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// sidecarFsizeChildEnv selects the re-executed child process that lowers
// RLIMIT_FSIZE to 0. Because RLIMIT_FSIZE is process-wide, lowering it in the
// parent test process causes Go's test-cache testlog.txt flush to fail with
// EFBIG ("file too large") after PASS.
const sidecarFsizeChildEnv = "PIPELOCK_TEST_CAPTURE_SIDECAR_FSIZE_CHILD"

// A directory symlink before ".." makes filepath.Clean name a different file
// than the kernel opens. A failed write has to delete the file it created.
func TestWriteNewSidecarFailureRemovesOnlyTheCreatedFile(t *testing.T) {
	if os.Getenv(sidecarFsizeChildEnv) == "1" {
		runWriteNewSidecarFailureUnderZeroFileSizeLimit(t)
		return
	}

	var before unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_FSIZE, &before); err != nil {
		t.Fatalf("Getrlimit before child: %v", err)
	}

	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("locate test binary: %v", err)
	}
	cmd := exec.CommandContext(t.Context(), exe, "-test.run=^"+regexp.QuoteMeta(t.Name())+"$", "-test.count=1", "-test.v") // #nosec G204,G702 -- controlled re-exec of this test binary.
	cmd.Env = append(withoutEnvPrefix(os.Environ(), sidecarFsizeChildEnv+"="), sidecarFsizeChildEnv+"=1")
	out, err := cmd.CombinedOutput()

	var after unix.Rlimit
	if rlimErr := unix.Getrlimit(unix.RLIMIT_FSIZE, &after); rlimErr != nil {
		t.Fatalf("Getrlimit after child: %v", rlimErr)
	}
	if after != before {
		t.Fatalf("parent RLIMIT_FSIZE changed from %+v to %+v", before, after)
	}

	if err != nil {
		t.Fatalf("file-size-limited child test failed: %v\n%s", err, out)
	}
	if strings.Contains(string(out), "--- SKIP: "+t.Name()) {
		t.Skipf("file-size-limited child skipped: %s", strings.TrimSpace(string(out)))
	}
	if !strings.Contains(string(out), "--- PASS: "+t.Name()) {
		t.Fatalf("file-size-limited child did not execute %s:\n%s", t.Name(), out)
	}
}

// runWriteNewSidecarFailureUnderZeroFileSizeLimit runs in the re-executed
// child process only and restores RLIMIT_FSIZE before exit so coverage builds
// can flush coverage artifacts cleanly.
func runWriteNewSidecarFailureUnderZeroFileSizeLimit(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	for _, sub := range []string{"a", filepath.Join("b", "sub")} {
		if err := os.MkdirAll(filepath.Join(dir, sub), 0o750); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(filepath.Join(dir, "b", "sub"), filepath.Join(dir, "a", "link")); err != nil {
		t.Skipf("symlinks unsupported here: %v", err)
	}
	precious := filepath.Join(dir, "b", "sidecar.enc")
	if err := os.WriteFile(precious, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	sep := string(filepath.Separator)
	winding := filepath.Join(dir, "a", "link") + sep + ".." + sep + "sidecar.enc"
	created := filepath.Join(dir, "a", "sidecar.enc")

	signal.Ignore(unix.SIGXFSZ)
	t.Cleanup(func() { signal.Reset(unix.SIGXFSZ) })
	var old unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_FSIZE, &old); err != nil {
		t.Fatal(err)
	}
	if err := unix.Setrlimit(unix.RLIMIT_FSIZE, &unix.Rlimit{Cur: 0, Max: old.Max}); err != nil {
		t.Skipf("cannot set file size limit: %v", err)
	}
	t.Cleanup(func() {
		if err := unix.Setrlimit(unix.RLIMIT_FSIZE, &old); err != nil {
			t.Errorf("restore file size limit: %v", err)
		}
	})

	err := writeNewSidecar(winding, []byte("ciphertext"), 0o600)
	if err == nil {
		t.Fatal("write succeeded with a zero file size limit")
	}
	data, readErr := os.ReadFile(filepath.Clean(precious))
	if readErr != nil || string(data) != "keep" {
		t.Fatalf("kernel spelling = %q, %v; a failed write must not delete it", data, readErr)
	}
	if _, statErr := os.Stat(created); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("created sidecar stat = %v, want removed", statErr)
	}
}

// Regression test: running TestWriteNewSidecarFailureRemovesOnlyTheCreatedFile
// repeatedly with Go's -test.testlogfile active must flush testlog.txt cleanly
// instead of failing with EFBIG ("file too large") after PASS.
func TestWriteNewSidecarFailureDoesNotBreakTestLog(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("locate test binary: %v", err)
	}
	logPath := filepath.Join(t.TempDir(), "testlog.txt")
	const target = "TestWriteNewSidecarFailureRemovesOnlyTheCreatedFile"
	cmd := exec.CommandContext(t.Context(), exe, // #nosec G204,G702 -- controlled re-exec of this test binary.
		"-test.run=^"+target+"$", "-test.count=15", "-test.v", "-test.testlogfile="+logPath)
	cmd.Env = withoutEnvPrefix(os.Environ(), sidecarFsizeChildEnv+"=")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("testlog regression run failed: %v\n%s", err, out)
	}
	if strings.Contains(string(out), "--- SKIP: "+target) {
		t.Skipf("child skipped: %s", strings.TrimSpace(string(out)))
	}
	if !strings.Contains(string(out), "--- PASS: "+target) {
		t.Fatalf("testlog regression run did not execute %s:\n%s", target, out)
	}
	info, err := os.Stat(logPath)
	if err != nil || info.Size() == 0 {
		t.Fatalf("expected non-empty testlog %q, stat=(%v, %v)", logPath, info, err)
	}
}

func withoutEnvPrefix(env []string, prefix string) []string {
	out := make([]string, 0, len(env))
	for _, entry := range env {
		if strings.HasPrefix(entry, prefix) {
			continue
		}
		out = append(out, entry)
	}
	return out
}
