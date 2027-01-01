// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package launchcontract

import (
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"testing"
)

// bundleFsizeChildEnv selects the re-executed child process that lowers
// RLIMIT_FSIZE to 0. Lowering RLIMIT_FSIZE in the parent test process breaks
// Go's test-cache testlog.txt writes with EFBIG ("file too large") after PASS.
const bundleFsizeChildEnv = "PIPELOCK_TEST_LAUNCHCONTRACT_FSIZE_CHILD"

func TestBundleFileCreationFailure(t *testing.T) {
	t.Parallel()
	if os.Geteuid() == 0 {
		t.Skip("root bypasses directory permission checks")
	}
	dir := t.TempDir()
	cache := filepath.Join(dir, "pipelock", "exec-ca")
	if err := os.MkdirAll(cache, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(cache, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(cache, 0o750) })
	if _, err := WriteBundle(dir, []byte("CA")); err == nil || !strings.Contains(err.Error(), "create combined CA bundle") {
		t.Fatalf("err=%v", err)
	}
}

func TestBundleDiskWriteFailure(t *testing.T) {
	if os.Getenv(bundleFsizeChildEnv) == "1" {
		runBundleDiskWriteFailureUnderZeroFileSizeLimit(t)
		return
	}

	var before syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_FSIZE, &before); err != nil {
		t.Fatalf("Getrlimit before child: %v", err)
	}

	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("locate test binary: %v", err)
	}
	cmd := exec.CommandContext(t.Context(), exe, "-test.run=^"+regexp.QuoteMeta(t.Name())+"$", "-test.count=1", "-test.v") // #nosec G204,G702 -- controlled re-exec of this test binary.
	cmd.Env = append(withoutEnvPrefix(os.Environ(), bundleFsizeChildEnv+"="), bundleFsizeChildEnv+"=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("file-size-limited child test failed: %v\n%s", err, out)
	}
	if strings.Contains(string(out), "--- SKIP: "+t.Name()) {
		t.Skipf("file-size-limited child skipped: %s", strings.TrimSpace(string(out)))
	}
	if !strings.Contains(string(out), "--- PASS: "+t.Name()) {
		t.Fatalf("file-size-limited child did not execute %s:\n%s", t.Name(), out)
	}

	var after syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_FSIZE, &after); err != nil {
		t.Fatalf("Getrlimit after child: %v", err)
	}
	if after != before {
		t.Fatalf("parent RLIMIT_FSIZE changed from %+v to %+v", before, after)
	}
}

// runBundleDiskWriteFailureUnderZeroFileSizeLimit runs in the re-executed child
// process only and restores RLIMIT_FSIZE in t.Cleanup so coverage builds can
// flush coverage artifacts before exit.
func runBundleDiskWriteFailureUnderZeroFileSizeLimit(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	data := []byte("positive control certificate bundle")
	if _, err := WriteBundle(dir, data); err != nil {
		t.Fatalf("positive control: %v", err)
	}
	data = []byte("different bundle that must not be written")
	var original syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_FSIZE, &original); err != nil {
		t.Fatal(err)
	}
	signal.Ignore(syscall.SIGXFSZ)
	t.Cleanup(func() { signal.Reset(syscall.SIGXFSZ) })
	limited := original
	limited.Cur = 0
	if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &limited); err != nil {
		t.Skipf("cannot set file-size limit: %v", err)
	}
	t.Cleanup(func() {
		if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &original); err != nil {
			t.Errorf("restore file-size limit: %v", err)
		}
	})
	if _, err := WriteBundle(dir, data); err == nil || !strings.Contains(err.Error(), "write combined CA bundle") {
		t.Fatalf("err=%v", err)
	}
	entries, err := os.ReadDir(filepath.Join(dir, "pipelock", "exec-ca"))
	if err != nil || len(entries) != 1 {
		t.Fatalf("partial failed bundle retained: entries=%v err=%v", entries, err)
	}
}

// Regression test: running TestBundleDiskWriteFailure repeatedly with Go's
// -test.testlogfile active must flush testlog.txt cleanly instead of failing
// with EFBIG ("file too large") after PASS.
func TestBundleDiskWriteFailureDoesNotBreakTestLog(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("locate test binary: %v", err)
	}
	logPath := filepath.Join(t.TempDir(), "testlog.txt")
	const target = "TestBundleDiskWriteFailure"
	cmd := exec.CommandContext(t.Context(), exe, // #nosec G204,G702 -- controlled re-exec of this test binary.
		"-test.run=^"+target+"$", "-test.count=15", "-test.v", "-test.testlogfile="+logPath)
	cmd.Env = withoutEnvPrefix(os.Environ(), bundleFsizeChildEnv+"=")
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
