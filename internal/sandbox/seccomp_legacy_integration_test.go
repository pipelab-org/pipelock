// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

//go:build linux && amd64

package sandbox

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// legacyFileOpsProbe exercises file operations through Python's os module,
// whose glibc wrappers issue the legacy path-based syscalls on x86_64
// (access, mkdir, rename, chmod, link, symlink, unlink, rmdir). Each line of
// output is "ok <op>" or "FAIL <op> <errno>". The final operation creates a
// directory outside every granted path and reports its errno, so the test can
// tell a Landlock refusal (EACCES, 13) from a seccomp refusal (EPERM, 1).
const legacyFileOpsProbe = `
import os, sys
ws, outside = sys.argv[1], sys.argv[2]
os.chdir(ws)
def t(name, fn):
    try:
        if fn() is False:
            print("FAIL", name, "false")
        else:
            print("ok", name)
    except OSError as e:
        print("FAIL", name, e.errno)
with open("a", "w") as f:
    f.write("x")
t("access", lambda: os.access("a", os.R_OK))
t("mkdir", lambda: os.mkdir("d"))
t("rename", lambda: os.rename("a", "b"))
t("chmod", lambda: os.chmod("b", 0o600))
t("link", lambda: os.link("b", "c"))
t("symlink", lambda: os.symlink("b", "s"))
t("unlink", lambda: [os.unlink(x) for x in ("b", "c", "s")])
t("rmdir", lambda: os.rmdir("d"))
try:
    os.mkdir(os.path.join(outside, "escape"))
    print("outside created")
except OSError as e:
    print("outside", e.errno)
`

func TestIntegration_SandboxCLI_LegacyFileSyscalls(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not available")
	}
	binary := buildTestBinary(t)
	workspace := t.TempDir()
	outside := t.TempDir()
	script := filepath.Join(workspace, "probe.py")
	if err := os.WriteFile(script, []byte(legacyFileOpsProbe), 0o600); err != nil {
		t.Fatal(err)
	}

	stdout, stderr, err := runSandboxBinary(t, binary,
		"sandbox", "--workspace", workspace, "--", python, script, workspace, outside)
	if err != nil {
		t.Fatalf("sandboxed probe failed: %v\nstdout: %s\nstderr: %s", err, stdout, stderr)
	}

	// Positive control: the probe ran and reported every operation.
	for _, op := range []string{"access", "mkdir", "rename", "chmod", "link", "symlink", "unlink", "rmdir"} {
		if !strings.Contains(stdout, "ok "+op+"\n") {
			t.Errorf("workspace %s did not succeed inside the sandbox\nstdout: %s", op, stdout)
		}
	}

	// The legacy syscall is now permitted by seccomp, so a path outside the
	// workspace must be refused by Landlock (EACCES), not reach the disk.
	if strings.Contains(stdout, "outside created") {
		t.Fatalf("legacy mkdir escaped the Landlock policy\nstdout: %s", stdout)
	}
	if !strings.Contains(stdout, "outside 13\n") {
		t.Errorf("outside mkdir should fail with EACCES from Landlock\nstdout: %s", stdout)
	}
	if _, err := os.Stat(filepath.Join(outside, "escape")); err == nil {
		t.Fatal("legacy mkdir created a directory outside the sandbox")
	}
}

// durableSaveProbe saves data the way editors, package managers and embedded
// databases do. The last step tries to open a file outside every granted path,
// so the test shows the filter change left the Landlock policy alone.
const durableSaveProbe = `
import os, sqlite3, subprocess, sys
ws, outside = sys.argv[1], sys.argv[2]
os.chdir(ws)
def t(name, fn):
    try:
        fn()
        print("ok", name)
    except (OSError, sqlite3.Error, subprocess.SubprocessError) as e:
        print("FAIL", name, e)
f = open("a", "w")
f.write("x")
f.flush()
t("fsync", lambda: os.fsync(f.fileno()))
t("fdatasync", lambda: os.fdatasync(f.fileno()))
t("fsync-dir", lambda: os.fsync(os.open(".", os.O_RDONLY)))
def save():
    db = sqlite3.connect("app.db")
    db.execute("create table notes(body)")
    db.execute("insert into notes values('kept')")
    db.commit()
    db.close()
    if sqlite3.connect("app.db").execute("select body from notes").fetchall() != [("kept",)]:
        raise OSError("row missing")
t("sqlite", save)
t("subprocess", lambda: subprocess.run(["/bin/true"], check=True))
try:
    open(os.path.join(outside, "secret")).read()
    print("outside read")
except OSError as e:
    print("outside", e.errno)
`

func TestIntegration_SandboxCLI_DurableSaves(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not available")
	}
	binary := buildTestBinary(t)
	for _, launcher := range []string{"sandbox", "guard"} {
		t.Run(launcher, func(t *testing.T) {
			workspace := t.TempDir()
			outside := t.TempDir()
			if err := os.WriteFile(filepath.Join(outside, "secret"), []byte("x"), 0o600); err != nil {
				t.Fatal(err)
			}
			script := filepath.Join(workspace, "probe.py")
			if err := os.WriteFile(script, []byte(durableSaveProbe), 0o600); err != nil {
				t.Fatal(err)
			}
			stdout, stderr, err := runSandboxBinary(t, binary,
				launcher, "--workspace", workspace, "--", python, script, workspace, outside)
			if err != nil {
				t.Fatalf("%s probe failed: %v\nstdout: %s\nstderr: %s", launcher, err, stdout, stderr)
			}
			for _, op := range []string{"fsync", "fdatasync", "fsync-dir", "sqlite", "subprocess"} {
				if !strings.Contains(stdout, "ok "+op+"\n") {
					t.Errorf("%s did not succeed under %s\nstdout: %s", op, launcher, stdout)
				}
			}
			if !strings.Contains(stdout, "outside 13\n") {
				t.Errorf("reading outside the workspace should fail with EACCES\nstdout: %s", stdout)
			}
		})
	}
}

// Node and other OpenSSL users exit during startup when openssl.cnf exists but
// can't be read, so Guard grants that one file and nothing beside it.
func TestIntegration_GuardCLI_ReadsOpenSSLConfig(t *testing.T) {
	const opensslConfig = "/etc/ssl/openssl.cnf"
	if _, err := os.Stat(opensslConfig); err != nil {
		t.Skipf("%s not available: %v", opensslConfig, err)
	}
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not available")
	}
	// The control must be readable outside Guard. Otherwise a missing file
	// would look like a refusal.
	control := ""
	for _, candidate := range []string{"/etc/fstab", "/etc/login.defs", "/etc/shells"} {
		resolved, resolveErr := filepath.EvalSymlinks(candidate)
		if resolveErr != nil || resolved != candidate {
			continue
		}
		if f, openErr := os.Open(filepath.Clean(candidate)); openErr == nil {
			_ = f.Close()
			control = candidate
			break
		}
	}
	if control == "" {
		t.Skip("no readable control file under /etc")
	}
	binary := buildTestBinary(t)
	workspace := t.TempDir()
	probe := `
import sys
for path in sys.argv[1:]:
    try:
        open(path).read(1)
        print("read", path)
    except OSError as e:
        print("refused", path, e.errno)
`
	stdout, stderr, err := runSandboxBinary(t, binary,
		"guard", "--workspace", workspace, "--", python, "-c", probe, opensslConfig, control)
	if err != nil {
		t.Fatalf("guard probe failed: %v\nstdout: %s\nstderr: %s", err, stdout, stderr)
	}
	if !strings.Contains(stdout, "read "+opensslConfig+"\n") {
		t.Errorf("Guard should grant %s\nstdout: %s", opensslConfig, stdout)
	}
	if !strings.Contains(stdout, "refused "+control+" 13\n") {
		t.Errorf("Guard should refuse %s with EACCES\nstdout: %s", control, stdout)
	}
}
