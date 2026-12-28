// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package serviceenv

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

func TestMain(m *testing.M) {
	if len(os.Args) > 1 && strings.HasPrefix(os.Args[1], "observe-") {
		switch os.Args[1] {
		case "observe-success":
			_, _ = fmt.Fprint(os.Stdout, "observed")
			os.Exit(0)
		case "observe-failure":
			_, _ = fmt.Fprint(os.Stderr, "secret-sentinel")
			os.Exit(7)
		case "observe-overflow":
			_, _ = fmt.Fprint(os.Stdout, strings.Repeat("x", maxObservationBytes+1))
			os.Exit(0)
		case "observe-wait":
			ready := os.NewFile(3, "ready")
			_, _ = ready.Write([]byte("ready"))
			_ = ready.Close()
			var input [1]byte
			_, _ = os.Stdin.Read(input[:])
			os.Exit(0)
		}
		os.Exit(33)
	}
	if len(os.Args) > 1 && os.Args[1] == "check" {
		// Exercise the real config loader behind the descriptor execution seam.
		// The companion license file must resolve against the candidate's dir.
		if os.Getenv("CALLER_ONLY") != "" || os.Getenv("LD_PRELOAD") != "" || os.Getenv("GODEBUG") != "" {
			os.Exit(31)
		}
		load := config.Load
		if slices.Contains(os.Args, "--resolve-runtime-credentials") {
			load = config.LoadForRuntime
		}
		if _, err := load("-"); err != nil {
			_, _ = fmt.Fprintln(os.Stdout, "secret-sentinel", err)
			_, _ = fmt.Fprintln(os.Stderr, "secret-sentinel", err)
			os.Exit(32)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func currentIdentity(t *testing.T) identity {
	t.Helper()
	groups, err := os.Getgroups()
	if err != nil {
		t.Fatal(err)
	}
	id := identity{UID: uint32(os.Geteuid()), GID: uint32(os.Getegid())} // #nosec G115 -- kernel uid/gid values.
	for _, g := range groups {
		id.Groups = append(id.Groups, uint32(g))
	} // #nosec G115 -- kernel gid values.
	slices.Sort(id.Groups)
	id.Groups = slices.Compact(id.Groups)
	return id
}

func TestExecuteValidatorIsolatedAndRelativeCompanion(t *testing.T) {
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "license.txt"), []byte("test-license"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CALLER_ONLY", "caller-secret")
	t.Setenv(config.EnvLicenseKey, "caller-license")
	opts := CheckOptions{Binary: binary, RequireBuildCompatibility: true}
	id := currentIdentity(t)
	// contain install stages a sibling named pipelock.yaml.staged, then
	// promotes it to pipelock.yaml. Both child invocations must use that same
	// directory for relative companions while reading candidate bytes on stdin.
	for _, name := range []string{"pipelock.yaml.staged", "pipelock.yaml"} {
		opts.ConfigFile = filepath.Join(dir, name)
		if err := executeValidator(t.Context(), opts, []string{"HOME=" + dir}, id, []byte("mode: balanced\nlicense_file: license.txt\n")); err != nil {
			t.Fatal(err)
		}
	}
	if err := executeValidator(t.Context(), opts, nil, id, []byte("license_file: missing.txt\n")); err == nil || strings.Contains(err.Error(), "secret-sentinel") {
		t.Fatal("child rejection was not safely reported")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if executeValidator(ctx, opts, nil, id, []byte("mode: balanced\n")) == nil {
		t.Fatal("cancelled validator accepted")
	}
}

func TestExecuteValidatorInstallPreview(t *testing.T) {
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	source, managed := t.TempDir(), t.TempDir()
	opts := CheckOptions{
		Binary: binary, ConfigFile: filepath.Join(source, "candidate.yaml"),
		AllowMissing: true, PlannedConfigDir: managed,
	}
	id := currentIdentity(t)
	configBytes := []byte("mode: balanced\nlicense_file: license.txt\n")
	if err := os.WriteFile(filepath.Join(source, "license.txt"), []byte("test-license"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := executeValidator(t.Context(), opts, nil, id, configBytes); err == nil {
		t.Fatal("preview accepted a companion found only beside the source")
	}
	if err := os.Rename(filepath.Join(source, "license.txt"), filepath.Join(managed, "license.txt")); err != nil {
		t.Fatal(err)
	}
	if err := executeValidator(t.Context(), opts, nil, id, configBytes); err != nil {
		t.Fatalf("preview could not read the managed companion: %v", err)
	}
}

func TestInstallPreviewBeforeManagedConfigDirExists(t *testing.T) {
	binary, err := filepath.EvalSymlinks("/proc/self/exe")
	if err != nil {
		t.Fatal(err)
	}
	id := currentIdentity(t)
	f := newFixture(t)
	f.b.identity = func(string, string, []string) (identity, error) { return id, nil }
	f.b.execute = executeValidator
	opts := fixtureOptions()
	opts.Binary, opts.AllowMissing = binary, true
	opts.PlannedConfigDir = filepath.Join(t.TempDir(), "pipelock")
	// Rollback can keep the service account and remove its config directory.
	// Install creates the directory again before it validates.
	if err := check(t.Context(), opts, f.b); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("preview before the managed directory exists: %v", err)
	}
	for _, tc := range []struct{ name, target string }{
		{"link to directory", t.TempDir()},
		{"dangling link", filepath.Join(t.TempDir(), "missing")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			preview := opts
			preview.PlannedConfigDir = filepath.Join(t.TempDir(), "managed")
			if err := os.Symlink(tc.target, preview.PlannedConfigDir); err != nil {
				t.Fatal(err)
			}
			if err := check(t.Context(), preview, f.b); !errors.Is(err, errValidatorStart) {
				t.Fatalf("preview must reject a linked managed directory, got %v", err)
			}
		})
	}
	if err := os.WriteFile(opts.PlannedConfigDir, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := check(t.Context(), opts, f.b); err == nil || errors.Is(err, ErrUnavailable) {
		t.Fatalf("a file at the managed directory path must refuse, got %v", err)
	}
	if err := os.Remove(opts.PlannedConfigDir); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(opts.PlannedConfigDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := check(t.Context(), opts, f.b); err != nil {
		t.Fatalf("preview with the managed directory in place: %v", err)
	}
	f.files[candidatePath] = []byte("mode: invalid\n")
	if err := check(t.Context(), opts, f.b); err == nil || errors.Is(err, ErrUnavailable) {
		t.Fatalf("invalid config must refuse, got %v", err)
	}
}

func TestInstallPreviewConfigDirectoryAccess(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "managed")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	var st unix.Stat_t
	if err := unix.Lstat(dir, &st); err != nil {
		t.Fatal(err)
	}
	owner := identity{UID: st.Uid, GID: st.Gid}
	primary := identity{UID: st.Uid + 1, GID: st.Gid}
	outsider := identity{UID: st.Uid + 1, GID: st.Gid + 1}
	member := outsider
	member.Groups = []uint32{st.Gid}

	// After rollback with retained accounts, registering a tool recreates the
	// directory using the caller's umask. Only install can change its mode.
	for _, tc := range []struct {
		name        string
		mode        os.FileMode
		id          identity
		unavailable bool
	}{
		{"private", 0o700, outsider, true},
		{"owner", 0o700, owner, false},
		{"owner lacks search", 0o600, owner, owner.UID != 0},
		{"owner cannot use group or other", 0o611, owner, owner.UID != 0},
		{"primary group", 0o710, primary, false},
		{"supplementary group", 0o750, member, false},
		{"group cannot use other", 0o701, primary, true},
		{"supplementary group cannot use other", 0o701, member, true},
		{"outside group", 0o710, outsider, true},
		{"umask 0027", 0o750, outsider, true},
		{"other can search", 0o701, outsider, false},
		{"root", 0o600, identity{UID: 0}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.Chmod(dir, tc.mode); err != nil { // #nosec G302 -- vary search permissions on the test directory.
				t.Fatal(err)
			}
			err := checkPlannedConfigDir(dir, tc.id)
			if tc.unavailable {
				if !errors.Is(err, ErrUnavailable) {
					t.Fatalf("expected deferred validation, got %v", err)
				}
			} else if err != nil {
				t.Fatalf("must try the validator: %v", err)
			}
		})
	}
}

func TestInstallPreviewConfigDirectoryNamedACL(t *testing.T) {
	dir := t.TempDir()
	var st unix.Stat_t
	if err := unix.Lstat(dir, &st); err != nil {
		t.Fatal(err)
	}
	outsider := identity{UID: st.Uid + 1, GID: st.Gid + 1}
	// Use the Linux POSIX ACL xattr format so the test needs no setfacl.
	const noID = ^uint32(0)
	acl := binary.LittleEndian.AppendUint32(nil, 2) // POSIX_ACL_XATTR_VERSION
	for _, entry := range []struct {
		tag, perm uint16
		id        uint32
	}{
		{0x01, 7, noID},         // owner
		{0x02, 5, outsider.UID}, // named user
		{0x04, 5, noID},         // owning group
		{0x10, 5, noID},         // mask
		{0x20, 0, noID},         // other
	} {
		acl = binary.LittleEndian.AppendUint16(acl, entry.tag)
		acl = binary.LittleEndian.AppendUint16(acl, entry.perm)
		acl = binary.LittleEndian.AppendUint32(acl, entry.id)
	}
	if err := unix.Setxattr(dir, "system.posix_acl_access", acl, 0); errors.Is(err, unix.ENOTSUP) {
		t.Skip("filesystem has no POSIX ACL support")
	} else if err != nil {
		t.Fatal(err)
	} else if err := checkPlannedConfigDir(dir, outsider); err != nil {
		t.Fatalf("named ACL grants search, must try the actual validator: %v", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil { // #nosec G302 -- keep the test directory searchable only by its owner.
		t.Fatal(err)
	}
	if err := checkPlannedConfigDir(dir, outsider); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("the ACL mask no longer permits search, got %v", err)
	}
}

func TestInstallPreviewCannotInspectConfigParent(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can search a private directory")
	}
	parent := filepath.Join(t.TempDir(), "private")
	if err := os.Mkdir(parent, 0o600); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(parent, "managed")
	if _, err := os.Lstat(dir); !errors.Is(err, os.ErrPermission) {
		t.Fatalf("expected an unsearchable parent: %v", err)
	}
	if err := executeValidator(t.Context(), CheckOptions{AllowMissing: true, PlannedConfigDir: dir}, nil, currentIdentity(t), nil); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("operator cannot inspect directory: %v", err)
	}
}

func TestExecuteValidatorRejectsUnsafeBinary(t *testing.T) {
	dir := t.TempDir()
	regular := filepath.Join(dir, "regular")
	if err := os.WriteFile(regular, []byte("not executable"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(regular, link); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{regular, link, dir, filepath.Join(dir, "missing")} {
		if executeValidator(t.Context(), CheckOptions{Binary: path, ConfigFile: filepath.Join(dir, "config.yaml")}, nil, currentIdentity(t), nil) == nil {
			t.Fatal("unsafe validator accepted")
		}
	}
}

func TestServiceValidatorStartupFailureIsActionableAndClosed(t *testing.T) {
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"missing", "not-directory", "permission", "exec-format"} {
		t.Run(kind, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "secret-sentinel")
			selectedBinary := binary
			switch kind {
			case "not-directory":
				if err := os.WriteFile(dir, nil, 0o600); err != nil {
					t.Fatal(err)
				}
			case "permission":
				if os.Geteuid() == 0 {
					t.Skip("root can traverse a directory without search permission")
				}
				if err := os.Mkdir(dir, 0o600); err != nil {
					t.Fatal(err)
				}
			case "exec-format":
				if err := os.Mkdir(dir, 0o750); err != nil {
					t.Fatal(err)
				}
				selectedBinary = filepath.Join(dir, "invalid-executable")
				if err := os.WriteFile(selectedBinary, []byte("secret-sentinel"), 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(selectedBinary, 0o700); err != nil { // #nosec G302 -- fixture needs owner execute permission to reach exec-format validation.
					t.Fatal(err)
				}
				// Invalid executable bytes in a traversable directory reach the
				// production cmd.Start failure without a directory-access error.
			}
			f := newFixture(t)
			opts := fixtureOptions()
			opts.Binary, opts.ConfigFile = selectedBinary, filepath.Join(dir, "candidate.yaml")
			f.files[opts.ConfigFile] = []byte("mode: balanced\n")
			id := currentIdentity(t)
			id.Home = "/"
			f.b.identity = func(string, string, []string) (identity, error) { return id, nil }
			f.b.execute = executeValidator
			err := check(t.Context(), opts, f.b)
			if err == nil || !errors.Is(err, errValidatorStart) || errors.Is(err, ErrUnavailable) {
				t.Fatalf("validator startup failure did not refuse without deferral: %v", err)
			}
			if !strings.Contains(err.Error(), "service identity") || !strings.Contains(err.Error(), "configuration directory") {
				t.Fatalf("validator startup failure lost actionable guidance: %v", err)
			}
			if kind == "exec-format" && !strings.Contains(err.Error(), "execution support") {
				t.Fatal("non-directory startup failure lacks execution-support guidance")
			}
			if strings.Contains(err.Error(), "secret-sentinel") || strings.Contains(err.Error(), selectedBinary) {
				t.Fatal("validator startup failure exposed an input path")
			}
		})
	}
}

func TestServiceHelperBudgetExpiryCannotDefer(t *testing.T) {
	for _, phase := range []string{"identity", "property", "catalog"} {
		t.Run(phase, func(t *testing.T) {
			f := newFixture(t)
			command := f.b.command
			f.b.command = func(ctx context.Context, binary string, args ...string) ([]byte, int, error) {
				if phase == "identity" && binary == "/usr/bin/systemctl" || phase == "property" && slices.Contains(args, "get-property") || phase == "catalog" && slices.Contains(args, "introspect") {
					expired, cancel := context.WithDeadline(ctx, time.Now())
					defer cancel()
					return runTestObservation(expired, maxObservationBytes, "observe-success")
				}
				return command(ctx, binary, args...)
			}
			err := check(t.Context(), fixtureOptions(), f.b)
			if err == nil || errors.Is(err, ErrUnavailable) {
				t.Fatalf("helper budget expiry could be deferred: %v", err)
			}
		})
	}
}

func TestReadStableFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "input")
	if err := os.WriteFile(path, []byte("A=value\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	first, err := readStableFile(path)
	if err != nil || string(first.Data) != "A=value\n" || first.Stamp == "" {
		t.Fatal("regular file not observed")
	}
	second, err := readStableFile(path)
	if err != nil || first.Stamp != second.Stamp {
		t.Fatal("stable stamp changed")
	}
	if err := os.WriteFile(path, []byte("A=other\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	third, err := readStableFile(path)
	if err != nil || third.Stamp == first.Stamp {
		t.Fatal("changed bytes not detected")
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	fifo := filepath.Join(dir, "fifo")
	if err := unix.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{link, fifo, dir} {
		if _, err := readStableFile(name); err == nil {
			t.Fatal("nonregular input accepted")
		}
	}
	if _, err := readStableFile(filepath.Join(dir, "missing")); !errors.Is(err, errMissingFile) {
		t.Fatal("missing input not distinguished")
	}
	if err := os.WriteFile(path, make([]byte, maxObservationBytes+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readStableFile(path); err == nil {
		t.Fatal("oversize input accepted")
	}
}

// config.Load follows a symlinked path and has no size cap, and shipped presets
// sit within 4 KiB of the 64 KiB observation bound, so the candidate reader must
// accept both while still refusing non-regular files.
func TestReadStableCandidateMatchesLoaderInputs(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "pipelock.yaml")
	body := make([]byte, 2*maxObservationBytes)
	for i := range body {
		body[i] = '#'
	}
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.yaml")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{path, link} {
		image, err := readStableCandidate(name)
		if err != nil || len(image.Data) != len(body) {
			t.Fatalf("candidate %s not read: %v", filepath.Base(name), err)
		}
	}
	if _, err := readStableFile(path); err == nil {
		t.Fatal("environment-file reader lost its bound")
	}
	fifo := filepath.Join(dir, "fifo")
	if err := unix.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{fifo, dir, filepath.Join(dir, "missing")} {
		if _, err := readStableCandidate(name); err == nil {
			t.Fatal("nonregular candidate accepted")
		}
	}
}

func TestStaticIdentity(t *testing.T) {
	u, err := user.LookupId(strconv.Itoa(os.Geteuid()))
	if err != nil {
		t.Fatal(err)
	}
	id, err := staticIdentity(u.Uid, u.Gid, []string{u.Gid})
	if err != nil {
		t.Fatal(err)
	}
	if strconv.FormatUint(uint64(id.UID), 10) != u.Uid || !slices.Contains(id.Groups, id.GID) || !filepath.IsAbs(id.Home) {
		t.Fatal("static identity mismatch")
	}
	if _, err := staticIdentity(u.Uid, strconv.FormatUint(uint64(id.GID)+1, 10), nil); err == nil {
		t.Fatal("replacement primary group accepted")
	}
	if _, err := staticIdentity("pipelock-test-account-that-does-not-exist", "", nil); err == nil {
		t.Fatal("missing user accepted")
	}
	if _, err := staticIdentity(u.Uid, "", []string{"pipelock-test-group-that-does-not-exist"}); err == nil {
		t.Fatal("missing group accepted")
	}
	if _, err := validatorCredential(currentIdentity(t)); err != nil {
		t.Fatal(err)
	}
	if os.Geteuid() != 0 {
		bad := currentIdentity(t)
		bad.UID++
		if _, err := validatorCredential(bad); err == nil {
			t.Fatal("identity mismatch accepted")
		}
		bad = currentIdentity(t)
		bad.Groups = append(bad.Groups, 4294967294)
		if _, err := validatorCredential(bad); err == nil {
			t.Fatal("group mismatch accepted")
		}
	}
}

func TestBoundedOutputAndHelperPolicy(t *testing.T) {
	var out boundedOutput
	if n, err := out.Write(make([]byte, maxObservationBytes+1)); err != nil || n != maxObservationBytes+1 || !out.overflow || out.Len() != maxObservationBytes {
		t.Fatal("output not bounded")
	}
	if _, _, err := systemCommand(t.Context(), "/untrusted/helper"); err == nil {
		t.Fatal("arbitrary helper accepted")
	}
	for _, env := range cleanHelperEnvironment() {
		if strings.HasPrefix(env, "DBUS_SYSTEM_BUS_ADDRESS=") || strings.HasPrefix(env, "SYSTEMD_HOST=") {
			t.Fatal("remote-manager environment included")
		}
	}
}

func runTestObservation(ctx context.Context, limit int, args ...string) ([]byte, int, error) {
	bounded, cancel := context.WithTimeout(ctx, commandBudget)
	defer cancel()
	cmd := exec.CommandContext(bounded, "/proc/self/exe")
	cmd.Args = append(cmd.Args, args...)
	return runObservationWithin(bounded, limit, cmd)
}

func TestObservationExecutionPolicy(t *testing.T) {
	body, code, err := runTestObservation(t.Context(), maxObservationBytes, "observe-success")
	if err != nil || code != 0 || string(body) != "observed" {
		t.Fatal("successful observation not retained")
	}
	body, code, err = runTestObservation(t.Context(), maxObservationBytes, "observe-failure")
	if err != nil || code != 7 || len(body) != 0 {
		t.Fatal("helper failure output escaped")
	}
	if _, _, err := runTestObservation(t.Context(), maxObservationBytes, "observe-overflow"); err == nil {
		t.Fatal("oversized observation accepted")
	}
	if _, _, err := runObservationWithin(t.Context(), maxObservationBytes, exec.CommandContext(t.Context(), "/proc/self/exe/missing")); err == nil || strings.Contains(err.Error(), "secret-sentinel") {
		t.Fatal("missing observation helper accepted")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, _, err := systemCommand(ctx, "/usr/bin/systemctl"); err == nil {
		t.Fatal("cancelled observation accepted")
	}
	// Exercise the public wiring without reading the actual manager.
	if Check(t.Context(), CheckOptions{Service: "unrelated"}) == nil {
		t.Fatal("public checker accepted unrelated unit")
	}
}

func TestObservationMidRunCancellation(t *testing.T) {
	readyRead, readyWrite, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = readyRead.Close() }()
	defer func() { _ = readyWrite.Close() }()
	inputRead, inputWrite, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = inputRead.Close() }()
	defer func() { _ = inputWrite.Close() }()
	ctx, cancel := context.WithTimeout(t.Context(), commandBudget)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/proc/self/exe")
	cmd.Args = append(cmd.Args, "observe-wait")
	cmd.ExtraFiles = []*os.File{readyWrite}
	cmd.Stdin = inputRead
	type result struct {
		body []byte
		code int
		err  error
	}
	done := make(chan result, 1)
	go func() {
		body, code, runErr := runObservationWithin(ctx, maxObservationBytes, cmd)
		_ = readyWrite.Close()
		done <- result{body, code, runErr}
	}()
	if err := readyRead.SetReadDeadline(time.Now().Add(commandBudget)); err != nil {
		t.Fatal(err)
	}
	var ready [5]byte
	if _, err := io.ReadFull(readyRead, ready[:]); err != nil || string(ready[:]) != "ready" {
		t.Fatalf("helper did not reach its blocking read: %q, %v", ready, err)
	}
	cancel()
	got := <-done
	if got.err == nil || got.err.Error() != "service observation exceeded its resource policy" || got.code != -1 || len(got.body) != 0 {
		t.Fatalf("cancelled running helper returned (%q, %d, %v)", got.body, got.code, got.err)
	}
}

func TestCatalogOutputLimitAndRealOverflow(t *testing.T) {
	// The same helper output crosses the property limit but fits a D-Bus message.
	body, code, err := runTestObservation(t.Context(), maxCatalogBytes, "observe-overflow")
	if err != nil || code != 0 || len(body) != maxObservationBytes+1 {
		t.Fatalf("catalog-sized helper output refused: %v", err)
	}
	// A smaller injected cap exercises genuine subprocess overflow without
	// allocating a 128 MiB fixture just to cross the production bound.
	if _, _, err := runTestObservation(t.Context(), 4, "observe-success"); err == nil {
		t.Fatal("subprocess overflow accepted")
	}
}

func TestStableFileAccessFailureClassification(t *testing.T) {
	parent := filepath.Join(t.TempDir(), "regular")
	if err := os.WriteFile(parent, []byte("not a directory"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readStableFile(filepath.Join(parent, "child")); !errors.Is(err, errUnreadableFile) {
		t.Fatal("OS open failure lost optional-file classification")
	}
}

func TestExecuteValidatorTokenFile(t *testing.T) {
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "admin-token")
	opts := CheckOptions{Binary: binary, ConfigFile: filepath.Join(dir, "config.yaml")}
	candidate := []byte("kill_switch:\n  api_token_file: admin-token\n")
	env := []string{config.EnvKillSwitchAPIToken + "=operator-token"}
	if err := executeValidator(t.Context(), opts, env, currentIdentity(t), candidate); err == nil {
		t.Fatal("service validator accepted a missing file despite env override")
	}
	if err := os.WriteFile(path, []byte("file-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := executeValidator(t.Context(), opts, env, currentIdentity(t), candidate); err != nil {
		t.Fatal(err)
	}
}
