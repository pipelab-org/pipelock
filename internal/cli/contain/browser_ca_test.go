// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package contain

import (
	"context"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

type fakeNSS struct {
	db        string
	entries   map[string]fakeNSSEntry
	ignoreAdd bool
}

type fakeNSSEntry struct {
	trust string
	pem   string
}

func newBrowserCAEnv(t *testing.T) (*installEnv, *fakeNSS) {
	t.Helper()
	env, _, _ := newFakeEnv(t)
	env.agentHome = filepath.Join(t.TempDir(), "agent")
	// Point the agent user's home at this test's temporary directory. The shared
	// fake returns the literal /home/pipelock-agent, which exists on a developer
	// box that already runs containment and does not exist in CI, so a probe
	// resolving the home through lookupUser read real host state and passed
	// locally while failing on a clean machine.
	baseLookup := env.lookupUser
	env.lookupUser = func(name string) (*user.User, error) {
		u, err := baseLookup(name)
		if err != nil {
			return nil, err
		}
		if name == env.agentUserName {
			clone := *u
			clone.HomeDir = env.agentHome
			return &clone, nil
		}
		return u, nil
	}
	env.caExportPath = filepath.Join(t.TempDir(), "ca.pem")
	env.lookPath = func(name string) (string, error) {
		if name != browserCACertutilName {
			t.Fatalf("lookPath name = %q", name)
		}
		return "/usr/bin/certutil", nil
	}
	if err := os.WriteFile(env.caExportPath, []byte(testPEMCA(t)), 0o600); err != nil {
		t.Fatal(err)
	}
	nss := &fakeNSS{
		db:      filepath.Join(env.agentHome, nssDBRelLegacy()),
		entries: make(map[string]fakeNSSEntry),
	}
	env.runCmd = nss.run
	// Unprivileged stand-in for the descriptor-based owner. It keeps the part
	// this suite can actually assert -- the symlink refusal and the mode change
	// -- and drops only the chown, which needs root. The real
	// applyAgentOwnershipNoFollow is exercised against a symlinked leaf, a
	// directory leaf and a regular leaf in browser_ca_nofollow_unix_test.go.
	// This comment previously cited a test that did not exist, so the attack
	// path read as covered while nothing asserted it.
	env.ownLeafNoFollow = func(path string, mode os.FileMode, _, _ int) error {
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("open %s without following symlinks: is a symlink", path)
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("%s is not a regular file; refusing to change its ownership", path)
		}
		return os.Chmod(path, mode)
	}
	return env, nss
}

func (f *fakeNSS) run(_ context.Context, name string, args ...string) (string, int, error) {
	if name != browserCACertutilName {
		return "", 0, nil
	}
	joined := strings.Join(args, " ")
	switch {
	case strings.Contains(joined, " -N "):
		if err := os.MkdirAll(f.db, 0o700); err != nil {
			return "", 1, err
		}
		for _, file := range nssDatabaseFiles {
			if err := os.WriteFile(filepath.Join(f.db, file), []byte("db"), 0o600); err != nil {
				return "", 1, err
			}
		}
		return "", 0, nil
	case strings.Contains(joined, " -A "):
		if f.ignoreAdd {
			return "", 0, nil
		}
		nick := argAfter(args, "-n")
		cert, err := os.ReadFile(filepath.Clean(argAfter(args, "-i")))
		if err != nil {
			return "", 1, err
		}
		f.entries[nick] = fakeNSSEntry{trust: argAfter(args, "-t"), pem: string(cert)}
		return "", 0, nil
	case strings.Contains(joined, " -D "):
		delete(f.entries, argAfter(args, "-n"))
		return "", 0, nil
	case strings.Contains(joined, " -L ") && strings.Contains(joined, " -n "):
		entry, ok := f.entries[argAfter(args, "-n")]
		if !ok {
			return "not found", 255, nil
		}
		return entry.pem, 0, nil
	case strings.HasSuffix(joined, " -L"):
		var b strings.Builder
		b.WriteString("Certificate Nickname                                         Trust Attributes\n")
		b.WriteString("                                                             SSL,S/MIME,JAR/XPI\n\n")
		for nickname, entry := range f.entries {
			b.WriteString(nickname + " " + entry.trust + "\n")
		}
		return b.String(), 0, nil
	default:
		return "unexpected certutil invocation: " + joined, 2, nil
	}
}

func argAfter(args []string, flag string) string {
	for i := range args {
		if args[i] == flag && i+1 < len(args) {
			return args[i+1]
		}
	}
	return ""
}

func distinctTestCA(t *testing.T) string {
	t.Helper()
	block, _ := pem.Decode([]byte(testPEMCA(t)))
	if block == nil {
		t.Fatal("test CA did not decode")
	}
	block.Bytes[len(block.Bytes)-1] ^= 1
	return string(pem.EncodeToMemory(block))
}

func TestEstablishAgentBrowserCATrust(t *testing.T) {
	t.Run("missing certutil names package and fails closed", func(t *testing.T) {
		env, _ := newBrowserCAEnv(t)
		env.platformFamily = platformFamilyDebian
		env.lookPath = func(string) (string, error) { return "", exec.ErrNotFound }
		changed, err := establishAgentBrowserCATrust(context.Background(), env)
		if changed || err == nil || !strings.Contains(err.Error(), "install libnss3-tools") {
			t.Fatalf("changed=%v err=%v, want missing libnss3-tools refusal", changed, err)
		}
	})

	t.Run("fresh install and rerun preserve exact trusted CA", func(t *testing.T) {
		env, nss := newBrowserCAEnv(t)
		changed, err := establishAgentBrowserCATrust(context.Background(), env)
		if err != nil || !changed {
			t.Fatalf("first install changed=%v err=%v", changed, err)
		}
		entry, ok := nss.entries[browserCANSSNickname]
		gotFingerprint, gotErr := firstCertFingerprint([]byte(entry.pem))
		wantPEM, readErr := os.ReadFile(env.caExportPath)
		wantFingerprint, wantErr := firstCertFingerprint(wantPEM)
		if !ok || entry.trust != browserCATrustArgs || gotErr != nil || readErr != nil || wantErr != nil || gotFingerprint != wantFingerprint {
			t.Fatalf("managed entry = %#v, present=%v", entry, ok)
		}
		changed, err = establishAgentBrowserCATrust(context.Background(), env)
		if err != nil || changed {
			t.Fatalf("rerun changed=%v err=%v", changed, err)
		}
	})

	t.Run("conflicting managed nickname is not overwritten", func(t *testing.T) {
		env, nss := newBrowserCAEnv(t)
		if err := os.MkdirAll(nss.db, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(nss.db, nssDatabaseFile), []byte("db"), 0o600); err != nil {
			t.Fatal(err)
		}
		other := distinctTestCA(t)
		nss.entries[browserCANSSNickname] = fakeNSSEntry{trust: browserCATrustArgs, pem: other}
		changed, err := establishAgentBrowserCATrust(context.Background(), env)
		if changed || err == nil || !strings.Contains(err.Error(), "refusing to overwrite operator-managed trust") {
			t.Fatalf("changed=%v err=%v, want nickname conflict", changed, err)
		}
		if got := nss.entries[browserCANSSNickname].pem; got != other {
			t.Fatal("conflicting operator certificate was overwritten")
		}
	})

	t.Run("existing CA without server trust is not rewritten", func(t *testing.T) {
		env, nss := newBrowserCAEnv(t)
		if err := os.MkdirAll(nss.db, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(nss.db, nssDatabaseFile), []byte("db"), 0o600); err != nil {
			t.Fatal(err)
		}
		ca, err := os.ReadFile(env.caExportPath)
		if err != nil {
			t.Fatal(err)
		}
		nss.entries[browserCANSSNickname] = fakeNSSEntry{trust: ",,", pem: string(ca)}
		changed, err := establishAgentBrowserCATrust(context.Background(), env)
		if changed || err == nil || !strings.Contains(err.Error(), "not C") || !strings.Contains(err.Error(), "operator-managed") {
			t.Fatalf("changed=%v err=%v, want trust refusal", changed, err)
		}
		if nss.entries[browserCANSSNickname].trust != ",," {
			t.Fatal("negative-test trust mutation did not take effect")
		}
	})

	t.Run("operator installed exact trust remains operator managed", func(t *testing.T) {
		env, nss := newBrowserCAEnv(t)
		if err := os.MkdirAll(nss.db, 0o700); err != nil {
			t.Fatal(err)
		}
		for _, name := range nssDatabaseFiles {
			if err := os.WriteFile(filepath.Join(nss.db, name), []byte("db"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		ca, err := os.ReadFile(env.caExportPath)
		if err != nil {
			t.Fatal(err)
		}
		nss.entries[browserCANSSNickname] = fakeNSSEntry{trust: browserCATrustArgs, pem: string(ca)}
		changed, err := establishAgentBrowserCATrust(context.Background(), env)
		if err != nil || changed {
			t.Fatalf("changed=%v err=%v, want unchanged operator trust", changed, err)
		}
		if err := removeManagedBrowserCA(context.Background(), env); err != nil {
			t.Fatal(err)
		}
		if _, ok := nss.entries[browserCANSSNickname]; !ok {
			t.Fatal("operator-managed trust was removed")
		}
	})

	t.Run("added but not listed fails closed", func(t *testing.T) {
		env, nss := newBrowserCAEnv(t)
		nss.ignoreAdd = true
		changed, err := establishAgentBrowserCATrust(context.Background(), env)
		if !changed || err == nil || !strings.Contains(err.Error(), "did not list") || !strings.Contains(err.Error(), "certutil -L") {
			t.Fatalf("changed=%v err=%v, want post-add listing failure", changed, err)
		}
		if _, ok := nss.entries[browserCANSSNickname]; ok {
			t.Fatal("negative-test add suppression did not take effect")
		}
		if err := removeManagedBrowserCA(context.Background(), env); err != nil {
			t.Fatalf("rollback failed: %v", err)
		}
	})

	t.Run("a marker that does not describe this database blocks rerun", func(t *testing.T) {
		env, _ := newBrowserCAEnv(t)
		if _, err := establishAgentBrowserCATrust(context.Background(), env); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(browserCAMarkerPath(env), []byte("invalid\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		changed, err := establishAgentBrowserCATrust(context.Background(), env)
		if changed || err == nil || !strings.Contains(err.Error(), "ownership marker does not describe") {
			t.Fatalf("changed=%v err=%v, want a refusal naming the mismatched marker", changed, err)
		}
		marker, readErr := os.ReadFile(browserCAMarkerPath(env))
		if readErr != nil || string(marker) != "invalid\n" {
			t.Fatalf("negative-test marker mutation missing: %q %v", marker, readErr)
		}
	})
}

func TestProbeBrowserCATrustState(t *testing.T) {
	env, nss := newBrowserCAEnv(t)
	if _, err := establishAgentBrowserCATrust(context.Background(), env); err != nil {
		t.Fatal(err)
	}
	probe := &probeEnv{
		agentHome:      env.agentHome,
		caExportPath:   env.caExportPath,
		platformFamily: env.platformFamily,
		lookPath:       env.lookPath,
		stat:           os.Stat,
		readFile:       env.readFile,
		runCmd:         nss.run,
	}
	status, detail := probeBrowserCATrustState(context.Background(), probe)
	if status != statusPass || !strings.Contains(detail, "SSL CA trust C") || !strings.Contains(detail, "certutil -L") {
		t.Fatalf("status=%q detail=%q", status, detail)
	}

	entry := nss.entries[browserCANSSNickname]
	entry.trust = ",,"
	nss.entries[browserCANSSNickname] = entry
	status, detail = probeBrowserCATrustState(context.Background(), probe)
	if status != statusFail || !strings.Contains(detail, "not C") || !strings.Contains(detail, "certutil -L") {
		t.Fatalf("status=%q detail=%q, want browser-consulted trust refusal", status, detail)
	}
	if nss.entries[browserCANSSNickname].trust != ",," {
		t.Fatal("negative-test trust mutation did not take effect")
	}

	entry.trust = browserCATrustArgs
	entry.pem = distinctTestCA(t)
	nss.entries[browserCANSSNickname] = entry
	status, detail = probeBrowserCATrustState(context.Background(), probe)
	if status != statusFail || !strings.Contains(detail, "not listed") || !strings.Contains(detail, "certutil -L") {
		t.Fatalf("status=%q detail=%q, want certificate mismatch refusal", status, detail)
	}
	if nss.entries[browserCANSSNickname].pem != entry.pem {
		t.Fatal("negative-test certificate mutation did not take effect")
	}
}

func TestBrowserCAFilesystemFailures(t *testing.T) {
	env, nss := newBrowserCAEnv(t)
	if _, err := establishAgentBrowserCATrust(context.Background(), env); err != nil {
		t.Fatal(err)
	}
	if owned, err := markerOwnedBy(env, nss.db, testBrowserCAFingerprint(t, env)); err != nil || !owned {
		t.Fatalf("positive marker control owned=%v err=%v", owned, err)
	}

	originalRead := env.readFile
	env.readFile = func(path string) ([]byte, error) {
		if path == browserCAMarkerPath(env) {
			return nil, errors.New("read denied")
		}
		return originalRead(path)
	}
	if owned, err := markerOwnedBy(env, nss.db, testBrowserCAFingerprint(t, env)); owned || err == nil || !strings.Contains(err.Error(), "read browser CA ownership marker") {
		t.Fatalf("owned=%v err=%v, want marker read failure", owned, err)
	}
	env.readFile = originalRead

	originalWrite := env.writeFile
	env.writeFile = func(path string, contents []byte, mode os.FileMode) error {
		if path == browserCAMarkerPath(env) {
			return errors.New("write denied")
		}
		return originalWrite(path, contents, mode)
	}
	if err := writeBrowserCAMarker(env, nss.db, testBrowserCAFingerprint(t, env)); err == nil || !strings.Contains(err.Error(), "write browser CA ownership marker") {
		t.Fatalf("marker write error = %v", err)
	}
	env.writeFile = originalWrite

	originalRemove := env.removeFile
	env.removeFile = func(path string) error {
		if path == browserCAMarkerPath(env) {
			return errors.New("remove denied")
		}
		return originalRemove(path)
	}
	if err := removeBrowserCAMarker(env); err == nil || !strings.Contains(err.Error(), "remove browser CA ownership marker") {
		t.Fatalf("marker remove error = %v", err)
	}
}

func TestEstablishAgentBrowserCATrustFailurePaths(t *testing.T) {
	t.Run("invalid CA", func(t *testing.T) {
		env, _ := newBrowserCAEnv(t)
		if err := os.WriteFile(env.caExportPath, []byte("invalid"), 0o600); err != nil {
			t.Fatal(err)
		}
		changed, err := establishAgentBrowserCATrust(context.Background(), env)
		if changed || err == nil || !strings.Contains(err.Error(), "parse Pipelock CA") {
			t.Fatalf("changed=%v err=%v, want CA parse refusal", changed, err)
		}
		data, readErr := os.ReadFile(env.caExportPath)
		if readErr != nil || string(data) != "invalid" {
			t.Fatalf("negative-test CA mutation missing: %q %v", data, readErr)
		}
	})

	t.Run("agent lookup failure", func(t *testing.T) {
		env, _ := newBrowserCAEnv(t)
		env.lookupUser = func(name string) (*user.User, error) {
			if name != env.agentUserName {
				t.Fatalf("lookup name = %q", name)
			}
			return nil, errors.New("unknown user")
		}
		changed, err := establishAgentBrowserCATrust(context.Background(), env)
		if changed || err == nil || !strings.Contains(err.Error(), "lookup "+env.agentUserName) {
			t.Fatalf("changed=%v err=%v, want agent lookup refusal", changed, err)
		}
	})

	t.Run("database initialization failure", func(t *testing.T) {
		env, nss := newBrowserCAEnv(t)
		env.runCmd = func(ctx context.Context, name string, args ...string) (string, int, error) {
			if strings.Contains(strings.Join(args, " "), " -N ") {
				return "init denied", 4, nil
			}
			return nss.run(ctx, name, args...)
		}
		changed, err := establishAgentBrowserCATrust(context.Background(), env)
		if !changed || err == nil || !strings.Contains(err.Error(), "initialize NSS database") || !strings.Contains(err.Error(), "init denied") {
			t.Fatalf("changed=%v err=%v, want init refusal", changed, err)
		}
		if nssDatabaseExists(os.Stat, nss.db) {
			t.Fatal("negative-test init failure did not take effect")
		}
	})

	t.Run("certificate add failure", func(t *testing.T) {
		env, nss := newBrowserCAEnv(t)
		env.runCmd = func(ctx context.Context, name string, args ...string) (string, int, error) {
			if strings.Contains(strings.Join(args, " "), " -A ") {
				return "add denied", 5, nil
			}
			return nss.run(ctx, name, args...)
		}
		changed, err := establishAgentBrowserCATrust(context.Background(), env)
		if !changed || err == nil || !strings.Contains(err.Error(), "add Pipelock CA") || !strings.Contains(err.Error(), "add denied") {
			t.Fatalf("changed=%v err=%v, want add refusal", changed, err)
		}
		if _, ok := nss.entries[browserCANSSNickname]; ok {
			t.Fatal("negative-test add failure did not take effect")
		}
	})

	t.Run("new database ownership failure", func(t *testing.T) {
		env, _ := newBrowserCAEnv(t)
		// Ownership now runs through the descriptor-based seam, so failing the
		// old path-based chmod would no longer reach the code under test.
		originalOwn := env.ownLeafNoFollow
		env.ownLeafNoFollow = func(path string, mode os.FileMode, uid, gid int) error {
			if filepath.Base(path) == nssDatabaseFile {
				return fmt.Errorf("chmod %s: denied", path)
			}
			return originalOwn(path, mode, uid, gid)
		}
		changed, err := establishAgentBrowserCATrust(context.Background(), env)
		if !changed || err == nil || !strings.Contains(err.Error(), "chmod") || !strings.Contains(err.Error(), nssDatabaseFile) {
			t.Fatalf("changed=%v err=%v, want NSS ownership refusal", changed, err)
		}
	})
}

func TestProbeBrowserCATrustAdditionalRefusals(t *testing.T) {
	env, nss := newBrowserCAEnv(t)
	if _, err := establishAgentBrowserCATrust(context.Background(), env); err != nil {
		t.Fatal(err)
	}
	probe := &probeEnv{
		agentUserName:  env.agentUserName,
		caExportPath:   env.caExportPath,
		platformFamily: env.platformFamily,
		lookPath:       env.lookPath,
		lookupUser:     env.lookupUser,
		stat:           os.Stat,
		readFile:       env.readFile,
		runCmd:         nss.run,
	}
	status, detail := probeBrowserCATrustState(context.Background(), probe)
	if status != statusPass || !strings.Contains(detail, "SSL CA trust C") {
		t.Fatalf("lookup-home positive control status=%q detail=%q", status, detail)
	}

	probe.lookupUser = func(string) (*user.User, error) { return nil, errors.New("unknown user") }
	status, detail = probeBrowserCATrustState(context.Background(), probe)
	if status != statusFail || !strings.Contains(detail, "lookup "+env.agentUserName) {
		t.Fatalf("lookup refusal status=%q detail=%q", status, detail)
	}

	probe.agentHome = env.agentHome
	probe.lookupUser = env.lookupUser
	probe.readFile = func(path string) ([]byte, error) {
		if path == env.caExportPath {
			return []byte("invalid"), nil
		}
		return env.readFile(path)
	}
	status, detail = probeBrowserCATrustState(context.Background(), probe)
	if status != statusFail || !strings.Contains(detail, "parse Pipelock CA") {
		t.Fatalf("CA refusal status=%q detail=%q", status, detail)
	}
	if data, err := probe.readFile(env.caExportPath); err != nil || string(data) != "invalid" {
		t.Fatalf("negative-test CA mutation missing: %q %v", data, err)
	}

	probe.readFile = env.readFile
	probe.runCmd = func(context.Context, string, ...string) (string, int, error) {
		return "list denied", 6, nil
	}
	status, detail = probeBrowserCATrustState(context.Background(), probe)
	if status != statusFail || !strings.Contains(detail, "exited 6") || !strings.Contains(detail, "list denied") {
		t.Fatalf("list refusal status=%q detail=%q", status, detail)
	}

	probe.runCmd = nss.run
	probe.readFile = func(path string) ([]byte, error) {
		if path == env.caExportPath {
			return nil, errors.New("read denied")
		}
		return env.readFile(path)
	}
	status, detail = probeBrowserCATrustState(context.Background(), probe)
	if status != statusFail || !strings.Contains(detail, "read Pipelock CA") || !strings.Contains(detail, "read denied") {
		t.Fatalf("CA read refusal status=%q detail=%q", status, detail)
	}

	probe.browserCATrust = func(context.Context, *probeEnv) (string, string) {
		return statusPass, "injected browser trust"
	}
	status, detail = probeBrowserCATrustState(context.Background(), probe)
	if status != statusPass || detail != "injected browser trust" {
		t.Fatalf("injected probe status=%q detail=%q", status, detail)
	}
}

func TestInspectBrowserCAFailurePaths(t *testing.T) {
	env, nss := newBrowserCAEnv(t)
	if _, err := establishAgentBrowserCATrust(context.Background(), env); err != nil {
		t.Fatal(err)
	}
	ca, err := os.ReadFile(env.caExportPath)
	if err != nil {
		t.Fatal(err)
	}
	fingerprint, err := firstCertFingerprint(ca)
	if err != nil {
		t.Fatal(err)
	}
	if state, err := inspectBrowserCA(context.Background(), nss.run, env.platformFamily, nss.db, fingerprint); err != nil || !state.exact {
		t.Fatalf("positive inspect control state=%+v err=%v", state, err)
	}

	dumpFailure := func(ctx context.Context, name string, args ...string) (string, int, error) {
		if argAfter(args, "-n") != "" {
			return "dump denied", 7, nil
		}
		return nss.run(ctx, name, args...)
	}
	if _, err := inspectBrowserCA(context.Background(), dumpFailure, env.platformFamily, nss.db, fingerprint); err == nil || !strings.Contains(err.Error(), "dump denied") {
		t.Fatalf("dump error = %v", err)
	}

	invalidDump := func(ctx context.Context, name string, args ...string) (string, int, error) {
		if argAfter(args, "-n") != "" {
			return "invalid", 0, nil
		}
		return nss.run(ctx, name, args...)
	}
	if _, err := inspectBrowserCA(context.Background(), invalidDump, env.platformFamily, nss.db, fingerprint); err == nil || !strings.Contains(err.Error(), "parse NSS certificate") {
		t.Fatalf("invalid dump error = %v", err)
	}
}

func TestOwnNSSFilesFailurePaths(t *testing.T) {
	env, nss := newBrowserCAEnv(t)
	if _, err := establishAgentBrowserCATrust(context.Background(), env); err != nil {
		t.Fatal(err)
	}
	if err := ownNSSFiles(env, nss.db, 123, 456); err != nil {
		t.Fatalf("positive ownership control: %v", err)
	}

	missing := filepath.Join(nss.db, nssPKCS11File)
	if err := os.Remove(missing); err != nil {
		t.Fatal(err)
	}
	if err := ownNSSFiles(env, nss.db, 123, 456); err == nil || !strings.Contains(err.Error(), nssPKCS11File) {
		t.Fatalf("missing NSS file error = %v", err)
	}
	if _, err := os.Stat(missing); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("negative-test file removal missing: %v", err)
	}

	if err := os.WriteFile(missing, []byte("db"), 0o600); err != nil {
		t.Fatal(err)
	}
	originalOwn := env.ownLeafNoFollow
	env.ownLeafNoFollow = func(path string, mode os.FileMode, uid, gid int) error {
		if filepath.Base(path) == nssDatabaseFile {
			return errors.New("chown denied")
		}
		return originalOwn(path, mode, uid, gid)
	}
	if err := ownNSSFiles(env, nss.db, 123, 456); err == nil || !strings.Contains(err.Error(), "chown denied") {
		t.Fatalf("chown error = %v", err)
	}
}

func TestEstablishBrowserCATrustRemainingFailures(t *testing.T) {
	t.Run("CA read", func(t *testing.T) {
		env, _ := newBrowserCAEnv(t)
		env.caExportPath = filepath.Join(t.TempDir(), "missing.pem")
		changed, err := establishAgentBrowserCATrust(context.Background(), env)
		if changed || err == nil || !strings.Contains(err.Error(), "read Pipelock CA") {
			t.Fatalf("changed=%v err=%v", changed, err)
		}
		if _, statErr := os.Stat(env.caExportPath); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("negative-test missing CA did not take effect: %v", statErr)
		}
	})

	t.Run("unsafe database path", func(t *testing.T) {
		env, _ := newBrowserCAEnv(t)
		env.agentHome = "relative"
		changed, err := establishAgentBrowserCATrust(context.Background(), env)
		if changed || err == nil || !strings.Contains(err.Error(), "must be absolute") {
			t.Fatalf("changed=%v err=%v", changed, err)
		}
		if filepath.IsAbs(env.agentHome) {
			t.Fatal("negative-test relative home mutation did not take effect")
		}
	})

	t.Run("existing database list failure", func(t *testing.T) {
		env, nss := newBrowserCAEnv(t)
		if err := os.MkdirAll(nss.db, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(nss.db, nssDatabaseFile), []byte("db"), 0o600); err != nil {
			t.Fatal(err)
		}
		env.runCmd = func(context.Context, string, ...string) (string, int, error) {
			return "list denied", 8, nil
		}
		changed, err := establishAgentBrowserCATrust(context.Background(), env)
		if changed || err == nil || !strings.Contains(err.Error(), "list denied") {
			t.Fatalf("changed=%v err=%v", changed, err)
		}
	})

	t.Run("marker write failure", func(t *testing.T) {
		env, _ := newBrowserCAEnv(t)
		originalWrite := env.writeFile
		env.writeFile = func(path string, contents []byte, mode os.FileMode) error {
			if path == browserCAMarkerPath(env) {
				return errors.New("marker denied")
			}
			return originalWrite(path, contents, mode)
		}
		changed, err := establishAgentBrowserCATrust(context.Background(), env)
		if !changed || err == nil || !strings.Contains(err.Error(), "marker denied") {
			t.Fatalf("changed=%v err=%v", changed, err)
		}
	})

	t.Run("post-add inspection failure", func(t *testing.T) {
		env, nss := newBrowserCAEnv(t)
		listCalls := 0
		env.runCmd = func(ctx context.Context, name string, args ...string) (string, int, error) {
			if argAfter(args, "-n") == "" && strings.HasSuffix(strings.Join(args, " "), " -L") {
				listCalls++
				if listCalls == 1 {
					return "post-add list denied", 9, nil
				}
			}
			return nss.run(ctx, name, args...)
		}
		changed, err := establishAgentBrowserCATrust(context.Background(), env)
		if !changed || err == nil || !strings.Contains(err.Error(), "post-add list denied") {
			t.Fatalf("changed=%v err=%v listCalls=%d", changed, err, listCalls)
		}
	})
}

func TestRemoveManagedBrowserCAFailurePaths(t *testing.T) {
	t.Run("missing database", func(t *testing.T) {
		env, _ := newBrowserCAEnv(t)
		if err := removeManagedBrowserCA(context.Background(), env); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("unreadable database preserves the rollback record", func(t *testing.T) {
		env, nss := newBrowserCAEnv(t)
		if _, err := establishAgentBrowserCATrust(t.Context(), env); err != nil {
			t.Fatal(err)
		}
		baseStat := env.stat
		denyStat := func(path string) (os.FileInfo, error) {
			if path == filepath.Join(nss.db, nssDatabaseFile) {
				return nil, os.ErrPermission
			}
			return baseStat(path)
		}
		env.stat, env.lstat = denyStat, denyStat
		if err := actionRemoveBrowserCATrust().undo(t.Context(), env); !errors.Is(err, os.ErrPermission) {
			t.Fatalf("rollback error = %v, want the database access error", err)
		}
		if !env.preserveContainmentRecords {
			t.Fatal("rollback would discard the config directory")
		}
		if _, err := os.Stat(browserCAMarkerPath(env)); err != nil {
			t.Fatalf("rollback lost the ownership record: %v", err)
		}
	})

	t.Run("a marker that names something else", func(t *testing.T) {
		env, nss := newBrowserCAEnv(t)
		if _, err := establishAgentBrowserCATrust(context.Background(), env); err != nil {
			t.Fatal(err)
		}
		for _, body := range []string{"", "managed\n", "managed\n/elsewhere\nabc\n", "managed\n" + nss.db + "\n\n", "managed\n" + nss.db + "\nabc\nextra\n"} {
			if err := os.WriteFile(browserCAMarkerPath(env), []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := removeManagedBrowserCA(context.Background(), env); err == nil || !strings.Contains(err.Error(), "refusing to change trust state") {
				t.Fatalf("marker %q: err = %v", body, err)
			}
		}
		if _, ok := nss.entries[browserCANSSNickname]; !ok {
			t.Fatal("CA was removed on a marker that does not own it")
		}
	})

	// A CA change exports the new CA, deletes the old entry, then writes the
	// new marker. A later rollback has only what that attempt left behind.
	t.Run("a CA change that stopped partway", func(t *testing.T) {
		for _, oldEntryDeleted := range []bool{false, true} {
			env, nss := newBrowserCAEnv(t)
			if _, err := establishAgentBrowserCATrust(context.Background(), env); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(env.caExportPath, []byte(testPEMCA(t)), 0o600); err != nil {
				t.Fatal(err)
			}
			if oldEntryDeleted {
				delete(nss.entries, browserCANSSNickname)
			}
			if err := removeManagedBrowserCA(context.Background(), env); err != nil {
				t.Fatalf("oldEntryDeleted=%v: %v", oldEntryDeleted, err)
			}
			if len(nss.entries) != 0 {
				t.Fatalf("oldEntryDeleted=%v: trust left behind: %v", oldEntryDeleted, nss.entries)
			}
			if _, err := os.Stat(browserCAMarkerPath(env)); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("oldEntryDeleted=%v: marker survived: %v", oldEntryDeleted, err)
			}
		}
	})

	t.Run("list and delete failures", func(t *testing.T) {
		env, nss := newBrowserCAEnv(t)
		if _, err := establishAgentBrowserCATrust(context.Background(), env); err != nil {
			t.Fatal(err)
		}
		env.runCmd = func(context.Context, string, ...string) (string, int, error) {
			return "list denied", 10, nil
		}
		if err := removeManagedBrowserCA(context.Background(), env); err == nil || !strings.Contains(err.Error(), "list denied") {
			t.Fatalf("list error = %v", err)
		}
		env.runCmd = func(ctx context.Context, name string, args ...string) (string, int, error) {
			if strings.Contains(strings.Join(args, " "), " -D ") {
				return "delete denied", 11, nil
			}
			return nss.run(ctx, name, args...)
		}
		if err := removeManagedBrowserCA(context.Background(), env); err == nil || !strings.Contains(err.Error(), "delete denied") {
			t.Fatalf("delete error = %v", err)
		}
		if _, ok := nss.entries[browserCANSSNickname]; !ok {
			t.Fatal("negative-test delete failure did not preserve CA")
		}
	})
}

func TestBrowserCATrustLifecycleWiring(t *testing.T) {
	install := installSteps(installOpts{})
	ca := stepIndex(install, "establish-agent-browser-ca-trust")
	bundle := stepIndex(install, "write-combined-ca")
	nft := stepIndex(install, "install-nft-rules")
	if ca < 0 || bundle < 0 || nft < 0 || bundle >= ca || ca >= nft {
		t.Fatalf("browser CA step order bundle=%d browser=%d nft=%d", bundle, ca, nft)
	}
	rollback := rollbackActions(rollbackOpts{})
	remove := stepIndex(rollback, "remove-agent-browser-ca-trust")
	if remove < 0 {
		t.Fatal("rollback does not remove managed browser CA trust")
	}
	// runUndo walks the slice in REVERSE, so a higher index executes earlier.
	// Trust goes before the CA files it was made from.
	for _, name := range []string{"restore-pipelock CA export", "restore-combined CA bundle"} {
		restore := stepIndex(rollback, name)
		if restore < 0 {
			t.Fatalf("rollback is missing %s", name)
		}
		if remove <= restore {
			t.Fatalf("browser-trust removal index %d must exceed %s index %d so it executes first", remove, name, restore)
		}
	}
}

func TestActionRemoveBrowserCATrustRefusesChangedNickname(t *testing.T) {
	env, nss := newBrowserCAEnv(t)
	if _, err := establishAgentBrowserCATrust(context.Background(), env); err != nil {
		t.Fatal(err)
	}
	nss.entries[browserCANSSNickname] = fakeNSSEntry{trust: browserCATrustArgs, pem: distinctTestCA(t)}
	err := actionRemoveBrowserCATrust().undo(context.Background(), env)
	if err == nil || !strings.Contains(err.Error(), "refusing to remove operator-managed trust") {
		t.Fatalf("err=%v, want changed-nickname refusal", err)
	}
	if _, ok := nss.entries[browserCANSSNickname]; !ok {
		t.Fatal("negative-test mutation was not preserved; changed certificate was deleted")
	}

	env.lookPath = func(string) (string, error) { return "", errors.New("missing") }
	err = actionRemoveBrowserCATrust().undo(context.Background(), env)
	if err == nil || !strings.Contains(err.Error(), "install nss-tools") {
		t.Fatalf("err=%v, want missing certutil refusal", err)
	}
}

func TestBrowserCAHelpersAndFailureDirections(t *testing.T) {
	packages := map[string]string{
		platformFamilyDebian: "libnss3-tools",
		platformFamilySUSE:   "mozilla-nss-tools",
		platformFamilyArch:   "nss",
		"other":              "nss-tools",
	}
	for family, want := range packages {
		if got := certutilPackageForFamily(family); got != want {
			t.Errorf("package for %q = %q, want %q", family, got, want)
		}
	}

	home := t.TempDir()
	if got := agentNSSDatabaseDir(home, nil); got != filepath.Join(home, nssDBRelLegacy()) {
		t.Fatalf("nil stat selected %q", got)
	}
	xdg := filepath.Join(home, nssDBRelXDG())
	if err := os.MkdirAll(xdg, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(xdg, nssDatabaseFile), []byte("db"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := agentNSSDatabaseDir(home, os.Stat); got != xdg {
		t.Fatalf("existing XDG database selected %q, want %q", got, xdg)
	}

	if _, err := firstCertFingerprint([]byte("not PEM")); err == nil || !strings.Contains(err.Error(), "no CERTIFICATE") {
		t.Fatalf("non-PEM error = %v", err)
	}
	nonCert := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("x")})
	if _, err := firstCertFingerprint(nonCert); err == nil || !strings.Contains(err.Error(), "no CERTIFICATE") {
		t.Fatalf("non-certificate PEM error = %v", err)
	}
	badCert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("x")})
	if _, err := firstCertFingerprint(badCert); err == nil || !strings.Contains(err.Error(), "parse certificate") {
		t.Fatalf("invalid certificate error = %v", err)
	}

	trust, ok := managedTrustFromList("Certificate Nickname Trust Attributes\nSSL,S/MIME,JAR/XPI\n\nignored\n" + browserCANSSNickname + " C,,\n")
	if !ok || trust != browserCATrustArgs {
		t.Fatalf("managed trust = %q, present=%v", trust, ok)
	}
}

func TestBrowserCACertutilFailures(t *testing.T) {
	env, _ := newBrowserCAEnv(t)
	env.runCmd = func(context.Context, string, ...string) (string, int, error) {
		return "", 0, exec.ErrNotFound
	}
	if _, err := runBrowserCertutil(context.Background(), env.runCmd, env.platformFamily, "-L"); err == nil || !strings.Contains(err.Error(), "install nss-tools") {
		t.Fatalf("not-found error = %v", err)
	}
	env.runCmd = func(context.Context, string, ...string) (string, int, error) {
		return "", 0, errors.New("exec denied")
	}
	if _, err := runBrowserCertutil(context.Background(), env.runCmd, env.platformFamily, "-L"); err == nil || !strings.Contains(err.Error(), "exec certutil") {
		t.Fatalf("exec error = %v", err)
	}
	env.runCmd = func(context.Context, string, ...string) (string, int, error) {
		return "bad database", 9, nil
	}
	if _, err := runBrowserCertutil(context.Background(), env.runCmd, env.platformFamily, "-L"); err == nil || !strings.Contains(err.Error(), "exited 9") || !strings.Contains(err.Error(), "bad database") {
		t.Fatalf("exit error = %v", err)
	}
}

func TestBrowserCAStepRollbackRemovesOnlyManagedTrust(t *testing.T) {
	env, nss := newBrowserCAEnv(t)
	step := stepEstablishBrowserCATrust()
	changed, err := step.apply(context.Background(), env)
	if err != nil || !changed {
		t.Fatalf("apply changed=%v err=%v", changed, err)
	}
	if _, ok := nss.entries[browserCANSSNickname]; !ok {
		t.Fatal("apply did not add managed CA")
	}
	if err := step.undo(context.Background(), env); err != nil {
		t.Fatalf("undo: %v", err)
	}
	if _, ok := nss.entries[browserCANSSNickname]; ok {
		t.Fatal("managed CA survived rollback")
	}
	if _, err := os.Stat(filepath.Join(nss.db, nssDatabaseFile)); err != nil {
		t.Fatalf("shared NSS database was removed: %v", err)
	}
	if _, err := os.Stat(browserCAMarkerPath(env)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("ownership marker survived rollback: %v", err)
	}
}

// Turning on HTTPS inspection replaces the CA that a plain install generated.
func TestBrowserCAReplacesOnlyTheCertificatePipelockInstalled(t *testing.T) {
	fingerprintOf := func(t *testing.T, data string) string {
		t.Helper()
		fingerprint, err := firstCertFingerprint([]byte(data))
		if err != nil {
			t.Fatal(err)
		}
		return fingerprint
	}
	setup := func(t *testing.T) (*installEnv, *fakeNSS, string, string) {
		t.Helper()
		env, nss := newBrowserCAEnv(t)
		if _, err := stepEstablishBrowserCATrust().apply(t.Context(), env); err != nil {
			t.Fatal(err)
		}
		oldCA, newCA := nss.entries[browserCANSSNickname].pem, testPEMCA(t)
		if err := os.WriteFile(env.caExportPath, []byte(newCA), 0o600); err != nil {
			t.Fatal(err)
		}
		return env, nss, oldCA, newCA
	}
	marker := func(t *testing.T, env *installEnv, nss *fakeNSS, ca string) bool {
		t.Helper()
		data, err := os.ReadFile(browserCAMarkerPath(env))
		if err != nil {
			t.Fatal(err)
		}
		return string(data) == string(browserCAMarkerBody(nss.db, fingerprintOf(t, ca)))
	}

	t.Run("its own earlier CA", func(t *testing.T) {
		env, nss, _, newCA := setup(t)
		changed, err := stepEstablishBrowserCATrust().apply(t.Context(), env)
		if err != nil || !changed {
			t.Fatalf("changed=%v err=%v", changed, err)
		}
		if entry := nss.entries[browserCANSSNickname]; fingerprintOf(t, entry.pem) != fingerprintOf(t, newCA) || entry.trust != browserCATrustArgs || len(nss.entries) != 1 {
			t.Fatalf("store does not hold exactly the new CA: %v", nss.entries)
		}
		if !marker(t, env, nss, newCA) {
			t.Fatal("ownership marker does not name the new CA")
		}
	})

	t.Run("a later step fails", func(t *testing.T) {
		for _, addWorks := range []bool{true, false} {
			env, nss, oldCA, _ := setup(t)
			step := stepEstablishBrowserCATrust()
			nss.ignoreAdd = !addWorks
			if _, err := step.apply(t.Context(), env); (err == nil) != addWorks {
				t.Fatalf("addWorks=%v err=%v", addWorks, err)
			}
			nss.ignoreAdd = false
			if err := step.undo(t.Context(), env); err != nil {
				t.Fatalf("undo: %v", err)
			}
			if fingerprintOf(t, nss.entries[browserCANSSNickname].pem) != fingerprintOf(t, oldCA) || !marker(t, env, nss, oldCA) {
				t.Fatal("the previous install's browser trust was not restored")
			}
			if leftovers, _ := filepath.Glob(browserCAMarkerPath(env) + ".*.pem"); len(leftovers) != 0 {
				t.Fatalf("undo left %v", leftovers)
			}
		}
	})

	t.Run("undo leaves trust the operator changed meanwhile", func(t *testing.T) {
		for _, newCAInstalled := range []bool{true, false} {
			env, nss, oldCA, newCA := setup(t)
			step := stepEstablishBrowserCATrust()
			if _, err := step.apply(t.Context(), env); err != nil {
				t.Fatal(err)
			}
			held := oldCA
			if newCAInstalled {
				held = newCA
			}
			nss.entries[browserCANSSNickname] = fakeNSSEntry{trust: "CT,C,", pem: held}
			if err := step.undo(t.Context(), env); err == nil || !strings.Contains(err.Error(), "refusing to replace operator-managed trust") {
				t.Fatalf("newCAInstalled=%v: undo = %v", newCAInstalled, err)
			}
			if entry := nss.entries[browserCANSSNickname]; entry.trust != "CT,C," || entry.pem != held {
				t.Fatalf("newCAInstalled=%v: operator trust was changed: %+v", newCAInstalled, entry)
			}
		}
	})

	// Chromium prefers the older location, so one appearing there mid-install
	// must not redirect undo away from the database that was changed.
	t.Run("undo returns to the database it changed", func(t *testing.T) {
		env, nss, oldCA, _ := setup(t)
		home := agentHomeDir(env)
		changed, other := filepath.Join(home, nssDBRelXDG()), filepath.Join(home, nssDBRelLegacy())
		if nss.db == other {
			if err := os.MkdirAll(filepath.Dir(changed), 0o750); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(other, changed); err != nil {
				t.Fatal(err)
			}
			nss.db = changed
			if err := writeBrowserCAMarker(env, changed, fingerprintOf(t, oldCA)); err != nil {
				t.Fatal(err)
			}
		}
		step := stepEstablishBrowserCATrust()
		if _, err := step.apply(t.Context(), env); err != nil {
			t.Fatal(err)
		}
		mustWriteFile(t, filepath.Join(other, nssDatabaseFile), "")
		run := env.runCmd
		env.runCmd = func(ctx context.Context, name string, args ...string) (string, int, error) {
			if slices.Contains(args, "sql:"+other) {
				t.Errorf("undo touched the other database: %v", args)
			}
			return run(ctx, name, args...)
		}
		if err := step.undo(t.Context(), env); err != nil {
			t.Fatal(err)
		}
		if fingerprintOf(t, nss.entries[browserCANSSNickname].pem) != fingerprintOf(t, oldCA) || !marker(t, env, nss, oldCA) {
			t.Fatal("the previous CA was not restored where it was replaced")
		}
	})

	t.Run("a certificate somebody else put there", func(t *testing.T) {
		env, nss, _, _ := setup(t)
		operators := distinctTestCA(t)
		nss.entries[browserCANSSNickname] = fakeNSSEntry{trust: browserCATrustArgs, pem: operators}
		changed, err := stepEstablishBrowserCATrust().apply(t.Context(), env)
		if changed || err == nil || !strings.Contains(err.Error(), "refusing to overwrite operator-managed trust") {
			t.Fatalf("changed=%v err=%v", changed, err)
		}
		if nss.entries[browserCANSSNickname].pem != operators {
			t.Fatal("operator certificate was replaced")
		}
	})

	t.Run("its own CA with trust the operator changed", func(t *testing.T) {
		env, nss, oldCA, _ := setup(t)
		nss.entries[browserCANSSNickname] = fakeNSSEntry{trust: "CT,C,", pem: oldCA}
		changed, err := stepEstablishBrowserCATrust().apply(t.Context(), env)
		if changed || err == nil || !strings.Contains(err.Error(), `has trust "CT,C,"`) {
			t.Fatalf("changed=%v err=%v", changed, err)
		}
		if entry := nss.entries[browserCANSSNickname]; entry.pem != oldCA || entry.trust != "CT,C," {
			t.Fatalf("operator trust was changed: %+v", entry)
		}
	})

	t.Run("the new CA is already there under another name", func(t *testing.T) {
		env, nss, oldCA, newCA := setup(t)
		nss.entries["my own name"] = fakeNSSEntry{trust: browserCATrustArgs, pem: newCA}
		if changed, err := stepEstablishBrowserCATrust().apply(t.Context(), env); changed || err == nil {
			t.Fatalf("changed=%v err=%v", changed, err)
		}
		if nss.entries[browserCANSSNickname].pem != oldCA {
			t.Fatal("working trust was removed before the refusal")
		}
	})
}

func TestProbeBrowserCATrustRefusalStates(t *testing.T) {
	env, nss := newBrowserCAEnv(t)
	probe := &probeEnv{
		agentHome:      env.agentHome,
		caExportPath:   env.caExportPath,
		platformFamily: env.platformFamily,
		lookPath:       env.lookPath,
		stat:           os.Stat,
		readFile:       env.readFile,
		runCmd:         nss.run,
	}

	tests := []struct {
		name  string
		setup func()
		want  string
	}{
		{name: "missing certutil", setup: func() {
			probe.lookPath = func(string) (string, error) { return "", exec.ErrNotFound }
		}, want: "install nss-tools"},
		{name: "missing database", setup: func() {
			probe.lookPath = env.lookPath
		}, want: "is missing"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tc.setup()
			status, detail := probeBrowserCATrustState(context.Background(), probe)
			if status != statusFail || !strings.Contains(detail, tc.want) {
				t.Fatalf("status=%q detail=%q, want %q", status, detail, tc.want)
			}
		})
	}
}

func TestActionRemoveBrowserCATrustRemovesExactManagedCA(t *testing.T) {
	env, nss := newBrowserCAEnv(t)
	if _, err := establishAgentBrowserCATrust(context.Background(), env); err != nil {
		t.Fatal(err)
	}
	if err := actionRemoveBrowserCATrust().undo(context.Background(), env); err != nil {
		t.Fatal(err)
	}
	if _, ok := nss.entries[browserCANSSNickname]; ok {
		t.Fatal("exact managed CA survived removal")
	}
}

func TestActionRemoveBrowserCATrustPreservesOperatorTrustChanges(t *testing.T) {
	env, nss := newBrowserCAEnv(t)
	if _, err := establishAgentBrowserCATrust(t.Context(), env); err != nil {
		t.Fatal(err)
	}
	entry := nss.entries[browserCANSSNickname]
	entry.trust = "CT,C,"
	nss.entries[browserCANSSNickname] = entry
	if err := actionRemoveBrowserCATrust().undo(t.Context(), env); err == nil || !strings.Contains(err.Error(), "refusing to remove operator-managed trust") {
		t.Fatalf("rollback error = %v, want refusal", err)
	}
	if nss.entries[browserCANSSNickname] != entry {
		t.Fatal("rollback removed operator trust")
	}
	if _, err := os.Stat(browserCAMarkerPath(env)); err != nil {
		t.Fatalf("rollback lost the ownership record: %v", err)
	}
}

// testBrowserCAFingerprint derives the fingerprint the ownership marker must
// carry, from the same export the production path reads. Hardcoding a literal
// here would let the marker and the certificate drift apart while every test
// still passed.
func testBrowserCAFingerprint(t *testing.T, env *installEnv) string {
	t.Helper()
	pem, err := os.ReadFile(filepath.Clean(env.caExportPath))
	if err != nil {
		t.Fatalf("read CA export for fingerprint: %v", err)
	}
	fingerprint, err := firstCertFingerprint(pem)
	if err != nil {
		t.Fatalf("fingerprint CA export: %v", err)
	}
	return fingerprint
}

// TestDocumentedFixedProbeCountMatchesRegistry keeps the operator contract in
// docs/contain-cli.md honest. The count is a code fact duplicated into prose,
// so it drifts silently every time a probe is added; a reviewer caught exactly
// that on the browser-CA probe. Nothing else compares the two.
func TestDocumentedFixedProbeCountMatchesRegistry(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "..", "docs", "contain-cli.md"))
	if err != nil {
		t.Fatalf("read contain-cli.md: %v", err)
	}
	want := fmt.Sprintf("It walks %d fixed probes", len(allProbes()))
	if !strings.Contains(string(data), want) {
		t.Fatalf("docs/contain-cli.md does not state %q; the registry has %d fixed probes", want, len(allProbes()))
	}
}

// TestBrowserCATrustRefusesAForeignNicknameHoldingTheSameCA covers the real
// host failure: an operator had trusted the Pipelock CA by hand under the
// nickname "Pipelock CA" before this install step existed. NSS will not add
// the same certificate under a second nickname, so certutil -A exited 0 having
// created nothing, and the install then failed its own post-add assertion with
// a message saying the CA was not trusted, while certutil -L showed it trusted.
func TestBrowserCATrustRefusesAForeignNicknameHoldingTheSameCA(t *testing.T) {
	env, nss := newBrowserCAEnv(t)

	// The database must already EXIST on disk, or the install takes its
	// fresh-database path and never inspects what is in it.
	if err := os.MkdirAll(nss.db, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, file := range nssDatabaseFiles {
		if err := os.WriteFile(filepath.Join(nss.db, file), []byte("db"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// Seed the operator's own entry holding the identical certificate.
	caPEM, err := os.ReadFile(env.caExportPath)
	if err != nil {
		t.Fatal(err)
	}
	nss.entries["Pipelock CA"] = fakeNSSEntry{trust: browserCATrustArgs, pem: string(caPEM)}

	changed, err := establishAgentBrowserCATrust(context.Background(), env)
	if err == nil {
		t.Fatal("install accepted a database where the CA is trusted under a foreign nickname")
	}
	if changed {
		t.Error("changed = true; the refusal must happen before anything is written")
	}
	for _, want := range []string{"Pipelock CA", "certutil -D", "rerun install"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("err = %v, want it to name %q so the operator can act on it", err, want)
		}
	}
	if _, ok := nss.entries[browserCANSSNickname]; ok {
		t.Error("the managed nickname was created despite the refusal")
	}
}

// TestBrowserCATrustIgnoresUnrelatedNicknames is the positive control: a
// database holding other certificates must still install normally, or the
// refusal above would be indistinguishable from refusing everything.
func TestBrowserCATrustIgnoresUnrelatedNicknames(t *testing.T) {
	env, nss := newBrowserCAEnv(t)
	nss.entries["Some Other CA"] = fakeNSSEntry{trust: browserCATrustArgs, pem: distinctTestCA(t)}

	if _, err := establishAgentBrowserCATrust(context.Background(), env); err != nil {
		t.Fatalf("install refused a database holding an unrelated certificate: %v", err)
	}
	if _, ok := nss.entries[browserCANSSNickname]; !ok {
		t.Error("the managed nickname was not created")
	}
}

// Whatever breaks while the CA is being replaced or put back, the operator is
// told, and the record keeps naming a certificate Pipelock installed.
func TestBrowserCAReplacementFailuresAreReported(t *testing.T) {
	failOn := func(env *installEnv, nss *fakeNSS, match string, times int) {
		env.runCmd = func(ctx context.Context, name string, args ...string) (string, int, error) {
			if times > 0 && strings.Contains(" "+strings.Join(args, " ")+" ", match) {
				times--
				return "database is locked", 1, nil
			}
			return nss.run(ctx, name, args...)
		}
	}
	setup := func(t *testing.T) (*installEnv, *fakeNSS, step) {
		t.Helper()
		env, nss := newBrowserCAEnv(t)
		if _, err := stepEstablishBrowserCATrust().apply(t.Context(), env); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(env.caExportPath, []byte(testPEMCA(t)), 0o600); err != nil {
			t.Fatal(err)
		}
		return env, nss, stepEstablishBrowserCATrust()
	}
	recordNames := func(t *testing.T, env *installEnv, allowed ...string) {
		t.Helper()
		_, got, err := recordedBrowserCA(env)
		if err != nil || !slices.Contains(allowed, got) {
			t.Fatalf("record names %q (%v), want one of Pipelock's own certificates", got, err)
		}
	}

	t.Run("while replacing", func(t *testing.T) {
		for _, tc := range []struct {
			match, want string
			keepsOld    bool
		}{
			{match: " -a ", want: "database is locked", keepsOld: true},
			{match: " -D ", want: "remove the previous Pipelock CA", keepsOld: true},
			{match: " -A ", want: "add Pipelock CA"},
		} {
			env, nss, step := setup(t)
			old := nss.entries[browserCANSSNickname]
			_, oldFingerprint, _ := recordedBrowserCA(env)
			failOn(env, nss, tc.match, 1)
			if _, err := step.apply(t.Context(), env); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("%s: err = %v, want %q", tc.match, err, tc.want)
			}
			if tc.keepsOld && nss.entries[browserCANSSNickname] != old {
				t.Fatalf("%s: the working certificate is gone", tc.match)
			}
			recordNames(t, env, oldFingerprint, testBrowserCAFingerprint(t, env))
			if tc.match == " -a " {
				continue // Refused before anything changed, so there is nothing to undo.
			}
			// Undo works whether or not the old certificate had gone yet:
			// certutil accepts one it already holds.
			env.runCmd = nss.run
			if err := step.undo(t.Context(), env); err != nil {
				t.Fatalf("%s: undo = %v", tc.match, err)
			}
			if nss.entries[browserCANSSNickname] != old {
				t.Fatalf("%s: undo did not leave the working certificate", tc.match)
			}
			recordNames(t, env, oldFingerprint)
		}
	})

	t.Run("while putting the old one back", func(t *testing.T) {
		for _, tc := range []struct {
			name, want string
			fail       func(*installEnv, *fakeNSS)
		}{
			{"inspect", "database is locked", func(env *installEnv, nss *fakeNSS) { failOn(env, nss, " -L ", 1) }},
			{"remove the new one", "remove Pipelock CA", func(env *installEnv, nss *fakeNSS) { failOn(env, nss, " -D ", 1) }},
			{"add the old one", "restore previous Pipelock CA", func(env *installEnv, nss *fakeNSS) { failOn(env, nss, " -A ", 1) }},
			{"stage the old one", "stage previous Pipelock CA", func(env *installEnv, _ *fakeNSS) {
				write := env.writeFile
				env.writeFile = func(path string, data []byte, mode os.FileMode) error {
					if strings.HasSuffix(path, ".previous.pem") {
						return os.ErrPermission
					}
					return write(path, data, mode)
				}
			}},
		} {
			env, nss, step := setup(t)
			if _, err := step.apply(t.Context(), env); err != nil {
				t.Fatal(err)
			}
			tc.fail(env, nss)
			if err := step.undo(t.Context(), env); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("%s: err = %v, want %q", tc.name, err, tc.want)
			}
			// The attempt still knows the old CA, so undo can be retried.
			env.runCmd = nss.run
			if tc.name == "stage the old one" {
				if _, ok := nss.entries[browserCANSSNickname]; !ok {
					t.Fatal("staging the previous certificate failed after the working CA was removed")
				}
				env.writeFile = os.WriteFile
			}
			if err := step.undo(t.Context(), env); err != nil {
				t.Fatalf("%s: retry = %v", tc.name, err)
			}
			if leftovers, _ := filepath.Glob(browserCAMarkerPath(env) + ".*.pem"); len(leftovers) != 0 {
				t.Fatalf("%s: undo left %v", tc.name, leftovers)
			}
		}
	})

	t.Run("record can't be read", func(t *testing.T) {
		env, nss, _ := setup(t)
		read := env.readFile
		env.readFile = func(path string) ([]byte, error) {
			if path == browserCAMarkerPath(env) {
				return nil, os.ErrPermission
			}
			return read(path)
		}
		if err := removeManagedBrowserCA(t.Context(), env); !errors.Is(err, os.ErrPermission) {
			t.Fatalf("err = %v", err)
		}
		if _, ok := nss.entries[browserCANSSNickname]; !ok {
			t.Fatal("a certificate was removed without its ownership record")
		}
	})
}

func TestBrowserCARerunKeepsOwnershipWhenPreferredDatabaseChanges(t *testing.T) {
	env, nss := newBrowserCAEnv(t)
	legacy := nss.db
	nss.db = filepath.Join(agentHomeDir(env), nssDBRelXDG())
	mustWriteFile(t, filepath.Join(nss.db, nssDatabaseFile), "")
	if _, err := establishAgentBrowserCATrust(t.Context(), env); err != nil {
		t.Fatal(err)
	}
	mustWriteFile(t, filepath.Join(legacy, nssDatabaseFile), "")
	other := &fakeNSS{db: legacy, entries: make(map[string]fakeNSSEntry)}
	env.runCmd = other.run
	if changed, err := establishAgentBrowserCATrust(t.Context(), env); changed || err == nil {
		t.Errorf("rerun after preference changed returned changed=%v, err=%v", changed, err)
	}
	if db, _, err := recordedBrowserCA(env); db != nss.db || err != nil {
		t.Errorf("ownership database = %q, %v, want %q", db, err, nss.db)
	}
	env.runCmd = nss.run
	if err := removeManagedBrowserCA(t.Context(), env); err != nil {
		t.Fatal(err)
	}
	if len(nss.entries) != 0 || len(other.entries) != 0 {
		t.Fatal("managed trust was stranded after removal")
	}
}

func TestBrowserCARollbackKeepsOwnershipWhenAgentHomeMoves(t *testing.T) {
	env, nss := newBrowserCAEnv(t)
	if _, err := establishAgentBrowserCATrust(t.Context(), env); err != nil {
		t.Fatal(err)
	}
	oldHome := agentHomeDir(env)
	newHome := filepath.Join(filepath.Dir(oldHome), "moved")
	if err := os.Rename(oldHome, newHome); err != nil {
		t.Fatal(err)
	}
	lookup := env.lookupUser
	env.lookupUser = func(name string) (*user.User, error) {
		account, err := lookup(name)
		if err == nil && name == env.agentUserName {
			account.HomeDir = newHome
		}
		return account, err
	}
	env.runCmd = func(context.Context, string, ...string) (string, int, error) {
		t.Fatal("rollback attempted to edit a database after the home moved")
		return "", 0, nil
	}
	if err := actionRemoveBrowserCATrust().undo(t.Context(), env); err == nil || !strings.Contains(err.Error(), "agent home moved") {
		t.Errorf("rollback error = %v", err)
	}
	if db, _, err := recordedBrowserCA(env); db != nss.db || err != nil || !env.preserveContainmentRecords {
		t.Fatalf("ownership evidence was lost: db=%q err=%v preserve=%v", db, err, env.preserveContainmentRecords)
	}
}

func newPendingRetryCAEnv(t *testing.T) (*installEnv, *fakeNSS, *fakeRunner, string, string) {
	t.Helper()
	env, nss := newBrowserCAEnv(t)
	runner := newFakeRunner()
	env.runCmd = func(ctx context.Context, name string, args ...string) (string, int, error) {
		if name == browserCACertutilName {
			return nss.run(ctx, name, args...)
		}
		return runner.run(ctx, name, args...)
	}
	seedProspectiveServiceBinary(t, env)
	mustWriteFile(t, env.systemCABundlePath, "SYSTEM\n")
	oldCA := testPEMCA(t)
	mustWriteFile(t, env.caExportPath, oldCA)
	mustWriteFile(t, env.caBundlePath, "SYSTEM\n"+oldCA)
	if _, err := establishAgentBrowserCATrust(t.Context(), env); err != nil {
		t.Fatal(err)
	}
	newCA := distinctTestCA(t)
	for _, cert := range []string{"", filepath.Join(env.configDir, "tls", "ca.pem")} {
		args := []string{"-n", "-u", env.proxyUserName, "--", env.pipelockTarget, "tls", "show-ca"}
		if cert != "" {
			args = append(args, "--cert", cert)
		}
		runner.on(argvFor("sudo", args...), newCA, 0, nil)
	}
	return env, nss, runner, oldCA, newCA
}

func TestBrowserCAUndoKeepsNewCAWhenRetryRestartedFromPending(t *testing.T) {
	failStep := step{
		name: "fail-later",
		desc: "fail after CA trust steps",
		apply: func(context.Context, *installEnv) (bool, error) {
			return false, errors.New("later install step failed")
		},
	}
	assertCA := func(t *testing.T, env *installEnv, nss *fakeNSS, wantCA string) {
		t.Helper()
		wantFP, err := firstCertFingerprint([]byte(wantCA))
		if err != nil {
			t.Fatal(err)
		}
		exp, err := os.ReadFile(filepath.Clean(env.caExportPath))
		if err != nil || !strings.Contains(string(exp), strings.TrimSpace(wantCA)) {
			t.Fatalf("caExportPath does not match expected CA (err=%v)", err)
		}
		bundle, err := os.ReadFile(filepath.Clean(env.caBundlePath))
		if err != nil || !strings.Contains(string(bundle), strings.TrimSpace(wantCA)) {
			t.Fatalf("caBundlePath does not match expected CA (err=%v)", err)
		}
		entry, ok := nss.entries[browserCANSSNickname]
		if !ok {
			t.Fatal("browser CA missing from NSS store")
		}
		gotFP, err := firstCertFingerprint([]byte(entry.pem))
		if err != nil || gotFP != wantFP {
			t.Fatalf("NSS fingerprint = %q (err=%v), want %q", gotFP, err, wantFP)
		}
		if _, recFP, err := recordedBrowserCA(env); err != nil || recFP != wantFP {
			t.Fatalf("recorded browser CA fingerprint = %q (err=%v), want %q", recFP, err, wantFP)
		}
	}

	for _, enabled := range []string{"enabled", "disabled"} {
		t.Run("pending_retry_"+enabled, func(t *testing.T) {
			env, nss, runner, _, newCA := newPendingRetryCAEnv(t)
			mustWriteFile(t, pendingServiceInstallPath(env), pendingServiceInstallRecord)
			runner.on(argvFor(testSystemctl, "show", "--property=ActiveState", "--value", "pipelock"), "active\n", 0, nil)
			runner.on(argvFor(testSystemctl, "is-enabled", "pipelock"), enabled+"\n", 0, nil)

			steps := []step{stepEnableSystemUnit(), stepExportPipelockCA(), stepWriteCombinedCABundle(), stepEstablishBrowserCATrust(), failStep}
			_, err := runSteps(t.Context(), env, env.out, steps)
			if err == nil {
				t.Fatal("expected error from failing later step")
			}
			if strings.Contains(err.Error(), "rollback incomplete") {
				t.Fatalf("pending-retry undo falsely reported incomplete rollback: %v", err)
			}
			assertCA(t, env, nss, newCA)
		})
	}

	for _, tc := range []struct {
		name string
		mark func(*installEnv)
	}{
		{name: "config_changed_restores_old_ca", mark: func(env *installEnv) { env.serviceConfigChanged = true }},
		{name: "files_changed_restores_old_ca", mark: func(env *installEnv) { env.serviceFilesChanged = true }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env, nss, runner, oldCA, _ := newPendingRetryCAEnv(t)
			mustWriteFile(t, pendingServiceInstallPath(env), pendingServiceInstallRecord)
			tc.mark(env)
			runner.on(argvFor(testSystemctl, "show", "--property=ActiveState", "--value", "pipelock"), "active\n", 0, nil)
			runner.on(argvFor(testSystemctl, "is-enabled", "pipelock"), "enabled\n", 0, nil)

			steps := []step{stepEnableSystemUnit(), stepExportPipelockCA(), stepWriteCombinedCABundle(), stepEstablishBrowserCATrust(), failStep}
			_, err := runSteps(t.Context(), env, env.out, steps)
			if err == nil {
				t.Fatal("expected error from failing later step")
			}
			if strings.Contains(err.Error(), "rollback incomplete") {
				t.Fatalf("changed-input undo falsely reported incomplete rollback: %v", err)
			}
			assertCA(t, env, nss, oldCA)
		})
	}

	t.Run("pending_retry_add_failure_reports_incomplete_undo", func(t *testing.T) {
		env, nss, runner, _, newCA := newPendingRetryCAEnv(t)
		mustWriteFile(t, pendingServiceInstallPath(env), pendingServiceInstallRecord)
		runner.on(argvFor(testSystemctl, "show", "--property=ActiveState", "--value", "pipelock"), "active\n", 0, nil)
		runner.on(argvFor(testSystemctl, "is-enabled", "pipelock"), "enabled\n", 0, nil)

		inner := env.runCmd
		failedAdd := false
		env.runCmd = func(ctx context.Context, name string, args ...string) (string, int, error) {
			if name == browserCACertutilName && !failedAdd && strings.Contains(strings.Join(args, " "), " -A ") {
				failedAdd = true
				return "certutil: add failed", 255, nil
			}
			return inner(ctx, name, args...)
		}

		steps := []step{stepEnableSystemUnit(), stepExportPipelockCA(), stepWriteCombinedCABundle(), stepEstablishBrowserCATrust()}
		_, err := runSteps(t.Context(), env, env.out, steps)
		if err == nil || !strings.Contains(err.Error(), "rollback incomplete") {
			t.Fatalf("expected rollback incomplete error when -A fails on pending retry, got: %v", err)
		}
		// A rerun recovers cleanly and aligns all three CA surfaces on the new CA.
		env.runCmd = inner
		if _, err := establishAgentBrowserCATrust(t.Context(), env); err != nil {
			t.Fatalf("rerun establishAgentBrowserCATrust failed: %v", err)
		}
		assertCA(t, env, nss, newCA)
	})
}
