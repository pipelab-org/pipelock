// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package signing

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
)

func TestKeystoreGenerateAgent(t *testing.T) {
	ks := NewKeystore(t.TempDir())

	pub, err := ks.GenerateAgent("alice")
	if err != nil {
		t.Fatalf("GenerateAgent() error: %v", err)
	}
	if pub == nil {
		t.Fatal("expected non-nil public key")
	}

	// Check files were created.
	dir := ks.agentDir("alice")
	if _, err := os.Stat(filepath.Join(dir, privateKeyFile)); err != nil {
		t.Errorf("private key file missing: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, publicKeyFile)); err != nil {
		t.Errorf("public key file missing: %v", err)
	}
}

func TestKeystoreGenerateAgent_AlreadyExists(t *testing.T) {
	ks := NewKeystore(t.TempDir())

	if _, err := ks.GenerateAgent("alice"); err != nil {
		t.Fatal(err)
	}

	_, err := ks.GenerateAgent("alice")
	if err == nil {
		t.Fatal("expected error for duplicate agent")
	}
}

func TestKeystoreForceGenerateAgent(t *testing.T) {
	ks := NewKeystore(t.TempDir())

	pub1, err := ks.GenerateAgent("alice")
	if err != nil {
		t.Fatal(err)
	}

	pub2, err := ks.ForceGenerateAgent("alice")
	if err != nil {
		t.Fatalf("ForceGenerateAgent() error: %v", err)
	}

	// Keys should be different (crypto/rand).
	if bytes.Equal(pub1, pub2) {
		t.Fatal("forced regeneration produced identical key")
	}
}

func TestKeystoreGenerateAgentConcurrentFirstUse(t *testing.T) {
	const callers = 32
	ks := NewKeystore(t.TempDir())
	start := make(chan struct{})
	results := make(chan error, callers)
	var ready sync.WaitGroup
	ready.Add(callers)
	for range callers {
		go func() {
			ready.Done()
			<-start
			_, err := ks.GenerateAgent("shared")
			results <- err
		}()
	}
	ready.Wait()
	close(start)

	successes := 0
	for range callers {
		err := <-results
		if err == nil {
			successes++
			continue
		}
		if !strings.Contains(err.Error(), `keys already exist for agent "shared"`) {
			t.Fatalf("losing GenerateAgent() error = %v, want existing-keys error", err)
		}
	}
	if successes != 1 {
		t.Fatalf("successful GenerateAgent() calls = %d, want exactly 1", successes)
	}
	assertStoredAgentPairCoherent(t, ks)
}

func TestKeystoreForceGenerateAgentConcurrent(t *testing.T) {
	const callers = 16
	ks := NewKeystore(t.TempDir())
	if _, err := ks.GenerateAgent("shared"); err != nil {
		t.Fatalf("initial GenerateAgent(): %v", err)
	}

	start := make(chan struct{})
	results := make(chan error, callers)
	var ready sync.WaitGroup
	ready.Add(callers)
	for range callers {
		go func() {
			ready.Done()
			<-start
			_, err := ks.ForceGenerateAgent("shared")
			results <- err
		}()
	}
	ready.Wait()
	close(start)
	for range callers {
		if err := <-results; err != nil {
			t.Fatalf("ForceGenerateAgent() error: %v", err)
		}
	}
	assertStoredAgentPairCoherent(t, ks)
}

func TestKeystoreForceGenerateAgentFailedPairWriteKeepsPriorPair(t *testing.T) {
	ks := NewKeystore(t.TempDir())
	oldPub, err := ks.GenerateAgent("shared")
	if err != nil {
		t.Fatalf("initial GenerateAgent(): %v", err)
	}
	oldPriv, err := ks.LoadPrivateKey("shared")
	if err != nil {
		t.Fatalf("initial LoadPrivateKey(): %v", err)
	}

	errInjected := errors.New("injected public-key write failure")
	ks.writeAgentPair = func(dir string, _ ed25519.PublicKey, priv ed25519.PrivateKey) error {
		if err := atomicWrite(filepath.Join(dir, privateKeyFile), []byte(EncodePrivateKey(priv)), 0o600); err != nil {
			return err
		}
		return errInjected
	}
	if _, err := ks.ForceGenerateAgent("shared"); !errors.Is(err, errInjected) {
		t.Fatalf("ForceGenerateAgent() error = %v, want injected failure", err)
	}

	gotPub, err := ks.LoadPublicKey("shared")
	if err != nil {
		t.Fatalf("LoadPublicKey() after failed force: %v", err)
	}
	gotPriv, err := ks.LoadPrivateKey("shared")
	if err != nil {
		t.Fatalf("LoadPrivateKey() after failed force: %v", err)
	}
	if !bytes.Equal(gotPub, oldPub) || !bytes.Equal(gotPriv, oldPriv) {
		t.Fatal("failed force generation changed the published key pair")
	}
	assertStoredAgentPairCoherent(t, ks)
	if _, err := os.Stat(ks.agentStageDir("shared")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("staging directory remains after failed write: %v", err)
	}
}

func TestKeystoreGenerateAgentRecoversInterruptedForcePublish(t *testing.T) {
	ks := NewKeystore(t.TempDir())
	wantPub, err := ks.GenerateAgent("shared")
	if err != nil {
		t.Fatalf("initial GenerateAgent(): %v", err)
	}
	wantPriv, err := ks.LoadPrivateKey("shared")
	if err != nil {
		t.Fatalf("initial LoadPrivateKey(): %v", err)
	}

	// Reproduce interruption after the portable publisher moved the coherent
	// old directory aside but before it installed the coherent staged pair.
	if err := os.Rename(ks.agentDir("shared"), ks.agentBackupDir("shared")); err != nil {
		t.Fatalf("simulate interrupted publish: %v", err)
	}
	if err := os.Mkdir(ks.agentDir("shared"), dirPermission); err != nil {
		t.Fatalf("recreate empty active directory: %v", err)
	}
	if _, err := ks.GenerateAgent("shared"); err == nil || !strings.Contains(err.Error(), "keys already exist") {
		t.Fatalf("GenerateAgent() error = %v, want recovered existing-keys error", err)
	}

	gotPub, err := ks.LoadPublicKey("shared")
	if err != nil {
		t.Fatalf("LoadPublicKey() after recovery: %v", err)
	}
	gotPriv, err := ks.LoadPrivateKey("shared")
	if err != nil {
		t.Fatalf("LoadPrivateKey() after recovery: %v", err)
	}
	if !bytes.Equal(gotPub, wantPub) || !bytes.Equal(gotPriv, wantPriv) {
		t.Fatal("interrupted publish recovery did not restore the prior coherent pair")
	}
	assertStoredAgentPairCoherent(t, ks)
}

func TestKeystoreLoadRecoversInterruptedForcePublish(t *testing.T) {
	ks := NewKeystore(t.TempDir())
	wantPub, err := ks.GenerateAgent("shared")
	if err != nil {
		t.Fatalf("initial GenerateAgent(): %v", err)
	}
	wantPriv, err := ks.LoadPrivateKey("shared")
	if err != nil {
		t.Fatalf("initial LoadPrivateKey(): %v", err)
	}
	if err := os.Rename(ks.agentDir("shared"), ks.agentBackupDir("shared")); err != nil {
		t.Fatalf("simulate interrupted publish: %v", err)
	}

	gotPriv, err := ks.LoadPrivateKey("shared")
	if err != nil {
		t.Fatalf("LoadPrivateKey() recovery: %v", err)
	}
	gotPub, err := ks.LoadPublicKey("shared")
	if err != nil {
		t.Fatalf("LoadPublicKey() recovery: %v", err)
	}
	if !bytes.Equal(gotPub, wantPub) || !bytes.Equal(gotPriv, wantPriv) {
		t.Fatal("load recovery did not restore the prior coherent pair")
	}
	assertStoredAgentPairCoherent(t, ks)
}

func TestInstallStagedAgentDirectoryReplacesConcurrentEmptyPreflight(t *testing.T) {
	parent := t.TempDir()
	target := filepath.Join(parent, "active")
	stage := filepath.Join(parent, "stage")
	if err := os.Mkdir(target, dirPermission); err != nil {
		t.Fatalf("create concurrent empty target: %v", err)
	}
	if err := os.Mkdir(stage, dirPermission); err != nil {
		t.Fatalf("create stage: %v", err)
	}
	pub, priv, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair(): %v", err)
	}
	if err := writeAgentKeyPair(stage, pub, priv); err != nil {
		t.Fatalf("writeAgentKeyPair(): %v", err)
	}

	if err := installStagedAgentDirectory(target, stage); err != nil {
		t.Fatalf("installStagedAgentDirectory(): %v", err)
	}
	loadedPriv, err := LoadPrivateKeyFile(filepath.Join(target, privateKeyFile))
	if err != nil {
		t.Fatalf("LoadPrivateKeyFile(): %v", err)
	}
	loadedPub, err := LoadPublicKeyFile(filepath.Join(target, publicKeyFile))
	if err != nil {
		t.Fatalf("LoadPublicKeyFile(): %v", err)
	}
	message := []byte("portable publish")
	if !ed25519.Verify(loadedPub, message, ed25519.Sign(loadedPriv, message)) {
		t.Fatal("installed portable key pair is incoherent")
	}
}

func TestKeystoreGenerateAgentRejectsTransactionSymlinkEscape(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("os.Symlink on Windows requires SeCreateSymbolicLinkPrivilege")
	}
	for _, tc := range []struct {
		name string
		path func(*Keystore) string
	}{
		{name: "backup", path: func(ks *Keystore) string { return ks.agentBackupDir("shared") }},
		{name: "lock", path: func(ks *Keystore) string {
			return filepath.Join(ks.baseDir, agentsSubdir, agentLockPrefix+"shared")
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base := t.TempDir()
			outside := t.TempDir()
			ks := NewKeystore(base)
			if _, err := ks.GenerateAgent("shared"); err != nil {
				t.Fatalf("initial GenerateAgent(): %v", err)
			}
			outsideFile := filepath.Join(outside, "sentinel")
			if err := os.WriteFile(outsideFile, []byte("unchanged"), 0o600); err != nil {
				t.Fatalf("write outside sentinel: %v", err)
			}
			transactionPath := tc.path(ks)
			if err := os.Remove(transactionPath); err != nil && !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("remove prior transaction path: %v", err)
			}
			if err := os.Symlink(outsideFile, transactionPath); err != nil {
				t.Fatalf("create transaction symlink: %v", err)
			}
			if _, err := ks.ForceGenerateAgent("shared"); err == nil {
				t.Fatal("ForceGenerateAgent() accepted transaction symlink")
			}
			got, err := os.ReadFile(filepath.Clean(outsideFile))
			if err != nil {
				t.Fatalf("read outside sentinel: %v", err)
			}
			if string(got) != "unchanged" {
				t.Fatalf("outside sentinel changed: %q", got)
			}
			if err := os.Remove(transactionPath); err != nil {
				t.Fatalf("remove transaction symlink: %v", err)
			}
			assertStoredAgentPairCoherent(t, ks)
		})
	}
}

func assertStoredAgentPairCoherent(t *testing.T, ks *Keystore) {
	t.Helper()
	priv, err := ks.LoadPrivateKey("shared")
	if err != nil {
		t.Fatalf("LoadPrivateKey(%q): %v", "shared", err)
	}
	pub, err := ks.LoadPublicKey("shared")
	if err != nil {
		t.Fatalf("LoadPublicKey(%q): %v", "shared", err)
	}
	message := []byte("atomic keystore pair verification")
	sig := ed25519.Sign(priv, message)
	if !ed25519.Verify(pub, message, sig) {
		t.Fatal("stored public key does not verify a signature from the stored private key")
	}
}

func TestKeystoreLoadKeys(t *testing.T) {
	ks := NewKeystore(t.TempDir())

	pub, err := ks.GenerateAgent("bob")
	if err != nil {
		t.Fatal(err)
	}

	loadedPub, err := ks.LoadPublicKey("bob")
	if err != nil {
		t.Fatalf("LoadPublicKey() error: %v", err)
	}
	if !bytes.Equal(pub, loadedPub) {
		t.Fatal("loaded public key does not match generated key")
	}

	priv, err := ks.LoadPrivateKey("bob")
	if err != nil {
		t.Fatalf("LoadPrivateKey() error: %v", err)
	}
	if priv == nil {
		t.Fatal("expected non-nil private key")
	}
}

func TestKeystoreLoadPrivateKey_NotFound(t *testing.T) {
	ks := NewKeystore(t.TempDir())

	_, err := ks.LoadPrivateKey("nobody")
	if err == nil {
		t.Fatal("expected error for nonexistent agent")
	}
}

func TestKeystoreTrustKey(t *testing.T) {
	ks := NewKeystore(t.TempDir())

	// Generate a key to trust.
	if _, err := ks.GenerateAgent("remote-agent"); err != nil {
		t.Fatal(err)
	}
	pubKeyPath := ks.PublicKeyPath("remote-agent")

	// Trust it under a different name.
	if err := ks.TrustKey("remote-agent", pubKeyPath); err != nil {
		t.Fatalf("TrustKey() error: %v", err)
	}

	trusted, err := ks.LoadTrustedKey("remote-agent")
	if err != nil {
		t.Fatalf("LoadTrustedKey() error: %v", err)
	}

	original, _ := ks.LoadPublicKey("remote-agent")
	if !bytes.Equal(trusted, original) {
		t.Fatal("trusted key does not match original")
	}
}

func TestKeystoreTrustKey_InvalidFile(t *testing.T) {
	ks := NewKeystore(t.TempDir())

	// Write garbage to a file.
	bad := filepath.Join(t.TempDir(), "bad.pub")
	if err := os.WriteFile(bad, []byte("not a key"), 0o600); err != nil {
		t.Fatal(err)
	}

	err := ks.TrustKey("bad-agent", bad)
	if err == nil {
		t.Fatal("expected error for invalid key file")
	}
}

func TestKeystoreLoadTrustedKey_NotFound(t *testing.T) {
	ks := NewKeystore(t.TempDir())

	_, err := ks.LoadTrustedKey("nobody")
	if err == nil {
		t.Fatal("expected error for nonexistent trusted key")
	}
}

func TestKeystoreResolveVerifyKey_OwnKey(t *testing.T) {
	ks := NewKeystore(t.TempDir())

	pub, err := ks.GenerateAgent("self")
	if err != nil {
		t.Fatal(err)
	}

	key, err := ks.ResolveVerifyKey("self")
	resolved := key.Ed25519
	if err != nil {
		t.Fatalf("ResolveVerifyKey() error: %v", err)
	}
	if !bytes.Equal(pub, resolved) {
		t.Fatal("resolved key does not match own key")
	}
}

func TestKeystoreResolveVerifyKey_TrustedKey(t *testing.T) {
	ks := NewKeystore(t.TempDir())

	if _, err := ks.GenerateAgent("remote"); err != nil {
		t.Fatal(err)
	}
	pubPath := ks.PublicKeyPath("remote")

	// Trust the key, then remove the agent directory so only trusted remains.
	if err := ks.TrustKey("remote", pubPath); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(ks.agentDir("remote")); err != nil {
		t.Fatal(err)
	}

	_, err := ks.ResolveVerifyKey("remote")
	if err != nil {
		t.Fatalf("ResolveVerifyKey() should find trusted key: %v", err)
	}
}

func TestKeystoreAgentExists(t *testing.T) {
	ks := NewKeystore(t.TempDir())

	if ks.AgentExists("ghost") {
		t.Fatal("expected false for nonexistent agent")
	}

	if _, err := ks.GenerateAgent("exists"); err != nil {
		t.Fatal(err)
	}
	if !ks.AgentExists("exists") {
		t.Fatal("expected true for existing agent")
	}
}

func TestKeystoreListAgents(t *testing.T) {
	ks := NewKeystore(t.TempDir())

	// Empty at first.
	agents, err := ks.ListAgents()
	if err != nil {
		t.Fatal(err)
	}
	if len(agents) != 0 {
		t.Fatalf("expected 0 agents, got %d", len(agents))
	}

	// Generate two agents.
	if _, err := ks.GenerateAgent("bob"); err != nil {
		t.Fatal(err)
	}
	if _, err := ks.GenerateAgent("alice"); err != nil {
		t.Fatal(err)
	}

	agents, err = ks.ListAgents()
	if err != nil {
		t.Fatal(err)
	}

	// Should be sorted.
	if len(agents) != 2 || agents[0] != "alice" || agents[1] != "bob" {
		t.Fatalf("expected [alice bob], got %v", agents)
	}
}

func TestKeystoreListTrusted(t *testing.T) {
	ks := NewKeystore(t.TempDir())

	// Empty at first.
	trusted, err := ks.ListTrusted()
	if err != nil {
		t.Fatal(err)
	}
	if len(trusted) != 0 {
		t.Fatalf("expected 0 trusted, got %d", len(trusted))
	}

	// Generate and trust.
	if _, err := ks.GenerateAgent("peer"); err != nil {
		t.Fatal(err)
	}
	if err := ks.TrustKey("peer", ks.PublicKeyPath("peer")); err != nil {
		t.Fatal(err)
	}

	trusted, err = ks.ListTrusted()
	if err != nil {
		t.Fatal(err)
	}
	if len(trusted) != 1 || trusted[0] != "peer" {
		t.Fatalf("expected [peer], got %v", trusted)
	}
}

func TestKeystoreDirectoryPermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows uses NTFS ACLs not Unix mode bits; the dirPermission assertion is meaningless here")
	}
	base := t.TempDir()
	ks := NewKeystore(base)

	if _, err := ks.GenerateAgent("test"); err != nil {
		t.Fatal(err)
	}

	// MkdirAll requests 0750, but a stricter process umask may safely remove
	// group bits. Require owner access and reject group-write/world access.
	info, err := os.Stat(ks.agentDir("test"))
	if err != nil {
		t.Fatal(err)
	}
	perm := info.Mode().Perm()
	if perm&0o700 != 0o700 || perm&0o027 != 0 {
		t.Errorf("agent dir permissions = %04o, want owner rwx with no group-write/world access", perm)
	}
	for _, name := range []string{privateKeyFile, publicKeyFile} {
		info, err := os.Stat(filepath.Join(ks.agentDir("test"), name))
		if err != nil {
			t.Fatalf("stat %s: %v", name, err)
		}
		if got := info.Mode().Perm(); got != 0o600 {
			t.Errorf("%s permissions = %04o, want 0600", name, got)
		}
	}
}

func TestValidateAgentName(t *testing.T) {
	tests := []struct {
		name    string
		wantErr bool
	}{
		{"alice", false},
		{"bob-123", false},
		{"agent.v2", false},
		{"under_score", false},
		{"..", true},
		{".", true},
		{"my..agent", true},
		{"", true},
		{"has spaces", true},
		{"has/slash", true},
		{"special@char", true},
		// 65-char valid name fails because SanitizeAgentName truncates to 64.
		{"abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01234", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateAgentName(tt.name)
			if (err != nil) != tt.wantErr {
				t.Errorf("ValidateAgentName(%q) error = %v, wantErr %v", tt.name, err, tt.wantErr)
			}
		})
	}
}

func TestPrivateKeyPath(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	ks := NewKeystore(dir)
	got, err := ks.PrivateKeyPath("alice")
	if err != nil {
		t.Fatalf("PrivateKeyPath: %v", err)
	}
	want := filepath.Join(dir, "agents", "alice", "id_ed25519")
	if got != want {
		t.Fatalf("PrivateKeyPath = %q, want %q", got, want)
	}
	if _, err := ks.PrivateKeyPath("../escape"); err == nil {
		t.Fatal("PrivateKeyPath accepted a traversal name")
	}
}

func TestSanitizeAgentName(t *testing.T) {
	tests := []struct {
		input string
		want  string
	}{
		{"alice", "alice"},
		{"has spaces", "has_spaces"},
		{"special@char!", "special_char_"},
		// 70-char input should truncate to 64.
		{"abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01234567890", "abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01"},
	}

	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			got := SanitizeAgentName(tt.input)
			if got != tt.want {
				t.Errorf("SanitizeAgentName(%q) = %q, want %q", tt.input, got, tt.want)
			}
		})
	}
}

func TestKeystoreResolveVerifyKey_CorruptedKey(t *testing.T) {
	ks := NewKeystore(t.TempDir())

	// Generate a valid agent, then corrupt the public key file.
	if _, err := ks.GenerateAgent("corrupt"); err != nil {
		t.Fatal(err)
	}
	pubPath := ks.PublicKeyPath("corrupt")
	if err := os.WriteFile(filepath.Clean(pubPath), []byte("garbage"), 0o600); err != nil {
		t.Fatal(err)
	}

	// ResolveVerifyKey should return the corruption error, not silently
	// fall through to trusted keys (which also don't exist).
	_, err := ks.ResolveVerifyKey("corrupt")
	if err == nil {
		t.Fatal("expected error for corrupted key")
	}
}

func TestKeystoreLoadPrivateKey_PathTraversal(t *testing.T) {
	ks := NewKeystore(t.TempDir())

	// Attempting to load with path traversal characters should fail validation.
	_, err := ks.LoadPrivateKey("../../etc/shadow")
	if err == nil {
		t.Fatal("expected error for path traversal agent name")
	}
}

func TestKeystoreLoadPublicKey_PathTraversal(t *testing.T) {
	ks := NewKeystore(t.TempDir())

	_, err := ks.LoadPublicKey("../../../tmp/evil")
	if err == nil {
		t.Fatal("expected error for path traversal agent name")
	}
}

func TestKeystoreLoadTrustedKey_PathTraversal(t *testing.T) {
	ks := NewKeystore(t.TempDir())

	_, err := ks.LoadTrustedKey("../../exploit")
	if err == nil {
		t.Fatal("expected error for path traversal agent name")
	}
}

func TestKeystoreGenerateAgent_InvalidName(t *testing.T) {
	ks := NewKeystore(t.TempDir())

	_, err := ks.GenerateAgent("bad name!")
	if err == nil {
		t.Fatal("expected error for invalid agent name")
	}
}

func TestKeystoreForceGenerateAgent_InvalidName(t *testing.T) {
	ks := NewKeystore(t.TempDir())

	_, err := ks.ForceGenerateAgent("bad/name")
	if err == nil {
		t.Fatal("expected error for invalid agent name")
	}
}

func TestKeystoreTrustKey_InvalidName(t *testing.T) {
	ks := NewKeystore(t.TempDir())

	err := ks.TrustKey("bad name!", "/dev/null")
	if err == nil {
		t.Fatal("expected error for invalid agent name")
	}
}

func TestKeystoreTrustKey_NonexistentFile(t *testing.T) {
	ks := NewKeystore(t.TempDir())

	err := ks.TrustKey("agent", "/nonexistent/key.pub")
	if err == nil {
		t.Fatal("expected error for nonexistent file")
	}
}

func TestKeystoreAgentExists_InvalidName(t *testing.T) {
	ks := NewKeystore(t.TempDir())

	if ks.AgentExists("bad name!") {
		t.Fatal("expected false for invalid agent name")
	}
}

func TestKeystoreResolveVerifyKey_InvalidName(t *testing.T) {
	ks := NewKeystore(t.TempDir())

	_, err := ks.ResolveVerifyKey("bad name!")
	if err == nil {
		t.Fatal("expected error for invalid agent name")
	}
}

func TestKeystoreResolveVerifyKey_NotFound(t *testing.T) {
	ks := NewKeystore(t.TempDir())

	_, err := ks.ResolveVerifyKey("nobody")
	if err == nil {
		t.Fatal("expected error when key not found anywhere")
	}
}

func TestKeystoreListAgents_ReadError(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("os.Chmod 0o000 does not block directory reads on Windows (NTFS ACLs, not Unix mode bits)")
	}
	base := t.TempDir()
	ks := NewKeystore(base)

	// Create the agents directory, then make it unreadable.
	agentsDir := filepath.Join(base, agentsSubdir)
	if err := os.MkdirAll(agentsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(agentsDir, 0o000); err != nil { //nolint:gosec // test: intentionally restricting permissions
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(agentsDir, 0o700) }) //nolint:errcheck,gosec // best-effort cleanup

	_, err := ks.ListAgents()
	if err == nil {
		t.Fatal("expected error for unreadable agents directory")
	}
}

func TestKeystoreListAgents_NonDirEntries(t *testing.T) {
	base := t.TempDir()
	ks := NewKeystore(base)

	// Generate a real agent.
	if _, err := ks.GenerateAgent("real"); err != nil {
		t.Fatal(err)
	}

	// Create a stray file in the agents directory (non-directory entry).
	agentsDir := filepath.Join(base, agentsSubdir)
	strayFile := filepath.Join(agentsDir, "stray-file.txt")
	if err := os.WriteFile(strayFile, []byte("stray"), 0o600); err != nil {
		t.Fatal(err)
	}

	agents, err := ks.ListAgents()
	if err != nil {
		t.Fatal(err)
	}
	// Only the real directory should appear, not the stray file.
	if len(agents) != 1 || agents[0] != "real" {
		t.Fatalf("expected [real], got %v", agents)
	}
}

func TestKeystoreGenerateAgent_ReadOnlyBaseDir(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("os.Chmod 0o500 does not block directory writes on Windows (NTFS ACLs, not Unix mode bits)")
	}
	base := t.TempDir()
	ks := NewKeystore(base)

	// Make the base directory non-writable so MkdirAll fails.
	if err := os.Chmod(base, 0o500); err != nil { //nolint:gosec // test: intentionally restricting permissions
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(base, 0o700) }) //nolint:errcheck,gosec // best-effort cleanup

	_, err := ks.GenerateAgent("alice")
	if err == nil {
		t.Fatal("expected error for read-only base directory")
	}
}

func TestKeystoreListTrusted_ReadError(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("os.Chmod 0o000 does not block directory reads on Windows (NTFS ACLs, not Unix mode bits)")
	}
	base := t.TempDir()
	ks := NewKeystore(base)

	// Create the trusted_keys directory, then make it unreadable.
	trustedDir := filepath.Join(base, trustedSubdir)
	if err := os.MkdirAll(trustedDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(trustedDir, 0o000); err != nil { //nolint:gosec // test: intentionally restricting permissions
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(trustedDir, 0o700) }) //nolint:errcheck,gosec // best-effort cleanup

	_, err := ks.ListTrusted()
	if err == nil {
		t.Fatal("expected error for unreadable trusted directory")
	}
}

func TestKeystoreListTrusted_NonPubEntries(t *testing.T) {
	base := t.TempDir()
	ks := NewKeystore(base)

	// Generate and trust an agent.
	if _, err := ks.GenerateAgent("peer"); err != nil {
		t.Fatal(err)
	}
	if err := ks.TrustKey("peer", ks.PublicKeyPath("peer")); err != nil {
		t.Fatal(err)
	}

	// Create a stray non-.pub file in trusted_keys.
	trustedDir := filepath.Join(base, trustedSubdir)
	strayFile := filepath.Join(trustedDir, "notes.txt")
	if err := os.WriteFile(strayFile, []byte("stray"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Also create a subdirectory (should be skipped).
	if err := os.MkdirAll(filepath.Join(trustedDir, "subdir"), 0o700); err != nil {
		t.Fatal(err)
	}

	trusted, err := ks.ListTrusted()
	if err != nil {
		t.Fatal(err)
	}
	if len(trusted) != 1 || trusted[0] != "peer" {
		t.Fatalf("expected [peer], got %v", trusted)
	}
}

func TestKeystoreGenerateAgent_MkdirError(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("os.Chmod 0o500 does not block directory writes on Windows (NTFS ACLs, not Unix mode bits)")
	}
	// Make the base dir unwritable so MkdirAll fails inside generateAgent.
	base := t.TempDir()
	if err := os.Chmod(base, 0o500); err != nil { //nolint:gosec // intentionally restrictive for test
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(base, 0o700) }) //nolint:gosec // restore for cleanup

	ks := NewKeystore(base)
	_, err := ks.GenerateAgent("test-agent")
	if err == nil {
		t.Fatal("expected error for unwritable base directory")
	}
	if !strings.Contains(err.Error(), "creating agents directory") {
		t.Errorf("expected 'creating agents directory' error, got: %v", err)
	}
}

func TestKeystoreForceGenerateAgent_Success(t *testing.T) {
	base := t.TempDir()
	ks := NewKeystore(base)

	// Generate once.
	pub1, err := ks.GenerateAgent("myagent")
	if err != nil {
		t.Fatal(err)
	}

	// Force regenerate - should succeed and produce different key.
	pub2, err := ks.ForceGenerateAgent("myagent")
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(pub1, pub2) {
		t.Error("expected different key after force regenerate")
	}
}

func TestKeystoreTrustKey_InvalidKey(t *testing.T) {
	base := t.TempDir()
	ks := NewKeystore(base)

	// Create a file with invalid key data.
	badKey := filepath.Join(base, "bad.pub")
	if err := os.WriteFile(badKey, []byte("not a valid key"), 0o600); err != nil {
		t.Fatal(err)
	}

	err := ks.TrustKey("badagent", badKey)
	if err == nil {
		t.Fatal("expected error for invalid key data")
	}
}

func TestKeystoreTrustKey_MissingFile(t *testing.T) {
	base := t.TempDir()
	ks := NewKeystore(base)

	err := ks.TrustKey("agent", filepath.Join(base, "nonexistent.pub"))
	if err == nil {
		t.Fatal("expected error for nonexistent file")
	}
	if !strings.Contains(err.Error(), "reading public key") {
		t.Errorf("expected 'reading public key' error, got: %v", err)
	}
}

func TestKeystoreTrustKey_ReadOnlyBase(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("os.Chmod does not block directory writes on Windows (NTFS ACLs, not Unix mode bits)")
	}
	// TrustKey should fail when the keystore base dir is read-only
	// (MkdirAll for trusted/ subdir fails).
	base := t.TempDir()
	ks := NewKeystore(base)

	// Generate a valid key pair and save the public key.
	pub, _, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(base, "test.pub")
	if err := SavePublicKey(pub, keyPath); err != nil {
		t.Fatal(err)
	}

	// Make base dir read-only so MkdirAll("trusted/") fails.
	if err := os.Chmod(base, 0o500); err != nil { //nolint:gosec // intentionally restrictive for test
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(base, 0o700) }) //nolint:gosec // restore

	err = ks.TrustKey("test-agent", keyPath)
	if err == nil {
		t.Fatal("expected error for read-only base directory")
	}
}

func TestKeystoreGenerateAgent_SymlinkContainment(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("os.Symlink on Windows requires SeCreateSymbolicLinkPrivilege which non-admin shells lack")
	}
	base := t.TempDir()
	outside := t.TempDir()
	ks := NewKeystore(base)

	// Create the agents/ directory so we can plant a symlink inside it.
	agentsDir := filepath.Join(base, "agents")
	if err := os.MkdirAll(agentsDir, 0o750); err != nil {
		t.Fatal(err)
	}

	// Symlink agents/evil -> outside directory.
	if err := os.Symlink(outside, filepath.Join(agentsDir, "evil")); err != nil {
		t.Fatal(err)
	}

	// GenerateAgent should refuse because resolved path is outside keystore.
	_, err := ks.ForceGenerateAgent("evil")
	if err == nil {
		t.Fatal("expected containment error for symlinked agent directory")
	}
	if !strings.Contains(err.Error(), "containment") {
		t.Fatalf("expected containment error, got: %v", err)
	}

	// Verify no key was written to the outside directory.
	entries, err := os.ReadDir(outside)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("key was written outside keystore: %v", entries)
	}
}

func TestKeystoreLoadPrivateKey_SymlinkContainment(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("os.Symlink on Windows requires SeCreateSymbolicLinkPrivilege which non-admin shells lack")
	}
	base := t.TempDir()
	outside := t.TempDir()
	ks := NewKeystore(base)

	// Create agents/ and symlink agents/evil -> outside.
	agentsDir := filepath.Join(base, "agents")
	if err := os.MkdirAll(agentsDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(agentsDir, "evil")); err != nil {
		t.Fatal(err)
	}

	_, err := ks.LoadPrivateKey("evil")
	if err == nil {
		t.Fatal("expected containment error for symlinked agent directory")
	}
	if !strings.Contains(err.Error(), "containment") {
		t.Fatalf("expected containment error, got: %v", err)
	}
}

func TestKeystoreGenerateAgent_SymlinkedParentContainment(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("os.Symlink on Windows requires SeCreateSymbolicLinkPrivilege which non-admin shells lack")
	}
	base := t.TempDir()
	outside := t.TempDir()
	ks := NewKeystore(base)

	// Symlink the entire agents/ directory to an external location.
	// This tests that containment catches a symlinked parent, not
	// just a symlinked leaf agent directory.
	if err := os.Symlink(outside, filepath.Join(base, "agents")); err != nil {
		t.Fatal(err)
	}

	_, err := ks.ForceGenerateAgent("victim")
	if err == nil {
		t.Fatal("expected containment error for symlinked agents/ parent")
	}
	if !strings.Contains(err.Error(), "containment") {
		t.Fatalf("expected containment error, got: %v", err)
	}

	// Verify no directory was created outside the keystore.
	entries, err := os.ReadDir(outside)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("directory created outside keystore via symlinked parent: %v", entries)
	}
}
