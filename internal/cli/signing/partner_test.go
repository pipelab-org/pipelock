// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package signing

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

func TestKeygenMLDSAUnreadableLonePrivateNamesForce(t *testing.T) {
	owner := t.TempDir()
	const agent = "signer"
	run := func(args ...string) (string, error) {
		var out bytes.Buffer
		cmd := KeygenCmd()
		cmd.SetOut(&out)
		cmd.SetErr(&out)
		cmd.SetArgs(args)
		err := cmd.Execute()
		return out.String(), err
	}
	if out, err := run(agent, "--mldsa", "--keystore", owner); err != nil {
		t.Fatalf("keygen --mldsa: %v\n%s", err, out)
	}
	agentDir := filepath.Join(owner, "agents", agent)
	pubPath := filepath.Join(agentDir, "id_ed25519.pub")
	before, err := os.ReadFile(filepath.Clean(pubPath))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(agentDir, "id_mldsa87.pub")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(agentDir, "id_mldsa87"), []byte("{bad"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := run(agent, "--mldsa", "--keystore", owner)
	if err == nil || !strings.Contains(err.Error(), "--force") || strings.Contains(err.Error(), "--mldsa") {
		t.Fatalf("keygen --mldsa on an unreadable private half: %v\n%s", err, out)
	}
	after, err := os.ReadFile(filepath.Clean(pubPath))
	if err != nil || string(after) != string(before) {
		t.Fatalf("refused keygen --mldsa replaced the Ed25519 public key: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(agentDir, "id_mldsa87.pub")); err == nil {
		t.Fatal("refused keygen --mldsa wrote an ML-DSA public key")
	}
	if out, err := run(agent, "--force", "--keystore", owner); err != nil {
		t.Fatalf("keygen --force: %v\n%s", err, out)
	}
}

func TestKeygenMLDSARecoversInterruptedAgent(t *testing.T) {
	owner := t.TempDir()
	const agent = "signer"
	run := func(args ...string) (string, error) {
		var out bytes.Buffer
		cmd := KeygenCmd()
		cmd.SetOut(&out)
		cmd.SetErr(&out)
		cmd.SetArgs(args)
		err := cmd.Execute()
		return out.String(), err
	}
	if out, err := run(agent, "--keystore", owner); err != nil {
		t.Fatalf("keygen: %v\n%s", err, out)
	}
	agentDir := filepath.Join(owner, "agents", agent)
	pubPath := filepath.Join(agentDir, "id_ed25519.pub")
	before, err := os.ReadFile(filepath.Clean(pubPath))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(agentDir, filepath.Join(owner, "agents", ".pipelock-backup@"+agent)); err != nil {
		t.Fatal(err)
	}
	out, err := run(agent, "--mldsa", "--keystore", owner)
	if err != nil || !strings.Contains(out, "ML-DSA key added") {
		t.Fatalf("keygen --mldsa after an interrupted replacement: %v\n%s", err, out)
	}
	after, err := os.ReadFile(filepath.Clean(pubPath))
	if err != nil || string(after) != string(before) {
		t.Fatalf("recovered keygen replaced the Ed25519 public key: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(agentDir, "id_mldsa87")); err != nil {
		t.Fatalf("ML-DSA private key: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(agentDir, "id_mldsa87.pub")); err != nil {
		t.Fatalf("ML-DSA public key: %v", err)
	}
}

func TestPartnerKeyCommands(t *testing.T) {
	owner, verifier, work := t.TempDir(), t.TempDir(), t.TempDir()
	run := func(cmd *cobra.Command, args ...string) (string, error) {
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetErr(&out)
		cmd.SetArgs(args)
		err := cmd.Execute()
		return out.String(), err
	}
	must := func(want string, cmd *cobra.Command, args ...string) string {
		t.Helper()
		out, err := run(cmd, args...)
		if err != nil || !strings.Contains(out, want) {
			t.Fatalf("%v: %v\n%s", args, err, out)
		}
		return out
	}
	file := filepath.Join(work, "file")
	if err := os.WriteFile(file, []byte("content"), 0o600); err != nil {
		t.Fatal(err)
	}
	const agent = "signer"
	out := must("Key pair generated", KeygenCmd(), agent, "--keystore", owner)
	if strings.Contains(out, "mldsa") {
		t.Fatalf("a plain key mentions ML-DSA: %s", out)
	}
	must("(ed25519)", SignCmd(), file, "--agent", agent, "--keystore", owner)
	must("--mldsa-key", KeygenCmd(), agent, "--mldsa", "--keystore", owner)
	must("already has an ML-DSA key", KeygenCmd(), agent, "--mldsa", "--keystore", owner)
	if out, err := run(VerifyCmd(), file, "--agent", agent, "--keystore", owner); err == nil {
		t.Fatalf("verified a file with one signature: %s", out)
	}
	must("(ed25519 and ml-dsa-87)", SignCmd(), file, "--agent", agent, "--keystore", owner)
	must("signatures: ed25519 and ml-dsa-87", VerifyCmd(), file, "--agent", agent, "--keystore", owner)

	dir := filepath.Join(owner, "agents", agent)
	ed, pq := filepath.Join(dir, "id_ed25519.pub"), filepath.Join(dir, "id_mldsa87.pub")
	must("Trusted agent", TrustCmd(), agent, ed, "--keystore", verifier)
	must("signatures: ed25519)", VerifyCmd(), file, "--agent", agent, "--keystore", verifier)
	must("Trusted agent", TrustCmd(), agent, ed, "--mldsa-key", pq, "--keystore", verifier)
	must("Its ML-DSA key is unchanged", TrustCmd(), agent, ed, "--keystore", verifier)
	must("signatures: ed25519 and ml-dsa-87", VerifyCmd(), file, "--agent", agent, "--keystore", verifier)
	if _, err := run(TrustCmd(), agent, ed, "--mldsa-key", ed, "--keystore", verifier); err == nil {
		t.Fatal("trusted an Ed25519 key as ML-DSA")
	}
	// An explicit empty --mldsa-key must fail closed, never silently trust Ed25519-only.
	freshVerifier := t.TempDir()
	if _, err := run(TrustCmd(), agent, ed, "--mldsa-key", "", "--keystore", freshVerifier); err == nil {
		t.Fatal("accepted an empty --mldsa-key and trusted Ed25519-only")
	}
	if _, err := run(VerifyCmd(), file, "--agent", agent, "--keystore", freshVerifier); err == nil {
		t.Fatal("empty --mldsa-key left the agent trusted")
	}
	if err := os.Remove(file + ".sig.mldsa"); err != nil {
		t.Fatal(err)
	}
	if out, err := run(VerifyCmd(), file, "--agent", agent, "--keystore", verifier); err == nil || !strings.Contains(out, "FAILED") {
		t.Fatalf("verified without the second signature: %v\n%s", err, out)
	}
	// Regenerating keeps the agent on both signatures.
	must("--mldsa-key", KeygenCmd(), agent, "--force", "--keystore", owner)
	// A lost Ed25519 public half must not look like a finished ML-DSA key.
	if err := os.Remove(ed); err != nil {
		t.Fatal(err)
	}
	if out, err := run(KeygenCmd(), agent, "--mldsa", "--keystore", owner); err == nil || !strings.Contains(err.Error(), "--force") {
		t.Fatalf("keygen --mldsa with no Ed25519 public key: %v\n%s", err, out)
	}
	must("--mldsa-key", KeygenCmd(), agent, "--force", "--keystore", owner)
	// A lost ML-DSA private half must not exit 0 or report an existing ML-DSA key.
	if err := os.Remove(filepath.Join(dir, "id_mldsa87")); err != nil {
		t.Fatal(err)
	}
	if out, err := run(KeygenCmd(), agent, "--mldsa", "--keystore", owner); err == nil || !strings.Contains(err.Error(), "--force") {
		t.Fatalf("keygen --mldsa with no ML-DSA private key: %v\n%s", err, out)
	}
	if out, err := run(SignCmd(), file, "--agent", agent, "--keystore", owner); err == nil || !strings.Contains(err.Error(), "--force") {
		t.Fatalf("sign with no ML-DSA private key: %v\n%s", err, out)
	}
	must("--mldsa-key", KeygenCmd(), agent, "--force", "--keystore", owner)
	// Ordinary Ed25519-only agent: losing id_ed25519 must not let keygen overwrite id_ed25519.pub without --force.
	plainOwner := t.TempDir()
	must("Key pair generated", KeygenCmd(), "plain", "--keystore", plainOwner)
	plainPub := filepath.Join(plainOwner, "agents", "plain", "id_ed25519.pub")
	plainPubBefore, err := os.ReadFile(filepath.Clean(plainPub))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(plainOwner, "agents", "plain", "id_ed25519")); err != nil {
		t.Fatal(err)
	}
	if out, err := run(KeygenCmd(), "plain", "--keystore", plainOwner); err == nil || !strings.Contains(err.Error(), "--force") {
		t.Fatalf("keygen without --force overwrote surviving Ed25519 pub: %v\n%s", err, out)
	}
	if out, err := run(KeygenCmd(), "plain", "--mldsa", "--keystore", plainOwner); err == nil || !strings.Contains(err.Error(), "--force") {
		t.Fatalf("keygen --mldsa without --force overwrote surviving Ed25519 pub: %v\n%s", err, out)
	}
	plainPubAfter, err := os.ReadFile(filepath.Clean(plainPub))
	if err != nil || string(plainPubAfter) != string(plainPubBefore) {
		t.Fatalf("refused keygen altered surviving Ed25519 pub: %v", err)
	}
	// Creating a brand-new agent with --mldsa and force-upgrading a plain agent with --force --mldsa.
	must("--mldsa-key", KeygenCmd(), "fresh-pq", "--mldsa", "--keystore", owner)
	must("Key pair generated", KeygenCmd(), "upgrade-pq", "--keystore", owner)
	must("--mldsa-key", KeygenCmd(), "upgrade-pq", "--force", "--mldsa", "--keystore", owner)

	workspace := filepath.Join(work, "workspace")
	if err := os.MkdirAll(workspace, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workspace, "a"), []byte("a"), 0o600); err != nil {
		t.Fatal(err)
	}
	must("Manifest signed", IntegrityCmd(), "init", workspace, "--sign", "--agent", agent, "--keystore", owner)
	must("All files match", IntegrityCmd(), "check", workspace, "--verify", "--agent", agent, "--keystore", owner)
	if err := os.Remove(filepath.Join(workspace, ".integrity-manifest.json.sig.mldsa")); err != nil {
		t.Fatal(err)
	}
	if _, err := run(IntegrityCmd(), "check", workspace, "--verify", "--agent", agent, "--keystore", owner); err == nil {
		t.Fatal("trusted a manifest without the second signature")
	}
}

func TestTrustInspectsTrustedKeysNotOwnAgent(t *testing.T) {
	local, remote := t.TempDir(), t.TempDir()
	run := func(cmd *cobra.Command, args ...string) (string, error) {
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetErr(&out)
		cmd.SetArgs(args)
		err := cmd.Execute()
		return out.String(), err
	}
	if out, err := run(KeygenCmd(), "alice", "--mldsa", "--keystore", local); err != nil {
		t.Fatalf("local keygen: %v\n%s", err, out)
	}
	if out, err := run(KeygenCmd(), "remote", "--keystore", remote); err != nil {
		t.Fatalf("remote keygen: %v\n%s", err, out)
	}
	remotePub := filepath.Join(remote, "agents", "remote", "id_ed25519.pub")
	out, err := run(TrustCmd(), "alice", remotePub, "--keystore", local)
	if err != nil {
		t.Fatalf("trust with own ML-DSA agent present: %v\n%s", err, out)
	}
	if strings.Contains(out, "ML-DSA key is unchanged") {
		t.Fatalf("trust falsely reported own agent's ML-DSA key as trusted key:\n%s", out)
	}
	if err := os.Remove(filepath.Join(local, "agents", "alice", "id_mldsa87.pub")); err != nil {
		t.Fatal(err)
	}
	if out, err := run(TrustCmd(), "alice", remotePub, "--keystore", local); err != nil {
		t.Fatalf("trust failed because own agent key was damaged: %v\n%s", err, out)
	}
}
