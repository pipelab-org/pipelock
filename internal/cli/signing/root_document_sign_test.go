// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package signing

import (
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/pqsig"
	domsigning "github.com/luckyPipewrench/pipelock/internal/signing"
)

type ceremonyKey struct {
	path, public, fingerprint string
	partnerPath, partnerPin   string
}

func generateCeremonyKey(t *testing.T, purpose domsigning.KeyPurpose) ceremonyKey {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "root.json")
	runSigningCommand(t, "key", "generate", "--purpose", string(purpose), "--out", path)
	_, pub, priv, err := loadKeyFile(path, purpose)
	if err != nil {
		t.Fatal(err)
	}
	clear(priv)
	fingerprint, err := domsigning.Fingerprint(pub)
	if err != nil {
		t.Fatal(err)
	}
	partnerPath := filepath.Join(dir, "root.mldsa.json")
	partnerPin, err := pqsig.GenerateKeyFile(partnerPath, string(purpose))
	if err != nil {
		t.Fatal(err)
	}
	return ceremonyKey{path, hex.EncodeToString(pub), fingerprint, partnerPath, partnerPin}
}

func runSigningCommand(t *testing.T, args ...string) {
	t.Helper()
	cmd := SigningSubtreeCmd()
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)
	cmd.SetArgs(args)
	if err := cmd.Execute(); err != nil {
		t.Fatalf("%s %s: %v", args[0], args[1], err)
	}
}

func writeCeremonyBody(t *testing.T, path string, body any) {
	t.Helper()
	data, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestMLDSARootCeremonyCLI(t *testing.T) {
	t.Run("transition", func(t *testing.T) {
		oldRoot := generateCeremonyKey(t, domsigning.PurposeRosterRoot)
		newRoot := generateCeremonyKey(t, domsigning.PurposeRosterRoot)
		dir := t.TempDir()
		body, out := filepath.Join(dir, "body.json"), filepath.Join(dir, "transition.json")
		writeCeremonyBody(t, body, domsigning.RootTransitionBody{
			SchemaVersion: 1, RootKind: domsigning.RootKindRoster,
			OldFingerprint: oldRoot.fingerprint, NewFingerprint: newRoot.fingerprint,
			EffectiveAt: time.Now().UTC().Format(time.RFC3339), Reason: "scheduled rotation",
		})
		runSigningCommand(t, "transition", "sign", "--body", body, "--out", out,
			"--old-signing-key", oldRoot.path, "--new-signing-key", newRoot.path,
			"--old-mldsa-signing-key", oldRoot.partnerPath, "--new-mldsa-signing-key", newRoot.partnerPath)
		runSigningCommand(t, "transition", "verify", "--path", out, "--pinned", oldRoot.fingerprint,
			"--old-pubkey", oldRoot.public, "--new-pubkey", newRoot.public,
			"--old-mldsa-public-key", oldRoot.partnerPin, "--new-mldsa-public-key", newRoot.partnerPin)
	})
	t.Run("transition uppercase new_mldsa_public_key_hex", func(t *testing.T) {
		oldRoot := generateCeremonyKey(t, domsigning.PurposeRosterRoot)
		newRoot := generateCeremonyKey(t, domsigning.PurposeRosterRoot)
		dir := t.TempDir()
		body, out := filepath.Join(dir, "body.json"), filepath.Join(dir, "transition.json")
		writeCeremonyBody(t, body, domsigning.RootTransitionBody{
			SchemaVersion: 1, RootKind: domsigning.RootKindRoster,
			OldFingerprint: oldRoot.fingerprint, NewFingerprint: newRoot.fingerprint,
			NewMLDSAPublicKeyHex: strings.ToUpper(newRoot.partnerPin),
			EffectiveAt:          time.Now().UTC().Format(time.RFC3339), Reason: "scheduled rotation",
		})
		runSigningCommand(t, "transition", "sign", "--body", body, "--out", out,
			"--old-signing-key", oldRoot.path, "--new-signing-key", newRoot.path,
			"--old-mldsa-signing-key", oldRoot.partnerPath, "--new-mldsa-signing-key", newRoot.partnerPath)
		runSigningCommand(t, "transition", "verify", "--path", out, "--pinned", oldRoot.fingerprint,
			"--old-pubkey", oldRoot.public, "--new-pubkey", newRoot.public,
			"--old-mldsa-public-key", strings.ToUpper(oldRoot.partnerPin), "--new-mldsa-public-key", strings.ToUpper(newRoot.partnerPin))
	})
	t.Run("roster build refuses unpaired alias", func(t *testing.T) {
		root := generateCeremonyKey(t, domsigning.PurposeRosterRoot)
		act := generateCeremonyKey(t, domsigning.PurposeContractActivationSigning)
		dir := t.TempDir()
		out := filepath.Join(dir, "roster.json")
		cmd := SigningSubtreeCmd()
		cmd.SetOut(io.Discard)
		cmd.SetErr(io.Discard)
		cmd.SetArgs([]string{
			"roster", "build",
			"--root", root.path,
			"--mldsa-root-key", root.partnerPath,
			"--include", "id=act-alice,key=" + act.path + ",purpose=contract-activation-signing,role=alice,mldsa=" + act.partnerPin,
			"--include", "id=act-alias,key=" + act.path + ",purpose=contract-activation-signing,role=bob",
			"--out", out,
		})
		if err := cmd.Execute(); err == nil {
			t.Fatal("roster build accepted an unpaired alias of a paired Ed25519 key")
		}
		if _, err := os.Stat(out); !os.IsNotExist(err) {
			t.Fatalf("roster build wrote output after refusing unpaired alias: %v", err)
		}
	})
	t.Run("recovery", func(t *testing.T) {
		root := generateCeremonyKey(t, domsigning.PurposeRecoveryRoot)
		dir := t.TempDir()
		body, out := filepath.Join(dir, "body.json"), filepath.Join(dir, "recovery.json")
		now := time.Now().UTC()
		writeCeremonyBody(t, body, domsigning.RecoveryAuthorizationBody{
			SchemaVersion: 1, TargetRosterHash: testSubtreeRecoveryTargetHash,
			IssuedAt: now.Add(-time.Minute).Format(time.RFC3339), ExpiresAt: now.Add(time.Minute).Format(time.RFC3339),
			Reason: "restore roster", OperatorIdentity: "ops@example.com",
		})
		runSigningCommand(t, "recovery", "sign", "--body", body, "--out", out, "--signing-key", root.path, "--mldsa-signing-key", root.partnerPath)
		runSigningCommand(t, "recovery", "verify", "--path", out, "--recovery-pubkey", root.public,
			"--pinned-fingerprint", root.fingerprint, "--expected-target-roster-hash", testSubtreeRecoveryTargetHash,
			"--mldsa-root-public-key", root.partnerPin)
	})
	t.Run("recovery rejects impossible lifetimes", func(t *testing.T) {
		root := generateCeremonyKey(t, domsigning.PurposeRecoveryRoot)
		now := time.Now().UTC()
		for _, tc := range []struct {
			name    string
			expires time.Time
		}{
			{name: "equal", expires: now},
			{name: "before", expires: now.Add(-time.Minute)},
			{name: "exceeds max", expires: now.Add(time.Hour + time.Second)},
		} {
			t.Run(tc.name, func(t *testing.T) {
				dir := t.TempDir()
				body, out := filepath.Join(dir, "body.json"), filepath.Join(dir, "recovery.json")
				writeCeremonyBody(t, body, domsigning.RecoveryAuthorizationBody{
					SchemaVersion: 1, TargetRosterHash: testSubtreeRecoveryTargetHash,
					IssuedAt: now.Format(time.RFC3339), ExpiresAt: tc.expires.Format(time.RFC3339),
					Reason: "restore roster", OperatorIdentity: "ops@example.com",
				})
				cmd := SigningSubtreeCmd()
				cmd.SetOut(io.Discard)
				cmd.SetErr(io.Discard)
				cmd.SetArgs([]string{"recovery", "sign", "--body", body, "--out", out, "--signing-key", root.path, "--mldsa-signing-key", root.partnerPath})
				if err := cmd.Execute(); err == nil {
					t.Fatalf("recovery sign accepted %s lifetime", tc.name)
				}
				if _, err := os.Stat(out); !os.IsNotExist(err) {
					t.Fatalf("recovery sign wrote output after refusing %s lifetime: %v", tc.name, err)
				}
			})
		}
	})
}
