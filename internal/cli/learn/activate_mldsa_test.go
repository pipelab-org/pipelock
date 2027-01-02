// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package learn

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/contract"
	contractstore "github.com/luckyPipewrench/pipelock/internal/contract/store"
	"github.com/luckyPipewrench/pipelock/internal/pqsig"
	"github.com/luckyPipewrench/pipelock/internal/signing"
)

func TestLearnMLDSARollback(t *testing.T) {
	fixture := newLifecycleTestFixture(t)
	contractHash := fixture.putContract(t, "agent-a")
	classical := fixture.promoteFlags(contractHash, "agent-a", filepath.Join(fixture.root, "classical.jsonl"))
	classical.dualControlFrom = "activation-secondary"
	if err := runPromote(lifecycleTestCmd(nil, nil), classical); err != nil {
		t.Fatal(err)
	}
	original := fixture.latestAccepted(t)
	rawBefore, err := os.ReadFile(original.AcceptedPath)
	if err != nil {
		t.Fatal(err)
	}

	rootPin, partnerPaths := enrollLifecyclePartners(t, fixture)
	receiptDir := t.TempDir()
	common := []string{
		"--contract-store", fixture.storeDir, "--roster", fixture.rosterPath, "--roster-root-fingerprint", fixture.rootFingerprint,
		"--mldsa-root-public-key", rootPin, "--legacy-manifest-hash", original.ManifestHash, "--keystore", fixture.keystoreDir,
		"--activation-key", "activation-primary", "--activation-mldsa-key", partnerPaths[0],
		"--dual-control-from", "activation-secondary", "--receipt-out", filepath.Join(receiptDir, "rollback.jsonl"), "--deterministic",
	}
	rollbackArgs := append(append([]string{}, common...), "--to", original.ManifestHash)
	for _, tc := range []struct {
		name     string
		wrongKey []string
		want     string
	}{
		{name: "missing secondary", want: "requires its pinned ML-DSA partner key file"},
		{name: "wrong secondary", wrongKey: []string{"--dual-control-mldsa-key", partnerPaths[0]}, want: "does not match the roster"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := rollbackCmd()
			cmd.SetArgs(append(append([]string{}, rollbackArgs...), tc.wrongKey...))
			cmd.SetOut(new(bytes.Buffer))
			cmd.SetErr(new(bytes.Buffer))
			if err := cmd.Execute(); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("rollback = %v, want %q", err, tc.want)
			}
			files, err := os.ReadDir(receiptDir)
			if err != nil || len(files) != 0 {
				t.Fatalf("partner preflight wrote files: %v, %v", files, err)
			}
		})
	}

	// Promote through the migrated store first, then roll back to the original
	// classical generation. Both commands must generate two partner proofs.
	cmd := promoteCmd()
	promoteArgs := append(append([]string{}, common...), "--dual-control-mldsa-key", partnerPaths[1],
		"--contract", contractHash, "--selector", "agent-a", "--receipt-out", filepath.Join(receiptDir, "promote.jsonl"))
	cmd.SetArgs(promoteArgs)
	cmd.SetOut(new(bytes.Buffer))
	cmd.SetErr(new(bytes.Buffer))
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	cmd = rollbackCmd()
	cmd.SetArgs(append(rollbackArgs, "--dual-control-mldsa-key", partnerPaths[1]))
	cmd.SetOut(new(bytes.Buffer))
	cmd.SetErr(new(bytes.Buffer))
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}

	roster, err := signing.LoadRosterWithMLDSA(fixture.rosterPath, fixture.rootFingerprint, rootPin)
	if err != nil {
		t.Fatal(err)
	}
	state, err := contractstore.New(fixture.storeDir).LatestAccepted(contractstore.Options{
		Roster: roster, Environment: fixture.env, LegacyManifestHash: original.ManifestHash, Now: lifecycleTestNow,
	})
	if err != nil {
		t.Fatal(err)
	}
	env := state.Envelope
	if env.Body.Generation != 3 || env.Body.RollbackTarget != original.ManifestHash || len(env.Signatures) != 2 ||
		env.Signatures[0].MLDSASignature == "" || env.Signatures[1].MLDSASignature == "" {
		t.Fatalf("rollback generation = %d, target = %q, signature entries = %d", env.Body.Generation, env.Body.RollbackTarget, len(env.Signatures))
	}
	rawAfter, err := os.ReadFile(original.AcceptedPath)
	if err != nil || !bytes.Equal(rawAfter, rawBefore) {
		t.Fatalf("original manifest changed: %v", err)
	}
	type classicalEnvelope struct {
		Body       contract.ActiveManifest `json:"body"`
		Signatures []struct {
			KeyID      string `json:"key_id"`
			Principal  string `json:"principal"`
			KeyPurpose string `json:"key_purpose"`
			Algorithm  string `json:"algorithm"`
			Signature  string `json:"signature"`
		} `json:"signatures"`
	}
	var oldReader classicalEnvelope
	if err := contract.DecodeStrictJSON(rawBefore, &oldReader); err != nil {
		t.Fatalf("classical envelope changed encoding: %v", err)
	}
	if err := contract.DecodeStrictJSON(mustJSON(t, env), &oldReader); !errors.Is(err, contract.ErrUnknownField) {
		t.Fatalf("old manifest schema read a dual envelope: %v", err)
	}
}

func enrollLifecyclePartners(t *testing.T, fixture lifecycleTestFixture) (string, [2]string) {
	t.Helper()
	rootPath := filepath.Join(fixture.root, "roster-root.mldsa")
	rootPin, err := pqsig.GenerateKeyFile(rootPath, signing.PurposeRosterRoot.String())
	if err != nil {
		t.Fatal(err)
	}
	rootPartner, err := pqsig.LoadKeyFile(rootPath, signing.PurposeRosterRoot.String())
	if err != nil {
		t.Fatal(err)
	}
	body := fixture.roster.Body
	body.Keys = append([]contract.KeyInfo(nil), body.Keys...)
	body.Keys[0].MLDSAPublicKeyHex = rootPin
	signers := [2]string{"activation-primary", "activation-secondary"}
	var paths [2]string
	for i, signer := range signers {
		paths[i] = filepath.Join(fixture.root, signer+".mldsa")
		pin, err := pqsig.GenerateKeyFile(paths[i], signing.PurposeContractActivationSigning.String())
		if err != nil {
			t.Fatal(err)
		}
		body.Keys[i+1].MLDSAPublicKeyHex = pin
	}
	preimage, err := body.SignablePreimage()
	if err != nil {
		t.Fatal(err)
	}
	proof, err := signing.DomainKeyRoster.Sign(rootPartner, preimage)
	if err != nil {
		t.Fatal(err)
	}
	root := mustLoadPrivateKey(t, signing.NewKeystore(fixture.keystoreDir), "roster-root")
	roster := contract.RosterEnvelope{
		Body: body, Signature: "ed25519:" + hex.EncodeToString(ed25519.Sign(root, preimage)), MLDSASignature: proof,
	}
	if err := os.WriteFile(fixture.rosterPath, mustJSON(t, roster), 0o600); err != nil {
		t.Fatal(err)
	}
	return rootPin, paths
}

func TestLearnMLDSAForget(t *testing.T) {
	fixture := newLifecycleTestFixture(t)
	rootPin, partnerPaths := enrollLifecyclePartners(t, fixture)
	body := testRatifyContract()
	body.Rules = []contract.Rule{
		testRule("r-remove", "api.vendor.example", "/remove"),
		testRule("r-keep", "api.vendor.example", "/keep"),
	}
	candidate := writeCandidateEnvelope(t, fixture.root, body)
	_, original, err := loadCandidateEnvelope(candidate)
	if err != nil {
		t.Fatal(err)
	}
	storeDir := t.TempDir()
	out := filepath.Join(fixture.root, "reduced.yaml")
	cmd := forgetCmd()
	cmd.SetArgs([]string{
		"--candidate", candidate, "--rule-id", "r-remove", "--reason", "withdrawal",
		"--out", out, "--tombstone-dir", filepath.Join(storeDir, "tombstones"),
		"--keystore", fixture.keystoreDir, "--compile-key-agent", "compile-primary",
		"--activation-key", "activation-primary", "--activation-mldsa-key", partnerPaths[0],
		"--roster", fixture.rosterPath, "--roster-root-fingerprint", fixture.rootFingerprint,
		"--mldsa-root-public-key", rootPin,
	})
	cmd.SetOut(new(bytes.Buffer))
	cmd.SetErr(new(bytes.Buffer))
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	roster, err := signing.LoadRosterWithMLDSA(fixture.rosterPath, fixture.rootFingerprint, rootPin)
	if err != nil {
		t.Fatal(err)
	}
	tombstone, found, err := contractstore.New(storeDir).LoadTombstone(original.Body.ContractHash,
		contractstore.Options{Roster: roster})
	if err != nil || !found || tombstone.MLDSASignature == "" {
		t.Fatalf("withdrawal proof found = %v, verification = %v", found, err)
	}
}

func TestLearnForgetRefusesAKeyTheRosterDoesNotName(t *testing.T) {
	fixture := newLifecycleTestFixture(t)
	rootPin, partnerPaths := enrollLifecyclePartners(t, fixture)
	body := testRatifyContract()
	body.Rules = []contract.Rule{
		testRule("r-remove", "api.vendor.example", "/remove"),
		testRule("r-keep", "api.vendor.example", "/keep"),
	}
	candidate := writeCandidateEnvelope(t, fixture.root, body)
	if _, err := signing.NewKeystore(fixture.keystoreDir).ForceGenerateAgent("activation-primary"); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(fixture.root, "reduced.yaml")
	tombstones := filepath.Join(t.TempDir(), "tombstones")
	cmd := forgetCmd()
	cmd.SetArgs([]string{
		"--candidate", candidate, "--rule-id", "r-remove", "--reason", "withdrawal",
		"--out", out, "--tombstone-dir", tombstones,
		"--keystore", fixture.keystoreDir, "--compile-key-agent", "compile-primary",
		"--activation-key", "activation-primary", "--activation-mldsa-key", partnerPaths[0],
		"--roster", fixture.rosterPath, "--roster-root-fingerprint", fixture.rootFingerprint,
		"--mldsa-root-public-key", rootPin,
	})
	cmd.SetOut(new(bytes.Buffer))
	cmd.SetErr(new(bytes.Buffer))
	if err := cmd.Execute(); err == nil || !strings.Contains(err.Error(), "Ed25519 key does not match the roster") {
		t.Fatalf("error = %v, want a refusal naming the roster", err)
	}
	for _, path := range []string{out, tombstones} {
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s: stat = %v, want nothing written", path, err)
		}
	}
}
