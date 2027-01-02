// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package signing

import (
	"encoding/hex"
	"encoding/json"
	"errors"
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

func runSigningCommandErr(args ...string) error {
	cmd := SigningSubtreeCmd()
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)
	cmd.SetArgs(args)
	return cmd.Execute()
}

func TestMLDSARootCeremonyCLIErrorAndControlPaths(t *testing.T) {
	t.Run("recovery accepts exact 1h and future lifetimes", func(t *testing.T) {
		root := generateCeremonyKey(t, domsigning.PurposeRecoveryRoot)
		now := time.Now().UTC()
		for _, tc := range []struct {
			name   string
			issued time.Time
			exp    time.Time
		}{
			{name: "exact one hour", issued: now, exp: now.Add(time.Hour)},
			{name: "future interval", issued: now.Add(24 * time.Hour), exp: now.Add(24*time.Hour + 30*time.Minute)},
		} {
			t.Run(tc.name, func(t *testing.T) {
				dir := t.TempDir()
				body, out := filepath.Join(dir, "body.json"), filepath.Join(dir, "recovery.json")
				writeCeremonyBody(t, body, domsigning.RecoveryAuthorizationBody{
					SchemaVersion: 1, TargetRosterHash: testSubtreeRecoveryTargetHash,
					IssuedAt: tc.issued.Format(time.RFC3339), ExpiresAt: tc.exp.Format(time.RFC3339),
					Reason: "restore roster", OperatorIdentity: "ops@example.com",
				})
				runSigningCommand(t, "recovery", "sign", "--body", body, "--out", out, "--signing-key", root.path, "--mldsa-signing-key", root.partnerPath)
				if _, err := os.Stat(out); err != nil {
					t.Fatalf("expected signed output file for %s: %v", tc.name, err)
				}
			})
		}
	})

	t.Run("recovery sign error paths", func(t *testing.T) {
		root := generateCeremonyKey(t, domsigning.PurposeRecoveryRoot)
		wrong := generateCeremonyKey(t, domsigning.PurposeRosterRoot)
		now := time.Now().UTC()
		validBody := domsigning.RecoveryAuthorizationBody{
			SchemaVersion: 1, TargetRosterHash: testSubtreeRecoveryTargetHash,
			IssuedAt: now.Format(time.RFC3339), ExpiresAt: now.Add(15 * time.Minute).Format(time.RFC3339),
			Reason: "restore roster", OperatorIdentity: "ops@example.com",
		}
		dir := t.TempDir()
		goodBody := filepath.Join(dir, "good.json")
		writeCeremonyBody(t, goodBody, validBody)
		badJSON := filepath.Join(dir, "bad.json")
		if err := os.WriteFile(badJSON, []byte("{"), 0o600); err != nil {
			t.Fatal(err)
		}
		invalidBodyVal := validBody
		invalidBodyVal.SchemaVersion = 99
		invalidBody := filepath.Join(dir, "invalid.json")
		writeCeremonyBody(t, invalidBody, invalidBodyVal)
		existingOut := filepath.Join(dir, "exists.json")
		if err := os.WriteFile(existingOut, []byte("keep"), 0o600); err != nil {
			t.Fatal(err)
		}

		for _, tc := range []struct {
			name         string
			out          string
			wantErr      string
			wantNotExist bool
			args         []string
		}{
			{"missing body", filepath.Join(dir, "o1.json"), "", true, []string{"recovery", "sign", "--body", filepath.Join(dir, "nope.json"), "--out", filepath.Join(dir, "o1.json"), "--signing-key", root.path}},
			{"bad json", filepath.Join(dir, "o2.json"), "strict decode", false, []string{"recovery", "sign", "--body", badJSON, "--out", filepath.Join(dir, "o2.json"), "--signing-key", root.path}},
			{"invalid body", filepath.Join(dir, "o3.json"), "schema", false, []string{"recovery", "sign", "--body", invalidBody, "--out", filepath.Join(dir, "o3.json"), "--signing-key", root.path}},
			{"wrong signing key purpose", filepath.Join(dir, "o4.json"), "purpose", false, []string{"recovery", "sign", "--body", goodBody, "--out", filepath.Join(dir, "o4.json"), "--signing-key", wrong.path}},
			{"wrong partner key purpose", filepath.Join(dir, "o5.json"), "key was made for", false, []string{"recovery", "sign", "--body", goodBody, "--out", filepath.Join(dir, "o5.json"), "--signing-key", root.path, "--mldsa-signing-key", wrong.partnerPath}},
			{"existing output refused", "", "exist", false, []string{"recovery", "sign", "--body", goodBody, "--out", existingOut, "--signing-key", root.path, "--mldsa-signing-key", root.partnerPath}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				err := runSigningCommandErr(tc.args...)
				if err == nil {
					t.Fatalf("expected error for %s", tc.name)
				}
				if tc.wantNotExist {
					if !errors.Is(err, os.ErrNotExist) {
						t.Fatalf("%s: err = %v, want os.ErrNotExist", tc.name, err)
					}
				} else if !strings.Contains(strings.ToLower(err.Error()), tc.wantErr) {
					t.Fatalf("%s: err = %q, want substring %q", tc.name, err.Error(), tc.wantErr)
				}
				if tc.out != "" {
					if _, statErr := os.Stat(tc.out); !os.IsNotExist(statErr) {
						t.Fatalf("%s: unexpected output file: %v", tc.name, statErr)
					}
				} else {
					// #nosec G304 -- reading temp test output created by this test.
					got, readErr := os.ReadFile(existingOut)
					if readErr != nil || string(got) != "keep" {
						t.Fatalf("%s: existing output altered: %q (%v)", tc.name, string(got), readErr)
					}
				}
			})
		}
	})

	t.Run("transition sign error paths", func(t *testing.T) {
		oldRoot := generateCeremonyKey(t, domsigning.PurposeRosterRoot)
		newRoot := generateCeremonyKey(t, domsigning.PurposeRosterRoot)
		otherRoot := generateCeremonyKey(t, domsigning.PurposeRosterRoot)
		wrongPurpose := generateCeremonyKey(t, domsigning.PurposeRecoveryRoot)
		dir := t.TempDir()
		nowStr := time.Now().UTC().Format(time.RFC3339)
		classicalBody := filepath.Join(dir, "classical.json")
		writeCeremonyBody(t, classicalBody, domsigning.RootTransitionBody{
			SchemaVersion: 1, RootKind: domsigning.RootKindRoster,
			OldFingerprint: oldRoot.fingerprint, NewFingerprint: newRoot.fingerprint,
			EffectiveAt: nowStr, Reason: "rotate",
		})
		goodBody := filepath.Join(dir, "good.json")
		writeCeremonyBody(t, goodBody, domsigning.RootTransitionBody{
			SchemaVersion: 1, RootKind: domsigning.RootKindRoster,
			OldFingerprint: oldRoot.fingerprint, NewFingerprint: newRoot.fingerprint,
			NewMLDSAPublicKeyHex: newRoot.partnerPin,
			EffectiveAt:          nowStr, Reason: "rotate",
		})
		invalidBody := filepath.Join(dir, "invalid.json")
		writeCeremonyBody(t, invalidBody, domsigning.RootTransitionBody{
			SchemaVersion: 99, RootKind: domsigning.RootKindRoster,
			OldFingerprint: oldRoot.fingerprint, NewFingerprint: newRoot.fingerprint,
			EffectiveAt: nowStr, Reason: "rotate",
		})
		wrongOldPurposeBody := filepath.Join(dir, "wrong-old-purpose.json")
		writeCeremonyBody(t, wrongOldPurposeBody, domsigning.RootTransitionBody{
			SchemaVersion: 1, RootKind: domsigning.RootKindRoster,
			OldFingerprint: wrongPurpose.fingerprint, NewFingerprint: newRoot.fingerprint,
			EffectiveAt: nowStr, Reason: "rotate",
		})
		wrongNewPurposeBody := filepath.Join(dir, "wrong-new-purpose.json")
		writeCeremonyBody(t, wrongNewPurposeBody, domsigning.RootTransitionBody{
			SchemaVersion: 1, RootKind: domsigning.RootKindRoster,
			OldFingerprint: oldRoot.fingerprint, NewFingerprint: wrongPurpose.fingerprint,
			EffectiveAt: nowStr, Reason: "rotate",
		})
		badOldFP := filepath.Join(dir, "bad-old-fp.json")
		writeCeremonyBody(t, badOldFP, domsigning.RootTransitionBody{
			SchemaVersion: 1, RootKind: domsigning.RootKindRoster,
			OldFingerprint: otherRoot.fingerprint, NewFingerprint: newRoot.fingerprint,
			EffectiveAt: nowStr, Reason: "rotate",
		})
		badNewFP := filepath.Join(dir, "bad-new-fp.json")
		writeCeremonyBody(t, badNewFP, domsigning.RootTransitionBody{
			SchemaVersion: 1, RootKind: domsigning.RootKindRoster,
			OldFingerprint: oldRoot.fingerprint, NewFingerprint: otherRoot.fingerprint,
			EffectiveAt: nowStr, Reason: "rotate",
		})
		existingOut := filepath.Join(dir, "exists.json")
		if err := os.WriteFile(existingOut, []byte("keep"), 0o600); err != nil {
			t.Fatal(err)
		}

		for _, tc := range []struct {
			name         string
			out          string
			wantErr      string
			wantNotExist bool
			args         []string
		}{
			{"missing body", filepath.Join(dir, "o1.json"), "", true, []string{"transition", "sign", "--body", filepath.Join(dir, "nope.json"), "--out", filepath.Join(dir, "o1.json"), "--old-signing-key", oldRoot.path, "--new-signing-key", newRoot.path}},
			{"invalid body", filepath.Join(dir, "o2.json"), "schema", false, []string{"transition", "sign", "--body", invalidBody, "--out", filepath.Join(dir, "o2.json"), "--old-signing-key", oldRoot.path, "--new-signing-key", newRoot.path}},
			{"bad old signing key", filepath.Join(dir, "o3.json"), "purpose", false, []string{"transition", "sign", "--body", wrongOldPurposeBody, "--out", filepath.Join(dir, "o3.json"), "--old-signing-key", wrongPurpose.path, "--new-signing-key", newRoot.path}},
			{"bad new signing key", filepath.Join(dir, "o4.json"), "purpose", false, []string{"transition", "sign", "--body", wrongNewPurposeBody, "--out", filepath.Join(dir, "o4.json"), "--old-signing-key", oldRoot.path, "--new-signing-key", wrongPurpose.path}},
			{"old fingerprint mismatch", filepath.Join(dir, "o5.json"), "old_fingerprint", false, []string{"transition", "sign", "--body", badOldFP, "--out", filepath.Join(dir, "o5.json"), "--old-signing-key", oldRoot.path, "--new-signing-key", newRoot.path}},
			{"new fingerprint mismatch", filepath.Join(dir, "o6.json"), "new_fingerprint", false, []string{"transition", "sign", "--body", badNewFP, "--out", filepath.Join(dir, "o6.json"), "--old-signing-key", oldRoot.path, "--new-signing-key", newRoot.path}},
			{"bad old partner key", filepath.Join(dir, "o7.json"), "key was made for", false, []string{"transition", "sign", "--body", classicalBody, "--out", filepath.Join(dir, "o7.json"), "--old-signing-key", oldRoot.path, "--new-signing-key", newRoot.path, "--old-mldsa-signing-key", wrongPurpose.partnerPath, "--new-mldsa-signing-key", newRoot.partnerPath}},
			{"bad new partner key", filepath.Join(dir, "o8.json"), "key was made for", false, []string{"transition", "sign", "--body", classicalBody, "--out", filepath.Join(dir, "o8.json"), "--old-signing-key", oldRoot.path, "--new-signing-key", newRoot.path, "--new-mldsa-signing-key", wrongPurpose.partnerPath}},
			{"declared new_mldsa without partner key", filepath.Join(dir, "o9.json"), "new-mldsa-signing-key", false, []string{"transition", "sign", "--body", goodBody, "--out", filepath.Join(dir, "o9.json"), "--old-signing-key", oldRoot.path, "--new-signing-key", newRoot.path, "--old-mldsa-signing-key", oldRoot.partnerPath}},
			{"declared new_mldsa key mismatch", filepath.Join(dir, "o10.json"), "new_mldsa_public_key_hex", false, []string{"transition", "sign", "--body", goodBody, "--out", filepath.Join(dir, "o10.json"), "--old-signing-key", oldRoot.path, "--new-signing-key", newRoot.path, "--old-mldsa-signing-key", oldRoot.partnerPath, "--new-mldsa-signing-key", otherRoot.partnerPath}},
			{"existing output refused", "", "exist", false, []string{"transition", "sign", "--body", goodBody, "--out", existingOut, "--old-signing-key", oldRoot.path, "--new-signing-key", newRoot.path, "--old-mldsa-signing-key", oldRoot.partnerPath, "--new-mldsa-signing-key", newRoot.partnerPath}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				err := runSigningCommandErr(tc.args...)
				if err == nil {
					t.Fatalf("expected error for %s", tc.name)
				}
				if tc.wantNotExist {
					if !errors.Is(err, os.ErrNotExist) {
						t.Fatalf("%s: err = %v, want os.ErrNotExist", tc.name, err)
					}
				} else if !strings.Contains(strings.ToLower(err.Error()), tc.wantErr) {
					t.Fatalf("%s: err = %q, want substring %q", tc.name, err.Error(), tc.wantErr)
				}
				if tc.out != "" {
					if _, statErr := os.Stat(tc.out); !os.IsNotExist(statErr) {
						t.Fatalf("%s: unexpected output file: %v", tc.name, statErr)
					}
				} else {
					// #nosec G304 -- reading temp test output created by this test.
					got, readErr := os.ReadFile(existingOut)
					if readErr != nil || string(got) != "keep" {
						t.Fatalf("%s: existing output altered: %q (%v)", tc.name, string(got), readErr)
					}
				}
			})
		}
	})

	t.Run("roster build ML-DSA error paths", func(t *testing.T) {
		root := generateCeremonyKey(t, domsigning.PurposeRosterRoot)
		act := generateCeremonyKey(t, domsigning.PurposeContractActivationSigning)
		dir := t.TempDir()
		for _, tc := range []struct {
			name    string
			out     string
			wantErr string
			args    []string
		}{
			{
				"mldsa without root partner key",
				filepath.Join(dir, "r1.json"),
				"mldsa",
				[]string{"roster", "build", "--root", root.path, "--include", "id=act-1,key=" + act.path + ",purpose=contract-activation-signing,role=alice,mldsa=" + act.partnerPin, "--out", filepath.Join(dir, "r1.json")},
			},
			{
				"malformed mldsa hex",
				filepath.Join(dir, "r2.json"),
				"not hex",
				[]string{"roster", "build", "--root", root.path, "--mldsa-root-key", root.partnerPath, "--include", "id=act-1,key=" + act.path + ",purpose=contract-activation-signing,role=alice,mldsa=not-hex", "--out", filepath.Join(dir, "r2.json")},
			},
			{
				"empty mldsa value",
				filepath.Join(dir, "r3.json"),
				"mldsa",
				[]string{"roster", "build", "--root", root.path, "--mldsa-root-key", root.partnerPath, "--include", "id=act-1,key=" + act.path + ",purpose=contract-activation-signing,role=alice,mldsa=", "--out", filepath.Join(dir, "r3.json")},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				err := runSigningCommandErr(tc.args...)
				if err == nil {
					t.Fatalf("expected error for %s", tc.name)
				}
				if !strings.Contains(strings.ToLower(err.Error()), tc.wantErr) {
					t.Fatalf("%s: err = %q, want substring %q", tc.name, err.Error(), tc.wantErr)
				}
				if _, statErr := os.Stat(tc.out); !os.IsNotExist(statErr) {
					t.Fatalf("%s: unexpected output file: %v", tc.name, statErr)
				}
			})
		}
	})
}
