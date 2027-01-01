// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package posturebinding

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/signedexport"
	"github.com/luckyPipewrench/pipelock/internal/testsignedexport"
)

func TestLoadRuntimeForReceiptsRequiresThePinnedMLDSASignature(t *testing.T) {
	capsule, data := mintContainmentCapsule(t)
	path := filepath.Join(t.TempDir(), "proof.json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(RuntimeProofEnv, path)
	testsignedexport.Check(t, signedexport.Posture, path, func(pin string) (string, error) {
		result, err := LoadRuntimeForReceipts(RuntimeReceiptOptions{
			ReceiptSigningEnabled:      true,
			RequireContainmentEvidence: true,
			PinnedPostureSignerKey:     capsuleSignerKey(t, capsule),
			PinnedPostureMLDSAKey:      pin,
		})
		if err != nil {
			if result.HasContainmentAttestation() {
				t.Error("a refused proof still carries a containment binding")
			}
			return "", err
		}
		if !result.HasAnchoredContainmentAttestation() {
			t.Errorf("accepted proof isn't anchored: %+v", result)
		}
		return signedexport.Checked(pin), nil
	})
}

func TestLoadRuntimeForReceiptsRejectsMLDSAPinWithoutRequireContainment(t *testing.T) {
	_, pin, _ := testsignedexport.Key(t, signedexport.Posture)
	t.Setenv(RuntimeProofEnv, filepath.Join(t.TempDir(), "absent-proof.json"))
	for _, signingOn := range []bool{false, true} {
		if _, err := LoadRuntimeForReceipts(RuntimeReceiptOptions{
			ReceiptSigningEnabled:      signingOn,
			RequireContainmentEvidence: false,
			PinnedPostureMLDSAKey:      pin,
		}); err == nil {
			t.Fatalf("signing=%v: LoadRuntimeForReceipts accepted PinnedPostureMLDSAKey without RequireContainmentEvidence", signingOn)
		}
	}
}
