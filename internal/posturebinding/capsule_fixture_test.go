// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package posturebinding

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/posture"
)

// mintContainmentCapsule emits a valid, signed posture capsule carrying
// containment evidence, using posture.Emit so signing is never hand-rolled.
func mintContainmentCapsule(t *testing.T) (*posture.Capsule, []byte) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	capsule, err := posture.Emit(config.Defaults(), posture.Options{
		SigningKey: priv,
		Containment: &posture.ContainmentEvidence{
			Mode:                     posture.ContainmentModeKernelNFTOwnerMatch,
			BoundaryVerified:         true,
			ProbeRefusedDirectEgress: true,
			KernelRuleHash:           "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
			TargetUID:                "966",
		},
	})
	if err != nil {
		t.Fatalf("posture.Emit: %v", err)
	}
	data, err := json.Marshal(capsule)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	return capsule, data
}

func capsuleSignerKey(t *testing.T, capsule *posture.Capsule) ed25519.PublicKey {
	t.Helper()
	key, err := hex.DecodeString(capsule.SignerKeyID)
	if err != nil {
		t.Fatalf("decode capsule signer key: %v", err)
	}
	if len(key) != ed25519.PublicKeySize {
		t.Fatalf("capsule signer key length = %d, want %d", len(key), ed25519.PublicKeySize)
	}
	return ed25519.PublicKey(key)
}
