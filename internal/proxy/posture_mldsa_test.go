// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/posture"
	"github.com/luckyPipewrench/pipelock/internal/posturebinding"
	"github.com/luckyPipewrench/pipelock/internal/pqsig"
	"github.com/luckyPipewrench/pipelock/internal/signedexport"
	"github.com/luckyPipewrench/pipelock/internal/signing"
	"github.com/luckyPipewrench/pipelock/internal/testsignedexport"
)

func TestBuildReceiptEmitterHonorsPostureSignerMLDSAPin(t *testing.T) {
	f := newDualEmitFixture(t, false)
	_, receiptPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(t.TempDir(), "receipt.key")
	if err := signing.SavePrivateKey(receiptPriv, keyPath); err != nil {
		t.Fatal(err)
	}

	posturePub, posturePriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	capsule, err := posture.Emit(config.Defaults(), posture.Options{
		SigningKey: posturePriv,
		Containment: &posture.ContainmentEvidence{
			Mode:                     posture.ContainmentModeKernelNFTOwnerMatch,
			BoundaryVerified:         true,
			ProbeRefusedDirectEgress: true,
			KernelRuleHash:           strings.Repeat("b", 64),
			TargetUID:                "966",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(capsule)
	if err != nil {
		t.Fatal(err)
	}
	_, pin, mldsaKey := testsignedexport.Key(t, signedexport.Posture)

	writeProof := func(signer *pqsig.PrivateKey) string {
		path := filepath.Join(t.TempDir(), "proof.json")
		if err := signedexport.Posture.Write(path, data, signer); err != nil {
			t.Fatal(err)
		}
		return path
	}

	cfg := *f.p.CurrentConfig()
	cfg.FlightRecorder.SigningKeyPath = keyPath
	cfg.FlightRecorder.RequireContainmentEvidence = true
	cfg.FlightRecorder.PostureSignerKey = hex.EncodeToString(posturePub)
	cfg.FlightRecorder.PostureSignerPublicKey = posturePub
	cfg.FlightRecorder.PostureSignerMLDSAKey = pin

	t.Setenv(posturebinding.RuntimeProofEnv, writeProof(nil))
	if _, err := f.p.buildReceiptEmitter(&cfg); err == nil || !strings.Contains(err.Error(), "ML-DSA") {
		t.Fatalf("buildReceiptEmitter without .mldsa: err=%v, want ML-DSA refusal", err)
	}

	t.Setenv(posturebinding.RuntimeProofEnv, writeProof(mldsaKey))
	stage, err := f.p.buildReceiptEmitter(&cfg)
	if err != nil {
		t.Fatalf("buildReceiptEmitter with valid .mldsa: %v", err)
	}
	if stage.emitter == nil {
		t.Fatal("buildReceiptEmitter returned nil emitter for valid .mldsa")
	}
}
