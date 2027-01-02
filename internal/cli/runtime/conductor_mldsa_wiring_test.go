//go:build enterprise

// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Elastic-2.0
// Licensed under the Elastic License 2.0. See enterprise/LICENSE.

package runtime

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/contract"
	"github.com/luckyPipewrench/pipelock/internal/pqsig"
	"github.com/luckyPipewrench/pipelock/internal/signing"
)

func TestBuildConductorTrustResolverMLDSAAndTrustFloor(t *testing.T) {
	dir := t.TempDir()
	cacheDir := filepath.Join(dir, "cache")
	if err := os.MkdirAll(cacheDir, 0o750); err != nil {
		t.Fatal(err)
	}

	rootPub, rootPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rootFP, err := signing.Fingerprint(rootPub)
	if err != nil {
		t.Fatal(err)
	}
	rootMLDSAPath := filepath.Join(dir, "root.mldsa.json")
	rootMLDSAPin, err := pqsig.GenerateKeyFile(rootMLDSAPath, string(signing.PurposeRosterRoot))
	if err != nil {
		t.Fatal(err)
	}
	rootMLDSAKey, err := pqsig.LoadKeyFile(rootMLDSAPath, string(signing.PurposeRosterRoot))
	if err != nil {
		t.Fatal(err)
	}

	signerPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signerMLDSAPath := filepath.Join(dir, "policy.mldsa.json")
	signerMLDSAPin, err := pqsig.GenerateKeyFile(signerMLDSAPath, string(signing.PurposePolicyBundleSigning))
	if err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC().Truncate(time.Second)
	validFrom := now.Add(-time.Hour).Format(time.RFC3339)
	writeRoster := func(name string, includePartner bool) string {
		t.Helper()
		rootInfo := contract.KeyInfo{
			KeyID:        "roster-root-1",
			KeyPurpose:   string(signing.PurposeRosterRoot),
			PublicKeyHex: hex.EncodeToString(rootPub),
			ValidFrom:    validFrom,
			Status:       contract.KeyStatusRoot,
			Principal:    "roster-root",
		}
		signerInfo := contract.KeyInfo{
			KeyID:        "policy-1",
			KeyPurpose:   string(signing.PurposePolicyBundleSigning),
			PublicKeyHex: hex.EncodeToString(signerPub),
			ValidFrom:    validFrom,
			Status:       contract.KeyStatusActive,
			Principal:    "policy-publisher",
		}
		if includePartner {
			rootInfo.MLDSAPublicKeyHex = rootMLDSAPin
			signerInfo.MLDSAPublicKeyHex = signerMLDSAPin
		}
		body := contract.KeyRoster{
			SchemaVersion:  1,
			RosterSignedBy: rootInfo.KeyID,
			Keys:           []contract.KeyInfo{rootInfo, signerInfo},
		}
		preimage, err := body.SignablePreimage()
		if err != nil {
			t.Fatal(err)
		}
		env := contract.RosterEnvelope{
			Body:      body,
			Signature: "ed25519:" + hex.EncodeToString(ed25519.Sign(rootPriv, preimage)),
		}
		if includePartner {
			env.MLDSASignature, err = signing.DomainKeyRoster.Sign(rootMLDSAKey, preimage)
			if err != nil {
				t.Fatal(err)
			}
		}
		raw, err := json.MarshalIndent(env, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}

	dualRoster := writeRoster("dual-roster.json", true)
	cfg := config.Conductor{
		TrustRosterPath:               dualRoster,
		TrustRosterRootFingerprint:    rootFP,
		TrustRosterRootMLDSAPublicKey: rootMLDSAPin,
		BundleCacheDir:                cacheDir,
	}
	resolver, err := buildConductorTrustResolver(cfg, func() time.Time { return now })
	if err != nil {
		t.Fatalf("buildConductorTrustResolver dual: %v", err)
	}
	resolved, err := resolver("policy-1")
	if err != nil {
		t.Fatalf("resolve policy-1: %v", err)
	}
	if resolved.MLDSAPublicKey == nil {
		t.Fatal("expected resolved signer to carry MLDSAPublicKey")
	}
	if got := hex.EncodeToString(resolved.MLDSAPublicKey.Bytes()); got != signerMLDSAPin {
		t.Fatalf("resolved ML-DSA pin mismatch: got %d chars, want %d chars", len(got), len(signerMLDSAPin))
	}

	// Verify the trust floor file was recorded and rejects a classical-only downgrade.
	floorPath := filepath.Join(cacheDir, ".pipelock-state", "roster-trust-floor.json")
	if _, err := os.Stat(floorPath); err != nil {
		t.Fatalf("expected trust floor file at %s: %v", floorPath, err)
	}
	classicalRoster := writeRoster("classical-roster.json", false)
	downgradeCfg := config.Conductor{
		TrustRosterPath:            classicalRoster,
		TrustRosterRootFingerprint: rootFP,
		BundleCacheDir:             cacheDir,
	}
	if _, err := buildConductorTrustResolver(downgradeCfg, func() time.Time { return now }); err == nil {
		t.Fatal("expected trust floor to refuse classical-only downgrade roster")
	}

	// Verify conductorRuntimeChanged detects ML-DSA pin and signing path removal.
	oldCfg := config.Defaults()
	oldCfg.Conductor.TrustRosterRootMLDSAPublicKey = rootMLDSAPin
	newCfg := config.Defaults()
	if !conductorRuntimeChanged(oldCfg, newCfg) {
		t.Fatal("expected conductorRuntimeChanged to detect TrustRosterRootMLDSAPublicKey removal")
	}
	oldAuditCfg := config.Defaults()
	oldAuditCfg.Conductor.AuditMLDSASigningKeyPath = signerMLDSAPath
	if !conductorRuntimeChanged(oldAuditCfg, newCfg) {
		t.Fatal("expected conductorRuntimeChanged to detect AuditMLDSASigningKeyPath removal")
	}

	// Verify signed policy-bundle apply preserves live Conductor ML-DSA config
	// and does not emit a false ML-DSA downgrade warning during reload.
	cfgPath := writeServerTestConfig(t, "mode: balanced\n")
	server, logs := newTestServer(t, func(opts *ServerOpts) { opts.ConfigFile = cfgPath })
	live := server.proxy.CurrentConfig()
	live.Conductor.TrustRosterRootMLDSAPublicKey = rootMLDSAPin
	live.Conductor.AuditMLDSASigningKeyPath = signerMLDSAPath
	live.Conductor.Labels = map[string]string{"env": "prod"}
	const bundleYAML = "mode: strict\napi_allowlist:\n  - api.vendor.example\n"
	bundleCfg, err := config.LoadPolicyBundleBytes([]byte(bundleYAML))
	if err != nil {
		t.Fatal(err)
	}
	server.lastReloadAt = time.Time{}
	if err := server.reloadConductorPolicyBundle(bundleCfg, bundleYAML); err != nil {
		t.Fatalf("reloadConductorPolicyBundle: %v", err)
	}
	if logs.contains("attempted removal of Conductor ML-DSA") {
		t.Fatalf("bundle apply emitted false ML-DSA downgrade warning:\n%s", logs)
	}
	if got := server.proxy.CurrentConfig().Conductor.TrustRosterRootMLDSAPublicKey; got != rootMLDSAPin {
		t.Fatalf("after bundle apply TrustRosterRootMLDSAPublicKey = %q, want %q", got, rootMLDSAPin)
	}
	if got := server.proxy.CurrentConfig().Conductor.AuditMLDSASigningKeyPath; got != signerMLDSAPath {
		t.Fatalf("after bundle apply AuditMLDSASigningKeyPath = %q, want %q", got, signerMLDSAPath)
	}
}
