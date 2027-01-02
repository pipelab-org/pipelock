// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package runtime

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/pqsig"
	"github.com/luckyPipewrench/pipelock/internal/rules"
)

func TestServerReloadRulesMLDSAPin(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	keyFile := filepath.Join(t.TempDir(), "key")
	pin, err := pqsig.GenerateKeyFile(keyFile, "rules-official-signing")
	if err != nil {
		t.Fatal(err)
	}
	pqKey, err := pqsig.LoadKeyFile(keyFile, "rules-official-signing")
	if err != nil {
		t.Fatal(err)
	}
	xdg := t.TempDir()
	t.Setenv("XDG_DATA_HOME", xdg)
	bundleDir := filepath.Join(xdg, "pipelock", "rules", "test-rules")
	if err := os.MkdirAll(bundleDir, 0o750); err != nil {
		t.Fatal(err)
	}
	data := []byte(`format_version: 1
name: test-rules
version: "2026.01.0"
author: test
description: test bundle
rules:
  - id: private-identifier
    type: dlp
    status: stable
    name: Private identifier
    description: A local identifier
    severity: critical
    confidence: high
    pattern:
      regex: 'vendor-private-[a-z0-9]{8,}'
`)
	bundlePath := filepath.Join(bundleDir, "bundle.yaml")
	if err := os.WriteFile(bundlePath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	signature := base64.StdEncoding.EncodeToString(ed25519.Sign(priv, data))
	if err := os.WriteFile(bundlePath+".sig", []byte(signature), 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	if err := rules.WriteLockFile(filepath.Join(bundleDir, "bundle.lock"), &rules.LockFile{
		InstalledVersion: "2026.01.0", BundleSHA256: hex.EncodeToString(sum[:]), SignerFingerprint: hex.EncodeToString(pub),
	}); err != nil {
		t.Fatal(err)
	}
	legacyYAML := "mode: strict\napi_allowlist: [api.vendor.example]\nrules:\n  trust_embedded_keys: false\n  trusted_keys:\n    - name: publisher\n      public_key: " + hex.EncodeToString(pub) + "\n"
	cfgPath := writeServerTestConfig(t, legacyYAML)
	server, logs := newTestServer(t, func(opts *ServerOpts) { opts.ConfigFile = cfgPath })
	loaded := server.proxy.CurrentConfig()
	if !slices.ContainsFunc(loaded.DLP.Patterns, func(pattern config.DLPPattern) bool { return pattern.Bundle == "test-rules" }) {
		t.Fatalf("expected installed test bundle, got %+v", loaded.Rules)
	}

	legacy, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	pinned, err := config.LoadBytes([]byte(legacyYAML + "      mldsa_public_key: " + pin + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	if err := server.Reload(pinned); err == nil {
		t.Fatal("strict reload accepted a pin without a companion")
	}
	if !logs.contains(rules.MLDSASignatureFilename) || server.proxy.CurrentConfig().Rules.TrustedKeys[0].MLDSAPublicKey != "" {
		t.Fatalf("rejected reload should identify the missing file and keep the prior policy, logs %s", logs)
	}

	line, err := rules.BundleSignatureDomain.Sign(pqKey, data)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bundleDir, rules.MLDSASignatureFilename), []byte(line+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	server.lastReloadAt = time.Time{}
	if err := server.Reload(pinned); err != nil {
		t.Fatalf("strict reload with valid companion: %v", err)
	}
	if got := server.proxy.CurrentConfig().Rules.TrustedKeys[0].MLDSAPublicKey; got != pin {
		t.Fatal("reload did not apply the pin")
	}

	server.lastReloadAt = time.Time{}
	if err := server.Reload(legacy); err == nil || !strings.Contains(err.Error(), "security downgrade") {
		t.Fatalf("strict reload removing pin: %v", err)
	}
	if got := server.proxy.CurrentConfig().Rules.TrustedKeys[0].MLDSAPublicKey; got != pin {
		t.Fatal("rejected pin removal changed the active config")
	}
}

func TestServerReloadRulesRevokePinnedThirdPartyKey(t *testing.T) {
	thirdPub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	officialPub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	oldDefault, oldKeyring := rules.DefaultKeyringHex, rules.KeyringHex
	rules.DefaultKeyringHex, rules.KeyringHex = hex.EncodeToString(officialPub), ""
	t.Cleanup(func() { rules.DefaultKeyringHex, rules.KeyringHex = oldDefault, oldKeyring })

	keyFile := filepath.Join(t.TempDir(), "key")
	pin, err := pqsig.GenerateKeyFile(keyFile, "rules-official-signing")
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("XDG_DATA_HOME", t.TempDir())

	bothYAML := "mode: strict\napi_allowlist: [api.vendor.example]\nrules:\n  trust_embedded_keys: true\n  trusted_keys:\n    - name: official-pin\n      public_key: " + hex.EncodeToString(officialPub) + "\n      mldsa_public_key: " + pin + "\n    - name: compromised-vendor\n      public_key: " + hex.EncodeToString(thirdPub) + "\n      mldsa_public_key: " + pin + "\n"
	cfgPath := writeServerTestConfig(t, bothYAML)
	server, logs := newTestServer(t, func(opts *ServerOpts) { opts.ConfigFile = cfgPath })

	// Revoking a compromised third-party key (absent from embedded keyring) must succeed on strict reload.
	revokedThirdParty, err := config.LoadBytes([]byte("mode: strict\napi_allowlist: [api.vendor.example]\nrules:\n  trust_embedded_keys: true\n  trusted_keys:\n    - name: official-pin\n      public_key: " + hex.EncodeToString(officialPub) + "\n      mldsa_public_key: " + pin + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	server.lastReloadAt = time.Time{}
	if err := server.Reload(revokedThirdParty); err != nil {
		t.Fatalf("strict reload revoking compromised third-party key failed: %v", err)
	}
	if len(server.proxy.CurrentConfig().Rules.TrustedKeys) != 1 {
		t.Fatalf("expected 1 trusted key after revocation, got %d", len(server.proxy.CurrentConfig().Rules.TrustedKeys))
	}

	// Deleting the operator's pin entry for an embedded official key while trust_embedded_keys stays true
	// drops the ML-DSA requirement and must still be rejected as a security downgrade.
	droppedOfficialPin, err := config.LoadBytes([]byte("mode: strict\napi_allowlist: [api.vendor.example]\nrules:\n  trust_embedded_keys: true\n"))
	if err != nil {
		t.Fatal(err)
	}
	server.lastReloadAt = time.Time{}
	if err := server.Reload(droppedOfficialPin); err == nil || !strings.Contains(err.Error(), "security downgrade") {
		t.Fatalf("strict reload dropping embedded-key pin via entry deletion: %v", err)
	}

	// If a reload that also disables trust_embedded_keys is rejected (e.g.
	// mode downgrade), the informational disabled notice must not be emitted.
	rejectedDisable, err := config.LoadBytes([]byte("mode: balanced\napi_allowlist: [api.vendor.example]\nrules:\n  trust_embedded_keys: false\n"))
	if err != nil {
		t.Fatal(err)
	}
	server.lastReloadAt = time.Time{}
	if err := server.Reload(rejectedDisable); err == nil {
		t.Fatal("expected strict->balanced reload to be rejected")
	}
	if logs.contains("rules.trust_embedded_keys disabled") {
		t.Fatalf("rejected reload prematurely emitted disabled notice: %s", logs)
	}

	// Disabling trust_embedded_keys narrows trust; with no official bundles
	// installed, strict reload must allow it rather than rejecting as a downgrade.
	disabledEmbedded, err := config.LoadBytes([]byte("mode: strict\napi_allowlist: [api.vendor.example]\nrules:\n  trust_embedded_keys: false\n"))
	if err != nil {
		t.Fatal(err)
	}
	server.lastReloadAt = time.Time{}
	if err := server.Reload(disabledEmbedded); err != nil {
		t.Fatalf("strict reload disabling trust_embedded_keys with no official bundles failed: %v", err)
	}
	if server.proxy.CurrentConfig().Rules.TrustEmbeddedKeys {
		t.Fatal("expected trust_embedded_keys to be false after reload")
	}
	if !logs.contains("rules.trust_embedded_keys disabled") {
		t.Fatalf("accepted reload did not emit disabled notice: %s", logs)
	}
}
