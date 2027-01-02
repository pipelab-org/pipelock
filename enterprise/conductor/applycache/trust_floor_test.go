//go:build enterprise

// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Elastic-2.0
// Licensed under the Elastic License 2.0. See enterprise/LICENSE.

package applycache

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/contract"
)

func TestConductorMLDSARosterTrustFloor(t *testing.T) {
	cacheDir := t.TempDir()
	active := contract.KeyInfo{
		KeyID: "policy-one", Status: contract.KeyStatusActive, PublicKeyHex: "one",
	}
	roster := contract.KeyRoster{Keys: []contract.KeyInfo{active}}
	if err := RememberRosterPartners(cacheDir, false, roster); err != nil {
		t.Fatalf("legacy: %v", err)
	}
	roster.Keys[0].MLDSAPublicKeyHex = "partner"
	if err := RememberRosterPartners(cacheDir, true, roster); err != nil {
		t.Fatalf("pin partner: %v", err)
	}
	for _, tt := range []struct {
		name string
		key  contract.KeyInfo
		pin  bool
		want string
	}{
		{"restart with same pair", roster.Keys[0], true, ""},
		{"rotate both keys", contract.KeyInfo{KeyID: active.KeyID, PublicKeyHex: "two", MLDSAPublicKeyHex: "replacement", Status: contract.KeyStatusActive}, true, ""},
		{"revoke", contract.KeyInfo{KeyID: active.KeyID, PublicKeyHex: "one", Status: contract.KeyStatusRevoked}, true, ""},
		{"remove root pin", active, false, "removal of the ML-DSA root pin"},
		{"remove signer partner", active, true, "lost its ML-DSA partner"},
		{"alias former signer", contract.KeyInfo{KeyID: "alias", PublicKeyHex: "one", Status: contract.KeyStatusActive}, true, "lost its ML-DSA partner"},
		{"new unused signer", contract.KeyInfo{KeyID: "new-classical", PublicKeyHex: "three", Status: contract.KeyStatusActive}, true, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			err := RememberRosterPartners(cacheDir, tt.pin, contract.KeyRoster{Keys: []contract.KeyInfo{tt.key}})
			if tt.want == "" && err != nil || tt.want != "" && (err == nil || !strings.Contains(err.Error(), tt.want)) {
				t.Fatalf("RememberRosterPartners = %v, want error containing %q", err, tt.want)
			}
		})
	}
	for _, malformed := range []string{`{"root_required":true}`, `{"root_required":true,"signer_ids":{},"classical_keys":null}`, `not JSON`} {
		path := filepath.Join(cacheDir, pipelockStateDirName, conductorTrustFloorFile)
		if err := os.WriteFile(path, []byte(malformed), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := RememberRosterPartners(cacheDir, true, roster); err == nil {
			t.Fatalf("accepted incomplete trust floor %q", malformed)
		}
	}
}

func TestConductorMLDSARosterTrustFloorRejectsUnsafeState(t *testing.T) {
	if err := RememberRosterPartners("", false, contract.KeyRoster{}); err != nil {
		t.Fatal(err)
	}
	if err := RememberRosterPartners("", true, contract.KeyRoster{}); err == nil {
		t.Fatal("a pinned roster was accepted without a cache directory")
	}
	t.Run("classical alias in the same roster", func(t *testing.T) {
		roster := contract.KeyRoster{Keys: []contract.KeyInfo{
			{KeyID: "root", Status: contract.KeyStatusRoot, KeyPurpose: "roster-root", PublicKeyHex: "root", MLDSAPublicKeyHex: "root-partner"},
			{KeyID: "classical", Status: contract.KeyStatusActive, KeyPurpose: "policy-bundle-signing", PublicKeyHex: "shared"},
			{KeyID: "dual", Status: contract.KeyStatusActive, KeyPurpose: "policy-bundle-signing", PublicKeyHex: "shared", MLDSAPublicKeyHex: "partner"},
		}}
		if err := RememberRosterPartners(t.TempDir(), true, roster); err == nil || !strings.Contains(err.Error(), "aliases a dual-signed key") {
			t.Fatalf("classical alias = %v", err)
		}
	})
	t.Run("same Ed25519 key under different purpose allowed", func(t *testing.T) {
		cacheDir := t.TempDir()
		roster := contract.KeyRoster{Keys: []contract.KeyInfo{
			{KeyID: "root", Status: contract.KeyStatusRoot, KeyPurpose: "roster-root", PublicKeyHex: "root", MLDSAPublicKeyHex: "root-partner"},
			{KeyID: "contract-classical", Status: contract.KeyStatusActive, KeyPurpose: "contract-activation-signing", PublicKeyHex: "shared"},
			{KeyID: "policy-dual", Status: contract.KeyStatusActive, KeyPurpose: "policy-bundle-signing", PublicKeyHex: "shared", MLDSAPublicKeyHex: "partner"},
		}}
		if err := RememberRosterPartners(cacheDir, true, roster); err != nil {
			t.Fatalf("cross-purpose reuse rejected on first load: %v", err)
		}
		if err := RememberRosterPartners(cacheDir, true, roster); err != nil {
			t.Fatalf("cross-purpose reuse rejected on reload: %v", err)
		}
	})
	t.Run("state path is a directory", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.MkdirAll(filepath.Join(dir, pipelockStateDirName, conductorTrustFloorFile), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := RememberRosterPartners(dir, true, contract.KeyRoster{}); err == nil || !strings.Contains(err.Error(), "read conductor roster trust floor") {
			t.Fatalf("unreadable state = %v", err)
		}
	})
	t.Run("state directory symlink", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.Symlink(t.TempDir(), filepath.Join(dir, pipelockStateDirName)); err != nil {
			t.Skipf("symlinks unavailable: %v", err)
		}
		if err := RememberRosterPartners(dir, true, contract.KeyRoster{}); err == nil || !strings.Contains(err.Error(), "must not be a symlink") {
			t.Fatalf("symlinked state directory = %v", err)
		}
	})
}
