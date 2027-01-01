// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/mcp/integrity"
	"github.com/luckyPipewrench/pipelock/internal/signing"
)

func TestLoadMCPIntegrityManifestPairedSignature(t *testing.T) {
	dir := t.TempDir()
	ks := signing.NewKeystore(filepath.Join(dir, "keys"))
	if _, err := ks.GenerateAgentWithPartner("signer"); err != nil {
		t.Fatal(err)
	}
	manifestPath := filepath.Join(dir, "manifest.json")
	if err := integrity.SaveManifest(manifestPath, &integrity.Manifest{
		Version: integrity.ManifestVersion,
		Entries: map[string]string{"/bin/example": strings.Repeat("ab", 32)},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := ks.SignFile("signer", manifestPath, ""); err != nil {
		t.Fatal(err)
	}
	cfg := &config.MCPBinaryIntegrity{
		Enabled:          true,
		ManifestPath:     manifestPath,
		Action:           config.ActionWarn,
		RequireSignature: true,
		TrustedSigner:    "signer",
		Keystore:         filepath.Join(dir, "keys"),
	}
	if _, err := loadMCPIntegrityManifest(cfg); err != nil {
		t.Fatalf("valid pair: %v", err)
	}
	companion := manifestPath + signing.SigExtension + signing.PartnerSigExtension
	original, err := os.ReadFile(companion) // #nosec G304 -- test-owned file
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		damage func()
	}{
		{name: "missing", damage: func() { _ = os.Remove(companion) }},
		{name: "malformed", damage: func() {
			if err := os.WriteFile(companion, []byte("not-a-signature\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "wrong", damage: func() {
			flipped := append([]byte(nil), original...)
			flipped[0] ^= 0x01
			if err := os.WriteFile(companion, flipped, 0o600); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.damage()
			_, err := loadMCPIntegrityManifest(cfg)
			if err == nil || !strings.Contains(err.Error(), "verifying manifest signature") {
				t.Fatalf("Action warn still accepted the companion: %v", err)
			}
			if err := os.WriteFile(companion, original, 0o600); err != nil {
				t.Fatal(err)
			}
		})
	}
}
