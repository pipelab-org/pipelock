// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package runtime

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	mcpintegrity "github.com/luckyPipewrench/pipelock/internal/mcp/integrity"
	domsigning "github.com/luckyPipewrench/pipelock/internal/signing"
)

func TestVerifyMCPIntegrityManifestSignaturePaired(t *testing.T) {
	dir := t.TempDir()
	ksDir := filepath.Join(dir, "keys")
	ks := domsigning.NewKeystore(ksDir)
	if _, err := ks.GenerateAgentWithPartner("signer"); err != nil {
		t.Fatal(err)
	}
	manifestPath := filepath.Join(dir, "manifest.json")
	if err := mcpintegrity.SaveManifest(manifestPath, &mcpintegrity.Manifest{
		Version: mcpintegrity.ManifestVersion,
		Entries: map[string]string{"/bin/example": strings.Repeat("ab", 32)},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := ks.SignFile("signer", manifestPath, ""); err != nil {
		t.Fatal(err)
	}
	if report, err := verifyMCPIntegrityManifestSignature(manifestPath, "", "signer", ksDir); err != nil || !report.OK {
		t.Fatalf("valid pair: %+v, %v", report, err)
	}
	companion := manifestPath + domsigning.SigExtension + domsigning.PartnerSigExtension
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
			report, err := verifyMCPIntegrityManifestSignature(manifestPath, "", "signer", ksDir)
			if err == nil || report.OK {
				t.Fatalf("companion %s accepted: %+v, %v", tc.name, report, err)
			}
			if err := os.WriteFile(companion, original, 0o600); err != nil {
				t.Fatal(err)
			}
		})
	}
}
