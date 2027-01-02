// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/pqsig"
)

func TestLearnLockMLDSASettings(t *testing.T) {
	pin, err := pqsig.GenerateKeyFile(filepath.Join(t.TempDir(), "root.key"), "roster-root")
	if err != nil {
		t.Fatal(err)
	}
	hash := "sha256:" + strings.Repeat("a", 64)
	for name, tc := range map[string]struct{ pin, legacy, want string }{
		"neither":            {"", "", ""},
		"pin":                {pin, "", ""},
		"pin and old hash":   {pin, hash, ""},
		"short pin":          {pin[2:], "", "pinned_root_mldsa_public_key"},
		"not hex":            {"zz", "", "pinned_root_mldsa_public_key"},
		"blank pin":          {" ", "", "pinned_root_mldsa_public_key"},
		"hash without a pin": {"", hash, "requires pinned_root_mldsa_public_key"},
		"uppercase hash":     {pin, strings.ToUpper(hash), "legacy_manifest_hash must be"},
		"bare hash":          {pin, strings.Repeat("a", 64), "legacy_manifest_hash must be"},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := Defaults()
			cfg.LearnLock.Enabled = true
			cfg.LearnLock.StoreDir = t.TempDir()
			cfg.LearnLock.RosterPath = cfg.LearnLock.StoreDir + "/roster.json"
			cfg.LearnLock.Environment.ID = "test"
			cfg.LearnLock.PinnedRootFingerprint = hash
			cfg.LearnLock.PinnedRootMLDSAPublicKey = tc.pin
			cfg.LearnLock.LegacyManifestHash = tc.legacy
			err := cfg.Validate()
			if tc.want == "" && err != nil || tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
		})
	}
}
