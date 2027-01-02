// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/pqsig"
)

func TestRulesMLDSAConfigAndReload(t *testing.T) {
	pin, err := pqsig.GenerateKeyFile(filepath.Join(t.TempDir(), "key"), "rules-official-signing")
	if err != nil {
		t.Fatal(err)
	}
	base := "rules:\n  trusted_keys:\n    - name: publisher\n      public_key: " + strings.Repeat("ab", 32) + "\n"
	legacy, err := LoadPolicyBundleBytes([]byte(base))
	if err != nil {
		t.Fatal(err)
	}
	pinned, err := LoadPolicyBundleBytes([]byte(base + "      mldsa_public_key: " + pin + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name      string
		from, to  *Config
		downgrade bool
	}{
		{name: "add pin", from: legacy, to: pinned},
		{name: "remove pin", from: pinned, to: legacy, downgrade: true},
		{name: "unchanged", from: pinned, to: pinned},
	} {
		t.Run(tc.name, func(t *testing.T) {
			found := hasReloadWarning(ValidateReload(tc.from, tc.to), "rules.trusted_keys")
			if found != tc.downgrade {
				t.Fatalf("downgrade warning = %t, want %t", found, tc.downgrade)
			}
		})
	}
	for name, source := range map[string]string{
		"invalid pin":     base + "      mldsa_public_key: bad\n",
		"conflicting pin": base + "      mldsa_public_key: " + pin + "\n    - name: duplicate\n      public_key: " + strings.Repeat("ab", 32) + "\n",
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := LoadPolicyBundleBytes([]byte(source)); err == nil || !strings.Contains(err.Error(), "mldsa_public_key") {
				t.Fatalf("expected pin validation error, got %v", err)
			}
		})
	}
	disabled := pinned.Clone()
	disabled.Rules.TrustEmbeddedKeys = false
	if hasReloadWarning(ValidateReload(pinned, disabled), "rules.trust_embedded_keys") {
		t.Fatal("disabling embedded trust narrows trust and must not emit a downgrade warning")
	}

	samePinDifferentCase := base + "      mldsa_public_key: " + strings.ToUpper(pin) + "\n    - name: duplicate\n      public_key: " + strings.Repeat("ab", 32) + "\n      mldsa_public_key: " + pin + "\n"
	if _, err := LoadPolicyBundleBytes([]byte(samePinDifferentCase)); err != nil {
		t.Fatalf("duplicate entries with same ML-DSA key in different hex case should agree: %v", err)
	}

	privatePinned, err := LoadPolicyBundleBytes([]byte("rules:\n  trust_embedded_keys: false\n  trusted_keys:\n    - name: publisher\n      public_key: " + strings.Repeat("ab", 32) + "\n      mldsa_public_key: " + pin + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	privateRevoked, err := LoadPolicyBundleBytes([]byte("rules:\n  trust_embedded_keys: false\n"))
	if err != nil {
		t.Fatal(err)
	}
	if hasReloadWarning(ValidateReload(privatePinned, privateRevoked), "rules.trusted_keys") {
		t.Fatal("revoking a third-party key with trust_embedded_keys=false must not warn as ML-DSA pin removal")
	}
}
