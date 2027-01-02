// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"crypto/ed25519"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"filippo.io/mldsa"

	"github.com/luckyPipewrench/pipelock/internal/license"
	"github.com/luckyPipewrench/pipelock/internal/pqsig"
)

func TestSameLicenseInputsMaterializesTokenFileContents(t *testing.T) {
	t.Setenv("PIPELOCK_LICENSE_KEY", "")
	path := filepath.Join(t.TempDir(), "license.token")
	load := func(token string) *Config {
		t.Helper()
		if err := os.WriteFile(path, []byte(token), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg := Defaults()
		cfg.LicenseFile = path
		if err := cfg.resolveLicenseKey(filepath.Dir(path)); err != nil {
			t.Fatal(err)
		}
		if cfg.LicenseKey != token {
			t.Fatal("file contents were not materialized")
		}
		return cfg
	}
	old := load("first-test-token")
	if !SameLicenseInputs(old, load("first-test-token")) {
		t.Fatal("unchanged file changed input identity")
	}
	next := load("replacement-test-token")
	if old.LicenseFile != next.LicenseFile || SameLicenseInputs(old, next) {
		t.Fatal("in-place token replacement preserved input identity")
	}
}

func TestSameLicenseInputs(t *testing.T) {
	t.Parallel()
	base := Defaults()
	if SameLicenseInputs(nil, base) || SameLicenseInputs(base, nil) || SameLicenseInputs(nil, nil) {
		t.Fatal("unknown inputs compared equal")
	}
	for _, tc := range []struct {
		name   string
		change func(*Config)
	}{
		{"LicenseKey", func(c *Config) { c.LicenseKey = "changed" }},
		{"LicenseFile", func(c *Config) { c.LicenseFile = "changed" }},
		{"LicensePublicKey", func(c *Config) { c.LicensePublicKey = "changed" }},
		{"LicenseCRLFile", func(c *Config) { c.LicenseCRLFile = "changed" }},
		{"LicenseIntermediateFile", func(c *Config) { c.LicenseIntermediateFile = "changed" }},
		{"LicenseIntermediateCert", func(c *Config) { c.LicenseIntermediateCert = []byte("changed") }},
		{"LicenseIntermediateLoadError", func(c *Config) { c.LicenseIntermediateLoadError = "changed" }},
		{"LicenseRequireIntermediateResolved", func(c *Config) { c.LicenseRequireIntermediateResolved = !c.LicenseRequireIntermediateResolved }},
		{"LicenseCRLMaxAgeResolved", func(c *Config) { c.LicenseCRLMaxAgeResolved += time.Hour }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			next := base.Clone()
			if !SameLicenseInputs(base, next) {
				t.Fatal("clone inputs changed")
			}
			tc.change(next)
			if SameLicenseInputs(base, next) || SameLicenseInputs(next, base) {
				t.Fatal("changed input compared equal")
			}
		})
	}
	next := base.Clone()
	next.Logging.IncludeAllowed = !base.Logging.IncludeAllowed
	next.LicenseExpiresAt = 123
	if !SameLicenseInputs(base, next) {
		t.Fatal("runtime claims or unrelated policy changed input identity")
	}
}

func TestSameLicenseInputsMaterializesMLDSAFile(t *testing.T) {
	first, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	second, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "pipelock.yaml")
	keyPath := filepath.Join(dir, "license-root.pub")
	if err := os.WriteFile(cfgPath, []byte("mode: balanced\nlicense_mldsa_public_key_file: license-root.pub\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	load := func(key *mldsa.PrivateKey) *Config {
		t.Helper()
		if err := os.WriteFile(keyPath, []byte(pqsig.EncodePublicKey(key.PublicKey())), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg, err := Load(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		if cfg.LicenseMLDSAPublicKeyFile != keyPath || !license.SameMLDSARoots(cfg.LicenseMLDSARoots, []*pqsig.PublicKey{key.PublicKey()}) {
			t.Fatal("file trust was not materialized")
		}
		return cfg
	}
	old := load(first)
	if !SameLicenseInputs(old, load(first)) || SameLicenseInputs(old, load(second)) {
		t.Fatal("reload did not compare the loaded keys")
	}
}

func TestResolveLicenseKeyAcceptsLargeV2TokenFile(t *testing.T) {
	_, edPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	pqPriv, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	tok, err := license.IssueDual(license.License{
		ID:        "lic_large_org",
		Email:     "test@example.com",
		Org:       strings.Repeat("a", 7*1024),
		IssuedAt:  time.Now().Add(-time.Hour).Unix(),
		ExpiresAt: time.Now().Add(24 * time.Hour).Unix(),
	}, edPriv, pqPriv)
	if err != nil {
		t.Fatalf("IssueDual: %v", err)
	}
	if len(tok) <= 16*1024 {
		t.Fatalf("expected v2 token with 7 KiB org to exceed 16 KiB, got %d bytes", len(tok))
	}
	dir := t.TempDir()
	licPath := filepath.Join(dir, "license.key")
	if err := os.WriteFile(licPath, []byte(tok+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := &Config{LicenseFile: licPath}
	if err := cfg.resolveLicenseKey(dir); err != nil {
		t.Fatalf("resolveLicenseKey rejected valid 7 KiB org v2 token (%d bytes): %v", len(tok), err)
	}
	if cfg.LicenseKey != tok {
		t.Fatal("loaded license token does not match issued v2 token")
	}
}
