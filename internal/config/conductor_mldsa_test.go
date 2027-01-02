// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/pqsig"
)

func TestValidateConductor_MLDSAFields(t *testing.T) {
	t.Run("invalid trust_roster_root_mldsa_public_key rejected", func(t *testing.T) {
		cfg := Defaults()
		cfg.Conductor = validConductorConfig(t)
		cfg.Conductor.TrustRosterRootMLDSAPublicKey = "not-a-valid-pin"
		configureConductorRecorder(t, cfg)
		err := cfg.Validate()
		if err == nil || !strings.Contains(err.Error(), "conductor.trust_roster_root_mldsa_public_key") {
			t.Fatalf("Validate() = %v, want trust_roster_root_mldsa_public_key error", err)
		}
	})

	t.Run("relative audit_mldsa_signing_key_path rejected", func(t *testing.T) {
		cfg := Defaults()
		cfg.Conductor = validConductorConfig(t)
		cfg.Conductor.AuditMLDSASigningKeyPath = "relative/audit.mldsa.seed"
		configureConductorRecorder(t, cfg)
		err := cfg.Validate()
		if err == nil || !strings.Contains(err.Error(), "conductor.audit_mldsa_signing_key_path") {
			t.Fatalf("Validate() = %v, want audit_mldsa_signing_key_path error", err)
		}
	})

	t.Run("world-writable parent for audit_mldsa_signing_key_path rejected", func(t *testing.T) {
		openDir := filepath.Join(t.TempDir(), "world-writable")
		if err := os.MkdirAll(openDir, 0o700); err != nil {
			t.Fatal(err)
		}
		// #nosec G302 -- intentional world-writable directory for negative parent-permission test.
		if err := os.Chmod(openDir, 0o777); err != nil {
			t.Fatal(err)
		}
		cfg := Defaults()
		cfg.Conductor = validConductorConfig(t)
		cfg.Conductor.AuditMLDSASigningKeyPath = filepath.Join(openDir, "audit.mldsa.seed")
		configureConductorRecorder(t, cfg)
		err := cfg.Validate()
		if err == nil || !strings.Contains(err.Error(), "conductor.audit_mldsa_signing_key_path") {
			t.Fatalf("Validate() = %v, want private-parent error", err)
		}
	})

	t.Run("valid ML-DSA root pin and private audit key path accepted", func(t *testing.T) {
		cfg := Defaults()
		cfg.Conductor = validConductorConfig(t)
		parent := filepath.Dir(cfg.Conductor.ClientKeyPath)
		keyPath := filepath.Join(parent, "audit.mldsa.seed")
		pin, err := pqsig.GenerateKeyFile(keyPath, "conductor-roster-root")
		if err != nil {
			t.Fatal(err)
		}
		cfg.Conductor.TrustRosterRootMLDSAPublicKey = pin
		cfg.Conductor.AuditMLDSASigningKeyPath = keyPath
		configureConductorRecorder(t, cfg)
		if _, err := cfg.ValidateWithWarnings(); err != nil {
			t.Fatalf("ValidateWithWarnings() = %v", err)
		}
	})
}
