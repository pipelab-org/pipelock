// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package runtime

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/pqsig"
)

func TestServerReloadConductorMLDSADowngradeIgnored(t *testing.T) {
	keyPath := filepath.Join(t.TempDir(), "root.mldsa.seed")
	rootPin, err := pqsig.GenerateKeyFile(keyPath, "conductor-roster-root")
	if err != nil {
		t.Fatal(err)
	}
	cfgYAML := "mode: balanced\n"
	cfgPath := writeServerTestConfig(t, cfgYAML)
	server, logs := newTestServer(t, func(opts *ServerOpts) { opts.ConfigFile = cfgPath })

	live := server.proxy.CurrentConfig()
	live.Conductor.TrustRosterRootMLDSAPublicKey = rootPin
	live.Conductor.AuditMLDSASigningKeyPath = keyPath

	stripped, err := config.LoadBytes([]byte("mode: strict\napi_allowlist:\n  - api.vendor.example\n"))
	if err != nil {
		t.Fatal(err)
	}
	server.lastReloadAt = time.Time{}
	if err := server.Reload(stripped); err != nil {
		t.Fatalf("operator Reload stripping Conductor ML-DSA: %v", err)
	}
	if !logs.contains("attempted removal of Conductor ML-DSA trust or signing configuration ignored") {
		t.Fatalf("expected ML-DSA downgrade warning on operator reload, logs:\n%s", logs)
	}
	if got := server.proxy.CurrentConfig().Conductor.TrustRosterRootMLDSAPublicKey; got != rootPin {
		t.Fatalf("live TrustRosterRootMLDSAPublicKey = %q, want preserved %q", got, rootPin)
	}
	if got := server.proxy.CurrentConfig().Conductor.AuditMLDSASigningKeyPath; got != keyPath {
		t.Fatalf("live AuditMLDSASigningKeyPath = %q, want preserved %q", got, keyPath)
	}
	if !strings.Contains(logs.String(), "conductor settings changed") {
		t.Fatalf("expected conductor restart-only warning, logs:\n%s", logs)
	}
}
