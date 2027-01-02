// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package signedexport_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/cliutil"
	"github.com/luckyPipewrench/pipelock/internal/pqsig"
	"github.com/luckyPipewrench/pipelock/internal/signedexport"
)

func TestTrailingSeparatorCompanionAliasesSigningKey(t *testing.T) {
	dir := t.TempDir()
	base := filepath.Join(dir, "report")
	keyPath := base + pqsig.Extension
	const keyBody = "signing-key-bytes"
	if err := os.WriteFile(keyPath, []byte(keyBody), 0o600); err != nil {
		t.Fatal(err)
	}
	out := base + string(os.PathSeparator)
	outputs := signedexport.OutputPaths(out, true)
	if err := cliutil.RefuseOutputAliases(
		map[string]string{"the signing key": keyPath},
		outputs,
	); err == nil {
		t.Fatal("trailing separator: companion path was not treated as the signing key")
	}
	got, err := os.ReadFile(keyPath) // #nosec G304 -- test-owned file
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != keyBody {
		t.Fatalf("signing key changed to %q", got)
	}
}

func TestWriteCompanionUsesCleanedExportPath(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "signer.json")
	pin, err := pqsig.GenerateKeyFile(keyPath, string(signedexport.FleetReport))
	if err != nil {
		t.Fatal(err)
	}
	key, err := signedexport.FleetReport.LoadSigner(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	base := filepath.Join(dir, "report")
	out := base + string(os.PathSeparator)
	body := []byte("fleet-report")
	if err := signedexport.FleetReport.Write(out, body, key); err != nil {
		t.Fatal(err)
	}
	companion := base + pqsig.Extension
	if _, err := os.Stat(companion); err != nil {
		t.Fatalf("companion at cleaned path: %v", err)
	}
	if _, err := os.Stat(filepath.Join(base, pqsig.Extension)); err == nil {
		t.Fatal("companion written under trailing separator")
	}
	if _, err := signedexport.FleetReport.Verify(out, body, pin); err != nil {
		t.Fatalf("verify cleaned companion: %v", err)
	}
}
