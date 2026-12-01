// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

// Package testrules provides rule bundle fixtures for integration tests.
package testrules

import (
	"embed"
	"os"
	"path/filepath"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/rules"
)

//go:embed testdata/healthcare-phi-pii/bundle.yaml testdata/healthcare-phi-pii/bundle.lock
var healthcareFiles embed.FS

// MergeHealthcare installs the published bundle into a temporary directory and
// merges it through the runtime loader.
func MergeHealthcare(t testing.TB, cfg *config.Config) {
	t.Helper()
	const bundle = "healthcare-phi-pii"
	cfg.Rules.RulesDir = t.TempDir()
	dir := filepath.Join(cfg.Rules.RulesDir, bundle)
	if err := os.Mkdir(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"bundle.yaml", "bundle.lock"} {
		data, err := healthcareFiles.ReadFile("testdata/" + bundle + "/" + name)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	result := rules.MergeIntoConfig(cfg, "3.9.0")
	if len(result.Errors) != 0 || len(result.DLP) == 0 {
		t.Fatalf("load healthcare-phi-pii: %d DLP patterns, errors %v", len(result.DLP), result.Errors)
	}
}
