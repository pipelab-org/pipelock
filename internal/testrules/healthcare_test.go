// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package testrules

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

// The fixture is the unmodified published bundle; its lock records that hash.
func TestHealthcareFixtureMatchesLock(t *testing.T) {
	yamlBytes, err := healthcareFiles.ReadFile("testdata/healthcare-phi-pii/bundle.yaml")
	if err != nil {
		t.Fatal(err)
	}
	lock, err := healthcareFiles.ReadFile("testdata/healthcare-phi-pii/bundle.lock")
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(yamlBytes)
	want := "bundle_sha256: " + hex.EncodeToString(sum[:])
	if !strings.Contains(string(lock), want) {
		t.Fatalf("bundle.lock does not record the fixture hash %s", want)
	}
}

func TestMergeHealthcareAddsBundlePatterns(t *testing.T) {
	cfg := config.Defaults()
	before := make(map[string]bool, len(cfg.DLP.Patterns))
	for _, p := range cfg.DLP.Patterns {
		before[p.Name] = true
	}
	MergeHealthcare(t, cfg)
	// Merged bundle patterns are named <bundle>:<rule id>.
	const bundle = "healthcare-phi-pii"
	const bundlePattern = bundle + ":dlp-pii-aba-routing"
	if before[bundlePattern] {
		t.Fatalf("default patterns already contain %q; pick a bundle-only pattern", bundlePattern)
	}
	for _, p := range cfg.DLP.Patterns {
		if p.Name == bundlePattern && p.Bundle == bundle {
			return
		}
	}
	t.Fatalf("merged config lacks bundle pattern %q", bundlePattern)
}
