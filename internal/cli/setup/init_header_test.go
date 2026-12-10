// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package setup

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

const (
	initHeaderDocsURL = "https://github.com/pipelab-org/pipelock/blob/main/docs/configuration.md"
	retiredOrgName    = "luckyPipewrench"
)

// The comment header init writes is the first thing a new user reads in the
// generated file. Its docs link must name the current organization.
func TestWriteConfigHeaderLinksCurrentOrg(t *testing.T) {
	t.Parallel()
	cfg := config.Defaults()
	applyInitAuditLog(cfg)
	configPath := filepath.Join(t.TempDir(), "pipelock.yaml")
	if err := writeConfig(cfg, configPath, config.ModeBalanced); err != nil {
		t.Fatalf("writeConfig: %v", err)
	}
	data, err := os.ReadFile(filepath.Clean(configPath))
	if err != nil {
		t.Fatal(err)
	}
	header, _, _ := strings.Cut(string(data), "\n\n")
	if !strings.Contains(header, "# Docs: "+initHeaderDocsURL) {
		t.Errorf("config header lacks the current docs link:\n%s", header)
	}
	if strings.Contains(header, retiredOrgName) {
		t.Errorf("config header still names the retired organization:\n%s", header)
	}
}
