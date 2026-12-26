// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package diag

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

func TestCheckCmdRejectsNamedAgentsWithoutEnterpriseImplementation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "pipelock.yaml")
	const cfgYAML = `mode: balanced
agents:
  worker: {}
`
	if err := os.WriteFile(path, []byte(cfgYAML), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	cmd := CheckCmd()
	var buf bytes.Buffer
	cmd.SetOut(&buf)
	cmd.SetErr(&buf)
	cmd.SetArgs([]string{"--config", path, "--require-build-compatibility"})

	err := cmd.Execute()
	if err == nil || !strings.Contains(err.Error(), "named agent profiles require an enterprise build") {
		t.Fatalf("Execute() error = %v, want enterprise build refusal; output:\n%s", err, buf.String())
	}
	if strings.Contains(buf.String(), "Config validation: OK") {
		t.Fatalf("incompatible config reported success:\n%s", buf.String())
	}
}

func TestCheckCmdAllowsNamedAgentsWithoutCompatibilityRequirement(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "pipelock.yaml")
	if err := os.WriteFile(path, []byte("mode: balanced\nagents:\n  worker: {}\n"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	cmd := CheckCmd()
	var buf bytes.Buffer
	cmd.SetOut(&buf)
	cmd.SetErr(&buf)
	cmd.SetArgs([]string{"--config", path})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("Execute() error = %v, want nil; output:\n%s", err, buf.String())
	}
	if !strings.Contains(buf.String(), "Config validation: OK") {
		t.Fatalf("ordinary config validation did not report success:\n%s", buf.String())
	}
	if !strings.Contains(buf.String(), "this build cannot apply named agent profiles") {
		t.Fatalf("missing build advisory:\n%s", buf.String())
	}
}

func TestCheckAgentListenerAdvisory(t *testing.T) {
	cfg := config.Defaults()
	cfg.Agents = map[string]config.AgentProfile{"worker": {Listeners: []string{"127.0.0.1:8889"}}}
	cfg.Containment.AgentListener = cfg.Agents["worker"].Listeners[0]
	const want = "cannot open containment.agent_listener"
	if got := strings.Join(checkConfigAdvisories(cfg), "\n"); !strings.Contains(got, want) {
		t.Fatalf("no notice of missing containment route: %s", got)
	}
	original := config.ValidateAgentsFunc
	config.ValidateAgentsFunc = func(*config.Config) error { return nil }
	t.Cleanup(func() { config.ValidateAgentsFunc = original })
	if got := strings.Join(checkConfigAdvisories(cfg), "\n"); strings.Contains(got, want) {
		t.Fatalf("reported unsupported route on profile-capable build: %s", got)
	}
}

// A build without profile support opens no profile listener, including the
// ones on the license-exempt default profile.
func TestCheckDefaultProfileListenerAdvisory(t *testing.T) {
	cfg := config.Defaults()
	const want = "cannot open listeners declared by agent profiles"
	cfg.Agents = map[string]config.AgentProfile{"_default": {Mode: config.ModeStrict}}
	if got := strings.Join(checkConfigAdvisories(cfg), "\n"); strings.Contains(got, want) {
		t.Fatalf("notice without a declared listener: %s", got)
	}
	cfg.Agents["_default"] = config.AgentProfile{Listeners: []string{"127.0.0.1:8889"}}
	if got := strings.Join(checkConfigAdvisories(cfg), "\n"); !strings.Contains(got, want) {
		t.Fatalf("no notice of the missing default listener: %s", got)
	}
	original := config.ValidateAgentsFunc
	config.ValidateAgentsFunc = func(*config.Config) error { return nil }
	t.Cleanup(func() { config.ValidateAgentsFunc = original })
	if got := strings.Join(checkConfigAdvisories(cfg), "\n"); strings.Contains(got, want) {
		t.Fatalf("reported unsupported route on profile-capable build: %s", got)
	}
}

func TestCheckBuildConfigCompatibilityAllowsDefaultProfileAndEnterprise(t *testing.T) {
	t.Run("default profile in core build", func(t *testing.T) {
		cfg := config.Defaults()
		cfg.Agents = map[string]config.AgentProfile{"_default": {}}
		if err := checkBuildConfigCompatibility(cfg); err != nil {
			t.Fatalf("checkBuildConfigCompatibility() error = %v, want nil", err)
		}
	})

	t.Run("named profile with enterprise implementation", func(t *testing.T) {
		original := config.ValidateAgentsFunc
		config.ValidateAgentsFunc = func(*config.Config) error { return nil }
		t.Cleanup(func() { config.ValidateAgentsFunc = original })

		cfg := config.Defaults()
		cfg.Agents = map[string]config.AgentProfile{"worker": {}}
		if err := checkBuildConfigCompatibility(cfg); err != nil {
			t.Fatalf("checkBuildConfigCompatibility() error = %v, want nil", err)
		}
	})
}
