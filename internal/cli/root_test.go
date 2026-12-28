// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

func TestRegisterCommand(t *testing.T) {
	// Save and restore global state.
	saved := extraCommands
	extraCommands = nil
	t.Cleanup(func() { extraCommands = saved })

	// Register a test command.
	RegisterCommand(&cobra.Command{Use: "test-cmd", Short: "test"})

	if len(extraCommands) != 1 {
		t.Fatalf("expected 1 registered command, got %d", len(extraCommands))
	}
	if extraCommands[0].Use != "test-cmd" {
		t.Errorf("command.Use = %q, want %q", extraCommands[0].Use, "test-cmd")
	}

	// Verify rootCmd picks up extra commands.
	cmd := rootCmd()
	found := false
	for _, sub := range cmd.Commands() {
		if sub.Use == "test-cmd" {
			found = true
			break
		}
	}
	if !found {
		t.Error("registered command not found in rootCmd subcommands")
	}
}

func TestHelpExplainsRoutingAndInspection(t *testing.T) {
	for _, tc := range []struct {
		name   string
		args   []string
		want   []string
		reject string
	}{
		{"root", []string{"--help"}, []string{
			"traffic routed through Pipelock", "URL policy", "sandbox", "contain", "mcp proxy",
			"pipelock init --output ./pipelock.yaml", "pipelock run --config ./pipelock.yaml", "pipelock exec --config /path/to/pipelock.yaml --",
		}, "airtight"},
		{"sandbox", []string{"sandbox", "--help"}, []string{"its own proxy", "loopback", "HTTPS", "direct connections"}, "full scanner pipeline"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := rootCmd()
			var out bytes.Buffer
			cmd.SetOut(&out)
			cmd.SetErr(&out)
			cmd.SetArgs(tc.args)
			if err := cmd.Execute(); err != nil {
				t.Fatal(err)
			}
			help := out.String()
			if strings.Contains(help, tc.reject) {
				t.Errorf("help overstates coverage: %q", tc.reject)
			}
			for _, term := range tc.want {
				if !strings.Contains(help, term) {
					t.Errorf("help omits %q", term)
				}
			}
		})
	}
}

func TestEnvelopeHelpRegistered(t *testing.T) {
	cmd := rootCmd()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&bytes.Buffer{})
	cmd.SetArgs([]string{"envelope", "--help"})

	if err := cmd.Execute(); err != nil {
		t.Fatalf("envelope help: %v", err)
	}
	if got := out.String(); !strings.Contains(got, "trust") {
		t.Fatalf("help output = %q, want trust subcommand", got)
	}
}

func TestPresetsCommandRegistered(t *testing.T) {
	cmd := rootCmd()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&bytes.Buffer{})
	cmd.SetArgs([]string{"presets"})

	if err := cmd.Execute(); err != nil {
		t.Fatalf("presets command: %v", err)
	}
	if got := out.String(); !strings.Contains(got, "hostile-model") {
		t.Fatalf("presets output = %q, want hostile-model preset", got)
	}
}
