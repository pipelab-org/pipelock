// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"strings"
	"testing"
)

func TestApprovedDefinitionConfig(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*Config)
		valid  bool
	}{
		{"valid", func(*Config) {}, true},
		{"omitted", func(c *Config) { c.MCPToolScanning.ApprovedDefinitions = nil }, true},
		{"empty", func(c *Config) { delete(c.MCPToolScanning.ApprovedDefinitions, "demo") }, false},
		{"invalid server name", func(c *Config) {
			c.MCPToolScanning.ApprovedDefinitions = map[string]map[string]string{"bad/server": {"echo": strings.Repeat("a", 64)}}
		}, false},
		{"no tools", func(c *Config) { c.MCPToolScanning.ApprovedDefinitions["demo"] = nil }, false},
		{"blank tool name", func(c *Config) {
			c.MCPToolScanning.ApprovedDefinitions["demo"] = map[string]string{"": strings.Repeat("a", 64)}
		}, false},
		{"untrimmed tool name", func(c *Config) {
			c.MCPToolScanning.ApprovedDefinitions["demo"] = map[string]string{" read_sample ": strings.Repeat("a", 64)}
		}, false},
		{"bad digest", func(c *Config) { c.MCPToolScanning.ApprovedDefinitions["demo"]["echo"] = "bad" }, false},
		{"uppercase digest", func(c *Config) { c.MCPToolScanning.ApprovedDefinitions["demo"]["echo"] = strings.Repeat("A", 64) }, false},
		{"wrong length digest", func(c *Config) { c.MCPToolScanning.ApprovedDefinitions["demo"]["echo"] = strings.Repeat("a", 62) }, false},
		{"enforce false", func(c *Config) {
			enforce := false
			c.Enforce = &enforce
		}, false},
		{"door disabled", func(c *Config) { c.MCPDoor.Enabled = false }, false},
		{"no enrollment", func(c *Config) { c.MCPDoor.Enrollments = nil }, false},
		{"tool scanning disabled", func(c *Config) { c.MCPToolScanning.Enabled = false }, false},
		{"tool scanning warn", func(c *Config) { c.MCPToolScanning.Action = ActionWarn }, false},
		{"no drift", func(c *Config) { c.MCPToolScanning.DetectDrift = false }, false},
		{"admit", func(c *Config) { c.MCPToolScanning.NewToolAdmission = "admit" }, false},
		{"session binding disabled", func(c *Config) { c.MCPSessionBinding.Enabled = false }, false},
		{"unknown tool warn", func(c *Config) { c.MCPSessionBinding.UnknownToolAction = ActionWarn }, false},
		{"warn", func(c *Config) { c.MCPSessionBinding.NoBaselineAction = ActionWarn }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := Defaults()
			c.MCPDoor.Enabled = true
			c.MCPDoor.Enrollments = []MCPDoorEnrollment{{Subject: "a", ClientID: "cloud"}}
			c.MCPSessionBinding = MCPSessionBinding{Enabled: true, UnknownToolAction: ActionBlock, NoBaselineAction: ActionBlock}
			c.MCPToolScanning = MCPToolScanning{Enabled: true, Action: ActionBlock, DetectDrift: true, NewToolAdmission: NewToolWithhold, ApprovedDefinitions: map[string]map[string]string{"demo": {"echo": strings.Repeat("a", 64)}}}
			tc.change(c)
			if err := c.validateMCPToolScanning(nil); (err == nil) != tc.valid {
				t.Fatalf("valid=%t err=%v", tc.valid, err)
			}
		})
	}
}
