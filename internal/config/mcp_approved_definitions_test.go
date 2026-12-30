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
		{"no tools", func(c *Config) { c.MCPToolScanning.ApprovedDefinitions["demo"] = nil }, false},
		{"bad digest", func(c *Config) { c.MCPToolScanning.ApprovedDefinitions["demo"]["echo"] = "bad" }, false},
		{"no enrollment", func(c *Config) { c.MCPDoor.Enrollments = nil }, false},
		{"no drift", func(c *Config) { c.MCPToolScanning.DetectDrift = false }, false},
		{"admit", func(c *Config) { c.MCPToolScanning.NewToolAdmission = "admit" }, false},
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
