// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package config

import "testing"

func TestIsUnmodifiedShippedDLPPattern(t *testing.T) {
	window := 40
	for name, change := range map[string]func(*DLPPattern){
		"unchanged":      nil,
		"name":           func(p *DLPPattern) { p.Name = "Team JWT" },
		"regex":          func(p *DLPPattern) { p.Regex = `eyJ[a-z]+` },
		"severity":       func(p *DLPPattern) { p.Severity = SeverityCritical },
		"validator":      func(p *DLPPattern) { p.Validator = ValidatorLuhn },
		"action":         func(p *DLPPattern) { p.Action = ActionWarn },
		"keywords":       func(p *DLPPattern) { p.Keywords = []string{"token"} },
		"keyword window": func(p *DLPPattern) { p.KeywordWindow = &window },
		"exempt domains": func(p *DLPPattern) { p.ExemptDomains = []string{"vendor.example"} },
		"bundle":         func(p *DLPPattern) { p.Bundle = "team" },
	} {
		t.Run(name, func(t *testing.T) {
			var pattern DLPPattern
			for _, p := range DefaultDLPPatterns() {
				if p.Name == "JWT Token" {
					pattern = p
				}
			}
			if pattern.Name == "" {
				t.Fatal("no shipped JWT rule")
			}
			if change != nil {
				change(&pattern)
			}
			if got := IsUnmodifiedShippedDLPPattern(pattern); got != (change == nil) {
				t.Fatalf("got %v", got)
			}
		})
	}
	for _, p := range presetOnlyDLPPatterns {
		if !IsUnmodifiedShippedDLPPattern(p) {
			t.Errorf("%s ships with a preset, want it recognized", p.Name)
		}
		p.Regex += "x"
		if IsUnmodifiedShippedDLPPattern(p) {
			t.Errorf("%s was changed, want it refused", p.Name)
		}
	}
}
