// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package config

import "testing"

func TestIsShippedDLPPatternName(t *testing.T) {
	shipped := []string{"BIP-39 Seed Phrase", "URL Userinfo Entropy", "Hostname Exfiltration"}
	for _, set := range [][]DLPPattern{Defaults().DLP.Patterns, coreOnlyDLPPatterns, presetOnlyDLPPatterns} {
		for _, p := range set {
			shipped = append(shipped, p.Name)
		}
	}
	for _, name := range shipped {
		if !IsShippedDLPPatternName(name) {
			t.Errorf("%q ships with Pipelock but isn't recognized", name)
		}
	}
	// Naming a detector that matches a value Pipelock holds would confirm the
	// match to the agent, and other names can hold any text.
	for _, name := range []string{"", "Environment Variable Leak", "Known Secret Leak", "Canary Token (prod)", "jwt token", "JWT Token ", "vendor:JWT Token", "Own Rule"} {
		if IsShippedDLPPatternName(name) {
			t.Errorf("%q must not be shown as a shipped rule", name)
		}
	}
}
