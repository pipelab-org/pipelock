// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"os"
	"path/filepath"
	"testing"
)

// An audit lookup accepts and refuses what the daemon does, except that it does
// not need the license file.
func TestLoadForAuditLookup_MatchesDaemonValidation(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "service-owned.token")
	for name, tc := range map[string]struct {
		body           string
		daemon, lookup bool
	}{
		"valid":                 {"mode: balanced\n", true, true},
		"unreadable license":    {"license_file: " + missing + "\n", false, true},
		"seed detector length":  {"seed_phrase_detection:\n  enabled: true\n  min_words: 30\n", false, false},
		"cross-request action":  {"cross_request_detection:\n  enabled: true\n  action: nope\n", false, false},
		"named agent sandbox":   {"agents:\n  worker:\n    sandbox:\n      best_effort: true\n", false, false},
		"license and bad value": {"license_file: " + missing + "\nmode: nope\n", false, false},
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "pipelock.yaml")
			if err := os.WriteFile(path, []byte(tc.body), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := Load(path); (err == nil) != tc.daemon {
				t.Errorf("Load err = %v, want accepted=%t", err, tc.daemon)
			}
			if _, err := LoadForAuditLookup(path); (err == nil) != tc.lookup {
				t.Errorf("LoadForAuditLookup err = %v, want accepted=%t", err, tc.lookup)
			}
		})
	}
}
