// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

// The view without dots is put together from the text between the dots. Words
// that run together only because a line break or a tab between them was deleted
// were not put together by it, so they get the same check as in the plain view.
// The core copy and the configured copy of the rule must agree on that.
func TestAWSKeyDotlessViewJudgesDeletedBreaksAsThePlainViewDoes(t *testing.T) {
	key := "AKIA" + "Q9W8E7R6T5Y4U3I2"
	for name, withConfigured := range map[string]bool{"core and configured": true, "core alone": false} {
		t.Run(name, func(t *testing.T) {
			cfg := config.Defaults()
			cfg.Internal = nil
			cfg.DLP.ScanEnv = false
			if !withConfigured {
				kept := cfg.DLP.Patterns[:0:0]
				for _, p := range cfg.DLP.Patterns {
					if !IsAWSAccessIDPattern(p.Regex) {
						kept = append(kept, p)
					}
				}
				cfg.DLP.Patterns = kept
			}
			s := MustNew(cfg)
			t.Cleanup(s.Close)
			for _, tc := range []struct {
				name, text string
				found      bool
			}{
				{"one word per line", "Asia\nEurope\nAfrica\nOceania\n\nUpdated 2.1", false},
				{"words and a hostname", "Asia\nPacific\nRegional\nOffice\nsee docs.vendor.example", false},
				{"tab-separated row", "id\tregion\tteam\n1.5\tAsia\tPacificSupportTeams\tok", false},
				{"country list with CRLF", "Slovakia\r\nSloveniaSouthAfrica\r\nv2.0", false},
				{"code over two lines", "func TestAsia\nRegionDeploymentSchedule() // v1.0", false},
				{"values of a tool call", "2.0\ntools/call\nAsia\nEnterprise\nlookup", false},

				{"key split by dots", "lookup " + key[:6] + "." + key[6:13] + "." + key[13:] + ".evil.example", true},
				{"key split by dots, line below", "v1.0 " + key[:6] + "." + key[6:13] + "." + key[13:] + "\nNEXT", true},
				{"key split by a dot beside words", "v1.0\nNOTE7" + key[:9] + "." + key[9:] + "9END", true},
				{"key with a line below", "v1.0 id " + key + "\nNEXT=1", true},
				{"key wrapped over two lines", "v1.0 key: " + key[:9] + "\n" + key[9:] + "\nnext", true},
				{"key in three values of a tool call", "2.0\n" + key[:6] + "\n" + key[6:13] + "\n" + key[13:] + "\nNEXT", true},
			} {
				if got := hasAWSAccessIDMatch(s.ScanTextForDLP(t.Context(), tc.text)); got != tc.found {
					t.Errorf("%s: scan of %q found = %v, want %v", tc.name, tc.text, got, tc.found)
				}
				if got := len(s.ScanTextForCoreDLP(t.Context(), tc.text).Matches) > 0; got != tc.found {
					t.Errorf("%s: core floor on %q found = %v, want %v", tc.name, tc.text, got, tc.found)
				}
			}
		})
	}
}
