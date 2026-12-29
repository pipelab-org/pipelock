// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

// The view without dots is put together from the text between the dots, and the
// view without junk percent escapes from the text around them. Words that run
// together only because a line break or a tab between them was deleted, plain or
// percent-escaped, were not put together by either view, so they get the same
// check as in the plain view. The core copy and the configured copy of the rule
// must agree on that.
func TestAWSKeyRebuiltViewsJudgeDeletedBreaksAsThePlainViewDoes(t *testing.T) {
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

				{"percent-escaped line breaks", "q=Asia%0AEurope%0AAfrica%0AOceania", false},
				{"form field with a line break", "notes=Trip+to+Asia%0D%0ASingaporeKualaLumpur2026&ok=1", false},
				{"percent-escaped tabs", "region%09Asia%09PacificSupportTeams%09ok", false},

				{"key with a percent-escaped line below", "id%3D" + key + "%0ANEXT%3D1", true},
				{"key wrapped by a percent-escaped line break", "key%3A%20" + key[:9] + "%0A" + key[9:] + "%0Anext", true},
				{"scrambled key with a percent-escaped line below", "%61" + "KiAq9W8e7R6t5Y4u3I2" + "%0Anext", true},
				{"scrambled key between percent-escaped CRLF and a tab", "id%0D%0A%61" + "KiAq9W8e7R6t5Y4u3I2" + "%09next", true},
				{"scrambled key between percent-escaped spaces", "x%20%61" + "KiAq9W8e7R6t5Y4u3I2" + "%20y", false},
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

// A join puts a key together only where two pieces meet. Words that a deleted
// line break joins inside one piece were in that piece all along, so they get
// the check the plain view gives them, with or without another piece beside it.
func TestAWSKeyJoinCountsWhatAPieceHoldsAsTheViewShowsIt(t *testing.T) {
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
				name   string
				pieces []string
				found  bool
			}{
				{"one word per line in the second piece", []string{"note: ", "Asia\nEurope\nAfrica\nOceania"}, false},
				{"one word per line in the first piece", []string{"Asia\nEurope\nAfrica\nOceania", " and more"}, false},
				{"code over two lines", []string{"// first\n", "func TestAsia\nRegionDeploymentSchedule()"}, false},
				{"tab-separated row", []string{"id\tregion\tteam\n15\tAsia\tPacificSupportTeams\tok", " next"}, false},
				{"percent-escaped line breaks", []string{"q=", "Asia%0AEurope%0AAfrica%0AOceania"}, false},

				{"key over the join, beside other letters", []string{"HELLO7" + key[:9], key[9:] + "9WORLD"}, true},
				{"key over the join, lines around", []string{"line\nHELLO7" + key[:9], key[9:] + "9WORLD\nline"}, true},
				{"key over the join, line break at the join", []string{"HELLO7" + key[:9] + "\n", key[9:] + "9WORLD"}, true},
				{"key over two joins", []string{"HELLO7" + key[:5], key[5:12], key[12:] + "9WORLD"}, true},
				{"key over the join, percent-escaped", []string{"HELLO7%41" + key[1:9], key[9:] + "9WORLD"}, true},
				{"key with a line below, in one piece", []string{"x ", "id " + key + "\nNEXT=1"}, true},
				{"key wrapped over two lines, in one piece", []string{"x ", "key: " + key[:9] + "\n" + key[9:] + "\nnext"}, true},
				{"key over the join after a list", []string{"Asia\nEurope\nAfrica\nOceania\nHELLO7" + key[:9], key[9:] + "9WORLD"}, true},
			} {
				text := strings.Join(tc.pieces, "")
				ctx := WithJoinedText(t.Context(), tc.pieces...)
				if got := hasAWSAccessIDMatch(s.ScanTextForDLP(ctx, text)); got != tc.found {
					t.Errorf("%s: scan of %q found = %v, want %v", tc.name, tc.pieces, got, tc.found)
				}
				if got := hasAWSAccessIDMatch(s.ScanTextForDLPWithCardView(ctx, text, text)); got != tc.found {
					t.Errorf("%s: scan with a card view of %q found = %v, want %v", tc.name, tc.pieces, got, tc.found)
				}
			}
		})
	}
}

// The view without junk percent escapes is still put together from pieces: the
// text around the escapes hides the edges of a key.
func TestAWSKeyJunkPercentEscapesStillJoin(t *testing.T) {
	cfg := config.Defaults()
	cfg.Internal = nil
	cfg.DLP.ScanEnv = false
	s := MustNew(cfg)
	t.Cleanup(s.Close)
	key := "AKIA" + "Q9W8E7R6T5Y4U3I2"
	for _, text := range []string{
		key[:4] + "%zz" + key[4:] + " ok",
		"NOTE7" + key[:4] + "%zz" + key[4:] + "9END",
	} {
		if !hasAWSAccessIDMatch(s.ScanTextForDLP(t.Context(), text)) {
			t.Errorf("missed the key in %q", text)
		}
	}
}
