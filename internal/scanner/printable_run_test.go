// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"bytes"
	"regexp"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/testrand"
)

// TestPrintableRunFloor pins how long a printable run every match must have in
// normalized text, where a control character is gone and a space is a space.
func TestPrintableRunFloor(t *testing.T) {
	for _, tc := range []struct {
		expr string
		want int
	}{
		{`\b\d{3}[\s\-]\d{2}[\s\-]\d{4}\b`, 11}, // the separators are printable
		{`(?:^|[^0-9])\d{3}-\d{4}`, 8},          // any character may stand before the run
		{`[^0-9]\d{3}[^0-9]\d{4}`, 4},           // or cut it
		{`\d{3}.\d{4}`, 4},                      // a dot stands for any character
		{`\d{3}(?s:.)\d{4}`, 4},
		{`[\x{0429}\x{6f22}]\s?\d{7}`, 7}, // a letter outside ASCII is no part of it
		{`caf\x{00e9}_tok_\d{6}`, 6},      // a word with one counts for nothing
		{`\x{00e9}`, 0},
		{`[a-z\x{00e9}]{9}`, 0}, // every character may be one
		{`[\t\n]\d{5}`, 6},      // matches nothing in normalized text
		{`(?i)sk\d{4}`, 6},      // folds to U+017F and U+212A, normalized to s and k
		{`(?:ab|abcd)\d{2}`, 4}, // the shorter branch
		{`(?:\d{8}|\x{00e9}\d{3})`, 3},
		{`\d{4}(?:-\d{4})*`, 4}, // repeated any number of times
		{`\d{4}(?:-\d{4}){2,}`, 14},
		{`(?:\d{4}[^0-9]){3}`, 4}, // each repeat may be cut
		{`\d{4}[^0-9]*\d{4}`, 4},
		{`\d{4}\s*\d{4}`, 8}, // spaces join
		{`(?:x\x{00e9})?\d{5}`, 5},
		{`^$`, 0},
		{`\d{3`, 3}, // a brace that opens no count is a character
		{`(`, 0},    // no expression
		{`(?:a|)(?:b|\x{00e9})cd\d`, 3},
		{`[\x{0080}-\x{00ff}]?key\d{3}`, 6},
		{`(?:\d{2}\x{00e9}){2,}\d{6}[^a]\d{3}`, 6},
	} {
		if got := printableRunFloor(tc.expr); got != tc.want {
			t.Errorf("printableRunFloor(%q) = %d, want %d", tc.expr, got, tc.want)
		}
	}
}

// mixedRunRules have no literal to look for, and a match of each can hold a space,
// a tab or a character outside ASCII. Common rules for phone and record numbers are
// written this way.
func mixedRunRules() []mixedRunRule {
	return []mixedRunRule{
		{"spaced groups", `\b[1-8]\d{2}[\s\-](?:0[1-9]|[1-9]\d)[\s\-]\d{4}\b`, 11, true, []string{"219 " + "09 " + "9999", "219-" + "09-" + "9999"}},
		{"any character before", `[^0-9][2-9]\d{2}[\s\-\.]\d{4}\b`, 8, true, []string{" 212-" + "0147", "\u0436" + "212-" + "0147", "\u6f22" + "212 " + "0147"}},
		{"any character between", `\b[A-Z]{2}\d{6}[^0-9A-Z]\d{6}\b`, 8, false, []string{"QK482190" + "/" + "731628", "QK482190" + "\u00b7" + "731628", "QK482190" + "\u6f22" + "731628"}},
		{"one letter before", `[\x{0429}\x{6f22}]\s?\d{7}`, 7, true, []string{"\u0429" + "4821907", "\u6f22 " + "7316284"}},
		{"a longer run before", `(?:[a-z]{8}\x{0429}){1,2}\d{6}`, 8, true, []string{"qvolmexa\u0429" + "482190", "qvolmexa\u0429" + "brintosk\u0429" + "731628"}},
	}
}

type mixedRunRule struct {
	name, regex string
	run         int  // the printable run in every match
	segments    bool // the segment screen covers it
	values      []string
}

// TestCleanTextFindsMixedRuns holds the shortcuts to finding every value of such a
// rule that the full scan finds, wherever in encoded text it is.
func TestCleanTextFindsMixedRuns(t *testing.T) {
	seed, rounds := segmentTestRounds(60)
	for i, rule := range mixedRunRules() {
		t.Run(rule.name, func(t *testing.T) {
			t.Parallel()
			plain, screened := buildScannerPair(t, withCustomPattern(config.DLPPattern{Name: "Mixed Run", Regex: rule.regex, Severity: config.SeverityHigh})(t))
			if got := screened.getReceiptFragmentPlan().minNormalizedMatchLen; got != rule.run {
				t.Fatalf("every match has a run of %d, want %d", got, rule.run)
			}
			if text := "Please update the report before noon."; !screened.cleanAnyField(t.Context(), text, text, cleanTextPolicy{}) {
				t.Fatal("no shortcut for a short text")
			}
			if text := ordinaryText(testrand.New(seed, 90), "prose", 6000); !screened.cleanLargeField(t.Context(), text, text, cleanTextPolicy{}) {
				t.Fatal("no shortcut for a long text")
			}
			rng := testrand.New(seed+uint64(i&0xff), 91)
			for _, value := range rule.values {
				if plain.ScanTextForDLPQuiet(t.Context(), value).Clean {
					t.Fatalf("%q is no value of the rule", value)
				}
				found := 0
				for range rounds {
					text := plantedInCarrier(rng, value)
					if rng.IntN(4) == 0 {
						text = "note " + text + " end"
					}
					want := plain.ScanTextForDLPQuiet(t.Context(), text)
					if !want.Clean {
						found++
					}
					if got := screened.ScanTextForDLPQuiet(t.Context(), text); got.Clean != want.Clean {
						t.Fatalf("clean=%v, want %v for %q, which holds %q", got.Clean, want.Clean, text, value)
					}
				}
				if found < rounds/10 {
					t.Fatalf("the scan found %q in %d of %d texts", value, found, rounds)
				}
			}
		})
	}
}

// TestSegmentScreenNeedsMatchesInRuns: the screen looks at one run at a time, so it
// must step aside for a rule whose match can go across the end of one.
func TestSegmentScreenNeedsMatchesInRuns(t *testing.T) {
	for expr, want := range map[string]bool{
		`\b[A-Z]{2}\d{7}\b`:             true,
		`(?i)sk[- ]\d{9}`:               true, // folds to U+017F and U+212A
		`[ -~]{12}`:                     true,
		`\d{5}[\t ]\d{5}`:               true, // a run has whitespace
		`\d{5}\s+\d{5}`:                 true,
		`\d{5}[\x7e\x7f]\d{5}`:          false,
		`\d{5}[\x07\t]\d{5}`:            false,
		`[a-z\x{0429}]\d{9}`:            true, // looked for without its first character
		`\x{0429}\d{9}.`:                true, // and without its last one
		`(?:[^0-9]|^)\d{9}(?:\x07)?`:    true,
		`(?:^|\x07)`:                    false, // nothing left
		`\x07|\d{9}`:                    false,
		`\d{5}.\d{5}`:                   false,
		`\d{5}(?s:.)\d{5}`:              false,
		`\d{9}(?:-\d(\x07\d+|\d{2}))?x`: false, // however deep, and whether or not it is needed
	} {
		pattern := &compiledPattern{name: "Probe", re: regexp.MustCompile(expr)}
		if _, ok := segmentPatternNeeds(pattern); ok != want {
			t.Errorf("segmentPatternNeeds(%q) = %v, want %v", expr, ok, want)
		}
		pattern = &compiledPattern{name: "Probe", re: regexp.MustCompile(`\d{9}`), withoutLeftBoundary: pattern.re}
		if _, ok := segmentPatternNeeds(pattern); ok != want {
			t.Errorf("segmentPatternNeeds without its boundary, %q: %v, want %v", expr, ok, want)
		}
	}
	for _, rule := range mixedRunRules() {
		s, err := New(withCustomPattern(config.DLPPattern{Name: "Mixed Run", Regex: rule.regex, Severity: config.SeverityHigh})(t))
		if err != nil {
			t.Fatal(err)
		}
		if got := s.inertSegmentsFor("").segmentScreen() != nil; got != rule.segments {
			t.Errorf("%s: covered by the segment screen: %v, want %v", rule.name, got, rule.segments)
		}
		s.Close()
	}
}

// TestReceiptDFAReadsWhitespace compares the automata with the expressions they stand
// for. A lane is matched as it is, so its text can hold any whitespace. No other
// control character is expected there, and one that turns up proves nothing.
func TestReceiptDFAReadsWhitespace(t *testing.T) {
	_, rounds := segmentTestRounds(20000)
	for _, expr := range []string{
		`qx[\s:]{1,3}\d{2}`, `(?m)^qx\d`, `(?m)\dq$`, `x\t[^\n]1`, `\bq\b\W\d`, `q.x`, `(?s)q.x`,
	} {
		dfa, ok := compileReceiptAlwaysDFA("Probe", expr)
		if !ok || len(dfa.states) == 0 {
			t.Fatalf("%s has no automaton", expr)
		}
		re, rng := regexp.MustCompile(expr), testrand.New(1, 92)
		matched := 0
		for range rounds {
			text := make([]byte, rng.IntN(9))
			for i := range text {
				text[i] = "qqxx112: \t\n\f\r\x0b\x07"[rng.IntN(15)]
			}
			want, unexpected := re.Match(text), bytes.ContainsAny(text, "\x0b\x07")
			if want {
				matched++
			}
			if got := dfa.rejects(string(text), &lazyDFAs{}); got && (want || unexpected) || !got && !want && !unexpected {
				t.Fatalf("%s on %q: rejected %v, matches %v", expr, text, got, want)
			}
		}
		if matched == 0 {
			t.Fatalf("%s never matched", expr)
		}
	}
}
