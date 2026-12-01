// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"fmt"
	"regexp"
	"regexp/syntax"
	"strings"
	"testing"
)

func TestReceiptGrammarDigitPrefilter(t *testing.T) {
	for _, tc := range []struct {
		name, window string
		want         bool
	}{
		{name: "insufficient digits", window: "abc12"},
		{name: "sufficient digits", window: "abc123", want: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			shape, err := newAssembledShape(0, `[0-9]{3}`)
			if err != nil {
				t.Fatal(err)
			}
			// Use a permissive stand-in to show whether the production path calls
			// the regex when its compiled digit requirement cannot be met.
			shape.local = regexp.MustCompile(`abc`)
			if got := shape.matchGrammar([]byte(tc.window)); got != tc.want {
				t.Fatalf("matchGrammar = %t, want %t", got, tc.want)
			}
		})
	}
}

// CheckReceiptGrammarPrefilter compares the compiled shapes for a scanner
// configuration. External-package tests can supply a published rule bundle.
func CheckReceiptGrammarPrefilter(t *testing.T, s *Scanner) {
	t.Helper()
	const rounds = 384
	rng := newTestRand(227)
	for i, shape := range s.reassemblyPlan.assembled.shapes {
		if shape.local == nil {
			continue
		}
		t.Run(fmt.Sprintf("%s/%d", s.reassemblyPlan.patterns[shape.id].name, i), func(t *testing.T) {
			tree, err := syntax.Parse(shape.local.String(), syntax.Perl)
			if err != nil {
				t.Fatal(err)
			}
			original := *shape
			original.minDigits = 0
			var positive, rejected int
			check := func(window string) {
				data := []byte(window)
				want := original.matchGrammar(data)
				if got := shape.matchGrammar(data); got != want {
					t.Fatalf("window %d bytes: match = %t, want %t", len(data), got, want)
				}
				if want {
					positive++
				}
				if !hasMinimumASCIIDigits(data, shape.minDigits) {
					rejected++
				}
			}
			for range rounds {
				var generated strings.Builder
				generateShapeMatch(rng, tree, &generated)
				match := generated.String()
				left := shapeGateContexts[rng.IntN(len(shapeGateContexts))]
				right := shapeGateContexts[rng.IntN(len(shapeGateContexts))]
				check(left + match + right)
				check(match)
				if len(match) > 0 {
					cut := rng.IntN(len(match))
					check(left + match[:cut] + right)
					check(left + match[:cut] + right + match[cut:])
				}
				garbage := make([]byte, rng.IntN(2*(shape.window+4)+1))
				for i := range garbage {
					garbage[i] = byte(rng.next() & 0xff)
				}
				check(string(garbage))
			}
			if shape.minDigits > 0 && shape.validate == nil && (positive == 0 || rejected == 0) {
				t.Fatalf("need positive and rejected windows: positive=%d rejected=%d", positive, rejected)
			}
		})
	}
}
