// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package carddlp

import (
	"slices"
	"strings"
	"testing"
)

// VisitWritten must give the span of the digits alone, and nothing for a card
// that only decoding or joining a URL would produce.
func TestVisitWritten(t *testing.T) {
	card := "4242" + "4242" + "4242" + "4242"
	fullwidth := strings.Map(func(r rune) rune { return r - '0' + '\uff10' }, card)
	dashed := "4242-4242-" + "4242-4242"
	for name, tc := range map[string]struct {
		text string
		want []string
	}{
		"plain text":      {"pay " + card + " now", []string{card}},
		"dashed":          {"pay " + dashed + " now", []string{dashed}},
		"fullwidth":       {"pay " + fullwidth + " now", []string{fullwidth}},
		"URL parameter":   {"https://x.vendor.example/?n=" + card + "&x=1", []string{card}},
		"percent encoded": {"https://x.vendor.example/?n=%34" + card[1:], nil},
		"split values":    {"https://x.vendor.example/?a=" + card[:8] + "&b=" + card[8:], nil},
	} {
		t.Run(name, func(t *testing.T) {
			var got []string
			VisitWritten(tc.text, func(c Candidate) bool {
				got = append(got, tc.text[c.Start:c.End])
				return false
			})
			if !slices.Equal(got, tc.want) {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}
