// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package normalize

import (
	"testing"
	"unicode/utf8"
)

// Precomposed Cyrillic letters stay intact through NFKC. Mark removal then
// exposes a base letter that the confusable map already contains. Live
// pipelines map that base letter.
func TestConfusablesExposedByMarkRemoval(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		in   string
		want string
	}{
		{name: "U+0457", in: "\u0457", want: "i"},
		{name: "U+0451", in: "\u0451", want: "e"},
		{name: "U+0401", in: "\u0401", want: "E"},
		{name: "U+0457 inside a word", in: "\u0457gnore", want: "ignore"},
	}
	pipelines := []struct {
		name string
		run  func(string) string
	}{
		{name: "dlp", run: ForDLP},
		{name: "matching", run: ForMatching},
		{name: "matching_spaced", run: ForMatchingSpaced},
		{name: "policy", run: ForPolicy},
		{name: "tool_text", run: ForToolText},
		{name: "tool_text_spaced", run: ForToolTextSpaced},
	}
	for _, pipeline := range pipelines {
		t.Run(pipeline.name, func(t *testing.T) {
			t.Parallel()
			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					if got := pipeline.run(tc.in); got != tc.want {
						t.Fatalf("got %q, want %q", got, tc.want)
					}
				})
			}
		})
	}
}

// Published profiles v1-v5 keep confusable mapping before mark removal.
func TestPublishedProfilesKeepPinnedConfusableOrder(t *testing.T) {
	t.Parallel()
	pinned := []struct {
		in, want string
	}{
		{"\u0457", "\u0456"},
		{"\u0451", "\u0435"},
		{"\u0401", "\u0415"},
		{"a\u0457z", "a\u0456z"},
	}
	digests := []string{
		EvidenceProvenanceProfileV1Digest,
		EvidenceProvenanceProfileV2Digest,
		EvidenceProvenanceProfileV3Digest,
		EvidenceProvenanceProfileV4Digest,
		EvidenceProvenanceProfileV5Digest,
	}
	ops := []Operation{
		{Kind: OperationDLPNormalize, Profile: "pipelock-dlp-v1"},
		{Kind: OperationMatchingNormalize, Profile: "pipelock-matching-v1"},
	}
	for _, digest := range digests {
		t.Run(digest, func(t *testing.T) {
			t.Parallel()
			for _, op := range ops {
				t.Run(string(op.Kind), func(t *testing.T) {
					for _, tc := range pinned {
						recipe := Recipe{TransformProfileDigest: digest, Operations: []Operation{op}}
						got, err := recipe.Apply(tc.in)
						if err != nil || got != tc.want {
							t.Fatalf("%q replay = %q, %v; want %q", tc.in, got, err, tc.want)
						}
						if live := ForDLP(tc.in); op.Kind == OperationDLPNormalize && live == got {
							t.Fatalf("live DLP matched pinned replay for %q (%q)", tc.in, got)
						}
					}
				})
			}
		})
	}
}

// Changing the order must only add mappings: whatever the earlier order turned
// into ASCII, the live order turns into the same ASCII.
func TestMarkRemovalFirstKeepsEveryASCIIMapping(t *testing.T) {
	t.Parallel()
	mapFirst := livePipeline
	mapFirst.marksFirst = false
	mapped, gained := 0, 0
	for r := rune(utf8.RuneSelf); r <= utf8.MaxRune; r++ {
		if !utf8.ValidRune(r) {
			continue
		}
		before, after := mapFirst.dlp(string(r)), livePipeline.dlp(string(r))
		if before != "" && isMatchingASCII(before) {
			mapped++
			if after != before {
				t.Fatalf("U+%04X maps to %+q, was %+q", r, after, before)
			}
		} else if after != before {
			gained++
		}
	}
	if mapped == 0 || gained == 0 {
		t.Fatalf("fixture was vacuous: %d mapped, %d gained", mapped, gained)
	}
}
