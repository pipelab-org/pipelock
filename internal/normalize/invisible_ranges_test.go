// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package normalize

import (
	"testing"
	"unicode"
	"unicode/utf8"
)

// publishedDefaultIgnorable is the Default_Ignorable_Code_Point section of
// DerivedCoreProperties.txt. Unicode 15.0.0 and 17.0.0 publish the same list.
// https://www.unicode.org/Public/17.0.0/ucd/DerivedCoreProperties.txt
var publishedDefaultIgnorable = [][2]rune{
	{0x00AD, 0x00AD},
	{0x034F, 0x034F},
	{0x061C, 0x061C},
	{0x115F, 0x1160},
	{0x17B4, 0x17B5},
	{0x180B, 0x180F},
	{0x200B, 0x200F},
	{0x202A, 0x202E},
	{0x2060, 0x206F},
	{0x3164, 0x3164},
	{0xFE00, 0xFE0F},
	{0xFEFF, 0xFEFF},
	{0xFFA0, 0xFFA0},
	{0xFFF0, 0xFFF8},
	{0x1BCA0, 0x1BCA3},
	{0x1D173, 0x1D17A},
	{0xE0000, 0xE0FFF},
}

const mongolianVowelSeparator = '\u180E'

func TestInvisibleRangesMatchUnicodeProperties(t *testing.T) {
	t.Parallel()
	ignorable := make(map[rune]bool)
	for _, span := range publishedDefaultIgnorable {
		for r := span[0]; r <= span[1]; r++ {
			ignorable[r] = true
		}
	}
	if len(ignorable) != 4174 { // the total the published section states
		t.Fatalf("published list holds %d code points", len(ignorable))
	}
	for r := rune(0); r <= utf8.MaxRune; r++ {
		inTables := unicode.In(r, unicode.Other_Default_Ignorable_Code_Point, unicode.Cf, unicode.Variation_Selector)
		if ignorable[r] && !inTables {
			t.Errorf("U+%04X is in the published list but not in Go's tables (Unicode %s)", r, unicode.Version)
		}
		derived := (ignorable[r] || unicode.Is(unicode.Cf, r)) &&
			!unicode.Is(unicode.Prepended_Concatenation_Mark, r) && r != mongolianVowelSeparator
		fromTables := inTables && !unicode.In(r, unicode.White_Space, unicode.Prepended_Concatenation_Mark) && r != mongolianVowelSeparator
		if got := unicode.Is(InvisibleRanges, r); got != derived || got != fromTables {
			t.Errorf("U+%04X: invisible = %v, published list says %v, Unicode %s tables say %v", r, got, derived, unicode.Version, fromTables)
		}
		if unicode.Is(publishedInvisibleRanges, r) && !unicode.Is(InvisibleRanges, r) {
			t.Errorf("U+%04X was invisible in published profiles and is not now", r)
		}
		mark := unicode.Is(InvisibleRanges, r) && unicode.Is(unicode.Mn, r) && !unicode.Is(publishedInvisibleRanges, r)
		if got := unicode.Is(invisibleMarks, r); got != mark {
			t.Errorf("U+%04X: invisible mark = %v, want %v", r, got, mark)
		}
	}
}

// Every live pipeline must drop an invisible character from inside a word, or
// turn it into a space if the pipeline keeps word boundaries.
func TestLivePipelinesNeverKeepInvisibleCharacters(t *testing.T) {
	t.Parallel()
	pipelines := []struct {
		name   string
		run    func(string) string
		spaced bool
	}{
		{"dlp", ForDLP, false},
		{"matching", ForMatching, false},
		{"matching_spaced", ForMatchingSpaced, true},
		{"policy", ForPolicy, true},
		{"tool_text", ForToolText, false},
		{"tool_text_spaced", ForToolTextSpaced, true},
	}
	checked := 0
	for r := rune(0); r <= utf8.MaxRune; r++ {
		if !unicode.Is(InvisibleRanges, r) {
			continue
		}
		checked++
		if streamTailSubstantive(r) {
			t.Errorf("U+%04X counts toward a retained stream window", r)
		}
		for _, p := range pipelines {
			want := "wxyz"
			if p.spaced && !unicode.Is(invisibleMarks, r) {
				want = "wx yz"
			}
			if got := p.run("wx" + string(r) + "yz"); got != want {
				t.Errorf("%s with U+%04X = %+q, want %q", p.name, r, got, want)
			}
		}
	}
	if checked == 0 {
		t.Fatal("no invisible characters were checked")
	}
}

// A word that holds an invisible mark must stay one word in the views that
// split on the other invisible characters.
func TestSpacedViewsKeepWordsWithInvisibleMarks(t *testing.T) {
	t.Parallel()
	pipelines := map[string]func(string) string{
		"policy": ForPolicy, "matching_spaced": ForMatchingSpaced, "tool_text_spaced": ForToolTextSpaced,
	}
	for _, mark := range []string{"\u034F", "\u17B4", "\u180B", "\u180F"} {
		input := "ab" + mark + "cd\u200Bef"
		for name, run := range pipelines {
			if got := run(input); got != "abcd ef" {
				t.Errorf("%s(%+q) = %+q", name, input, got)
			}
		}
	}
}

func TestVisibleFormatCharactersAreKept(t *testing.T) {
	t.Parallel()
	for _, r := range []rune{0x0600, 0x06DD, 0x070F, 0x08E2, 0x110BD} {
		if got := ForMatching(string(r)); got != string(r) {
			t.Errorf("U+%04X = %+q", r, got)
		}
	}
	if got := ForMatching("ab\u180Ecd"); got != "ab cd" {
		t.Errorf("U+180E = %+q, want a space", got)
	}
}

// Evidence transform profiles v1 to v5 are published, so replay must keep the
// invisible set they shipped with.
func TestPublishedProfilesKeepPinnedInvisibleSet(t *testing.T) {
	t.Parallel()
	removed := make(map[rune]bool)
	for _, span := range [][2]rune{
		{0x00AD, 0x00AD},
		{0x115F, 0x1160},
		{0x200B, 0x200F},
		{0x202A, 0x202E},
		{0x2060, 0x2064},
		{0x2066, 0x2069},
		{0x3164, 0x3164},
		{0xFE00, 0xFE0F},
		{0xFEFF, 0xFEFF},
		{0xFFF9, 0xFFFB},
		{0xE0000, 0xE007F},
		{0xE0100, 0xE01EF},
	} {
		for r := span[0]; r <= span[1]; r++ {
			removed[r] = true
		}
	}
	for _, digest := range []string{
		EvidenceProvenanceProfileV1Digest,
		EvidenceProvenanceProfileV2Digest,
		EvidenceProvenanceProfileV3Digest,
		EvidenceProvenanceProfileV4Digest,
		EvidenceProvenanceProfileV5Digest,
	} {
		apply := func(op Operation, input string) string {
			got, err := (Recipe{TransformProfileDigest: digest, Operations: []Operation{op}}).Apply(input)
			if err != nil {
				t.Fatalf("%s %+q: %v", op.Kind, input, err)
			}
			return got
		}
		for r := rune(0xA0); r <= utf8.MaxRune; r++ {
			if !unicode.Is(InvisibleRanges, r) && !removed[r] {
				continue
			}
			input := "a" + string(r) + "z"
			stripped, spaced := input, input
			if removed[r] {
				stripped, spaced = "az", "a z"
			}
			if got := apply(Operation{Kind: OperationInvisibleStrip}, input); got != stripped {
				t.Fatalf("invisible_strip U+%04X = %+q, want %+q", r, got, stripped)
			}
			if got := apply(Operation{Kind: OperationInvisibleSpace}, input); got != spaced {
				t.Fatalf("invisible_space U+%04X = %+q, want %+q", r, got, spaced)
			}
		}
		for _, op := range []Operation{
			{Kind: OperationDLPNormalize, Profile: "pipelock-dlp-v1"},
			{Kind: OperationMatchingNormalize, Profile: "pipelock-matching-v1"},
		} {
			for input, want := range map[string]string{
				"a\u061Cz":     "a\u061Cz",
				"a\u206Az":     "a\u206Az",
				"a\U0001BCA0z": "a\U0001BCA0z",
				"a\U0001D173z": "a\U0001D173z",
				"a\uFFA0z":     "a\u1160z",
				"a\u200Bz":     "az",
			} {
				if got := apply(op, input); got != want {
					t.Fatalf("%s %+q = %+q, want %+q", op.Kind, input, got, want)
				}
			}
		}
	}
}
