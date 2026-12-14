// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package normalize

import (
	"strings"
	"testing"
	"unicode"
)

func TestStreamMarkTable(t *testing.T) {
	for r := rune(0); r <= unicode.MaxRune; r++ {
		if isNonspacingMark(r) != unicode.Is(unicode.Mn, r) {
			t.Fatalf("mark classification differs for %U", r)
		}
	}
}

func TestStreamMatchingTextPrefix(t *testing.T) {
	for r := rune(extendedInertStart); r < extendedInertLimit; r++ {
		s := string(r)
		if StartsWithMatchingText(s) && strings.TrimSpace(recomposedMatchingFull(DecodeTags(s))) == "" {
			t.Fatalf("blank prefix %U", r)
		}
	}
	if !StartsWithMatchingText(" \t\r\n青空") || !StartsWithMatchingText("青空") || StartsWithMatchingText("") || StartsWithMatchingText("　") {
		t.Fatal("unexpected prefix classification")
	}
}
