// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package seedprotect

import (
	"slices"
	"strings"
	"testing"
)

func TestBenignTokenRunsKeepOffsetsAndBoundaries(t *testing.T) {
	const text = "apple river 日本語 apple river \"apple river\""
	tokens := tokenizeSeedSpans(text, true)
	if len(tokens) != 6 {
		t.Fatalf("dictionary token count = %d, want 6", len(tokens))
	}
	for i, tok := range tokens {
		if text[tok.start:tok.end] != tok.word || tok.segment != i/2 {
			t.Fatalf("token %d has incorrect offsets or boundary: %+v", i, tok)
		}
	}
	prose := strings.Repeat(text+"  ", 220)
	for _, checksum := range []bool{false, true} {
		want := detectSpansInTokens(tokenizeWithSpans(prose), validLengths[0], checksum)
		if got := DetectSpans(prose, validLengths[0], checksum); !slices.Equal(got, want) {
			t.Fatalf("clean corpus parity for checksum=%v: got %+v, want %+v", checksum, got, want)
		}
	}
}
