// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"strings"
	"testing"
	"unicode"
)

func TestStreamLowercaseSummary(t *testing.T) {
	for r := rune(0); r <= 0xffff; r++ {
		if (lowercaseChanges[r/64]&(1<<(r%64)) != 0) != (unicode.ToLower(r) != r) {
			t.Fatalf("case mapping differs for %U", r)
		}
	}
	for _, s := range []string{"Morning 青空 and 湖畔", "Café ΑΘΉΝΑ", "Hello 🌏", "東京1ABC京都"} {
		var got, want dlpLoweredBytes
		got.add(s)
		lower := strings.ToLower(s)
		for i := 0; i < len(lower); i++ {
			b := lower[i]
			want.present[b/64] |= 1 << (b % 64)
			if i > 0 {
				idx := bytePairIndex(lower[i-1], b)
				want.pairs[idx/64] |= 1 << (idx % 64)
			}
		}
		if got.present != want.present || got.pairs != want.pairs {
			t.Fatalf("summary differs for %q", s)
		}
	}
}

func TestStreamImagePrefixOffsets(t *testing.T) {
	for _, line := range []string{"morning", "time: 10:20", "日本語: DATA:IMAGE/", "::::data:image/", "data:image", "note:Data:Image/ here"} {
		if got, want := indexDataImagePrefix(line), strings.Index(strings.ToLower(line), dataImagePrefix); got != want {
			t.Errorf("prefix in %q at %d, want %d", line, got, want)
		}
	}
}
