// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package normalize

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestStreamScalarParity(t *testing.T) {
	for r := rune(0); r <= utf8.MaxRune; r++ {
		if !utf8.ValidRune(r) {
			continue
		}
		s := string(r)
		if LowerText(s) != strings.ToLower(s) || ContainsInvisible(s) != (isMatchingStripped(r) || foldsToInvisible(r)) {
			t.Fatalf("different transform at %U", r)
		}
	}
	for _, s := range []string{"", "朝日 川辺 公園", "Walking on the beach at noon", "Crème brûlée", "本日の天気 ☀️", "cafe\u0301", "\ufffd", string([]byte{0xe3, 0x81})} {
		if LowerText(s) != strings.ToLower(s) || ContainsInvisible(s) != strings.ContainsFunc(s, func(r rune) bool { return isMatchingStripped(r) || foldsToInvisible(r) }) {
			t.Fatal("different transform on a complete field")
		}
	}
}
