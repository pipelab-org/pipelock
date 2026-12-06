// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package normalize

import (
	"math/rand/v2"
	"strings"
	"testing"
	"unicode/utf8"
)

// Verbatim origin/main copies (6530af1605) of the rewritten ForDLP entry.
func oldForDLP(s string) string {
	// Within ASCII, isDLPControl removes only C0 and DEL. Every remaining
	// byte is unchanged by the subsequent Unicode stages.
	for i := range len(s) {
		if s[i] >= utf8.RuneSelf {
			return normalizeSegmented(s, &segmentTablesOnce().dlp, forDLPFull)
		}
		if s[i] < ' ' || s[i] == 0x7f {
			return oldForDLPASCIIControls(s, i)
		}
	}
	return s
}

func oldForDLPASCIIControls(s string, first int) string {
	// Check the entire input before stripping: deletion could otherwise join
	// Unicode neighbours whose normalization depends on their adjacency.
	for i := first + 1; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			return normalizeSegmented(s, &segmentTablesOnce().dlp, forDLPFull)
		}
	}
	var out strings.Builder
	out.Grow(len(s) - 1)
	out.WriteString(s[:first])
	for i := first + 1; i < len(s); i++ {
		if s[i] >= ' ' && s[i] != 0x7f {
			out.WriteByte(s[i])
		}
	}
	return out.String()
}

func TestCanonForDLPMatchesOrigin(t *testing.T) {
	rnd := rand.New(rand.NewPCG(11, 12)) // #nosec G404 -- reproducible synthetic test corpus
	atoms := []string{
		"a", "Z", "0", "9", " ", "-", "_", "\x00", "\x01", "\t", "\n", "\x1f", "\x7f",
		"\xff", "\xfe", "\x80", "\xc0", "\xc3", "\xe2\x82", "\xed\xa0\x80", "\xf4\x90\x80\x80",
		"�", "��", "é", "é", "́", "Ａ", "１", "K", "ſ",
		"\u200b", " ", " ", "\U000E0041", "日", "а", "․", "ﬁ",
	}
	for range parityIterations(2_000_000) {
		var b strings.Builder
		for range rnd.IntN(12) {
			b.WriteString(atoms[rnd.IntN(len(atoms))])
		}
		s := b.String()
		if got, want := ForDLP(s), oldForDLP(s); got != want {
			t.Fatalf("ForDLP(%q) = %q, origin %q", s, got, want)
		}
	}
}

func TestCanonForDLPRawBytesMatchOrigin(t *testing.T) {
	rnd := rand.New(rand.NewPCG(13, 14)) // #nosec G404 -- reproducible synthetic test corpus
	for range parityIterations(2_000_000) {
		n := rnd.IntN(10)
		b := make([]byte, n)
		for i := range b {
			b[i] = byte(rnd.IntN(256)) // #nosec G404 G115 -- reproducible synthetic test corpus
		}
		s := string(b)
		if got, want := ForDLP(s), oldForDLP(s); got != want {
			t.Fatalf("ForDLP(%q) = %q, origin %q (valid=%v)", s, got, want, utf8.ValidString(s))
		}
	}
}

// parityIterations thins an exhaustive random sweep under the race detector
// and -short; the plain run still covers the full count.
func parityIterations(n int) int {
	if raceEnabled || testing.Short() {
		return max(n/20, 1000)
	}
	return n
}
