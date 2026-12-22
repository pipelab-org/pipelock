// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package normalize

import (
	"math/rand"
	"strings"
	"testing"

	"golang.org/x/text/unicode/norm"
)

// The references are the rune-at-a-time definitions the byte tables replace.
func leetspeakReference(s string) string {
	return strings.Map(func(r rune) rune {
		if at := strings.IndexRune("013457@$", r); at >= 0 && r < 0x80 {
			return rune("oieastas"[at])
		}
		return r
	}, s)
}

func foldVowelsReference(s string) string {
	return strings.Map(func(r rune) rune {
		switch r {
		case 'a', 'e', 'i', 'o', 'u':
			return 'a'
		case 'A', 'E', 'I', 'O', 'U':
			return 'A'
		}
		return r
	}, s)
}

func matchingSpacedReference(s string) string {
	spaced := func(s string) string {
		return strings.Map(func(r rune) rune {
			if isMatchingStripped(r) {
				return ' '
			}
			return r
		}, s)
	}
	return matchingNormalizeFull(spaced(norm.NFKC.String(spaced(s))), true)
}

func TestASCIIByteStagesMatchRuneStages(t *testing.T) {
	check := func(s string) {
		t.Helper()
		if got, want := Leetspeak(s), leetspeakReference(s); got != want {
			t.Fatalf("Leetspeak(%q) = %q, want %q", s, got, want)
		}
		if got, want := FoldVowels(s), foldVowelsReference(s); got != want {
			t.Fatalf("FoldVowels(%q) = %q, want %q", s, got, want)
		}
		if got, want := ForMatching(s), matchingNormalizeFull(s, true); got != want {
			t.Fatalf("ForMatching(%q) = %q, want %q", s, got, want)
		}
		if got, want := matchingNormalize(s, false), matchingNormalizeFull(s, false); got != want {
			t.Fatalf("matchingNormalize(%q) = %q, want %q", s, got, want)
		}
		if got, want := ForMatchingSpaced(s), matchingSpacedReference(s); got != want {
			t.Fatalf("ForMatchingSpaced(%q) = %q, want %q", s, got, want)
		}
		identity := true
		for i := range len(s) {
			identity = identity && isMatchingASCIIByte(s[i])
		}
		if got := isMatchingASCII(s); got != identity {
			t.Fatalf("isMatchingASCII(%q) = %v", s, got)
		}
	}
	for b := range 256 {
		for _, prefix := range []string{"", "a", "abcdefg", "abc\ndefghijk"} {
			check(prefix + string([]byte{byte(b)}))
			check(prefix + string([]byte{byte(b)}) + "tail of the text\r\n")
			for next := range 256 {
				check(prefix + string([]byte{byte(b), byte(next)}))
			}
		}
	}
	pieces := []string{"report 1337 @t $5\n", "\t", "\r\n", " ", "AEIOU", "\x00", "\x1f", "\x7f", "\x80", "\xff", "\u200b", "\u00a0", "\u00e9", "e\u0301", "\u0430", "\u3000", "\ufb03", "\ufffd", "\u4e2d", "\U0001f511", "\u2028"}
	rnd := rand.New(rand.NewSource(51)) // #nosec G404 -- deterministic property corpus.
	for range 20000 {
		var b strings.Builder
		for range rnd.Intn(20) {
			b.WriteString(pieces[rnd.Intn(len(pieces))])
		}
		check(b.String())
	}
	for _, n := range []int{511, 512, 513, 1025, 4096} {
		check(strings.Repeat("plain t3xt\n", n)[:n])
		check(strings.Repeat("ordinary", n)[:n] + "\u00e9")
	}
}
