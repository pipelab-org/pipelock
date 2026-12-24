// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"math/rand"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"

	"github.com/luckyPipewrench/pipelock/internal/normalize"
)

func checkResponsePieces(t *testing.T, text string) {
	t.Helper()
	repair := func(s string) string { return string([]rune(s)) }
	var p, s strings.Builder
	eachResponsePiece(text, func(a, b string) bool {
		p.WriteString(repair(a))
		s.WriteString(repair(b))
		return true
	})
	if got, want := p.String(), repair(normalize.ForMatching(text)); got != want {
		t.Fatalf("primary pieces of %+q = %+q, want %+q", text, got, want)
	}
	if got, want := s.String(), repair(normalize.ForMatchingSpaced(text)); got != want {
		t.Fatalf("spaced pieces of %+q = %+q, want %+q", text, got, want)
	}
	if spacedResponseViewIsPrimary(text) && normalize.ForMatchingSpaced(text) != normalize.ForMatching(text) {
		t.Fatalf("spaced form of %+q was called equal to its normalized form", text)
	}
}

func TestResponsePiecesMatchPipelinesForEveryRune(t *testing.T) {
	for r := rune(0); r <= unicode.MaxRune; r++ {
		if !utf8.ValidRune(r) || r > 0x3ffff && r < 0xe0000 || r > 0xe0fff {
			continue // planes without assigned characters
		}
		if (testing.Short() || raceEnabled) && r > 0x2ff && r%7 != 0 {
			continue
		}
		// U+1B05 composes with what mark stripping leaves of some vowels.
		checkResponsePieces(t, "e"+string(r)+"\u0301x\u1b05"+string(r))
	}
}

func TestResponsePiecesMatchPipelines(t *testing.T) {
	// Characters that compose, decompose, reorder, disappear or turn into
	// several others, next to ordinary letters of several scripts.
	pools := [][]rune{
		[]rune("abc eio xyz .!?\n\t"),
		[]rune("\u0301\u0323\u0344\u0345\u034f\u3099\u309a\uff9e\uff9f\u0e38\u0fb2\u0f71"),
		[]rune("\u1100\u1161\u11a8\u3131\u314f\uac00\uac01\uffa1\uffc2"),
		[]rune("\x00\x01\x0b\x7f\u0085\u00ad\u200b\u200d\u2060\ufeff\u115f\u3164\uffa0\U000e0041"),
		[]rune("\u00e9\u00f8\u0131\u0430\u0435\u0456\u03bf\u03b9\u0390\u1f82\u01d5\u212a\u017f\u00bd\ufb01\ufdfa\u2126"),
		[]rune("\u1b05\u1b07\u1b35\u1b3b\u1b3d\u1b43\u0cbf\u0cc6\u0cc0\u0cc7\u0cca\u0cd5"),
		[]rune("\u4e00\u6c34\u30ab\u304b\u3000\u00a0\u2028\ufffd\ud7a3\ue000\U0001f600\U0001d400\U00020000"),
	}
	rnd := rand.New(rand.NewSource(5)) // #nosec G404 -- deterministic property corpus.
	rounds := 24000
	if testing.Short() || raceEnabled {
		rounds = 4000
	}
	for i := range rounds {
		var b strings.Builder
		for range 1 + rnd.Intn(14) {
			switch n := rnd.Intn(12); {
			case n < 9:
				pool := pools[rnd.Intn(len(pools))]
				b.WriteRune(pool[rnd.Intn(len(pool))])
			case n == 9:
				b.WriteByte(byte(0x80 + rnd.Intn(0x80))) // #nosec G115 -- below 256.
			case n == 10:
				b.WriteRune(rune(rnd.Intn(0xd800))) // #nosec G115 -- a valid scalar.
			default:
				b.WriteString(strings.Repeat(string(pools[1][rnd.Intn(len(pools[1]))]), rnd.Intn(40)))
			}
		}
		text := b.String()
		checkResponsePieces(t, text)
		if i%80 == 0 { // chunks of longer text
			long := strings.Repeat(text+" plain words between them\n", 90)
			if i%160 == 0 {
				long = strings.Repeat("\u6c34\u0301\n\u0301"+text, 400) // no plain place to cut nearby
			}
			var primary, spaced strings.Builder
			for rest := long; rest != ""; {
				end := responseChunkEnd(rest)
				checkResponsePieces(t, rest[:end])
				primary.WriteString(normalize.ForMatching(rest[:end]))
				spaced.WriteString(normalize.ForMatchingSpaced(rest[:end]))
				rest = rest[end:]
			}
			if primary.String() != normalize.ForMatching(long) || spaced.String() != normalize.ForMatchingSpaced(long) {
				t.Fatalf("the chunks of repeated %+q do not add up to its forms", text)
			}
			checkResponsePieces(t, long)
		}
	}
}

// spacedResponseViewIsPrimary relies on these bounds to rule out the joiner
// that normalization inserts after thirty non-starters.
func TestSpacedResponseRuneMarksCoverNonStarters(t *testing.T) {
	const maxNonStarters = 30
	most := 0
	for r := rune(0); r <= unicode.MaxRune; r++ {
		if !utf8.ValidRune(r) {
			continue
		}
		run, leading := 0, true
		for _, d := range norm.NFKD.String(string(r)) {
			if norm.NFKD.PropertiesString(string(d)).CCC() == 0 {
				run, leading = 0, false
				continue
			}
			run++
			most = max(most, run)
			if leading && spacedResponseRune(r) == spacedRuneOther {
				t.Fatalf("U+%04X starts with a non-starter but does not count as a mark", r)
			}
		}
	}
	if longest := (spacedResponseMaxMarks + 1) * most; longest >= maxNonStarters {
		t.Fatalf("%d marks of up to %d non-starters reach %d", spacedResponseMaxMarks, most, longest)
	}
}
