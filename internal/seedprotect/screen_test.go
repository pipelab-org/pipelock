// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package seedprotect

import (
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"github.com/luckyPipewrench/pipelock/internal/normalize"
	"github.com/luckyPipewrench/pipelock/internal/testrand"
)

// TestInertRunesSurviveMatching holds MayContain's reading of an inert character
// to what the other two normalizations do with it.
func TestInertRunesSurviveMatching(t *testing.T) {
	for r := rune(utf8.RuneSelf); r <= 0xffff; r++ {
		if !utf8.ValidRune(r) || !normalize.DLPInert(r) {
			continue
		}
		text := "ab" + string(r) + "cd"
		if got := normalize.ForMatching(text); got != text {
			t.Fatalf("ForMatching changed inert %U: %q", r, got)
		}
		if got := normalize.ForMatchingSpaced(text); got != text {
			t.Fatalf("ForMatchingSpaced changed inert %U: %q", r, got)
		}
	}
}

// TestMayContainReadsThroughControls covers every ASCII control inside a word and
// between two.
func TestMayContainReadsThroughControls(t *testing.T) {
	word := "abandon"
	for b := range utf8.RuneSelf {
		if b >= 0x20 && b != 0x7f {
			continue
		}
		control := string(rune(b))
		phrase := strings.Repeat(word+" ", 11)
		for _, text := range []string{phrase + "aban" + control + "don", phrase + word + control + "x", strings.Repeat(word+control, 12)} {
			for _, reading := range []string{text, normalize.ForMatching(text), normalize.ForMatchingSpaced(text)} {
				if len(DetectSpans(reading, 12, false)) > 0 && !MayContain(text, 12) {
					t.Fatalf("missed the phrase in %q", text)
				}
			}
		}
	}
}

// TestMayContainNeverMissesAPhrase compares the screen with every reading it
// speaks for.
func TestMayContainNeverMissesAPhrase(t *testing.T) {
	rng := testrand.New(3, 5)
	between := []string{" ", " ", " ", "\n", ",", "-", "/", "_", "\t", "\r\n", "\u00a0", "\u200b", "\u2014", "\u00b7", "\u3000", "\x01", "\x7f", " \x02", "\u2022 ", "=", "\u00ad", "\v", "\f", "\x1c"}
	around := []string{"", " ", "\"", "x", "9 ", "\x01", "\x97", "\ufffd", "\u00e9", "\u4f60", "\u201c", "(", ".", "\u200b", "the ", "table "}
	words := make([]string, 0, len(wordIndex))
	for word := range wordIndex {
		words = append(words, word)
	}
	pick := func(items []string) string { return items[rng.IntN(len(items))] }
	held, refused := 0, 0
	for range 20000 {
		separator, vary := pick(between), rng.IntN(3) == 0
		var b strings.Builder
		b.WriteString(pick(around))
		for n := 9 + rng.IntN(6); n > 0; n-- {
			word := pick(words)
			switch rng.IntN(30) {
			case 0:
				word = strings.ToUpper(word)
			case 1:
				word = word[:1] + pick([]string{"\u200b", "\x03", "\u0301", "\ufffd", "\v", "\f", "\x1f", "\x7f"}) + word[1:]
			case 2:
				word = strings.ReplaceAll(word, "a", "\u0430")
			case 3:
				word = "zz" + word
			}
			b.WriteString(word)
			if vary {
				separator = pick(between)
			}
			b.WriteString(separator)
		}
		b.WriteString(pick(around))
		text := b.String()
		readings := []string{text, normalize.ForMatching(text), normalize.ForMatchingSpaced(text)}
		readings = append(readings, strings.FieldsFunc(text, func(r rune) bool {
			return r == utf8.RuneError || !unicode.IsPrint(r) && !unicode.Is(unicode.Cf, r) && r != '\n' && r != '\r' && r != '\t'
		})...)
		found := false
		for _, reading := range readings {
			found = found || len(DetectSpans(reading, 12, false)) > 0
		}
		may := MayContain(text, 12)
		if found && !may {
			t.Fatalf("missed the phrase in %q", text)
		}
		if found {
			held++
		} else if !may {
			refused++
		}
	}
	if held < 1000 || refused < 1000 {
		t.Fatalf("vacuous corpus: %d phrases, %d ruled out", held, refused)
	}
}
