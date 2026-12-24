// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package seedprotect

import (
	"sync"
	"unicode/utf8"

	"github.com/luckyPipewrench/pipelock/internal/normalize"
)

const (
	shortestWord = 3
	longestWord  = 8
)

// firstLetters marks the first three letters of every BIP-39 word.
var firstLetters = sync.OnceValue(func() *[26 * 26 * 26]bool {
	var table [26 * 26 * 26]bool
	for word := range wordIndex {
		table[(int(word[0]-'a')*26+int(word[1]-'a'))*26+int(word[2]-'a')] = true
	}
	return &table
})

// screenBytes says what each ASCII byte does to the token being read.
var screenBytes = func() (table [utf8.RuneSelf]uint8) {
	for b := range table {
		switch r := rune(b); {
		case b < 0x20 && b != '\t' && b != '\n' && b != '\r' || b == 0x7f:
			// Vertical tab and form feed are here too: they separate words in the
			// text as it is, and normalization removes them.
			table[b] = screenUnsure
		case isSeedBoundary(r):
			table[b] = screenBoundary
		case isSeedSeparator(r):
			table[b] = screenSeparator
		case b|0x20 >= 'a' && b|0x20 <= 'z':
			table[b] = screenLetter
		}
	}
	return table
}()

const (
	screenOther uint8 = iota // no word holds it
	screenLetter
	screenSeparator
	screenBoundary
	screenUnsure // normalization may remove it, or read it as a separator
)

// MayContain reports whether text could hold a seed phrase, read as it is, after
// normalize.ForMatching or normalize.ForMatchingSpaced, or cut at any character
// that is not printable. False is certain. It counts neighbouring dictionary
// words in one pass without allocating.
//
// A token of plain letters is a word or it is not, and any other token ends the
// phrase. Where normalization may change a token, the token counts as a word,
// and as one more for every such character in it, because each may turn out to
// separate two words.
func MayContain(text string, minWords int) bool {
	_, possible := Resume(text, minWords, 0)
	return possible
}

// Resume is MayContain for a part of a text that ends in a word separator, or
// with the text. words is the number of neighbouring dictionary words the part
// before it ended in, zero at the start, and the first result is the number for
// the part after it.
func Resume(text string, minWords, words int) (int, bool) {
	want := max(minWords, validLengths[0])
	prefixes := firstLetters()
	length, unsure, plain := 0, 0, true
	var token [longestWord]byte
	// finish counts the token read so far.
	finish := func() {
		switch {
		case unsure > 0:
			words += 1 + unsure
		case length == 0 && plain:
		case !plain || length < shortestWord || length > longestWord ||
			!prefixes[(int(token[0]-'a')*26+int(token[1]-'a'))*26+int(token[2]-'a')] || !isWordBytes(token[:length]):
			words = 0
		default:
			words++
		}
		length, unsure, plain = 0, 0, true
	}
	for i := 0; i < len(text); i++ {
		b := text[i]
		if b < utf8.RuneSelf {
			switch screenBytes[b] {
			case screenLetter:
				if length < longestWord {
					token[length] = b | 0x20
				}
				length++
			case screenSeparator, screenBoundary:
				finish()
				if words >= want {
					return words, true
				}
				if screenBytes[b] == screenBoundary {
					words = 0
				}
			case screenUnsure:
				unsure++
			default:
				// Whatever this character ends up beside, that is no word, so
				// no phrase goes on past it. The parts of this token before
				// its last unsure character may still be words.
				if words+unsure >= want {
					return want, true
				}
				words, unsure, plain = 0, 0, false
			}
			continue
		}
		r, size := utf8.DecodeRuneInString(text[i:])
		i += size - 1
		if !normalize.DLPInert(r) {
			unsure++
			continue
		}
		// This character stays as it is. It separates words, or no word holds it;
		// a cut there still leaves whole words on both sides.
		finish()
		if words >= want {
			return words, true
		}
		if !isSeedSeparatorFast(r) || isSeedBoundaryFast(r) {
			words = 0
		}
	}
	finish()
	return words, words >= want
}

func isWordBytes(word []byte) bool {
	_, ok := wordIndex[string(word)]
	return ok
}
