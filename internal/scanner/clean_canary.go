// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"strings"
	"unicode/utf8"
)

// canaryScreen rules canary tokens out of a text for the clean proofs.
//
// The scan looks for a token, or for a window of it, in the lowercase text, in the
// text without the characters canonicalizeCanaryText drops, and in what a list of
// character codes spells. Dropping those characters from both sides keeps every
// match, so one automaton over the values without them covers all three. It also
// steps over every other character that no value has, which can only find more.
//
// Decoded text gets the same checks. There the proofs also treat a token as a known
// secret (compileReceiptSecretPhase0Plan), whose screens refuse any decode with
// room for one.
type canaryScreen struct {
	values literalAutomaton[int]
}

// canaryMinSymbols is the fewest characters a value may have left. Fewer would turn
// up in ordinary text, and every proof would fail after most of its work.
const canaryMinSymbols = 8

// canaryBytes maps the characters of a text to those of the automaton, with -1 for
// what it steps over.
var canaryBytes = func() (values [256]int16) {
	for i := range values {
		values[i] = -1
		if b := byte(i & 0xff); b > ' ' && b < 0x7f && canonicalizeCanaryText(string(rune(b))) != "" {
			values[i] = int16(asciiLowerByte(b))
		}
	}
	return values
}()

// canaryLiterals returns every text whose presence makes the scan report one of
// tokens.
func canaryLiterals(tokens []compiledCanaryToken) []string {
	var literals []string
	read := make(map[*knownValueWindowCandidate]bool) // tokens share their window lists
	for _, token := range tokens {
		literals = append(literals, token.normalizedLower)
		if token.canonicalLower != "" {
			literals = append(literals, token.canonicalLower)
		}
		for _, index := range []knownValueWindowIndex{token.partialWindows, token.canonicalPartialWindows} {
			if len(index.windows) == 0 || read[&index.windows[0]] {
				continue
			}
			read[&index.windows[0]] = true
			for i := range index.windows {
				literals = append(literals, string(index.windows[i].window.value[:]))
			}
		}
	}
	return literals
}

// newCanaryScreen returns nil when a token does not fit: one with characters
// outside ASCII, one that is shorter than knownMin, or too many of them.
func newCanaryScreen(tokens []compiledCanaryToken, knownMin int) *canaryScreen {
	c := &canaryScreen{values: newLiteralAutomaton[int](utf8.RuneSelf)}
	const longest = 48 // a prefix is enough to refuse a text
	for _, token := range tokens {
		if len(token.normalizedLower) < knownMin {
			return nil
		}
	}
	for _, literal := range canaryLiterals(tokens) {
		value := canonicalizeCanaryText(literal)
		value = value[:min(len(value), longest)]
		if len(value) < canaryMinSymbols {
			return nil
		}
		for i := range len(value) {
			if canaryBytes[value[i]] < 0 {
				return nil
			}
		}
		c.values.add(value, &canaryBytes, 1)
		if len(c.values.building)*c.values.width*4 > receiptProofMaxSecretACBytes {
			return nil
		}
	}
	c.values.build()
	return c
}

// canaryFolds reports whether text has one of the two characters outside ASCII
// that lowercase to a letter in it.
func canaryFolds(text string) bool {
	return strings.Contains(text, "\u212a") || strings.Contains(text, "\u0130")
}

// clean reports that the scan finds no canary token in text, as it is, without its
// separators, or in a list of character codes. It says nothing about decodes.
func (c *canaryScreen) clean(text string) bool {
	var spelled, codes uint32
	return c == nil || c.resume(&spelled, text) && c.resumeCodes(&codes, text)
}

// codesClean is the part of clean about character codes.
func (c *canaryScreen) codesClean(text string) bool {
	var codes uint32
	return c == nil || c.resumeCodes(&codes, text)
}

// resume continues over text and reports that no value ends in it.
func (c *canaryScreen) resume(state *uint32, text string) bool {
	if canaryFolds(text) {
		text = strings.ToLower(text)
	}
	return !automatonHits(&c.values, &canaryBytes, text, nil, state)
}

// canaryCodeBytes are the bytes of a number for decodeDecimalCharacterCodes. All
// others separate two.
var canaryCodeBytes = func() (member [256]bool) {
	for i := range utf8.RuneSelf {
		member[i] = !isDecimalCodeSeparator(rune(i))
	}
	return member
}()

// resumeCodes continues over text and reports that no value ends in the characters
// its numbers spell. Any text may stand between two numbers of a list, so a list
// goes on from one stretch to the next; the number itself never does. The scan also
// wants a list to have minDecimalCodeRun numbers, which any value has.
func (c *canaryScreen) resumeCodes(state *uint32, text string) bool {
	at := *state
	for i := 0; i < len(text); i++ {
		if !canaryCodeBytes[text[i]] {
			continue
		}
		start := i
		for i < len(text) && canaryCodeBytes[text[i]] {
			i++
		}
		code, ok := parseDecimalCharacterCode(text[start:i])
		if !ok {
			at = 0
			continue
		}
		switch code {
		case '\u212a':
			code = 'k'
		case '\u0130':
			code = 'i'
		}
		if code >= utf8.RuneSelf || canaryBytes[code] < 0 {
			continue
		}
		if at = c.values.step(at, canaryBytes[code]); at&literalAutomatonOutBit != 0 {
			return false
		}
	}
	*state = at
	return true
}
