// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

// Four-symbol substrings of two projections of the root views. Hash collisions
// only cause the ordinary matcher to run. This is scan-local state, independent
// of both the number of configured secrets and the size of the request.
type knownTextProjection struct {
	upper, digits [64]uint64
}

func projectionBit(word uint32) (uint32, uint64) {
	slot := (word * 2654435761) >> 20
	return slot >> 6, uint64(1) << (slot & 63)
}

func newKnownTextProjection(texts, lower []spanTextView) *knownTextProjection {
	p := new(knownTextProjection)
	for _, view := range texts {
		var upper, digits uint32
		for i := range len(view.text) {
			c := view.text[i]
			switch {
			case c >= 'A' && c <= 'Z':
				upper = upper<<8 | uint32(c)
				slot, bit := projectionBit(upper)
				p.upper[slot] |= bit
			case c >= '1' && c <= '9':
				digits = digits<<8 | uint32(c)
				slot, bit := projectionBit(digits)
				p.digits[slot] |= bit
			}
		}
	}
	// The hex matcher uses the lowered view. Only ASCII digits are retained
	// here, but the caller may supply independently transformed text.
	for i, view := range lower {
		if i < len(texts) && view.text == texts[i].text {
			continue
		}
		var digits uint32
		for j := range len(view.text) {
			c := view.text[j]
			if c >= '1' && c <= '9' {
				digits = digits<<8 | uint32(c)
				slot, bit := projectionBit(digits)
				p.digits[slot] |= bit
			}
		}
	}
	return p
}

func projectionPossible(set *[64]uint64, needle string, first, last byte) bool {
	var word uint32
	for i := range len(needle) {
		c := needle[i]
		if c < first || c > last {
			continue
		}
		word = word<<8 | uint32(c)
		if word>>24 != 0 {
			slot, bit := projectionBit(word)
			return set[slot]&bit != 0
		}
	}
	return true
}

// All uppercase letters are data in each supported base64 and base32
// alphabet. URL substitutions and padding disappear in this projection.
// Nonzero digits are data in hex even across radix prefixes, and the decimal
// delimiters contain none. A match therefore contains the needle's first
// four projected symbols consecutively in that projection of its view.
func (p *knownTextProjection) possible(e *knownSecretEncodings) bool {
	return projectionPossible(&p.upper, e.base64Std, 'A', 'Z') ||
		projectionPossible(&p.upper, e.base32Std, 'A', 'Z') ||
		projectionPossible(&p.digits, e.hex, '1', '9') ||
		projectionPossible(&p.digits, e.decimal[0], '1', '9')
}
