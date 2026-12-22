// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"math/bits"
	"unicode/utf8"
)

const (
	swarOnes uint64 = 0x0101010101010101
	swarHigh uint64 = 0x8080808080808080
)

// loadWord reads eight little-endian bytes. The compiler merges the loads.
func loadWord(s string, at int) uint64 {
	b := s[at : at+8]
	return uint64(b[0]) | uint64(b[1])<<8 | uint64(b[2])<<16 | uint64(b[3])<<24 |
		uint64(b[4])<<32 | uint64(b[5])<<40 | uint64(b[6])<<48 | uint64(b[7])<<56
}

// asciiText reports whether every byte of value is below utf8.RuneSelf.
func asciiText(value string) bool {
	at := 0
	for ; at+32 <= len(value); at += 32 {
		if (loadWord(value, at)|loadWord(value, at+8)|loadWord(value, at+16)|loadWord(value, at+24))&swarHigh != 0 {
			return false
		}
	}
	for ; at+8 <= len(value); at += 8 {
		if loadWord(value, at)&swarHigh != 0 {
			return false
		}
	}
	for ; at < len(value); at++ {
		if value[at] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}

// asciiLowercaseMask marks, in each byte's high bit, the bytes 'a' through
// 'z' of a word whose bytes are all ASCII. Neither addition can carry out of
// a byte, because an ASCII byte plus 0x1f stays below 0x100.
func asciiLowercaseMask(word uint64) uint64 {
	fromA := word + swarOnes*(0x80-'a')
	pastZ := word + swarOnes*(0x80-('z'+1))
	return fromA &^ pastZ & swarHigh
}

// responseGramFilter records which 4-byte sequences occur in one text, hashed
// into a table sized to the text. A literal of four or more bytes occurs in
// the text only if each of its 4-byte sequences does, so an unrecorded one
// proves the literal absent without a search. A recorded sequence proves
// nothing: collisions and sequences at other positions leave the literal
// possibly present, and the caller runs the same search as before.
type responseGramFilter struct {
	table []uint64
	shift uint8
}

const (
	responseGramBytes = 4
	// Below this length the byte-pair filter already excludes most literals.
	responseGramMinText = 512
	// The table holds eight bits per text byte, up to 16 KiB.
	responseGramMaxBits = 17
)

func responseGramHash(word uint32) uint32 { return word * 0x9e3779b1 }

func (f *responseGramFilter) add(text string) {
	if len(text) < responseGramMinText {
		return
	}
	width := min(responseGramMaxBits, bits.Len(uint(len(text)))+3)
	f.shift = uint8((32 - width) & 31)
	f.table = make([]uint64, 1<<(width-6))
	table, shift := f.table, f.shift&31
	gram := uint32(text[0])<<8 | uint32(text[1])<<16 | uint32(text[2])<<24
	for at := responseGramBytes - 1; at < len(text); at++ {
		gram = gram>>8 | uint32(text[at])<<24
		index := responseGramHash(gram) >> shift
		table[int(index>>6)&(len(table)-1)] |= 1 << (index & 63)
	}
}

func (f *responseGramFilter) mayContain(grams []uint32) bool {
	if f.table == nil {
		return true
	}
	for _, hash := range grams {
		index := hash >> f.shift
		if f.table[index>>6]&(1<<(index&63)) == 0 {
			return false
		}
	}
	return true
}

// responseLiteralProbe is one literal's entries in a pair and a gram filter.
type responseLiteralProbe struct {
	pairs []uint16
	grams []uint32
}

func newResponseLiteralProbe(literal string) responseLiteralProbe {
	return responseLiteralProbe{pairs: literalBytePairs(literal), grams: literalGrams(literal)}
}

// literalGrams lists the hashes of every 4-byte sequence of literal.
func literalGrams(literal string) []uint32 {
	var grams []uint32
	for at := 0; at+responseGramBytes <= len(literal); at++ {
		grams = append(grams, responseGramHash(uint32(literal[at])|uint32(literal[at+1])<<8|uint32(literal[at+2])<<16|uint32(literal[at+3])<<24))
	}
	return grams
}

// responseDistanceKeep is 1 for a byte responseDistanceText keeps.
var responseDistanceKeep = func() [256]uint8 {
	var keep [256]uint8
	for b := range keep {
		if !responseDistanceWhitespace(rune(b)) {
			keep[b] = 1
		}
	}
	return keep
}()

func withoutResponseDistanceWhitespace(value string) string {
	out := make([]byte, len(value))
	n := 0
	for i := range len(value) {
		c := value[i]
		out[n] = c
		n += int(responseDistanceKeep[c])
	}
	if n == len(value) {
		return value
	}
	return string(out[:n])
}
