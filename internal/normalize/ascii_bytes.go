// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package normalize

import (
	"strings"
	"unicode/utf8"
)

const (
	byteOnes uint64 = 0x0101010101010101
	byteHigh uint64 = 0x8080808080808080
)

// isMatchingASCII reports whether s holds only printable ASCII, tab, line feed
// and carriage return. Every stage of the matching pipelines leaves each of
// those bytes unchanged, and none of them combines with a neighbour.
func isMatchingASCII(s string) bool {
	i := 0
	for ; i+8 <= len(s); i += 8 {
		b := s[i : i+8]
		word := uint64(b[0]) | uint64(b[1])<<8 | uint64(b[2])<<16 | uint64(b[3])<<24 |
			uint64(b[4])<<32 | uint64(b[5])<<40 | uint64(b[6])<<48 | uint64(b[7])<<56
		// Without a byte of 0x80 or more, these mark a byte below a space and
		// a DEL. A mark can also carry into a higher byte, so a marked word is
		// decided byte by byte.
		del := word ^ byteOnes*0x7f
		if (word|(word-byteOnes*' ')|(del-byteOnes))&byteHigh == 0 {
			continue
		}
		for j := range len(b) {
			if !isMatchingASCIIByte(b[j]) {
				return false
			}
		}
	}
	for ; i < len(s); i++ {
		if !isMatchingASCIIByte(s[i]) {
			return false
		}
	}
	return true
}

func isMatchingASCIIByte(b byte) bool {
	return b >= ' ' && b <= '~' || b == '\t' || b == '\n' || b == '\r'
}

// asciiByteMap replaces single ASCII bytes. Bytes of 0x80 and above map to
// themselves, so it never touches a multibyte rune.
type asciiByteMap [256]byte

func newASCIIByteMap(pairs string) *asciiByteMap {
	var m asciiByteMap
	for b := range m {
		m[b] = byte(b & 0xff)
	}
	for i := 0; i+1 < len(pairs); i += 2 {
		m[pairs[i]] = pairs[i+1]
	}
	return &m
}

// apply returns what strings.Map returns for the same replacements, including
// its repair of malformed bytes and its reuse of an unchanged string.
func (m *asciiByteMap) apply(s string) string {
	if !utf8.ValidString(s) {
		return strings.Map(func(r rune) rune {
			if r < utf8.RuneSelf {
				return rune(m[r])
			}
			return r
		}, s)
	}
	i := 0
	for i < len(s) && m[s[i]] == s[i] {
		i++
	}
	if i == len(s) {
		return s
	}
	var out strings.Builder
	out.Grow(len(s))
	out.WriteString(s[:i])
	var chunk [512]byte
	for i < len(s) {
		n := min(len(chunk), len(s)-i)
		part := s[i : i+n]
		for j := range len(part) {
			chunk[j&(len(chunk)-1)] = m[part[j]]
		}
		out.Write(chunk[:n])
		i += n
	}
	return out.String()
}

var (
	leetspeakBytes = newASCIIByteMap("0o1i3e4a5s7t@a$s")
	foldVowelBytes = newASCIIByteMap("aaeaiaoauaAAEAIAOAUA")
)
