// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import "strings"

// The extra slot canonicalizes the mixed alphabet before testing membership.
const mixedToken = encodedTokenKinds

// preparedTokens belongs to one call. It holds only immutable spellings,
// never decoder output, prefix state, positions or scan decisions.
type (
	preparedTokens [encodedTokenKinds + 1]string
	tokenStep      struct {
		value byte
		inc   byte
	}
)

// Derive all projections from the same byte predicates as the individual
// normalizers. A rejected byte does not advance the output cursor.
var tokenSteps = func() (a [256][encodedTokenKinds + 1]tokenStep) {
	for i := range 256 {
		b := byte(i)
		for kind := range encodedTokenKinds + 1 {
			x := b
			switch kind {
			case encodedTokenBase32, encodedTokenBase32Hex:
				x = asciiUpperByte(b)
			case mixedToken:
				x = mixedBase64Byte(b)
			}
			step := tokenStep{value: x}
			test := kind
			if kind == mixedToken {
				test = encodedTokenBase64Std
			}
			if encodedTokenBytes[test][x] {
				step.inc = 1
			}
			a[i][kind] = step
		}
	}
	return
}()

// Limit scratch to the existing carrier cap. Short inputs are cheaper
// individually. Large inputs still use the full-length counting paths.
func prepareTokens(s string, classes decoderClass, known bool) *preparedTokens {
	var p preparedTokens
	return prepareTokensInto(&p, s, classes, known)
}

func prepareTokensInto(p *preparedTokens, s string, classes decoderClass, known bool) *preparedTokens {
	if len(s) < 16 || len(s) > maxReassembledTokenLen || classes&(decoderBase64|decoderBase32) != decoderBase64|decoderBase32 {
		return nil
	}
	if len(s) <= 256 {
		return prepareShortTokensInto(p, s, known)
	}
	// Each cursor is at most i before the write at byte i. Only the kept
	// prefix is copied out, so no result aliases this scratch.
	var buf [encodedTokenKinds + 1][maxReassembledTokenLen]byte
	var pos [encodedTokenKinds + 1]int
	sharedBase64 := !strings.ContainsAny(s, "+/-_")
	if sharedBase64 {
		if !known {
			for i := range len(s) {
				entry := &tokenSteps[s[i]]
				b0 := entry[encodedTokenBase64Std]
				buf[encodedTokenBase64Std][pos[encodedTokenBase64Std]] = b0.value
				pos[encodedTokenBase64Std] += int(b0.inc)
				b2 := entry[encodedTokenBase32]
				buf[encodedTokenBase32][pos[encodedTokenBase32]] = b2.value
				pos[encodedTokenBase32] += int(b2.inc)
			}
		} else {
			for i := range len(s) {
				entry := &tokenSteps[s[i]]
				b0 := entry[encodedTokenBase64Std]
				buf[encodedTokenBase64Std][pos[encodedTokenBase64Std]] = b0.value
				pos[encodedTokenBase64Std] += int(b0.inc)
				b2 := entry[encodedTokenBase32]
				buf[encodedTokenBase32][pos[encodedTokenBase32]] = b2.value
				pos[encodedTokenBase32] += int(b2.inc)
				b3 := entry[encodedTokenBase32Hex]
				buf[encodedTokenBase32Hex][pos[encodedTokenBase32Hex]] = b3.value
				pos[encodedTokenBase32Hex] += int(b3.inc)
			}
		}
		if n := pos[encodedTokenBase64Std]; n != len(s) && n >= 4 {
			str := string(buf[encodedTokenBase64Std][:n])
			p[encodedTokenBase64Std] = str
			p[encodedTokenBase64URL] = str
			p[mixedToken] = str
		}
		if n := pos[encodedTokenBase32]; n != len(s) && n >= 4 {
			p[encodedTokenBase32] = string(buf[encodedTokenBase32][:n])
		}
		if known {
			if n := pos[encodedTokenBase32Hex]; n != len(s) && n >= 4 {
				p[encodedTokenBase32Hex] = string(buf[encodedTokenBase32Hex][:n])
			}
		}
		return p
	}
	for i := range len(s) {
		entry := &tokenSteps[s[i]]
		for k := range encodedTokenKinds + 1 {
			buf[k][pos[k]] = entry[k].value
			pos[k] += int(entry[k].inc)
		}
	}
	for idx, n := range pos {
		k := encodedTokenKind(idx)
		if n == len(s) || n < 4 || k == encodedTokenBase32Hex && !known {
			continue
		}
		if (k == encodedTokenBase64URL || k == mixedToken) && pos[encodedTokenBase64Std] == n && string(buf[k][:n]) == p[encodedTokenBase64Std] {
			p[k] = p[encodedTokenBase64Std]
			continue
		}
		p[k] = string(buf[k][:n])
	}
	return p
}

// prepareShortTokensInto runs the same single-pass extraction as
// prepareTokensInto for inputs <= 256 bytes using a small stack buffer.
func prepareShortTokensInto(p *preparedTokens, s string, known bool) *preparedTokens {
	var buf [encodedTokenKinds + 1][256]byte
	var pos [encodedTokenKinds + 1]int
	sharedBase64 := !strings.ContainsAny(s, "+/-_")
	if sharedBase64 {
		if !known {
			for i := range len(s) {
				entry := &tokenSteps[s[i]]
				b0 := entry[encodedTokenBase64Std]
				buf[encodedTokenBase64Std][pos[encodedTokenBase64Std]] = b0.value
				pos[encodedTokenBase64Std] += int(b0.inc)
				b2 := entry[encodedTokenBase32]
				buf[encodedTokenBase32][pos[encodedTokenBase32]] = b2.value
				pos[encodedTokenBase32] += int(b2.inc)
			}
		} else {
			for i := range len(s) {
				entry := &tokenSteps[s[i]]
				b0 := entry[encodedTokenBase64Std]
				buf[encodedTokenBase64Std][pos[encodedTokenBase64Std]] = b0.value
				pos[encodedTokenBase64Std] += int(b0.inc)
				b2 := entry[encodedTokenBase32]
				buf[encodedTokenBase32][pos[encodedTokenBase32]] = b2.value
				pos[encodedTokenBase32] += int(b2.inc)
				b3 := entry[encodedTokenBase32Hex]
				buf[encodedTokenBase32Hex][pos[encodedTokenBase32Hex]] = b3.value
				pos[encodedTokenBase32Hex] += int(b3.inc)
			}
		}
		if n := pos[encodedTokenBase64Std]; n != len(s) && n >= 4 {
			str := string(buf[encodedTokenBase64Std][:n])
			p[encodedTokenBase64Std] = str
			p[encodedTokenBase64URL] = str
			p[mixedToken] = str
		}
		if n := pos[encodedTokenBase32]; n != len(s) && n >= 4 {
			p[encodedTokenBase32] = string(buf[encodedTokenBase32][:n])
		}
		if known {
			if n := pos[encodedTokenBase32Hex]; n != len(s) && n >= 4 {
				p[encodedTokenBase32Hex] = string(buf[encodedTokenBase32Hex][:n])
			}
		}
		return p
	}
	for i := range len(s) {
		entry := &tokenSteps[s[i]]
		for k := range encodedTokenKinds + 1 {
			buf[k][pos[k]] = entry[k].value
			pos[k] += int(entry[k].inc)
		}
	}
	for idx, n := range pos {
		k := encodedTokenKind(idx)
		if n == len(s) || n < 4 || k == encodedTokenBase32Hex && !known {
			continue
		}
		if (k == encodedTokenBase64URL || k == mixedToken) && pos[encodedTokenBase64Std] == n && string(buf[k][:n]) == p[encodedTokenBase64Std] {
			p[k] = p[encodedTokenBase64Std]
			continue
		}
		p[k] = string(buf[k][:n])
	}
	return p
}

func (p *preparedTokens) token(s string, k encodedTokenKind) string {
	if p != nil {
		return p[k]
	}
	switch k {
	case encodedTokenBase32:
		return normalizeFoldedBase32Token(s)
	case encodedTokenBase32Hex:
		return normalizeFoldedToken(s, k)
	case mixedToken:
		return normalizeMixedBase64Token(s)
	}
	return normalizeEncodedToken(s, k)
}
