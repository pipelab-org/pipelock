// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package carddlp

import (
	"encoding/base64"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/luckyPipewrench/pipelock/internal/normalize"
)

// Payment vocabulary is based on Microsoft Purview's credit card SIT:
// https://learn.microsoft.com/en-us/purview/sit-defn-credit-card-number
// This subset excludes ambiguous standalone words such as account and credit.
// The symmetric 100-rune window is Pipelock policy, not Purview's 300 characters.
var (
	paymentContext = regexp.MustCompile(`(?i)(?:^|[^a-z0-9])(?:credit[ _-]*card|debit[ _-]*card|payment[ _-]*card|bank[ _-]*card|charge[ _-]*card|card[ _-]*(?:number|num|no|#|holder)|cc[ _-]*(?:number|num)|ccn|pan|primary[ _-]*account[ _-]*number|payment[ _-]*account[ _-]*number|visa|master[ _-]*card|amex|american[ _-]*express|diners[ _-]*club|unionpay|discover[ _-]*card|jcb[ _-]*card|cvv2?|cvc2?|security[ _-]*code|verification[ _-]*code|exp[ _-]*(?:date|month|year)|expiration|expiry|valid[ _-]*thru|good[ _-]*thru)(?:$|[^a-z0-9])|(?:^|[^a-z0-9])(?:card[ _-]*[:#]|cc[ _-]*#)`)
	paymentKeyName = regexp.MustCompile(`(?i)^(?:card|cc|card[ _-]*(?:no|number)|pan)$`)
	paymentKey     = regexp.MustCompile(`(?i)"(?:card|cc|card[ _-]*(?:no|number)|pan)"\s*:\s*"?[^"{}]*$`)
	expiryContext  = regexp.MustCompile(`\b(?:0[1-9]|1[0-2])\s*/\s*(?:[0-9]{4}|[0-9]{2})\b`)
)

// Corroborated is a positive-only promotion. Adding a payment label, expiry,
// or enclosing JSON card key never removes a candidate admitted by Visit.
func Corroborated(text string, c Candidate) bool {
	left, right := c.Start, c.End
	for n := 0; n < 100 && left > 0; n++ {
		_, size := utf8.DecodeLastRuneInString(text[:left])
		left -= size
	}
	for n := 0; n < 100 && right < len(text); n++ {
		_, size := utf8.DecodeRuneInString(text[right:])
		right += size
	}
	context := text[left:right]
	return paymentContext.MatchString(context) || hasCardExpiry(context) || paymentKey.MatchString(text[left:c.Start])
}

// MayBeCorroborated reports whether text contains any byte that could
// participate in paymentContext, paymentKey, or expiryContext (an ASCII letter,
// '/', or any non-ASCII byte that normalization might fold into one).
func MayBeCorroborated(text string) bool {
	for i := range len(text) {
		b := text[i]
		if (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || b == '/' || b >= utf8.RuneSelf {
			return true
		}
	}
	return false
}

func hasCardExpiry(text string) bool {
	for _, span := range expiryContext.FindAllStringIndex(text, -1) {
		before, after := strings.TrimSpace(text[:span[0]]), strings.TrimSpace(text[span[1]:])
		if !strings.HasSuffix(before, "/") && !strings.HasPrefix(after, "/") {
			return true
		}
	}
	return false
}

// CorroboratedKey recognizes an enclosing payment key independently of the
// value's length. A field label is schema evidence, not a nearby text window.
func CorroboratedKey(key string) bool {
	key = normalize.ForCardText(key)
	return paymentContext.MatchString(key) || paymentKeyName.MatchString(key)
}

// VisitWithKey applies the same candidate grammar with an enclosing key.
func VisitWithKey(text, key string, yield func(Candidate) bool) bool {
	if CorroboratedKey(key) {
		return visit(text, candidateView{strictSeparators: true}, yield)
	}
	return VisitCorroborated(text, yield)
}

// VisitCorroborated joins the ordinary presentation floor with additional
// separator-joined candidates only when positive payment context is present.
func VisitCorroborated(text string, yield func(Candidate) bool) bool {
	if Visit(text, false, yield) {
		return true
	}
	return visit(text, candidateView{strictSeparators: true}, func(c Candidate) bool { return Corroborated(text, c) && yield(c) })
}

// VisitStrict scans receipt content. Every candidate the ordinary traffic
// grammar admits is kept. The separator-stripped windows below are the strict
// extra: neighbour digits and public fixtures cannot hide a real card there.
// Identifier barriers limit only that extra pass. A letter-bearing token or a
// canonical UUID is not, by itself, a separator-stripped card, but a
// traffic-grammar card written inside it still stands. Returned offsets refer
// to the ForCardText-normalized view.
func VisitStrict(text string, yield func(Candidate) bool) bool {
	return VisitStrictNormalized(normalize.ForCardText(text), yield)
}

// hasStrictCardDigitRun reports whether text contains any run of at least
// MinDigits ASCII digits bridged only by bytes Visit or the strict
// separator-stripped pass can cross. Any non-ASCII byte conservatively keeps
// the run alive so UTF-8 decoding is skipped on pure-ASCII misses.
func hasStrictCardDigitRun(text string) bool {
	run := 0
	for i := range len(text) {
		b := text[i]
		if digit(b) {
			run++
			if run >= MinDigits {
				return true
			}
			continue
		}
		if run == 0 {
			continue
		}
		if separator(b) || controlSeparator(b) || b >= utf8.RuneSelf {
			continue
		}
		run = 0
	}
	return false
}

// VisitStrictNormalized runs the strict card screen on text exactly as given.
// ForCardText is not idempotent (a confusable can map to a letter that the next
// pass folds again), so callers that must match VisitStrict use VisitStrict.
func VisitStrictNormalized(text string, yield func(Candidate) bool) bool {
	if !hasStrictCardDigitRun(text) {
		return false
	}
	if Visit(text, false, func(c Candidate) bool {
		if c.PublicExample || IsPublicTestPAN(c.Digits) {
			return false
		}
		return yield(c)
	}) {
		return true
	}
	var digitBuf [64]byte
	var offsetBuf [64]int
	digits := digitBuf[:0]
	offsets := offsetBuf[:0]
	flush := func() bool {
		if len(digits) < MinDigits {
			digits = digits[:0]
			offsets = offsets[:0]
			return false
		}
		digitStr := string(digits)
		publicEnds := make([]int, len(digitStr))
		for public := range publicTestPANs {
			for offset := 0; offset < len(digitStr); {
				i := strings.Index(digitStr[offset:], public)
				if i < 0 {
					break
				}
				i += offset
				for start := i; start+MinDigits <= i+len(public); start++ {
					publicEnds[start] = max(publicEnds[start], i+len(public))
				}
				offset = i + 1
			}
		}
		for start := 0; start < len(digitStr); start++ {
			for size := MinDigits; size <= MaxDigits && start+size <= len(digitStr); size++ {
				value := digitStr[start : start+size]
				public := start+size <= publicEnds[start]
				if !public && ValidCardNumber(value) && !IsPublicTestPAN(value) && yield(Candidate{Start: offsets[start], End: offsets[start+size-1] + 1, Digits: value}) {
					return true
				}
			}
		}
		digits = digits[:0]
		offsets = offsets[:0]
		return false
	}
	barriers := strictIdentifierSpans(text)
	nextBarrier := 0
	for i := 0; i < len(text); {
		if nextBarrier < len(barriers) && i == barriers[nextBarrier].start {
			if flush() {
				return true
			}
			i = barriers[nextBarrier].end
			nextBarrier++
			continue
		}
		size := 1
		switch {
		case digit(text[i]):
			digits = append(digits, text[i])
			offsets = append(offsets, i)
		case separator(text[i]) || controlSeparator(text[i]):
		default:
			var unicodeSeparator bool
			if text[i] >= utf8.RuneSelf {
				var r rune
				r, size = utf8.DecodeRuneInString(text[i:])
				unicodeSeparator = strictUnicodeSeparator(r)
			}
			if !unicodeSeparator && flush() {
				return true
			}
		}
		i += size
	}
	return flush()
}

// strictUnicodeSeparator reports the non-ASCII dashes, minus signs and spaces
// that receipts treat like their ASCII separators, so a typographic dash or a
// no-break space cannot split a card out of strict receipt scanning. Unicode
// classifies them as dash punctuation (Pd) or space separators (Zs); U+2212
// MINUS SIGN is a math symbol and is listed explicitly.
func strictUnicodeSeparator(r rune) bool {
	return r == '\u2212' || unicode.Is(unicode.Pd, r) || unicode.Is(unicode.Zs, r)
}

// identifierByte includes UUID/request-ID separators and both base64
// alphabets. Padding terminates the token.
// Punctuation outside this alphabet and whitespace terminate the token. A
// digit-only token is still scanned, however long or oddly grouped it is.
func identifierByte(b byte) bool {
	return word(b) || b == '-' || b == '/' || b == '+'
}

func asciiLetter(b byte) bool { return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' }

// canonicalUUID recognizes the complete hexadecimal 8-4-4-4-12 wire shape,
// including the rare UUID whose hex groups happen to contain only digits.
func canonicalUUID(token string) bool {
	if len(token) != 36 {
		return false
	}
	for i := range len(token) {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if token[i] != '-' {
				return false
			}
			continue
		}
		b := token[i]
		isHex := digit(b) || b >= 'a' && b <= 'f' || b >= 'A' && b <= 'F'
		if !isHex {
			return false
		}
	}
	return true
}

// A payment label attached to a digit presentation is positive context, not
// an opaque identifier (for example card-4019-...). Do not exempt its digits.
func paymentToken(token string) bool {
	first := -1
	for i := range len(token) {
		if digit(token[i]) {
			first = i
			break
		}
	}
	if first <= 0 {
		return false
	}
	for i := first + 1; i < len(token); i++ {
		if asciiLetter(token[i]) {
			return false
		}
	}
	return CorroboratedKey(strings.TrimRight(token[:first], "-_/"))
}

type identifierSpan struct{ start, end int }

// Slashes separate path components and card groups. Only a canonical binary
// digest may claim its full slash-bearing token as base64; other tokens are
// classified component by component so folder/PAN and UUID/PAN keep scanning.
func strictIdentifierSpans(text string) []identifierSpan {
	var spans []identifierSpan
	for start := 0; start < len(text); {
		if !identifierByte(text[start]) {
			start++
			continue
		}
		end := start
		hasDigit := false
		hasLetter := false
		hasSlash := false
		for end < len(text) && identifierByte(text[end]) {
			b := text[end]
			switch {
			case digit(b):
				hasDigit = true
			case asciiLetter(b):
				hasLetter = true
			case b == '/':
				hasSlash = true
			}
			end++
		}
		// A digit-free opaque identifier always contains an ASCII letter (or
		// '+' for a valid base64 digest), which flushes any active digit run
		// in VisitStrictNormalized without adding digits. Omitting its span
		// preserves VisitStrictNormalized output identically.
		if !hasDigit {
			start = end
			continue
		}
		token := text[start:end]
		if !hasSlash || encodedDigestToken(token) {
			if hasLetter && !paymentToken(token) || canonicalUUID(token) {
				spans = append(spans, identifierSpan{start, end})
			}
		} else {
			partStart := start
			for partStart <= end {
				partEnd := partStart
				partDigit := false
				partLetter := false
				for partEnd < end && text[partEnd] != '/' {
					b := text[partEnd]
					if digit(b) {
						partDigit = true
					} else if asciiLetter(b) {
						partLetter = true
					}
					partEnd++
				}
				if partDigit {
					part := text[partStart:partEnd]
					if partLetter && !paymentToken(part) || canonicalUUID(part) {
						spans = append(spans, identifierSpan{partStart, partEnd})
					}
				}
				partStart = partEnd + 1
			}
		}
		start = end
	}
	return spans
}

func encodedDigestToken(token string) bool {
	// Padding ends the lexical token. Raw decoding accepts either padded
	// digest's body or a deliberately unpadded SHA-256/SHA-512 representation.
	if len(token) != 43 && len(token) != 86 {
		return false
	}
	decoded, err := base64.RawStdEncoding.Strict().DecodeString(token)
	return err == nil && (len(decoded) == 32 || len(decoded) == 64)
}
