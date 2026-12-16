// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package seedprotect

import (
	"crypto/sha256"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/luckyPipewrench/pipelock/internal/normalize"
)

// validLengths are the BIP-39 mnemonic word counts (128-256 bits of entropy).
var validLengths = []int{12, 15, 18, 21, 24}

// SeedMatch is the internal detection result. Package-internal only -
// converted to TextDLPMatch at the scanner integration boundary.
// Never includes the actual mnemonic words.
type SeedMatch struct {
	WordCount     int    // 12, 15, 18, 21, or 24
	ChecksumValid bool   // true if BIP-39 checksum passed
	Encoded       string // "", "base64", "hex", "url"
}

// SeedSpan is a seed phrase match with byte offsets into the original text.
type SeedSpan struct {
	SeedMatch
	Start int
	End   int
}

type tokenSpan struct {
	word  string
	start int
	end   int
	// segment counts the seed boundaries (isSeedBoundary) before this token.
	// A phrase window must start and end in the same segment.
	segment int
}

// Detect scans text for BIP-39 seed phrases. Returns all matches found.
// minWords must be one of {12, 15, 18, 21, 24}.
// If verifyChecksum is true, only phrases with valid BIP-39 checksums are returned.
func Detect(text string, minWords int, verifyChecksum bool) []SeedMatch {
	spans := DetectSpans(text, minWords, verifyChecksum)
	if len(spans) == 0 {
		return nil
	}
	matches := make([]SeedMatch, 0, len(spans))
	for _, span := range spans {
		matches = append(matches, span.SeedMatch)
	}
	return matches
}

// DetectSpans scans text for BIP-39 seed phrases and returns byte offsets for
// each phrase. It uses the same checksum semantics as Detect.
func DetectSpans(text string, minWords int, verifyChecksum bool) []SeedSpan {
	// No window can match unless a single boundary-free segment contains at
	// least the smallest phrase length searched below. Every token is a
	// non-empty field between separators, so too few fields in every segment
	// rules a match out before any word is normalized.
	if !hasRawSegmentFields(text, max(minWords, validLengths[0])) {
		return nil
	}
	return detectSpansInTokens(tokenizeSeedSpans(text, true), minWords, verifyChecksum)
}

// detectSpansInTokens is DetectSpans after tokenization.
func detectSpansInTokens(tokens []tokenSpan, minWords int, verifyChecksum bool) []SeedSpan {
	if len(tokens) < minWords {
		return nil
	}

	var matches []SeedSpan
	for _, wantLen := range validLengths {
		if wantLen < minWords {
			continue
		}
		if wantLen > len(tokens) {
			break
		}
		for start := 0; start <= len(tokens)-wantLen; start++ {
			if !IsWord(tokens[start].word) {
				continue // early bail: first word not BIP-39
			}
			if tokens[start].segment != tokens[start+wantLen-1].segment {
				continue // window crosses a quote or bracket boundary
			}
			if !allBIP39(tokens[start : start+wantLen]) {
				continue
			}
			indices := wordIndices(tokens[start : start+wantLen])
			checksumOK := validateChecksum(indices)
			if verifyChecksum && !checksumOK {
				continue
			}
			matches = append(matches, SeedSpan{
				SeedMatch: SeedMatch{
					WordCount:     wantLen,
					ChecksumValid: checksumOK,
				},
				Start: tokens[start].start,
				End:   tokens[start+wantLen-1].end,
			})
			// Skip past this match to avoid overlapping detections
			start += wantLen - 1
		}
	}
	return matches
}

// isSeedSeparator splits on whitespace and common seed-phrase delimiters. It
// covers the full Go whitespace set (ASCII whitespace, NBSP, Unicode line and
// paragraph separators, NEL), the historical Mongolian vowel separator used in
// existing DLP whitespace normalization, Unicode dash punctuation (en/em/figure
// dashes vs ASCII hyphen), and literal , _ / | ; : • · delimiters seen in
// numbered or bulleted backups. Broadening this closes the "split words with a
// glyph the tokenizer ignores" evasion class.
//
// The URL delimiters ? # & = and the escape character \ also separate, and so
// does every seed boundary rune (see isSeedBoundary). BIP-39 English words are
// lowercase a-z only, so splitting on punctuation can never cut a real word.
// The separator set is a superset of the scanner's text-segment delimiters
// (scanner.isTextDLPEncodingDelimiter); a parity test in the scanner package
// fails if the two drift.
//
// "." is deliberately NOT a separator: the request-body scanner joins distinct
// JSON field values with "." (proxy.bodyDLPJoinSeparator) so cross-field DLP
// works without merging tokens. Treating "." as intra-phrase here would let the
// detector synthesize a mnemonic across separate fields (a false positive that
// proxy.TestScanRequestBody_SeedPhraseDoesNotSpanJSONFields guards against).
func isSeedSeparator(r rune) bool {
	if unicode.IsSpace(r) || unicode.Is(unicode.Pd, r) || r == '\u180E' {
		return true
	}
	switch r {
	case ',', '_', '/', '|', ';', ':', '•', '·', '?', '#', '&', '=', '\\':
		return true
	default:
		return isSeedBoundary(r)
	}
}

// seedSeparators caches the canonical separator predicate for the basic
// multilingual plane. Other runes use the same predicate directly.
var seedSeparators = func() (table [65536]bool) {
	for r := range rune(len(table)) {
		table[r] = isSeedSeparator(r)
	}
	return table
}()

func isSeedSeparatorFast(r rune) bool {
	if r >= 0 && r <= 0xffff {
		return seedSeparators[r]
	}
	return isSeedSeparator(r)
}

// isSeedBoundary reports quoting and enclosing punctuation. A boundary splits
// tokens like a separator, so a quote glued to the first or last word no
// longer hides a phrase serialized as a JSON string (MCP arguments, request
// bodies, receipts). It also ends the phrase: no match window spans a
// boundary. Before these runes split tokens, the glued quote kept adjacent
// JSON fields apart; without the boundary rule, raw JSON such as
// `...ten words"},"name":"write_file"` lets a structural key and value
// complete a checksum-valid mnemonic.
//
// The Unicode open/close (Ps, Pe) and initial/final quote (Pi, Pf) categories
// cover curly quotes, guillemets, CJK corner brackets, and fullwidth brackets.
// Fullwidth quote, apostrophe, and grave accent are listed explicitly: they
// are not in those categories, and NFKC folding to ASCII happens per token,
// after splitting.
func isSeedBoundary(r rune) bool {
	switch r {
	case '"', '\'', '`', '<', '>', '＂', '＇', '｀':
		return true
	default:
		return unicode.In(r, unicode.Ps, unicode.Pe, unicode.Pi, unicode.Pf)
	}
}

var seedBoundaries = func() (table [65536]bool) {
	for r := range rune(len(table)) {
		table[r] = isSeedBoundary(r)
	}
	return table
}()

func isSeedBoundaryFast(r rune) bool {
	if r >= 0 && r <= 0xffff {
		return seedBoundaries[r]
	}
	return isSeedBoundary(r)
}

// hasRawFields reports whether text splits into at least want non-empty
// fields under tokenizeWithSpans's separators. The token count never exceeds
// the field count, because appendTokenSpan keeps a subset of these fields.
func hasRawFields(text string, want int) bool {
	if want <= 0 {
		return true
	}
	fields := 0
	start := 0
	for i := 0; i < len(text); {
		var r rune
		var size int
		if b := text[i]; b < utf8.RuneSelf {
			r, size = rune(b), 1
		} else {
			r, size = utf8.DecodeRuneInString(text[i:])
		}
		if isSeedSeparatorFast(r) {
			if start < i {
				fields++
				if fields >= want {
					return true
				}
			}
			start = i + size
		}
		i += size
	}
	return start < len(text) && fields+1 >= want
}

// hasRawSegmentFields reports whether any single boundary-free segment of text
// splits into at least want non-empty fields under tokenizeWithSpans's
// separators. A phrase window must start and end in the same segment.
func hasRawSegmentFields(text string, want int) bool {
	if want <= 0 {
		return true
	}
	fields := 0
	start := 0
	for i := 0; i < len(text); {
		var r rune
		var size int
		if b := text[i]; b < utf8.RuneSelf {
			r, size = rune(b), 1
		} else {
			r, size = utf8.DecodeRuneInString(text[i:])
		}
		if isSeedSeparatorFast(r) {
			if start < i {
				fields++
				if fields >= want {
					return true
				}
			}
			if isSeedBoundaryFast(r) {
				fields = 0
			}
			start = i + size
		}
		i += size
	}
	return start < len(text) && fields+1 >= want
}

// tokenize splits text into lowercase words using seed phrase separators.
func tokenizeWithSpans(text string) []tokenSpan {
	return tokenizeSeedSpans(text, false)
}

func tokenizeSeedSpans(text string, wordsOnly bool) []tokenSpan {
	var tokens []tokenSpan
	if !wordsOnly {
		tokens = make([]tokenSpan, 0, 16)
	}
	start := 0
	segment := 0
	appendToken := func(end int) {
		if start >= end {
			return
		}
		raw := text[start:end]
		if wordsOnly {
			// Fast ASCII path: printable ASCII cannot change length under ForDLP,
			// and all BIP-39 English words are 3..8 lowercase a-z letters.
			pureASCII := true
			allAlpha := true
			for k := range len(raw) {
				b := raw[k]
				if b < ' ' || b >= 0x7f {
					pureASCII = false
					break
				}
				if (b < 'a' || b > 'z') && (b < 'A' || b > 'Z') {
					allAlpha = false
				}
			}
			if pureASCII {
				if !allAlpha || len(raw) < 3 || len(raw) > 8 {
					segment++
					return
				}
				var buf [8]byte
				for k := range len(raw) {
					b := raw[k]
					if b >= 'A' && b <= 'Z' {
						b += 'a' - 'A'
					}
					buf[k] = b
				}
				if !IsWord(string(buf[:len(raw)])) {
					segment++
					return
				}
				tokens = append(tokens, tokenSpan{word: string(buf[:len(raw)]), start: start, end: end, segment: segment})
				return
			}
		}
		// Match on canonical words while retaining offsets into the raw text.
		word := normalize.LowerText(normalize.ForDLP(strings.TrimSpace(raw)))
		if word == "" {
			return
		}
		if wordsOnly && !IsWord(word) {
			// Discard storage, but keep the boundary between adjacent runs of
			// dictionary words. No valid phrase can span this token.
			segment++
			return
		}
		tokens = append(tokens, tokenSpan{word: word, start: start, end: end, segment: segment})
	}
	for i := 0; i < len(text); {
		r, size := utf8.DecodeRuneInString(text[i:])
		if isSeedSeparatorFast(r) {
			appendToken(i)
			start = i + size
			if isSeedBoundary(r) {
				segment++
			}
		}
		i += size
	}
	appendToken(len(text))
	return tokens
}

// allBIP39 returns true if every word in the slice is a BIP-39 word.
func allBIP39(words []tokenSpan) bool {
	for _, w := range words {
		if !IsWord(w.word) {
			return false
		}
	}
	return true
}

// wordIndices converts words to their BIP-39 indices (0-2047).
func wordIndices(words []tokenSpan) []int {
	indices := make([]int, len(words))
	for i, w := range words {
		indices[i] = IndexOf(w.word)
	}
	return indices
}

// validateChecksum implements BIP-39 checksum validation.
// Each word index is 11 bits. The concatenated bits split into:
//   - entropy: first ENT bits (where ENT = wordCount * 11 - wordCount * 11 / 33)
//   - checksum: first ENT/32 bits of SHA-256(entropy)
func validateChecksum(indices []int) bool {
	totalBits := len(indices) * 11 // 11 bits per word
	checksumBits := totalBits / 33 // ENT/32, and totalBits = ENT + ENT/32 = 33*ENT/32
	entropyBits := totalBits - checksumBits

	// Pack word indices into a byte slice as a bitstream.
	data := make([]byte, (totalBits+7)/8)
	for i, idx := range indices {
		// Each index is 11 bits, big-endian into the bitstream.
		for bit := 10; bit >= 0; bit-- {
			bitPos := i*11 + (10 - bit)
			if idx&(1<<bit) != 0 {
				data[bitPos/8] |= 1 << (7 - bitPos%8)
			}
		}
	}

	// Extract entropy bytes (first entropyBits).
	entropyBytes := data[:entropyBits/8]

	// Compute SHA-256 of entropy.
	hash := sha256.Sum256(entropyBytes)

	// Compare leading checksumBits of hash against the checksum portion of data.
	for i := 0; i < checksumBits; i++ {
		dataBit := (data[(entropyBits+i)/8] >> (7 - (entropyBits+i)%8)) & 1
		hashBit := (hash[i/8] >> (7 - i%8)) & 1
		if dataBit != hashBit {
			return false
		}
	}
	return true
}
