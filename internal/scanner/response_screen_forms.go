// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"strings"
	"sync/atomic"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"

	"github.com/luckyPipewrench/pipelock/internal/normalize"
)

// eachResponsePiece passes the two forms the matching passes derive from text
// to visit, piece by piece and in order: the normalized form, and the form
// with invisible characters spaced instead of removed. It stops when visit
// reports false. The concatenated pieces are ForMatching(text) and
// ForMatchingSpaced(text), except that a malformed byte may stand for the
// U+FFFD it becomes, which regular expressions and automata read alike.
//
// The pipelines work character by character except where normalization
// composes, decomposes or reorders. A character that starts a segment at every
// such stage keeps everything before it apart from everything after it, so
// text can be cut there. See responseRune.
func eachResponsePiece(text string, visit func(primary, spaced string) bool) bool {
	start := 0 // the unchanged run not visited yet
	for at := 0; at < len(text); {
		if at += matchingASCIIPrefix(text[at:]); at == len(text) {
			break
		}
		r, size := utf8.DecodeRuneInString(text[at:])
		form := responseRune(r)
		if form == responseRuneSame(r) {
			at += size
			continue
		}
		from := at
		if form == responseRuneJoins && at > start {
			_, before := utf8.DecodeLastRuneInString(text[start:at])
			from -= before
		}
		end := at + size
		controls := form == responseRuneJoins && r < utf8.RuneSelf
		joined := 1
		for end < len(text) {
			next, n := utf8.DecodeRuneInString(text[end:])
			if responseRune(next) != responseRuneJoins {
				break
			}
			controls = controls && next < utf8.RuneSelf
			joined++
			end += n
		}
		if controls {
			// Every joined character is an ASCII control: removed, or a space.
			from = at
		}
		if start < from && !visit(text[start:from], text[start:from]) {
			return false
		}
		start, at = end, end
		switch {
		case controls:
			for ; joined > 0; joined -= len(responseSpaces) {
				if !visit("", responseSpaces[:min(joined, len(responseSpaces))]) {
					return false
				}
			}
			continue
		case joined == 1 && form != responseRuneJoins:
			primary := string(rune(form - responseRuneBase)) // #nosec G115 -- holds a rune by construction.
			if !visit(primary, primary) {
				return false
			}
			continue
		}
		piece := text[from:end]
		primary := normalize.ForMatching(piece)
		spaced := primary
		if !spacedResponseViewIsPrimary(piece) {
			spaced = normalize.ForMatchingSpaced(piece)
		}
		if !visit(primary, spaced) {
			return false
		}
	}
	return start == len(text) || visit(text[start:], text[start:])
}

var responseSpaces = strings.Repeat(" ", 64)

// A rune's form is responseRuneJoins, or responseRuneBase plus the one rune
// both pipelines turn it into.
const (
	responseRuneUnknown = iota
	responseRuneJoins
	responseRuneBase
)

func responseRuneSame(r rune) uint32 { return responseRuneBase + uint32(r) } // #nosec G115 -- a decoded rune is not negative.

// responseRuneForms remembers forms as they are first asked for, like the
// normalizer's own memo of inert characters. Building all of them up front
// would cost more than most processes ever ask for.
var responseRuneForms [responseScreenWideEnd]atomic.Uint32

// responseRune returns the form of r. A character that does not join is cut
// off from the text before it at every stage of both pipelines:
//
//   - It is visible before and after compatibility folding, so no stage
//     removes it and brings its neighbors together.
//   - It starts a segment for the compatibility normalization, and so does the
//     first character it folds to, which the spaced pipeline normalizes again.
//   - What it folds to starts a segment for the canonical decomposition, and
//     what mark stripping and then the confusable map leave of that starts one
//     for the final composition.
//
// The remaining stages map characters one by one. A character that does join,
// or that turns into several, is normalized together with the text it may
// interact with.
func responseRune(r rune) uint32 {
	if r >= responseScreenWideEnd {
		return responseRuneJoins // rare enough to take the pipelines
	}
	if form := responseRuneForms[r].Load(); form != responseRuneUnknown {
		return form
	}
	form := newResponseRune(r)
	responseRuneForms[r].Store(form)
	return form
}

func newResponseRune(r rune) uint32 {
	if r < utf8.RuneSelf {
		if matchingASCIIByte(byte(r)) { // #nosec G115 -- r is ASCII.
			return responseRuneSame(r)
		}
		return responseRuneJoins
	}
	source := string(r)
	if r == utf8.RuneError {
		return responseRuneSame(r)
	}
	if normalize.ContainsInvisible(source) {
		return responseRuneJoins
	}
	folded := norm.NFKC.String(source)
	stripped := normalize.StripCombiningMarks(folded)
	mapped := normalize.ConfusableToASCII(stripped)
	if mapped == "" || !norm.NFKC.PropertiesString(source).BoundaryBefore() || !norm.NFKC.PropertiesString(folded).BoundaryBefore() ||
		!norm.NFD.PropertiesString(folded).BoundaryBefore() || !norm.NFC.PropertiesString(mapped).BoundaryBefore() {
		return responseRuneJoins
	}
	out := normalize.ForMatching(source)
	only, size := utf8.DecodeRuneInString(out)
	if size != len(out) || normalize.ForMatchingSpaced(source) != out {
		return responseRuneJoins
	}
	return responseRuneSame(only)
}

func matchingASCIIByte(b byte) bool {
	return b >= ' ' && b <= '~' || b == '\n' || b == '\t' || b == '\r'
}

// matchingASCIIPrefix returns the length of the leading run of bytes the
// matching normalization leaves alone.
func matchingASCIIPrefix(text string) int {
	const ones, high = 0x0101010101010101, 0x8080808080808080
	i := 0
	for i+8 <= len(text) {
		word := loadWord(text, i)
		// Without a byte of 0x80 or more, these mark a byte below a space and
		// a DEL. A mark can carry into a higher byte, so a marked word is
		// decided byte by byte.
		if (word|(word-ones*' ')|((word^ones*0x7f)-ones))&high == 0 {
			i += 8
			continue
		}
		for range 8 {
			if !matchingASCIIByte(text[i]) {
				return i
			}
			i++
		}
	}
	for i < len(text) && matchingASCIIByte(text[i]) {
		i++
	}
	return i
}

// spacedResponseViewIsPrimary reports a sufficient condition for
// ForMatchingSpaced and ForMatching to agree on text. Without an invisible or
// control character, before or after compatibility folding, the spaced
// pipeline only adds a compatibility normalization that the other one applies
// anyway. That normalization inserts an invisible joiner after thirty
// non-starters in a row. No character decomposes into more than three of
// them, so text with short runs of marks never gets one.
func spacedResponseViewIsPrimary(text string) bool {
	marks := 0
	for {
		if n := matchingASCIIPrefix(text); n > 0 {
			text, marks = text[n:], 0
		}
		if text == "" {
			return true
		}
		r, size := utf8.DecodeRuneInString(text)
		kind := spacedResponseRune(r)
		if marks++; kind != spacedRuneMark {
			marks = 0
		}
		if kind == spacedRuneInvisible || marks > spacedResponseMaxMarks || r == utf8.RuneError && size == 1 {
			return false
		}
		text = text[size:]
	}
}

// spacedResponseMaxMarks is how many marks in a row cannot make normalization
// insert a joiner.
const spacedResponseMaxMarks = 4

type spacedRuneKind uint8

const (
	spacedRuneOther spacedRuneKind = iota
	spacedRuneMark                 // its compatibility decomposition starts with a non-starter
	spacedRuneInvisible
)

func spacedResponseRune(r rune) spacedRuneKind {
	switch {
	case normalize.ContainsInvisible(string(r)):
		return spacedRuneInvisible
	case norm.NFKD.PropertiesString(string(r)).LeadCCC() != 0:
		return spacedRuneMark
	default:
		return spacedRuneOther
	}
}
