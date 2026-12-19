// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package normalize

import (
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

// inertRuneLimit bounds the precomputed tables. Every one- and two-byte UTF-8
// scalar is below it, which covers most scalars that decoding random bytes
// (hex, base64 and base32 views of signatures, keys and nonces) produces.
const inertRuneLimit = 0x800

// This range includes the kana and unified ideographs found in long Japanese
// streams. It uses a bitset only. Other non-inert runs keep the full pipeline.
const (
	extendedInertStart = 0x3000
	extendedInertLimit = 0xa000
)

type extendedInertTable [(extendedInertLimit - extendedInertStart) / 64]uint64

var extendedInertTables = sync.OnceValue(buildExtendedInertTables)

// segmentTable precomputes one pipeline over every scalar below
// inertRuneLimit.
//
// A scalar is inert when it is a stable code point in the UAX #15 sense for
// every normalization form the pipeline uses (canonical combining class 0, no
// decomposition, normalization quick check Yes, and no composition with a
// preceding or following scalar), is neither a combining mark (Mn) nor in the
// confusable map, is not removed by the strip stage, and passes the full
// pipeline unchanged on its own. U+FFFD is inert, and the strip stage turns
// every invalid UTF-8 byte into it.
//
// No stage can carry state across an inert scalar: the strip, confusable,
// mark-strip and whitespace stages act per scalar, and NFKC, NFD and NFC never
// compose, decompose or reorder across a stable code point. So the pipeline
// output of a string is the concatenation of the pipeline output of each
// maximal run between inert scalars, with the inert scalars copied through.
// Removed scalars are not split points, because removing one makes its
// neighbours adjacent; they stay inside their run.
type segmentTable struct {
	inert [inertRuneLimit / 64]uint64
	// single is the full pipeline output of each scalar alone. It is the
	// output of a run that holds exactly that scalar, since the run is
	// bounded by inert scalars or the ends of the string.
	single        [inertRuneLimit]string
	extendedIndex int
}

type segmentTables struct {
	dlp      segmentTable
	matching [2]segmentTable // index 1 recomposes with NFC, index 0 does not
	// dlpNoDigit marks non-ASCII scalars < inertRuneLimit that cannot produce an
	// ASCII digit under ForDLP and cannot combine backward across an NFKC
	// boundary (either stripped before NFKC, or NFKC BoundaryBefore with zero
	// ASCII digits in forDLPFull(string(r))).
	dlpNoDigit [inertRuneLimit / 64]uint64
}

var segmentTablesOnce = sync.OnceValue(buildSegmentTables)

func buildSegmentTables() *segmentTables {
	t := &segmentTables{}
	for i := range t.matching {
		t.matching[i].extendedIndex = i + 1
	}
	for r := rune(0); r < inertRuneLimit; r++ {
		single := string(r)
		isolated := boundaryIsolated(r)
		dlpOut := forDLPFull(single)
		t.dlp.fill(r, dlpOut, isolated && !isDLPStripped(r))
		if r >= utf8.RuneSelf && (isDLPStripped(r) || (norm.NFKC.PropertiesString(single).BoundaryBefore() && !containsASCIIDigit(dlpOut))) {
			t.dlpNoDigit[r/64] |= uint64(1) << (r % 64)
		}
		for i, recompose := range []bool{false, true} {
			t.matching[i].fill(r, matchingNormalizeFull(single, recompose), isolated && !isMatchingStripped(r))
		}
	}
	return t
}

func buildExtendedInertTables() *[4]extendedInertTable {
	var tables [4]extendedInertTable
	for r := rune(extendedInertStart); r < extendedInertLimit; r++ {
		text := string(r)
		offset := r - extendedInertStart
		word, mask := offset/64, uint64(1)<<(offset%64)
		// The spaced input first maps invisible characters, applies NFKC,
		// then maps invisible characters again. A visible normalized
		// scalar with a boundary before it survives all three steps.
		if !isMatchingStripped(r) && norm.NFKC.PropertiesString(text).BoundaryBefore() && norm.NFKC.IsNormalString(text) {
			tables[3][word] |= mask
		}
		if !boundaryIsolated(r) {
			continue
		}
		if !isDLPStripped(r) && forDLPFull(text) == text {
			tables[0][word] |= mask
		}
		if !isMatchingStripped(r) {
			if decomposedMatchingFull(text) == text {
				tables[1][word] |= mask
			}
			if recomposedMatchingFull(text) == text {
				tables[2][word] |= mask
			}
		}
	}
	return &tables
}

func (t *segmentTable) fill(r rune, out string, eligible bool) {
	t.single[r] = out
	if eligible && out == string(r) {
		t.inert[r/64] |= uint64(1) << (r % 64)
	}
}

// boundaryIsolated reports whether r is a stable code point for NFKC, NFKD,
// NFC and NFD and is untouched by the confusable and mark-strip stages.
func boundaryIsolated(r rune) bool {
	if unicode.Is(unicode.Mn, r) {
		return false
	}
	if _, ok := confusableMap[r]; ok {
		return false
	}
	single := string(r)
	for _, form := range []norm.Form{norm.NFKC, norm.NFD, norm.NFC, norm.NFKD} {
		p := form.PropertiesString(single)
		if p.Size() != len(single) || p.CCC() != 0 || p.LeadCCC() != 0 || p.TrailCCC() != 0 ||
			len(p.Decomposition()) != 0 || !p.BoundaryBefore() || !p.BoundaryAfter() {
			return false
		}
		if !form.IsNormalString(single) {
			return false
		}
	}
	return true
}

func isMatchingStripped(r rune) bool {
	if r <= 0x1F && r != '\t' && r != '\n' && r != '\r' {
		return true
	}
	return r == 0x7F || (r >= 0x80 && r <= 0x9F) || unicode.Is(InvisibleRanges, r)
}

func isDLPStripped(r rune) bool {
	return isDLPControl(r) || isExoticWhitespace(r)
}

func containsASCIIDigit(s string) bool {
	for i := range len(s) {
		if s[i] >= '0' && s[i] <= '9' {
			return true
		}
	}
	return false
}

// ForDLPMayHaveMinASCIIDigits reports whether ForDLP(text) could contain at
// least minimum ASCII digits. ASCII bytes never turn non-digits into digits
// under ForDLP, malformed UTF-8 becomes U+FFFD, and any non-ASCII scalar that
// is either stripped before NFKC or has NFKC BoundaryBefore with zero ASCII
// digits in its isolated DLP output cannot contribute a digit or compose
// backward. Any other non-ASCII scalar admits conservatively.
func ForDLPMayHaveMinASCIIDigits(text string, minimum int) bool {
	if minimum <= 0 {
		return true
	}
	var tables *segmentTables
	digits := 0
	for i := 0; i < len(text); {
		b := text[i]
		if b < utf8.RuneSelf {
			if b >= '0' && b <= '9' {
				digits++
				if digits >= minimum {
					return true
				}
			}
			i++
			continue
		}
		if b < 0xc2 || b >= 0xf5 {
			i++
			continue
		}
		r, size := utf8.DecodeRuneInString(text[i:])
		if r == utf8.RuneError {
			i += size
			continue
		}
		if r < inertRuneLimit {
			if tables == nil {
				tables = segmentTablesOnce()
			}
			if tables.dlpNoDigit[r/64]&(uint64(1)<<(r%64)) != 0 {
				i += size
				continue
			}
		} else if isDLPStripped(r) {
			i += size
			continue
		}
		return true
	}
	return false
}

func (t *segmentTable) isInert(r rune) bool {
	if r == utf8.RuneError {
		return true
	}
	return r >= 0 && r < inertRuneLimit && t.inert[r/64]&(uint64(1)<<(r%64)) != 0
}

// normalizeSegmented returns full(s), computed run by run between inert
// scalars. Invalid UTF-8 bytes are split points that become U+FFFD. When the
// output equals s, s is returned without allocating.
func normalizeSegmented(s string, t *segmentTable, full func(string) string) string {
	var out strings.Builder // zero capacity until the output first differs from s
	var extended *extendedInertTable
	runStart := -1
	pending := 0 // Start of the unchanged span waiting for a replacement.
	// An all-ASCII run bounded by inert scalars has no Unicode neighbours
	// that can compose across a deleted control. Emit its controls using
	// the selected pipeline's single-rune table. Never split a mixed run.
	ascii := true
	flush := func(end int) {
		run := s[runStart:end]
		if ascii {
			for i := range len(run) {
				b := run[i]
				if b >= ' ' && b != 0x7f {
					continue
				}
				replacement := t.single[b]
				if replacement == run[i:i+1] {
					continue
				}
				if out.Cap() == 0 {
					out.Grow(len(s))
				}
				out.WriteString(s[pending : runStart+i])
				out.WriteString(replacement)
				pending = runStart + i + 1
			}
		} else {
			r, size := utf8.DecodeRuneInString(run)
			var normalized string
			if size == len(run) && r < inertRuneLimit {
				normalized = t.single[r]
			} else {
				normalized = full(run)
			}
			if normalized != run {
				if out.Cap() == 0 {
					out.Grow(len(s))
				}
				out.WriteString(s[pending:runStart])
				out.WriteString(normalized)
				pending = end
			}
		}
		ascii = true
		runStart = -1
	}
	for i := 0; i < len(s); {
		b := s[i]
		var r rune
		size := 1
		if b < utf8.RuneSelf {
			r = rune(b)
		} else if b < 0xc2 || b >= 0xf5 {
			r = utf8.RuneError
		} else {
			r, size = utf8.DecodeRuneInString(s[i:])
		}
		invalid := r == utf8.RuneError && size == 1
		inert := !invalid && t.isInert(r)
		if !invalid && r >= extendedInertStart && r < extendedInertLimit {
			if extended == nil {
				extended = &extendedInertTables()[t.extendedIndex]
			}
			inert = extended.contains(r)
		}
		if !invalid && !inert {
			if runStart < 0 {
				runStart = i
			}
			ascii = ascii && b < utf8.RuneSelf
			i += size
			continue
		}
		if runStart >= 0 {
			flush(i)
		}
		if invalid {
			if out.Cap() == 0 {
				out.Grow(len(s))
			}
			out.WriteString(s[pending:i])
			out.WriteString("\ufffd")
			pending = i + size
		}
		i += size
	}
	if runStart >= 0 {
		flush(len(s))
	}
	if out.Cap() == 0 {
		return s
	}
	out.WriteString(s[pending:])
	// Avoid retaining oversized backing storage when a transform removed
	// most of the input.
	if out.Len() < out.Cap()/2 {
		return strings.Clone(out.String())
	}
	return out.String()
}

func (t *extendedInertTable) contains(r rune) bool {
	offset := r - extendedInertStart
	return t[offset/64]&(uint64(1)<<(offset%64)) != 0
}

// StartsWithMatchingText reports a sufficient condition for nonblank text.
// These isolated scalars pass unchanged through DecodeTags and the recomposed
// ForMatching pipeline, regardless of the suffix. False requires a full check.
func StartsWithMatchingText(s string) bool {
	for len(s) > 0 && (s[0] == ' ' || s[0] == '\n' || s[0] == '\r' || s[0] == '\t') {
		s = s[1:]
	}
	r, _ := utf8.DecodeRuneInString(s)
	return r >= extendedInertStart && r < extendedInertLimit && !unicode.IsSpace(r) &&
		extendedInertTables()[2].contains(r)
}

// SpacedInputUnchanged reports a sufficient condition for ForMatchingSpaced
// to receive the same input as ForMatching. Every printable ASCII run is
// already normalized and each admitted non-ASCII scalar starts a new NFKC
// segment. Unknown scalars take the ordinary path.
func SpacedInputUnchanged(s string) bool {
	var table *extendedInertTable
	for _, r := range s {
		if r >= ' ' && r <= '~' {
			continue
		}
		if r < extendedInertStart || r >= extendedInertLimit {
			return false
		}
		if table == nil {
			table = &extendedInertTables()[3]
		}
		if !table.contains(r) {
			return false
		}
	}
	return true
}
