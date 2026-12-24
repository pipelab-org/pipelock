// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/luckyPipewrench/pipelock/internal/fileinspect"
	"github.com/luckyPipewrench/pipelock/internal/normalize"
)

const (
	// opaqueFieldWindow is the size of one section when a binary request field
	// is too large to scan for injection in one piece.
	opaqueFieldWindow = 128 << 10
	// opaqueFieldOverlap is shared by neighboring sections. It is far wider
	// than the bounded gaps of the response patterns.
	opaqueFieldOverlap = 16 << 10
	// opaqueFieldEdge is kept at each end of a large binary field in a view
	// that joins fields. It exceeds the 4096-byte reassembly window.
	opaqueFieldEdge = 64 << 10
	// opaqueFieldGap is what stays at each end of a longer run of spaces,
	// controls and invisible characters. Matching ignores the controls or reads
	// the run as whitespace, so its length must not separate two words.
	opaqueFieldGap = 32
	// opaqueFieldBreakSide is far wider than the bounded gaps of the patterns.
	opaqueFieldBreakSide = 4096
)

// opaqueFieldBreak stands for the removed middle of a field, so its two edges
// cannot form a value or phrase the field does not have. The replacement
// characters are neither spaces nor word characters; the line feed stops
// patterns that match within one line.
var opaqueFieldBreak = strings.Repeat("\ufffd", opaqueFieldBreakSide) + "\n" + strings.Repeat("\ufffd", opaqueFieldBreakSide)

// largeOpaqueField reports a request field over one section that is binary by
// the same printable-text rule as response bodies. The bytes decide; a
// declared media type is never consulted. Archives and compressed streams are
// excluded because their readers need the original bytes in one piece.
func largeOpaqueField(text string) bool {
	if len(text) <= opaqueFieldWindow {
		return false
	}
	data := []byte(text)
	if fileinspect.PrefixKind(data) != "" {
		return false
	}
	textual, err := isTextualResponseBody(context.Background(), data)
	return err == nil && !textual
}

// OpaqueFieldEdges returns the part of a field that can complete a value or a
// phrase with a neighboring field. Only large binary fields are reduced; the
// scan of each field alone covers its interior. Each cut moves inward to a
// byte that ends every encoded run, so an encoded run reaching
// an edge is never divided. A field without one keeps its whole length.
func OpaqueFieldEdges(text string) string {
	if len(text) <= 4*opaqueFieldEdge || !largeOpaqueField(text) {
		return text
	}
	text = shortenOpaqueGaps(text)
	if len(text) <= 4*opaqueFieldEdge {
		return text
	}
	head := opaqueCutAfter(text, opaqueFieldEdge)
	tail := opaqueRuneStart(text, len(text)-opaqueFieldEdge)
	for tail > head {
		r, size := utf8.DecodeLastRuneInString(text[:tail])
		if opaqueCutRune(r, size) {
			break
		}
		tail -= size
	}
	if tail <= head {
		return text
	}
	return text[:head] + opaqueFieldBreak + text[tail:]
}

// opaqueCutAfter returns the first offset near or after at where text can be
// cut, or the length of text.
func opaqueCutAfter(text string, at int) int {
	at = opaqueRuneStart(text, at)
	for at < len(text) {
		r, size := utf8.DecodeRuneInString(text[at:])
		if opaqueCutRune(r, size) {
			break
		}
		at += size
	}
	return at
}

// opaqueCutRune reports a byte that ends every encoded run. Only a byte that
// is not valid UTF-8 does: matching drops invisible characters and folds
// letters such as fullwidth ones to ASCII, so either can continue a run.
func opaqueCutRune(r rune, size int) bool {
	return r == utf8.RuneError && size == 1
}

// opaqueRuneStart moves at back to the start of the character it falls in.
func opaqueRuneStart(text string, at int) int {
	for back := 1; back < utf8.UTFMax && back <= at && at < len(text); back++ {
		if _, size := utf8.DecodeRuneInString(text[at-back:]); size > back {
			return at - back
		}
	}
	return at
}

func opaqueGapRune(r rune) bool { return unicode.IsSpace(r) || normalize.IsControlOrInvisible(r) }

// shortenOpaqueGaps cuts the middle out of long runs of spaces, controls and
// invisible characters, and keeps a line break that the middle held. A
// carriage return is a line break for the same patterns as a line feed. All
// other bytes stay as they are.
func shortenOpaqueGaps(text string) string {
	var out strings.Builder
	kept, runStart, runes := 0, -1, 0
	var ends [opaqueFieldGap]int // byte offsets of the last runes of the run
	flush := func(end int) {
		if runStart >= 0 && runes > 2*opaqueFieldGap {
			// ends is a ring; its oldest entry starts the tail that stays.
			cut := runStart + opaqueRuneBytes(text[runStart:end], opaqueFieldGap)
			out.WriteString(text[kept:cut])
			kept = ends[runes%opaqueFieldGap]
			out.WriteString(opaqueKeptBreak(text[cut:kept]))
		}
		runStart, runes = -1, 0
	}
	for i := 0; i < len(text); {
		r, size := utf8.DecodeRuneInString(text[i:])
		if (r != utf8.RuneError || size > 1) && opaqueGapRune(r) {
			if runStart < 0 {
				runStart = i
			}
			ends[runes%opaqueFieldGap] = i
			runes++
		} else {
			flush(i)
		}
		i += size
	}
	flush(len(text))
	if kept == 0 {
		return text
	}
	out.WriteString(text[kept:])
	return out.String()
}

// opaqueKeptBreak is the line break to put back when a gap's middle is removed.
// A line feed also covers a following carriage return: wording patterns treat
// either byte as the break. A carriage return alone still has to stay, because
// those patterns match it and a line feed would move a caret anchor.
func opaqueKeptBreak(middle string) string {
	switch {
	case strings.IndexByte(middle, '\n') >= 0:
		return "\n"
	case strings.IndexByte(middle, '\r') >= 0:
		return "\r"
	default:
		return ""
	}
}

func opaqueRuneBytes(text string, n int) int {
	for i := range text {
		if n == 0 {
			return i
		}
		n--
	}
	return len(text)
}

// scanOpaqueFieldForInjection scans a large binary field in one piece, as any
// other field. Only when that reaches the decode limit, usually on megabytes of
// compressed samples, do overlapping sections decide instead of a refusal.
func (s *Scanner) scanOpaqueFieldForInjection(ctx context.Context, text string) ResponseScanResult {
	return opaqueFieldResult(s.ScanResponseOutbound(ctx, text), func() ResponseScanResult {
		return s.scanOpaqueFieldSections(ctx, text)
	})
}

// opaqueFieldResult returns whole unless it reached the decode limit. Sections
// run after it, not beside it: they share its upload allowance and warnings.
func opaqueFieldResult(whole ResponseScanResult, sections func() ResponseScanResult) ResponseScanResult {
	if whole.ScanError != injectionDecodeLimitReason {
		return whole
	}
	return sections()
}

// scanOpaqueFieldSections scans every byte of a field in overlapping sections.
// Each has its own work limit and refuses the field when it reaches one. A
// finding does not end the scan: a caller that only warns about it must still
// learn that a later section could not be read.
func (s *Scanner) scanOpaqueFieldSections(ctx context.Context, text string) ResponseScanResult {
	text = shortenOpaqueGaps(text)
	var merged ResponseScanResult
	for start := 0; ; {
		// Extend through an ASCII run so a base64 or hex payload keeps the
		// alignment it has in a scan of the whole field. A fixed cap splits
		// that run, and the next section decodes the tail from the wrong offset.
		end := opaqueCutAfter(text, min(start+opaqueFieldWindow, len(text)))
		result := s.ScanResponseOutbound(ctx, text[start:end])
		result.InspectionIncomplete = result.InspectionIncomplete || merged.InspectionIncomplete
		mergeResponseBodyEvidence(&result, &merged)
		if result.Failed() {
			return result
		}
		if start > 0 && !merged.Clean {
			result.Clean, result.Assessment = false, merged.Assessment
			result.Matches = appendNewMatches(merged.Matches, result.Matches)
		}
		if end == len(text) {
			return result
		}
		merged, start = result, end-opaqueFieldOverlap
	}
}

// appendNewMatches adds the matches that found does not hold yet. Neighboring
// sections both report a match in their overlap.
func appendNewMatches(found, matches []ResponseMatch) []ResponseMatch {
	for _, match := range matches {
		if !slices.ContainsFunc(found, func(m ResponseMatch) bool {
			return m.PatternName == match.PatternName && m.MatchText == match.MatchText
		}) {
			found = append(found, match)
		}
	}
	return found
}
