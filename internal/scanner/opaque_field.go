// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/luckyPipewrench/pipelock/internal/fileinspect"
	"github.com/luckyPipewrench/pipelock/internal/normalize"
)

const (
	// opaqueFieldWindow is the size of one injection scan of a binary request
	// field. Fields up to this size are scanned in one piece. One piece of a
	// whole media file spends the decode allowance on its noise.
	opaqueFieldWindow = 128 << 10
	// opaqueFieldOverlap is shared by neighboring windows. It is far wider
	// than the bounded gaps of the response patterns.
	opaqueFieldOverlap = 16 << 10
	// opaqueFieldEdge is kept at each end of a large binary field in a view
	// that joins fields. It exceeds the 4096-byte reassembly window.
	opaqueFieldEdge = 64 << 10
	// opaqueFieldGap is what stays at each end of a longer run of spaces,
	// controls and invisible characters. Matching ignores the controls or reads
	// the run as whitespace, so its length must not separate two words.
	opaqueFieldGap = 32
)

// largeOpaqueField reports a request field over one window that is binary by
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
// byte outside ASCII, which no text encoding uses, so an encoded run reaching
// an edge is never divided. A field without such a byte keeps its whole length.
func OpaqueFieldEdges(text, separator string) string {
	if len(text) <= 4*opaqueFieldEdge || !largeOpaqueField(text) {
		return text
	}
	text = shortenOpaqueGaps(text)
	if len(text) <= 4*opaqueFieldEdge {
		return text
	}
	head := opaqueCutAfter(text, opaqueFieldEdge)
	tail := len(text) - opaqueFieldEdge
	for tail > head && text[tail-1] < utf8.RuneSelf {
		tail--
	}
	if tail <= head {
		return text
	}
	return text[:head] + separator + text[tail:]
}

// opaqueCutAfter returns the first offset at or after at where a non-ASCII
// byte starts, or the length of text.
func opaqueCutAfter(text string, at int) int {
	for at < len(text) && text[at] < utf8.RuneSelf {
		at++
	}
	return at
}

func opaqueGapRune(r rune) bool { return unicode.IsSpace(r) || normalize.IsControlOrInvisible(r) }

// shortenOpaqueGaps cuts the middle out of long runs of spaces, controls and
// invisible characters. All other bytes stay as they are.
func shortenOpaqueGaps(text string) string {
	var out strings.Builder
	kept, runStart, runes := 0, -1, 0
	var ends [opaqueFieldGap]int // byte offsets of the last runes of the run
	flush := func(end int) {
		if runStart >= 0 && runes > 2*opaqueFieldGap {
			// ends is a ring; its oldest entry starts the tail that stays.
			out.WriteString(text[kept : runStart+opaqueRuneBytes(text[runStart:end], opaqueFieldGap)])
			kept = ends[runes%opaqueFieldGap]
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

func opaqueRuneBytes(text string, n int) int {
	for i := range text {
		if n == 0 {
			return i
		}
		n--
	}
	return len(text)
}

// scanOpaqueFieldForInjection scans every byte of a large binary field in
// overlapping windows. Each window has its own work limit and refuses the field
// when it reaches one.
func (s *Scanner) scanOpaqueFieldForInjection(ctx context.Context, text string) ResponseScanResult {
	text = shortenOpaqueGaps(text)
	var merged ResponseScanResult
	for start := 0; ; {
		// Extend through an ASCII run so a base64 or hex payload keeps the
		// alignment it has in a scan of the whole field. A fixed cap splits
		// that run, and the next window decodes the tail from the wrong offset.
		end := opaqueCutAfter(text, min(start+opaqueFieldWindow, len(text)))
		result := s.ScanResponseOutbound(ctx, text[start:end])
		result.InspectionIncomplete = result.InspectionIncomplete || merged.InspectionIncomplete
		mergeResponseBodyEvidence(&result, &merged)
		if !result.Clean || result.Failed() || end == len(text) {
			return result
		}
		merged, start = result, end-opaqueFieldOverlap
	}
}
