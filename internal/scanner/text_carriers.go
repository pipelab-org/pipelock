// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"encoding/base64"
	"strings"
	"sync"
	"unicode"

	"github.com/luckyPipewrench/pipelock/internal/fileinspect"
)

// A section or piece can hold only part of a compressed file. Alone that part looks
// unreadable (or, for zlib, unconfirmed) and would either refuse the request or drop
// findings after the cut, while skipping the carrier altogether would lose secrets
// or nested unreadable archives inside it. When a carrier is cut by a section or
// piece boundary, we strip only that cut slice from the part and scan the full
// carrier once from the whole text, merging its real findings.

// textCarriers indexes the compressed-file carriers in one text, once needed, and
// caches each cut carrier's full scan so it runs at most once per mode.
type textCarriers struct {
	wholeOnce   sync.Once
	wholePrefix bool
	once        sync.Once
	runs        []*textCarrier
}

type textCarrier struct {
	start, end int
	dlpOnce    [8]sync.Once
	dlpRes     [8]TextDLPResult
	injOnce    sync.Once
	injRes     ResponseScanResult
}

func (t *sectionText) carrierRuns() []*textCarrier {
	if t.carriers == nil {
		return nil
	}
	t.carriers.once.Do(func() {
		t.carriers.runs = findCompressionCarriers(t.text)
	})
	return t.carriers.runs
}

// cutAtBase64Boundary reports whether pos cuts inside a base64/hex/base32 data run,
// between its data bytes and trailing '=' padding, or between two '=' padding bytes.
func cutAtBase64Boundary(text string, pos int) bool {
	if pos <= 0 || pos >= len(text) {
		return false
	}
	prev, next := text[pos-1], text[pos]
	return isBase64DataByte(prev) && (isBase64DataByte(next) || next == '=') || prev == '=' && next == '='
}

// mayHaveCutCarrier reports in O(1) whether [partStart, partEnd] could slice a
// compressed-file carrier in t.text (either at a base64/hex/base32 boundary or
// inside a whitespace-wrapped whole-text carrier).
func (t *sectionText) mayHaveCutCarrier(partStart, partEnd int) bool {
	if t.carriers == nil || partStart < 0 || partEnd > len(t.text) || partStart >= partEnd || (partStart == 0 && partEnd == len(t.text)) {
		return false
	}
	if cutAtBase64Boundary(t.text, partStart) || cutAtBase64Boundary(t.text, partEnd) {
		return true
	}
	t.carriers.wholeOnce.Do(func() {
		head := strings.TrimLeftFunc(t.text[:min(len(t.text), 2048)], unicode.IsSpace)
		t.carriers.wholePrefix = hasCompressionCarrierPrefix(head)
	})
	return t.carriers.wholePrefix
}

// findCompressionCarriers returns the byte spans of prefix-recognized compressed
// carriers in text, matching expandDLP's whole-text and run-span rules.
func findCompressionCarriers(text string) []*textCarrier {
	var runs []*textCarrier
	trimmed := strings.TrimSpace(text)
	if trimmed != "" && decodeCompressionCarrierAny(trimmed) != nil {
		start := strings.Index(text, trimmed)
		return []*textCarrier{{start: start, end: start + len(trimmed)}}
	}
	maxBase32Padding := base32Alphabets[0].padded.EncodedLen(1) - rawBase32Standard.EncodedLen(1)
	visitEncodedRunSpans(text, base64.RawStdEncoding.EncodedLen(4), func(run encodedRunSpan) bool {
		end := run.end
		for end < min(len(text), run.end+maxBase32Padding) && text[end] == '=' {
			end++
		}
		if decodeCompressionCarrierAny(text[run.start:end]) != nil {
			runs = append(runs, &textCarrier{start: run.start, end: end})
		}
		return true
	})
	return runs
}

func decodeCompressionCarrierAny(carrier string) []byte {
	raw := decodeCompressionCarrier(carrier)
	if raw == nil {
		raw = decodeCompressionBase32(carrier)
	}
	if raw == nil || fileinspect.PrefixKind(raw) == "" {
		return nil
	}
	return raw
}

// hasCompressionCarrierPrefix reports whether the start of run decodes to a
// recognized compressed-archive signature (base64, hex, or base32).
func hasCompressionCarrierPrefix(run string) bool {
	if len(run) < base64.RawStdEncoding.EncodedLen(2) {
		return false
	}
	const sampleLen = 2 * compressionHeaderBytes // covers 512-byte tar records in base64, base32, and hex
	if len(run) > sampleLen {
		// Keep a whole number of base64 (4), hex (2), and base32 (8) symbols.
		run = run[:sampleLen/8*8]
	}
	return decodeCompressionCarrierAny(run) != nil
}

// carrierRunCheck answers whether places in a text, asked for in order, lie in a
// compressed file. It reads each run once, however many places are in it.
type carrierRunCheck struct {
	text       string
	start, end int
	carrier    bool
}

func (c *carrierRunCheck) holds(at int) bool {
	if at < 0 || at >= len(c.text) || !isBase64DataByte(c.text[at]) {
		return false
	}
	if at >= c.end {
		c.start, c.end = at, at
		for c.start > 0 && isBase64DataByte(c.text[c.start-1]) {
			c.start--
		}
		for c.end < len(c.text) && isBase64DataByte(c.text[c.end]) {
			c.end++
		}
		padEnd := c.end
		maxBase32Padding := base32Alphabets[0].padded.EncodedLen(1) - rawBase32Standard.EncodedLen(1)
		for padEnd < min(len(c.text), c.end+maxBase32Padding) && c.text[padEnd] == '=' {
			padEnd++
		}
		c.carrier = hasCompressionCarrierPrefix(c.text[c.start:padEnd])
	}
	return c.carrier && at >= c.start
}

// cutCarriersIn returns the part with any genuinely cut compressed carriers removed
// (replaced by spaces) and the list of those cut carriers from t.text so the caller
// can scan each full carrier once and merge its findings. An intact carrier that
// lies completely inside [partStart, partEnd] is never stripped.
func (t *sectionText) cutCarriersIn(partStart, partEnd int) (rest string, cut []*textCarrier) {
	if t.carriers == nil || partStart < 0 || partEnd > len(t.text) || partStart >= partEnd || (partStart == 0 && partEnd == len(t.text)) {
		return "", nil
	}
	runs := t.carrierRuns()
	if len(runs) == 0 {
		return "", nil
	}
	part := t.text[partStart:partEnd]
	var out strings.Builder
	kept := 0
	for _, c := range runs {
		if c.end <= partStart || c.start >= partEnd {
			continue
		}
		// Only a carrier that extends outside [partStart, partEnd] was cut.
		if c.start >= partStart && c.end <= partEnd {
			continue
		}
		s := max(partStart, c.start) - partStart
		e := min(partEnd, c.end) - partStart
		if s >= kept {
			out.WriteString(part[kept:s])
			out.WriteByte(' ')
			kept = e
		}
		cut = append(cut, c)
	}
	if len(cut) == 0 {
		return "", nil
	}
	out.WriteString(part[kept:])
	return out.String(), cut
}

func (c *textCarrier) scanDLP(ctx context.Context, s *Scanner, full string, asText, asCards bool, opts textDLPOptions) TextDLPResult {
	idx := 0
	if asText {
		idx |= 1
	}
	if asCards {
		idx |= 2
	}
	if opts.typedCardView {
		idx |= 4
	}
	c.dlpOnce[idx].Do(func() {
		scanCtx, done := sectionScanContext(ctx)
		text, cards := "", ""
		if asText {
			text = full
		}
		if asCards {
			cards = full
		}
		c.dlpRes[idx] = s.scanTextDLPViews(scanCtx, text, cards, opts)
		done()
	})
	return c.dlpRes[idx]
}

func (c *textCarrier) scanInjection(ctx context.Context, s *Scanner, full string) ResponseScanResult {
	c.injOnce.Do(func() {
		scanCtx, done := sectionScanContext(ctx)
		c.injRes = s.ScanResponseOutbound(scanCtx, full)
		done()
	})
	return c.injRes
}

func isUnreadableFile(m TextDLPMatch) bool {
	return m.PatternName == UninspectableEncodedContentPattern && m.inspectionCompression.kind != "" && !m.inspectionCompression.starved
}

func isUnreadableFileError(r ResponseScanResult) bool {
	return strings.HasPrefix(r.ScanError, injectionInspectionPrefix) && r.ScanError != injectionDecodeLimitReason && !r.compressionStarved
}
