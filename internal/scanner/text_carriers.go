// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"encoding/base64"
	"slices"
	"strings"
	"sync"

	"github.com/luckyPipewrench/pipelock/internal/fileinspect"
)

// A section or piece can hold only part of a compressed file. Alone that part looks
// unreadable and would refuse the request, while skipping the carrier altogether
// would lose secrets or nested unreadable archives inside it. When a carrier is cut
// by a section or piece boundary, we strip only that cut slice from the part and
// scan the full carrier once from the whole text, merging its real findings.

// textCarriers indexes the compressed-file carriers in one text, once needed, and
// caches each cut carrier's full scan so it runs at most once per mode.
type textCarriers struct {
	once sync.Once
	runs []*textCarrier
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
	data := func(i int) bool { return isBase64DataByte(c.text[i]) || c.text[i] == '=' }
	if at < 0 || at >= len(c.text) || !data(at) {
		return false
	}
	if at >= c.end {
		c.start, c.end = at, at
		for c.start > 0 && isBase64DataByte(c.text[c.start-1]) {
			c.start--
		}
		for c.end < len(c.text) && data(c.end) {
			c.end++
		}
		c.carrier = hasCompressionCarrierPrefix(c.text[c.start:c.end])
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
	return m.PatternName == UninspectableEncodedContentPattern && m.inspectionCompression.kind != ""
}

func isUnreadableFileError(reason string) bool {
	return strings.HasPrefix(reason, injectionInspectionPrefix) && reason != injectionDecodeLimitReason
}

// carriersReadable reports whether every compressed file in a text can be read to its
// end, if nothing else uses up the limits.
func carriersReadable(ctx context.Context, text string) bool {
	own, _ := sectionScanContext(ctx)
	walk := compressionWalk{ctx: own}
	walk.expandDLP(nil, text, 0, 0)
	return walk.issue.kind == "" && ctx.Err() == nil
}

// The files in a text share their limit with the decoders. Beside text that uses it
// up, a file that is well within it can't be read either. That is the decoding limit,
// and the text is read in pieces. A file that is too large on its own stays one.
func fileLimitAsDecodingLimit(ctx context.Context, text string, r TextDLPResult) TextDLPResult {
	i := slices.IndexFunc(r.Matches, func(m TextDLPMatch) bool { return isUnreadableFile(m) && m.inspectionCompression.limited })
	if i < 0 || !carriersReadable(ctx, text) {
		return r
	}
	r.Matches = slices.Clone(r.Matches)
	r.Matches[i] = uninspectableEncodedContentMatch()
	return r
}

func fileErrorAsDecodingLimit(ctx context.Context, text, reason string) string {
	if reason == injectionInspectionPrefix+compressionLimitReason && carriersReadable(ctx, text) {
		return injectionDecodeLimitReason
	}
	return reason
}
