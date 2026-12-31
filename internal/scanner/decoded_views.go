// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/luckyPipewrench/pipelock/internal/fileinspect"
	"github.com/luckyPipewrench/pipelock/internal/normalize"
)

type responseDecodeKey struct {
	content  string
	encoding *base64.Encoding
}

type responseCarrierDecoder struct {
	scratch []byte
	// The depth-first scanner reuses successful and failed codec attempts.
	// A nil memo keeps only the scratch for the current expansion step.
	memo map[responseDecodeKey]string
}

type responseCarrierTextGate struct {
	bytes func([]byte) bool
	text  func(string) bool
}

var printableResponseCarrierText = responseCarrierTextGate{
	bytes: isPrintableText,
	text:  func(text string) bool { return isPrintableText([]byte(text)) },
}

// Only the bounded walk can route nonprintable wrappers to a reader. The
// legacy pass continues to accept printable embedded runs only.
var boundedInjectionCarrierText = responseCarrierTextGate{
	bytes: func(data []byte) bool { return fileinspect.PrefixKind(data) != "" || isPrintableText(data) },
	text: func(text string) bool {
		return fileinspect.PrefixKind([]byte(text)) != "" || isPrintableText([]byte(text))
	},
}

func (d *responseCarrierDecoder) decode(content string, encoding *base64.Encoding, accept responseCarrierTextGate) (string, bool) {
	key := responseDecodeKey{content, encoding}
	if d.memo != nil {
		if text, ok := d.memo[key]; ok {
			if text != "" && accept.text != nil && !accept.text(text) {
				return "", true
			}
			return text, text != "" || content == ""
		}
	}
	length := hex.DecodedLen(len(content))
	if encoding != nil {
		length = encoding.DecodedLen(len(content))
	}
	d.scratch = slices.Grow(d.scratch[:0], length)[:length]
	var n int
	var err error
	if encoding == nil {
		n, err = hex.Decode(d.scratch, []byte(content))
	} else {
		n, err = encoding.Decode(d.scratch, []byte(content))
	}
	var text string
	if err == nil && (d.memo != nil || accept.bytes == nil || accept.bytes(d.scratch[:n])) {
		text = string(d.scratch[:n])
	}
	if d.memo != nil {
		d.memo[key] = text
		if text != "" && accept.bytes != nil && !accept.bytes(d.scratch[:n]) {
			return "", true
		}
	}
	return text, err == nil
}

type responseDecodedCarrier struct {
	text   string
	source encodedRunSpan
	hex    bool
}

// visitBase64HexCarriers visits whole-content decodes first, then the admitted
// runs in source order. The text gate applies only to runs. afterSegment lets
// the bounded collector finish the current carrier before stopping the walk.
func (d *responseCarrierDecoder) visitBase64HexCarriers(content string, segmentText responseCarrierTextGate, afterSegment func() bool, yield func(responseDecodedCarrier) bool) (malformed bool) {
	if wholeResponseCarrierPossible(content) {
		whole := encodedRunSpan{text: content, end: len(content)}
		stripped := stripResponseDecodeWhitespace(content)
		keepGoing, rejected := d.visitCarrierCodecs(whole, stripped, responseCarrierTextGate{}, yield)
		malformed = rejected
		if !keepGoing {
			return malformed
		}
	}
	visitEncodedRunSpans(content, minSegmentDecodeLen, func(segment encodedRunSpan) bool {
		keepGoing, rejected := d.visitCarrierCodecs(segment, segment.text, segmentText, yield)
		malformed = malformed || rejected
		return keepGoing && (afterSegment == nil || afterSegment())
	})
	return malformed
}

func wholeResponseCarrierPossible(content string) bool {
	for i := range len(content) {
		b := content[i]
		if !isBase64DataByte(b) && !strings.ContainsRune("= \t\r\n", rune(b)) {
			return false
		}
	}
	return true
}

func (d *responseCarrierDecoder) visitCarrierCodecs(source encodedRunSpan, stripped string, accept responseCarrierTextGate, yield func(responseDecodedCarrier) bool) (keepGoing, malformed bool) {
	base64Text := canonicalMixedBase64(stripped)
	if d.memo == nil {
		// Reserve the largest codec destination once for this carrier.
		d.scratch = slices.Grow(d.scratch[:0], base64.RawStdEncoding.DecodedLen(len(base64Text)))
	}
	valid := false
	for _, encoding := range [...]*base64.Encoding{base64.StdEncoding, base64.URLEncoding, base64.RawStdEncoding, base64.RawURLEncoding, nil} {
		input := base64Text
		if encoding == nil {
			input = stripped
		}
		decoded, ok := d.decode(input, encoding, accept)
		valid = valid || ok
		if decoded != "" && !yield(responseDecodedCarrier{text: decoded, source: source, hex: encoding == nil}) {
			return false, false
		}
	}
	return true, stripped != "" && !valid
}

func stripResponseDecodeWhitespace(content string) string {
	if !strings.ContainsAny(content, " \n\r\t") {
		return content
	}
	var stripped strings.Builder
	stripped.Grow(len(content))
	for i := 0; i < len(content); i++ {
		switch content[i] {
		case ' ', '\n', '\r', '\t':
			continue
		default:
			stripped.WriteByte(content[i])
		}
	}
	return stripped.String()
}

func responseDecodeTagView(text string) (string, bool) {
	decoded := normalize.DecodeTags(text)
	return decoded, decoded != text
}

func responseDecodeSpacedView(text, normalized string) (string, bool) {
	spaced := normalize.ForMatchingSpaced(text)
	return spaced, spaced != normalized
}

func responseDecodeQuotedPrintableSource(text string) (string, bool) {
	stripped := normalize.StripZeroWidth(text)
	return stripped, hasQuotedPrintable(stripped)
}

type responseDecodeStepOptions struct {
	compression            *compressionWalk
	workSpent              int
	usedSlots              int
	applied                string
	additionalInjection    bool
	includeMatchingUnicode bool
	recoverQP              bool
	withSpans              bool
	// addsNothing reports a legacy view the caller has no use for. It takes
	// none of the step's allowance.
	addsNothing func(injectionDecodeView) bool
	// lines is what a bounded walk knows about the passages of the text.
	lines *decodedLines
}

type responseDecodeStepOutcome struct {
	Truncated bool
	// Malformed reports a nonempty carrier rejected by every codec. A
	// successfully decoded binary segment may fail the text gate separately.
	Malformed bool
	Canceled  error
}

// expandResponseDecodeStep collects one breadth-first expansion. Additional
// labeled views precede legacy views and have independent admission limits.
// The depth-first scanner visits the same primitives in its own scan order.
func expandResponseDecodeStep(ctx context.Context, text string, options responseDecodeStepOptions) ([]injectionDecodeView, responseDecodeStepOutcome) {
	if err := ctx.Err(); err != nil {
		return nil, responseDecodeStepOutcome{Canceled: err}
	}
	var views []injectionDecodeView
	var outcome responseDecodeStepOutcome
	if options.additionalInjection {
		var complete bool
		views, complete = additionalInjectionViewsOf(text, options.applied, options.withSpans, options.lines)
		outcome.Truncated = !complete
	}
	firstLegacy := len(views)
	legacyTruncated := false
	used := 0
	seen := map[string]struct{}{text: {}}
	add := func(view injectionDecodeView) {
		if _, exists := seen[view.text]; view.text == "" || exists {
			return
		}
		full := len(views)-firstLegacy >= maxDecodeCandidates || len(view.text) > maxDecodeTotalBytes-used
		if full && legacyTruncated || options.addsNothing != nil && options.addsNothing(view) {
			return
		}
		if full {
			legacyTruncated = true
			return
		}
		seen[view.text] = struct{}{}
		used += len(view.text)
		views = append(views, view)
	}
	var decoder responseCarrierDecoder
	gate := printableResponseCarrierText
	if options.compression != nil {
		gate = boundedInjectionCarrierText
	}
	var parent compressionParent
	if options.compression != nil {
		parent = options.compression.parent(text)
		parent.synthetic = parent.synthetic || !parent.raw && !utf8.ValidString(text)
	}
	var paddedCarriers []int
	addCompressed := func(carrier responseDecodedCarrier) bool {
		w := options.compression
		room := maxDecodeCandidates - options.usedSlots - len(views)
		result := w.inspect([]byte(carrier.text), parent.depth, options.workSpent, room)
		if result.Recognized && strings.HasSuffix(carrier.source.text, "=") {
			paddedCarriers = append(paddedCarriers, carrier.source.end-1)
		}
		for _, decoded := range result.Texts {
			if _, duplicate := seen[decoded]; decoded == "" || duplicate {
				continue
			}
			if room <= 0 {
				w.issue.record(compressionIssue{kind: result.Type, limited: true})
				break
			}
			seen[decoded] = struct{}{}
			w.remember(decoded, compressionParent{depth: parent.depth + 1, raw: true})
			views = append(views, injectionDecodeView{
				text: decoded, label: encodingCompressed, stepKind: injectionStepExtract,
				sourceStart: carrier.source.start, sourceEnd: carrier.source.end,
				fromToken: true,
			})
			room--
		}
		return result.Recognized
	}
	if !parent.synthetic && parent.raw && fileinspect.PrefixKind([]byte(text)) != "" {
		addCompressed(responseDecodedCarrier{text: text, source: encodedRunSpan{end: len(text)}})
	}
	room := func() bool { return !legacyTruncated }
	addCarrier := func(carrier responseDecodedCarrier) bool {
		if options.compression != nil {
			if kind := fileinspect.PrefixKind([]byte(carrier.text)); kind != "" {
				recognized := false
				if !parent.synthetic && !options.compression.candidatesExhausted() {
					trimmed := strings.TrimSpace(carrier.source.text)
					if raw := decodeCompressionCarrier(trimmed); raw != nil && string(raw) == carrier.text && options.compression.atCarrierBoundary(trimmed, kind) {
						recognized = addCompressed(carrier)
					}
				}
				// Confirmed wrappers are inspected via their decompressed views, and
				// non-printable bytes never enter text matchers. Printable text that
				// only matched a weak zlib prefix keeps ordinary text inspection.
				if recognized || !isPrintableText([]byte(carrier.text)) {
					return true
				}
			}
		}
		add(injectionDecodeView{
			text:        carrier.text,
			stepKind:    injectionStepExtract,
			sourceStart: carrier.source.start,
			sourceEnd:   carrier.source.end,
			fromToken:   true,
		})
		return true
	}
	if options.lines != nil {
		outcome.Malformed = options.lines.visitCarriers(&decoder, text, gate, room, addCarrier)
	} else {
		outcome.Malformed = decoder.visitBase64HexCarriers(text, gate, room, addCarrier)
	}
	if options.compression != nil {
		// Strong four-byte frames can be shorter than the legacy text-run floor.
		options.lines.visitShortCarriers(text, func(run encodedRunSpan) bool {
			if scanContextDone(options.compression.ctx) || options.compression.candidatesExhausted() {
				return false
			}
			if !parent.synthetic && run.text != text {
				if raw := decodeCompressionCarrier(run.text); raw != nil && options.compression.atCarrierBoundary(run.text, fileinspect.PrefixKind(raw)) {
					addCompressed(responseDecodedCarrier{text: string(raw), source: run})
				}
			}
			return true
		})
	}
	for _, view := range textEncodingViewsOf(text, options.recoverQP, options.lines) {
		stepKind := injectionStepExtract
		if view.encoding == encodingQuotedPrintable {
			if view.sourceRange.start == 0 && view.sourceRange.end == len(text) {
				stepKind = injectionStepQuotedPrintable
			}
			if options.compression != nil && (!validCompressionQP(text[view.sourceRange.start:view.sourceRange.end]) ||
				slices.ContainsFunc(paddedCarriers, func(at int) bool { return at >= view.sourceRange.start && at < view.sourceRange.end })) {
				options.compression.remember(view.text, compressionParent{depth: parent.depth, synthetic: true})
			}
		}
		add(injectionDecodeView{
			text:        view.text,
			stepKind:    stepKind,
			sourceStart: view.sourceRange.start,
			sourceEnd:   view.sourceRange.end,
			fromToken:   view.encoding != encodingQuotedPrintable,
		})
	}
	if options.withSpans {
		if decoded, spans := decodeTagsWithSpans(text); decoded != text {
			add(injectionDecodeView{
				text:      decoded,
				stepKind:  injectionStepUnicodeTags,
				spans:     spans,
				hasSpans:  true,
				fromToken: true,
			})
		}
	} else if decoded, ok := responseDecodeTagView(text); ok {
		add(injectionDecodeView{
			text:      decoded,
			stepKind:  injectionStepUnicodeTags,
			fromToken: true,
		})
	}
	if options.includeMatchingUnicode {
		normalized := normalize.ForMatching(text)
		if normalized != text {
			views = append(views, injectionDecodeView{text: normalized, label: ViewForMatching})
		}
		if spaced, ok := responseDecodeSpacedView(text, normalized); ok {
			views = append(views, injectionDecodeView{text: spaced, label: ViewInvisibleSpaced})
		}
		if normalize.ContainsTags(text) {
			if stripped, ok := responseDecodeQuotedPrintableSource(text); ok && stripped != text {
				views = append(views, injectionDecodeView{text: stripped})
			}
		}
	}
	if options.compression != nil {
		for _, view := range views {
			if view.label == encodingCompressed {
				continue
			}
			raw := view.stepKind != injectionStepExtract && fileinspect.PrefixKind([]byte(view.text)) != ""
			if raw || parent.depth > 0 || parent.synthetic {
				previous := options.compression.parent(view.text)
				options.compression.remember(view.text, compressionParent{depth: parent.depth, raw: raw, synthetic: parent.synthetic || previous.synthetic})
			}
		}
	}
	outcome.Truncated = outcome.Truncated || legacyTruncated
	outcome.Canceled = ctx.Err()
	return views, outcome
}
