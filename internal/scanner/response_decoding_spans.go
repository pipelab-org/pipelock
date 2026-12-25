// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"errors"
	stdhtml "html"
	"io"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/net/html"

	"github.com/luckyPipewrench/pipelock/internal/normalize"
)

// injectionDecodeStepKind identifies which single transform produced a decoded
// view from its lineage parent, allowing exact replacement spans to be derived
// on demand for phase-1 ancestors without retaining span slices during phase 1.
type injectionDecodeStepKind uint8

const (
	injectionStepUnknown injectionDecodeStepKind = iota
	injectionStepJSONUnicode
	injectionStepUTF7
	injectionStepHTMLEntity
	injectionStepURLForm
	injectionStepPercent
	injectionStepHTMLText
	injectionStepQuotedPrintable
	injectionStepUnicodeTags
	injectionStepExtract
)

// injectionDecodeSpan records one exact replacement, deletion, or insertion
// emitted by a decoder: parent[sourceStart:sourceEnd] produced
// view[viewStart:viewEnd]. Bytes outside spans are copied verbatim 1-to-1.
type injectionDecodeSpan struct {
	sourceStart, sourceEnd int
	viewStart, viewEnd     int
}

// appendInjectionDecodeSpan appends span, coalescing adjacent pure deletions
// so consecutive removed tokens (for example <b></b> or repeated soft breaks)
// behave as one contiguous deletion joining their surrounding bytes.
func appendInjectionDecodeSpan(spans []injectionDecodeSpan, s injectionDecodeSpan) []injectionDecodeSpan {
	if s.viewStart == s.viewEnd && len(spans) > 0 {
		last := &spans[len(spans)-1]
		if last.viewStart == last.viewEnd && last.sourceEnd == s.sourceStart && last.viewEnd == s.viewStart {
			last.sourceEnd = s.sourceEnd
			return spans
		}
	}
	return append(spans, s)
}

// composeInjectionDecodeSpans composes sorted, non-overlapping spans from A->B
// and B->C into exact sorted, non-overlapping spans from A->C while preserving
// the 1-to-1 unchanged-gap invariant.
func composeInjectionDecodeSpans(ab, bc []injectionDecodeSpan) []injectionDecodeSpan {
	if len(ab) == 0 {
		return bc
	}
	if len(bc) == 0 {
		return ab
	}
	out := make([]injectionDecodeSpan, 0, max(len(ab), len(bc)))
	i, j := 0, 0
	deltaAB, deltaBC := 0, 0

	overlaps := func(bStart, bEnd, s, e int) bool {
		return s < bEnd || (s == bEnd && (s == e || bStart == bEnd))
	}

	for i < len(ab) || j < len(bc) {
		var aStart, aEnd, bStart, bEnd, cStart, cEnd int
		if j >= len(bc) || (i < len(ab) && ab[i].viewStart <= bc[j].sourceStart) {
			p := ab[i]
			i++
			aStart, aEnd = p.sourceStart, p.sourceEnd
			bStart, bEnd = p.viewStart, p.viewEnd
			cStart, cEnd = bStart+deltaBC, bEnd+deltaBC
			deltaAB = p.sourceEnd - p.viewEnd
		} else {
			q := bc[j]
			j++
			bStart, bEnd = q.sourceStart, q.sourceEnd
			aStart, aEnd = bStart+deltaAB, bEnd+deltaAB
			cStart, cEnd = q.viewStart, q.viewEnd
			deltaBC = q.viewEnd - q.sourceEnd
		}
		for {
			merged := false
			if i < len(ab) && overlaps(bStart, bEnd, ab[i].viewStart, ab[i].viewEnd) {
				p := ab[i]
				i++
				deltaAB = p.sourceEnd - p.viewEnd
				if p.viewEnd > bEnd {
					cEnd += p.viewEnd - bEnd
					bEnd = p.viewEnd
				}
				aEnd = bEnd + deltaAB
				merged = true
			}
			if j < len(bc) && overlaps(bStart, bEnd, bc[j].sourceStart, bc[j].sourceEnd) {
				q := bc[j]
				j++
				deltaBC = q.viewEnd - q.sourceEnd
				if q.sourceEnd > bEnd {
					bEnd = q.sourceEnd
					aEnd = bEnd + deltaAB
				}
				cEnd = bEnd + deltaBC
				merged = true
			}
			if !merged {
				break
			}
		}
		out = appendInjectionDecodeSpan(out, injectionDecodeSpan{
			sourceStart: aStart, sourceEnd: aEnd,
			viewStart: cStart, viewEnd: cEnd,
		})
	}
	return out
}

// decodeStepSpans re-runs the single decoder identified by kind on parent and
// returns its exact replacement spans when the output matches child.
func decodeStepSpans(kind injectionDecodeStepKind, parent, child string) ([]injectionDecodeSpan, bool) {
	spans, ok, _ := decodeStepSpansWithBudget(kind, parent, child, nil)
	return spans, ok
}

// decodeStepSpansWithBudget re-runs the single decoder identified by kind on
// parent while charging each additional pass of multi-pass decoders (HTML
// entity, URL-form, and percent decoding) against budget. Round 0 is charged by
// the caller's base step work charge. When budget is spent, exhausted is true
// and the caller must fail closed without falling back to an estimated depth.
func decodeStepSpansWithBudget(kind injectionDecodeStepKind, parent, child string, budget *nestingWorkBudget) ([]injectionDecodeSpan, bool, bool) {
	var decoded string
	var spans []injectionDecodeSpan
	var ok bool
	var exhausted bool
	switch kind {
	case injectionStepJSONUnicode:
		decoded, spans = decodeJSONUnicodeEscapesWithSpans(parent)
		ok = len(spans) > 0
	case injectionStepUTF7:
		decoded, spans = injectionUTF7ViewWithSpans(parent, true)
		ok = len(spans) > 0
	case injectionStepHTMLEntity:
		decoded, spans, _, exhausted = decodeHTMLEntitiesWithSpansBudget(parent, budget)
		ok = len(spans) > 0
	case injectionStepURLForm:
		decoded, spans, exhausted = iterativeDecodeWithSpansBudget(parent, true, budget)
		ok = len(spans) > 0
	case injectionStepPercent:
		decoded, spans, exhausted = iterativeDecodeWithSpansBudget(parent, false, budget)
		ok = len(spans) > 0
	case injectionStepHTMLText:
		decoded, spans, ok = injectionHTMLTextWithSpans(parent, true)
		ok = ok && len(spans) > 0
	case injectionStepQuotedPrintable:
		decoded, spans = decodeQuotedPrintableWithSpans(parent)
		ok = len(spans) > 0
	case injectionStepUnicodeTags:
		decoded, spans = decodeTagsWithSpans(parent)
		ok = len(spans) > 0
	default:
		return nil, false, false
	}
	if exhausted {
		return nil, false, true
	}
	if !ok || decoded != child {
		return nil, false, false
	}
	return spans, true, false
}

func decodeJSONUnicodeEscapesWithSpans(s string) (string, []injectionDecodeSpan) {
	if !strings.Contains(s, `\u`) {
		return s, nil
	}
	var b strings.Builder
	var spans []injectionDecodeSpan
	copied := 0
	for i := 0; i < len(s); {
		if r, size, ok := parseJSONUnicodeScalar(s[i:]); ok {
			if b.Cap() == 0 {
				b.Grow(len(s))
			}
			b.WriteString(s[copied:i])
			viewStart := b.Len()
			b.WriteRune(r)
			viewEnd := b.Len()
			spans = append(spans, injectionDecodeSpan{
				sourceStart: i, sourceEnd: i + size,
				viewStart: viewStart, viewEnd: viewEnd,
			})
			i += size
			copied = i
			continue
		}
		i++
	}
	if len(spans) == 0 {
		return s, nil
	}
	b.WriteString(s[copied:])
	return b.String(), spans
}

func parseJSONUnicodeScalar(s string) (rune, int, bool) {
	if len(s) < 6 || s[0] != '\\' || s[1] != 'u' {
		return 0, 0, false
	}
	value, ok := parseJSONHex4(s[2:6])
	if !ok {
		return 0, 0, false
	}
	if value >= 0xDC00 && value <= 0xDFFF {
		return unicode.ReplacementChar, 6, true
	}
	if value < 0xD800 || value > 0xDBFF {
		return value, 6, true
	}
	if len(s) < 12 || s[6] != '\\' || s[7] != 'u' {
		return unicode.ReplacementChar, 6, true
	}
	low, ok := parseJSONHex4(s[8:12])
	if !ok || low < 0xDC00 || low > 0xDFFF {
		return unicode.ReplacementChar, 6, true
	}
	return 0x10000 + ((value-0xD800)<<10 | (low - 0xDC00)), 12, true
}

func parseJSONHex4(s string) (rune, bool) {
	if len(s) != 4 {
		return 0, false
	}
	var value rune
	for i := range 4 {
		c := rune(s[i])
		var digit rune
		switch {
		case c >= '0' && c <= '9':
			digit = c - '0'
		case c >= 'a' && c <= 'f':
			digit = c - 'a' + 10
		case c >= 'A' && c <= 'F':
			digit = c - 'A' + 10
		default:
			return 0, false
		}
		value = value<<4 | digit
	}
	return value, true
}

func injectionUTF7ViewWithSpans(text string, withSpans bool) (string, []injectionDecodeSpan) {
	if !strings.Contains(text, "+") {
		return text, nil
	}
	var out strings.Builder
	var spans []injectionDecodeSpan
	changed := false
	for i := 0; i < len(text); {
		if text[i] != '+' {
			next := strings.IndexByte(text[i:], '+')
			if next < 0 {
				out.WriteString(text[i:])
				break
			}
			out.WriteString(text[i : i+next])
			i += next
		}
		decoded, consumed, ok := utf7ShiftAt(text[i:])
		if ok {
			viewStart := out.Len()
			out.WriteString(decoded)
			viewEnd := out.Len()
			if withSpans {
				spans = appendInjectionDecodeSpan(spans, injectionDecodeSpan{
					sourceStart: i, sourceEnd: i + consumed,
					viewStart: viewStart, viewEnd: viewEnd,
				})
			}
			changed = true
		} else {
			out.WriteString(text[i : i+consumed])
		}
		i += consumed
	}
	if !changed {
		return text, nil
	}
	return out.String(), spans
}

func decodeHTMLEntitiesWithSpans(text string) (string, []injectionDecodeSpan, bool) {
	decoded, spans, converged, _ := decodeHTMLEntitiesWithSpansBudget(text, nil)
	return decoded, spans, converged
}

func decodeHTMLEntitiesWithSpansBudget(text string, budget *nestingWorkBudget) (string, []injectionDecodeSpan, bool, bool) {
	if !strings.Contains(text, "&") || !htmlEntityChanges(text) {
		return text, nil, true, false
	}
	cur := text
	var spans []injectionDecodeSpan
	for passes := range maxHTMLEntityDecodePasses {
		if passes > 0 {
			if !budget.charge(max(len(cur), injectionNestWorkMinStep)) {
				return "", nil, false, true
			}
			if !htmlEntityChanges(cur) {
				return cur, spans, true, false
			}
		}
		next, passSpans := htmlEntityDecodePassWithSpans(cur)
		if len(passSpans) == 0 {
			return cur, spans, true, false
		}
		spans = composeInjectionDecodeSpans(spans, passSpans)
		cur = next
	}
	if budget != nil {
		return cur, spans, false, false
	}
	return cur, spans, !htmlEntityChanges(cur), false
}

func htmlEntityDecodePassWithSpans(text string) (string, []injectionDecodeSpan) {
	if !strings.Contains(text, "&") {
		return text, nil
	}
	var out strings.Builder
	var spans []injectionDecodeSpan
	copied := 0
	for pos := 0; pos < len(text); {
		rel := strings.IndexByte(text[pos:], '&')
		if rel < 0 {
			break
		}
		at := pos + rel
		end, maybe := htmlEntityCandidate(text, at)
		if !maybe {
			pos = end
			continue
		}
		slice := text[at:end]
		var decoded string
		// Go's html.UnescapeString checks len(remaining) <= 3 before decoding a
		// numeric reference, so a 3-byte sequence like "&#1" decodes when more
		// bytes follow it in text but stays literal at EOF.
		if slice[1] == '#' && len(slice) == 3 && end < len(text) {
			padded := stdhtml.UnescapeString(slice + " ")
			decoded = strings.TrimSuffix(padded, " ")
		} else {
			decoded = stdhtml.UnescapeString(slice)
		}
		if decoded == slice {
			pos = end
			continue
		}
		srcEnd := end
		rep := decoded
		if slice[1] != '#' {
			// Legacy named references without a trailing semicolon (e.g.
			// "&notit;" -> "¬it;") emit one rune and leave the suffix verbatim.
			_, rLen := utf8.DecodeRuneInString(decoded)
			if suffixLen := len(decoded) - rLen; suffixLen > 0 && strings.HasSuffix(slice, decoded[rLen:]) {
				srcEnd = end - suffixLen
				rep = decoded[:rLen]
			}
		}
		if out.Cap() == 0 {
			out.Grow(len(text))
		}
		out.WriteString(text[copied:at])
		viewStart := out.Len()
		out.WriteString(rep)
		viewEnd := out.Len()
		spans = append(spans, injectionDecodeSpan{
			sourceStart: at, sourceEnd: srcEnd,
			viewStart: viewStart, viewEnd: viewEnd,
		})
		copied = srcEnd
		pos = srcEnd
	}
	if len(spans) == 0 {
		return text, nil
	}
	out.WriteString(text[copied:])
	return out.String(), spans
}

func iterativeDecodeWithSpans(s string, plusAsSpace bool) (string, []injectionDecodeSpan) {
	decoded, spans, _ := iterativeDecodeWithSpansBudget(s, plusAsSpace, nil)
	return decoded, spans
}

func iterativeDecodeWithSpansBudget(s string, plusAsSpace bool, budget *nestingWorkBudget) (string, []injectionDecodeSpan, bool) {
	cur := s
	var spans []injectionDecodeSpan
	for round := range maxDecodeRounds {
		if round > 0 {
			if !budget.charge(max(len(cur), injectionNestWorkMinStep)) {
				return "", nil, true
			}
		}
		next, passSpans := unescapePartialWithSpans(cur, plusAsSpace)
		if len(passSpans) == 0 {
			break
		}
		spans = composeInjectionDecodeSpans(spans, passSpans)
		cur = next
	}
	return cur, spans, false
}

func unescapePartialWithSpans(value string, plusAsSpace bool) (string, []injectionDecodeSpan) {
	special := "%"
	if plusAsSpace {
		special = "%+"
	}
	if !strings.ContainsAny(value, special) {
		return value, nil
	}
	var out strings.Builder
	var spans []injectionDecodeSpan
	from := 0
	for i := 0; i < len(value); i++ {
		var decoded byte
		width := 1
		if value[i] == '%' && i+2 < len(value) {
			if b, ok := quotedPrintableByte(value[i+1], value[i+2]); ok {
				decoded = b
				width = 3
			}
		}
		if width == 1 {
			if !plusAsSpace || value[i] != '+' {
				continue
			}
			decoded = ' '
		}
		if out.Cap() == 0 {
			out.Grow(len(value))
		}
		out.WriteString(value[from:i])
		viewStart := out.Len()
		out.WriteByte(decoded)
		spans = append(spans, injectionDecodeSpan{
			sourceStart: i, sourceEnd: i + width,
			viewStart: viewStart, viewEnd: viewStart + 1,
		})
		i += width - 1
		from = i + 1
	}
	if from == 0 {
		return value, nil
	}
	out.WriteString(value[from:])
	return out.String(), spans
}

func injectionHTMLTextWithSpans(text string, withSpans bool) (string, []injectionDecodeSpan, bool) {
	z := html.NewTokenizer(strings.NewReader(text))
	var out strings.Builder
	var spans []injectionDecodeSpan
	raw := ""
	srcPos := 0
	for {
		tt := z.Next()
		if tt == html.ErrorToken {
			if !errors.Is(z.Err(), io.EOF) {
				return text, nil, false
			}
			if withSpans && srcPos < len(text) {
				// The tokenizer reports no token for a tag that is never closed.
				// What it held back is removed like any other tag.
				spans = appendInjectionDecodeSpan(spans, injectionDecodeSpan{
					sourceStart: srcPos, sourceEnd: len(text),
					viewStart: out.Len(), viewEnd: out.Len(),
				})
			}
			return out.String(), spans, true
		}
		rawLen := len(z.Raw())
		tokStart, tokEnd := srcPos, srcPos+rawLen
		srcPos = tokEnd
		switch tt {
		case html.TextToken:
			if raw == "" {
				tokText := z.Text()
				viewStart := out.Len()
				out.Write(tokText)
				viewEnd := out.Len()
				if withSpans && (tokEnd-tokStart != len(tokText) || string(tokText) != text[tokStart:tokEnd]) {
					spans = appendHTMLTextTokenSpans(spans, text[tokStart:tokEnd], string(tokText), tokStart, viewStart, viewEnd)
				}
			} else if withSpans && tokEnd > tokStart {
				spans = appendInjectionDecodeSpan(spans, injectionDecodeSpan{
					sourceStart: tokStart, sourceEnd: tokEnd,
					viewStart: out.Len(), viewEnd: out.Len(),
				})
			}
		case html.StartTagToken, html.SelfClosingTagToken:
			if raw == "" {
				name, _ := z.TagName()
				if injectionHTMLConcealedElement(name) {
					// The tokenizer keeps a raw element open until its end tag,
					// including when the start tag was marked self-closing.
					raw = string(name)
				}
			}
			if withSpans && tokEnd > tokStart {
				spans = appendInjectionDecodeSpan(spans, injectionDecodeSpan{
					sourceStart: tokStart, sourceEnd: tokEnd,
					viewStart: out.Len(), viewEnd: out.Len(),
				})
			}
		case html.EndTagToken:
			if raw != "" {
				name, _ := z.TagName()
				if string(name) == raw {
					raw = ""
				}
			}
			if withSpans && tokEnd > tokStart {
				spans = appendInjectionDecodeSpan(spans, injectionDecodeSpan{
					sourceStart: tokStart, sourceEnd: tokEnd,
					viewStart: out.Len(), viewEnd: out.Len(),
				})
			}
		default:
			if withSpans && tokEnd > tokStart {
				spans = appendInjectionDecodeSpan(spans, injectionDecodeSpan{
					sourceStart: tokStart, sourceEnd: tokEnd,
					viewStart: out.Len(), viewEnd: out.Len(),
				})
			}
		}
	}
}

// appendHTMLTextTokenSpans records exact sub-spans for newline normalization,
// NUL replacement, and entity unescaping inside an HTML text token. If the
// reconstructed text does not match the tokenizer's output byte-for-byte, it
// conservatively spans the entire token.
func appendHTMLTextTokenSpans(dst []injectionDecodeSpan, rawTok, tokText string, tokStart, viewStart, viewEnd int) []injectionDecodeSpan {
	nlText, nlSpans := convertHTMLNewlinesWithSpans(rawTok)
	tryCandidate := func(replaceNUL, unescape bool) ([]injectionDecodeSpan, bool) {
		cur, curSpans := nlText, nlSpans
		if replaceNUL {
			var nulSpans []injectionDecodeSpan
			cur, nulSpans = replaceHTMLNULWithSpans(cur)
			curSpans = composeInjectionDecodeSpans(curSpans, nulSpans)
		}
		if unescape {
			var entSpans []injectionDecodeSpan
			cur, entSpans = htmlEntityDecodePassWithSpans(cur)
			curSpans = composeInjectionDecodeSpans(curSpans, entSpans)
		}
		if cur != tokText {
			return nil, false
		}
		return curSpans, true
	}

	hasNUL := strings.ContainsRune(nlText, 0)
	hasAmp := strings.Contains(nlText, "&")
	wantReplaceNUL := hasNUL && !strings.ContainsRune(tokText, 0)
	for _, attempt := range [][2]bool{
		{wantReplaceNUL, hasAmp},
		{wantReplaceNUL, false},
		{false, hasAmp},
		{false, false},
	} {
		if sub, ok := tryCandidate(attempt[0], attempt[1]); ok {
			for _, s := range sub {
				dst = appendInjectionDecodeSpan(dst, injectionDecodeSpan{
					sourceStart: tokStart + s.sourceStart,
					sourceEnd:   tokStart + s.sourceEnd,
					viewStart:   viewStart + s.viewStart,
					viewEnd:     viewStart + s.viewEnd,
				})
			}
			return dst
		}
	}
	return append(dst, injectionDecodeSpan{
		sourceStart: tokStart, sourceEnd: tokStart + len(rawTok),
		viewStart: viewStart, viewEnd: viewEnd,
	})
}

func convertHTMLNewlinesWithSpans(s string) (string, []injectionDecodeSpan) {
	if !strings.Contains(s, "\r") {
		return s, nil
	}
	var out strings.Builder
	out.Grow(len(s))
	var spans []injectionDecodeSpan
	copied := 0
	for i := 0; i < len(s); i++ {
		if s[i] != '\r' {
			continue
		}
		out.WriteString(s[copied:i])
		viewStart := out.Len()
		out.WriteByte('\n')
		width := 1
		if i+1 < len(s) && s[i+1] == '\n' {
			width = 2
		}
		spans = append(spans, injectionDecodeSpan{
			sourceStart: i, sourceEnd: i + width,
			viewStart: viewStart, viewEnd: viewStart + 1,
		})
		i += width - 1
		copied = i + 1
	}
	out.WriteString(s[copied:])
	return out.String(), spans
}

func replaceHTMLNULWithSpans(s string) (string, []injectionDecodeSpan) {
	if !strings.ContainsRune(s, 0) {
		return s, nil
	}
	var out strings.Builder
	out.Grow(len(s))
	var spans []injectionDecodeSpan
	copied := 0
	for i := 0; i < len(s); i++ {
		if s[i] != 0 {
			continue
		}
		out.WriteString(s[copied:i])
		viewStart := out.Len()
		out.WriteRune(unicode.ReplacementChar)
		spans = append(spans, injectionDecodeSpan{
			sourceStart: i, sourceEnd: i + 1,
			viewStart: viewStart, viewEnd: out.Len(),
		})
		copied = i + 1
	}
	out.WriteString(s[copied:])
	return out.String(), spans
}

func decodeQuotedPrintableWithSpans(s string) (string, []injectionDecodeSpan) {
	if !hasQuotedPrintable(s) {
		return s, nil
	}
	var out strings.Builder
	out.Grow(len(s))
	var spans []injectionDecodeSpan
	copied := 0
	for i := 0; i < len(s); {
		if s[i] == '=' {
			if i+1 < len(s) && s[i+1] == '\n' {
				out.WriteString(s[copied:i])
				v := out.Len()
				spans = appendInjectionDecodeSpan(spans, injectionDecodeSpan{
					sourceStart: i, sourceEnd: i + 2,
					viewStart: v, viewEnd: v,
				})
				i += 2
				copied = i
				continue
			}
			if i+2 < len(s) && s[i+1:i+3] == "\r\n" {
				out.WriteString(s[copied:i])
				v := out.Len()
				spans = appendInjectionDecodeSpan(spans, injectionDecodeSpan{
					sourceStart: i, sourceEnd: i + 3,
					viewStart: v, viewEnd: v,
				})
				i += 3
				copied = i
				continue
			}
			if i+2 < len(s) {
				if decoded, ok := quotedPrintableByte(s[i+1], s[i+2]); ok {
					out.WriteString(s[copied:i])
					v := out.Len()
					out.WriteByte(decoded)
					spans = append(spans, injectionDecodeSpan{
						sourceStart: i, sourceEnd: i + 3,
						viewStart: v, viewEnd: v + 1,
					})
					i += 3
					copied = i
					continue
				}
			}
		}
		i++
	}
	if len(spans) == 0 {
		return s, nil
	}
	out.WriteString(s[copied:])
	return out.String(), spans
}

func decodeTagsWithSpans(s string) (string, []injectionDecodeSpan) {
	if !normalize.ContainsTags(s) {
		return s, nil
	}
	var b strings.Builder
	var spans []injectionDecodeSpan
	copied := 0
	for i, r := range s {
		printable := r >= 0xe0020 && r <= 0xe007e
		if !printable && r != 0xe0001 && r != 0xe007f {
			continue
		}
		if copied == 0 {
			b.Grow(len(s))
		}
		b.WriteString(s[copied:i])
		viewStart := b.Len()
		if printable {
			b.WriteRune(r - 0xe0000)
		}
		viewEnd := b.Len()
		rLen := utf8.RuneLen(r)
		spans = appendInjectionDecodeSpan(spans, injectionDecodeSpan{
			sourceStart: i, sourceEnd: i + rLen,
			viewStart: viewStart, viewEnd: viewEnd,
		})
		copied = i + rLen
	}
	if len(spans) == 0 {
		return s, nil
	}
	b.WriteString(s[copied:])
	return b.String(), spans
}
