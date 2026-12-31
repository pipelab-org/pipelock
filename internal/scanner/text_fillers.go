// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"html"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/luckyPipewrench/pipelock/internal/normalize"
)

// A gap written as escapes, such as a mix of %20 and &nbsp;, can be longer than the
// context of a section and mean nothing. The scan of a whole text decodes it, and
// finds the value on both sides of it. Sections find it too, because the text around
// such a gap is decoded and scanned once more, as a section of its own.
//
// Nothing is taken out of the text that the other sections read. What is a gap is a
// guess here, and a wrong one costs a scan and never a finding.

const (
	// fillerBlockBytes is the length of text that is decoded to see what is left.
	fillerBlockBytes = 2 << 10
	// fillerLeft is the share of a block that may be left when it is a gap. A block
	// can begin or end inside an escape.
	fillerLeft = 8
	// fillerEscapeBytes is more than the longest escape of a space.
	fillerEscapeBytes = 40
	// fillerLeastBytes is the length from which gaps close to each other count. A
	// section sees across shorter ones.
	fillerLeastBytes = sectionContextBytes / 2
	// fillerRounds is how often a text is decoded for non-percent layers (matching
	// the 16-pass HTML entity limit). Percent decoding runs up to maxDecodeRounds.
	fillerRounds = 16
)

type decodedFiller struct {
	text      string
	synthetic bool
}

// fillerSpans lists the parts of a text around long gaps, with context. Gaps that are
// near each other share a part, because a value can be cut more than once.
func (t *sectionText) fillerSpans(ctx context.Context, around int, wording bool) []textSection {
	var raw []textSection
	var start, end, size int
	flush := func() {
		if size >= fillerLeastBytes {
			raw = append(raw, textSection{start, end})
		}
		size = 0
	}
	for at := 0; at < len(t.text) && ctx.Err() == nil; at += fillerBlockBytes {
		to := min(len(t.text), at+fillerBlockBytes)
		if !fillerBlock(ctx, t.text[at:to], wording) {
			continue
		}
		if size > 0 && at-end > around {
			flush()
		}
		if size == 0 {
			start = at
		}
		end = to
		size += to - at
	}
	flush()
	if wording && ctx.Err() == nil {
		if strings.Contains(t.text, "<") {
			raw = append(raw, htmlFillerSpans(t.text)...)
		}
		if strings.Contains(t.text, "+") {
			raw = append(raw, utf7FillerSpans(t.text)...)
		}
	}
	if len(raw) == 0 {
		return nil
	}
	slices.SortFunc(raw, func(a, b textSection) int {
		if a.start != b.start {
			return a.start - b.start
		}
		return a.end - b.end
	})
	var spans []textSection
	for _, g := range raw {
		from, to := t.fillerBounds(g.start, g.end, around)
		if last := len(spans) - 1; last >= 0 && from <= spans[last].end {
			if to > spans[last].end {
				spans[last].end = to
			}
		} else {
			spans = append(spans, textSection{from, to})
		}
	}
	return spans
}

// fillerBounds adds around bytes of context on each side of [start, end] without
// slicing an unrelated compressed archive carrier at the outer edges.
func (t *sectionText) fillerBounds(start, end, around int) (int, int) {
	from, to := t.before(start, around), t.after(end, around)
	if from > 0 {
		if r, ok := t.runContaining(from); ok && r.start < from && hasCompressionCarrierPrefix(t.text[r.start:r.end]) {
			from = min(start, r.end)
		}
	}
	if to < len(t.text) {
		if r, ok := t.runContaining(to); ok && r.start < to && hasCompressionCarrierPrefix(t.text[r.start:r.end]) {
			to = max(end, r.start)
		}
	}
	return from, to
}

func (t *sectionText) runContaining(at int) (textSection, bool) {
	i, _ := slices.BinarySearchFunc(t.runs, at, func(r textSection, at int) int { return r.end - at })
	if i < len(t.runs) && t.runs[i].start <= at && at < t.runs[i].end {
		return t.runs[i], true
	}
	return textSection{}, false
}

// htmlFillerSpans finds long single HTML constructs (comments, script/style/noscript
// elements, and long tags) that injectionHTMLText removes as a whole.
func htmlFillerSpans(text string) []textSection {
	var spans []textSection
	for i := 0; i < len(text); {
		rel := strings.IndexByte(text[i:], '<')
		if rel < 0 {
			break
		}
		start := i + rel
		rest := text[start:]
		switch {
		case strings.HasPrefix(rest, "<!--"):
			closeRel := strings.Index(rest[4:], "-->")
			if closeRel < 0 {
				if len(rest) >= fillerLeastBytes {
					spans = append(spans, textSection{start, len(text)})
				}
				return spans
			}
			end := start + 4 + closeRel + 3
			if end-start >= fillerLeastBytes {
				spans = append(spans, textSection{start, end})
			}
			i = end
		default:
			if tag, ok := concealedHTMLTagPrefix(rest); ok {
				end := findClosingHTMLTag(text, start+1+len(tag), tag)
				if end < 0 {
					if len(rest) >= fillerLeastBytes {
						spans = append(spans, textSection{start, len(text)})
					}
					return spans
				}
				if end-start >= fillerLeastBytes {
					spans = append(spans, textSection{start, end})
				}
				i = end
				continue
			}
			gt := strings.IndexByte(rest[1:], '>')
			if gt < 0 {
				return spans
			}
			end := start + 1 + gt + 1
			if end-start >= fillerLeastBytes {
				spans = append(spans, textSection{start, end})
			}
			i = end
		}
	}
	return spans
}

func concealedHTMLTagPrefix(rest string) (string, bool) {
	for _, tag := range [...]string{"script", "style", "noscript"} {
		n := len(tag)
		if len(rest) > n+1 && strings.EqualFold(rest[1:1+n], tag) {
			c := rest[1+n]
			if c == '>' || c == '/' || c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' {
				return tag, true
			}
		}
	}
	return "", false
}

func findClosingHTMLTag(text string, from int, tag string) int {
	n := len(tag)
	for i := from; i < len(text); {
		rel := strings.Index(text[i:], "</")
		if rel < 0 {
			return -1
		}
		at := i + rel
		if at+2+n < len(text) && strings.EqualFold(text[at+2:at+2+n], tag) {
			gt := strings.IndexByte(text[at+2+n:], '>')
			if gt < 0 {
				return -1
			}
			return at + 2 + n + gt + 1
		}
		i = at + 2
	}
	return -1
}

// utf7FillerSpans finds long single UTF-7 shifted runs (+...-) that decode to
// mostly spaces or invisible characters.
func utf7FillerSpans(text string) []textSection {
	var spans []textSection
	for i := 0; i < len(text); {
		rel := strings.IndexByte(text[i:], '+')
		if rel < 0 {
			break
		}
		start := i + rel
		end := start + 1
		for end < len(text) {
			c := text[end]
			if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '/' {
				end++
				continue
			}
			break
		}
		if end < len(text) && text[end] == '-' {
			end++
		}
		if end-start >= fillerLeastBytes {
			run := text[start:end]
			decoded := injectionUTF7View(run)
			if decoded != run {
				left := 0
				for _, r := range decoded {
					if r != utf8.RuneError && !opaqueGapRune(r) {
						left++
					}
				}
				if left*fillerLeft <= len(run) {
					spans = append(spans, textSection{start, end})
				}
			}
		}
		i = end
	}
	return spans
}

// fillerBlock reports whether next to nothing is left of a block once it is decoded.
func fillerBlock(ctx context.Context, block string, wording bool) bool {
	escapes, light, dots := 0, 0, 0
	for i := range len(block) {
		switch c := block[i]; {
		case c == '%' || c == '&' || c == '=' || c == '\\' || c == '+' || wording && c == '<':
			escapes++
		case !wording && c == '.':
			dots++
		case c <= ' ' || c >= utf8.RuneSelf || c >= '0' && c <= '9':
			light++
		}
	}
	hasDotGap := !wording && dots > 0 && dots+light+escapes*fillerEscapeBytes >= len(block)
	if !hasDotGap && (escapes == 0 || escapes*fillerEscapeBytes+light < len(block) && (!wording || !strings.Contains(block, "<"))) {
		return false
	}
	decoded, _, _ := decodeAround(ctx, block, true, true, wording)
	left := 0
	for _, r := range decoded {
		if r != utf8.RuneError && !opaqueGapRune(r) && (wording || r != '.') {
			left++
		}
	}
	return left*fillerLeft <= len(block)
}

// decodeAround takes every layer of escapes off a text. It reports settled=false when
// some are left, and synthetic=true when a transform was applied that can damage an
// unrelated compressed carrier (form '+' -> ' ', synthetic quoted-printable, or UTF-7).
func decodeAround(ctx context.Context, text string, form, allowQP, wording bool) (decoded string, settled, synthetic bool) {
	percent := normalize.PercentUnescapePartial
	if form {
		percent = normalize.QueryUnescapePartial
	}
	pctRounds := 0
	for range fillerRounds {
		if ctx.Err() != nil {
			return text, false, synthetic
		}
		cur := html.UnescapeString(normalize.DecodeJSONUnicodeEscapes(joinCutEscapes(text)))
		if strings.Contains(cur, "%") || (form && strings.Contains(cur, "+")) {
			hadPlus := form && strings.Contains(cur, "+")
			for pctRounds < maxDecodeRounds {
				if ctx.Err() != nil {
					return text, false, synthetic
				}
				next := percent(cur)
				if next == cur {
					break
				}
				cur = next
				pctRounds++
			}
			if hadPlus && cur != text {
				synthetic = true
			}
			if pctRounds >= maxDecodeRounds && percent(cur) != cur {
				return cur, false, synthetic
			}
		}
		if allowQP && hasQuotedPrintable(cur) {
			qpBad := !validCompressionQP(cur) || strings.Contains(cur, "==") || strings.Contains(cur, "=\n") || strings.Contains(cur, "=\r\n")
			if qpDecoded, _ := decodeQuotedPrintable(cur, false); qpDecoded != cur {
				if qpBad {
					synthetic = true
				}
				cur = qpDecoded
			}
		}
		if wording {
			if utf7 := injectionUTF7View(cur); utf7 != cur {
				synthetic = true
				cur = utf7
			}
			if strings.Contains(cur, "<") {
				cur = injectionHTMLText(cur)
			}
		}
		if cur == text {
			return text, true, synthetic
		}
		text = cur
	}
	return text, false, synthetic
}

// shortenDotGaps shortens long runs of dots mixed with DLP-dropped invisible or
// combining characters (such as empty/invisible JSON fields joined with '.'),
// leaving ordinary text and shorter dot runs unchanged.
func shortenDotGaps(text string) string {
	var out strings.Builder
	kept, runStart, runes, dots := 0, -1, 0, 0
	flush := func(end int) {
		if runStart >= 0 && dots > 0 && runes > 2*opaqueFieldGap {
			out.WriteString(text[kept:runStart])
			for range 2 * opaqueFieldGap {
				out.WriteByte('.')
			}
			kept = end
		}
		runStart, runes, dots = -1, 0, 0
	}
	for i := 0; i < len(text); {
		r, size := utf8.DecodeRuneInString(text[i:])
		if r == '.' || ((r != utf8.RuneError || size > 1) && (normalize.DroppedByDLP(r) || unicode.Is(unicode.Mn, r))) {
			if runStart < 0 {
				runStart = i
			}
			if r == '.' {
				dots++
			}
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

// aroundFillers returns the decoded texts around the long gaps of a text, with the
// gaps shortened. It reports false when one has escapes left.
func (t *sectionText) aroundFillers(ctx context.Context, around int, wording bool) (fillers []decodedFiller, settled bool) {
	settled = true
	emit := func(decoded string, synthetic bool) {
		// Half of a character in two parts comes out as a replacement character.
		if strings.ContainsRune(decoded, utf8.RuneError) {
			decoded = strings.ReplaceAll(decoded, string(utf8.RuneError), "")
			synthetic = true
		}
		decoded = shortenSectionGaps(decoded)
		if !wording && strings.Contains(decoded, ".") {
			decoded = shortenDotGaps(decoded)
		}
		fillers = append(fillers, decodedFiller{text: decoded, synthetic: synthetic})
	}
	for _, span := range t.fillerSpans(ctx, around, wording) {
		part := t.text[span.start:span.end]
		decoded, ok, synthetic := decodeAround(ctx, part, false, true, wording)
		settled = settled && ok
		emit(decoded, synthetic)
		// If QP or UTF-7 made the decoded view synthetic while percent/HTML/JSON
		// escapes were also present, emit a non-synthetic pass too so a split
		// unreadable archive beside '==' padding cannot be masked.
		if synthetic && !wording && hasQuotedPrintable(part) && strings.ContainsAny(part, `%&\`) {
			plain, plainOK, plainSynthetic := decodeAround(ctx, part, false, false, wording)
			if plain != decoded {
				settled = settled && plainOK
				emit(plain, plainSynthetic)
			}
		}
		if strings.Contains(part, "+") || strings.Contains(decoded, "+") {
			formDecoded, formOK, formSynthetic := decodeAround(ctx, part, true, true, wording)
			settled = settled && formOK
			if formDecoded != decoded {
				emit(formDecoded, formSynthetic)
			}
		}
	}
	return fillers, settled
}

// decodedSection returns a section without its escapes, or "" if it has none. A
// section that was read in pieces is read once more like this, for a value that is
// longer than a piece.
func decodedSection(ctx context.Context, section string, wording bool) (text string, settled, synthetic bool) {
	shortened := shortenEntityChains(section)
	decoded, ok, syn := decodeAround(ctx, shortened, false, true, wording)
	if decoded == section {
		return "", ok, false
	}
	return shortenSectionGaps(decoded), ok, syn
}
