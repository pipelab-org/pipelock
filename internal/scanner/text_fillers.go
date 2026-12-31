// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"html"
	"strings"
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
	// fillerRounds is how often a text is decoded. One round takes off a layer of
	// each kind of escape.
	fillerRounds = 16
)

// fillerSpans lists the parts of a text around long gaps, with context. Gaps that are
// near each other share a part, because a value can be cut more than once.
func (t *sectionText) fillerSpans(ctx context.Context, around int, wording bool) []textSection {
	var (
		spans            []textSection
		start, end, size int
	)
	add := func() {
		if size >= fillerLeastBytes {
			from, to := t.before(start, around), t.after(end, around)
			if last := len(spans) - 1; last >= 0 && from <= spans[last].end {
				spans[last].end = to
			} else {
				spans = append(spans, textSection{from, to})
			}
		}
		size = 0
	}
	for at := 0; at < len(t.text) && ctx.Err() == nil; at += fillerBlockBytes {
		to := min(len(t.text), at+fillerBlockBytes)
		if !fillerBlock(ctx, t.text[at:to], wording) {
			continue
		}
		if size > 0 && at-end > around {
			add()
		}
		if size == 0 {
			start = at
		}
		end = to
		size += to - at
	}
	add()
	return spans
}

// fillerBlock reports whether next to nothing is left of a block once it is decoded.
func fillerBlock(ctx context.Context, block string, wording bool) bool {
	escapes, light := 0, 0
	for i := range len(block) {
		switch c := block[i]; {
		case c == '%' || c == '&' || c == '=' || c == '\\' || c == '+' || wording && c == '<':
			escapes++
		case c <= ' ' || c >= utf8.RuneSelf || c >= '0' && c <= '9':
			light++
		}
	}
	if escapes == 0 || escapes*fillerEscapeBytes+light < len(block) && (!wording || !strings.Contains(block, "<")) {
		return false
	}
	decoded, _ := decodeAround(ctx, block, true, wording)
	left := 0
	for _, r := range decoded {
		if r != utf8.RuneError && !opaqueGapRune(r) {
			left++
		}
	}
	return left*fillerLeft <= len(block)
}

// decodeAround takes every layer of escapes off a text. It reports false when some
// are left. form also reads a plus sign as a space.
func decodeAround(ctx context.Context, text string, form, wording bool) (string, bool) {
	percent := normalize.PercentUnescapePartial
	if form {
		percent = normalize.QueryUnescapePartial
	}
	for range fillerRounds {
		if ctx.Err() != nil {
			return text, false
		}
		decoded := percent(html.UnescapeString(normalize.DecodeJSONUnicodeEscapes(joinCutEscapes(text))))
		if hasQuotedPrintable(decoded) {
			decoded, _ = decodeQuotedPrintable(decoded, false)
		}
		if wording {
			decoded = injectionUTF7View(decoded)
			if strings.Contains(decoded, "<") {
				decoded = injectionHTMLText(decoded)
			}
		}
		if decoded == text {
			return text, true
		}
		text = decoded
	}
	return text, false
}

// aroundFillers returns the decoded texts around the long gaps of a text, with the
// gaps shortened. It reports false when one has escapes left.
func (t *sectionText) aroundFillers(ctx context.Context, around int, wording bool) (texts []string, settled bool) {
	settled = true
	for _, span := range t.fillerSpans(ctx, around, wording) {
		part := t.text[span.start:span.end]
		for _, form := range []bool{false, true} {
			if form && !strings.Contains(part, "+") {
				break
			}
			decoded, ok := decodeAround(ctx, part, form, wording)
			settled = settled && ok
			// Half of a character in two parts comes out as a replacement character.
			decoded = strings.ReplaceAll(decoded, string(utf8.RuneError), "")
			texts = append(texts, shortenSectionGaps(decoded))
		}
	}
	return texts, settled
}

// decodedSection returns a section without its escapes, or "" if it has none. A
// section that was read in pieces is read once more like this, for a value that is
// longer than a piece.
func decodedSection(ctx context.Context, section string, wording bool) string {
	decoded, _ := decodeAround(ctx, section, false, wording)
	if decoded == section {
		return ""
	}
	return shortenSectionGaps(decoded)
}
