// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/luckyPipewrench/pipelock/internal/normalize"
)

// The two halves of a value can lie far apart in a joined text and still be next to
// each other once it is decoded: what is between them can be escaped spaces, a comment
// or characters that matching ignores. No section holds both. The text is therefore
// also decoded as a whole, its gaps are shortened, and this copy is read in sections
// like the text itself. Nothing here decides what a gap is worth: a copy is read
// beside the text, and a section that both have is read once.

// copyRounds is how often a text is decoded. One round takes off a layer of each kind
// of escape, and all layers of percent and entity escapes that lie on each other.
// 64 matches the maximum number of sequential whole-body views (8 MiB / 128 KiB) that
// a single walk can fit inside maxDecodeTotalBytes for any text over sectionWholeBytes.
const copyRounds = 64

// decodedCopy is a text without its escapes. synthetic says that decoding can have
// damaged a compressed file in it. The text itself answers for those.
type decodedCopy struct {
	text      string
	synthetic bool
}

func newDecodedCopy(text string, synthetic, wording, allowPlus bool) decodedCopy {
	return decodedCopy{shortenMixedGaps(shortenSectionGaps(text), wording, allowPlus), synthetic}
}

// decodeText takes every layer of escapes off a text. settled is false when some are
// left. form reads a plus sign as a space, quoted decodes quoted-printable, and
// wording also decodes what the wording rules read, such as HTML.
func decodeText(ctx context.Context, text string, form, quoted, wording bool) (decoded string, settled, synthetic bool) {
	percent := normalize.PercentUnescapePartial
	if form {
		percent = normalize.QueryUnescapePartial
	}
	pctRounds := 0
	htmlRan := false
	for range copyRounds {
		if ctx.Err() != nil {
			return text, false, synthetic
		}
		cur := normalize.DecodeJSONUnicodeEscapes(joinCutEscapes(text))
		if strings.Contains(cur, "&") {
			var htmlOK bool
			cur, htmlOK = decodeHTMLEntitiesChecked(cur)
			if !htmlOK {
				return cur, false, synthetic
			}
		}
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
		if quoted && hasQuotedPrintable(cur) {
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
		}
		if cur != text {
			htmlRan = false
		}
		if wording && !htmlRan && strings.Contains(cur, "<") {
			cur = injectionHTMLText(cur)
			htmlRan = true
		}
		if cur == text {
			return text, true, synthetic
		}
		text = cur
	}
	return text, false, synthetic
}

// decodedSection returns the copies of a section that was read in pieces, for a value
// that is longer than a piece.
func decodedSection(ctx context.Context, section string, wording bool) (copies []decodedCopy, settled bool) {
	text := shortenEscapeChains(section)
	decoded, settled, synthetic := decodeText(ctx, text, false, true, wording)
	textHasPct := strings.Contains(text, "%")
	add := func(form, quoted bool) {
		other, ok, synthetic := decodeText(ctx, text, form, quoted, wording)
		settled = settled && ok
		if other != decoded && other != section {
			allowPlus := form || textHasPct || strings.Contains(other, "%")
			copies = append(copies, newDecodedCopy(other, synthetic, wording, allowPlus))
		}
	}
	if decoded != section {
		allowPlus := textHasPct || strings.Contains(decoded, "%")
		copies = append(copies, newDecodedCopy(decoded, synthetic, wording, allowPlus))
	}
	if synthetic && !wording && hasQuotedPrintable(text) && strings.ContainsAny(text, `%&\`) {
		add(false, false)
	}
	if strings.Contains(text, "+") && (textHasPct || strings.Contains(decoded, "%")) {
		add(true, true)
	}
	return copies, settled
}

// shortenMixedGaps shortens runs of characters that matching ignores with plus signs
// among them (only when percent-encoding is present so '+' can stand for a space), or
// with the dots that join the strings of a body.
func shortenMixedGaps(text string, wording, allowPlus bool) string {
	var out strings.Builder
	kept, start, runes := 0, -1, 0
	hasDot, hasPlus := false, false
	flush := func(end int) {
		if start >= 0 && (hasDot || hasPlus) && runes > 2*opaqueFieldGap {
			left := " "
			if !wording && hasDot {
				left = "."
			}
			out.WriteString(text[kept:start])
			out.WriteString(strings.Repeat(left, opaqueFieldGap))
			kept = end
		}
		start, runes = -1, 0
		hasDot, hasPlus = false, false
	}
	for i := 0; i < len(text); {
		r, size := utf8.DecodeRuneInString(text[i:])
		isPlus := allowPlus && r == '+'
		isDot := !wording && r == '.'
		if isPlus || isDot || (r != utf8.RuneError || size > 1) && opaqueGapRune(r) {
			if start < 0 {
				start = i
			}
			hasPlus = hasPlus || isPlus
			hasDot = hasDot || isDot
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

// sectionsWithCopies divides a text and its decoded copy. Every section comes with the
// text it is part of. settled is false when the copy has escapes left.
func sectionsWithCopies(ctx context.Context, text string, around int, wording bool) (bodies []sectionText, sections []textSection, settled bool) {
	text = shortenSectionGaps(text)
	body, sections := sectionsOf(text, around)
	bodies = slices.Repeat([]sectionText{body}, len(sections))
	if len(sections) == 1 {
		return bodies, sections, true // it holds every gap whole
	}
	shortened := shortenEscapeChains(text)
	decoded, settled, synthetic := decodeText(ctx, shortened, false, true, wording)
	allowPlus := strings.Contains(shortened, "%") || strings.Contains(decoded, "%")
	copied := newDecodedCopy(decoded, synthetic, wording, allowPlus)
	if copied.text == text {
		return bodies, sections, settled
	}
	known := make(map[string]struct{}, len(sections))
	for _, at := range sections {
		known[text[at.start:at.end]] = struct{}{}
	}
	body, parts := sectionsOf(copied.text, around)
	body.syntheticDecoded = copied.synthetic
	for _, at := range parts {
		if _, ok := known[copied.text[at.start:at.end]]; !ok {
			bodies, sections = append(bodies, body), append(sections, at)
		}
	}
	return bodies, sections, settled
}
