// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"slices"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/luckyPipewrench/pipelock/internal/fileinspect"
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
	cut       bool // gaps were shortened
}

func newDecodedCopy(text string, synthetic, wording bool) decodedCopy {
	short := shortenSectionGaps(text)
	if !wording {
		short = shortenMixedGaps(short, '.')
	}
	return decodedCopy{short, synthetic, short != text}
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
		// A chain can also come out of another escape.
		cur := normalize.DecodeJSONUnicodeEscapes(joinCutEscapes(shortenEscapeChains(text)))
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
func decodedSection(ctx context.Context, text string, wording bool) (copies []decodedCopy, settled bool) {
	decoded, settled, synthetic := decodeText(ctx, text, false, true, wording)
	textHasPct := strings.Contains(text, "%")
	add := func(form, quoted bool) {
		other, ok, synthetic := decodeText(ctx, text, form, quoted, wording)
		settled = settled && ok
		if other != decoded && other != text {
			copies = append(copies, newDecodedCopy(other, synthetic, wording))
		}
	}
	if decoded != text {
		copies = append(copies, newDecodedCopy(decoded, synthetic, wording))
	}
	if synthetic && !wording && hasQuotedPrintable(text) && strings.ContainsAny(text, `%&\`) {
		add(false, false)
	}
	if wording && (strings.Contains(text, "+") || strings.Contains(decoded, "+")) && (textHasPct || strings.Contains(decoded, "%")) {
		add(true, true)
	}
	return copies, settled
}

// copiesOf returns the copies of a section as texts of their own. They are read like
// any section, in pieces if need be. A copy has no escapes left, so its own copies are
// few and the second ones are the last.
func (t *sectionText) copiesOf(ctx context.Context, section string, wording bool) (bodies []sectionText, settled bool) {
	if t.copied > 1 {
		return nil, true
	}
	copies, settled := decodedSection(ctx, section, wording)
	for _, c := range copies {
		body := sectionText{text: c.text, carriers: new(textCarriers), syntheticDecoded: t.syntheticDecoded || c.synthetic, copied: t.copied + 1}
		body.places()
		bodies = append(bodies, body)
	}
	return bodies, settled
}

// shortenMixedGaps shortens runs of characters that matching ignores with mark among
// them, such as the dot that joins the strings of a body.
func shortenMixedGaps(text string, mark rune) string {
	left := string(mark)
	var out strings.Builder
	kept, start, runes, marked := 0, -1, 0, false
	flush := func(end int) {
		if start >= 0 && marked && runes > 2*opaqueFieldGap {
			out.WriteString(text[kept:start])
			out.WriteString(strings.Repeat(left, opaqueFieldGap))
			kept = end
		}
		start, runes, marked = -1, 0, false
	}
	for i := 0; i < len(text); {
		r, size := utf8.DecodeRuneInString(text[i:])
		if r == mark || (r != utf8.RuneError || size > 1) && opaqueGapRune(r) {
			if start < 0 {
				start = i
			}
			marked = marked || r == mark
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
	original := text
	text = shortenSectionGaps(text)
	cut := text != original
	asWritten := func() (string, bool) { return original, true }
	body, sections := sectionsOf(text, around)
	if cut {
		body.uncut = asWritten
	}
	bodies = slices.Repeat([]sectionText{body}, len(sections))
	if len(sections) == 1 {
		return bodies, sections, true // it holds every gap whole
	}
	own := len(sections)
	var known map[string]struct{}
	addCopy := func(copied decodedCopy, uncut func() (string, bool)) {
		if copied.text == text {
			return
		}
		if known == nil {
			known = make(map[string]struct{}, len(sections))
			for _, at := range sections {
				known[text[at.start:at.end]] = struct{}{}
			}
		}
		body, parts := sectionsOf(copied.text, around)
		body.syntheticDecoded = copied.synthetic
		if cut || copied.cut {
			body.uncut = uncut
		}
		for _, at := range parts {
			sec := copied.text[at.start:at.end]
			if _, ok := known[sec]; !ok {
				known[sec] = struct{}{}
				bodies, sections = append(bodies, body), append(sections, at)
			}
		}
	}
	decodedAgain := func(form bool) func() (string, bool) {
		return sync.OnceValues(func() (string, bool) {
			whole, settled, _ := decodeText(ctx, original, form, true, wording)
			return whole, settled
		})
	}
	decoded, settled, synthetic := decodeText(ctx, text, false, true, wording)
	decodedText := newDecodedCopy(decoded, synthetic, wording)
	copyCut := decodedText.cut
	addCopy(decodedText, decodedAgain(false))
	if wording {
		if (strings.Contains(text, "%") || strings.Contains(decoded, "%")) && (strings.Contains(text, "+") || strings.Contains(decoded, "+")) {
			formDecoded, formSettled, _ := decodeText(ctx, text, true, true, true)
			settled = settled && formSettled
			formText := newDecodedCopy(formDecoded, true, true)
			copyCut = copyCut || formText.cut
			addCopy(formText, decodedAgain(true))
		}
		for _, candidate := range []string{text, decoded} {
			if wholeResponseCarrierPossible(candidate) && strings.ContainsAny(candidate, " \t\r\n") {
				for _, peeled := range peelWholeWordingCarrier(candidate) {
					addCopy(decodedCopy{text: peeled, synthetic: synthetic && candidate != text}, asWritten)
				}
				break
			}
		}
	}
	if copyCut && !cut {
		// A section that is read in pieces shortens copies of its own.
		for i := range own {
			bodies[i].uncut = asWritten
		}
	}
	return bodies, sections, settled
}

// peelWholeWordingCarrier decodes one whole-text base64 or hex layer from a
// whitespace-wrapped wording carrier (matching visitBase64HexCarriers) when the
// decoded bytes are not a raw compressed archive, so a short prefix line such as
// a JSON key cannot shift nested base64 phase across section cuts.
func peelWholeWordingCarrier(candidate string) []string {
	stripped := stripResponseDecodeWhitespace(candidate)
	var out []string
	var dec responseCarrierDecoder
	dec.visitCarrierCodecs(encodedRunSpan{text: candidate, end: len(candidate)}, stripped, responseCarrierTextGate{}, func(c responseDecodedCarrier) bool {
		if fileinspect.PrefixKind([]byte(c.text)) != "" {
			return true
		}
		if !slices.Contains(out, c.text) {
			out = append(out, c.text)
		}
		return true
	})
	if len(out) == 0 {
		return []string{stripped}
	}
	return out
}
