// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"encoding/base64"
	"errors"
	"io"
	"strings"
	"unicode/utf8"
	"unsafe"

	"golang.org/x/net/html"

	"github.com/luckyPipewrench/pipelock/internal/normalize"
)

// Text with several kinds of escapes decodes into a view for every combination
// of them. Each view differs from the others in a few lines, yet every decoder
// read all of it. lineDecodes keeps what the decoders make of a passage of
// lines, so that a later view decodes only the passages it changed.
//
// A passage ends only after a line feed no decoder can read across. Decoding a
// text is then the same as decoding its passages one by one, wherever they stand.
// The memory belongs to one walk, and holds no conclusion about a text: whatever
// depends on more than one passage is decided from all of them each time.
type lineDecodes struct {
	passages map[string]*decodedPassage
	views    int // large views expanded so far
	read     int // bytes of the passages decoded so far
	bytes    int
	off      bool
}

const (
	// The first view read in passages costs about as much again as decoding it.
	// Ordinary markup has three views in all; text that repeats has dozens.
	lineDecodesAfter = 4
	// decodedPassageMin keeps the bookkeeping small beside the decoding.
	decodedPassageMin  = 256
	decodedPassageCost = 512 // its place in the map, for a few runs
	// lineDecodesSize holds what a conversation of 800 KB with escapes all over
	// takes. Once it is used up, every later view is decoded in full.
	lineDecodesSize = 12 << 20
	// passageLineReach is how far a cut looks for the end of the last field.
	passageLineReach = 16
)

type passageDecoder uint8

const (
	passageJSON passageDecoder = iota
	passageUTF7
	passageEntities
	passageForm
	passagePercent
	passageQuoted
	passageDecoders

	passageMarkup = passageDecoders // its text is kept apart from the decoded ones
)

// decodedPassage is what the decoders make of one passage. Offsets start at the
// passage. Its strings and slices are never changed.
type decodedPassage struct {
	text    string
	decoded [passageDecoders]string
	// unsettled marks decoders that stopped at their pass limit.
	unsettled [passageDecoders]bool
	// spans is what each decoder replaced, found when it is first asked for.
	spans *[passageDecoders + 1][]injectionDecodeSpan

	glue  []uniformByteGlueRun
	codes bool // holds a list of character codes
	// listed are the texts of its lists: decimal, octal and binary.
	listed [3]string

	// markup is the text of the passage without its markup, and closed that no
	// tag, comment or element with text of its own goes on after it.
	markup string
	closed bool

	sound   bool // is UTF-8 without U+FFFD
	plain   bool // is sound and has no equals sign
	quoted  bool // holds a quoted-printable escape
	carrier bool // has no other equals sign
	valid   bool // is UTF-8
	// The quoted-printable form: whether it is UTF-8, and its characters.
	quotedValid                  bool
	quotedPrintable, quotedTotal int

	// runs are the encoded runs some codec decodes to a carrier's text, and
	// short those below the length of a text run that may hold a frame.
	runs, short []encodingSourceRange
	malformed   bool
}

// decodedLines is a view in passages. The methods of a nil *decodedLines run the
// decoders on the whole text.
type decodedLines []*decodedPassage

// passageEnd returns where the first passage of text ends.
func passageEnd(text string) int {
	for at := decodedPassageMin; at < len(text); {
		next := strings.IndexByte(text[at:], '\n')
		if next < 0 {
			break
		}
		at += next
		if decodersStopAt(text, at) {
			return at + 1
		}
		at++
	}
	return len(text)
}

// decodersStopAt reports that no decoder reads across the line feed at text[at].
//
// Whitespace ends an encoded run, a UTF-7 shift, a character reference, a list
// joined by a single character, and a JSON, percent or quoted-printable escape.
// Two things can go on. A list of numbers does, but no number ends with a letter,
// so the list is over when the last field of the line does. And a character may be
// escaped on both sides of a quoted-printable soft line break, which begins with an
// equals sign.
func decodersStopAt(text string, at int) bool {
	for back := at - 1; back >= max(0, at-passageLineReach); back-- {
		b := text[back]
		if asciiLetter(b) {
			return true
		}
		if b == '=' || b >= utf8.RuneSelf || !asciiCharacterCodeSeparators[b] {
			return false
		}
	}
	return false
}

// of returns the passages of a view about to be decoded, or nil when they are
// not worth remembering.
func (d *lineDecodes) of(text string) *decodedLines {
	if !d.splits(text) {
		return nil
	}
	if d.views++; d.views <= lineDecodesAfter {
		return nil
	}
	return d.split(text)
}

// splits reports whether split would read the text.
func (d *lineDecodes) splits(text string) bool {
	return d != nil && !d.off && len(text) >= responseChunkMinText
}

// split returns the passages of a view, or nil when they no longer fit.
func (d *lineDecodes) split(text string) *decodedLines {
	if !d.splits(text) {
		return nil
	}
	lines := make(decodedLines, 0, len(text)/decodedPassageMin+1)
	for rest := text; rest != ""; {
		end := passageEnd(rest)
		passage := d.passages[rest[:end]]
		if passage == nil {
			room := lineDecodesSize - d.bytes
			if end <= room {
				// The view does not outlive its expansion, so keep a copy.
				passage = newDecodedPassage(strings.Clone(rest[:end]))
			}
			if passage == nil || passage.size() > room {
				d.off, d.passages = true, nil
				return nil
			}
			d.bytes += passage.size()
			d.read += end
			if d.passages == nil {
				d.passages = make(map[string]*decodedPassage)
			}
			d.passages[passage.text] = passage
		}
		lines = append(lines, passage)
		rest = rest[end:]
	}
	return &lines
}

func newDecodedPassage(text string) *decodedPassage {
	p := &decodedPassage{text: text}
	var settled bool
	p.decoded[passageJSON] = normalize.DecodeJSONUnicodeEscapes(text)
	p.decoded[passageUTF7] = injectionUTF7View(text)
	p.decoded[passageEntities], settled = decodeHTMLEntitiesChecked(text)
	p.unsettled[passageEntities] = !settled
	p.decoded[passageForm] = IterativeDecode(text)
	p.unsettled[passageForm] = normalize.QueryUnescapePartial(p.decoded[passageForm]) != p.decoded[passageForm]
	p.decoded[passagePercent] = iterativePercentDecode(text)
	p.unsettled[passagePercent] = normalize.PercentUnescapePartial(p.decoded[passagePercent]) != p.decoded[passagePercent]

	p.glue = uniformByteGlueRuns(text)
	p.codes = hasCharacterCodeRunPrepared(text, nil, true)
	p.listed[0], _ = decodeCharacterCodes(text, nil, parseDecimalCharacterCode, false)
	p.listed[1], _ = decodePrefixedCharacterCodes(text, encodingOctal, false)
	p.listed[2], _ = decodePrefixedCharacterCodes(text, encodingBinary, false)
	p.markup, p.closed = closedMarkupText(text)

	p.quoted, p.carrier, p.valid = hasQuotedPrintable(text), hasQuotedPrintableCarrier(text), utf8.ValidString(text)
	p.sound = !strings.ContainsRune(text, utf8.RuneError) // finds invalid bytes too
	p.plain = p.sound && !strings.Contains(text, "=")
	p.decoded[passageQuoted], _ = decodeQuotedPrintable(text, false)
	p.quotedValid = utf8.ValidString(p.decoded[passageQuoted])
	p.quotedPrintable, p.quotedTotal = countPrintableRunes([]byte(p.decoded[passageQuoted]))

	var decoder responseCarrierDecoder
	visitEncodedRunSpans(text, base64.RawStdEncoding.EncodedLen(4), func(run encodedRunSpan) bool {
		if len(run.text) < minSegmentDecodeLen {
			if decodeCompressionCarrier(run.text) != nil {
				p.short = append(p.short, encodingSourceRange{run.start, run.end})
			}
			return true
		}
		none, malformed := decoder.visitCarrierCodecs(run, run.text, boundedInjectionCarrierText, func(responseDecodedCarrier) bool { return false })
		if !none {
			p.runs = append(p.runs, encodingSourceRange{run.start, run.end})
		}
		p.malformed = p.malformed || malformed
		return true
	})
	return p
}

func (p *decodedPassage) size() int {
	size := decodedPassageCost + len(p.text)
	for _, decoded := range p.decoded {
		if decoded != p.text {
			size += len(decoded)
		}
	}
	for _, run := range p.glue {
		size += len(run.text)
	}
	if p.markup != p.text {
		size += len(p.markup)
	}
	size += len(p.listed[0]) + len(p.listed[1]) + len(p.listed[2])
	return size + 64*(len(p.glue)+len(p.runs)+len(p.short))
}

// decode returns the decoder's form of the view, and whether its pass limit was
// enough for it. It returns text itself when nothing decodes.
func (l *decodedLines) decode(decoder passageDecoder, text string) (decoded string, settled bool) {
	if l == nil {
		switch decoder {
		case passageJSON:
			return normalize.DecodeJSONUnicodeEscapes(text), true
		case passageUTF7:
			return injectionUTF7View(text), true
		case passageEntities:
			return decodeHTMLEntitiesChecked(text)
		case passageForm:
			decoded = IterativeDecode(text)
			return decoded, decoded == text || normalize.QueryUnescapePartial(decoded) == decoded
		case passagePercent:
			decoded = iterativePercentDecode(text)
			return decoded, decoded == text || normalize.PercentUnescapePartial(decoded) == decoded
		default:
			decoded, _ = decodeQuotedPrintable(text, false)
			return decoded, true
		}
	}
	size, changed := 0, false
	settled = true
	for _, p := range *l {
		size += len(p.decoded[decoder])
		changed = changed || p.decoded[decoder] != p.text
		settled = settled && !p.unsettled[decoder]
	}
	if !changed {
		return text, settled
	}
	var out strings.Builder
	out.Grow(size)
	for _, p := range *l {
		out.WriteString(p.decoded[decoder])
	}
	return out.String(), settled
}

func (l *decodedLines) glueRuns(text string) []uniformByteGlueRun {
	if l == nil {
		return uniformByteGlueRuns(text)
	}
	var runs []uniformByteGlueRun
	at := 0
	for _, p := range *l {
		for _, run := range p.glue {
			runs = append(runs, uniformByteGlueRun{text: run.text, start: at + run.start, end: at + run.end})
		}
		at += len(p.text)
	}
	return runs
}

func (l *decodedLines) hasCharacterCodes(text string, runs []uniformByteGlueRun) bool {
	if l == nil {
		return hasCharacterCodeRunPrepared(text, runs, true)
	}
	return len(runs) > 0 || l.any(func(p *decodedPassage) bool { return p.codes })
}

// characterCodes returns the lists of the view in one encoding, one per line.
func (l *decodedLines) characterCodes(text, encoding string) string {
	kind := 0
	switch encoding {
	case encodingOctal:
		kind = 1
	case encodingBinary:
		kind = 2
	}
	if l == nil {
		if kind == 0 {
			decoded, _ := decodeCharacterCodes(text, nil, parseDecimalCharacterCode, false)
			return decoded
		}
		decoded, _ := decodePrefixedCharacterCodes(text, encoding, false)
		return decoded
	}
	var lists []string
	for _, p := range *l {
		if p.listed[kind] != "" {
			lists = append(lists, p.listed[kind])
		}
	}
	return strings.Join(lists, "\n")
}

// markupText is injectionHTMLText of the view.
func (l *decodedLines) markupText(text string) string {
	if l == nil {
		return injectionHTMLText(text)
	}
	var out strings.Builder
	out.Grow(len(text))
	l.visitMarkup(text, &out, func(*decodedPassage, int) {})
	return out.String()
}

// visitMarkup writes the text of the view without its markup to out, part by
// part. After each part, visit gets where it ends in the view, and the passage if
// the part is one. Where a passage leaves something open, the tokenizer reads on
// until it is closed. What follows is ordinary text again, which a tokenizer reads
// alike wherever it starts.
func (l *decodedLines) visitMarkup(text string, out *strings.Builder, visit func(p *decodedPassage, end int)) {
	at, end := 0, 0 // at is always in ordinary text
	for _, p := range *l {
		start := end
		end += len(p.text)
		if at >= end {
			continue
		}
		whole, markup, closed := p, p.markup, p.closed
		if at > start {
			whole = nil
			markup, closed = closedMarkupText(text[at:end])
		}
		if closed {
			out.WriteString(markup)
			at = end
		} else {
			whole = nil
			at += readOpenMarkup(out, text[at:], end-at)
		}
		visit(whole, at)
	}
}

// readOpenMarkup writes the text of markup up to the first tag or comment that
// ends at or after end and leaves the tokenizer in ordinary text. It returns how
// much it read.
func readOpenMarkup(out *strings.Builder, markup string, end int) int {
	z := html.NewTokenizer(strings.NewReader(markup))
	concealed := ""
	for read := 0; ; {
		token := z.Next()
		if token == html.ErrorToken {
			return len(markup)
		}
		read += len(z.Raw())
		ordinary := concealed == ""
		switch token {
		case html.TextToken:
			if ordinary {
				out.Write(z.Text())
			}
			continue
		case html.StartTagToken, html.SelfClosingTagToken:
			if ordinary {
				name, _ := z.TagName()
				if injectionHTMLConcealedElement(name) {
					concealed = string(name)
				}
				ordinary = !markupTextElements[string(name)]
			}
		case html.EndTagToken:
			if name, _ := z.TagName(); string(name) == concealed {
				concealed, ordinary = "", true
			}
		}
		if ordinary && read >= end {
			return read
		}
	}
}

// closedMarkupText is injectionHTMLText of a passage, and whether the tokenizer
// is back in ordinary text at its end, whatever follows. An unclosed comment
// runs to the end of its input, and an unclosed tag gives no token at all.
func closedMarkupText(text string) (string, bool) {
	if !strings.ContainsAny(text, "<&\r") {
		return text, true
	}
	z := html.NewTokenizer(strings.NewReader(text))
	var out strings.Builder
	for read := 0; ; {
		switch token := z.Next(); token {
		case html.ErrorToken:
			return out.String(), read == len(text) && errors.Is(z.Err(), io.EOF)
		case html.TextToken:
			read += len(z.Raw())
			out.Write(z.Text())
		default:
			raw := z.Raw()
			if read += len(raw); raw[len(raw)-1] != '>' {
				return "", false
			}
			if token == html.StartTagToken || token == html.SelfClosingTagToken {
				if name, _ := z.TagName(); markupTextElements[string(name)] {
					return "", false
				}
			}
		}
	}
}

// markupTextElements are the elements whose content the tokenizer reads as text.
var markupTextElements = map[string]bool{
	"iframe": true, "noembed": true, "noframes": true, "noscript": true, "plaintext": true,
	"script": true, "style": true, "textarea": true, "title": true, "xmp": true,
}

func (l *decodedLines) hasQuotedPrintable(text string) bool {
	if l == nil {
		return hasQuotedPrintable(text)
	}
	return l.any(func(p *decodedPassage) bool { return p.quoted })
}

// quotedWhole reports whether the quoted-printable form of a view is one text:
// the view is, and so is what it decodes to or every escape in it is sound.
func (l *decodedLines) quotedWhole(text, decoded string) bool {
	if l == nil {
		return utf8.ValidString(text) && (isPrintableText([]byte(decoded)) || hasQuotedPrintableCarrier(text))
	}
	if l.any(func(p *decodedPassage) bool { return !p.valid }) {
		return false
	}
	if !l.any(func(p *decodedPassage) bool { return !p.carrier }) {
		return true
	}
	printable, total := 0, 0
	for _, p := range *l {
		if !p.quotedValid {
			return false
		}
		printable, total = printable+p.quotedPrintable, total+p.quotedTotal
	}
	return mostlyPrintable(printable, total)
}

// plainFrom returns how much text beginning with passage index is plain, and the
// first passage behind it.
func (l *decodedLines) plainFrom(index int) (size, next int) {
	for next = index; next < len(*l) && (*l)[next].plain; next++ {
		size += len((*l)[next].text)
	}
	return size, next
}

func (l *decodedLines) any(holds func(*decodedPassage) bool) bool {
	for _, p := range *l {
		if holds(p) {
			return true
		}
	}
	return false
}

// visitCarriers is visitBase64HexCarriers for a bounded walk, whose text gate was
// applied to the passages. Runs that decode to nothing it accepts are passed over.
func (l *decodedLines) visitCarriers(decoder *responseCarrierDecoder, text string, segmentText responseCarrierTextGate, afterSegment func() bool, yield func(responseDecodedCarrier) bool) (malformed bool) {
	if wholeResponseCarrierPossible(text) {
		return decoder.visitBase64HexCarriers(text, segmentText, afterSegment, yield)
	}
	at := 0
	for _, p := range *l {
		malformed = malformed || p.malformed
		for _, run := range p.runs {
			segment := encodedRunSpan{text: text[at+run.start : at+run.end], start: at + run.start, end: at + run.end}
			if keepGoing, _ := decoder.visitCarrierCodecs(segment, segment.text, segmentText, yield); !keepGoing || !afterSegment() {
				return malformed
			}
		}
		at += len(p.text)
	}
	return malformed
}

// visitShortCarriers visits the encoded runs too short for a text run that decode
// to the start of compressed data.
func (l *decodedLines) visitShortCarriers(text string, visit func(run encodedRunSpan) bool) {
	if l == nil {
		visitEncodedRunSpans(text, base64.RawStdEncoding.EncodedLen(4), func(run encodedRunSpan) bool {
			return len(run.text) >= minSegmentDecodeLen || visit(run)
		})
		return
	}
	at := 0
	for _, p := range *l {
		for _, run := range p.short {
			if !visit(encodedRunSpan{text: text[at+run.start : at+run.end], start: at + run.start, end: at + run.end}) {
				return
			}
		}
		at += len(p.text)
	}
}

// injectionNestFirstWork is the share of a passage that finding what a decoder
// replaced in it counts for. Later rounds of the decoder count in full.
const injectionNestFirstWork = 2

// spans returns what a decoder replaced in a view to make child of it, as
// decodeStepSpansWithBudget finds it from the whole text. What it replaced in a
// passage is found once, and counts against budget then. It reports false where the
// passages do not tell, and whether that is because the budget is spent.
func (d *lineDecodes) spans(l *decodedLines, kind injectionDecodeStepKind, text, child string, budget *nestingWorkBudget) (out []injectionDecodeSpan, ok, exhausted bool) {
	decoder, known := kind.passageDecoder()
	if d.off || l == nil || !known {
		return nil, false, false
	}
	type decodedPart struct {
		passage         *decodedPassage // or nil for text the decoder read on through
		sourceEnd, view int
	}
	parts := make([]decodedPart, 0, len(*l))
	size := 0
	if decoder == passageMarkup {
		var markup strings.Builder
		markup.Grow(len(child))
		l.visitMarkup(text, &markup, func(p *decodedPassage, end int) {
			parts = append(parts, decodedPart{p, end, size})
			size = markup.Len()
		})
		if markup.String() != child {
			return nil, false, false
		}
	} else {
		end := 0
		for _, p := range *l {
			end += len(p.text)
			parts = append(parts, decodedPart{p, end, size})
			size += len(p.decoded[decoder])
		}
		if size != len(child) {
			return nil, false, false
		}
	}
	find := func(source, view string) ([]injectionDecodeSpan, bool) {
		if !budget.charge(max(len(source), len(view)) / injectionNestFirstWork) {
			exhausted = true
			return nil, false
		}
		spans, found, spent := decodeStepSpansWithBudget(kind, source, view, budget)
		exhausted = spent
		return spans, found
	}
	ok = true
	source := 0
	for i, part := range parts {
		viewEnd := size
		if i+1 < len(parts) {
			viewEnd = parts[i+1].view
		}
		before, after := text[source:part.sourceEnd], child[part.view:viewEnd]
		var spans []injectionDecodeSpan
		found := true
		switch p := part.passage; {
		case before == after:
		case p == nil:
			spans, found = find(before, after)
		case p.spans != nil && p.spans[decoder] != nil:
			spans = p.spans[decoder]
		default:
			if spans, found = find(p.text, after); found {
				if p.spans == nil {
					p.spans = new([passageDecoders + 1][]injectionDecodeSpan)
					d.bytes += int(unsafe.Sizeof(*p.spans))
				}
				p.spans[decoder] = spans
				d.bytes += cap(spans) * int(unsafe.Sizeof(injectionDecodeSpan{}))
			}
		}
		if !found {
			ok = false
			break
		}
		for _, span := range spans {
			span.sourceStart, span.sourceEnd = span.sourceStart+source, span.sourceEnd+source
			span.viewStart, span.viewEnd = span.viewStart+part.view, span.viewEnd+part.view
			out = appendInjectionDecodeSpan(out, span)
		}
		source = part.sourceEnd
	}
	if d.bytes > lineDecodesSize {
		d.off, d.passages = true, nil
	}
	if !ok || len(out) == 0 {
		return nil, false, exhausted
	}
	return out, true, false
}

// passageDecoder names the decoder that makes the views of a kind.
func (k injectionDecodeStepKind) passageDecoder() (passageDecoder, bool) {
	switch k {
	case injectionStepJSONUnicode:
		return passageJSON, true
	case injectionStepUTF7:
		return passageUTF7, true
	case injectionStepHTMLEntity:
		return passageEntities, true
	case injectionStepURLForm:
		return passageForm, true
	case injectionStepPercent:
		return passagePercent, true
	case injectionStepQuotedPrintable:
		return passageQuoted, true
	case injectionStepHTMLText:
		return passageMarkup, true
	default:
		return 0, false
	}
}
