// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package jsonnumber

import (
	"encoding/json"
	"io"
	"regexp"
	"strings"

	"github.com/luckyPipewrench/pipelock/internal/carddlp"
)

// NumberBoundary marks a typed scalar join in the card-only view. It is not
// forwarded content. A comma remains the ordinary view's number barrier;
// this marker lets the separate candidate pass recover only typed joins.
const NumberBoundary = ",\x1f,"

// Mixed boundaries retain which side came from a string. NumberBoundary is
// reserved for two numeric pieces in extractor-produced views.
const (
	NumberStringBoundary = ",\x1fs,"
	StringNumberBoundary = ",\x1fn,"
	StringBoundary       = ",\x1ft,"
)

var boundarySeparator = regexp.MustCompile(`,\x1f([sntu]?),`)

// CardRun retains the provenance of a candidate as well as its digits.
// NumberOnly requires at least two pieces, all JSON number integer components.
type CardRun struct {
	Reconstructed  bool // candidate crosses two or more scalar pieces
	DerivedNumber  bool // a numeric scalar omitted fraction or exponent syntax
	Digits         string
	SpaceCandidate string // complete pieces joined by one ASCII space, or an exact WINDOW hit
	NumberOnly     bool
	RetryOnly      bool // WINDOW found this candidate only by shortening a failed greedy hit
}

// ShippedCardPattern is the canonical generic card rule. Config and the
// structured redactor share it; the scanner applies the configured luhn rule.
const ShippedCardPattern = `\b(?:\d{14,19}|\d{4}(?:[ ._/-]{1,2}\d{4}){2}[ ._/-]{1,2}\d{2,4}|\d{4}[ ._/-]{1,2}\d{6}[ ._/-]{1,2}\d{4,5}|\d{4}(?:[ ._/-]{1,2}\d{4}){3}[ ._/-]{1,2}\d{1,3})\b`

// LegacyCardPattern remains recognized in existing operator preset copies.
const LegacyCardPattern = `\b\d{4}(?:[- ]?\d){11,15}\b`

var (
	shippedCardRule         = regexp.MustCompile(LegacyCardPattern)
	shippedPresentationRule = regexp.MustCompile(ShippedCardPattern)
)

// IsShippedCardPattern reports whether regex is the canonical card rule. Only
// that rule retries shorter candidates; an operator regex that merely carries
// the luhn validator keeps whole-match semantics.
func IsShippedCardPattern(regex string) bool {
	return regex == ShippedCardPattern || regex == LegacyCardPattern
}

// Enforces applies UNION to a validated candidate: either a complete-piece
// rule match or a shipped-rule WINDOW hit. Number-only runs stay informational.
func (run CardRun) Enforces(pattern *regexp.Regexp) bool {
	if run.NumberOnly {
		return false
	}
	loc := pattern.FindStringIndex(run.SpaceCandidate)
	return loc != nil && loc[0] == 0 && loc[1] == len(run.SpaceCandidate)
}

// EnforcesShippedRule shares the scanner's default criterion with consumers
// that cannot import the scanner, such as the structured redactor.
func (run CardRun) EnforcesShippedRule() bool {
	if run.NumberOnly {
		return false
	}
	if run.Enforces(shippedCardRule) {
		return true
	}
	// Typed scalar joins keep their existing whole-piece grammar; literal
	// leaf matching separately retains every legacy space/dash presentation.
	return run.Enforces(shippedPresentationRule)
}

type cardPiece struct {
	derived   bool
	digits    string
	spelling  string // string piece as written when it contains rule separators
	number    bool
	untrusted bool
	rawStart  int
	rawEnd    int
}

// stringCardPiece accepts a whole string value made of digit groups joined by
// single separators from the shipped rule's [- ] class. Any other character
// leaves the value outside every typed run, as before.
func stringCardPiece(value string) (cardPiece, bool) {
	if !groupedDigits.MatchString(value) {
		return cardPiece{}, false
	}
	digits := cardSeparatorRemover.Replace(value)
	if digits == value {
		return cardPiece{digits: digits}, true
	}
	return cardPiece{digits: digits, spelling: value}, true
}

var (
	groupedDigits        = regexp.MustCompile(`^[0-9]+(?:[- ][0-9]+)*$`)
	cardSeparatorRemover = strings.NewReplacer(" ", "", "-", "")
	cardBoundaryEscaper  = strings.NewReplacer("\x1fn,", "\x1fu,", "\x1fs,", "\x1fu,", "\x1ft,", "\x1fu,", "\x1f,", "\x1fu,")
)

// EscapeCardBoundaries retains scans of input markers without granting type
// provenance. The u marker retains untrusted spelling without granting
// synthetic-piece classification to input control bytes.
func EscapeCardBoundaries(text string) string {
	return cardBoundaryEscaper.Replace(text)
}

// CardBoundary encodes the types at a join in an extractor-produced view.
func CardBoundary(leftNumber, rightNumber bool) string {
	if leftNumber && rightNumber {
		return NumberBoundary
	}
	if leftNumber {
		return NumberStringBoundary
	}
	if rightNumber {
		return StringNumberBoundary
	}
	return StringBoundary
}

// These are the existing validateLuhn length bounds. Run enumeration uses
// them only to cap work; the configured regex and validator decide findings.
const (
	cardRunMinDigits = carddlp.MinDigits
	cardRunMaxDigits = 19
)

// HasShippedCardCandidate shares the bounded candidate language with the
// terminal decoder's admission check. The full lane still confirms every span.
func HasShippedCardCandidate(text string, validate func(string) bool) bool {
	return carddlp.VisitWindow(text, func(c carddlp.Candidate) bool { return validate(text[c.Start:c.End]) })
}

// ValidCardNumber applies the card issuer ranges and Luhn checksum used by
// the scanner's luhn validator. The JSON run pass and redactor share it.
func ValidCardNumber(s string) bool { return carddlp.ValidCardNumber(s) }

// ValidCardIssuer shares issuer validation with every card consumer.
func ValidCardIssuer(digits []byte, n int) bool { return carddlp.ValidCardIssuer(digits, n) }

func appendCardSubruns(runs []CardRun, pieces []cardPiece) []CardRun {
	out, _ := appendCardSubrunsSpans(runs, nil, pieces)
	return out
}

func appendCardSubrunsSpans(runs []CardRun, spans [][2]int, pieces []cardPiece) ([]CardRun, [][2]int) {
	var candBuf [cardRunMaxDigits + 8]byte
	var spaceBuf [128]byte
	for start, first := range pieces {
		if len(first.digits) == 0 || !carddlp.ValidIssuerFirstDigit(first.digits[0]) {
			continue
		}
		candLen := 0
		spaceLen := 0
		var spaceHeap []byte
		numberOnly := true
		derived := false
		untrusted := false
		for end := start; end < len(pieces); end++ {
			digs := pieces[end].digits
			if candLen+len(digs) > cardRunMaxDigits {
				break
			}
			copy(candBuf[candLen:], digs)
			candLen += len(digs)

			sp := pieces[end].spelling
			if sp == "" {
				sp = digs
			}
			needSpace := len(sp)
			if end > start {
				needSpace++
			}
			if spaceHeap == nil && spaceLen+needSpace <= len(spaceBuf) {
				if end > start {
					spaceBuf[spaceLen] = ' '
					spaceLen++
				}
				copy(spaceBuf[spaceLen:], sp)
				spaceLen += len(sp)
			} else {
				if spaceHeap == nil {
					spaceHeap = make([]byte, spaceLen)
					copy(spaceHeap, spaceBuf[:spaceLen])
				}
				if end > start {
					spaceHeap = append(spaceHeap, ' ')
				}
				spaceHeap = append(spaceHeap, sp...)
			}

			derived = derived || pieces[end].derived
			numberOnly = numberOnly && pieces[end].number
			untrusted = untrusted || pieces[end].untrusted
			if (end > start || first.number) && candLen >= cardRunMinDigits && carddlp.ValidCardDigitsASCII(candBuf[:candLen]) {
				value := string(candBuf[:candLen])
				var spaceCandidate string
				if untrusted {
					spaceCandidate = value
				} else if spaceHeap != nil {
					spaceCandidate = string(spaceHeap)
				} else {
					spaceCandidate = string(spaceBuf[:spaceLen])
				}
				runs = append(runs, CardRun{DerivedNumber: derived, Reconstructed: end > start, Digits: value, SpaceCandidate: spaceCandidate, NumberOnly: numberOnly && end > start && !untrusted})
				if spans != nil {
					spans = append(spans, [2]int{first.rawStart, pieces[end].rawEnd})
				}
			}
		}
	}
	return runs, spans
}

// appendCardWindows enumerates overlapping candidates in the typed scalar
// sequence while retaining its existing whole-match grammar. Keep literal string context and separators: compacting
// them would invent matches outside that rule. Only hits crossing a typed join
// belong here; whole-leaf matching remains the caller's ordinary scan.
func appendCardWindows(runs []CardRun, pieces []cardPiece) []CardRun {
	out, _ := appendCardWindowsSpans(runs, nil, pieces)
	return out
}

func appendCardWindowsSpans(runs []CardRun, runSpans [][2]int, pieces []cardPiece) ([]CardRun, [][2]int) {
	if len(pieces) < 2 {
		return runs, runSpans
	}
	var joined strings.Builder
	type span struct {
		start, end int
		rawStart   int
		rawEnd     int
		number     bool
	}
	spans := make([]span, 0, len(pieces))
	for i, piece := range pieces {
		if i > 0 {
			joined.WriteByte(' ')
		}
		start := joined.Len()
		if piece.spelling != "" {
			joined.WriteString(piece.spelling)
		} else {
			joined.WriteString(piece.digits)
		}
		spans = append(spans, span{start, joined.Len(), piece.rawStart, piece.rawEnd, piece.number})
	}
	text := joined.String()
	type runSpanKey struct {
		run  CardRun
		span [2]int
	}
	var seen map[CardRun]struct{}
	var seenSpan map[runSpanKey]struct{}
	if runSpans != nil {
		seenSpan = make(map[runSpanKey]struct{}, len(runs))
		for i, run := range runs {
			seenSpan[runSpanKey{run: run, span: runSpans[i]}] = struct{}{}
		}
	} else {
		seen = make(map[CardRun]struct{}, len(runs))
		for _, run := range runs {
			seen[run] = struct{}{}
		}
	}

	next := 0
	carddlp.Visit(text, true, func(c carddlp.Candidate) bool {
		// Typed WINDOW reconstruction retains the original bounded grammar. New
		// literal group presentations are inspected on each leaf independently.
		loc := shippedCardRule.FindStringIndex(text[c.Start:c.End])
		if loc == nil || loc[0] != 0 || loc[1] != c.End-c.Start {
			return false
		}
		if c.Start > 0 {
			b := text[c.Start-1]
			if b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || b == '_' {
				return false
			}
		}

		for next < len(spans) && spans[next].end <= c.Start {
			next++
		}
		count, stringHit := 0, false
		rawStart, rawEnd := -1, 0
		for _, span := range spans[next:] {
			if span.start >= c.End {
				break
			}
			if span.end > c.Start {
				if rawStart < 0 {
					rawStart = span.rawStart
				}
				rawEnd = span.rawEnd
				count++
				stringHit = stringHit || !span.number
			}
		}
		if count > 1 {
			run := CardRun{Reconstructed: true, Digits: c.Digits, SpaceCandidate: text[c.Start:c.End], NumberOnly: !stringHit}
			// Preserve whole-match semantics for operator Luhn regexes. WINDOW
			// candidates absent from complete-piece reconstruction are fallback-only.
			if runSpans != nil {
				sp := [2]int{rawStart, rawEnd}
				if _, exists := seenSpan[runSpanKey{run: run, span: sp}]; exists {
					return false
				}
				window := text[c.Start:min(len(text), c.Start+40)]
				if greedy := shippedCardRule.FindStringIndex(window); greedy != nil && greedy[0] == 0 && greedy[1] > c.End-c.Start {
					run.RetryOnly = true
				}
				key := runSpanKey{run: run, span: sp}
				if _, exists := seenSpan[key]; !exists {
					seenSpan[key] = struct{}{}
					runs = append(runs, run)
					runSpans = append(runSpans, sp)
				}
				return false
			}
			if _, exists := seen[run]; exists {
				return false
			}
			// The old greedy grammar could swallow a following digit group. Only
			// that shortening is canonical-only; ordinary WINDOW hits stay shared.
			window := text[c.Start:min(len(text), c.Start+40)]
			if greedy := shippedCardRule.FindStringIndex(window); greedy != nil && greedy[0] == 0 && greedy[1] > c.End-c.Start {
				run.RetryOnly = true
			}
			if _, exists := seen[run]; !exists {
				seen[run] = struct{}{}
				runs = append(runs, run)
			}
		}
		return false
	})

	return runs, runSpans
}

// BoundaryCardRuns returns runs made by joining typed scalar atoms. A run
// needs a typed boundary, so ordinary comma-separated prose is not promoted.
func BoundaryCardRuns(view string) []CardRun {
	runs, _ := boundaryCardRunsInternal(view, false)
	return runs
}

// BoundaryCardRunsWithSpans returns every typed boundary card run occurrence
// plus each occurrence's [rawStart, rawEnd) byte bounds in view for incremental
// sliding-window reuse. Unlike BoundaryCardRuns, it retains distinct occurrence
// spans of repeated values so window filtering cannot drop a later occurrence.
func BoundaryCardRunsWithSpans(view string) ([]CardRun, [][2]int) {
	return boundaryCardRunsInternal(view, true)
}

func boundaryCardRunsInternal(view string, trackSpans bool) ([]CardRun, [][2]int) {
	if strings.IndexByte(view, '\x1f') < 0 {
		return nil, nil
	}
	var parts []string
	var partSpans [][2]int
	var tags []byte
	pos := 0
	for {
		rel := strings.Index(view[pos:], ",\x1f")
		if rel < 0 {
			break
		}
		at := pos + rel
		next := at + 2
		var tag byte
		if next < len(view) {
			switch view[next] {
			case ',':
				parts = append(parts, view[pos:at])
				if trackSpans {
					partSpans = append(partSpans, [2]int{pos, at})
				}
				tags = append(tags, 0)
				pos = next + 1
				continue
			case 's', 'n', 't', 'u':
				if next+1 < len(view) && view[next+1] == ',' {
					tag = view[next]
					parts = append(parts, view[pos:at])
					if trackSpans {
						partSpans = append(partSpans, [2]int{pos, at})
					}
					tags = append(tags, tag)
					pos = next + 2
					continue
				}
			}
		}
		// Not a valid boundary separator; search past this ",\x1f".
		if at+2 >= len(view) {
			break
		}
		// Keep searching for the next separator while preserving pos as part start.
		scan := at + 2
		found := false
		for scan < len(view) {
			r2 := strings.Index(view[scan:], ",\x1f")
			if r2 < 0 {
				break
			}
			a2 := scan + r2
			n2 := a2 + 2
			if n2 < len(view) {
				if view[n2] == ',' {
					parts = append(parts, view[pos:a2])
					if trackSpans {
						partSpans = append(partSpans, [2]int{pos, a2})
					}
					tags = append(tags, 0)
					pos = n2 + 1
					found = true
					break
				}
				if (view[n2] == 's' || view[n2] == 'n' || view[n2] == 't' || view[n2] == 'u') && n2+1 < len(view) && view[n2+1] == ',' {
					parts = append(parts, view[pos:a2])
					if trackSpans {
						partSpans = append(partSpans, [2]int{pos, a2})
					}
					tags = append(tags, view[n2])
					pos = n2 + 2
					found = true
					break
				}
			}
			scan = a2 + 2
		}
		if !found {
			break
		}
	}
	if len(tags) == 0 {
		return nil, nil
	}
	parts = append(parts, view[pos:])
	if trackSpans {
		partSpans = append(partSpans, [2]int{pos, len(view)})
	}
	var runs []CardRun
	var runSpans [][2]int
	if trackSpans {
		runSpans = make([][2]int, 0, 8)
	}
	var pieces []cardPiece
	var windows []cardPiece
	flush := func() {
		if len(pieces) > 1 || len(pieces) == 1 && pieces[0].derived {
			runs, runSpans = appendCardSubrunsSpans(runs, runSpans, pieces)
		}
		pieces = pieces[:0]
	}
	for i, part := range parts {
		number := true
		if i > 0 && (tags[i-1] == 's' || tags[i-1] == 't') {
			number = false
		}
		if i < len(tags) && (tags[i] == 'n' || tags[i] == 't') {
			number = false
		}
		untrusted := i > 0 && tags[i-1] == 'u' || i < len(tags) && tags[i] == 'u'
		// Only numeric atoms carry IntegralView's trailing comma mask. A string
		// prefix, suffix, sign or comma must not be cropped into a new piece.
		derived := number && !untrusted && strings.HasSuffix(part, ",")
		if number || untrusted {
			part = strings.TrimRight(part, ",")
		}
		var rs, re int
		if trackSpans {
			rs, re = partSpans[i][0], partSpans[i][1]
		}
		windows = append(windows, cardPiece{spelling: part, number: number && !untrusted, derived: derived, rawStart: rs, rawEnd: re})
		piece := cardPiece{digits: part, derived: derived, rawStart: rs, rawEnd: re}
		if number && !untrusted {
			if !allDigits(part) {
				flush()
				continue
			}
		} else if grouped, ok := stringCardPiece(part); ok {
			piece = grouped
			piece.rawStart, piece.rawEnd = rs, re
		} else {
			flush()
			continue
		}
		piece.number = number && !untrusted
		piece.untrusted = untrusted
		pieces = append(pieces, piece)
	}
	flush()
	return appendCardWindowsSpans(runs, runSpans, windows)
}

// CardRuns returns adjacent scalar candidates and single numeric cards.
// NumberOnly is true only for at least two numeric pieces. Object keys are
// skipped; arrays and nesting do not break a run. A non-digit scalar value
// interrupts complete-piece candidates and remains literal WINDOW context.
// Each number contributes
// only its written integer component, preserving the single-number fraction
// policy while still examining separate numbers together. Callers apply their
// existing card rule to these candidates. Invalid, over-depth or over-budget
// documents have no typed run and retain the caller's conservative raw scan.
func CardRuns(text string, maxDepth int) []CardRun {
	runs, _ := CardRunsWithLimit(text, maxDepth)
	return runs
}

// CardRunLimit identifies why a valid JSON document could not be inspected.
type CardRunLimit uint8

const (
	CardRunWithinBudget CardRunLimit = iota
	CardRunDepthLimit
	CardRunNumberLimit
)

// mayBeJSONStart reports whether text can begin a valid JSON document: only
// JSON whitespace, then a byte that opens an object, array, string, number or
// literal. It lets callers skip json.Valid for plain prose.
func mayBeJSONStart(text string) bool {
	for i := 0; i < len(text); i++ {
		switch text[i] {
		case ' ', '\t', '\r', '\n':
			continue
		case '{', '[', '"', '-', '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 't', 'f', 'n':
			return true
		default:
			return false
		}
	}
	return false
}

// CardRunsWithLimit also reports a valid document whose number or nesting
// exceeds the typed inspection budget. Callers must refuse that document.
// Invalid JSON is left to the transport parser or the ordinary text scan.
func CardRunsWithLimit(text string, maxDepth int) ([]CardRun, CardRunLimit) {
	if !mayBeJSONStart(text) || !json.Valid([]byte(text)) {
		return nil, CardRunWithinBudget
	}
	dec := json.NewDecoder(strings.NewReader(text))
	dec.UseNumber()
	type frame struct {
		object    bool
		expectKey bool
	}
	var stack []frame
	var runs []CardRun
	var pieces []cardPiece
	var windows []cardPiece
	flush := func() {
		runs = appendCardSubruns(runs, pieces)
		pieces = nil
	}
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			flush()
			return appendCardWindows(runs, windows), CardRunWithinBudget
		}
		if err != nil {
			return nil, CardRunNumberLimit
		}
		switch v := tok.(type) {
		case json.Delim:
			switch v {
			case '{', '[':
				stack = append(stack, frame{object: v == '{', expectKey: v == '{'})
				if len(stack) > maxDepth {
					return nil, CardRunDepthLimit
				}
			case '}', ']':
				stack = stack[:len(stack)-1]
			}
		case string:
			if len(stack) > 0 && stack[len(stack)-1].object && stack[len(stack)-1].expectKey {
				stack[len(stack)-1].expectKey = false
				continue
			}
			windows = append(windows, cardPiece{spelling: v})
			if piece, ok := stringCardPiece(v); ok {
				pieces = append(pieces, piece)
			} else {
				flush()
			}
		case json.Number:
			if _, ok := boundedComponents(v.String()); !ok {
				return nil, CardRunNumberLimit
			}
			integer, _, _ := strings.Cut(v.String(), ".")
			integer, _, _ = strings.Cut(integer, "e")
			integer, _, _ = strings.Cut(integer, "E")
			windows = append(windows, cardPiece{spelling: integer, number: true})
			if allDigits(integer) {
				pieces = append(pieces, cardPiece{digits: integer, number: true, derived: strings.ContainsAny(v.String(), ".eE")})
			} else {
				flush()
				// A minus sign ends adjacency, but does not exempt a single card.
				if unsigned, signed := strings.CutPrefix(integer, "-"); signed && allDigits(unsigned) {
					runs = appendCardSubruns(runs, []cardPiece{{digits: unsigned, number: true, derived: strings.ContainsAny(v.String(), ".eE")}})
				}
			}
		default:
			// Booleans and null must retain their place in the scalar sequence.
			barrier, _ := json.Marshal(v)
			windows = append(windows, cardPiece{spelling: string(barrier)})
			flush()
		}
		if len(stack) > 0 && stack[len(stack)-1].object && !stack[len(stack)-1].expectKey {
			stack[len(stack)-1].expectKey = true
		}
	}
}

// ScalarIntegerCardRuns returns the single-number card candidate of one bare
// JSON number that exceeds the typed budget. It only cuts the written
// spelling, so no exponent is evaluated and the budget is not needed; an
// oversized exponent or fraction cannot hide an integer component card.
func ScalarIntegerCardRuns(number string) []CardRun {
	integer, _, _ := strings.Cut(strings.TrimSpace(number), ".")
	integer, _, _ = strings.Cut(integer, "e")
	integer, _, _ = strings.Cut(integer, "E")
	integer = strings.TrimPrefix(integer, "-")
	if !allDigits(integer) || len(integer) > cardRunMaxDigits {
		return nil
	}
	return appendCardSubruns(nil, []cardPiece{{digits: integer, number: true, derived: strings.ContainsAny(number, ".eE")}})
}

func allDigits(value string) bool {
	if value == "" {
		return false
	}
	for i := range len(value) {
		if value[i] < '0' || value[i] > '9' {
			return false
		}
	}
	return true
}

// IntegralView retains the written integer component of a bounded RFC 8259
// number. Pipelock's card policy excludes fraction and exponent syntax; it
// neither evaluates exponents nor rounds numbers. Invalid or over-budget
// spellings retain their original conservative scan view.
//
// Commas preserve byte coordinates and the numeric-leaf channel's value
// separation convention (jsonrpc.ExtractNumericLeaves). Unlike whitespace,
// they survive DLP compaction, so masked numbers cannot fabricate a card by
// joining their integer components. This internal scan view is never parsed
// as JSON or forwarded; known values and other detectors use the original.
func IntegralView(n json.Number) string {
	s := n.String()
	if _, ok := boundedComponents(s); !ok {
		return s
	}
	end := strings.IndexAny(s, ".eE")
	if end < 0 {
		return s
	}
	return s[:end] + strings.Repeat(",", len(s)-end)
}

// CardView applies IntegralView only to numeric tokens in one complete JSON
// document. Strings and keys keep their original spelling; JSON-looking string
// values are never parsed recursively. Malformed or over-depth documents retain
// the original view. maxDepth comes from the consuming JSON extractor's contract.
func CardView(text string, maxDepth int) string {
	if !strings.ContainsAny(text, ".eE") || !json.Valid([]byte(text)) {
		return text
	}
	dec := json.NewDecoder(strings.NewReader(text))
	dec.UseNumber()
	var view []byte
	depth := 0
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return text
		}
		switch v := tok.(type) {
		case json.Delim:
			if v == '{' || v == '[' {
				depth++
				if depth > maxDepth {
					return text
				}
			} else {
				depth--
			}
		case json.Number:
			if _, ok := boundedComponents(v.String()); !ok {
				return text
			}
			projected := IntegralView(v)
			if projected != v.String() {
				if view == nil {
					view = []byte(text)
				}
				end := int(dec.InputOffset())
				copy(view[end-len(projected):end], projected)
			}
		}
	}
	if view == nil {
		return text
	}
	return string(view)
}

// StructuredCardView applies the numeric policy only to complete JSON objects
// and arrays. Text transports retain ordinary card scanning for scalar payloads.
func StructuredCardView(text string, maxDepth int) string {
	trimmed := strings.TrimSpace(text)
	if len(trimmed) == 0 || (trimmed[0] != '{' && trimmed[0] != '[') {
		return text
	}
	return CardView(text, maxDepth)
}
