// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"regexp"
	"regexp/syntax"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"unicode"
	"unicode/utf8"

	"github.com/luckyPipewrench/pipelock/internal/fileinspect"
	"github.com/luckyPipewrench/pipelock/internal/normalize"
)

// segmentPlan holds what segmentScreen needs to know about one scanner's
// patterns. newSegmentPlan returns nil when the patterns break an assumption
// below; the screen then proves nothing and every segment takes the slow path.
type segmentPlan struct {
	c *inertSegments

	hasSecrets bool
	knownMin   int

	// literals finds every text that a pattern with a required literal must
	// spell, in decoded views (the prefilter's) and in reassembly lanes (the
	// cues). '+' and ' ' share a column, because form decoding turns one into
	// the other. triples screens for the first three characters of any.
	literals literalAutomaton[int]
	triples  [segmentTripleWords]uint64

	// run is how many bytes of a run every match has somewhere: segmentRun, or one
	// fewer when a pattern matches as little as that.
	run int
	// pairBytes is the most bytes that segmentPairQuiet takes. A run of that many
	// starts in its first word, whatever its bit offset.
	pairBytes int

	// solo is the shortest printable run that can match without a literal.
	solo int
	// needs holds what every match has, for each pattern without a literal.
	// Cards, and what cleanWIF and cleanIBAN cover, are not among them.
	needs []segmentNeeds

	laneSymbols int // fewest symbols a reassembly lane can match from
	laneBytes   int // fewest bytes a reassembly lane can match

	// A lane with cardRun card characters in a row is searched for cards as a
	// whole, across characters that are not printable.
	cardRun  int
	cardByte [256]bool
}

// segmentRunByte marks the characters of a run: printable ones and the control
// characters that \s matches. A view has none of the latter left when patterns
// are matched on it, but in a lane, which is matched as it is, they can stand
// between a label and its value.
var segmentRunByte = func() (in [256]bool) {
	for b := range in {
		in[b] = b >= 0x20 && b <= 0x7e || b == '\t' || b == '\n' || b == '\f' || b == '\r'
	}
	return in
}()

const (
	// segmentRun is the length of the run that every match should have somewhere,
	// and that holds the pattern's literal if it has one. newSegmentPlan checks
	// both, and settles for one less if it must.
	segmentRun         = 5
	segmentTripleBits  = 15
	segmentTripleWords = 1 << segmentTripleBits / 64
	// segmentShapeLimit bounds the syntax analysis of one pattern.
	segmentShapeLimit = 512
)

// segmentSet is a set of characters worth counting before running automata.
type segmentSet uint8

const (
	segmentDigits segmentSet = iota
	segmentDashes            // '-' and '_'
	segmentDots
	segmentSets
	segmentHexDigits // counted in a row
)

type segmentNeeds struct {
	loose  *receiptPatternProof // the pattern without its boundaries
	length int
	count  [segmentSets]int
	hexRun int
}

func (set segmentSet) has(r rune) bool {
	switch set {
	case segmentDigits:
		return r >= '0' && r <= '9'
	case segmentHexDigits:
		return r < utf8.RuneSelf && isHexDigitByte(byte(r&0x7f))
	case segmentDashes:
		return r == '-' || r == '_'
	case segmentDots:
		return r == '.'
	default:
		return false
	}
}

// segmentLiteralValues folds case and reads '+' as a space.
var segmentLiteralValues = func() (values [256]int16) {
	for i := range values {
		values[i] = -1
		if b := byte(i & 0xff); b < utf8.RuneSelf {
			if b == '+' {
				b = ' '
			}
			if b >= 'A' && b <= 'Z' {
				b += 'a' - 'A'
			}
			values[i] = int16(b)
		}
	}
	return values
}()

// segmentRuneTexts are the runs of segmentRun-1 characters that a single rune can
// normalize to (TestSegmentRuneBounds). The screen does not look for a rune alone.
var segmentRuneTexts = strings.Fields("viii kcal a.m. p.m. (10) (11) (12) (13) (14) (15) (16) (17) (18) (19) (20)")

func newSegmentPlan(c *inertSegments) *segmentPlan {
	plan, reassembly := c.plan, c.s.reassemblyPlan
	if reassembly == nil || reassembly.assembled == nil || reassembly.assembled.quiet == nil {
		return nil
	}
	lanes := reassembly.assembled
	p := &segmentPlan{
		c: c, hasSecrets: c.hasSecrets, knownMin: c.knownMin,
		literals:    newLiteralAutomaton[int](utf8.RuneSelf),
		run:         min(plan.minViewRun, segmentRun),
		solo:        min(plan.minNormalizedMatchLen, lanes.quiet.run),
		laneSymbols: lanes.nestedMinimum,
		laneBytes:   lanes.nestedMinimum * 6 / 8,
	}
	p.pairBytes = p.run + 7
	if p.run < segmentRun-1 || p.solo < segmentRun || p.laneSymbols <= segmentDeadSymbols ||
		c.hasSecrets && (c.knownMin <= segmentDeadSymbols || plan.secretPlan == nil) {
		return nil
	}
	p.cardRun = segmentMaxBytes + 1
	for _, shape := range lanes.shapes {
		if reassembly.patterns[shape.id].genericCard {
			p.cardRun = min(p.cardRun, shape.minimum)
			for b, member := range shape.members {
				p.cardByte[b] = p.cardByte[b] || member
			}
		}
	}
	short := map[string]bool{}
	add := func(literal string) bool {
		for i := range len(literal) {
			if !segmentRunByte[literal[i]] {
				literal = literal[:i] // the start of it is still necessary
				break
			}
		}
		if len(literal) < 3 {
			return false
		}
		if len(literal) < segmentRun {
			short[strings.ToLower(literal)] = true
		}
		p.literals.add(literal, &segmentLiteralValues, 1)
		var triple uint32
		for i := range 3 {
			triple = triple<<8 | uint32(segmentLiteralValues[literal[i]]&0x7f)
		}
		slot := segmentTriple(triple)
		p.triples[slot/64] |= 1 << (slot % 64)
		return true
	}
	var patterns []*compiledPattern
	for _, group := range []struct {
		patterns []*compiledPattern
		prefixes []dlpPrefix
		always   []int
	}{
		{c.s.core.dlpPatterns, c.s.dlpDelta.core.prefixes, c.s.dlpDelta.core.alwaysRun},
		{c.s.dlpPatterns, c.s.dlpDelta.configured.prefixes, c.s.dlpDelta.configured.alwaysRun},
	} {
		patterns = append(patterns, group.patterns...)
		for _, prefix := range group.prefixes {
			if prefix.text != "" && !add(prefix.text) {
				return nil
			}
		}
		for _, id := range group.always {
			pattern := group.patterns[id]
			if slices.Contains(plan.wifPatterns, pattern) || pattern.genericCard && pattern.cardPrefixRetry && pattern.validate != nil ||
				plan.checkIBAN && pattern.name == "IBAN" && !slices.ContainsFunc(plan.alwaysDFAs, func(d receiptAlwaysDFA) bool { return d.name == "IBAN" }) {
				continue
			}
			needs, ok := segmentPatternNeeds(pattern)
			if !ok {
				return nil
			}
			p.needs = append(p.needs, needs)
			if p.solo = min(p.solo, needs.length); p.solo < segmentRun {
				return nil
			}
		}
	}
	for _, literal := range append([]string{"data:image/", officialAWSExampleKey, officialAWSExampleSecret}, lanes.cues...) {
		if !add(literal) {
			return nil
		}
	}
	p.literals.build()
	for literal := range short {
		if p.run < segmentRun && slices.ContainsFunc(segmentRuneTexts, func(text string) bool { return strings.Contains(text, literal) }) {
			return nil
		}
	}
	// A literal of segmentRun characters is such a run itself. A shorter one has
	// to sit in a longer run of every match.
	expressions := map[string]bool{}
	for _, pattern := range append(patterns, reassembly.patterns...) {
		expressions[pattern.re.String()] = true
		if pattern.withoutLeftBoundary != nil {
			expressions[pattern.withoutLeftBoundary.String()] = true
		}
	}
	for _, re := range lanes.admitted {
		if re != nil {
			expressions[re.String()] = true
		}
	}
	for expr := range expressions {
		if !segmentSpellsInRun(expr, short, p.run) {
			return nil
		}
	}
	return p
}

// segmentTriple hashes three folded characters to a slot of the triple screen.
func segmentTriple(triple uint32) uint32 {
	return triple * 0x9e3779b1 >> (32 - segmentTripleBits)
}

// segmentPiece describes one run of a match: how many characters it has at least
// and at most, which ones it may have, and its text when that is fixed.
type segmentPiece struct {
	low, high int
	chars     [2]uint64
	text      string
	fixed     bool
}

func (a segmentPiece) join(b segmentPiece) segmentPiece {
	return segmentPiece{
		low: a.low + b.low, high: min(a.high+b.high, segmentUnbounded),
		chars: [2]uint64{a.chars[0] | b.chars[0], a.chars[1] | b.chars[1]},
		text:  a.text + b.text, fixed: a.fixed && b.fixed,
	}
}

// maySpell reports whether the stretch can contain literal.
func (a segmentPiece) maySpell(literal string) bool {
	if a.fixed {
		return strings.Contains(a.text, literal)
	}
	for i := range len(literal) {
		if b := literal[i]; a.chars[b/64&1]&(1<<(b%64)) == 0 {
			return false
		}
	}
	return a.high >= len(literal)
}

func segmentCharacter(r rune) segmentPiece {
	b := asciiLowerByte(byte(r & 0x7f))
	piece := segmentPiece{low: 1, high: 1, text: string(rune(b)), fixed: true}
	piece.chars[b/64] = 1 << (b % 64)
	return piece
}

// segmentShape lists the stretches the matches of an expression can have. whole
// holds the matches that are one stretch throughout. Any other match has a first
// and a last stretch, possibly empty, and may have inner ones.
type segmentShape struct {
	whole, first, last, inner []segmentPiece
}

func (a segmentShape) join(b segmentShape) segmentShape {
	return segmentShape{
		whole: segmentCross(a.whole, b.whole),
		first: segmentPieces(a.first, segmentCross(a.whole, b.first)),
		last:  segmentPieces(b.last, segmentCross(a.last, b.whole)),
		inner: segmentPieces(a.inner, b.inner, segmentCross(a.last, b.first)),
	}
}

func (a segmentShape) or(b segmentShape) segmentShape {
	return segmentShape{
		whole: segmentPieces(a.whole, b.whole),
		first: segmentPieces(a.first, b.first),
		last:  segmentPieces(a.last, b.last),
		inner: segmentPieces(a.inner, b.inner),
	}
}

func segmentCross(left, right []segmentPiece) []segmentPiece {
	var out []segmentPiece
	for _, l := range left {
		for _, r := range right {
			out = segmentPieces(out, []segmentPiece{l.join(r)})
		}
	}
	return out
}

// segmentPieces joins lists without repeats. Stretches that are long enough stay
// so whatever joins them, and count as one.
func segmentPieces(lists ...[]segmentPiece) (out []segmentPiece) {
	for _, list := range lists {
		for _, piece := range list {
			if piece.low >= segmentRun {
				piece = segmentPiece{low: segmentRun}
			}
			if !slices.Contains(out, piece) {
				out = append(out, piece)
			}
		}
	}
	return out
}

func (a segmentShape) size() int { return len(a.whole) + len(a.first) + len(a.last) + len(a.inner) }

// repeated is the shape of one or more matches of a in a row.
func (a segmentShape) repeated() segmentShape {
	loop := segmentPiece{fixed: len(a.whole) == 0} // any number of whole matches
	for _, piece := range a.whole {
		loop.high = segmentUnbounded
		loop.chars[0] |= piece.chars[0]
		loop.chars[1] |= piece.chars[1]
	}
	loops := []segmentPiece{loop}
	return segmentShape{
		whole: segmentCross(a.whole, loops),
		first: segmentCross(loops, a.first),
		last:  segmentCross(a.last, loops),
		inner: segmentPieces(a.inner, segmentCross(segmentCross(a.last, loops), a.first)),
	}
}

// segmentSpellsInRun proves that wherever a match of expr spells one of the
// short literals, the run around it has at least run bytes. Then a view or lane
// without such a run holds no match, and a literal only needs to be looked for
// inside one.
func segmentSpellsInRun(expr string, short map[string]bool, run int) bool {
	re, err := syntax.Parse(expr, syntax.Perl)
	if err != nil {
		return false
	}
	shape, ok := segmentShapeOf(re.Simplify())
	if !ok {
		return false
	}
	for _, piece := range slices.Concat(shape.whole, shape.first, shape.last, shape.inner) {
		if piece.low >= run {
			continue
		}
		for literal := range short {
			if piece.maySpell(literal) {
				return false
			}
		}
	}
	return true
}

// segmentUnbounded stands for no upper bound on a stretch.
const segmentUnbounded = 1 << 20

func segmentShapeOf(re *syntax.Regexp) (segmentShape, bool) {
	empty := []segmentPiece{{fixed: true}}
	nothing, foreign := segmentShape{whole: empty}, segmentShape{first: empty, last: empty}
	character := func(r rune) segmentShape {
		switch r {
		case 0x017f: // folds to 's'
			r = 's'
		case 0x212a: // folds to 'k'
			r = 'k'
		}
		if r >= utf8.RuneSelf || !segmentRunByte[byte(r&0x7f)] {
			return foreign
		}
		return segmentShape{whole: []segmentPiece{segmentCharacter(r)}}
	}
	switch re.Op {
	case syntax.OpEmptyMatch, syntax.OpBeginLine, syntax.OpEndLine, syntax.OpBeginText, syntax.OpEndText,
		syntax.OpWordBoundary, syntax.OpNoWordBoundary:
		return nothing, true
	case syntax.OpLiteral:
		out := nothing
		for _, r := range re.Rune {
			out = out.join(character(r))
		}
		return out, true
	case syntax.OpCharClass:
		// Required literals are only ever taken from classes this small, so what
		// a larger one spells does not matter beyond the length it adds. Writing
		// out a row of separators, as in [\s:]{1,4}, would take thousands of
		// texts, so a class with whitespace is not spelled out either.
		spaced := func(value string) bool { return strings.ContainsAny(value, " \t\n\f\r") }
		if values, ok := smallCharClassAlternatives(re.Rune); ok && !slices.ContainsFunc(values, spaced) {
			out := segmentShape{}
			for _, value := range values {
				for _, r := range value {
					out = out.or(character(r))
				}
			}
			return out, true
		}
		member := segmentPiece{low: 1, high: 1}
		for i := 0; i < len(re.Rune); i += 2 {
			for r := re.Rune[i]; r <= re.Rune[i+1]; r++ {
				one := character(r)
				if len(one.whole) == 0 {
					return foreign, true
				}
				member.chars[0] |= one.whole[0].chars[0]
				member.chars[1] |= one.whole[0].chars[1]
			}
		}
		return segmentShape{whole: []segmentPiece{member}}, true
	case syntax.OpAnyChar, syntax.OpAnyCharNotNL:
		return foreign, true
	case syntax.OpCapture:
		return segmentShapeOf(re.Sub[0])
	case syntax.OpConcat, syntax.OpAlternate:
		out := segmentShape{}
		if re.Op == syntax.OpConcat {
			out = nothing
		}
		for _, sub := range re.Sub {
			shape, ok := segmentShapeOf(sub)
			if !ok {
				return out, false
			}
			if re.Op == syntax.OpConcat {
				out = out.join(shape)
			} else {
				out = out.or(shape)
			}
			if out.size() > segmentShapeLimit {
				return out, false
			}
		}
		return out, true
	case syntax.OpQuest, syntax.OpStar, syntax.OpPlus:
		shape, ok := segmentShapeOf(re.Sub[0])
		if !ok {
			return shape, false
		}
		if re.Op != syntax.OpQuest {
			shape = shape.repeated()
		}
		if re.Op != syntax.OpPlus {
			shape = shape.or(nothing)
		}
		return shape, shape.size() <= segmentShapeLimit
	default:
		return nothing, false // Simplify leaves no counted repeats
	}
}

// segmentPatternNeeds counts what every match of a pattern has, with either of
// its expressions.
//
// The screen reads a lane as one row of bytes. The views the scan decodes from it
// start at some symbol and may leave out the last bytes, so a match can start or
// end inside a run of the lane where its boundaries do not hold. loose matches
// there too.
//
// The screen looks for a match in one run at a time. A match that may start or
// end with other characters, like the one before a number, is looked for without
// them. It fails for a pattern that may have them in the middle.
func segmentPatternNeeds(p *compiledPattern) (needs segmentNeeds, ok bool) {
	var loose []string
	expressions := []string{p.re.String()}
	if p.withoutLeftBoundary != nil {
		expressions = append(expressions, p.withoutLeftBoundary.String())
	}
	for i, expr := range expressions {
		re, err := syntax.Parse(expr, syntax.Perl)
		if err != nil {
			return needs, false
		}
		if re = segmentRunPart(re); re == nil {
			return needs, false
		}
		if body := laneUnasserted(re).String(); !slices.Contains(loose, body) {
			loose = append(loose, body)
		}
		one := segmentNeeds{length: shapeMinLen(re), hexRun: segmentHexRun(re)}
		for set := range segmentSets {
			one.count[set] = segmentNeed(re, set)
		}
		if i == 0 {
			needs = one
		}
		needs.length = min(needs.length, one.length)
		needs.hexRun = min(needs.hexRun, one.hexRun)
		for set := range segmentSets {
			needs.count[set] = min(needs.count[set], one.count[set])
		}
	}
	re, err := regexp.Compile("(?:" + strings.Join(loose, ")|(?:") + ")")
	if err != nil {
		return needs, false
	}
	needs.loose = &receiptPatternProof{pattern: &compiledPattern{name: p.name, re: re}}
	return needs, true
}

// segmentRunPart returns the part of re that is inside one run in every match: re
// without the elements at its ends that may match other characters. It returns nil
// when there is none.
func segmentRunPart(re *syntax.Regexp) *syntax.Regexp {
	if segmentRunOnly(re) {
		return re
	}
	if re.Op != syntax.OpConcat {
		return nil
	}
	parts := re.Sub
	for len(parts) > 0 && !segmentRunOnly(parts[0]) {
		parts = parts[1:]
	}
	for len(parts) > 0 && !segmentRunOnly(parts[len(parts)-1]) {
		parts = parts[:len(parts)-1]
	}
	part := &syntax.Regexp{Op: syntax.OpConcat, Sub: parts, Flags: re.Flags}
	if len(parts) == 0 || !segmentRunOnly(part) {
		return nil
	}
	return part
}

// segmentRunOnly reports that every character of a match may stand in a run. It
// leaves out U+017F and U+212A, which (?i) adds and foldInert looks for.
func segmentRunOnly(re *syntax.Regexp) bool {
	outside := func(lo, hi rune) bool {
		if lo == hi && (lo == 0x017f || lo == 0x212a) {
			return false
		}
		if hi >= utf8.RuneSelf {
			return true
		}
		for r := lo; r <= hi; r++ {
			if !segmentRunByte[byte(r&0x7f)] {
				return true
			}
		}
		return false
	}
	switch re.Op {
	case syntax.OpAnyChar, syntax.OpAnyCharNotNL:
		return false
	case syntax.OpLiteral:
		if slices.ContainsFunc(re.Rune, func(r rune) bool { return outside(r, r) }) {
			return false
		}
	case syntax.OpCharClass:
		for i := 0; i < len(re.Rune); i += 2 {
			if outside(re.Rune[i], re.Rune[i+1]) {
				return false
			}
		}
	}
	return !slices.ContainsFunc(re.Sub, func(sub *syntax.Regexp) bool { return !segmentRunOnly(sub) })
}

// segmentHexRun is a lower bound on the longest run of hex digits in a match:
// the longest repeat of such a class that the match cannot do without.
func segmentHexRun(re *syntax.Regexp) int {
	switch re.Op {
	case syntax.OpRepeat:
		if segmentNeed(re.Sub[0], segmentHexDigits) == 1 && re.Sub[0].Op == syntax.OpCharClass {
			return re.Min
		}
		if re.Min > 0 {
			return segmentHexRun(re.Sub[0])
		}
		return 0
	case syntax.OpCapture, syntax.OpPlus:
		return segmentHexRun(re.Sub[0])
	case syntax.OpConcat:
		run := 0
		for _, sub := range re.Sub {
			run = max(run, segmentHexRun(sub))
		}
		return run
	case syntax.OpAlternate:
		run := segmentHexRun(re.Sub[0])
		for _, sub := range re.Sub[1:] {
			run = min(run, segmentHexRun(sub))
		}
		return run
	default:
		return 0
	}
}

// segmentNeed is a lower bound on the characters of set in a match of re.
func segmentNeed(re *syntax.Regexp, set segmentSet) int {
	switch re.Op {
	case syntax.OpLiteral:
		count := 0
		for _, r := range re.Rune {
			// A folded character may match one outside the set.
			if set.has(r) && (re.Flags&syntax.FoldCase == 0 || unicode.SimpleFold(r) == r || set.has(unicode.SimpleFold(r))) {
				count++
			}
		}
		return count
	case syntax.OpCharClass:
		for i := 0; i < len(re.Rune); i += 2 {
			if re.Rune[i+1]-re.Rune[i] > 0x7f {
				return 0
			}
			for r := re.Rune[i]; r <= re.Rune[i+1]; r++ {
				if !set.has(r) {
					return 0
				}
			}
		}
		return 1
	case syntax.OpCapture, syntax.OpPlus:
		return segmentNeed(re.Sub[0], set)
	case syntax.OpRepeat:
		return re.Min * segmentNeed(re.Sub[0], set)
	case syntax.OpConcat:
		count := 0
		for _, sub := range re.Sub {
			count += segmentNeed(sub, set)
		}
		return count
	case syntax.OpAlternate:
		count := segmentNeed(re.Sub[0], set)
		for _, sub := range re.Sub[1:] {
			count = min(count, segmentNeed(sub, set))
		}
		return count
	default:
		return 0
	}
}

// Byte classes. The low bits say which escapes a byte can start, the next ones
// which it can continue.
const (
	segPairPercent uint32 = 1 << iota // '%' and a hex digit
	segPairJSON                       // '\\' and 'u'
	segPairEntity                     // '&' and '#' or alphanumeric
	segPairQuoted                     // '=' and a line break or hex digit
	segPairURL                        // ':' and '/'

	segPairFinish = 8 // shift to the continuing bits
	segPairMask   = 0xff
)

const (
	segPrintable uint32 = 1 << (iota + 16) // kept by ForDLP
	segDigit
	segLetter
	segEqual     // '='
	segPlus      // '+'
	segSlash     // '/'
	segDash      // '-' and '_'
	segDot       // '.'
	segMarker    // 'x', a radix prefix to normalizeHex
	segHexLetter // a letter normalizeHex refuses
	segNotStd32  // a codec symbol outside the base32 alphabet
	segNotHex32  // one outside the extended-hex alphabet
	segOther     // not printable ASCII
	segHigh      // not ASCII
	segHex       // a hex digit
	segSeparator // may separate character codes; '+' does when read as a space
)

// Counters packed in one word, so that a table lookup and an addition advance
// all of them. Each has room for segmentMaxBytes.
const (
	segmentTallySymbols = 0 // of any codec, or '='
	segmentTallyDigits  = 12
	segmentTallyLetters = 24
	segmentTallyHex     = 36 // hex digits
	segmentTallyHex32   = 48 // symbols of the extended-hex base32 alphabet
	segmentTallyMask    = 1<<segmentTallyDigits - 1
)

// Token alphabets, as bits of segmentMembers. The first five are the codecs of
// reassemblyCodecs in order.
const (
	segmentHex = iota
	segmentStd64
	segmentURL64
	segmentStd32
	segmentHex32
	segmentStd64Spaced // without '+'
	segmentMixedSpaced // both base64 alphabets without '+'
	segmentUnpadded    // every symbol but '='
)

var segmentClasses, segmentTallies, segmentMembers = func() (classes [256]uint32, tallies [256]uint64, members [256]uint8) {
	for i := range classes {
		b := byte(i & 0xff)
		set := func(on bool, flag uint32) {
			if on {
				classes[i] |= flag
			}
		}
		class := inertByteClass[b]
		symbol := class&inertSymbol != 0
		set(class&inertPrintable != 0, segPrintable)
		set(class&inertDigit != 0, segDigit)
		set(isASCIIAlphaByte(b), segLetter)
		set(b == '=', segEqual)
		set(b == '+', segPlus)
		set(b == '/', segSlash)
		set(b == '-' || b == '_', segDash)
		set(b == '.', segDot)
		set(b == 'x' || b == 'X', segMarker)
		set(class&inertHexLetter != 0, segHexLetter)
		set(symbol && b != '=' && reassemblyCodecs[3].values[b] < 0, segNotStd32)
		set(symbol && b != '=' && reassemblyCodecs[4].values[b] < 0, segNotHex32)
		set(class&inertPrintable == 0, segOther)
		set(b >= utf8.RuneSelf, segHigh)
		set(reassemblyCodecs[0].values[b] >= 0, segHex)
		set(b == '+' || b >= utf8.RuneSelf || asciiCharacterCodeSeparators[b], segSeparator)

		set(b == '%', segPairPercent)
		set(b == '\\', segPairJSON)
		set(b == '&', segPairEntity)
		set(b == '=', segPairQuoted)
		set(b == ':', segPairURL)
		set(isHexDigitByte(b), segPairPercent<<segPairFinish)
		set(b == 'u', segPairJSON<<segPairFinish)
		set(b == '#' || isASCIIAlphanumeric(b), segPairEntity<<segPairFinish)
		set(b == '\r' || b == '\n' || isHexDigitByte(b), segPairQuoted<<segPairFinish)
		set(b == '/', segPairURL<<segPairFinish)

		tally := func(on bool, field int) {
			if on {
				tallies[i] |= 1 << field
			}
		}
		tally(symbol, segmentTallySymbols)
		tally(class&inertDigit != 0, segmentTallyDigits)
		tally(isASCIIAlphaByte(b), segmentTallyLetters)
		tally(reassemblyCodecs[0].values[b] >= 0, segmentTallyHex)
		tally(reassemblyCodecs[4].values[b] >= 0, segmentTallyHex32)

		for codec := range reassemblyCodecs {
			if reassemblyCodecs[codec].values[b] >= 0 {
				members[i] |= 1 << codec
			}
		}
		if members[i]&(1<<segmentStd64) != 0 && b != '+' {
			members[i] |= 1 << segmentStd64Spaced
		}
		if symbol && b != '=' {
			members[i] |= 1 << segmentUnpadded
			if b != '+' {
				members[i] |= 1 << segmentMixedSpaced
			}
		}
	}
	return classes, tallies, members
}()

// segmentValues maps the symbols of each codec. The base64 ones hold both
// alphabets, for tokens that mix them. Other bytes read as zero.
var segmentValues = func() (values [len(reassemblyCodecs)][256]uint8) {
	for table, codecs := range [...][]int{{0}, {1, 2}, {1, 2}, {3}, {4}} {
		for _, codec := range codecs {
			for b, value := range reassemblyCodecs[codec].values {
				if value >= 0 {
					values[table][b] = uint8(value & 0x3f)
				}
			}
		}
	}
	return values
}()

// segmentRunes says what a two-byte rune does to the text around it, from
// inertTwoByteRunes.
const (
	segmentRuneGone  = iota // ForDLP removes it
	segmentRuneText         // gives printable characters
	segmentRuneBreak        // ends the run
	segmentRuneMark         // may change its neighbours, but gives no character
	segmentRuneFull         // may do both
)

var segmentRunes = sync.OnceValue(func() *[0x800]uint8 {
	var table [0x800]uint8
	for r, entry := range inertTwoByteRunes() {
		switch entry.kind {
		case inertRuneBreak:
			table[r] = segmentRuneBreak
		case inertRuneText:
			table[r] = segmentRuneText
		case inertRuneFull:
			table[r] = segmentRuneFull
			if segmentPrintableIn(normalize.ForDLP(string(rune(r)))) == 0 {
				table[r] = segmentRuneMark
			}
		case inertRuneGone:
			table[r] = segmentRuneGone
		}
	}
	return &table
})

// segmentCarriers marks the first two characters of an encoded run that may
// decode to the start of a wrapper with some codec: the screens behind
// decodeCompressionCarrier and decodeCompressionBase32, with every later
// character unknown.
var segmentCarriers = sync.OnceValue(func() *[256][4]uint64 {
	var pairs [256][4]uint64
	mark := func(first, second byte) { pairs[first][second/64] |= 1 << (second % 64) }
	spelled := func(codec int, value int) (out []byte) {
		for b, v := range reassemblyCodecs[codec].values {
			if int(v) == value {
				out = append(out, byte(b&0xff))
			}
		}
		return out
	}
	for pair := range 1 << 16 {
		if !fileinspect.PrefixPossible(byte(pair>>8), byte(pair&0xff)) {
			continue
		}
		for codec := range reassemblyCodecs {
			width := reassemblyCodecs[codec].width
			for _, first := range spelled(codec, pair>>(16-width)) {
				for _, second := range spelled(codec, pair>>(16-2*width)&(1<<width-1)) {
					mark(first, second)
				}
			}
		}
	}
	return &pairs
})

// segmentWideMemo remembers the answers of segmentWide as they are first asked,
// like normalize.DLPInert, which answers for most runes: four bits for each,
// zero when unknown.
var segmentWideMemo [0x10000 / 16]atomic.Uint64

// segmentWide describes a rune of three bytes or more. It returns 1 for one that
// ends a printable run wherever it appears, because ForDLP gives characters
// outside ASCII for it, and neither the rune nor any of them is a mark that
// could change a neighbour. Otherwise it returns 2 and the number of printable
// characters the rune gives.
func segmentWide(r rune) uint64 {
	if normalize.DLPInert(r) {
		return 1
	}
	if r > 0xffff {
		return 2 + segmentRuneRoom
	}
	word, shift := &segmentWideMemo[r/16], 4*(r%16)
	if known := word.Load() >> shift & 0xf; known != 0 {
		return known
	}
	out := normalize.ForDLP(string(r))
	kind := uint64(1)
	if out == "" || unicode.Is(unicode.M, r) || strings.ContainsFunc(out, func(r rune) bool {
		return r < utf8.RuneSelf || unicode.Is(unicode.M, r)
	}) {
		kind = 2 + uint64(min(segmentPrintableIn(out), segmentRuneRoom)&0xf)
	}
	word.Or(kind << shift)
	return kind
}

func segmentWideBreaks(r rune) bool { return segmentWide(r) == 1 }

// segmentWideGives bounds what a rune that does not end a run adds to it.
func segmentWideGives(r rune) int { return int(segmentWide(r)&0xf) - 2 }

func segmentPrintableIn(text string) int {
	count := 0
	for i := range len(text) {
		if text[i] >= 0x20 && text[i] <= 0x7e {
			count++
		}
	}
	return count
}
