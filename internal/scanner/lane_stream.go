// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"html"
	"math/bits"
	"regexp"
	"regexp/syntax"
	"slices"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"github.com/luckyPipewrench/pipelock/internal/carddlp"
	"github.com/luckyPipewrench/pipelock/internal/jsonnumber"
	"github.com/luckyPipewrench/pipelock/internal/normalize"
)

// laneStream proves for a text of any size what laneScreen proves for a short
// one: that terminal reassembly finds nothing in it.
//
// # What has to be shown
//
// cleanTerminal reads the text's codec symbols as bytes, for five codecs and
// from every symbol phase. It inspects such a lane only after admission, and a
// text without an admitted lane has no finding and is charged only for its outer
// hex bytes. So it is enough to show that nothing is admitted. A lane is admitted
//
//   - by a cue: the bytes from some position on match a pattern's verifier
//     (assembledScan.literal), or
//   - by a shape: enough member bytes in a row, with a match of the shape's own
//     grammar near them (assembledShape.run), or
//   - by a dotted or an SK cue, which needs a long run as well
//     (assembledShortEligible).
//
// Every step below may say "maybe" too often and never "no" wrongly. A maybe
// that survives all steps ends the proof, and the caller runs the exact terminal.
//
// # Bits instead of symbols
//
// Each codec's symbols are packed into one string of bits, in text order. All
// other bytes, padding and malformed UTF-8 included, are skipped exactly as the
// codec's own value table skips them. A lane is that string read as bytes from
// one bit offset, so all lanes of a codec are the bytes at every bit position
// its symbol width reaches. The packed string is the same however the text was
// cut into blocks. A bounded part of it is kept on both sides of the position
// being screened, so nothing is decided from a cut-off cue or run.
//
// # Cues
//
// The bits are sampled every laneStep bits. A cue that starts at bit s holds the
// sample that starts in [s, s+laneStep), because there is exactly one, and that
// sample lies within the cue's first four bytes. starts holds every value such a
// sample can have, for every start a verifier accepts. A sample outside starts
// therefore rules out every cue it could belong to. The others are read back
// byte by byte with an automaton compiled from the verifiers themselves.
//
// # Runs
//
// A run of m bytes covers 8m bits. Screened groups start every 48 bits, so a run
// covers a whole group when 8m is at least 47 bits more than the group.
// runs tells which lanes a 12-bit piece fits, and a group that fits no lane
// lies in no run. The group's length follows from the shortest run that is
// looked for. Each surviving group is read back byte by byte. The grammar's own
// matches consist of the shape's bytes only and contain a run, so a match
// anywhere lies around some surviving group, and it is looked for there, without
// the assertions that depend on bytes further out.
//
// # The outer hex layer
//
// The text's hex digits are also read as bytes at both phases, and each of these
// two texts goes through the five codecs again. The packed hex string is already
// the first of them, and four bits further on it is the second. If undoing HTML
// or JSON escapes changes one of them, the changed text is screened as well, both
// through the codecs and as it is, since patterns match it directly.
type laneStream struct {
	starts [3][1 << (laneSample - 6)]uint64 // by symbol width, see laneCodec
	pairs  [1 << 10]uint64                  // the first two bytes of a cue
	cues   laneCues
	runs   [2][1 << lanePiece]uint16 // lanes a piece fits, for pieces that start 0 or 4 bits into a byte
	// skip2 and skip3 are the lanes of kinds whose group ends before the third
	// or fourth piece. dense are the lanes of kinds whose groups are two pieces
	// long and start every 24 bits.
	skip2, skip3, dense uint16
	kinds               [laneKinds]laneKind
	shapeCount          int
	reach               int  // bytes a check may read on either side
	nested              bool // the plan has an outer hex layer
	escapes             bool // patterns matched directly on unescaped text all have a cue or a run
	work                sync.Pool
}

const (
	laneSample = 18 // bits in a sample
	laneStep   = 12 // bits between samples
	lanePiece  = 12 // bits in a piece of a run
	laneGroup  = 6  // bytes between groups
	// laneKinds separates the shapes of few member bytes from those of many, so
	// that one wide class does not blunt the filter for the others.
	laneKinds = 2
	// laneFewMembers is above the number and separator classes and below the
	// alphanumeric ones.
	laneFewMembers = 40

	laneBlockBytes = 4080 // text read at a time; symbol counts fit 12 bits
	laneHeldBytes  = 8192 // packed bytes kept per codec
	laneMaxReach   = 640
	laneMaxRun     = 256 // a longer minimum is checked up to here
	laneRunAhead   = 128 // bytes a run is read beyond what one match needs
	laneCueReach   = 64  // bytes a verifier is followed for
	laneCueStates  = 1024
	laneMaxStarts  = 1 << 16
)

// laneCodec describes how reassemblyCodecs[i] uses the shared tables. Its lanes
// start every offset bits, the largest step that divides both a symbol and a
// byte, so lanes has a bit for each multiple of it below eight, in both kinds.
var laneCodec = [len(reassemblyCodecs)]struct {
	width, starts, offset int
	lanes                 uint16
}{
	{4, 0, 4, 0x1111}, {6, 1, 2, 0x5555}, {6, 1, 2, 0x5555}, {5, 2, 1, 0xffff}, {5, 2, 1, 0xffff},
}

// laneKind is the shapes that share a filter. Its runs hold those of each.
type laneKind struct {
	shapes   []laneShape
	first    int // number of the first shape among all kinds
	members  [256]bool
	shortest int
}

// laneShape is one run that can admit a lane.
type laneShape struct {
	members [256]bool // bytes of the run
	minimum int       // bytes in the shortest run
	// all are the bytes of a whole match, and clip is the length of the longest.
	all       [256]bool
	clip      int
	minDigits int
	digitRun  int
	// loose finds a match wherever the grammar has one. Without it the run alone
	// admits. valid, when set, accepts the text of every match that counts.
	loose *regexp.Regexp
	valid func(string) bool
	card  bool // a card number, which carddlp finds instead of loose
}

// laneCardBytes are the bytes a card candidate can consist of: digits and what
// carddlp lets stand between them.
const laneCardBytes = "0123456789 -./_,\t\r\n"

// newLaneStream returns nil when the plan holds something the argument above
// does not cover. patterns selects the rules to screen for.
func newLaneStream(p *reassemblyPlan, patterns textDLPPatternSet) *laneStream {
	a := p.assembled
	l := &laneStream{nested: a.nestedHex, escapes: true, reach: laneCueReach}
	covered := make([]bool, len(p.patterns))
	selected := func(id int) bool { return patterns.includes(p.patterns[id].genericCard) }
	kinds, ok := l.addCues(p, selected, covered)
	if !ok {
		return nil
	}
	var shapes []laneShape
	for _, s := range a.shapes {
		if !selected(s.id) {
			continue
		}
		shape, ok := newLaneShape(s)
		if !ok {
			return nil
		}
		covered[s.id] = true
		shapes = append(shapes, shape)
	}
	if kinds[1] {
		// assembledShortEligible: 23 word runes, a dot, six more and a dot.
		shapes = append(shapes, newLaneRun(`[0-9A-Za-z\x{17f}\x{212a}]`, 23,
			`[0-9A-Za-z\x{17f}\x{212a}]{23}\.[-_0-9A-Za-z\x{17f}\x{212a}]{6}\.`))
	}
	if kinds[2] {
		// assembledShortEligible: S and K in either case, then 32 hex digits.
		shapes = append(shapes, newLaneRun(`[0-9A-Fa-f]`, 32, `(?i:sk)[0-9A-Fa-f]{32}`))
	}
	if !l.addRuns(shapes) {
		return nil
	}
	for id, pattern := range p.patterns {
		if selected(id) && a.active[id] && a.decoderAllowed[id] && (!covered[id] || pattern.cardURL || pattern.cardReceipt || slices.Contains(a.unscreened, id)) {
			l.escapes = false
		}
	}
	l.work.New = func() any { return newLaneWork(l) }
	return l
}

func newLaneShape(s *assembledShape) (laneShape, bool) {
	shape := laneShape{members: s.members, minimum: min(s.minimum, laneMaxRun)}
	if s.local == nil {
		return shape, true
	}
	if s.validate != nil && s.validate.cardPrefixRetry {
		// matchGrammar needs a candidate in the window it is given, and
		// VisitWindow finds a candidate in every text around that window too.
		// A candidate has MinDigits digits and is itself a run of these bytes.
		shape.members = [256]bool{}
		for _, b := range []byte(laneCardBytes) {
			shape.members[b] = true
		}
		shape.all, shape.minimum = shape.members, carddlp.MinDigits
		shape.minDigits, shape.clip = carddlp.MinDigits, 2*(s.window+utf8.UTFMax)
		shape.card, shape.valid = true, s.validate.validate
		return shape, shape.clip+laneRunAhead <= laneMaxReach
	}
	if s.window+laneRunAhead > laneMaxReach {
		return shape, true
	}
	tree, err := syntax.Parse(s.local.String(), syntax.Perl)
	if err != nil {
		return shape, false
	}
	if s.glued != nil {
		// The glued grammar is the same one without its left boundary.
		if s.glued.withoutLeftBoundary == nil {
			return shape, false
		}
		body, err := syntax.Parse(s.glued.withoutLeftBoundary.String(), syntax.Perl)
		if err != nil || laneUnasserted(body).String() != laneUnasserted(tree).String() {
			return shape, false
		}
	}
	shape.all = shapeMembersFromTree(tree)
	shape.clip = s.window
	shape.minDigits, shape.digitRun = int(s.minDigits), s.minDigitRun
	shape.loose = mustCompileScannerRegexp(laneUnasserted(tree).String())
	if s.validate != nil {
		shape.valid = s.validate.validate
	}
	return shape, true
}

// newLaneRun builds a run of count runes of class that a match of expr contains.
func newLaneRun(class string, count int, expr string) laneShape {
	parse := func(expr string) *syntax.Regexp {
		tree, err := syntax.Parse(expr, syntax.Perl)
		if err != nil {
			panic(err) // constant expressions
		}
		return tree
	}
	tree := parse(expr)
	return laneShape{
		members: shapeMembersFromTree(parse(class)), minimum: count,
		all: shapeMembersFromTree(tree), clip: reassemblyMaxBytes(tree),
		loose: mustCompileScannerRegexp(expr),
	}
}

// laneUnasserted returns tree without its empty-width assertions. It matches
// wherever tree does.
func laneUnasserted(tree *syntax.Regexp) *syntax.Regexp {
	switch tree.Op {
	case syntax.OpBeginLine, syntax.OpEndLine, syntax.OpBeginText, syntax.OpEndText, syntax.OpWordBoundary, syntax.OpNoWordBoundary:
		return &syntax.Regexp{Op: syntax.OpEmptyMatch}
	}
	out := *tree
	out.Sub = nil
	for _, sub := range tree.Sub {
		if sub = laneUnasserted(sub); tree.Op != syntax.OpConcat || sub.Op != syntax.OpEmptyMatch {
			out.Sub = append(out.Sub, sub)
		}
	}
	if tree.Op == syntax.OpConcat && len(out.Sub) == 0 {
		return &syntax.Regexp{Op: syntax.OpEmptyMatch}
	}
	return &out
}

// addRuns fills the piece tables. It fails for a run too short to be sampled.
func (l *laneStream) addRuns(shapes []laneShape) bool {
	const fullPieces = 8 * laneGroup / lanePiece
	for _, shape := range shapes {
		members := 0
		for _, member := range shape.members {
			if member {
				members++
			}
		}
		kind := 0
		if members > laneFewMembers {
			kind = 1
		}
		l.kinds[kind].shapes = append(l.kinds[kind].shapes, shape)
		l.reach = max(l.reach, shape.minimum, shape.clip+laneRunAhead)
	}
	for kind := range l.kinds {
		k := &l.kinds[kind]
		k.first, k.shortest = l.shapeCount, laneMaxRun
		l.shapeCount += len(k.shapes)
		if len(k.shapes) == 0 {
			continue
		}
		for i := range k.shapes {
			k.shortest = min(k.shortest, k.shapes[i].minimum)
			for b, member := range k.shapes[i].members {
				k.members[b] = k.members[b] || member
			}
		}
		lanes := uint16(0xff) << uint(8*kind)
		// A run can begin one bit after a group does.
		switch pieces := (8*k.shortest - (8*laneGroup - 1)) / lanePiece; {
		case pieces >= fullPieces:
		case pieces == 3:
			l.skip3 |= lanes
		case pieces == 2:
			l.skip2 |= lanes
			l.skip3 |= lanes
		case 8*k.shortest >= 2*lanePiece+4*laneGroup-1:
			l.dense |= lanes
			l.skip2 |= lanes
			l.skip3 |= lanes
		default:
			return false
		}
		var segments [8][9][4]uint64
		fillShapeSegments(&segments, &k.members)
		for at := range l.runs {
			for piece := range l.runs[at] {
				for lane := range 8 {
					if shapeSegmentsCompatible(&segments, (4*at-lane+8)%8, lanePiece, piece) {
						l.runs[at][piece] |= 1 << uint(8*kind+lane)
					}
				}
			}
		}
	}
	return true
}

// laneCues recognizes the start of every text a cue's verifier accepts. States
// come from the verifiers' own programs, read as UTF-8. Assertions count as
// true. The table holds the states nearest the start, and step computes the
// rest.
type laneCues struct {
	progs   []*syntax.Prog
	first   laneCueState
	classes [256]uint8 // bytes that no state tells apart
	next    []uint16   // width entries for each state, by class
	width   int
}

const (
	laneCueDead  uint16 = iota // no verifier accepts
	laneCueHit                 // a verifier accepted
	laneCueFar                 // outside the table
	laneCueStart               // the first state with a row
)

// laneCueState is a set of program positions, each a program's index above its
// instruction's. partial tells how much of a rune outside ASCII was read.
type laneCueState struct {
	at      []uint32
	partial uint8
}

const (
	laneWhole     uint8 = iota
	laneLongS           // 0xc5 of U+017F
	laneKelvin          // 0xe2 of U+212A
	laneKelvinTwo       // 0xe2 0x84 of U+212A
)

// addCues compiles the verifiers of all cues that admit on their own. It
// reports which kinds of cue the plan has.
func (l *laneStream) addCues(p *reassemblyPlan, selected func(int) bool, covered []bool) (kinds [3]bool, ok bool) {
	a := p.assembled
	alone, short := make([]bool, len(p.patterns)), make([]bool, len(p.patterns))
	for _, hits := range a.raw[0].out {
		for _, hit := range hits {
			if !selected(hit.pattern) {
				continue
			}
			if hit.kind >= len(kinds) || a.verify[hit.pattern] == nil {
				return kinds, false
			}
			kinds[hit.kind] = true
			covered[hit.pattern] = true
			alone[hit.pattern] = alone[hit.pattern] || hit.kind == 0
			short[hit.pattern] = short[hit.pattern] || hit.kind != 0
		}
	}
	for id := range p.patterns {
		if !alone[id] {
			continue
		}
		expr := a.verify[id].String()
		if short[id] {
			// The verifier also accepts the cue that needs a run, so take the
			// literals that need none.
			expr = strings.Join(laneLiterals(&a.raw[0], id), "|")
		}
		tree, err := syntax.Parse(expr, syntax.Perl)
		if err != nil {
			return kinds, false
		}
		prog, err := syntax.Compile(tree.Simplify())
		if err != nil || len(prog.Inst) > 1<<16 || len(l.cues.progs) == 1<<15 {
			return kinds, false
		}
		l.cues.progs = append(l.cues.progs, prog)
	}
	if len(l.cues.progs) == 0 {
		return kinds, true
	}
	l.cues.build()
	return kinds, l.addStarts()
}

// laneLiterals returns, as expressions, what the hex automaton looks for on
// behalf of pattern id without asking for a run. Two hex symbols are one byte,
// so the way to a state spells the literal.
func laneLiterals(a *literalAutomaton[reassemblyNeedle], id int) []string {
	var out []string
	spelled := make([]string, len(a.out))
	seen := make([]bool, len(a.out))
	seen[0] = true
	// The first way found to a state is the shortest, which is its own text.
	for queue := []uint32{0}; len(queue) > 0; queue = queue[1:] {
		from := queue[0]
		for _, hit := range a.out[from] {
			if hit.pattern == id && hit.kind == 0 && hit.length == len(spelled[from]) {
				literal, _ := hex.DecodeString(spelled[from]) // whole bytes by construction
				out = append(out, regexp.QuoteMeta(string(literal)))
			}
		}
		for symbol := range a.width {
			to := a.next[int(from)*a.width+symbol] & literalAutomatonStateMask
			if !seen[to] {
				seen[to], spelled[to] = true, spelled[from]+reassemblyCodecs[0].alphabet[symbol:symbol+1]
				queue = append(queue, to)
			}
		}
	}
	return out
}

// follow adds the positions reachable from pc without reading a byte. It
// reports a match.
func (c *laneCues) follow(at []uint32, prog int, pc uint32) ([]uint32, bool) {
	inst := &c.progs[prog].Inst[pc]
	switch inst.Op {
	case syntax.InstMatch:
		return at, true
	case syntax.InstFail:
		return at, false
	case syntax.InstAlt, syntax.InstAltMatch:
		at, matched := c.follow(at, prog, inst.Out)
		if matched {
			return at, true
		}
		return c.follow(at, prog, inst.Arg)
	case syntax.InstCapture, syntax.InstNop, syntax.InstEmptyWidth:
		return c.follow(at, prog, inst.Out)
	}
	if id := uint32(prog&0x7fff)<<16 | pc; !slices.Contains(at, id) {
		at = append(at, id)
	}
	return at, false
}

// read returns the positions after r. It reports a match.
func (c *laneCues) read(from []uint32, r rune) ([]uint32, bool) {
	var at []uint32
	for _, id := range from {
		if inst := &c.progs[id>>16].Inst[id&0xffff]; inst.MatchRune(r) {
			var matched bool
			if at, matched = c.follow(at, int(id>>16), inst.Out); matched {
				return nil, true
			}
		}
	}
	slices.Sort(at)
	return at, false
}

// step reads one byte. dead means that no verifier can accept any more.
func (c *laneCues) step(from laneCueState, b byte) (to laneCueState, dead, hit bool) {
	full := func(r rune) (laneCueState, bool, bool) {
		at, matched := c.read(from.at, r)
		return laneCueState{at: at}, !matched && len(at) == 0, matched
	}
	part := func(partial uint8, r rune) (laneCueState, bool, bool) {
		if at, matched := c.read(from.at, r); !matched && len(at) == 0 {
			return laneCueState{}, true, false
		}
		return laneCueState{at: from.at, partial: partial}, false, false
	}
	switch from.partial {
	case laneLongS:
		if b == 0xbf {
			return full('\u017f')
		}
		return laneCueState{}, true, false
	case laneKelvin:
		if b == 0x84 {
			return part(laneKelvinTwo, '\u212a')
		}
		return laneCueState{}, true, false
	case laneKelvinTwo:
		if b == 0xaa {
			return full('\u212a')
		}
		return laneCueState{}, true, false
	}
	switch {
	case b < utf8.RuneSelf:
		return full(rune(b))
	case c.other(from.at):
		// A class with more runes outside ASCII also takes a malformed byte.
		return laneCueState{}, false, true
	case b == 0xc5:
		return part(laneLongS, '\u017f')
	case b == 0xe2:
		return part(laneKelvin, '\u212a')
	}
	return laneCueState{}, true, false
}

// other reports a position that reads a rune outside ASCII other than the two
// that letters fold to.
func (c *laneCues) other(at []uint32) bool {
	folds := func(r rune) bool { return r < utf8.RuneSelf || r == '\u017f' || r == '\u212a' }
	for _, id := range at {
		inst := &c.progs[id>>16].Inst[id&0xffff]
		if inst.Op == syntax.InstRuneAny || inst.Op == syntax.InstRuneAnyNotNL {
			return true
		}
		if len(inst.Rune) == 1 {
			r := inst.Rune[0]
			if !folds(r) {
				return true
			}
			for f := unicode.SimpleFold(r); inst.Arg&uint32(syntax.FoldCase) != 0 && f != r; f = unicode.SimpleFold(f) {
				if !folds(f) {
					return true
				}
			}
			continue
		}
		for i := 0; i+1 < len(inst.Rune); i += 2 {
			if lo, hi := max(inst.Rune[i], utf8.RuneSelf), inst.Rune[i+1]; lo < hi || lo == hi && !folds(lo) {
				return true
			}
		}
	}
	return false
}

// build fills the table, breadth first from the start.
func (c *laneCues) build() {
	for prog := range c.progs {
		var matched bool
		if c.first.at, matched = c.follow(c.first.at, prog, uint32(c.progs[prog].Start&0xffff)); matched {
			c.first.at = nil // an empty verifier; the table below then always hits
			break
		}
	}
	slices.Sort(c.first.at)
	key := func(s laneCueState) string {
		out := []byte{s.partial}
		for _, id := range s.at {
			out = binary.LittleEndian.AppendUint32(out, id)
		}
		return string(out)
	}
	states := []laneCueState{c.first}
	ids := map[string]uint16{key(c.first): laneCueStart}
	var rows [][256]uint16
	for i := 0; i < len(states); i++ {
		var row [256]uint16
		for b := range row {
			to, dead, hit := c.step(states[i], byte(b&0xff))
			switch {
			case hit || len(c.first.at) == 0:
				row[b] = laneCueHit
			case dead:
			default:
				name := key(to)
				id, known := ids[name]
				if !known {
					id = laneCueFar
					if len(states) < laneCueStates {
						id = laneCueStart + uint16(len(states)&0xffff)
						states = append(states, to)
						ids[name] = id
					}
				}
				row[b] = id
			}
		}
		rows = append(rows, row)
	}
	// Bytes no state tells apart share a column.
	columns := map[string]uint8{}
	var first []int
	for b := range 256 {
		column := make([]byte, 0, 2*len(rows))
		for i := range rows {
			column = binary.LittleEndian.AppendUint16(column, rows[i][b])
		}
		id, known := columns[string(column)]
		if !known {
			id = uint8(len(first) & 0xff)
			columns[string(column)] = id
			first = append(first, b)
		}
		c.classes[b] = id
	}
	c.width = len(first)
	c.next = make([]uint16, (int(laneCueStart)+len(rows))*c.width)
	for i := range rows {
		for class, b := range first {
			c.next[(int(laneCueStart)+i)*c.width+class] = rows[i][b]
		}
	}
}

// addStarts lists the samples and the byte pairs a cue can begin with. After an
// accepted text any byte may follow. It fails when cues begin in too many ways
// for a sample to tell, as with a pattern whose first letter is outside ASCII.
func (l *laneStream) addStarts() bool {
	c := &l.cues
	const known = laneStep - 1 + laneSample
	visits := 0
	var visit func(state uint16, bytes int, prefix uint32)
	visit = func(state uint16, bytes int, prefix uint32) {
		if visits++; visits > laneMaxStarts {
			return
		}
		if bytes == 2 {
			l.pairs[prefix>>6] |= 1 << (prefix & 63)
		}
		// Whole bytes, then the first bits of one more.
		width := min(8, known-8*bytes)
		if width <= 0 {
			for _, codec := range laneCodec {
				for skipped := 0; skipped < laneStep; skipped += codec.offset {
					sample := prefix >> uint(known-laneSample-skipped) & (1<<laneSample - 1)
					l.starts[codec.starts][sample>>6] |= 1 << (sample & 63)
				}
			}
			return
		}
		var seen [256]map[uint16]bool
		for b := range 256 {
			to := laneCueHit
			if state >= laneCueStart {
				to = c.next[int(state)*c.width+int(c.classes[b])]
			}
			if to == laneCueDead {
				continue
			}
			if to == laneCueFar {
				to = laneCueHit
			}
			value := b >> uint(8-width)
			if seen[value][to] {
				continue
			}
			if seen[value] == nil {
				seen[value] = map[uint16]bool{}
			}
			seen[value][to] = true
			visit(to, bytes+1, prefix<<uint(width)|uint32(value&0xff))
		}
	}
	visit(laneCueStart, 0, 0)
	return visits <= laneMaxStarts
}

// lanePacked is one codec's string of bits, first bit in the top bit of the
// first byte, with the parts already screened dropped.
type lanePacked struct {
	buf     [laneHeldBytes]byte
	size    int   // bytes held
	next    int   // the first byte no group was screened from
	base    int   // bytes dropped
	end     int   // bits held
	last    bool  // the text ended at end
	settled []int // by shape and lane, the bit up to which its runs were read
	read    bool  // settled is in use
}

func (p *lanePacked) reset() {
	p.size, p.next, p.base, p.end, p.last = 0, 0, 0, 0, false
	if p.read {
		clear(p.settled)
		p.read = false
	}
}

// copyFrom makes p, which is reset, equal to q.
func (p *lanePacked) copyFrom(q *lanePacked) {
	copy(p.buf[:], q.buf[:q.size])
	p.size, p.next, p.base, p.end, p.last = q.size, q.next, q.base, q.end, q.last
	if q.read {
		copy(p.settled, q.settled)
		p.read = true
	}
}

// word returns at least 57 bits from bit on.
func (p *lanePacked) word(bit int) uint64 {
	return binary.BigEndian.Uint64(p.buf[bit>>3:]) << uint(bit&7)
}

func (p *lanePacked) byteAt(bit int) byte { return byte(p.word(bit) >> 56) }

// room drops screened bytes until count more fit. reach bytes stay in front of
// the next group.
func (p *lanePacked) room(count, reach int) {
	if p.size+count+32 <= len(p.buf) {
		return
	}
	drop := max(0, p.next-reach)
	copy(p.buf[:], p.buf[drop:p.size])
	p.size -= drop
	p.next -= drop
	p.base += drop
}

// pack appends whole groups of eight symbols and returns how many it took.
func (p *lanePacked) pack(symbols []byte, width int) int {
	w := uint(width)
	low := uint64(1)<<w - 1
	pair := uint64(1)<<(2*w) - 1
	odd := low * 0x0001000100010001
	even := odd << 8
	two := pair * 0x0000000100000001
	at, i := p.size, 0
	for ; i+8 <= len(symbols); i += 8 {
		x := binary.BigEndian.Uint64(symbols[i:])
		x = x&odd | x&even>>((8-w)&63)
		x = x&two | x>>((16-2*w)&63)&(two<<((2*w)&63))
		x = x&(1<<32-1) | x>>32<<((4*w)&63)
		binary.BigEndian.PutUint64(p.buf[at:], x<<((64-8*w)&63))
		at += width
	}
	p.size, p.end = at, 8*at
	return i
}

// finish packs the last symbols, fewer than eight. The bits after them are zero
// and no check counts them as text.
func (p *lanePacked) finish(symbols []byte, width int) {
	var rest [8]byte
	copy(rest[:], symbols)
	end := 8*p.size + len(symbols)*width
	p.pack(rest[:], width)
	clear(p.buf[p.size : p.size+16])
	p.end, p.last = end, true
}

// laneSource is one text read through all codecs.
type laneSource struct {
	symbols [len(reassemblyCodecs)][1 << 12]byte
	count   [len(reassemblyCodecs)]int
	packed  [len(reassemblyCodecs)]lanePacked
	// twin means that the text so far reads the same in both base64 alphabets.
	// The second one is then not read at all.
	twin bool
}

func (s *laneSource) reset() {
	s.count = [len(reassemblyCodecs)]int{}
	for i := range s.packed {
		s.packed[i].reset()
	}
	s.twin = true
}

// laneByteValues holds a byte's value in each codec, eight bits apart, and
// laneByteCounts a one for each codec that has the byte, twelve bits apart. The
// bit above the values marks a byte only one base64 alphabet has.
var laneByteValues, laneByteCounts = func() (values, counts [256]uint64) {
	for b := range values {
		for codec := range reassemblyCodecs {
			if v := reassemblyCodecs[codec].values[b]; v >= 0 {
				values[b] |= uint64(v&0xff) << uint(8*codec)
				counts[b] |= 1 << uint(12*codec)
			}
		}
		if reassemblyCodecs[1].values[b] != reassemblyCodecs[2].values[b] {
			values[b] |= laneOneAlphabet
		}
	}
	return values, counts
}()

const laneOneAlphabet = 1 << 40

// read appends the symbols of block, which has at most laneBlockBytes bytes, and
// reports a byte that only one base64 alphabet has. Fewer than eight symbols are
// left over from the block before, so a count never leaves its twelve bits.
func (s *laneSource) read(block []byte) bool {
	const mask = 1<<12 - 1
	n := uint64(0)
	for codec, count := range s.count {
		n |= uint64(count&mask) << uint(12*codec)
	}
	seen := uint64(0)
	for _, b := range block {
		v := laneByteValues[b]
		s.symbols[0][n&mask] = byte(v & 0xff)
		s.symbols[1][n>>12&mask] = byte(v >> 8 & 0xff)
		s.symbols[2][n>>24&mask] = byte(v >> 16 & 0xff)
		s.symbols[3][n>>36&mask] = byte(v >> 24 & 0xff)
		s.symbols[4][n>>48&mask] = byte(v >> 32 & 0xff)
		n += laneByteCounts[b]
		seen |= v
	}
	for codec := range s.count {
		s.count[codec] = int(n >> uint(12*codec) & mask)
	}
	return seen&laneOneAlphabet != 0
}

// laneWork is the storage of one proof. It does not grow with the text.
type laneWork struct {
	l       *laneStream
	text    laneSource
	outer   [2]laneSource // the bytes the text's hex digits spell, by phase
	charged int           // bytes the outer layer is charged for
	effort  int           // what reading back may still cost
	block   [laneBlockBytes]byte
	shifted [laneBlockBytes]byte
	region  []byte
	joined  [laneBlockBytes + laneEscapeBytes]byte
	plain   lanePacked // an unescaped text as it is
	escapes [2][2]laneEscape
	// spots are the blocks whose outer bytes hold an escape, by phase and kind
	// of escape. here is the block being read.
	spots [2][2][]laneSpot
	here  laneSpot
}

// laneSpot is a block of the text and the number of hex digits before it.
type laneSpot struct{ at, end, digits int }

// laneMaxSpots is how many blocks with escapes are screened one by one. With
// more of them the whole text is screened again.
const laneMaxSpots = 64

func newLaneWork(l *laneStream) *laneWork {
	w := &laneWork{l: l}
	for _, s := range []*laneSource{&w.text, &w.outer[0], &w.outer[1]} {
		for i := range s.packed {
			s.packed[i].settled = make([]int, 8*l.shapeCount)
		}
	}
	w.plain.settled = make([]int, 8*l.shapeCount)
	return w
}

// quietTerminal proves that terminal reassembly of view with one set of patterns
// finds nothing: no lane is admitted, neither of view nor of what its hex digits
// spell. When it returns false nothing is known, and the caller runs the exact
// terminal.
func (c *inertSegments) quietTerminal(ctx context.Context, view string, patterns textDLPPatternSet) bool {
	l := laneStreamFor(c, patterns)
	return l != nil && l.quiet(ctx, view)
}

// laneStreamSet holds the compiled screens of one scanner generation, by pattern
// set.
type laneStreamSet [textDLPCardPatterns + 1]struct {
	once   sync.Once
	stream *laneStream
}

func laneStreamFor(c *inertSegments, patterns textDLPPatternSet) *laneStream {
	if int(patterns) >= len(c.lanes) {
		return nil
	}
	entry := &c.lanes[patterns]
	entry.once.Do(func() { entry.stream = newLaneStream(c.s.reassemblyPlan, patterns) })
	return entry.stream
}

// laneEffort bounds what reading back may cost, in bytes read. Ordinary text
// needs a small part of it. A text made to defeat the filters gives up early
// and costs little more than the exact terminal alone.
func laneEffort(size int) int { return 1<<16 + 4*size }

func (l *laneStream) quiet(ctx context.Context, view string) bool {
	w, _ := l.work.Get().(*laneWork)
	defer l.work.Put(w)
	w.text.reset()
	w.outer[0].reset()
	w.outer[1].reset()
	w.charged, w.effort = 0, laneEffort(len(view))
	for phase := range w.escapes {
		for kind := range w.escapes[phase] {
			w.escapes[phase][kind].reset(kind)
			w.spots[phase][kind] = w.spots[phase][kind][:0]
		}
	}
	digits := func() int { return 2*(w.text.packed[0].base+w.text.packed[0].size) + w.text.count[0] }
	for at := 0; ; at += laneBlockBytes {
		if ctx.Err() != nil {
			return false
		}
		n := copy(w.block[:], view[min(at, len(view)):])
		last := at+n >= len(view)
		w.here = laneSpot{at, at + n, digits()}
		if !w.feed(&w.text, w.block[:n], last, l.nested) {
			return false
		}
		if last {
			break
		}
	}
	outer := w.charged
	for phase := range w.spots {
		for kind, spots := range w.spots[phase] {
			if len(spots) == 0 {
				continue
			}
			if !l.escapes || !w.quietSpots(ctx, view, spots, phase, kind) {
				return false
			}
			w.charged += outer // more than this phase, which undoing escapes only shortens
		}
	}
	// Outer bytes and their unescaped copies are all that is charged when no
	// lane is admitted.
	return w.charged <= maxDecodeTotalBytes && ctx.Err() == nil
}

// feed screens the next block of a source. outer also screens the bytes its hex
// digits spell.
func (w *laneWork) feed(s *laneSource, block []byte, last, outer bool) bool {
	if one := s.read(block); one && s.twin {
		// The alphabets agree up to this block.
		s.twin = false
		s.packed[2].copyFrom(&s.packed[1])
	}
	for codec := range s.packed {
		if codec == 2 && s.twin {
			s.count[2] = copy(s.symbols[2][:], s.symbols[1][:s.count[1]])
			continue
		}
		p, width := &s.packed[codec], laneCodec[codec].width
		symbols := s.symbols[codec][:s.count[codec]]
		p.room(len(symbols), w.l.reach)
		size := p.size
		took := p.pack(symbols, width)
		rest := symbols[took:]
		if last {
			p.finish(rest, width)
			rest = nil
		}
		if codec == 0 && outer && !w.feedOuter(p, size, last) {
			return false
		}
		s.count[codec] = copy(symbols, rest)
		if !w.screen(p, codec, false) {
			return false
		}
	}
	return true
}

// feedOuter passes on the outer bytes that p gained from byte size on. Only
// whole bytes of text count, so the padding of the last group stays out.
func (w *laneWork) feedOuter(p *lanePacked, size int, last bool) bool {
	first := p.buf[size : p.end/8]
	w.charged += len(first)
	if !w.feedPhase(0, first, last) {
		return false
	}
	// Four bits further on, a byte needs half of the one behind it.
	n := 0
	for bit := max(4, 8*size-4); bit+8 <= p.end; bit += 8 {
		w.shifted[n] = p.buf[bit>>3]<<4 | p.buf[bit>>3+1]>>4
		n++
	}
	w.charged += n
	return w.feedPhase(1, w.shifted[:n], last)
}

func (w *laneWork) feedPhase(phase int, block []byte, last bool) bool {
	for kind := range w.escapes[phase] {
		escape, spots := &w.escapes[phase][kind], &w.spots[phase][kind]
		if escape.changed = false; !escape.feed(w.joined[:], block, last, nil) {
			return false
		}
		if escape.changed && len(*spots) < laneMaxSpots {
			*spots = append(*spots, w.here)
		}
	}
	return w.feed(&w.outer[phase], block, last, false)
}

// quietSpots screens one outer phase of view with its escapes undone. The parts
// without an escape were screened already, as they are the same bits. So only a
// cue or a run that touches an undone escape is new. It lies within reach bytes
// of the escape in its lane, and margin leaves that many symbols of every codec
// on both sides.
func (w *laneWork) quietSpots(ctx context.Context, view string, spots []laneSpot, phase, kind int) bool {
	walked := 0
	before := func(s laneSpot) (from, digits int) {
		from, digits = w.margin(view, s.at, s.digits, phase, -1)
		walked += s.at - from
		return from, digits
	}
	after := func(s laneSpot) int {
		to, _ := w.margin(view, s.end, s.digits+laneHexDigits(view[s.at:s.end]), phase, 1)
		walked += to - s.at
		return to
	}
	for i := 0; i < len(spots); {
		if len(spots) == laneMaxSpots || walked > len(view) {
			return w.quietEscape(ctx, view, phase, kind) // no cheaper in parts
		}
		from, digits := before(spots[i])
		to := after(spots[i])
		for i++; i < len(spots); i++ {
			if next, _ := before(spots[i]); next > to {
				break
			}
			to = after(spots[i])
		}
		if !w.quietEscape(ctx, view[from:to], (phase+digits)&1, kind) {
			return false
		}
	}
	return true
}

func laneHexDigits(text string) int {
	n := 0
	for i := range len(text) {
		n += int(laneByteCounts[text[i]] & 1)
	}
	return n
}

// margin walks from at, with digits hex digits before it, until the outer bytes
// passed hold enough symbols of every codec, or to the end of view. It returns
// where it stops and the number of digits before that. The first bytes do not
// count, because an escape found in one block may start in the block before.
func (w *laneWork) margin(view string, at, digits, phase, step int) (int, int) {
	var counts [len(reassemblyCodecs)]int
	need := 8*(w.l.reach+laneGroup)/laneCodec[0].width + 8
	short, passed := len(counts), 0
	other := byte(0)
	paired := false
	for step < 0 && at > 0 || step > 0 && at < len(view) {
		i := at
		if step < 0 {
			i--
		}
		at += step
		value := reassemblyCodecs[0].values[view[i]]
		if value < 0 {
			continue
		}
		if step < 0 {
			digits--
		}
		first := (digits-phase)&1 == 0
		if step > 0 {
			digits++
		}
		if first != (step < 0) {
			other, paired = byte(value&0xf), true
			continue
		}
		if !paired {
			continue
		}
		b := byte(value&0xf)<<4 | other
		if step > 0 {
			b = other<<4 | byte(value&0xf)
		}
		if passed++; passed <= laneEscapeBytes {
			continue
		}
		for codec := range counts {
			if reassemblyCodecs[codec].values[b] >= 0 {
				if counts[codec]++; counts[codec] == need {
					short--
				}
			}
		}
		if short == 0 {
			break
		}
	}
	return at, digits
}

// screen looks at the groups of p that have enough bits behind them.
func (w *laneWork) screen(p *lanePacked, codec int, plain bool) bool {
	l, spec := w.l, &laneCodec[codec]
	starts, lanes, cues := &l.starts[spec.starts], spec.lanes, len(l.cues.progs) != 0
	limit := p.size - l.reach - 8
	if p.last {
		limit = (p.end + 7) / 8
	}
	at := p.next
	for ; at < limit; at += laneGroup {
		x := binary.BigEndian.Uint64(p.buf[at:])
		s0, s1, s2, s3 := x>>46, x>>34&(1<<18-1), x>>22&(1<<18-1), x>>10&(1<<18-1)
		found := uint64(0)
		if cues {
			found = starts[s0>>6]>>(s0&63) | starts[s1>>6]>>(s1&63) | starts[s2>>6]>>(s2&63) | starts[s3>>6]>>(s3&63)
		}
		r0, r1 := l.runs[0][x>>52], l.runs[1][x>>40&(1<<12-1)]
		r2, r3 := l.runs[0][x>>28&(1<<12-1)], l.runs[1][x>>16&(1<<12-1)]
		whole := r0 & r1 & (r2 | l.skip2) & (r3 | l.skip3) & lanes
		half := r2 & r3 & l.dense & lanes
		if found&1 == 0 && whole|half == 0 {
			continue
		}
		if found&1 != 0 {
			for i, sample := range [...]uint64{s0, s1, s2, s3} {
				if starts[sample>>6]>>(sample&63)&1 != 0 && w.cueNear(p, 8*at+laneStep*i, spec.offset) {
					return false
				}
			}
		}
		if whole != 0 && w.runNear(p, 8*at, whole, plain) || half != 0 && w.runNear(p, 8*at+2*lanePiece, half, plain) {
			return false
		}
		if w.effort < 0 {
			return false
		}
	}
	p.next = at
	return true
}

// cueNear reports that a cue may start at one of the positions whose sample is
// the one at bit.
func (w *laneWork) cueNear(p *lanePacked, bit, offset int) bool {
	w.effort -= laneStep
	near := p.word(max(0, bit-laneStep))
	for back := 0; back < min(laneStep, bit+1); back += offset {
		pair := near >> (uint(48-min(bit, laneStep)+back) & 63) & 0xffff
		if w.l.pairs[pair>>6]>>(pair&63)&1 != 0 && w.cueAt(p, bit-back) {
			return true
		}
	}
	return false
}

// cueAt follows the verifiers from bit on. Text that ends first is not accepted,
// as in assembledScan.literal. A verifier still undecided after laneCueReach
// bytes counts as accepted: quietSpots reads no further around an escape.
func (w *laneWork) cueAt(p *lanePacked, bit int) bool {
	c := &w.l.cues
	state := laneCueStart
	for at := bit; at+8 <= p.end; at += 8 {
		if at-bit == 8*laneCueReach {
			return true
		}
		w.effort--
		switch state = c.next[int(state)*c.width+int(c.classes[p.byteAt(at)])]; state {
		case laneCueDead:
			return false
		case laneCueHit:
			return true
		case laneCueFar:
			return w.cueFar(p, bit)
		}
	}
	return !p.last
}

// cueFar is cueAt without the table.
func (w *laneWork) cueFar(p *lanePacked, bit int) bool {
	c := &w.l.cues
	w.effort -= laneCueReach
	state := c.first
	for at := bit; at < bit+8*laneCueReach; at += 8 {
		if at+8 > p.end {
			return !p.last
		}
		var dead, hit bool
		if state, dead, hit = c.step(state, p.byteAt(at)); dead || hit {
			return hit
		}
	}
	return true
}

// runNear reports that a shape may admit one of the lanes whose group starts at
// bit. The group holds the lane's first whole byte.
func (w *laneWork) runNear(p *lanePacked, bit int, lanes uint16, plain bool) bool {
	for ; lanes != 0; lanes &= lanes - 1 {
		lane := bits.TrailingZeros16(lanes)
		kind := &w.l.kinds[lane>>3]
		lane &= 7
		if !w.runOf(p, &kind.members, kind.shortest, bit+lane) {
			continue
		}
		for i := range kind.shapes {
			if w.runAt(p, &kind.shapes[i], &p.settled[8*(kind.first+i)+lane], bit+lane, plain) {
				return true
			}
		}
	}
	return false
}

// runOf reports a run of at least count members around the byte at bit.
func (w *laneWork) runOf(p *lanePacked, members *[256]bool, count, bit int) bool {
	if bit+8 > p.end || !members[p.byteAt(bit)] {
		return false
	}
	run := 1
	for at := bit - 8; run < count && at >= 0 && members[p.byteAt(at)]; at -= 8 {
		run++
	}
	for at := bit + 8; run < count && at+8 <= p.end && members[p.byteAt(at)]; at += 8 {
		run++
	}
	w.effort -= run
	return run >= count
}

// runAt reports that shape may admit the lane through a run around the byte at
// bit.
func (w *laneWork) runAt(p *lanePacked, shape *laneShape, settled *int, bit int, plain bool) bool {
	if 8*p.base+bit < *settled || !w.runOf(p, &shape.members, shape.minimum, bit) {
		return false
	}
	if shape.loose == nil && !shape.card {
		return true
	}
	// A match that holds this byte consists of the shape's bytes and is at most
	// clip long.
	from := bit
	for from >= 8 && bit-from < 8*shape.clip && shape.all[p.byteAt(from-8)] {
		from -= 8
	}
	w.region = w.region[:0]
	digits, digitRun, longest := 0, 0, 0
	to, open := from, true
	for ; to+8 <= p.end && to-bit < 8*(shape.clip+laneRunAhead); to += 8 {
		b := p.byteAt(to)
		if !shape.all[b] {
			open = false
			break
		}
		if b >= '0' && b <= '9' {
			digits++
			digitRun++
			longest = max(longest, digitRun)
		} else {
			digitRun = 0
		}
		w.region = append(w.region, b)
	}
	w.effort -= len(w.region)
	// Later groups of this run need no second look while a match around them
	// still ends within what was read.
	p.read = true
	*settled = 8*p.base + to
	if open && (to+8 <= p.end || !p.last) {
		*settled -= 8 * shape.clip
	}
	if digits < shape.minDigits || longest < shape.digitRun {
		return false
	}
	w.effort -= 16 * len(w.region)
	if shape.card {
		// Patterns that match a text directly group its digits more freely.
		return plain || jsonnumber.HasShippedCardCandidate(string(w.region), shape.valid)
	}
	if shape.valid == nil {
		return shape.loose.Match(w.region)
	}
	return w.holdsValid(shape)
}

// holdsValid reports that shape's validator accepts some part of the region that
// starts where the grammar matches. The window the exact check reads can cut a
// match short, so every length counts.
func (w *laneWork) holdsValid(shape *laneShape) bool {
	region := string(w.region)
	// clip allows utf8.UTFMax bytes for each rune of the longest match. A rune
	// cut in two counts up to two more.
	longest := shape.clip/utf8.UTFMax + 2
	for from := 0; ; from++ {
		w.effort -= len(region) - from
		next := shape.loose.FindStringIndex(region[from:])
		if next == nil {
			return false
		}
		from += next[0]
		for to := from + shape.minimum; to <= len(region) && utf8.RuneCountInString(region[from:to]) <= longest; to++ {
			if w.effort -= to - from; w.effort < 0 || shape.valid(region[from:to]) {
				return true
			}
		}
	}
}

// laneEscape undoes the HTML or the JSON escapes of a text it reads in blocks,
// as assembledUnescapeString does for the whole text. Both transforms go from
// left to right, and what an escape becomes depends on its own bytes and on
// little more than one byte behind it.
type laneEscape struct {
	kind    int // 0 for HTML, 1 for JSON
	held    [laneEscapeBytes]byte
	count   int
	changed bool // since the flag was last cleared
}

const (
	// laneEscapeBytes is more than any escape needs to be decided.
	laneEscapeBytes = 64
	// laneEntityBytes is above every named entity. A longer name can only start
	// with one of the short names that need no semicolon.
	laneEntityBytes = 48
)

func (e *laneEscape) reset(kind int) { e.kind, e.count, e.changed = kind, 0, false }

// feed passes the unescaped text to emit, or only notes a change without one. It
// returns false when emit does or when an escape is too long to decide.
func (e *laneEscape) feed(joined, block []byte, last bool, emit func([]byte) bool) bool {
	mark := [...]byte{'&', '\\'}[e.kind]
	if emit == nil {
		emit = func([]byte) bool { return true }
	}
	if e.count == 0 && bytes.IndexByte(block, mark) < 0 {
		return emit(block)
	}
	text := append(append(joined[:0], e.held[:e.count]...), block...)
	e.count = 0
	done := 0
	for at := 0; ; {
		next := bytes.IndexByte(text[at:], mark)
		if next < 0 {
			break
		}
		at += next
		if !last && len(text)-at < laneEscapeBytes {
			e.count = copy(e.held[:], text[at:])
			text = text[:at]
			break
		}
		decode := laneEntity
		if e.kind == 1 {
			decode = laneUnicodeEscape
		}
		out, used, ok := decode(text[at:])
		if !ok {
			return false
		}
		if used == 0 {
			at++
			continue
		}
		e.changed = true
		if !emit(text[done:at]) || !emit([]byte(out)) {
			return false
		}
		at += used
		done = at
	}
	return emit(text[done:])
}

// laneEntity decodes the HTML entity at the start of text. used is zero when
// there is none. The bytes after the entity only matter by their number and by
// not being part of it, so zeros stand in for them.
func laneEntity(text []byte) (out string, used int, ok bool) {
	end := 1
	numeric := len(text) > 1 && text[1] == '#'
	if numeric {
		end++
	}
	for end < len(text) && end < laneEntityBytes && isASCIIAlphanumeric(text[end]) {
		end++
	}
	if numeric && end == laneEntityBytes {
		return "", 0, false // the number may go on
	}
	if end < len(text) && text[end] == ';' {
		end++
	}
	after := min(3, len(text)-end)
	entity := string(text[:end]) + "\x00\x00\x00"[:after]
	out = html.UnescapeString(entity)
	if out == entity {
		return "", 0, true
	}
	out = out[:len(out)-after]
	return out, end, len(out) <= end
}

// laneUnicodeEscape decodes the JSON escape at the start of text, or the pair of
// them that spells one character.
func laneUnicodeEscape(text []byte) (out string, used int, ok bool) {
	const one, two = len(`\u0000`), 2 * len(`\u0000`)
	if len(text) < one || text[1] != 'u' {
		return "", 0, true
	}
	if len(text) >= two {
		if out = normalize.DecodeJSONUnicodeEscapes(string(text[:two])); utf8.RuneCountInString(out) == 1 {
			return out, two, true
		}
	}
	single := string(text[:one])
	if out = normalize.DecodeJSONUnicodeEscapes(single); out == single {
		return "", 0, true
	}
	return out, one, true
}

// quietEscape screens the outer bytes of view from its digit number skip on with
// their escapes undone, through the codecs and as they are.
func (w *laneWork) quietEscape(ctx context.Context, view string, skip, kind int) bool {
	source, plain := &w.outer[0], &w.plain
	source.reset()
	plain.reset()
	undone := w.block[:0]
	flush := func(last bool) bool {
		plain.room(len(undone), w.l.reach)
		plain.size += copy(plain.buf[plain.size:], undone)
		plain.end, plain.last = 8*plain.size, last
		clear(plain.buf[plain.size : plain.size+16])
		clean := w.screen(plain, 0, true) && w.feed(source, undone, last, false)
		undone = undone[:0]
		return clean
	}
	emit := func(text []byte) bool {
		for len(text) > 0 {
			if len(undone) == cap(undone) && !flush(false) {
				return false
			}
			n := min(len(text), cap(undone)-len(undone))
			undone = append(undone, text[:n]...)
			text = text[n:]
		}
		return true
	}
	var escape laneEscape
	escape.reset(kind)
	outer := w.shifted[:0]
	values := &reassemblyCodecs[0].values
	digits, high := -skip, byte(0)
	for i := range len(view) {
		value := values[view[i]]
		if value < 0 {
			continue
		}
		if digits++; digits <= 0 {
			continue // the digit before the first whole byte of this phase
		}
		if digits&1 != 0 {
			high = byte(value & 0xf)
			continue
		}
		outer = append(outer, high<<4|byte(value&0xf))
		if len(outer) == cap(outer) {
			if ctx.Err() != nil || !escape.feed(w.joined[:], outer, false, emit) {
				return false
			}
			outer = outer[:0]
		}
	}
	return escape.feed(w.joined[:], outer, true, emit) && flush(true)
}
