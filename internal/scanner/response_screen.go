// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"cmp"
	"encoding/binary"
	"math/bits"
	"regexp/syntax"
	"slices"
	"sync"
	"sync/atomic"
	"unicode"
	"unicode/utf8"

	"github.com/luckyPipewrench/pipelock/internal/normalize"
)

// A responseScreen proves in one walk over a normalized text that no response
// pattern matches it in any matching pass. The passes ask one question many
// times: does any of these expressions match this text, or its leetspeak or
// vowel-folded form? The screen answers it with automata over all expressions
// together, so the cost of a clean text does not grow with the pattern count
// or with how many of their words the text happens to use.
//
// It only ever proves absence. Every automaton accepts a superset of what the
// expressions match:
//
//   - A counted repetition is replaced by an unbounded one and whitespace+ by
//     whitespace*. Both only add accepted texts, and they keep the number of
//     states small. A pattern the relaxed automata report is walked once more
//     by an automaton of its unrelaxed expressions.
//   - Leetspeak and vowel folding replace single ASCII bytes. An instruction
//     for the primary passes accepts a rune when it accepts the rune or its
//     leetspeak form, and a vowel-fold instruction accepts a rune when it
//     accepts the folded rune. An assertion holds when it holds between
//     either form of its neighbors. A walk over the normalized text therefore
//     covers a walk over each derived text.
//
// A reported pattern, or a walk that would build too many states, proves
// nothing, and the ordinary matcher decides.
type responseScreen struct {
	// ascii and wide map runes to classes. Runes of one class are accepted by
	// exactly the same instructions and give the same assertion context.
	ascii   [utf8.RuneSelf]uint8
	wide    []uint8 // runes from utf8.RuneSelf below responseScreenWideEnd
	above   []responseScreenRange
	reps    []rune  // one rune of each class; the last class is the text end
	context []uint8 // class to index into neighbors
	flags   [][2]syntax.EmptyOp

	neighbors []responseScreenNeighbor
	matchers  map[string]*responseScreenMatcher
	entries   []responseScreenEntry
	keys      [responseScreenForms][]responseScreenKey
	negatives [responseScreenForms]map[responseNegativeKey]struct{}
	// limit is about what all lanes together retain, and used what they do.
	// An exact lane, which only a few texts need, has its own limit.
	limit, exactLimit int
	used              atomic.Int64
	lanes             [responseScreenLanes]*responseScreenLane
}

type responseScreenForm uint8

const (
	// responseScreenPlain expressions run on the normalized text and on its
	// leetspeak form, responseScreenFolded ones on its vowel-folded form.
	responseScreenPlain responseScreenForm = iota
	responseScreenFolded
	responseScreenForms
)

const (
	responseScreenLanes      = 8
	responseScreenMaxClasses = 255
	responseScreenWideEnd    = 0x10000
	// The CJK blocks start here.
	responseScreenCJKStart = 0x2e80
	responseScreenMaxInst  = 1 << 17
)

// An entry is one distinct relaxed expression with the expressions it covers.
type responseScreenEntry struct {
	form   responseScreenForm
	exact  []*syntax.Regexp
	family string

	once sync.Once
	lane *responseScreenLane // unrelaxed; nil when it cannot be built
}

// A key names one pattern's raw matching pipeline and the entries that must
// all be proven for that pipeline to be empty.
type responseScreenKey struct {
	key     responseNegativeKey
	entries []uint16
}

type responseScreenRange struct {
	start rune
	class uint8
}

// A neighbor is the assertion context a rune leaves behind in each form.
type responseScreenNeighbor struct{ raw, leet, fold rune }

type responseScreenMatcher struct {
	inst    syntax.Inst
	accepts [responseScreenForms][4]uint64 // bit per class
}

func (m *responseScreenMatcher) rune(r rune) bool {
	if r < 0 {
		return false
	}
	switch m.inst.Op {
	case syntax.InstRuneAny:
		return true
	case syntax.InstRuneAnyNotNL:
		return r != '\n'
	default:
		return m.inst.MatchRune(r)
	}
}

func (m *responseScreenMatcher) form(form responseScreenForm, r rune) bool {
	if form == responseScreenFolded {
		return m.rune(responseScreenFoldRune(r))
	}
	return m.rune(r) || m.rune(responseScreenLeetRune(r))
}

// The derived forms are taken from the transforms themselves. A transform that
// stopped replacing one ASCII byte by one ASCII byte disables the screen.
var responseScreenLeetBytes, responseScreenFoldBytes, responseScreenByteMaps = func() (leet, fold [utf8.RuneSelf]rune, ok bool) {
	ok = true
	for b := range leet {
		source := string(rune(b))
		l, f := normalize.Leetspeak(source), normalize.FoldVowels(source)
		if len(l) != 1 || len(f) != 1 || l[0] >= utf8.RuneSelf || f[0] >= utf8.RuneSelf {
			return leet, fold, false
		}
		leet[b], fold[b] = rune(l[0]), rune(f[0])
	}
	return leet, fold, ok
}()

func responseScreenLeetRune(r rune) rune {
	if r >= 0 && r < utf8.RuneSelf {
		return responseScreenLeetBytes[r]
	}
	return r
}

func responseScreenFoldRune(r rune) rune {
	if r >= 0 && r < utf8.RuneSelf {
		return responseScreenFoldBytes[r]
	}
	return r
}

// responseScreenSets is every pattern set the matching passes of one text run,
// with the form of the text each set runs on.
type responseScreenSets [6][]*compiledPattern

func (s *Scanner) responseScreenSets() responseScreenSets {
	sets := responseScreenSets{s.responsePatterns, s.responseOptSpacePatterns, s.responseVowelFoldPatterns}
	if s.core != nil {
		sets[3], sets[4], sets[5] = s.core.responsePatterns, s.core.responseOptSpacePatterns, s.core.responseVowelFoldPatterns
	}
	return sets
}

func responseScreenSetForm(set int) responseScreenForm {
	if set%3 == 2 {
		return responseScreenFolded
	}
	return responseScreenPlain
}

// responseScreenExpressions lists every expression that can report a match for
// p. A finding of an expression that is not in this list would be missed, so
// only patterns compiled by the scanner's own Perl path are supported.
func responseScreenExpressions(p *compiledPattern) ([]string, bool) {
	if p.re == nil || p.responseMemoRegexp != p.re {
		return nil, false
	}
	if !hasExternalTransferCompanions(p) {
		return []string{p.re.String()}, true
	}
	var expressions []string
	for _, re := range externalTransferExpressions(p.re) {
		expressions = append(expressions, re.String())
	}
	return expressions, true
}

// newResponseScreen returns nil when any pattern is outside what it supports.
func newResponseScreen(sets responseScreenSets) *responseScreen {
	if !responseScreenByteMaps {
		return nil
	}
	s := &responseScreen{matchers: make(map[string]*responseScreenMatcher), limit: responseScreenBytes, exactLimit: responseScreenExactBytes}
	type entryKey struct {
		form       responseScreenForm
		expression string
	}
	byRelaxed := make(map[entryKey]uint16)
	byExact := make(map[entryKey]uint16)
	var relaxed []*syntax.Regexp
	for set, patterns := range sets {
		form := responseScreenSetForm(set)
		for _, p := range patterns {
			expressions, ok := responseScreenExpressions(p)
			key, eligible := responseNegativePatternKey(p)
			if !ok || !eligible {
				return nil
			}
			covered := responseScreenKey{key: key}
			for part, expression := range expressions {
				exactKey := entryKey{form, expression}
				id, known := byExact[exactKey]
				if !known {
					exact, err := syntax.Parse(expression, syntax.Perl)
					if err != nil {
						return nil
					}
					tree := responseScreenRelax(exact)
					relaxedKey := entryKey{form, string(responseScreenTreeKey(nil, tree))}
					if id, known = byRelaxed[relaxedKey]; !known {
						if len(s.entries) >= 1<<12 {
							return nil
						}
						id = uint16(len(s.entries)) // #nosec G115 -- bounded above.
						byRelaxed[relaxedKey] = id
						// Variants of one pattern share a lane: they follow a
						// text in step, so they add few states to each other.
						s.entries = append(s.entries, responseScreenEntry{form: form, family: p.name + "\x00" + string(rune('0'+part))})
						relaxed = append(relaxed, tree)
					}
					byExact[exactKey] = id
					s.entries[id].exact = append(s.entries[id].exact, exact)
				}
				covered.entries = append(covered.entries, id)
			}
			s.keys[form] = append(s.keys[form], covered)
		}
	}
	for form := range s.negatives {
		s.negatives[form] = make(map[responseNegativeKey]struct{}, len(s.keys[form]))
		for _, key := range s.keys[form] {
			s.negatives[form][key.key] = struct{}{}
		}
	}
	programs := make([]*syntax.Prog, len(relaxed))
	total := 0
	for id, tree := range relaxed {
		program, err := syntax.Compile(tree.Simplify())
		if err != nil {
			return nil
		}
		if total += len(program.Inst); total > responseScreenMaxInst {
			return nil
		}
		programs[id] = program
		for i := range program.Inst {
			s.addMatcher(&program.Inst[i])
		}
	}
	if !s.buildClasses() {
		return nil
	}
	for lane, ids := range s.assignLanes(relaxed) {
		builder := newResponseScreenLane(s, false)
		for _, id := range ids {
			if !builder.add(programs[id], s.entries[id].form, id) {
				return nil
			}
		}
		builder.finish()
		s.lanes[lane] = builder
	}
	return s
}

// responseScreenRelax returns a tree that accepts every text re accepts.
func responseScreenRelax(re *syntax.Regexp) *syntax.Regexp {
	out := *re
	out.Sub = make([]*syntax.Regexp, len(re.Sub))
	for i, sub := range re.Sub {
		out.Sub[i] = responseScreenRelax(sub)
	}
	switch {
	case re.Op == syntax.OpRepeat && (re.Max > 1 || re.Max < 0):
		star := &syntax.Regexp{Op: syntax.OpStar, Flags: re.Flags, Sub: out.Sub}
		if re.Min == 0 {
			return star
		}
		return &syntax.Regexp{Op: syntax.OpConcat, Flags: re.Flags, Sub: []*syntax.Regexp{out.Sub[0], star}}
	case re.Op == syntax.OpPlus && responseOnlyWhitespace(re.Sub[0]):
		out.Op = syntax.OpStar
	}
	return &out
}

// responseScreenTreeKey appends an unambiguous encoding of a tree. Printing a
// tree walks the case folding of whole character classes, which costs more than
// building the automata.
func responseScreenTreeKey(key []byte, re *syntax.Regexp) []byte {
	key = append(key, byte(re.Op))
	key = binary.LittleEndian.AppendUint16(key, uint16(re.Flags))
	for _, n := range [...]int{re.Min, re.Max, len(re.Rune), len(re.Sub)} {
		key = binary.AppendVarint(key, int64(n))
	}
	for _, r := range re.Rune {
		key = binary.AppendVarint(key, int64(r))
	}
	for _, sub := range re.Sub {
		key = responseScreenTreeKey(key, sub)
	}
	return key
}

func responseScreenMatcherKey(inst *syntax.Inst) string {
	key := []byte{byte(inst.Op), byte(inst.Arg & uint32(syntax.FoldCase))}
	for _, r := range inst.Rune {
		key = binary.AppendVarint(key, int64(r))
	}
	return string(key)
}

func responseScreenConsumes(inst *syntax.Inst) bool {
	switch inst.Op {
	case syntax.InstRune, syntax.InstRune1, syntax.InstRuneAny, syntax.InstRuneAnyNotNL:
		return true
	default:
		return false
	}
}

func (s *responseScreen) addMatcher(inst *syntax.Inst) {
	if !responseScreenConsumes(inst) {
		return
	}
	key := responseScreenMatcherKey(inst)
	if s.matchers[key] == nil {
		s.matchers[key] = &responseScreenMatcher{inst: *inst}
	}
}

func responseScreenEdge(r rune) rune {
	switch {
	case r < 0, r == '\n':
		return r
	case syntax.IsWordChar(r):
		return 'a'
	default:
		return ' '
	}
}

// buildClasses partitions all runes. Two runes share a class only when every
// matcher in both forms and every assertion treats them alike.
func (s *responseScreen) buildClasses() bool {
	matchers := make([]*responseScreenMatcher, 0, len(s.matchers))
	for _, matcher := range s.matchers {
		matchers = append(matchers, matcher)
	}
	starts := []rune{utf8.RuneSelf, responseScreenWideEnd}
	bound := func(r rune) {
		if r >= utf8.RuneSelf && r <= unicode.MaxRune {
			starts = append(starts, r)
		}
	}
	for _, matcher := range matchers {
		runes := matcher.inst.Rune
		if len(runes) == 1 {
			bound(runes[0])
			bound(runes[0] + 1)
			for r := unicode.SimpleFold(runes[0]); r != runes[0]; r = unicode.SimpleFold(r) {
				bound(r)
				bound(r + 1)
			}
			continue
		}
		for i := 0; i+1 < len(runes); i += 2 {
			bound(runes[i])
			bound(runes[i+1] + 1)
		}
	}
	slices.Sort(starts)
	starts = slices.Compact(starts)

	byBehavior := make(map[string]uint8)
	byNeighbor := make(map[responseScreenNeighbor]uint8)
	addNeighbor := func(n responseScreenNeighbor) uint8 {
		id, ok := byNeighbor[n]
		if !ok {
			id = uint8(len(s.neighbors)) // #nosec G115 -- each member has four values, so at most 64.
			byNeighbor[n] = id
			s.neighbors = append(s.neighbors, n)
		}
		return id
	}
	addNeighbor(responseScreenNeighbor{-1, -1, -1})
	behavior := make([]byte, 2*len(matchers)+1)
	classOf := func(r rune) (uint8, bool) {
		for i, matcher := range matchers {
			for form := range responseScreenForms {
				behavior[2*i+int(form)] = 0
				if matcher.form(form, r) {
					behavior[2*i+int(form)] = 1
				}
			}
		}
		neighbor := addNeighbor(responseScreenNeighbor{
			responseScreenEdge(r), responseScreenEdge(responseScreenLeetRune(r)), responseScreenEdge(responseScreenFoldRune(r)),
		})
		behavior[2*len(matchers)] = neighbor
		if class, ok := byBehavior[string(behavior)]; ok {
			return class, true
		}
		if len(s.reps) >= responseScreenMaxClasses {
			return 0, false
		}
		class := uint8(len(s.reps)) // #nosec G115 -- bounded above.
		byBehavior[string(behavior)] = class
		s.reps = append(s.reps, r)
		s.context = append(s.context, neighbor)
		return class, true
	}
	for b := range s.ascii {
		class, ok := classOf(rune(b))
		if !ok {
			return false
		}
		s.ascii[b] = class
	}
	s.wide = make([]uint8, responseScreenWideEnd-utf8.RuneSelf)
	for i, start := range starts {
		class, ok := classOf(start)
		if !ok {
			return false
		}
		if start >= responseScreenWideEnd {
			s.above = append(s.above, responseScreenRange{start, class})
			continue
		}
		for r := start; r < starts[i+1]; r++ {
			s.wide[r-utf8.RuneSelf] = class
		}
	}
	s.reps = append(s.reps, -1) // the text end
	s.context = append(s.context, 0)
	for _, matcher := range matchers {
		for class, r := range s.reps {
			for form := range responseScreenForms {
				if matcher.form(form, r) {
					matcher.accepts[form][class/64] |= 1 << (class % 64)
				}
			}
		}
	}
	s.flags = make([][2]syntax.EmptyOp, len(s.neighbors)*len(s.reps))
	for i, before := range s.neighbors {
		for class, r := range s.reps {
			s.flags[i*len(s.reps)+class] = [2]syntax.EmptyOp{
				syntax.EmptyOpContext(before.raw, r) | syntax.EmptyOpContext(before.leet, responseScreenLeetRune(r)),
				syntax.EmptyOpContext(before.fold, responseScreenFoldRune(r)),
			}
		}
	}
	return true
}

func (s *responseScreen) class(r rune) uint8 {
	switch {
	case r < utf8.RuneSelf:
		return s.ascii[r]
	case r < responseScreenWideEnd:
		return s.wide[r-utf8.RuneSelf]
	}
	at, found := slices.BinarySearchFunc(s.above, r, func(x responseScreenRange, target rune) int { return cmp.Compare(x.start, target) })
	if !found {
		at--
	}
	return s.above[at].class
}

// assignLanes spreads the pattern families over the lanes. Expressions that
// wait through long gaps multiply the states of whatever shares their
// automaton, so they are spread by how many literal characters they can be in
// the middle of. The others only add up, and take the first lane together with
// the CJK expressions, which need columns nothing else does.
func (s *responseScreen) assignLanes(relaxed []*syntax.Regexp) (lanes [responseScreenLanes][]uint16) {
	type family struct {
		ids    []uint16
		weight int
	}
	byName := make(map[string]int)
	var families []family
	for id, tree := range relaxed {
		entry := uint16(id) // #nosec G115 -- bounded by newResponseScreen.
		gaps, literals := responseScreenGaps(tree)
		if gaps == 0 || responseScreenCJK(tree) {
			lanes[0] = append(lanes[0], entry)
			continue
		}
		at, ok := byName[s.entries[id].family]
		if !ok {
			at = len(families)
			byName[s.entries[id].family] = at
			families = append(families, family{})
		}
		families[at].ids = append(families[at].ids, entry)
		families[at].weight = max(families[at].weight, literals)
	}
	slices.SortStableFunc(families, func(a, b family) int { return b.weight - a.weight })
	var load [responseScreenLanes]int
	for _, f := range families {
		lane := 1
		for i := 2; i < len(load); i++ {
			if load[i] < load[lane] {
				lane = i
			}
		}
		lanes[lane] = append(lanes[lane], f.ids...)
		load[lane] += f.weight
	}
	return lanes
}

// responseScreenGaps counts the repetitions of a tree that most ASCII bytes
// continue, and its literal characters.
func responseScreenGaps(re *syntax.Regexp) (gaps, literals int) {
	switch re.Op {
	case syntax.OpLiteral:
		literals = len(re.Rune)
	case syntax.OpStar, syntax.OpPlus:
		barriers := responseRepeatBarriers(re.Sub[0])
		if bits.OnesCount64(barriers[0])+bits.OnesCount64(barriers[1]) < utf8.RuneSelf/2 {
			gaps = 1
		}
	}
	for _, sub := range re.Sub {
		g, l := responseScreenGaps(sub)
		gaps, literals = gaps+g, literals+l
	}
	return gaps, literals
}

func responseScreenCJK(re *syntax.Regexp) bool {
	if re.Op == syntax.OpLiteral && slices.ContainsFunc(re.Rune, func(r rune) bool { return r >= responseScreenCJKStart }) {
		return true
	}
	return slices.ContainsFunc(re.Sub, responseScreenCJK)
}

// exactLane builds the automaton of an entry's unrelaxed expressions on first
// use. Only a text the relaxed automata could not clear needs it.
func (s *responseScreen) exactLane(id uint16) *responseScreenLane {
	entry := &s.entries[id]
	entry.once.Do(func() {
		lane := newResponseScreenLane(s, true)
		for _, tree := range entry.exact {
			program, err := syntax.Compile(tree.Simplify())
			if err != nil || len(lane.insts)+len(program.Inst) > responseScreenMaxInst || !lane.add(program, entry.form, id) {
				return
			}
		}
		lane.finish()
		entry.lane = lane
	})
	return entry.lane
}

// provenKeys returns the raw pattern pipelines the screen proved empty when
// only the reported entries remain open.
func (s *responseScreen) provenKeys(form responseScreenForm, reported []uint16) map[responseNegativeKey]struct{} {
	if len(reported) == 0 {
		return s.negatives[form]
	}
	proven := make(map[responseNegativeKey]struct{}, len(s.keys[form]))
	for _, key := range s.keys[form] {
		if !slices.ContainsFunc(key.entries, func(id uint16) bool { return slices.Contains(reported, id) }) {
			proven[key.key] = struct{}{}
		}
	}
	// Two patterns can share a key only when they share every expression, so an
	// open pattern's key is never added by another one.
	return proven
}

func responseScreenShift(classes int) uint {
	return uint(bits.Len(uint(classes - 1))) // #nosec G115 -- a class count is small and positive.
}
