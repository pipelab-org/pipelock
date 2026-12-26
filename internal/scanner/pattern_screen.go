// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"io"
	"regexp"
	"regexp/syntax"
	"slices"
	"strings"
	"unicode/utf8"
)

// patternScreen reads a normalized text once and names the patterns that could
// match in it. Two automata run side by side, one table lookup each per byte.
//
// The first looks for literals. A pattern whose every match starts with one of
// its literals is then tried at each place that literal occurs, with the
// pattern's own expression anchored there, so an ordinary word that happens to
// contain "asia" costs one short attempt.
//
// The second is one automaton for all patterns without such a literal. Counted
// repetitions are loosened until the table is small, so it may report a pattern
// that does not match, never the reverse.
//
// Neither decides a finding: every pattern named here is settled by the
// scanner's own matcher. The card class is left out; cleanCardRuns covers it.
type patternScreen struct {
	literals literalAutomaton[int]
	class    [256]int16 // literal alphabet: letters folded, unused bytes 0
	needles  []screenNeedle
	loose    []looseScreen
}

// screenNeedle lists what one literal stands for.
type screenNeedle struct {
	length int
	refuse bool // marks text the proof does not model
	leads  []leadingPattern
	others []*compiledPattern // the literal is somewhere in every match
}

// leadingPattern is a pattern whose matches all start with one of its literals.
type leadingPattern struct {
	pattern *compiledPattern
	body    *regexp.Regexp // the expression without its left boundary, anchored
}

// looseScreen is one automaton over loosened expressions.
type looseScreen struct {
	patterns []*compiledPattern
	exprs    []string
	next     []uint32 // next row offset, by row offset plus column; row 0 accepts
	column   [256]uint8
	start    uint32
	end      uint32 // column for the end of the text
}

const (
	screenLiteralWidth = 128
	// screenPatternStates bounds one loosened expression and screenMaxStates
	// the automaton of several, of which there are at most screenMaxLoose.
	screenPatternStates = 400
	screenMaxStates     = 4096
	screenMaxLoose      = 6
	// screenLeadSlack lets short views try a few places before settling.
	screenLeadSlack = 1 << 10
)

// screenState is where the automata stand between two parts of a text.
type screenState struct {
	literals uint32
	loose    [screenMaxLoose]uint32 // zero once the automaton accepted
}

// screenHit is a literal found in a text.
type screenHit struct{ end, needle int }

const screenImageNeedle = 0

// newPatternScreen returns nil when a pattern does not fit, and the caller keeps
// its slower check. WIF and IBAN rules are left to their own token checks.
func newPatternScreen(plan *receiptFragmentPlan, core, configured []*compiledPattern) *patternScreen {
	s := &patternScreen{literals: newLiteralAutomaton[int](screenLiteralWidth)}
	for b := 0x20; b < 0x7f; b++ {
		s.class[b] = receiptLowerASCIIValues[b]
	}
	ids := make(map[string]int)
	needle := func(text string) *screenNeedle {
		id, ok := ids[text]
		if !ok {
			id = len(s.needles)
			ids[text] = id
			s.needles = append(s.needles, screenNeedle{length: len(text)})
			s.literals.add(text, &s.class, id)
		}
		return &s.needles[id]
	}
	for _, text := range []string{dataImagePrefix, officialAWSExampleKey, officialAWSExampleSecret} {
		needle(strings.ToLower(text)).refuse = true // the image is screenImageNeedle
	}
	var all looseScreen
	for _, patterns := range [][]*compiledPattern{core, configured} {
		for _, p := range patterns {
			if p == nil || p.re == nil || p.keywords != nil {
				return nil
			}
			if p.genericCard || slices.Contains(plan.wifPatterns, p) || slices.Contains(plan.ibanRules, p) {
				continue
			}
			body := p.re
			if p.withoutLeftBoundary != nil {
				body = p.withoutLeftBoundary
			}
			anchors := extractRequiredLiteralAnchors(body.String())
			if len(anchors) == 0 || !printableLiterals(anchors) {
				for _, re := range []*regexp.Regexp{p.re, p.withoutLeftBoundary} {
					if re == nil {
						continue
					}
					expr, ok := loosenExpression(re.String())
					if !ok {
						return nil
					}
					all.patterns, all.exprs = append(all.patterns, p), append(all.exprs, expr)
				}
				continue
			}
			var anchored *regexp.Regexp
			if leadsWith(body.String(), anchors) {
				anchored = regexp.MustCompile("^(?:" + body.String() + ")")
			}
			for _, anchor := range anchors {
				if n := needle(anchor); anchored != nil {
					n.leads = append(n.leads, leadingPattern{p, anchored})
				} else {
					n.others = append(n.others, p)
				}
			}
		}
	}
	s.literals.build()
	if len(all.exprs) > 0 && !s.addLoose(all) || len(s.loose) > screenMaxLoose {
		return nil
	}
	return s
}

func printableLiterals(literals []string) bool {
	return !slices.ContainsFunc(literals, func(literal string) bool {
		return strings.ContainsFunc(literal, func(r rune) bool { return r < 0x20 || r > 0x7e })
	})
}

// leadsWith reports that every match of expr starts with one of literals, which
// are lowercase, and that expr reads nothing before its match that a search
// starting there would get wrong. A word boundary is fine: it holds at the start
// of a text wherever it holds inside one, because a literal starts there.
func leadsWith(expr string, literals []string) bool {
	tree, err := syntax.Parse(expr, syntax.Perl)
	if err != nil || readsBefore(tree) {
		return false
	}
	leading, _ := leadingLiteralAnchors(tree)
	return len(leading) != 0 && !slices.ContainsFunc(leading, func(text string) bool {
		return !slices.ContainsFunc(literals, func(literal string) bool { return strings.HasPrefix(strings.ToLower(text), literal) })
	})
}

func readsBefore(re *syntax.Regexp) bool {
	switch re.Op {
	case syntax.OpNoWordBoundary, syntax.OpBeginLine, syntax.OpBeginText:
		return true
	}
	return slices.ContainsFunc(re.Sub, readsBefore)
}

// loosenExpression returns an expression that matches everywhere expr does and
// whose automaton is small. Counting the first repetition is what makes one
// large, because every byte may start a new count, so that goes first.
func loosenExpression(expr string) (string, bool) {
	tree, err := syntax.Parse(expr, syntax.Perl)
	if err != nil {
		return "", false
	}
	for _, limit := range [][2]int{{17, 17}, {0, 17}, {0, 9}, {0, 4}, {0, 0}} {
		counted := false
		loose := loosenRepeats(tree, limit[0], limit[1], &counted).String()
		if dfa, ok := compileReceiptDFA("", loose, screenPatternStates); ok && len(dfa.states) > 0 {
			return loose, true
		}
	}
	return "", false
}

// loosenRepeats lowers the required count of repetitions: the first one on each
// path to at most first, later ones to at most rest.
func loosenRepeats(re *syntax.Regexp, first, rest int, counted *bool) *syntax.Regexp {
	out := *re
	out.Sub = make([]*syntax.Regexp, len(re.Sub))
	before, after := *counted, *counted
	for i, sub := range re.Sub {
		if re.Op == syntax.OpAlternate {
			*counted = before
		}
		out.Sub[i] = loosenRepeats(sub, first, rest, counted)
		after = after || *counted
	}
	*counted = after
	if re.Op == syntax.OpRepeat {
		limit := rest
		if !before {
			limit = first
		}
		if re.Min > limit || re.Max > limit {
			out.Min, out.Max = min(re.Min, limit), -1
		}
		*counted = true
	}
	return &out
}

// addLoose compiles one automaton for the expressions, or two of half each when
// together they need too many states.
func (s *patternScreen) addLoose(l looseScreen) bool {
	dfa, ok := compileReceiptDFA("", "(?:"+strings.Join(l.exprs, ")|(?:")+")", screenMaxStates)
	if !ok {
		return false
	}
	if len(dfa.states) == 0 {
		half := len(l.exprs) / 2
		return half > 0 && s.addLoose(looseScreen{patterns: l.patterns[:half], exprs: l.exprs[:half]}) &&
			s.addLoose(looseScreen{patterns: l.patterns[half:], exprs: l.exprs[half:]})
	}
	l.pack(dfa.states)
	s.loose = append(s.loose, l)
	return true
}

// pack merges columns no state tells apart. A character outside ASCII is read as
// U+FFFD at its first byte, and its other bytes leave the state alone.
func (l *looseScreen) pack(states [][receiptDFAColumns]uint16) {
	known := make(map[string]uint8)
	var sources []int
	place := func(c int) uint8 {
		key := make([]byte, 0, 2*len(states))
		for _, state := range states {
			key = append(key, byte(state[c]&0xff), byte(state[c]>>8))
		}
		at, ok := known[string(key)]
		if !ok {
			at = uint8(len(sources) & 0xff)
			known[string(key)] = at
			sources = append(sources, c)
		}
		return at
	}
	for c := 0x20; c < 0x7f; c++ {
		l.column[c] = place(c)
	}
	foreign := place(receiptDFAReplace)
	l.end = uint32(place(receiptDFAEnd))
	stay := uint8(len(sources) & 0xff)
	for b := range 256 {
		switch {
		case b >= 0xc0:
			l.column[b] = foreign
		case b < 0x20 || b >= 0x7f:
			l.column[b] = stay
		}
	}
	width := uint32(stay) + 1
	row := func(state uint16) uint32 {
		if state == receiptDFAMaybe {
			return 0
		}
		return uint32(state) * width
	}
	for id := range states {
		if id < int(receiptDFAStart) {
			l.next = append(l.next, make([]uint32, width)...)
			continue
		}
		for _, c := range sources {
			l.next = append(l.next, row(states[id][c]))
		}
		l.next = append(l.next, row(uint16(id&0xffff)))
	}
	l.start = row(receiptDFAStart)
}

// read continues from state at over text and returns the state after it.
func (l *looseScreen) read(text string, at uint32) uint32 {
	next := l.next
	for i := 0; i < len(text) && at != 0; i++ {
		at = next[at+uint32(l.column[text[i]])]
	}
	return at
}

// start is the state before a text.
func (s *patternScreen) start() (state screenState) {
	for i := range s.loose {
		state.loose[i] = s.loose[i].start
	}
	return state
}

// read continues over text, which is normalized: printable ASCII and characters
// outside ASCII. It returns the literals in it and moves state on.
func (s *patternScreen) read(text string, state *screenState) (hits []screenHit) {
	at := state.literals
	for i := range len(text) {
		if at = s.literals.step(at, s.class[text[i]]); at&literalAutomatonOutBit == 0 {
			continue
		}
		for _, id := range s.literals.out[at&literalAutomatonStateMask] {
			hits = append(hits, screenHit{i + 1, id})
		}
	}
	state.literals = at & literalAutomatonStateMask
	for i := range s.loose {
		state.loose[i] = s.loose[i].read(text, state.loose[i])
	}
	return hits
}

// accepted says which of the loosened automata accept a text that ends in state.
func (s *patternScreen) accepted(state *screenState) (loose [screenMaxLoose]bool) {
	for i := range s.loose {
		at := state.loose[i]
		loose[i] = at == 0 || s.loose[i].next[at+s.loose[i].end] == 0
	}
	return loose
}

// leadReader hands a text to an expression and counts what it reads. It ends early
// when the pattern has used up its allowance.
type leadReader struct {
	text     string
	at, stop int
}

func (r *leadReader) ReadRune() (rune, int, error) {
	if r.at >= len(r.text) || r.at >= r.stop {
		return 0, 0, io.EOF
	}
	c, size := utf8.DecodeRuneInString(r.text[r.at:])
	r.at += size
	return c, size, nil
}

// clean reports that nothing read found in view is a finding of a pattern. With
// images the caller knows that the scan leaves an inline image in view as it is.
// finding judges one place where a leading pattern's expression matches; settle
// judges a pattern over the whole view and is called at most once for each.
//
// An expression tried at one place mostly stops after a few characters, but it may
// read to the end of the view, and a text may repeat such places without end. So
// the tries of one pattern together read about one view. After that the pattern is
// settled over the whole view, in one pass.
func (s *patternScreen) clean(view string, hits []screenHit, loose [screenMaxLoose]bool, images bool, finding func(p *compiledPattern, start, end int) bool, settle func(p *compiledPattern) bool) bool {
	var settled []*compiledPattern
	once := func(p *compiledPattern) bool {
		if slices.Contains(settled, p) {
			return true
		}
		settled = append(settled, p)
		return settle(p)
	}
	var reader leadReader
	spent := make(map[*compiledPattern]int)
	leads := func(p *compiledPattern, body *regexp.Regexp, start int) bool {
		allowance := len(view) + screenLeadSlack - spent[p]
		reader = leadReader{text: view[start:], stop: allowance}
		loc := body.FindReaderIndex(&reader)
		spent[p] += reader.at
		if reader.at >= allowance {
			return true // not decided here
		}
		if loc == nil {
			return false
		}
		spent[p] += loc[1] // finding reads the match again
		return finding(p, start, start+loc[1])
	}
	for _, hit := range hits {
		n := &s.needles[hit.needle]
		if n.refuse && (!images || hit.needle != screenImageNeedle) {
			return false
		}
		start := hit.end - n.length
		for _, lead := range n.leads {
			if slices.Contains(settled, lead.pattern) {
				continue
			}
			if leads(lead.pattern, lead.body, start) && !once(lead.pattern) {
				return false
			}
		}
		for _, p := range n.others {
			if !once(p) {
				return false
			}
		}
	}
	for i := range s.loose {
		if !loose[i] {
			continue
		}
		for _, p := range s.loose[i].patterns {
			if !once(p) {
				return false
			}
		}
	}
	return true
}
