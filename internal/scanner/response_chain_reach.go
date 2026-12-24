// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"regexp/syntax"
	"slices"
	"unicode/utf8"
)

// A responseReach bounds how far one part of an expression can consume from a
// given place in a text. A width measured over the whole text multiplies its
// longest run by every repetition that could contain one, which soon exceeds
// any useful bound. The reach walks the part over the text at hand instead.
//
// Every step ignores whether the text matches and only moves forward as far as
// any match could. A step from a later place never ends earlier than one from
// an earlier place: one rune forward, the end of the current run, and any
// sequence or maximum of such steps all keep that order. So wherever a match
// ends one part, the reach of the next part from the furthest such end covers
// it, and the reach of a sequence covers every match of the sequence.
type responseReach struct {
	op    syntax.Op // OpAnyChar, OpStar, OpRepeat, OpConcat or OpAlternate
	count int       // runes of OpAnyChar, repetitions of OpRepeat
	subs  []*responseReach
	// barriers are the ASCII bytes no repetition can consume. An unbounded
	// repetition ends at the first one.
	barriers asciiByteSet
}

func newResponseReach(tree *syntax.Regexp) *responseReach {
	switch tree.Op {
	case syntax.OpNoMatch, syntax.OpEmptyMatch, syntax.OpBeginLine, syntax.OpEndLine,
		syntax.OpBeginText, syntax.OpEndText, syntax.OpWordBoundary, syntax.OpNoWordBoundary:
		return nil
	case syntax.OpLiteral:
		if len(tree.Rune) == 0 {
			return nil
		}
		return &responseReach{op: syntax.OpAnyChar, count: len(tree.Rune)}
	case syntax.OpCharClass, syntax.OpAnyChar, syntax.OpAnyCharNotNL:
		return &responseReach{op: syntax.OpAnyChar, count: 1}
	case syntax.OpCapture, syntax.OpQuest:
		return newResponseReach(tree.Sub[0])
	case syntax.OpConcat, syntax.OpAlternate:
		var all *responseReach
		for _, sub := range tree.Sub {
			if tree.Op == syntax.OpConcat {
				all = all.then(newResponseReach(sub))
			} else {
				all = all.or(newResponseReach(sub))
			}
		}
		return all
	case syntax.OpStar, syntax.OpPlus, syntax.OpRepeat:
		sub := newResponseReach(tree.Sub[0])
		if sub == nil {
			return nil
		}
		if tree.Op == syntax.OpRepeat && tree.Max >= 0 {
			if sub.op == syntax.OpAnyChar {
				return &responseReach{op: syntax.OpAnyChar, count: sub.count * tree.Max}
			}
			return &responseReach{op: syntax.OpRepeat, count: tree.Max, subs: []*responseReach{sub}}
		}
		return &responseReach{op: syntax.OpStar, barriers: responseRepeatBarriers(tree.Sub[0])}
	default:
		return &responseReach{op: syntax.OpStar} // no barrier: the text end
	}
}

// then returns the reach of r followed by next. A nil reach consumes nothing.
func (r *responseReach) then(next *responseReach) *responseReach {
	switch {
	case r == nil:
		return next
	case next == nil:
		return r
	case r.op == syntax.OpAnyChar && next.op == syntax.OpAnyChar:
		return &responseReach{op: syntax.OpAnyChar, count: r.count + next.count}
	}
	return &responseReach{op: syntax.OpConcat, subs: slices.Concat(r.parts(syntax.OpConcat), next.parts(syntax.OpConcat))}
}

// or returns the reach of whichever part gets further. Each part may also be
// absent, which a reach allows anyway.
func (r *responseReach) or(other *responseReach) *responseReach {
	switch {
	case r.covers(other):
		return r
	case other.covers(r):
		return other
	}
	return &responseReach{op: syntax.OpAlternate, subs: slices.Concat(r.parts(syntax.OpAlternate), other.parts(syntax.OpAlternate))}
}

func (r *responseReach) parts(op syntax.Op) []*responseReach {
	if r.op == op {
		return r.subs
	}
	return []*responseReach{r}
}

// covers reports that r gets at least as far as other from every place,
// because r is a longer run of runes or starts with one.
func (r *responseReach) covers(other *responseReach) bool {
	if other == nil || r == nil {
		return other == nil
	}
	if r == other {
		return true
	}
	first := r
	if r.op == syntax.OpConcat {
		first = r.subs[0]
	}
	return other.op == syntax.OpAnyChar && first.op == syntax.OpAnyChar && first.count >= other.count
}

// responseReachWalk evaluates reaches on one text.
type responseReachWalk struct {
	text string
	// left is what remains of the allowance for the current pattern. Once it
	// is spent, nothing is narrowed any more. Matching the whole text costs a
	// pattern far more than this much planning, so each gets its own.
	allowance, left int
	// runs holds the run found last for each barrier set. Places are asked
	// for in order, so consecutive questions mostly fall in the same run.
	runs map[asciiByteSet][2]int
}

func newResponseReachWalk(text string) *responseReachWalk {
	allowance := 1<<16 + 2*len(text)
	return &responseReachWalk{text: text, allowance: allowance, left: allowance, runs: make(map[asciiByteSet][2]int)}
}

// end returns the furthest place r can consume to from at, or limit when that
// is not further. It reports false when the allowance ran out, in which case
// the place is unknown.
func (w *responseReachWalk) end(r *responseReach, at, limit int) (int, bool) {
	if r == nil {
		return min(at, limit), true
	}
	at = w.advance(r, at, limit)
	return min(at, limit), w.left > 0
}

func (w *responseReachWalk) advance(r *responseReach, at, limit int) int {
	if w.left--; w.left <= 0 || at >= limit {
		return at
	}
	switch r.op {
	case syntax.OpAnyChar:
		w.left -= r.count / 16
		for range r.count {
			if at >= len(w.text) {
				break
			}
			if w.text[at] < utf8.RuneSelf {
				at++
				continue
			}
			_, size := utf8.DecodeRuneInString(w.text[at:])
			at += size
		}
	case syntax.OpStar:
		at = w.run(r.barriers, at)
	case syntax.OpRepeat:
		for range r.count {
			next := w.advance(r.subs[0], at, limit)
			if next == at || next >= limit || w.left <= 0 {
				return next
			}
			at = next
		}
	case syntax.OpConcat:
		for _, sub := range r.subs {
			at = w.advance(sub, at, limit)
		}
	case syntax.OpAlternate:
		furthest := at
		for _, sub := range r.subs {
			furthest = max(furthest, w.advance(sub, at, limit))
		}
		at = furthest
	}
	return at
}

// run returns the first barrier at or after at, or the text end.
func (w *responseReachWalk) run(barriers asciiByteSet, at int) int {
	if known, ok := w.runs[barriers]; ok && known[0] <= at && at <= known[1] {
		return known[1]
	}
	end := at
	if barriers == (asciiByteSet{}) {
		end = len(w.text)
	}
	for end < len(w.text) && (w.text[end] >= utf8.RuneSelf || !barriers.has(w.text[end])) {
		end++
	}
	w.left -= (end - at) / 16
	w.runs[barriers] = [2]int{at, end}
	return end
}
