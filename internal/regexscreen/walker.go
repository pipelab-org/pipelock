// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package regexscreen

import "regexp/syntax"

// Walker owns the scratch space for one syntax program. Serialize calls to Move.
type Walker struct {
	prog           *syntax.Prog
	marks          []uint32
	generation     uint32
	stack, outputs []uint32
}

func NewWalker(prog *syntax.Prog) *Walker {
	return &Walker{prog: prog, marks: make([]uint32, len(prog.Inst))}
}

// EmptyOpContext distinguishes only text edges, newlines and ASCII word
// boundaries. The current rune itself must still be matched exactly.
func PreviousClass(r rune) rune {
	if r < 0 || r == '\n' {
		return r
	}
	if syntax.IsWordChar(r) {
		return 'a'
	}
	return ' '
}

// Move returns the next frontier (borrowed until the next call) and whether
// a match may already exist. Pass -1 for a missing neighbor at either edge.
func (p *Walker) Move(frontier []uint32, previous, next rune) ([]uint32, bool) {
	p.generation++
	if p.generation == 0 {
		clear(p.marks)
		p.generation++
	}
	// Start at every position so the check includes unanchored matches.
	p.stack = append(p.stack[:0], frontier...)
	// The start index addresses the instruction slice capped at compilation.
	p.stack = append(p.stack, uint32(p.prog.Start)) // #nosec G115 -- start is a validated instruction index.
	p.outputs = p.outputs[:0]
	assertions := syntax.EmptyOpContext(previous, next)

	for len(p.stack) > 0 {
		pc := p.stack[len(p.stack)-1]
		p.stack = p.stack[:len(p.stack)-1]
		if p.marks[pc] == p.generation {
			continue
		}
		p.marks[pc] = p.generation
		inst := &p.prog.Inst[pc]
		switch inst.Op {
		case syntax.InstAlt, syntax.InstAltMatch:
			p.stack = append(p.stack, inst.Out, inst.Arg)
		case syntax.InstCapture, syntax.InstNop:
			p.stack = append(p.stack, inst.Out)
		case syntax.InstEmptyWidth:
			if uint32(assertions)&inst.Arg == inst.Arg {
				p.stack = append(p.stack, inst.Out)
			}
		case syntax.InstRune, syntax.InstRune1:
			if next >= 0 && inst.MatchRune(next) {
				p.outputs = append(p.outputs, inst.Out)
			}
		case syntax.InstRuneAny:
			if next >= 0 {
				p.outputs = append(p.outputs, inst.Out)
			}
		case syntax.InstRuneAnyNotNL:
			if next >= 0 && next != '\n' {
				p.outputs = append(p.outputs, inst.Out)
			}
		case syntax.InstFail:
		default:
			return nil, true
		}
	}
	return p.outputs, false
}
