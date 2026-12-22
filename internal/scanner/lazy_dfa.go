// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"encoding/binary"
	"regexp/syntax"
	"unicode/utf8"

	"github.com/luckyPipewrench/pipelock/internal/regexscreen"
)

// lazyDFAMaxStates bounds one lazily built automaton at about 1 MiB. Ordinary
// text visits a few dozen states; an automaton that fills up starts over.
const lazyDFAMaxStates = 4096

// lazyDFA is a receiptAlwaysDFA whose states are built as texts reach them, for
// patterns whose counted repetitions make the whole table too large. One text
// scan owns it at a time.
type lazyDFA struct {
	owner  *lazyDFAs
	walker *regexscreen.Walker
	states [][receiptDFAColumns]uint16
	nodes  []lazyDFANode
	ids    map[lazyDFAKey]uint16
}

type lazyDFANode struct {
	prev rune
	pcs  []uint32
}

type lazyDFAKey struct {
	prev rune
	pcs  string
}

// lazyDFAs holds the automata one text scan uses.
type lazyDFAs struct {
	byProg map[*syntax.Prog]*lazyDFA
	resets int // how often an automaton filled up and started over
}

func (l *lazyDFAs) automaton(prog *syntax.Prog) *lazyDFA {
	d := l.byProg[prog]
	if d == nil {
		d = &lazyDFA{walker: regexscreen.NewWalker(prog), owner: l}
		d.reset()
		if l.byProg == nil {
			l.byProg = make(map[*syntax.Prog]*lazyDFA)
		}
		l.byProg[prog] = d
	}
	return d
}

// rejects reports that prog's pattern cannot match anywhere in view, which
// holds only ASCII and U+FFFD.
func (l *lazyDFAs) rejects(prog *syntax.Prog, view string) bool {
	if prog == nil {
		return false
	}
	d := l.automaton(prog)
	state := receiptDFAStart
	for _, r := range view {
		column := int(r)
		if r >= utf8.RuneSelf {
			column = receiptDFAReplace
		}
		next := d.states[state][column]
		if next == receiptDFAUnknown {
			next = d.step(state, r, column)
		}
		if next == receiptDFAMaybe {
			return false
		}
		state = next
	}
	if d.states[state][receiptDFAEnd] == receiptDFAUnknown {
		return d.step(state, -1, receiptDFAEnd) != receiptDFAMaybe
	}
	return d.states[state][receiptDFAEnd] != receiptDFAMaybe
}

func (d *lazyDFA) reset() {
	d.states = make([][receiptDFAColumns]uint16, receiptDFAStart+1, 64)
	d.nodes = make([]lazyDFANode, receiptDFAStart+1, 64)
	d.nodes[receiptDFAStart] = lazyDFANode{prev: -1}
	d.ids = map[lazyDFAKey]uint16{{prev: -1}: receiptDFAStart}
}

// step fills one transition and returns its target.
func (d *lazyDFA) step(state uint16, c rune, column int) uint16 {
	from := d.nodes[state]
	pcs, possible := d.walker.Move(from.pcs, from.prev, c)
	if possible {
		d.states[state][column] = receiptDFAMaybe
		return receiptDFAMaybe
	}
	if c < 0 {
		d.states[state][column] = receiptDFAStart
		return receiptDFAStart
	}
	packed := make([]byte, len(pcs)*4)
	for i, pc := range pcs {
		binary.LittleEndian.PutUint32(packed[i*4:], pc)
	}
	key := lazyDFAKey{prev: regexscreen.PreviousClass(c), pcs: string(packed)}
	id, known := d.ids[key]
	if !known {
		node := lazyDFANode{prev: key.prev, pcs: append([]uint32(nil), pcs...)}
		full := len(d.nodes) >= lazyDFAMaxStates
		if full {
			d.reset()
			d.owner.resets++
		}
		id = uint16(len(d.nodes) & 0xffff)
		d.ids[key] = id
		d.nodes = append(d.nodes, node)
		d.states = append(d.states, [receiptDFAColumns]uint16{})
		if full {
			return id // the old state is gone
		}
	}
	d.states[state][column] = id
	return id
}

// advance runs prog's automaton over piece from an earlier state of the same
// use. It fails when the pattern may match, and when the automaton started
// over, because the caller's states then mean nothing.
func (l *lazyDFAs) advance(prog *syntax.Prog, state uint16, piece string) (uint16, bool) {
	if prog == nil {
		return 0, false
	}
	d := l.automaton(prog)
	resets := l.resets
	for _, r := range piece {
		column := int(r)
		if r >= utf8.RuneSelf {
			column = receiptDFAReplace
		}
		next := d.states[state][column]
		if next == receiptDFAUnknown {
			if next = d.step(state, r, column); l.resets != resets {
				return 0, false
			}
		}
		if next == receiptDFAMaybe {
			return 0, false
		}
		state = next
	}
	return state, true
}

// ends reports that no match completes at the end of a text in this state.
func (l *lazyDFAs) ends(prog *syntax.Prog, state uint16) bool {
	d := l.automaton(prog)
	if d.states[state][receiptDFAEnd] == receiptDFAUnknown {
		return d.step(state, -1, receiptDFAEnd) != receiptDFAMaybe
	}
	return d.states[state][receiptDFAEnd] != receiptDFAMaybe
}
