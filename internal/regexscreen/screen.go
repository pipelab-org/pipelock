// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

// Package regexscreen proves absence of matches for regexp.Compile expressions.
package regexscreen

import (
	"regexp"
	"regexp/syntax"
	"slices"
	"sync"
	"sync/atomic"
	"unicode/utf8"
)

// Screen belongs to one immutable regexp. Only instruction numbers and
// transitions are cached. No input strings or matched bytes are retained.
type Screen struct {
	budget *Budget
	re     *regexp.Regexp
	mu     sync.Mutex
	d      *machine
}

// Budget limits aggregate retained work for one scanner, independently
// of the number of configured expressions. Its zero value is ready for use.
type Budget struct{ used atomic.Int64 }

const maxBytes = 16 << 20

func (b *Budget) charge(size int) bool {
	for {
		used := b.used.Load()
		if int64(size) > maxBytes-used {
			return false
		}
		if b.used.CompareAndSwap(used, used+int64(size)) {
			return true
		}
	}
}

// New binds a screen to an immutable regexp.Compile expression.
func (b *Budget) New(re *regexp.Regexp) *Screen { return &Screen{re: re, budget: b} }

// Maybe returns true on uncertainty, including contention. Callers still use
// the original regexp for all matches, ordering and submatch offsets.
func (s *Screen) Maybe(re *regexp.Regexp, text string) bool {
	if s == nil || s.re != re || !s.mu.TryLock() {
		return true
	}
	defer s.mu.Unlock()
	if s.d == nil {
		s.d = s.budget.compile(re.String())
	}
	return s.d.run(text)
}

const (
	maxInst   = 16384
	maxStates = 256
	end       = 128
	unknown   = 0
	maybe     = 1
	start     = 2
)

type state struct {
	prev rune
	pcs  []uint32
	next [end + 1]uint16
}

type machine struct {
	budget *Budget
	walk   *Walker
	states []*state
}

func (b *Budget) compile(expr string) *machine {
	d := &machine{budget: b}
	tree, err := syntax.Parse(expr, syntax.Perl)
	if err != nil {
		return d
	}
	prog, err := syntax.Compile(tree.Simplify())
	if err != nil || len(prog.Inst) > maxInst {
		return d
	}
	// Include instruction backing storage, scratch vectors, rune tables
	// and the initial state. Charge each additional frontier separately.
	cost := 1024 + cap(prog.Inst)*96
	for _, inst := range prog.Inst {
		cost += cap(inst.Rune) * 4
	}
	if !b.charge(cost) {
		return d
	}
	d.walk = NewWalker(prog)
	d.states = []*state{nil, nil, {prev: -1}}
	return d
}

func (d *machine) run(text string) bool {
	if d.walk == nil {
		return true
	}
	id := uint16(start)
	for i := 0; i < len(text); {
		c := text[i]
		if c >= utf8.RuneSelf {
			r, size := utf8.DecodeRuneInString(text[i:])
			i += size
			out, possible := d.walk.Move(d.states[id].pcs, d.states[id].prev, r)
			if possible {
				return true
			}
			id = d.intern(PreviousClass(r), out)
			if id == maybe {
				return true
			}
			continue
		}
		i++
		n := d.states[id].next[c]
		if n == unknown {
			n = d.step(id, c)
		}
		if n == maybe {
			return true
		}
		id = n
	}
	n := d.states[id].next[end]
	if n == unknown {
		n = d.step(id, end)
	}
	return n == maybe
}

// The frontier contains destinations after consuming the last rune, before
// resolving assertions. Start a fresh search at every boundary including EOF.
// Captures and branch priority cannot affect existence in Go regexps.
func (d *machine) step(id uint16, c byte) uint16 {
	s := d.states[id]
	r := rune(c)
	if c == end {
		r = -1
	}
	out, possible := d.walk.Move(s.pcs, s.prev, r)
	if possible {
		s.next[c] = maybe
		return maybe
	}
	n := uint16(start)
	if c != end {
		n = d.intern(PreviousClass(r), out)
	}
	s.next[c] = n
	return n
}

func (d *machine) intern(r rune, out []uint32) uint16 {
	slices.Sort(out)
	out = slices.Compact(out)
	for i, s := range d.states[start:] {
		if s.prev == r && slices.Equal(s.pcs, out) {
			return uint16(i + start) // #nosec G115 -- bounded by maxStates.
		}
	}
	if len(d.states) >= maxStates || len(out) > 256 || !d.budget.charge(352+len(out)*4) {
		return maybe
	}
	id := uint16(len(d.states)) // #nosec G115 -- bounded by maxStates.
	d.states = append(d.states, &state{prev: r, pcs: slices.Clone(out)})
	return id
}
