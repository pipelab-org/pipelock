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
	d      atomic.Pointer[machine]
	mu     sync.Mutex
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
	if s == nil || s.re != re {
		return true
	}
	if d := s.d.Load(); d != nil {
		if result, ok := d.runFast(text); ok {
			return result
		}
	}
	if !s.mu.TryLock() {
		return true
	}
	defer s.mu.Unlock()
	d := s.d.Load()
	if d == nil {
		d = s.budget.compile(re.String())
		s.d.Store(d)
	}
	return d.run(text)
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
	next [end + 1]atomic.Uint32
}

type machine struct {
	budget *Budget
	walk   *Walker
	count  int
	states *[maxStates]atomic.Pointer[state]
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
	// Include instruction backing storage, scratch vectors, rune tables,
	// state pointer table and the initial state. Charge each additional frontier separately.
	cost := 1024 + maxStates*8 + cap(prog.Inst)*96
	for _, inst := range prog.Inst {
		cost += cap(inst.Rune) * 4
	}
	if !b.charge(cost) {
		return d
	}
	d.walk = NewWalker(prog)
	d.states = new([maxStates]atomic.Pointer[state])
	d.states[start].Store(&state{prev: -1})
	d.count = start + 1
	return d
}

// runFast executes cached ASCII transitions without taking Screen.mu.
// Every published state pointer is stored before any transition targeting its
// ID is written, so a non-zero ID >= start guarantees a non-nil state.
func (d *machine) runFast(text string) (bool, bool) {
	if d.walk == nil {
		return true, true
	}
	cur := d.states[start].Load()
	for i := range len(text) {
		c := text[i]
		if c >= utf8.RuneSelf {
			return false, false
		}
		n := cur.next[c].Load()
		if n == unknown {
			return false, false
		}
		if n == maybe {
			return true, true
		}
		cur = d.states[n].Load()
	}
	n := cur.next[end].Load()
	if n == unknown {
		return false, false
	}
	return n == maybe, true
}

func (d *machine) run(text string) bool {
	if d.walk == nil {
		return true
	}
	id := uint32(start)
	for i := 0; i < len(text); {
		c := text[i]
		if c >= utf8.RuneSelf {
			r, size := utf8.DecodeRuneInString(text[i:])
			i += size
			st := d.states[id].Load()
			out, possible := d.walk.Move(st.pcs, st.prev, r)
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
		st := d.states[id].Load()
		n := st.next[c].Load()
		if n == unknown {
			n = d.step(st, c)
		}
		if n == maybe {
			return true
		}
		id = n
	}
	st := d.states[id].Load()
	n := st.next[end].Load()
	if n == unknown {
		n = d.step(st, end)
	}
	return n == maybe
}

// The frontier contains destinations after consuming the last rune, before
// resolving assertions. Start a fresh search at every boundary including EOF.
// Captures and branch priority cannot affect existence in Go regexps.
func (d *machine) step(s *state, c byte) uint32 {
	r := rune(c)
	if c == end {
		r = -1
	}
	out, possible := d.walk.Move(s.pcs, s.prev, r)
	if possible {
		s.next[c].Store(maybe)
		return maybe
	}
	n := uint32(start)
	if c != end {
		n = d.intern(PreviousClass(r), out)
	}
	s.next[c].Store(n)
	return n
}

func (d *machine) intern(r rune, out []uint32) uint32 {
	slices.Sort(out)
	out = slices.Compact(out)
	for id := start; id < d.count; id++ {
		s := d.states[id].Load()
		if s.prev == r && slices.Equal(s.pcs, out) {
			return uint32(id) // #nosec G115 -- bounded by maxStates.
		}
	}
	if d.count >= maxStates || len(out) > 256 || !d.budget.charge(608+len(out)*4) {
		return maybe
	}
	id := d.count
	d.states[id].Store(&state{prev: r, pcs: slices.Clone(out)})
	d.count++
	return uint32(id) // #nosec G115 -- bounded by maxStates.
}
