// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"encoding/binary"
	"regexp/syntax"
	"slices"
	"sync"
	"sync/atomic"
	"unicode/utf8"
)

// A transition holds the row of the next state plus one of these marks. Zero
// means the transition has not been built.
const (
	responseScreenOrdinary = 1 << 31 // no expression matches here
	responseScreenAccept   = 1 << 30 // some expression may match here
	responseScreenRow      = responseScreenAccept - 1
)

const (
	// The lanes of a screen share one limit, because how many states each
	// needs depends on its patterns and on the text. Once it is reached, a lane
	// that holds a fair part of it starts over when it needs another state. A scan
	// in progress may keep one earlier generation of each lane until it ends.
	responseScreenBytes      = 16 << 20
	responseScreenExactBytes = 512 << 10
	responseScreenNodeBytes  = 128 // a state's own bookkeeping
	responseScreenFirstRows  = 32
	// responseScreenMaxReports bounds the accepting positions one text visits
	// off the fast path, and responseScreenMaxOpen the entries it reports. Text
	// beyond either is dense in pattern words and goes to the ordinary matcher.
	responseScreenMaxReports = 1024
	responseScreenMaxOpen    = 16
	// Building a transition costs about as much as walking a thousand bytes.
	// The allowance keeps a text that needs a new one on every byte from
	// spending much more here than its ordinary scan costs. What such a text
	// did build stays, so repeated ones get further.
	responseScreenBaseSteps    = 6144
	responseScreenBytesPerStep = 8
)

// responseScreenWork is the scratch and the building allowance shared by the
// walks of one response scan.
type responseScreenWork struct {
	screen *responseScreen
	steps  int // transitions the scan may still build
	read   int // bytes walked, not counting remembered ones
	memo   responseChunkMemo
}

type responseScreenInst struct {
	op       syntax.InstOp
	form     responseScreenForm
	entry    uint16
	empty    syntax.EmptyOp
	out, arg uint32
	accepts  *[4]uint64
}

// A lane is one automaton over a group of expressions. Its states are sets of
// instructions reached by some text; they are built when a text first needs
// them and shared by later texts. Like regexscreen, it retains instruction
// numbers only, never input bytes.
type responseScreenLane struct {
	screen *responseScreen
	exact  bool
	insts  []responseScreenInst
	starts []uint32

	// Most classes differ only for a few expressions. Each lane keeps one
	// column per group of classes its own instructions tell apart.
	columns []uint8 // by class
	ascii   [utf8.RuneSelf]uint8
	reps    []uint8 // one class of each column
	shift   uint

	current atomic.Pointer[responseScreenStates]

	mu         sync.Mutex
	begin      []*responseScreenFront // by neighbor and column
	marks      []uint32
	generation uint32
	stack, out []uint32
	reported   []uint16
	key        []byte
}

type responseScreenFront struct {
	out      []uint32
	reported []uint16
}

// responseScreenStates is one generation of a lane's states. Rows only gain
// transitions. A walk keeps the generation it started in valid by holding it.
type responseScreenStates struct {
	rows  atomic.Pointer[[]uint32]
	nodes []responseScreenNode // guarded by the lane, like the rest
	bytes int
	ids   map[string]uint32
	// reports lists the entries reported by each accepting transition.
	reports map[uint32][]uint16
}

type responseScreenNode struct {
	neighbor uint8
	pcs      []uint32
}

func newResponseScreenLane(s *responseScreen, exact bool) *responseScreenLane {
	return &responseScreenLane{screen: s, exact: exact}
}

// finish groups the classes into columns once every program is added.
func (l *responseScreenLane) finish() {
	s := l.screen
	var used []*[4]uint64
	seen := make(map[*[4]uint64]struct{})
	for i := range l.insts {
		if accepts := l.insts[i].accepts; accepts != nil {
			if _, ok := seen[accepts]; !ok {
				seen[accepts] = struct{}{}
				used = append(used, accepts)
			}
		}
	}
	end := len(s.reps) - 1
	byBehavior := make(map[string]uint8)
	behavior := make([]byte, len(used)+1)
	l.columns = make([]uint8, len(s.reps))
	for class := range s.reps {
		for i, accepts := range used {
			behavior[i] = byte(accepts[class/64] >> (class % 64) & 1)
		}
		behavior[len(used)] = s.context[class]
		column, ok := byBehavior[string(behavior)]
		if !ok || class == end { // the text end has its own column
			column = uint8(len(l.reps)) // #nosec G115 -- at most one per class.
			byBehavior[string(behavior)] = column
			l.reps = append(l.reps, uint8(class)) // #nosec G115 -- bounded by responseScreenMaxClasses.
		}
		l.columns[class] = column
	}
	for b := range l.ascii {
		l.ascii[b] = l.columns[s.ascii[b]]
	}
	l.shift = responseScreenShift(len(l.reps))
}

// add appends one program. It reports false when the program uses a rune test
// the class table was not built for.
func (l *responseScreenLane) add(program *syntax.Prog, form responseScreenForm, entry uint16) bool {
	base := uint32(len(l.insts)) // #nosec G115 -- bounded by responseScreenMaxInst.
	for i := range program.Inst {
		inst := &program.Inst[i]
		next := responseScreenInst{op: inst.Op, form: form, entry: entry, out: base + inst.Out, arg: base + inst.Arg}
		switch {
		case inst.Op == syntax.InstEmptyWidth:
			next.empty = syntax.EmptyOp(inst.Arg) // #nosec G115 -- an empty-width argument is an EmptyOp.
		case responseScreenConsumes(inst):
			matcher := l.screen.matchers[responseScreenMatcherKey(inst)]
			if matcher == nil {
				return false
			}
			next.op, next.accepts = syntax.InstRune, &matcher.accepts[form]
		}
		l.insts = append(l.insts, next)
	}
	l.starts = append(l.starts, base+uint32(program.Start)) // #nosec G115 -- bounded by responseScreenMaxInst.
	return true
}

// states returns the current generation, creating the first one.
func (l *responseScreenLane) states() *responseScreenStates {
	if states := l.current.Load(); states != nil {
		return states
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if states := l.current.Load(); states != nil {
		return states
	}
	l.marks = make([]uint32, len(l.insts))
	l.begin = make([]*responseScreenFront, len(l.screen.neighbors)*len(l.reps))
	return l.renew()
}

// full reports whether the lane must start over to keep another state.
func (l *responseScreenLane) full(states *responseScreenStates) bool {
	if l.exact {
		return states.bytes >= l.screen.exactLimit
	}
	return l.screen.used.Load() >= int64(l.screen.limit) && states.bytes >= l.screen.limit/(2*responseScreenLanes)
}

func (l *responseScreenLane) renew() *responseScreenStates {
	if old := l.current.Load(); old != nil && !l.exact {
		l.screen.used.Add(-int64(old.bytes))
	}
	states := &responseScreenStates{ids: make(map[string]uint32), reports: make(map[uint32][]uint16)}
	rows := make([]uint32, responseScreenFirstRows<<l.shift)
	states.rows.Store(&rows)
	l.intern(states, 0, nil) // state 0 is the text start
	l.current.Store(states)
	return states
}

// follow takes every path from the stack to the instructions that consume
// class, appends where they lead, and records the entries that match before
// it is consumed.
func (l *responseScreenLane) follow(flags *[2]syntax.EmptyOp, class uint8) {
	l.generation++
	if l.generation == 0 {
		clear(l.marks)
		l.generation++
	}
	word, bit := class/64, uint64(1)<<(class%64)
	for len(l.stack) > 0 {
		pc := l.stack[len(l.stack)-1]
		l.stack = l.stack[:len(l.stack)-1]
		if l.marks[pc] == l.generation {
			continue
		}
		l.marks[pc] = l.generation
		inst := &l.insts[pc]
		switch inst.op {
		case syntax.InstAlt, syntax.InstAltMatch:
			l.stack = append(l.stack, inst.out, inst.arg)
		case syntax.InstCapture, syntax.InstNop:
			l.stack = append(l.stack, inst.out)
		case syntax.InstEmptyWidth:
			if inst.empty&^flags[inst.form] == 0 {
				l.stack = append(l.stack, inst.out)
			}
		case syntax.InstMatch:
			l.reported = append(l.reported, inst.entry)
		case syntax.InstRune:
			if inst.accepts[word]&bit != 0 {
				l.out = append(l.out, inst.out)
			}
		}
	}
}

// step returns the transition of a state on a class, building it if needed.
// The caller continues in the returned generation, which differs from the
// given one when that was full.
func (l *responseScreenLane) step(states *responseScreenStates, row uint32, class uint8, work *responseScreenWork) (*responseScreenStates, uint32, []uint16) {
	l.mu.Lock()
	defer l.mu.Unlock()
	column := l.columns[class]
	at := row | uint32(column)
	if next := atomic.LoadUint32(&(*states.rows.Load())[at]); next != 0 {
		return states, next, states.reports[at]
	}
	work.steps--
	node := &states.nodes[row>>l.shift]
	classes := len(l.screen.reps)
	flags := &l.screen.flags[int(node.neighbor)*classes+int(class)]
	slot := int(node.neighbor)*len(l.reps) + int(column)
	begin := l.begin[slot]
	if begin == nil {
		// Every state also starts all expressions again at this position.
		l.stack, l.out, l.reported = append(l.stack[:0], l.starts...), l.out[:0], l.reported[:0]
		l.follow(flags, class)
		slices.Sort(l.out)
		slices.Sort(l.reported)
		begin = &responseScreenFront{out: slices.Clone(slices.Compact(l.out)), reported: slices.Clone(slices.Compact(l.reported))}
		l.begin[slot] = begin
	}
	l.stack, l.out, l.reported = append(l.stack[:0], node.pcs...), append(l.out[:0], begin.out...), append(l.reported[:0], begin.reported...)
	l.follow(flags, class)
	target, mark := uint32(0), uint32(responseScreenOrdinary)
	if int(class) != classes-1 { // nothing follows the text end
		slices.Sort(l.out)
		l.out = slices.Compact(l.out)
		neighbor := l.screen.context[class]
		id, known := l.lookup(states, neighbor)
		if !known {
			if current := l.current.Load(); states != current || l.full(current) {
				// Leave the old generation to the walks still holding it. Only
				// the current one grows, so the limit counts every state once.
				if states = current; l.full(states) {
					states = l.renew()
				}
				id, known = l.lookup(states, neighbor)
				if !known {
					id = l.intern(states, neighbor, l.out)
				}
				if len(l.reported) == 0 {
					return states, id<<l.shift | responseScreenOrdinary, nil
				}
				slices.Sort(l.reported)
				return states, id<<l.shift | responseScreenAccept, slices.Clone(slices.Compact(l.reported))
			}
			id = l.intern(states, neighbor, l.out)
		}
		target = id << l.shift
	}
	if len(l.reported) != 0 {
		slices.Sort(l.reported)
		mark = responseScreenAccept
		states.reports[at] = slices.Clone(slices.Compact(l.reported))
	}
	atomic.StoreUint32(&(*states.rows.Load())[at], target|mark)
	return states, target | mark, states.reports[at]
}

// lookup finds the state for the frontier in l.out.
func (l *responseScreenLane) lookup(states *responseScreenStates, neighbor uint8) (uint32, bool) {
	l.key = append(l.key[:0], neighbor)
	for _, pc := range l.out {
		l.key = binary.LittleEndian.AppendUint32(l.key, pc)
	}
	id, ok := states.ids[string(l.key)]
	return id, ok
}

func (l *responseScreenLane) intern(states *responseScreenStates, neighbor uint8, pcs []uint32) uint32 {
	id := uint32(len(states.nodes)) // #nosec G115 -- bounded by the byte limits.
	size := 4<<l.shift + 8*len(pcs) + responseScreenNodeBytes
	states.bytes += size
	if !l.exact {
		l.screen.used.Add(int64(size))
	}
	l.key = append(l.key[:0], neighbor)
	for _, pc := range pcs {
		l.key = binary.LittleEndian.AppendUint32(l.key, pc)
	}
	states.ids[string(l.key)] = id
	states.nodes = append(states.nodes, responseScreenNode{neighbor: neighbor, pcs: slices.Clone(pcs)})
	if rows := *states.rows.Load(); int(id)<<l.shift >= len(rows) {
		// Walks may keep reading the old rows. They miss later transitions
		// there and find them again through step.
		grown := make([]uint32, 2*len(rows))
		copy(grown, rows) // writers hold the lane, so plain reads are safe
		states.rows.Store(&grown)
	}
	return id
}

// responseScreenWalk is one text's position in every lane. The text can arrive
// in pieces.
type responseScreenWalk struct {
	screen *responseScreen
	work   *responseScreenWork
	states [responseScreenLanes]*responseScreenStates
	rows   [responseScreenLanes]uint32
}

// responseScreenReport collects the entries that may match.
type responseScreenReport struct {
	entries [responseScreenMaxOpen]uint16
	count   int
	visits  int
}

// add records an entry. It reports false when there are too many.
func (r *responseScreenReport) add(id uint16) bool {
	if slices.Contains(r.entries[:r.count], id) {
		return true
	}
	if r.count == len(r.entries) {
		return false
	}
	r.entries[r.count] = id
	r.count++
	return true
}

func (r *responseScreenReport) merge(other *responseScreenReport) bool {
	for _, id := range other.entries[:other.count] {
		if !r.add(id) {
			return false
		}
	}
	r.visits += other.visits
	return r.visits <= responseScreenMaxReports
}

func (w *responseScreenWork) walk() responseScreenWalk {
	walk := responseScreenWalk{screen: w.screen, work: w}
	for i, lane := range w.screen.lanes {
		walk.states[i] = lane.states()
	}
	return walk
}

// meets reports that two walks are in the same state everywhere, so the same
// remaining text takes both to the same result.
func (w *responseScreenWalk) meets(other *responseScreenWalk) bool {
	return w.rows == other.rows && w.states == other.states
}

// feed walks the next piece of normalized text. It reports false when it gave
// up, which proves nothing.
func (w *responseScreenWalk) feed(text string, report *responseScreenReport) bool {
	for at := 0; at < len(text); {
		if text[at] < utf8.RuneSelf {
			if at = w.ascii(text, at); at == len(text) {
				break
			}
		}
		r, size := rune(text[at]), 1
		if r >= utf8.RuneSelf {
			r, size = utf8.DecodeRuneInString(text[at:])
		}
		if !w.advance(w.screen.class(r), report) {
			return false
		}
		at += size
	}
	return true
}

func (w *responseScreenWalk) end(report *responseScreenReport) bool {
	return w.advance(uint8(len(w.screen.reps)-1), report) // #nosec G115 -- bounded by responseScreenMaxClasses.
}

func (w *responseScreenWalk) advance(class uint8, report *responseScreenReport) bool {
	seen := false
	for i, lane := range w.screen.lanes {
		next := atomic.LoadUint32(&(*w.states[i].rows.Load())[w.rows[i]|uint32(lane.columns[class])])
		if next&responseScreenOrdinary == 0 {
			var found []uint16
			w.states[i], next, found = lane.step(w.states[i], w.rows[i], class, w.work)
			for _, id := range found {
				if seen = true; !report.add(id) {
					return false
				}
			}
		}
		w.rows[i] = next & responseScreenRow
	}
	if seen {
		report.visits++
	}
	return w.work.steps > 0 && report.visits <= responseScreenMaxReports
}

// ascii advances all lanes over ASCII text from at. It stops at the first byte
// that is not ASCII or that takes a lane through a transition that is missing
// or accepting. The lanes step together because each one only waits for its
// own previous load, so the processor overlaps them.
func (w *responseScreenWalk) ascii(text string, at int) int {
	states, lanes := &w.states, &w.screen.lanes
	c0, c1, c2, c3 := &lanes[0].ascii, &lanes[1].ascii, &lanes[2].ascii, &lanes[3].ascii
	c4, c5, c6, c7 := &lanes[4].ascii, &lanes[5].ascii, &lanes[6].ascii, &lanes[7].ascii
	t0, t1, t2, t3 := *states[0].rows.Load(), *states[1].rows.Load(), *states[2].rows.Load(), *states[3].rows.Load()
	t4, t5, t6, t7 := *states[4].rows.Load(), *states[5].rows.Load(), *states[6].rows.Load(), *states[7].rows.Load()
	r0, r1, r2, r3, r4, r5, r6, r7 := w.rows[0], w.rows[1], w.rows[2], w.rows[3], w.rows[4], w.rows[5], w.rows[6], w.rows[7]
	for ; at < len(text); at++ {
		b := text[at]
		if b >= utf8.RuneSelf {
			break
		}
		n0, n1 := atomic.LoadUint32(&t0[r0|uint32(c0[b])]), atomic.LoadUint32(&t1[r1|uint32(c1[b])])
		n2, n3 := atomic.LoadUint32(&t2[r2|uint32(c2[b])]), atomic.LoadUint32(&t3[r3|uint32(c3[b])])
		n4, n5 := atomic.LoadUint32(&t4[r4|uint32(c4[b])]), atomic.LoadUint32(&t5[r5|uint32(c5[b])])
		n6, n7 := atomic.LoadUint32(&t6[r6|uint32(c6[b])]), atomic.LoadUint32(&t7[r7|uint32(c7[b])])
		if n0&n1&n2&n3&n4&n5&n6&n7&responseScreenOrdinary == 0 {
			break
		}
		r0, r1, r2, r3 = n0&responseScreenRow, n1&responseScreenRow, n2&responseScreenRow, n3&responseScreenRow
		r4, r5, r6, r7 = n4&responseScreenRow, n5&responseScreenRow, n6&responseScreenRow, n7&responseScreenRow
	}
	w.rows = [responseScreenLanes]uint32{r0, r1, r2, r3, r4, r5, r6, r7}
	return at
}

// responseScreenLaneWalk is one text's position in a single lane.
type responseScreenLaneWalk struct {
	lane   *responseScreenLane
	work   *responseScreenWork
	states *responseScreenStates
	row    uint32
}

// feed reports false when an expression of the lane may match, or when the
// walk gave up.
func (w *responseScreenLaneWalk) feed(text string) bool {
	columns := &w.lane.ascii
	for at := 0; at < len(text); {
		rows, row := *w.states.rows.Load(), w.row
		for ; at < len(text) && text[at] < utf8.RuneSelf; at++ {
			next := atomic.LoadUint32(&rows[row|uint32(columns[text[at]])])
			if next&responseScreenOrdinary == 0 {
				break
			}
			row = next & responseScreenRow
		}
		w.row = row
		if at == len(text) {
			break
		}
		r, size := rune(text[at]), 1
		if r >= utf8.RuneSelf {
			r, size = utf8.DecodeRuneInString(text[at:])
		}
		if !w.advance(w.lane.screen.class(r)) {
			return false
		}
		at += size
	}
	return true
}

func (w *responseScreenLaneWalk) end() bool {
	return w.advance(uint8(len(w.lane.screen.reps) - 1)) // #nosec G115 -- bounded by responseScreenMaxClasses.
}

func (w *responseScreenLaneWalk) advance(class uint8) bool {
	next := atomic.LoadUint32(&(*w.states.rows.Load())[w.row|uint32(w.lane.columns[class])])
	if next&responseScreenOrdinary == 0 {
		w.states, next, _ = w.lane.step(w.states, w.row, class, w.work)
	}
	w.row = next & responseScreenRow
	return next&responseScreenOrdinary != 0 && w.work.steps > 0
}

// normalized feeds the normalized form of text, with invisible characters
// removed or spaced.
func (w *responseScreenLaneWalk) normalized(text string, spaced bool) bool {
	return eachResponsePiece(text, func(piece, other string) bool {
		if spaced {
			piece = other
		}
		return w.feed(piece)
	})
}
