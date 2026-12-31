// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"encoding/binary"
	"hash/maphash"
	"sort"
	"strings"
)

// injectionDecodeQueue retains exact views. Outbound scans can keep shared lines
// instead of independent whole-text copies. Inbound scans can retain sparse
// substitutions against an earlier view. Decoders still see the exact text.
type injectionDecodeQueue struct {
	views           []storedInjectionView
	flat            map[string]struct{}
	packed          map[int]map[[32]byte][]int
	lines           map[string]string
	first           map[string]int
	onDecode        func(int)
	onNestingDerive func(index, bytes int)
	passages        *lineDecodes // what the walk knows of passages, or nil
}

type storedInjectionView struct {
	injectionDecodeView
	lines  []string
	size   int
	parent int
	edits  []injectionDecodeEdit
	// lineage is the view this one was decoded from. parent is only the
	// storage base of a packed view.
	lineage   int
	nesting   injectionNesting
	nestReady bool
	// discount is what the walk left out of its work when it admitted the view,
	// expecting to have most of it decoded already.
	discount int
}

type injectionDecodeEdit struct {
	sourceEnd, viewEnd int
	replacement        string
}

func (q *injectionDecodeQueue) decodeView(index int) injectionDecodeView {
	if q.onDecode != nil {
		q.onDecode(index)
	}
	stored := q.views[index]
	view := stored.decodeView()
	if stored.edits == nil {
		return view
	}
	var text strings.Builder
	text.Grow(stored.size)
	q.walkViewText(index, 0, stored.size, func(part string) bool {
		text.WriteString(part)
		return true
	})
	view.text = text.String()
	return view
}

// Visit only the requested output range of a packed view. Translate the
// unchanged spans back to their source offsets without joining intermediate
// ancestors or allocating a string just to compare a digest candidate.
func (q *injectionDecodeQueue) walkViewText(index, start, end int, visit func(string) bool) bool {
	stored := &q.views[index]
	if stored.lines != nil {
		at := 0
		for _, line := range stored.lines {
			next := at + len(line)
			if next > start && !visit(line[max(start-at, 0):min(end-at, len(line))]) {
				return false
			}
			if next >= end {
				return true
			}
			at = next
		}
		return true
	}
	if stored.edits == nil {
		return visit(stored.text[start:end])
	}
	first := sort.Search(len(stored.edits), func(i int) bool { return stored.edits[i].viewEnd > start })
	at, source := 0, 0
	if first > 0 {
		prev := stored.edits[first-1]
		at, source = prev.viewEnd, prev.sourceEnd
	}
	for _, edit := range stored.edits[first:] {
		unchanged := edit.viewEnd - len(edit.replacement)
		if unchanged > start && unchanged > at && !q.walkViewText(stored.parent, source+max(start-at, 0), source+min(end-at, unchanged-at), visit) {
			return false
		}
		if unchanged >= end {
			return true
		}
		next := edit.viewEnd
		if next > start && next > unchanged && !visit(edit.replacement[max(start-unchanged, 0):min(end-unchanged, len(edit.replacement))]) {
			return false
		}
		if next >= end {
			return true
		}
		at, source = next, edit.sourceEnd
	}
	return q.walkViewText(stored.parent, source+max(start-at, 0), source+end-at, visit)
}

func (v storedInjectionView) decodeView() injectionDecodeView {
	view := v.injectionDecodeView
	if v.lines != nil {
		view.text = strings.Join(v.lines, "")
	}
	return view
}

func newInjectionDecodeQueue(root string, shareLines bool) injectionDecodeQueue {
	q := injectionDecodeQueue{
		views:  []storedInjectionView{{injectionDecodeView: injectionDecodeView{text: root}, nestReady: true}},
		flat:   map[string]struct{}{root: {}},
		packed: make(map[int]map[[32]byte][]int),
		first:  make(map[string]int),
	}
	if shareLines {
		q.lines = make(map[string]string)
	}
	return q
}

// injectionViewDigest groups packed views that may be equal. lookup compares the
// texts themselves, so it need not be cryptographic, only unpredictable.
func injectionViewDigest(text string) (digest [32]byte) {
	binary.LittleEndian.PutUint64(digest[:], maphash.String(injectionViewSeed, text))
	return digest
}

var injectionViewSeed = maphash.MakeSeed()

func (q *injectionDecodeQueue) lookup(text string) (digest [32]byte, duplicate bool) {
	if _, exists := q.flat[text]; exists || text == "" {
		return digest, true
	}
	packed := q.packed[len(text)]
	if len(packed) == 0 {
		return digest, false
	}
	digest = injectionViewDigest(text)
	for _, index := range packed[digest] {
		if q.equalText(index, text) {
			return digest, true
		}
	}
	return digest, false
}

func (q *injectionDecodeQueue) equalText(index int, text string) bool {
	return q.views[index].size == len(text) && q.walkViewText(index, 0, len(text), func(part string) bool {
		if !strings.HasPrefix(text, part) {
			return false
		}
		text = text[len(part):]
		return true
	}) && text == ""
}

const (
	injectionLineMinView = 4096
	injectionLineRefCost = 16
	injectionLineMin     = 512
	injectionLineMax     = 4096
	injectionLineMapCost = 64
	injectionPackedCost  = 128
)

// lineCost splits a view into the parts it would be stored in. fresh is how much
// of it no stored view holds yet, and cost what storing it adds.
func (q *injectionDecodeQueue) lineCost(text string, remaining int, seed bool) (lines []string, fresh, cost int, ok bool) {
	if q.lines == nil || len(text) < injectionLineMinView {
		return nil, len(text), len(text), false
	}
	limit := min(remaining, len(text)-1)
	if seed {
		// Allow a shallow view to seed the table with modest metadata overhead
		// while keeping its representation within the per-view byte ceiling.
		limit = min(remaining, len(text)+len(text)/4)
	}
	cost = injectionPackedCost
	lines = make([]string, 0, len(text)/injectionLineMin+1)
	added := make(map[string]struct{})
	for rest := text; rest != ""; {
		line := rest[:injectionLineEnd(rest)]
		rest = rest[len(line):]
		lines = append(lines, line)
		cost += injectionLineRefCost
		if _, exists := q.lines[line]; !exists {
			if _, exists := added[line]; !exists {
				added[line] = struct{}{}
				fresh += len(line)
				cost += len(line) + injectionLineMapCost
			}
		}
		if cost > limit {
			return nil, len(text), len(text), false
		}
	}
	if len(lines) < 2 {
		// The view is one part and is stored as it is, even where another holds it.
		return nil, len(text), len(text), false
	}
	return lines, fresh, cost, true
}

// injectionLineEnd returns where the first part of text ends: after a line feed,
// at a place that follows from the line before it and not from its offset. Two
// views that differ in one line are then cut alike again soon after it.
func injectionLineEnd(text string) int {
	for at := injectionLineMin; at < len(text); at++ {
		next := strings.IndexByte(text[at:], '\n')
		if next < 0 {
			break
		}
		at += next
		if at >= injectionLineMax || loadWord(text, at-7)*0x9e3779b97f4a7c15>>62 == 0 {
			return at + 1
		}
	}
	return len(text)
}

func (q *injectionDecodeQueue) storeLines(lines []string, size int) storedInjectionView {
	stored := make([]string, 0, len(lines))
	for _, line := range lines {
		saved, exists := q.lines[line]
		if !exists {
			saved = strings.Clone(line)
			q.lines[saved] = saved
		}
		stored = append(stored, saved)
	}
	return storedInjectionView{lines: stored, size: size}
}

func (q *injectionDecodeQueue) prepare(text string, remaining int, seed bool) (storedInjectionView, int) {
	lines, _, cost, ok := q.lineCost(text, remaining, seed)
	if !ok {
		return storedInjectionView{size: len(text)}, cost
	}
	return q.storeLines(lines, len(text)), cost
}

type injectionDecodeAlignment struct {
	base    injectionDecodeView
	index   int
	edits   []matchingEdit
	changed int
	ok      bool
}

func alignInjectionDecodeView(base injectionDecodeView, index int, text string) injectionDecodeAlignment {
	edits, changed, ok := responseDeltaEditsWithin(base.text, text, matchingMaxEdits)
	return injectionDecodeAlignment{base: base, index: index, edits: edits, changed: changed, ok: ok}
}

const injectionSparseEditCost = 32 // two offsets and a string

func (a injectionDecodeAlignment) cost() int {
	if !a.ok {
		return int(^uint(0) >> 1)
	}
	return a.changed + len(a.edits)*injectionSparseEditCost
}

// A second transform of already-decoded text can be closer to the earlier
// result of that transform than to its own parent. Both alignments verify
// every shared byte. The base is an implementation detail of the storage
// and matcher, independent of the decode lineage attached to the view.
func (q *injectionDecodeQueue) align(head int, parent, view injectionDecodeView) injectionDecodeAlignment {
	nearest := alignInjectionDecodeView(parent, head, view.text)
	if index, ok := q.first[view.label]; ok && index != head {
		base := q.decodeView(index)
		// Keep expansion of packed views within the same decode depth cap.
		if base.depth <= parent.depth {
			alternate := alignInjectionDecodeView(base, index, view.text)
			if alternate.cost() < nearest.cost() {
				return alternate
			}
		}
	}
	return nearest
}

// A packed child retains only its replacement bytes and edit records. Include
// removed bytes in the charge. Only discount views within the matching index
// edit limit, so densely edited views pay the full decode byte charge.
func (a injectionDecodeAlignment) prepare(text string, remaining int) (storedInjectionView, int) {
	if !a.ok {
		return storedInjectionView{}, 0
	}
	cost := injectionPackedCost + a.cost()
	if len(a.edits) == 0 || cost >= len(text) || cost > remaining {
		return storedInjectionView{}, 0
	}
	stored := storedInjectionView{parent: a.index, size: len(text), edits: make([]injectionDecodeEdit, 0, len(a.edits))}
	for _, edit := range a.edits {
		stored.edits = append(stored.edits, injectionDecodeEdit{
			sourceEnd: edit.sourceEnd, viewEnd: edit.viewEnd, replacement: strings.Clone(text[edit.viewStart:edit.viewEnd]),
		})
	}
	return stored, cost
}

func (q *injectionDecodeQueue) add(stored storedInjectionView, view injectionDecodeView, digest [32]byte) {
	if stored.lines == nil && stored.edits == nil {
		q.flat[view.text] = struct{}{}
	} else {
		if digest == ([32]byte{}) {
			digest = injectionViewDigest(view.text)
		}
		packed := q.packed[stored.size]
		if packed == nil {
			packed = make(map[[32]byte][]int)
			q.packed[stored.size] = packed
		}
		packed[digest] = append(packed[digest], len(q.views))
		view.text = ""
	}
	view.spans = nil
	view.hasSpans = false
	stored.injectionDecodeView = view
	q.views = append(q.views, stored)
}

const injectionNestWorkMinStep = 256

type nestingWorkBudget struct {
	used  *int
	limit int
	onUse func(bytes int)
}

func (b *nestingWorkBudget) charge(bytes int) bool {
	if b == nil || b.used == nil {
		return true
	}
	if bytes > b.limit-*b.used {
		return false
	}
	*b.used += bytes
	if b.onUse != nil {
		b.onUse(bytes)
	}
	return true
}

func (q *injectionDecodeQueue) stepBudget(index int, work *int, workLimit int) *nestingWorkBudget {
	if work == nil {
		return nil
	}
	var onUse func(int)
	if q.onNestingDerive != nil {
		onUse = func(bytes int) {
			q.onNestingDerive(index, bytes)
		}
	}
	return &nestingWorkBudget{used: work, limit: workLimit, onUse: onUse}
}

func (q *injectionDecodeQueue) viewLen(index int) int {
	v := &q.views[index]
	if v.lines != nil || v.edits != nil {
		return v.size
	}
	return len(v.text)
}

func nestingStepWorkBytesFor(stepKind injectionDecodeStepKind, parentLen, childLen int) int {
	if stepKind == injectionStepExtract {
		return max(childLen, injectionNestWorkMinStep)
	}
	return max(parentLen, childLen, injectionNestWorkMinStep)
}

func (q *injectionDecodeQueue) nestingStepWorkBytes(parentIndex, childIndex int) int {
	return nestingStepWorkBytesFor(q.views[childIndex].stepKind, q.viewLen(parentIndex), q.viewLen(childIndex))
}

type derivedInjectionNesting struct {
	index   int
	nesting injectionNesting
}

// nesting derives the byte nesting levels of a view on first use from its
// lineage without charging or mutating the caller's retained-byte budget.
// Zero-cost maps are marked ready immediately; non-zero compacted maps are
// returned in derived (shallowest ancestor first, ending at index) so the
// caller can reserve view storage first and cache maps only from remaining
// space, bounded by the caller's per-walk derivation work budget.
func (q *injectionDecodeQueue) nesting(index int, work *int, workLimit int) (injectionNesting, []derivedInjectionNesting, bool) {
	if q.views[index].nestReady {
		return q.views[index].nesting, nil, true
	}
	var chain []int
	cur := index
	totalWork := 0
	for cur != 0 && !q.views[cur].nestReady {
		parentIdx := q.views[cur].lineage
		totalWork += q.nestingStepWorkBytes(parentIdx, cur)
		if work != nil && totalWork > workLimit-*work {
			return injectionNesting{}, nil, false
		}
		chain = append(chain, cur)
		cur = parentIdx
	}
	nesting := q.views[cur].nesting
	var prevText string
	prevLoaded := false
	derived := make([]derivedInjectionNesting, 0, len(chain))
	for i := len(chain) - 1; i >= 0; i-- {
		next := chain[i]
		budget := q.stepBudget(next, work, workLimit)
		if q.views[next].stepKind == injectionStepExtract {
			if !budget.charge(q.nestingStepWorkBytes(cur, next)) {
				return injectionNesting{}, nil, false
			}
			stored := q.views[next]
			nesting = deriveInjectionNestingFromExtract(q.viewLen(cur), nesting, q.viewLen(next), stored.sourceStart, stored.sourceEnd)
			prevLoaded = false
		} else {
			if !prevLoaded {
				prevText = q.decodeView(cur).text
			}
			view := q.decodeView(next)
			var ok bool
			nesting, ok = q.stepNesting(prevText, nil, nesting, &view, true, budget)
			if !ok {
				return injectionNesting{}, nil, false
			}
			prevText = view.text
			prevLoaded = true
		}
		nesting.compact()
		if nesting.retainedBytes() == 0 {
			stored := &q.views[next]
			stored.nesting, stored.nestReady = nesting, true
		} else {
			derived = append(derived, derivedInjectionNesting{index: next, nesting: nesting})
		}
		cur = next
	}
	return nesting, derived, true
}

// Putting together what a decoder replaced in a view from its passages is less
// work than decoding the view, by these factors: with the passages at hand, and
// with a text that first has to be cut into them. What was not found in a passage
// before counts on top of that, by injectionNestFirstWork.
const (
	injectionNestLinesWork = 4
	injectionNestReadWork  = 2
)

// stepNesting derives the levels of a view from those of its parent. lines are
// the passages of the parent if they are known.
func (q *injectionDecodeQueue) stepNesting(parent string, lines *decodedLines, nesting injectionNesting, view *injectionDecodeView, compress bool, budget *nestingWorkBudget) (injectionNesting, bool) {
	cost := nestingStepWorkBytesFor(view.stepKind, len(parent), len(view.text))
	if _, ok := view.stepKind.passageDecoder(); ok && !view.hasSpans && q.passages.splits(parent) {
		share := injectionNestLinesWork
		if lines == nil {
			share = injectionNestReadWork
		}
		if !budget.charge(cost / share) {
			return injectionNesting{}, false
		}
		if lines == nil {
			lines = q.passages.split(parent)
		}
		spans, ok, exhausted := q.passages.spans(lines, view.stepKind, parent, view.text, budget)
		if exhausted {
			return injectionNesting{}, false
		}
		if view.spans, view.hasSpans = spans, ok; ok {
			return deriveInjectionNestingForViewWithBudget(parent, nesting, view, compress, budget)
		}
		cost -= cost / share // the rest of the whole view
	}
	if !budget.charge(cost) {
		return injectionNesting{}, false
	}
	return deriveInjectionNestingForViewWithBudget(parent, nesting, view, compress, budget)
}

// exactNesting derives uncompressed per-byte nesting for index from its
// nearest uncompressed ancestor so admission against responseDecodeMaxDepth
// never refuses a view due to run compression, bounded by the walk's nesting
// derivation work budget.
func (q *injectionDecodeQueue) exactNesting(index int, work *int, workLimit int) (injectionNesting, bool) {
	var chain []int
	cur := index
	totalWork := 0
	for cur != 0 && (!q.views[cur].nestReady || q.views[cur].nesting.compressed) {
		parentIdx := q.views[cur].lineage
		totalWork += q.nestingStepWorkBytes(parentIdx, cur)
		if work != nil && totalWork > workLimit-*work {
			return injectionNesting{}, false
		}
		chain = append(chain, cur)
		cur = parentIdx
	}
	exact := q.views[cur].nesting
	var prevText string
	prevLoaded := false
	for i := len(chain) - 1; i >= 0; i-- {
		next := chain[i]
		budget := q.stepBudget(next, work, workLimit)
		if q.views[next].stepKind == injectionStepExtract {
			if !budget.charge(q.nestingStepWorkBytes(cur, next)) {
				return injectionNesting{}, false
			}
			stored := q.views[next]
			exact = deriveInjectionNestingFromExtract(q.viewLen(cur), exact, q.viewLen(next), stored.sourceStart, stored.sourceEnd)
			prevLoaded = false
		} else {
			if !prevLoaded {
				prevText = q.decodeView(cur).text
			}
			view := q.decodeView(next)
			var ok bool
			exact, ok = q.stepNesting(prevText, nil, exact, &view, false, budget)
			if !ok {
				return injectionNesting{}, false
			}
			prevText = view.text
			prevLoaded = true
		}
		cur = next
	}
	return exact, true
}
