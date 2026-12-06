// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"sort"
	"unsafe"
)

// The injection walk applies each transform to a whole view. Ordinary text
// holds independent escapes in different places: JSON \u escapes in code,
// percent escapes in a URL, entities in documentation. Each transform adds a
// step to the lineage although none of them decodes the output of another.
// A lineage longer than responseDecodeMaxDepth is therefore not evidence of
// nesting. Nesting is a property of bytes: a transform output is one level
// deeper than the deepest input it consumed, and untouched bytes keep their
// level. The cap applies to the deepest byte.
//
// The level of a byte never exceeds the length of its lineage, so a view the
// lineage cap admits is always admitted. Views reach the queue in lineage
// order, so every view the lineage cap admitted is still visited, with the
// same budgets, before the first view it would have dropped.

// injectionNestRun ends a run of view bytes at one nesting level.
type injectionNestRun struct {
	end, level int
}

// injectionNesting maps each view byte to its nesting level. Empty runs
// mean the whole view is at level zero.
type injectionNesting struct {
	runs       []injectionNestRun
	level      int  // deepest run
	compressed bool // true if run merging occurred here or in an ancestor
}

// Runs merge into their deeper neighbor past this count to bound retained
// memory. Merging sets compressed so any refusal against responseDecodeMaxDepth
// rechecks exact uncompressed levels before dropping a view.
const (
	injectionNestMinRuns    = 64
	injectionNestBytesToRun = 128
	injectionNestRunCost    = int(unsafe.Sizeof(injectionNestRun{}))
)

// compact trims excess slice capacity before a nesting map is retained in the
// decode queue so retainedBytes reflects the exact backing array kept alive.
func (n *injectionNesting) compact() {
	if len(n.runs) == 0 {
		n.runs = nil
		return
	}
	if cap(n.runs) > len(n.runs) {
		trimmed := make([]injectionNestRun, len(n.runs))
		copy(trimmed, n.runs)
		n.runs = trimmed
	}
}

func (n injectionNesting) retainedBytes() int {
	return cap(n.runs) * injectionNestRunCost
}

func uniformInjectionNesting(size, level int) injectionNesting {
	if level == 0 || size == 0 {
		return injectionNesting{level: level}
	}
	return injectionNesting{runs: []injectionNestRun{{end: size, level: level}}, level: level}
}

// deepest reports the highest level among bytes [start, end).
func (n injectionNesting) deepest(start, end int) int {
	if len(n.runs) == 0 || start >= end {
		return 0
	}
	deepest := 0
	for i := sort.Search(len(n.runs), func(i int) bool { return n.runs[i].end > start }); i < len(n.runs); i++ {
		deepest = max(deepest, n.runs[i].level)
		if n.runs[i].end >= end {
			break
		}
	}
	return deepest
}

type injectionNestRange struct {
	start, end, level int
}

type injectionNestBuilder struct {
	runs []injectionNestRun
}

func (b *injectionNestBuilder) add(end, level int) {
	last := len(b.runs) - 1
	switch {
	case last >= 0 && end <= b.runs[last].end:
	case last >= 0 && b.runs[last].level == level:
		b.runs[last].end = end
	case last < 0 && end <= 0:
	default:
		b.runs = append(b.runs, injectionNestRun{end: end, level: level})
	}
}

// copyFrom maps parent bytes [start, end) to the builder's current end.
func (b *injectionNestBuilder) copyFrom(parent injectionNesting, start, end int) {
	if start >= end {
		return
	}
	at := 0
	if last := len(b.runs) - 1; last >= 0 {
		at = b.runs[last].end
	}
	if len(parent.runs) == 0 {
		b.add(at+end-start, 0)
		return
	}
	for i := sort.Search(len(parent.runs), func(i int) bool { return parent.runs[i].end > start }); i < len(parent.runs); i++ {
		run := parent.runs[i]
		b.add(at+min(run.end, end)-start, run.level)
		if run.end >= end {
			return
		}
	}
}

// validInjectionDecodeSpans verifies that spans are sorted, non-overlapping,
// in bounds, and preserve 1-to-1 unchanged byte gaps between parent and child.
func validInjectionDecodeSpans(parentLen, childLen int, spans []injectionDecodeSpan) bool {
	prevSrc, prevView := 0, 0
	for _, span := range spans {
		if span.sourceStart < prevSrc || span.sourceEnd < span.sourceStart || span.sourceEnd > parentLen {
			return false
		}
		if span.viewStart < prevView || span.viewEnd < span.viewStart || span.viewEnd > childLen {
			return false
		}
		if span.sourceStart-prevSrc != span.viewStart-prevView {
			return false
		}
		prevSrc, prevView = span.sourceEnd, span.viewEnd
	}
	return parentLen-prevSrc == childLen-prevView
}

// deriveInjectionNestingForView assigns per-byte nesting levels to view from
// its parent using exact decoder spans or extracted source ranges. Whenever
// exact spans are unavailable or fail validation, the whole output falls back
// conservatively to one level deeper than the parent's deepest byte.
func deriveInjectionNestingForView(parent string, nesting injectionNesting, view injectionDecodeView) injectionNesting {
	n, _ := deriveInjectionNestingForViewWithBudget(parent, nesting, view, true, nil)
	return n
}

func deriveInjectionNestingForViewExact(parent string, nesting injectionNesting, view injectionDecodeView) injectionNesting {
	n, _ := deriveInjectionNestingForViewWithBudget(parent, nesting, view, false, nil)
	return n
}

// deriveInjectionNestingForViewWithBudget assigns per-byte nesting levels to
// view while charging multi-pass span decoding rounds against budget. It
// returns ok=false only when budget is exhausted, signaling the caller to mark
// the view incomplete rather than admitting it with an estimated depth.
func deriveInjectionNestingForViewWithBudget(parent string, nesting injectionNesting, view injectionDecodeView, compress bool, budget *nestingWorkBudget) (injectionNesting, bool) {
	if view.stepKind == injectionStepExtract {
		return deriveInjectionNestingFromExtract(len(parent), nesting, len(view.text), view.sourceStart, view.sourceEnd), true
	}
	if view.hasSpans {
		return deriveInjectionNestingFromSpansWithMode(len(parent), nesting, len(view.text), view.spans, true, compress), true
	}
	spans, ok, exhausted := decodeStepSpansWithBudget(view.stepKind, parent, view.text, budget)
	if exhausted {
		return injectionNesting{}, false
	}
	return deriveInjectionNestingFromSpansWithMode(len(parent), nesting, len(view.text), spans, ok, compress), true
}

func deriveInjectionNestingFromExtract(parentLen int, nesting injectionNesting, childLen, sourceStart, sourceEnd int) injectionNesting {
	if sourceStart < 0 || sourceEnd <= sourceStart || sourceEnd > parentLen {
		out := uniformInjectionNesting(childLen, nesting.level+1)
		out.compressed = nesting.compressed
		return out
	}
	out := uniformInjectionNesting(childLen, nesting.deepest(sourceStart, sourceEnd)+1)
	out.compressed = nesting.compressed
	return out
}

// deriveInjectionNestingFromSpans assigns levels from exact decoder spans. A
// replacement is one level deeper than the deepest parent byte it consumed. A
// pure deletion can join bytes on either side into a new escape, so its level
// accounts for both deleted and neighboring parent bytes and raises both
// neighboring view bytes. An insertion likewise consumes its neighbors. If
// exact spans are unavailable or invalid, the whole output is one level deeper
// than the parent's deepest byte, matching the lineage cap.
func deriveInjectionNestingFromSpans(parentLen int, nesting injectionNesting, childLen int, spans []injectionDecodeSpan, ok bool) injectionNesting {
	return deriveInjectionNestingFromSpansWithMode(parentLen, nesting, childLen, spans, ok, true)
}

func deriveInjectionNestingFromSpansWithMode(parentLen int, nesting injectionNesting, childLen int, spans []injectionDecodeSpan, ok, compress bool) injectionNesting {
	if !ok || len(spans) == 0 || !validInjectionDecodeSpans(parentLen, childLen, spans) {
		out := uniformInjectionNesting(childLen, nesting.level+1)
		out.compressed = nesting.compressed
		return out
	}
	var b injectionNestBuilder
	var seams []injectionNestRange
	source := 0
	for _, span := range spans {
		b.copyFrom(nesting, source, span.sourceStart)
		start, end := span.sourceStart, span.sourceEnd
		if start == end || span.viewStart == span.viewEnd {
			start, end = max(0, start-1), min(parentLen, end+1)
		}
		level := nesting.deepest(start, end) + 1
		if span.viewEnd > span.viewStart {
			b.add(span.viewEnd, level)
		} else {
			seam := injectionNestRange{start: max(0, span.viewStart-1), end: min(childLen, span.viewStart+1), level: level}
			seams = addInjectionNestSeam(seams, seam)
		}
		source = span.sourceEnd
	}
	b.copyFrom(nesting, source, parentLen)
	runs := raiseInjectionNesting(b.runs, seams)
	if !compress {
		n := injectionNesting{runs: runs, compressed: nesting.compressed}
		for _, run := range runs {
			n.level = max(n.level, run.level)
		}
		if n.level == 0 {
			n.runs = nil
			n.compressed = false
		}
		return n
	}
	n := finishInjectionNesting(runs, childLen)
	if n.level > 0 {
		n.compressed = n.compressed || nesting.compressed
	}
	return n
}

// addInjectionNestSeam merges seam into sorted, disjoint seams so every byte
// keeps the exact maximum level of the seams that cover it.
func addInjectionNestSeam(seams []injectionNestRange, seam injectionNestRange) []injectionNestRange {
	if seam.start >= seam.end {
		return seams
	}
	cut := len(seams)
	for cut > 0 && seams[cut-1].end > seam.start {
		cut--
	}
	var stackBuf [4]injectionNestRange
	var tail []injectionNestRange
	if n := len(seams) - cut; n <= len(stackBuf) {
		tail = stackBuf[:n]
		copy(tail, seams[cut:])
	} else {
		tail = append([]injectionNestRange(nil), seams[cut:]...)
	}
	seams = seams[:cut]
	emit := func(r injectionNestRange) {
		if r.start >= r.end {
			return
		}
		if last := len(seams) - 1; last >= 0 && seams[last].end == r.start && seams[last].level == r.level {
			seams[last].end = r.end
			return
		}
		seams = append(seams, r)
	}
	pos := seam.start
	for _, old := range tail {
		if old.start < pos {
			emit(injectionNestRange{start: old.start, end: min(old.end, pos), level: old.level})
		}
		if pos < old.start {
			gapEnd := min(seam.end, old.start)
			emit(injectionNestRange{start: pos, end: gapEnd, level: seam.level})
			pos = gapEnd
		}
		ovStart := max(old.start, pos)
		ovEnd := min(old.end, seam.end)
		if ovStart < ovEnd {
			emit(injectionNestRange{start: ovStart, end: ovEnd, level: max(old.level, seam.level)})
			pos = ovEnd
		}
		if old.end > seam.end {
			emit(injectionNestRange{start: max(old.start, seam.end), end: old.end, level: old.level})
		}
	}
	if pos < seam.end {
		emit(injectionNestRange{start: pos, end: seam.end, level: seam.level})
	}
	return seams
}

// raiseInjectionNesting lifts sorted, disjoint ranges to at least their level.
func raiseInjectionNesting(runs []injectionNestRun, ranges []injectionNestRange) []injectionNestRun {
	if len(ranges) == 0 {
		return runs
	}
	var b injectionNestBuilder
	start, r := 0, 0
	for _, run := range runs {
		for start < run.end {
			for r < len(ranges) && ranges[r].end <= start {
				r++
			}
			end, level := run.end, run.level
			switch {
			case r < len(ranges) && ranges[r].start <= start:
				end = min(end, ranges[r].end)
				level = max(level, ranges[r].level)
			case r < len(ranges) && ranges[r].start < end:
				end = ranges[r].start
			}
			b.add(end, level)
			start = end
		}
	}
	return b.runs
}

// finishInjectionNesting bounds the run count by merging neighbors into the
// deeper level and drops an all-zero map.
func finishInjectionNesting(runs []injectionNestRun, size int) injectionNesting {
	limit := max(injectionNestMinRuns, size/injectionNestBytesToRun)
	compressed := false
	for len(runs) > limit {
		compressed = true
		var b injectionNestBuilder
		for i := 0; i < len(runs); i += 2 {
			if i+1 == len(runs) {
				b.add(runs[i].end, runs[i].level)
				break
			}
			b.add(runs[i+1].end, max(runs[i].level, runs[i+1].level))
		}
		runs = b.runs
	}
	n := injectionNesting{runs: runs, compressed: compressed}
	for _, run := range runs {
		n.level = max(n.level, run.level)
	}
	if n.level == 0 {
		n.runs = nil
		n.compressed = false
	}
	return n
}
