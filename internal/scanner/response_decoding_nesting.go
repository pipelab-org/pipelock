// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import "sort"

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
	runs  []injectionNestRun
	level int // deepest run
}

// Runs merge into their deeper neighbor past this count. Merging can only
// raise levels, so it costs precision, never inspection or the cap.
const (
	injectionNestMinRuns    = 64
	injectionNestBytesToRun = 128
)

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
	if view.stepKind == injectionStepExtract {
		return deriveInjectionNestingFromExtract(len(parent), nesting, len(view.text), view.sourceStart, view.sourceEnd)
	}
	if view.hasSpans {
		return deriveInjectionNestingFromSpans(len(parent), nesting, len(view.text), view.spans, true)
	}
	spans, ok := decodeStepSpans(view.stepKind, parent, view.text)
	return deriveInjectionNestingFromSpans(len(parent), nesting, len(view.text), spans, ok)
}

func deriveInjectionNestingFromExtract(parentLen int, nesting injectionNesting, childLen, sourceStart, sourceEnd int) injectionNesting {
	if sourceStart < 0 || sourceEnd <= sourceStart || sourceEnd > parentLen {
		return uniformInjectionNesting(childLen, nesting.level+1)
	}
	return uniformInjectionNesting(childLen, nesting.deepest(sourceStart, sourceEnd)+1)
}

// deriveInjectionNestingFromSpans assigns levels from exact decoder spans. A
// replacement is one level deeper than the deepest parent byte it consumed. A
// pure deletion can join bytes on either side into a new escape, so its level
// accounts for both deleted and neighboring parent bytes and raises both
// neighboring view bytes. An insertion likewise consumes its neighbors. If
// exact spans are unavailable or invalid, the whole output is one level deeper
// than the parent's deepest byte, matching the lineage cap.
func deriveInjectionNestingFromSpans(parentLen int, nesting injectionNesting, childLen int, spans []injectionDecodeSpan, ok bool) injectionNesting {
	if !ok || len(spans) == 0 || !validInjectionDecodeSpans(parentLen, childLen, spans) {
		return uniformInjectionNesting(childLen, nesting.level+1)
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
			if last := len(seams) - 1; last >= 0 && seam.start < seams[last].end {
				seams[last].end = max(seams[last].end, seam.end)
				seams[last].level = max(seams[last].level, seam.level)
			} else if seam.start < seam.end {
				seams = append(seams, seam)
			}
		}
		source = span.sourceEnd
	}
	b.copyFrom(nesting, source, parentLen)
	return finishInjectionNesting(raiseInjectionNesting(b.runs, seams), childLen)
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
	for len(runs) > limit {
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
	n := injectionNesting{runs: runs}
	for _, run := range runs {
		n.level = max(n.level, run.level)
	}
	if n.level == 0 {
		n.runs = nil
	}
	return n
}
