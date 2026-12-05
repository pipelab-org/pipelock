// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"math/rand/v2"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/normalize"
)

// nestingLevels expands a nesting map to one level per byte.
func nestingLevels(n injectionNesting, size int) []int {
	levels := make([]int, size)
	start := 0
	for _, run := range n.runs {
		for i := start; i < run.end && i < size; i++ {
			levels[i] = run.level
		}
		start = run.end
	}
	return levels
}

func checkNestingShape(t *testing.T, n injectionNesting, size int) {
	t.Helper()
	if len(n.runs) == 0 {
		return
	}
	at, deepest := 0, 0
	for _, run := range n.runs {
		if run.end <= at {
			t.Fatalf("runs are not increasing: %+v", n.runs)
		}
		at = run.end
		deepest = max(deepest, run.level)
	}
	if at != size || deepest != n.level {
		t.Fatalf("runs end at %d for %d bytes, deepest %d, level %d", at, size, deepest, n.level)
	}
}

func TestInjectionNestingIndependentEscapesStayShallow(t *testing.T) {
	words := strings.Repeat(" ordinary words", 8)
	root := words + " %41 " + words + " \\u0042 " + words + " &amp; " + words
	percent := normalize.PercentUnescapePartial(root)
	json := normalize.DecodeJSONUnicodeEscapes(percent)
	entity, _ := decodeHTMLEntitiesChecked(json)

	var n injectionNesting
	text := root
	for i, next := range []string{percent, json, entity} {
		n = deriveInjectionNesting(text, n, next)
		checkNestingShape(t, n, len(next))
		if n.level != 1 {
			t.Fatalf("transform %d: independent escapes reached level %d", i+1, n.level)
		}
		text = next
	}
	levels := nestingLevels(n, len(text))
	for _, decoded := range []string{"A", "B", "&"} {
		at := strings.Index(text, " "+decoded+" ") + 1
		if levels[at] != 1 {
			t.Fatalf("decoded %q is at level %d, want 1", decoded, levels[at])
		}
	}
	if levels[0] != 0 || levels[len(levels)-1] != 0 {
		t.Fatal("untouched bytes left level zero")
	}
}

func TestInjectionNestingCountsReplacedBytes(t *testing.T) {
	// Percent decoding produces a JSON escape whose backslash came from the
	// previous layer. The JSON layer consumes it, so the letter is two deep.
	root := strings.Repeat("padding words ", 6) + "%5Cu0041" + strings.Repeat(" padding words", 6)
	percent := normalize.PercentUnescapePartial(root)
	json := normalize.DecodeJSONUnicodeEscapes(percent)
	n := deriveInjectionNesting(root, injectionNesting{}, percent)
	n = deriveInjectionNesting(percent, n, json)
	if n.level != 2 {
		t.Fatalf("nested escape level = %d, want 2", n.level)
	}
}

func TestInjectionNestingDeletionJoinsNeighbors(t *testing.T) {
	// Removing markup joins "%2" and "6lt;" into a percent escape whose
	// output is an entity. Each byte of the chain is one level deeper.
	root := strings.Repeat("padding words ", 6) + "%2<b></b>6lt;" + strings.Repeat(" padding words", 6)
	steps := []string{injectionHTMLText(root)}
	steps = append(steps, normalize.PercentUnescapePartial(steps[0]))
	decoded, _ := decodeHTMLEntitiesChecked(steps[1])
	steps = append(steps, decoded)
	if !strings.Contains(steps[2], " <") {
		t.Fatalf("fixture did not decode: %q", steps[2])
	}
	var n injectionNesting
	text := root
	for _, next := range steps {
		n = deriveInjectionNesting(text, n, next)
		text = next
	}
	if n.level != 3 {
		t.Fatalf("joined chain level = %d, want 3", n.level)
	}
}

func TestInjectionNestingInsertionConsumesNeighbors(t *testing.T) {
	parent := "abcdefghijklmnopqrstuvwxyz0123456789"
	child := parent[:10] + "INSERTED" + parent[10:]
	base := deriveInjectionNesting(strings.Repeat("x", len(parent)), injectionNesting{}, parent)
	if base.level != 1 {
		t.Fatalf("setup level = %d", base.level)
	}
	n := deriveInjectionNesting(parent, base, child)
	if n.level != 2 {
		t.Fatalf("insertion level = %d, want one past its neighbors", n.level)
	}
}

func TestInjectionNestingWithoutAlignmentCountsLineage(t *testing.T) {
	parent := "%41%42%43%44%45%46%47%48"
	child := normalize.PercentUnescapePartial(parent)
	base := uniformInjectionNesting(len(parent), 3)
	n := deriveInjectionNesting(parent, base, child)
	if n.level != 4 || len(n.runs) != 1 || n.runs[0].end != len(child) {
		t.Fatalf("unaligned output = %+v, want one run at level 4", n)
	}
}

func TestInjectionNestingMergingNeverLowersLevels(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2)) // #nosec G404 -- reproducible run corpus.
	for range 50 {
		var runs []injectionNestRun
		at := 0
		for range 500 + r.IntN(500) {
			at += 1 + r.IntN(4)
			level := r.IntN(6)
			if last := len(runs) - 1; last >= 0 && runs[last].level == level {
				runs[last].end = at
				continue
			}
			runs = append(runs, injectionNestRun{end: at, level: level})
		}
		before := nestingLevels(injectionNesting{runs: runs}, at)
		merged := finishInjectionNesting(append([]injectionNestRun(nil), runs...), at)
		checkNestingShape(t, merged, at)
		if len(merged.runs) > max(injectionNestMinRuns, at/injectionNestBytesToRun) {
			t.Fatalf("kept %d runs for %d bytes", len(merged.runs), at)
		}
		after := nestingLevels(merged, at)
		for i := range before {
			if after[i] < before[i] {
				t.Fatalf("byte %d lowered from %d to %d", i, before[i], after[i])
			}
		}
	}
}

func TestInjectionNestingDeepest(t *testing.T) {
	n := injectionNesting{runs: []injectionNestRun{{end: 4, level: 0}, {end: 8, level: 2}, {end: 12, level: 1}}, level: 2}
	for _, tc := range []struct{ start, end, want int }{
		{0, 4, 0}, {3, 5, 2}, {8, 12, 1}, {0, 12, 2}, {11, 12, 1}, {5, 5, 0},
	} {
		if got := n.deepest(tc.start, tc.end); got != tc.want {
			t.Errorf("deepest(%d, %d) = %d, want %d", tc.start, tc.end, got, tc.want)
		}
	}
}

// Byte levels never exceed the number of transforms applied, so the level
// cap never drops a view the lineage cap would have kept.
func TestInjectionNestingNeverExceedsLineage(t *testing.T) {
	r := rand.New(rand.NewPCG(3, 4)) // #nosec G404 -- reproducible escape corpus.
	pieces := []string{"%41", "%2541", "\\u0041", "%5Cu0041", "&amp;", "&#37;41", "<b>", "</b>", "+AGE-", "+", " plain ", "words", "\n", "&lt;b&gt;"}
	for range 300 {
		var text strings.Builder
		for range 20 + r.IntN(40) {
			text.WriteString(pieces[r.IntN(len(pieces))])
		}
		current := text.String()
		var n injectionNesting
		applied := ""
		for depth := 1; depth <= 8; depth++ {
			views, _ := expandResponseDecodeStep(t.Context(), current, responseDecodeStepOptions{applied: applied, additionalInjection: true, recoverQP: true})
			if len(views) == 0 {
				break
			}
			next := views[r.IntN(len(views))]
			if next.text == "" {
				// The walk never admits an empty view.
				break
			}
			n = deriveInjectionNesting(current, n, next.text)
			checkNestingShape(t, n, len(next.text))
			if n.level > depth || n.level < 1 {
				t.Fatalf("level %d after %d transforms of %q", n.level, depth, text.String())
			}
			if next.label != "" {
				applied = spanViewLabel(next.label, applied)
			} else {
				applied = ""
			}
			current = next.text
		}
	}
}
