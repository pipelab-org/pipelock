// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"encoding/base64"
	"errors"
	stdhtml "html"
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
	percent, percentSpans := iterativeDecodeWithSpans(root, false)
	json, jsonSpans := decodeJSONUnicodeEscapesWithSpans(percent)
	entity, entitySpans, _ := decodeHTMLEntitiesWithSpans(json)

	steps := []injectionDecodeView{
		{text: percent, stepKind: injectionStepPercent, spans: percentSpans, hasSpans: true},
		{text: json, stepKind: injectionStepJSONUnicode, spans: jsonSpans, hasSpans: true},
		{text: entity, stepKind: injectionStepHTMLEntity, spans: entitySpans, hasSpans: true},
	}
	var n injectionNesting
	text := root
	for i, next := range steps {
		n = deriveInjectionNestingForView(text, n, next)
		checkNestingShape(t, n, len(next.text))
		if n.level != 1 {
			t.Fatalf("transform %d: independent escapes reached level %d", i+1, n.level)
		}
		text = next.text
	}
	levels := nestingLevels(n, len(text))
	for _, decoded := range []string{"A", "B", "&"} {
		idx := strings.Index(text, " "+decoded+" ")
		if idx < 0 {
			t.Fatalf("decoded %q missing from %q", decoded, text)
		}
		at := idx + 1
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
	// previous layer. The JSON layer consumes it, so the letter is two deep
	// while untouched padding remains at level 0.
	root := strings.Repeat("padding words ", 6) + "%5Cu0041" + strings.Repeat(" padding words", 6)
	percent, percentSpans := iterativeDecodeWithSpans(root, false)
	json, jsonSpans := decodeJSONUnicodeEscapesWithSpans(percent)
	n := deriveInjectionNestingForView(root, injectionNesting{}, injectionDecodeView{text: percent, stepKind: injectionStepPercent, spans: percentSpans, hasSpans: true})
	checkNestingShape(t, n, len(percent))
	if n.level != 1 {
		t.Fatalf("step 1 level = %d, want 1", n.level)
	}
	pctLevels := nestingLevels(n, len(percent))
	bsIdx := strings.Index(percent, `\u0041`)
	if bsIdx < 0 {
		t.Fatalf("step 1 did not produce JSON escape: %q", percent)
	}
	if pctLevels[0] != 0 || pctLevels[len(pctLevels)-1] != 0 || pctLevels[bsIdx] != 1 {
		t.Fatalf("step 1 byte levels: start=%d backslash=%d end=%d, want 0, 1, 0", pctLevels[0], pctLevels[bsIdx], pctLevels[len(pctLevels)-1])
	}
	n = deriveInjectionNestingForView(percent, n, injectionDecodeView{text: json, stepKind: injectionStepJSONUnicode, spans: jsonSpans, hasSpans: true})
	checkNestingShape(t, n, len(json))
	if n.level != 2 {
		t.Fatalf("nested escape level = %d, want 2", n.level)
	}
	jsonLevels := nestingLevels(n, len(json))
	aIdx := strings.Index(json, " A ")
	if aIdx < 0 {
		t.Fatalf("step 2 did not produce decoded 'A': %q", json)
	}
	if jsonLevels[0] != 0 || jsonLevels[len(jsonLevels)-1] != 0 || jsonLevels[aIdx+1] != 2 {
		t.Fatalf("step 2 byte levels: start=%d decoded=%d end=%d, want 0, 2, 0", jsonLevels[0], jsonLevels[aIdx+1], jsonLevels[len(jsonLevels)-1])
	}
}

func TestInjectionNestingDeletionJoinsNeighbors(t *testing.T) {
	// Removing markup joins "%2" and "6lt;" into a percent escape whose
	// output is an entity. Each byte of the chain is one level deeper while
	// untouched padding remains at level 0.
	root := strings.Repeat("padding words ", 6) + "%2<b></b>6lt;" + strings.Repeat(" padding words", 6)
	htmlOut, htmlSpans, htmlOK := injectionHTMLTextWithSpans(root, true)
	if !htmlOK {
		t.Fatal("expected exact HTML spans for markup deletion fixture")
	}
	pctOut, pctSpans := iterativeDecodeWithSpans(htmlOut, false)
	entOut, entSpans, _ := decodeHTMLEntitiesWithSpans(pctOut)
	ltIdx := strings.Index(entOut, " < ")
	if ltIdx < 0 {
		t.Fatalf("fixture did not decode '<': %q", entOut)
	}
	steps := []injectionDecodeView{
		{text: htmlOut, stepKind: injectionStepHTMLText, spans: htmlSpans, hasSpans: htmlOK},
		{text: pctOut, stepKind: injectionStepPercent, spans: pctSpans, hasSpans: true},
		{text: entOut, stepKind: injectionStepHTMLEntity, spans: entSpans, hasSpans: true},
	}
	var n injectionNesting
	text := root
	for i, next := range steps {
		n = deriveInjectionNestingForView(text, n, next)
		checkNestingShape(t, n, len(next.text))
		if n.level != i+1 {
			t.Fatalf("step %d level = %d, want %d", i+1, n.level, i+1)
		}
		lv := nestingLevels(n, len(next.text))
		if lv[0] != 0 || lv[len(lv)-1] != 0 {
			t.Fatalf("step %d untouched padding left level 0 (start=%d end=%d)", i+1, lv[0], lv[len(lv)-1])
		}
		text = next.text
	}
	finalLevels := nestingLevels(n, len(text))
	if finalLevels[ltIdx+1] != 3 {
		t.Fatalf("decoded '<' byte level = %d, want 3", finalLevels[ltIdx+1])
	}
}

func TestInjectionNestingInsertionConsumesNeighbors(t *testing.T) {
	// Non-uniform parent: byte 9 is at level 2, bytes 31..35 are at level 4,
	// and all other bytes are at level 0. Inserting at source offset 10
	// touches neighbor 9 (level 2) and neighbor 10 (level 0), so the inserted
	// bytes must sit at level 3 (not 1 and not global parent.level+1 == 5),
	// while untouched regions retain their original levels.
	parent := "abcdefghijklmnopqrstuvwxyz0123456789"
	child := parent[:10] + "INSERTED" + parent[10:]
	base := injectionNesting{
		runs: []injectionNestRun{
			{end: 9, level: 0},
			{end: 10, level: 2},
			{end: 31, level: 0},
			{end: len(parent), level: 4},
		},
		level: 4,
	}
	spans := []injectionDecodeSpan{{sourceStart: 10, sourceEnd: 10, viewStart: 10, viewEnd: 18}}
	n := deriveInjectionNestingFromSpans(len(parent), base, len(child), spans, true)
	checkNestingShape(t, n, len(child))
	if n.level != 4 {
		t.Fatalf("overall max level = %d, want 4 (preserved far run)", n.level)
	}
	lv := nestingLevels(n, len(child))
	for i := range 9 {
		if lv[i] != 0 {
			t.Fatalf("untouched prefix byte %d = %d, want 0", i, lv[i])
		}
	}
	if lv[9] != 2 {
		t.Fatalf("left neighbor byte 9 = %d, want 2", lv[9])
	}
	for i := 10; i < 18; i++ {
		if lv[i] != 3 {
			t.Fatalf("inserted byte %d = %d, want 3 (one past left neighbor level 2)", i, lv[i])
		}
	}
	for i := 18; i < 39; i++ {
		if lv[i] != 0 {
			t.Fatalf("untouched middle byte %d = %d, want 0", i, lv[i])
		}
	}
	for i := 39; i < len(child); i++ {
		if lv[i] != 4 {
			t.Fatalf("untouched far byte %d = %d, want 4", i, lv[i])
		}
	}
}

func TestInjectionNestingWithoutSpansCountsLineage(t *testing.T) {
	parent := "%41%42%43%44%45%46%47%48"
	child := normalize.PercentUnescapePartial(parent)
	base := uniformInjectionNesting(len(parent), 3)
	n := deriveInjectionNestingForView(parent, base, injectionDecodeView{text: child, stepKind: injectionStepUnknown})
	checkNestingShape(t, n, len(child))
	if n.level != 4 || len(n.runs) != 1 || n.runs[0] != (injectionNestRun{end: len(child), level: 4}) {
		t.Fatalf("fallback output = %+v, want one run at level 4", n)
	}
	invalid := deriveInjectionNestingFromSpans(len(parent), base, len(child), []injectionDecodeSpan{{sourceStart: 5, sourceEnd: 3, viewStart: 0, viewEnd: 1}}, true)
	checkNestingShape(t, invalid, len(child))
	if invalid.level != 4 || len(invalid.runs) != 1 || invalid.runs[0] != (injectionNestRun{end: len(child), level: 4}) {
		t.Fatalf("invalid-span fallback = %+v, want one run at level 4", invalid)
	}
	// Reversed source bounds whose prefix/tail gaps match still fail validation
	// and fall back conservatively to parent.level + 1.
	reversed := deriveInjectionNestingFromSpans(8, uniformInjectionNesting(8, 3), 12, []injectionDecodeSpan{{sourceStart: 5, sourceEnd: 3, viewStart: 5, viewEnd: 7}}, true)
	checkNestingShape(t, reversed, 12)
	if reversed.level != 4 || len(reversed.runs) != 1 || reversed.runs[0] != (injectionNestRun{end: 12, level: 4}) {
		t.Fatalf("reversed-bounds fallback = %+v, want one run at level 4", reversed)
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
			views, _ := expandResponseDecodeStep(t.Context(), current, responseDecodeStepOptions{applied: applied, additionalInjection: true, recoverQP: true, withSpans: true})
			if len(views) == 0 {
				break
			}
			next := views[r.IntN(len(views))]
			if next.text == "" {
				// The walk never admits an empty view.
				break
			}
			n = deriveInjectionNestingForView(current, n, next)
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

// verifyUnchangedSpanBytes confirms every gap outside spans is copied byte-for-byte.
func verifyUnchangedSpanBytes(t *testing.T, parent, child string, spans []injectionDecodeSpan) {
	t.Helper()
	if !validInjectionDecodeSpans(len(parent), len(child), spans) {
		t.Fatalf("invalid spans for %q -> %q: %+v", parent, child, spans)
	}
	prevSrc, prevView := 0, 0
	for _, s := range spans {
		if parent[prevSrc:s.sourceStart] != child[prevView:s.viewStart] {
			t.Fatalf("gap mismatch: parent[%d:%d]=%q != child[%d:%d]=%q",
				prevSrc, s.sourceStart, parent[prevSrc:s.sourceStart],
				prevView, s.viewStart, child[prevView:s.viewStart])
		}
		prevSrc, prevView = s.sourceEnd, s.viewEnd
	}
	if parent[prevSrc:] != child[prevView:] {
		t.Fatalf("tail mismatch: parent[%d:]=%q != child[%d:]=%q",
			prevSrc, parent[prevSrc:], prevView, child[prevView:])
	}
}

func TestInjectionDecodeSpanDecodersMatchNonSpanDecoders(t *testing.T) {
	r := rand.New(rand.NewPCG(7, 8)) // #nosec G404 -- reproducible decoder corpus.
	fragments := []string{
		`\u0041`, `\u005c`, `\uD83D\uDE00`, `\uD800`, `\uDC00`, `\u123`,
		`+AGE-`, `+ACs-`, `+`, `+-`, `+invalid!`,
		`&amp;`, `&lt;`, `&notit;`, `&fjlig;`, `&#37;`, `&#1`, `&#x;`, `&#;`, `&#xG;`, `&copy123`, `&amp;amp;lt;`,
		`%25`, `%26`, `%ZZ`, `+`, `a+b`, `%252541`,
		`<b>`, `</b>`, `<script>x&amp;y</script>`, `<textarea>a` + "\x00" + `b&amp;c</textarea>`, "a\r\nb\rc",
		`=3D`, `=41`, "=\n", "=\r\n", `=ZZ`,
		string(rune(0xE003D)), string(rune(0xE0001)), string(rune(0xE007F)),
		"plain ", "123 ", "\n",
	}
	for range 300 {
		var b strings.Builder
		for range 3 + r.IntN(16) {
			b.WriteString(fragments[r.IntN(len(fragments))])
		}
		s := b.String()

		if got, spans := decodeJSONUnicodeEscapesWithSpans(s); got != normalize.DecodeJSONUnicodeEscapes(s) {
			t.Fatalf("json unicode mismatch on %q: got %q want %q", s, got, normalize.DecodeJSONUnicodeEscapes(s))
		} else if got != s {
			verifyUnchangedSpanBytes(t, s, got, spans)
		}

		if got, spans := injectionUTF7ViewWithSpans(s, true); got != injectionUTF7View(s) {
			t.Fatalf("utf7 mismatch on %q: got %q want %q", s, got, injectionUTF7View(s))
		} else if got != s {
			verifyUnchangedSpanBytes(t, s, got, spans)
		}

		wantEnt, wantConv := decodeHTMLEntitiesChecked(s)
		if got, spans, conv := decodeHTMLEntitiesWithSpans(s); got != wantEnt || conv != wantConv {
			t.Fatalf("html entity mismatch on %q: got (%q,%v) want (%q,%v)", s, got, conv, wantEnt, wantConv)
		} else if got != s {
			verifyUnchangedSpanBytes(t, s, got, spans)
		}

		if got, spans := htmlEntityDecodePassWithSpans(s); got != stdhtml.UnescapeString(s) {
			t.Fatalf("single-pass html entity mismatch on %q: got %q want %q", s, got, stdhtml.UnescapeString(s))
		} else if got != s {
			verifyUnchangedSpanBytes(t, s, got, spans)
		}

		if got, spans := iterativeDecodeWithSpans(s, true); got != IterativeDecode(s) {
			t.Fatalf("url form mismatch on %q: got %q want %q", s, got, IterativeDecode(s))
		} else if got != s {
			verifyUnchangedSpanBytes(t, s, got, spans)
		}

		if got, spans := iterativeDecodeWithSpans(s, false); got != iterativePercentDecode(s) {
			t.Fatalf("percent mismatch on %q: got %q want %q", s, got, iterativePercentDecode(s))
		} else if got != s {
			verifyUnchangedSpanBytes(t, s, got, spans)
		}

		if got, spans, ok := injectionHTMLTextWithSpans(s, true); got != injectionHTMLText(s) {
			t.Fatalf("html text mismatch on %q: got %q want %q", s, got, injectionHTMLText(s))
		} else if got != s && ok {
			verifyUnchangedSpanBytes(t, s, got, spans)
		}

		wantQP, _ := decodeQuotedPrintable(s, false)
		if got, spans := decodeQuotedPrintableWithSpans(s); got != wantQP {
			t.Fatalf("qp mismatch on %q: got %q want %q", s, got, wantQP)
		} else if got != s {
			verifyUnchangedSpanBytes(t, s, got, spans)
		}

		if got, spans := decodeTagsWithSpans(s); got != normalize.DecodeTags(s) {
			t.Fatalf("tags mismatch on %q: got %q want %q", s, got, normalize.DecodeTags(s))
		} else if got != s {
			verifyUnchangedSpanBytes(t, s, got, spans)
		}
	}
}

// TestInjectionNestingLowerBoundForRealNestings verifies the lower bound that
// TestInjectionNestingNeverExceedsLineage omits: for constructed real nestings
// of known depth n (including shared-prefix/suffix escapes and pure deletions),
// the derived nesting level is at least n.
func TestInjectionNestingLowerBoundForRealNestings(t *testing.T) {
	pad := strings.Repeat("ordinary padding words ", 8)
	type stepSpec struct {
		kind injectionDecodeStepKind
	}
	runChain := func(t *testing.T, input string, steps []stepSpec) int {
		t.Helper()
		cur := input
		var n injectionNesting
		for i, st := range steps {
			var next injectionDecodeView
			switch st.kind {
			case injectionStepJSONUnicode:
				decoded, spans := decodeJSONUnicodeEscapesWithSpans(cur)
				next = injectionDecodeView{text: decoded, stepKind: st.kind, spans: spans, hasSpans: true}
			case injectionStepUTF7:
				decoded, spans := injectionUTF7ViewWithSpans(cur, true)
				next = injectionDecodeView{text: decoded, stepKind: st.kind, spans: spans, hasSpans: true}
			case injectionStepHTMLEntity:
				decoded, spans, _ := decodeHTMLEntitiesWithSpans(cur)
				next = injectionDecodeView{text: decoded, stepKind: st.kind, spans: spans, hasSpans: true}
			case injectionStepPercent:
				decoded, spans := iterativeDecodeWithSpans(cur, false)
				next = injectionDecodeView{text: decoded, stepKind: st.kind, spans: spans, hasSpans: true}
			case injectionStepURLForm:
				decoded, spans := iterativeDecodeWithSpans(cur, true)
				next = injectionDecodeView{text: decoded, stepKind: st.kind, spans: spans, hasSpans: true}
			case injectionStepQuotedPrintable:
				decoded, spans := decodeQuotedPrintableWithSpans(cur)
				next = injectionDecodeView{text: decoded, stepKind: st.kind, spans: spans, hasSpans: true}
			case injectionStepUnicodeTags:
				decoded, spans := decodeTagsWithSpans(cur)
				next = injectionDecodeView{text: decoded, stepKind: st.kind, spans: spans, hasSpans: true}
			case injectionStepHTMLText:
				decoded, spans, ok := injectionHTMLTextWithSpans(cur, true)
				next = injectionDecodeView{text: decoded, stepKind: st.kind, spans: spans, hasSpans: ok}
			case injectionStepExtract:
				views, _ := expandResponseDecodeStep(t.Context(), cur, responseDecodeStepOptions{recoverQP: true, withSpans: true})
				found := false
				for _, v := range views {
					if v.stepKind == injectionStepExtract {
						next = v
						found = true
						break
					}
				}
				if !found {
					t.Fatalf("step %d: expected extracted view from %q", i+1, cur)
				}
			}
			if next.text == cur {
				t.Fatalf("step %d (%d) did not change %q", i+1, st.kind, cur)
			}
			if st.kind != injectionStepExtract && !next.hasSpans {
				t.Fatalf("step %d (%d) did not supply exact spans", i+1, st.kind)
			}
			n = deriveInjectionNestingForView(cur, n, next)
			checkNestingShape(t, n, len(next.text))
			if st.kind != injectionStepExtract {
				lv := nestingLevels(n, len(next.text))
				if lv[0] != 0 || lv[len(lv)-1] != 0 {
					t.Fatalf("step %d (%d) fell back to uniform lineage instead of exact spans (start=%d end=%d)", i+1, st.kind, lv[0], lv[len(lv)-1])
				}
			}
			cur = next.text
		}
		return n.level
	}

	for _, depth := range []int{6, 8, 10} {
		t.Run("json_backslash_prefix", func(t *testing.T) {
			// \u005c decodes to '\', sharing prefix byte '\' with its source.
			payload := pad + `\u005c` + strings.Repeat(`u005c`, depth-2) + `u0041` + pad
			steps := make([]stepSpec, depth)
			for i := range steps {
				steps[i] = stepSpec{injectionStepJSONUnicode}
			}
			if got := runChain(t, payload, steps); got < depth {
				t.Fatalf("depth %d json \\u005c chain got level %d, want >= %d", depth, got, depth)
			}
		})

		t.Run("qp_equals_prefix", func(t *testing.T) {
			// =3D decodes to '=', sharing prefix byte '=' with its source.
			payload := pad + "=3D" + strings.Repeat("3D", depth-2) + "41" + pad
			steps := make([]stepSpec, depth)
			for i := range steps {
				steps[i] = stepSpec{injectionStepQuotedPrintable}
			}
			if got := runChain(t, payload, steps); got < depth {
				t.Fatalf("depth %d qp =3D chain got level %d, want >= %d", depth, got, depth)
			}
		})

		t.Run("utf7_leading_plus", func(t *testing.T) {
			// +ACs- decodes to '+', sharing prefix byte '+' with its source.
			payload := pad + "+ACs-" + strings.Repeat("ACs-", depth-2) + "AGE-" + pad
			steps := make([]stepSpec, depth)
			for i := range steps {
				steps[i] = stepSpec{injectionStepUTF7}
			}
			if got := runChain(t, payload, steps); got < depth {
				t.Fatalf("depth %d utf7 +ACs- chain got level %d, want >= %d", depth, got, depth)
			}
		})

		t.Run("chained_utf7_and_form_plus", func(t *testing.T) {
			// (depth-1) UTF-7 layers producing '+' followed by form '+' -> ' '
			// (triggered by a '%' elsewhere in the view).
			payload := pad + "+ACs-" + strings.Repeat("ACs-", depth-2) + "tail %20" + pad
			steps := make([]stepSpec, depth)
			for i := range depth - 1 {
				steps[i] = stepSpec{injectionStepUTF7}
			}
			steps[depth-1] = stepSpec{injectionStepURLForm}
			if got := runChain(t, payload, steps); got < depth {
				t.Fatalf("depth %d chained utf7+form chain got level %d, want >= %d", depth, got, depth)
			}
		})

		t.Run("alternating_percent_entity_repeat", func(t *testing.T) {
			// %26#37;26#37;...26amp; alternates percent (%26 -> &) and entity
			// (&#37; -> %) for depth layers with repeated suffixes.
			var b strings.Builder
			b.WriteString(pad)
			b.WriteString("%26")
			steps := []stepSpec{{injectionStepPercent}}
			for i := 1; i < depth-1; i++ {
				if i%2 == 1 {
					b.WriteString("#37;")
					steps = append(steps, stepSpec{injectionStepHTMLEntity})
				} else {
					b.WriteString("26")
					steps = append(steps, stepSpec{injectionStepPercent})
				}
			}
			if (depth-1)%2 == 1 {
				b.WriteString("amp;")
				steps = append(steps, stepSpec{injectionStepHTMLEntity})
			} else {
				b.WriteString("41")
				steps = append(steps, stepSpec{injectionStepPercent})
			}
			b.WriteString(pad)
			if got := runChain(t, b.String(), steps); got < depth {
				t.Fatalf("depth %d alternating percent/entity chain got level %d, want >= %d", depth, got, depth)
			}
		})

		t.Run("pure_deletion_joins_nested_neighbor", func(t *testing.T) {
			// (depth-2) QP layers produce '=' at level depth-2, followed by a
			// level-0 cancel tag U+E0001 deleted before '\n', then QP deletes '=\n'.
			payload := pad + "ign=3D" + strings.Repeat("3D", depth-3) + string(rune(0xE0001)) + "\nore" + pad
			steps := make([]stepSpec, 0, depth)
			for range depth - 2 {
				steps = append(steps, stepSpec{injectionStepQuotedPrintable})
			}
			steps = append(steps, stepSpec{injectionStepUnicodeTags}, stepSpec{injectionStepQuotedPrintable})
			if got := runChain(t, payload, steps); got < depth {
				t.Fatalf("depth %d deletion-joined chain got level %d, want >= %d", depth, got, depth)
			}
		})

		t.Run("nested_base64_extract", func(t *testing.T) {
			s := "ordinary extracted payload text"
			for range depth {
				s = base64.StdEncoding.EncodeToString([]byte(s))
			}
			steps := make([]stepSpec, depth)
			for i := range steps {
				steps[i] = stepSpec{injectionStepExtract}
			}
			if got := runChain(t, s, steps); got < depth {
				t.Fatalf("depth %d nested base64 chain got level %d, want >= %d", depth, got, depth)
			}
		})
	}
}

// Fixed expected outputs guard against regressions that change both the
// non-span and span-emitting HTML/UTF-7 decoders together.
func TestInjectionDecodeSpanDecodersFixedOutputs(t *testing.T) {
	htmlCases := []struct {
		name string
		in   string
		want string
	}{
		{"script_concealed", "before<script>alert(1)</script>after", "beforeafter"},
		{"style_concealed", "a<style>.x{color:red}</style>b", "ab"},
		{"self_closing_script_stays_concealed", "a<script/>hidden</script>b", "ab"},
		{"comment_and_doctype_removed", "<!DOCTYPE html><!-- hidden --><p>hi&amp;bye</p>", "hi&bye"},
		{"textarea_nul_replaced", "<textarea>a\x00b&amp;c</textarea>", "a\ufffdb&c"},
	}
	for _, tc := range htmlCases {
		t.Run("html/"+tc.name, func(t *testing.T) {
			gotPlain := injectionHTMLText(tc.in)
			gotSpans, spans, ok := injectionHTMLTextWithSpans(tc.in, true)
			if gotPlain != tc.want || gotSpans != tc.want {
				t.Fatalf("input %q: plain=%q spans=%q want=%q", tc.in, gotPlain, gotSpans, tc.want)
			}
			if !ok {
				t.Fatalf("input %q: expected valid HTML spans", tc.in)
			}
			verifyUnchangedSpanBytes(t, tc.in, gotSpans, spans)
		})
	}

	utf7Cases := []struct {
		name string
		in   string
		want string
	}{
		{"valid_shift", "x+AGE-y", "xay"},
		{"literal_plus_minus", "a+-b", "a+-b"},
		{"dangling_plus", "a+b", "a+b"},
		{"malformed_shift_non_b64", "a+invalid!b", "a+invalid!b"},
		{"eof_terminated_shift", "a+AGE", "aa"},
		{"truncated_malformed_shift", "a+AG", "a+AG"},
		{"surrogate_or_unterminated_mixed", "+ACs- and +ZZ!", "+ and +ZZ!"},
	}
	for _, tc := range utf7Cases {
		t.Run("utf7/"+tc.name, func(t *testing.T) {
			gotPlain := injectionUTF7View(tc.in)
			gotSpans, spans := injectionUTF7ViewWithSpans(tc.in, true)
			if gotPlain != tc.want || gotSpans != tc.want {
				t.Fatalf("input %q: plain=%q spans=%q want=%q", tc.in, gotPlain, gotSpans, tc.want)
			}
			if gotSpans != tc.in {
				verifyUnchangedSpanBytes(t, tc.in, gotSpans, spans)
			}
		})
	}
}

func TestInjectionDecodeSpanAndNestingEdgeCases(t *testing.T) {
	t.Run("uniform_and_zero_nesting", func(t *testing.T) {
		if n := uniformInjectionNesting(0, 0); n.level != 0 || len(n.runs) != 0 {
			t.Fatalf("uniform(0,0) = %+v", n)
		}
		if n := finishInjectionNesting([]injectionNestRun{{end: 5, level: 0}}, 5); n.level != 0 || len(n.runs) != 0 {
			t.Fatalf("finish all-zero = %+v", n)
		}
	})

	t.Run("invalid_spans_and_extract_fallback", func(t *testing.T) {
		parent := uniformInjectionNesting(10, 2)
		badCases := [][]injectionDecodeSpan{
			{{sourceStart: 0, sourceEnd: 4, viewStart: 5, viewEnd: 3}},  // reversed view bounds
			{{sourceStart: 0, sourceEnd: 4, viewStart: 0, viewEnd: 20}}, // viewEnd > childLen
			{{sourceStart: 2, sourceEnd: 4, viewStart: 1, viewEnd: 2}},  // unchanged gap mismatch
		}
		for i, spans := range badCases {
			if validInjectionDecodeSpans(10, 10, spans) {
				t.Fatalf("case %d unexpectedly valid: %+v", i, spans)
			}
			got := deriveInjectionNestingFromSpans(10, parent, 10, spans, true)
			checkNestingShape(t, got, 10)
			if got.level != 3 || len(got.runs) != 1 || got.runs[0] != (injectionNestRun{end: 10, level: 3}) {
				t.Fatalf("case %d fallback = %+v, want uniform level 3", i, got)
			}
		}
		if got := deriveInjectionNestingFromSpans(10, parent, 10, []injectionDecodeSpan{{sourceStart: 0, sourceEnd: 1, viewStart: 0, viewEnd: 1}}, false); got.level != 3 || len(got.runs) != 1 || got.runs[0] != (injectionNestRun{end: 10, level: 3}) {
			t.Fatalf("unavailable spans fallback = %+v, want uniform level 3", got)
		}
		if got := deriveInjectionNestingFromExtract(10, parent, 4, -1, 5); got.level != 3 || len(got.runs) != 1 || got.runs[0] != (injectionNestRun{end: 4, level: 3}) {
			t.Fatalf("invalid extract range = %+v, want uniform level 3", got)
		}
		if got := deriveInjectionNestingFromExtract(10, parent, 4, 5, 5); got.level != 3 || len(got.runs) != 1 || got.runs[0] != (injectionNestRun{end: 4, level: 3}) {
			t.Fatalf("empty extract range = %+v, want uniform level 3", got)
		}
	})

	t.Run("compose_spans_multi_overlap", func(t *testing.T) {
		// Two consecutive AB spans bridged by one wider BC span exercises the
		// inner AB-overlap merge loop in composeInjectionDecodeSpans.
		ab := []injectionDecodeSpan{
			{sourceStart: 0, sourceEnd: 3, viewStart: 0, viewEnd: 1},
			{sourceStart: 4, sourceEnd: 7, viewStart: 2, viewEnd: 3},
		}
		bc := []injectionDecodeSpan{
			{sourceStart: 0, sourceEnd: 4, viewStart: 0, viewEnd: 2},
		}
		got := composeInjectionDecodeSpans(ab, bc)
		if !validInjectionDecodeSpans(8, 2, got) || len(got) != 1 || got[0] != (injectionDecodeSpan{0, 8, 0, 2}) {
			t.Fatalf("composed spans = %+v, want [{0 8 0 2}]", got)
		}
	})

	t.Run("decode_step_spans_and_edge_decoders", func(t *testing.T) {
		if _, ok := decodeStepSpans(injectionStepUnknown, "a", "b"); ok {
			t.Fatal("unknown step kind unexpectedly succeeded")
		}
		if _, ok := decodeStepSpans(injectionStepPercent, "%41", "B"); ok {
			t.Fatal("mismatched child unexpectedly succeeded")
		}
		if _, ok := parseJSONHex4("12"); ok {
			t.Fatal("short hex4 unexpectedly succeeded")
		}
		// Exceed maxHTMLEntityDecodePasses to cover non-convergent return.
		deepEnt := "&" + strings.Repeat("amp;", maxHTMLEntityDecodePasses+2) + "lt;"
		if _, _, conv := decodeHTMLEntitiesWithSpans(deepEnt); conv {
			t.Fatal("over-pass entity chain unexpectedly reported converged")
		}
		if got, spans := decodeQuotedPrintableWithSpans("abc="); got != "abc=" || len(spans) != 0 {
			t.Fatalf("trailing = qp: got %q spans=%v", got, spans)
		}
		if got, spans := decodeTagsWithSpans("plain"); got != "plain" || len(spans) != 0 {
			t.Fatalf("plain tags: got %q spans=%v", got, spans)
		}
	})

	t.Run("deferred_loop_cancellation", func(t *testing.T) {
		// Cancel during phase 2's deferred-head loop after the first deferred
		// parent expands so the next iteration hits ctx.Err().
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		canceled := false
		text := mixedEscapeText(1)
		w, err := runInjectionWalk(ctx, text, injectionWalkOptions{
			outboundWorkLimit:    outboundInjectionDecodeWorkBytes,
			includeLegacyCovered: true,
		}, func(_ int, parent, _ injectionDecodeView, _ injectionDecodeAlignment, _ bool, _ *responseDeltaProof) bool {
			if parent.depth >= responseDecodeMaxDepth {
				canceled = true
				cancel()
			}
			return true
		})
		if !canceled {
			t.Fatal("visitor never reached a depth >= responseDecodeMaxDepth deferred parent")
		}
		if !errors.Is(err, context.Canceled) || !w.incomplete {
			t.Fatalf("expected canceled walk with incomplete=true, got err=%v incomplete=%v", err, w.incomplete)
		}
	})
}

func TestInjectionNestingOverlappingDeletionSeamsKeepPerByteMax(t *testing.T) {
	t.Run("high_then_low_overlapping_seams", func(t *testing.T) {
		// Parent (5 bytes): byte 0 at level 4, bytes 1..4 at level 0.
		// Deletion 1 removes [1,2) -> viewStart=1, seam [0,2) at level 5.
		// Deletion 2 removes [3,4) -> viewStart=2, seam [1,3) at level 1.
		// Child byte 2 is covered only by seam 2 and must stay at level 1.
		parent := injectionNesting{
			runs:  []injectionNestRun{{end: 1, level: 4}, {end: 5, level: 0}},
			level: 4,
		}
		spans := []injectionDecodeSpan{
			{sourceStart: 1, sourceEnd: 2, viewStart: 1, viewEnd: 1},
			{sourceStart: 3, sourceEnd: 4, viewStart: 2, viewEnd: 2},
		}
		want := []int{5, 5, 1}
		for _, compress := range []bool{false, true} {
			got := deriveInjectionNestingFromSpansWithMode(5, parent, 3, spans, true, compress)
			checkNestingShape(t, got, 3)
			levels := nestingLevels(got, 3)
			if len(levels) != len(want) || levels[0] != want[0] || levels[1] != want[1] || levels[2] != want[2] {
				t.Fatalf("compress=%v: levels = %v, want %v (runs=%+v)", compress, levels, want, got.runs)
			}
			// A later transform confined to byte 2 has real depth 2, so the
			// view stays within responseDecodeMaxDepth (5) instead of hitting 6.
			next := deriveInjectionNestingFromSpansWithMode(3, got, 3, []injectionDecodeSpan{
				{sourceStart: 2, sourceEnd: 3, viewStart: 2, viewEnd: 3},
			}, true, compress)
			checkNestingShape(t, next, 3)
			if next.level > responseDecodeMaxDepth {
				t.Fatalf("compress=%v: transform on byte 2 reached level %d > %d (runs=%+v)", compress, next.level, responseDecodeMaxDepth, next.runs)
			}
			nextLevels := nestingLevels(next, 3)
			if nextLevels[0] != 5 || nextLevels[1] != 5 || nextLevels[2] != 2 {
				t.Fatalf("compress=%v: follow-up levels = %v, want [5 5 2]", compress, nextLevels)
			}
		}
	})

	t.Run("low_then_high_and_same_view_start_seams", func(t *testing.T) {
		// Parent (5 bytes): bytes 0..3 at level 0, byte 4 at level 4.
		// Deletion 1 removes [1,2) -> seam [0,2) at level 1.
		// Deletion 2 removes [3,4) -> seam [1,3) at level 5.
		parentRev := injectionNesting{
			runs:  []injectionNestRun{{end: 4, level: 0}, {end: 5, level: 4}},
			level: 4,
		}
		spansRev := []injectionDecodeSpan{
			{sourceStart: 1, sourceEnd: 2, viewStart: 1, viewEnd: 1},
			{sourceStart: 3, sourceEnd: 4, viewStart: 2, viewEnd: 2},
		}
		gotRev := deriveInjectionNestingFromSpansWithMode(5, parentRev, 3, spansRev, true, false)
		checkNestingShape(t, gotRev, 3)
		if lv := nestingLevels(gotRev, 3); lv[0] != 1 || lv[1] != 5 || lv[2] != 5 {
			t.Fatalf("reverse overlapping seams levels = %v, want [1 5 5]", lv)
		}

		// Two adjacent deletions sharing viewStart=2 after an overlapping seam:
		// Parent (7 bytes): [0:4, 1:0, 2:0, 3:0, 4:0, 5:3, 6:0].
		// Span 1 deletes [1,2) -> viewStart=1, source [0,3) -> level 5, seam [0,2).
		// Span 2 deletes [3,4) -> viewStart=2, source [2,5) -> level 1, seam [1,3).
		// Span 3 deletes [4,6) -> viewStart=2, source [3,7) -> level 4, seam [1,3).
		// Child (3 bytes from parent 0,2,6): levels must be [5, 5, 4].
		parentDup := injectionNesting{
			runs: []injectionNestRun{
				{end: 1, level: 4},
				{end: 5, level: 0},
				{end: 6, level: 3},
				{end: 7, level: 0},
			},
			level: 4,
		}
		spansDup := []injectionDecodeSpan{
			{sourceStart: 1, sourceEnd: 2, viewStart: 1, viewEnd: 1},
			{sourceStart: 3, sourceEnd: 4, viewStart: 2, viewEnd: 2},
			{sourceStart: 4, sourceEnd: 6, viewStart: 2, viewEnd: 2},
		}
		gotDup := deriveInjectionNestingFromSpansWithMode(7, parentDup, 3, spansDup, true, false)
		checkNestingShape(t, gotDup, 3)
		if lv := nestingLevels(gotDup, 3); lv[0] != 5 || lv[1] != 5 || lv[2] != 4 {
			t.Fatalf("same-viewStart overlapping seams levels = %v, want [5 5 4]", lv)
		}
	})

	t.Run("random_overlapping_seams_exact_per_byte_max", func(t *testing.T) {
		rng := rand.New(rand.NewPCG(2381, 4)) // #nosec G404 -- deterministic test corpus.
		for trial := range 200 {
			parentLen := 1 + rng.IntN(40)
			parentLevels := make([]int, parentLen)
			var pb injectionNestBuilder
			parentMax := 0
			for i := range parentLen {
				lv := rng.IntN(6)
				parentLevels[i] = lv
				parentMax = max(parentMax, lv)
				pb.add(i+1, lv)
			}
			parent := injectionNesting{runs: pb.runs, level: parentMax}

			// Build a valid sequence of deletion and replacement spans.
			var spans []injectionDecodeSpan
			src, dst := 0, 0
			var brute []int
			var bruteSeams [][3]int // [start, end, level]
			for src < parentLen {
				switch rng.IntN(4) {
				case 0: // unchanged 1 byte
					brute = append(brute, parentLevels[src])
					src++
					dst++
				case 1: // deletion of 1..3 bytes
					del := min(1+rng.IntN(3), parentLen-src)
					spans = append(spans, injectionDecodeSpan{
						sourceStart: src, sourceEnd: src + del,
						viewStart: dst, viewEnd: dst,
					})
					lo, hi := max(0, src-1), min(parentLen, src+del+1)
					mx := 0
					for k := lo; k < hi; k++ {
						mx = max(mx, parentLevels[k])
					}
					bruteSeams = append(bruteSeams, [3]int{dst - 1, dst + 1, mx + 1})
					src += del
				default: // replacement of 1..2 bytes with 1..2 bytes
					sLen := min(1+rng.IntN(2), parentLen-src)
					vLen := 1 + rng.IntN(2)
					spans = append(spans, injectionDecodeSpan{
						sourceStart: src, sourceEnd: src + sLen,
						viewStart: dst, viewEnd: dst + vLen,
					})
					mx := 0
					for k := src; k < src+sLen; k++ {
						mx = max(mx, parentLevels[k])
					}
					for range vLen {
						brute = append(brute, mx+1)
					}
					src += sLen
					dst += vLen
				}
			}
			if len(spans) == 0 {
				continue
			}
			childLen := dst
			for _, seam := range bruteSeams {
				lo, hi := max(0, seam[0]), min(childLen, seam[1])
				for k := lo; k < hi; k++ {
					brute[k] = max(brute[k], seam[2])
				}
			}

			exact := deriveInjectionNestingFromSpansWithMode(parentLen, parent, childLen, spans, true, false)
			checkNestingShape(t, exact, childLen)
			gotExact := nestingLevels(exact, childLen)
			for i := range childLen {
				if gotExact[i] != brute[i] {
					t.Fatalf("trial %d exact byte %d = %d, want %d (got=%v want=%v)", trial, i, gotExact[i], brute[i], gotExact, brute)
				}
			}
			comp := deriveInjectionNestingFromSpansWithMode(parentLen, parent, childLen, spans, true, true)
			checkNestingShape(t, comp, childLen)
			gotComp := nestingLevels(comp, childLen)
			for i := range childLen {
				if gotComp[i] < brute[i] {
					t.Fatalf("trial %d compressed byte %d lowered to %d < %d (fail-open)", trial, i, gotComp[i], brute[i])
				}
			}
		}
	})
}
