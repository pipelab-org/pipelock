// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"encoding/base64"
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
	percent, percentSpans := iterativeDecodeWithSpans(root, false)
	json, jsonSpans := decodeJSONUnicodeEscapesWithSpans(percent)
	n := deriveInjectionNestingForView(root, injectionNesting{}, injectionDecodeView{text: percent, stepKind: injectionStepPercent, spans: percentSpans, hasSpans: true})
	n = deriveInjectionNestingForView(percent, n, injectionDecodeView{text: json, stepKind: injectionStepJSONUnicode, spans: jsonSpans, hasSpans: true})
	if n.level != 2 {
		t.Fatalf("nested escape level = %d, want 2", n.level)
	}
}

func TestInjectionNestingDeletionJoinsNeighbors(t *testing.T) {
	// Removing markup joins "%2" and "6lt;" into a percent escape whose
	// output is an entity. Each byte of the chain is one level deeper.
	root := strings.Repeat("padding words ", 6) + "%2<b></b>6lt;" + strings.Repeat(" padding words", 6)
	htmlOut, htmlSpans, htmlOK := injectionHTMLTextWithSpans(root, true)
	pctOut, pctSpans := iterativeDecodeWithSpans(htmlOut, false)
	entOut, entSpans, _ := decodeHTMLEntitiesWithSpans(pctOut)
	if !strings.Contains(entOut, " <") {
		t.Fatalf("fixture did not decode: %q", entOut)
	}
	steps := []injectionDecodeView{
		{text: htmlOut, stepKind: injectionStepHTMLText, spans: htmlSpans, hasSpans: htmlOK},
		{text: pctOut, stepKind: injectionStepPercent, spans: pctSpans, hasSpans: true},
		{text: entOut, stepKind: injectionStepHTMLEntity, spans: entSpans, hasSpans: true},
	}
	var n injectionNesting
	text := root
	for _, next := range steps {
		n = deriveInjectionNestingForView(text, n, next)
		text = next.text
	}
	if n.level != 3 {
		t.Fatalf("joined chain level = %d, want 3", n.level)
	}
}

func TestInjectionNestingInsertionConsumesNeighbors(t *testing.T) {
	parent := "abcdefghijklmnopqrstuvwxyz0123456789"
	child := parent[:10] + "INSERTED" + parent[10:]
	base := uniformInjectionNesting(len(parent), 1)
	spans := []injectionDecodeSpan{{sourceStart: 10, sourceEnd: 10, viewStart: 10, viewEnd: 18}}
	n := deriveInjectionNestingFromSpans(len(parent), base, len(child), spans, true)
	if n.level != 2 {
		t.Fatalf("insertion level = %d, want one past its neighbors", n.level)
	}
}

func TestInjectionNestingWithoutSpansCountsLineage(t *testing.T) {
	parent := "%41%42%43%44%45%46%47%48"
	child := normalize.PercentUnescapePartial(parent)
	base := uniformInjectionNesting(len(parent), 3)
	n := deriveInjectionNestingForView(parent, base, injectionDecodeView{text: child, stepKind: injectionStepUnknown})
	if n.level != 4 || len(n.runs) != 1 || n.runs[0].end != len(child) {
		t.Fatalf("fallback output = %+v, want one run at level 4", n)
	}
	invalid := deriveInjectionNestingFromSpans(len(parent), base, len(child), []injectionDecodeSpan{{sourceStart: 5, sourceEnd: 3, viewStart: 0, viewEnd: 1}}, true)
	if invalid.level != 4 || len(invalid.runs) != 1 || invalid.runs[0].end != len(child) {
		t.Fatalf("invalid-span fallback = %+v, want one run at level 4", invalid)
	}
	// Reversed source bounds whose prefix/tail gaps match still fail validation
	// and fall back conservatively to parent.level + 1.
	reversed := deriveInjectionNestingFromSpans(8, uniformInjectionNesting(8, 3), 12, []injectionDecodeSpan{{sourceStart: 5, sourceEnd: 3, viewStart: 5, viewEnd: 7}}, true)
	if reversed.level != 4 || len(reversed.runs) != 1 || reversed.runs[0].end != 12 {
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
			n = deriveInjectionNestingForView(cur, n, next)
			checkNestingShape(t, n, len(next.text))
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
