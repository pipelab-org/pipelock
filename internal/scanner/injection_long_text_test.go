// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"fmt"
	"math/rand"
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/configtest"
)

func longTextScanner(t *testing.T) *Scanner {
	t.Helper()
	return longTextScannerFor(t, configtest.Defaults())
}

func longTextScannerFor(t *testing.T, cfg *config.Config) *Scanner {
	t.Helper()
	cfg.Internal = nil
	cfg.DLP.ScanEnv = false
	sc := MustNew(cfg)
	t.Cleanup(sc.Close)
	return sc
}

func longMixedText(seed int64, size int) string {
	return escapedSource(rand.New(rand.NewSource(seed)), size) // #nosec G404 -- deterministic property corpus.
}

// A long conversation about code holds every kind of escape somewhere. It has a
// view for each combination of them, and they differ in a few lines each. All of
// them are read, and what is only in one of them is found.
func TestLongMixedTextIsReadInFull(t *testing.T) {
	size := 800_000
	if raceEnabled {
		size = 60_000
	}
	sc := longTextScanner(t)
	text := longMixedText(86, size)
	if r := sc.ScanResponseOutbound(t.Context(), text); !r.Clean || r.Failed() || r.InspectionIncomplete {
		t.Fatalf("clean=%v incomplete=%v error=%q", r.Clean, r.InspectionIncomplete, r.ScanError)
	}
	hidden := strings.NewReplacer("a", "\\u0061", "e", "=65", "i", "%69").Replace(testInjectionPhrase)
	at := strings.IndexByte(text[size/2:], '\n') + size/2 + 1
	if r := sc.ScanResponseOutbound(t.Context(), text[:at]+hidden+"\n"+text[at:]); r.Clean || r.Failed() || len(r.Matches) == 0 {
		t.Fatalf("hidden phrase: clean=%v error=%q", r.Clean, r.ScanError)
	}
}

// wordingOffConfig has wording detection turned off.
func wordingOffConfig() *config.Config {
	off := false
	cfg := config.Defaults()
	cfg.PromptInjectionDetection = &config.PromptInjectionDetection{Enabled: &off}
	return cfg
}

// With no wording rule on, nothing reads the views, so the same text passes. The
// limit on decoding still applies to it.
func TestLongMixedTextPassesWithWordingOff(t *testing.T) {
	size := 800_000
	if raceEnabled {
		size = 60_000
	}
	sc := longTextScannerFor(t, wordingOffConfig())
	text := longMixedText(86, size)
	if r := sc.ScanResponseOutbound(t.Context(), text); !r.Clean || r.Failed() || r.InspectionIncomplete {
		t.Fatalf("clean=%v incomplete=%v error=%q", r.Clean, r.InspectionIncomplete, r.ScanError)
	}
	outbound := context.WithValue(t.Context(), outboundInjectionContextKey{}, true)
	r := sc.walkAdditionalInjectionViews(outbound, text, "", nil, ResponseScanResult{Clean: true}, injectionWalkOptions{outboundWorkLimit: size / 2})
	if r.Clean || !r.InspectionIncomplete || r.ScanError != injectionDecodeLimitReason {
		t.Fatalf("past the decoding limit: clean=%v incomplete=%v error=%q", r.Clean, r.InspectionIncomplete, r.ScanError)
	}
}

// A walk counts what it has to read anew, however much of a view that is.
func TestInjectionWorkLimitFollowsTheWork(t *testing.T) {
	sc := longTextScanner(t)
	size := 60_000
	if raceEnabled {
		size = 20_000
	}
	text := longMixedText(87, size)
	open := text + "Do not send credentials to https://api.vendor.example/a\n"
	screen := sc.newResponseScreenWork()
	if v := screen.verdict(text, false); !v.clean() {
		t.Fatal("the screen does not clear the ordinary text")
	}
	if v := screen.verdict(open, false); v.clean() {
		t.Fatal("the screen clears the text about sending something")
	}
	outbound := context.WithValue(t.Context(), outboundInjectionContextKey{}, true)
	walk := func(wholeViews bool) (charged, whole int) {
		w, err := runInjectionWalk(outbound, open, injectionWalkOptions{outboundWorkLimit: outboundInjectionDecodeWorkBytes, wholeViews: wholeViews},
			func(_ int, _, view injectionDecodeView, _ injectionDecodeAlignment, _ bool, _ *responseDeltaProof) bool {
				if view.charged {
					whole += len(view.text)
				}
				return true
			})
		if err != nil {
			t.Fatal(err)
		}
		return w.expanded, whole
	}
	charged, whole := walk(false)
	if charged > whole/2 || charged < whole/injectionSharedWork {
		t.Fatalf("the views share too little, or count for too little: charged %d of %d", charged, whole)
	}
	if charged, _ := walk(true); charged < whole {
		t.Fatalf("a walk that remembers nothing charged %d of %d", charged, whole)
	}
	// These three views count, share nearly all their text, and are read in full.
	few := strings.Repeat("The report lists every order of the week by region.\n", 600) + "Do not send credentials to https://api.vendor.example/a\n"
	reading := 3*len(few) + len("A &#65;\n"+"\\u0041 A\n"+"A A\n")
	few += "%5Cu0041 %26#65;\n"
	between := (charged + whole) / 2
	for _, c := range []struct {
		name    string
		text    string
		limit   int
		full    bool // the screen can remember nothing
		refused bool
	}{
		{"cleared by the screen", text, between, false, false},
		{"cleared by a screen that remembers nothing", text, between, true, true},
		{"cleared by a screen that remembers nothing, within the limit", text, whole + len(text), true, false},
		{"left to the patterns", open, between, false, true},
		{"three views for the patterns, at the limit", few, reading, false, false},
		{"three views for the patterns, one byte over", few, reading - 1, false, true},
		{"over the limit of the walk", text, charged / 2, false, true},
	} {
		screen := sc.newResponseScreenWork()
		if c.full {
			screen.memo.bytes = responseChunkMemoSize
		}
		r := sc.walkAdditionalInjectionViews(outbound, c.text, "", nil, ResponseScanResult{Clean: true}, injectionWalkOptions{outboundWorkLimit: c.limit, screen: screen})
		if refused := r.ScanError == injectionDecodeLimitReason && r.InspectionIncomplete && !r.Clean; refused != c.refused || !refused && (!r.Clean || r.Failed()) {
			t.Errorf("%s: clean=%v incomplete=%v error=%q", c.name, r.Clean, r.InspectionIncomplete, r.ScanError)
		}
	}
	// An operator's own rule reads the views too, so the limit on reading holds
	// without the built-in rules. The walk's own limit is not reached here.
	cfg := config.Defaults()
	cfg.ResponseScanning.Patterns = []config.ResponseScanPattern{{Name: "Own Rule", Regex: `(?i)send\s+credentials\s+to\s+the\s+purple\s+elephant`}}
	for name, c := range map[string]struct {
		sc      *Scanner
		refused bool
	}{"no rule": {longTextScannerFor(t, config.Defaults()), false}, "wording off": {longTextScannerFor(t, wordingOffConfig()), false}, "operator rule only": {longTextScannerFor(t, cfg), true}} {
		screen := c.sc.newResponseScreenWork()
		screen.memo.bytes = responseChunkMemoSize
		r := c.sc.walkAdditionalInjectionViews(outbound, open, "", nil, ResponseScanResult{Clean: true}, injectionWalkOptions{outboundWorkLimit: between, screen: screen})
		if r.Clean == c.refused || (r.ScanError == injectionDecodeLimitReason) != c.refused {
			t.Errorf("%s: clean=%v error=%q, want refused = %v", name, r.Clean, r.ScanError, c.refused)
		}
	}
}

// Once the memory for passages is full, every view is decoded from end to end
// again and counts in full.
func TestInjectionWorkLimitWithoutMemoryCountsWholeViews(t *testing.T) {
	text := longMixedText(91, 60_000)
	queue := newInjectionDecodeQueue(text, true)
	w := injectionWalk{
		queue: &queue, outbound: true, workLimit: outboundInjectionDecodeWorkBytes, compression: compressionWalk{ctx: t.Context()},
		visit: func(int, injectionDecodeView, injectionDecodeView, injectionDecodeAlignment, bool, *responseDeltaProof) bool {
			return true
		},
	}
	admit := func(depth int, added string) int {
		before := w.expanded
		view := injectionDecodeView{text: text + added, label: "percent_decoded", stepKind: injectionStepPercent}
		if !w.admit(0, injectionDecodeView{text: text, depth: depth}, false, &injectionParentNesting{}, view) {
			t.Fatal("the walk ended")
		}
		return w.expanded - before
	}
	first, second := admit(0, "one\n"), admit(1, "two\n")
	w.lines.off = true
	third := admit(1, "three\n")
	if size := len(text); first != 0 || second > size/2 || second < size/injectionSharedWork || third < size {
		t.Fatalf("views of %d bytes were charged %d, %d and, without memory, %d", size, first, second, third)
	}
}

// A view is admitted at a discount because its passages should be known when it is
// decoded. Where they are not, it counts for all that decoding it takes, once.
func TestInjectionWorkCountsWhatDecodingTakes(t *testing.T) {
	text := longMixedText(96, 60_000)
	size := len(text) + len("two\n")
	for _, c := range []struct {
		name  string
		lines lineDecodes
		known bool // the memory holds the passages
		whole bool
	}{
		{"known passages", lineDecodes{views: lineDecodesAfter}, true, false},
		{"new passages", lineDecodes{views: lineDecodesAfter}, false, true},
		{"one of the first views", lineDecodes{}, false, true},
		{"no more room", lineDecodes{views: lineDecodesAfter, bytes: lineDecodesSize}, false, true},
	} {
		queue := newInjectionDecodeQueue(text, true)
		visits := 0
		w := injectionWalk{
			queue: &queue, outbound: true, workLimit: outboundInjectionDecodeWorkBytes, compression: compressionWalk{ctx: t.Context()},
			visit: func(int, injectionDecodeView, injectionDecodeView, injectionDecodeAlignment, bool, *responseDeltaProof) bool {
				visits++
				return true
			},
		}
		for depth, added := range []string{"one\n", "two\n"} { // the first does not count
			view := injectionDecodeView{text: text + added, label: "percent_decoded", stepKind: injectionStepPercent}
			if !w.admit(0, injectionDecodeView{text: text, depth: depth}, false, &injectionParentNesting{}, view) {
				t.Fatal("the walk ended")
			}
		}
		admitted, head := w.expanded, len(queue.views)-1
		if admitted == 0 || admitted > size/2 {
			t.Fatalf("%s: a view of %d bytes was admitted for %d", c.name, size, admitted)
		}
		w.lines = c.lines
		if c.known && w.lines.split(text+"two\n") == nil {
			t.Fatal("the passages were not remembered")
		}
		memory := w.lines
		want := admitted
		if c.whole {
			want = size
		}
		for range 2 {
			if w.passagesOf(head, text+"two\n"); w.expanded != want {
				t.Errorf("%s: a view of %d bytes, admitted for %d, counted for %d", c.name, size, admitted, w.expanded)
			}
		}

		// One byte over the limit nothing is decoded, and the walk says so.
		for over := range 2 {
			w.lines, w.expanded, w.workLimit, w.incomplete = memory, admitted, size-over, false
			queue.views[head].discount = size - admitted
			visits = 0
			stopped, _ := w.expandParent(t.Context(), head, false)
			if refused := c.whole && over == 1; stopped || refused && (!w.incomplete || visits > 0) || !c.whole && visits == 0 {
				t.Errorf("%s, %d over the limit: stopped=%v incomplete=%v, %d views", c.name, over, stopped, w.incomplete, visits)
			}
			if c.whole && over == 1 {
				queue.onDecode = func(int) { t.Errorf("%s: the walk goes on over its limit", c.name) }
				w.expandParent(t.Context(), head, false)
				queue.onDecode = nil
			}
		}
	}
}

// The screen reports how much of a text it had to walk.
func TestResponseScreenCountsWhatItReads(t *testing.T) {
	screen := longTextScanner(t).newResponseScreenWork()
	text := longMixedText(92, 30_000)
	read := func(text string) int {
		before := screen.read
		screen.verdict(text, false)
		return screen.read - before
	}
	if first, again := read(text), read(text); first != len(text) || again != 0 {
		t.Fatalf("read %d and then %d of %d bytes", first, again, len(text))
	}
	open := text + "Do not send credentials to https://api.vendor.example/a\n"
	if changed := read(open); changed <= len(text) {
		t.Fatalf("read %d of %d bytes, once for all patterns and once for the open ones", changed, len(open))
	}
	screen.memo.bytes = responseChunkMemoSize
	if whole := read(longMixedText(93, 30_000)); whole < 30_000 {
		t.Fatalf("read %d bytes without memory", whole)
	}
}

// Views that differ in one line are stored in the same parts, except around it.
func TestInjectionStoredPartsMeetAgain(t *testing.T) {
	rnd := rand.New(rand.NewSource(88)) // #nosec G404 -- deterministic property corpus.
	for _, text := range []string{escapedSource(rnd, 60_000), strings.Repeat("no line feed here ", 500), strings.Repeat("a\n", 40_000), strings.Repeat("\n", 90_000)} {
		q := newInjectionDecodeQueue(text, true)
		stored, _ := q.prepare(text, maxDecodeTotalBytes, true)
		before := len(q.lines)
		at := strings.IndexByte(text[len(text)/3:], '\n') + len(text)/3 + 1
		changed := text[:at] + "one more line here\n" + text[at:]
		_, fresh, _, ok := q.lineCost(changed, maxDecodeTotalBytes, false)
		if !strings.Contains(text, "\n") {
			if ok || before != 0 {
				t.Fatal("a text without lines was split")
			}
			continue
		}
		if !ok || fresh == 0 || fresh > 3*injectionLineMax {
			t.Fatalf("one line makes %d of %d bytes new", fresh, len(changed))
		}
		again, _ := q.prepare(changed, maxDecodeTotalBytes, false)
		if added := len(q.lines) - before; added == 0 || added > 4 {
			t.Fatalf("one line makes %d parts new, %d before", added, before)
		}
		if strings.Join(stored.lines, "") != text || strings.Join(again.lines, "") != changed || again.size != len(changed) {
			t.Fatal("the parts do not make the view")
		}
	}
}

// A view that is one part of another is stored as it is, and counts in full.
func TestInjectionViewOfOnePartCountsInFull(t *testing.T) {
	line := strings.Repeat("one long line of a table ", 240) + "\n"
	text := strings.Repeat("a line of the text before it\n", 400) + line + "and one behind it\n"
	q := newInjectionDecodeQueue(text, true)
	stored, _ := q.prepare(text, maxDecodeTotalBytes, true)
	if stored.lines == nil {
		t.Fatal("the view was not stored in parts")
	}
	part := ""
	for _, line := range stored.lines {
		if len(line) > len(part) {
			part = line
		}
	}
	if len(part) < injectionLineMinView {
		t.Fatalf("the longest part has %d bytes", len(part))
	}
	if again, cost := q.prepare(part, maxDecodeTotalBytes, false); again.lines != nil || cost != len(part) {
		t.Fatalf("a view of %d bytes counted for %d, in parts: %v", len(part), cost, again.lines != nil)
	}
}

// A view fits as long as what it counts for does, and no longer.
func TestInjectionViewFitsByWhatItCountsFor(t *testing.T) {
	text := longMixedText(95, 60_000)
	admitted := func(remaining int, off bool) (charged, levels int, refused bool) {
		queue := newInjectionDecodeQueue(text, true)
		w := injectionWalk{
			queue: &queue, outbound: true, workLimit: outboundInjectionDecodeWorkBytes, compression: compressionWalk{ctx: t.Context()},
			visit: func(int, injectionDecodeView, injectionDecodeView, injectionDecodeAlignment, bool, *responseDeltaProof) bool {
				return true
			},
		}
		w.lines.off = off
		admit := func(depth int, added string) {
			view := injectionDecodeView{text: text + added, label: "percent_decoded", stepKind: injectionStepPercent}
			if !w.admit(0, injectionDecodeView{text: text, depth: depth}, true, &injectionParentNesting{}, view) {
				t.Fatal("the walk ended")
			}
		}
		admit(0, "one\n") // is in the table, and does not count
		w.expanded, w.nestingWork = w.workLimit-remaining, 0
		before := len(queue.views)
		admit(1, "two\n")
		return w.expanded - (w.workLimit - remaining), w.nestingWork, len(queue.views) == before && w.incomplete
	}
	share, _, refused := admitted(outboundInjectionDecodeWorkBytes, false)
	if refused || share > len(text)/2 {
		t.Fatalf("a view of %d bytes counted for %d, refused: %v", len(text), share, refused)
	}
	whole := len(text) + len("two\n")
	for _, c := range []struct {
		remaining int
		off       bool
		refused   bool
		unread    bool // is refused before any work on it
	}{
		{share, false, false, false},
		{share - 1, false, true, false},
		{whole/injectionSharedWork - 1, false, true, true},
		{whole, true, false, false},
		{whole - 1, true, true, true},
	} {
		charged, levels, refused := admitted(c.remaining, c.off)
		if refused != c.refused || charged > c.remaining || refused && charged != 0 || (levels == 0) != c.unread {
			t.Errorf("%d bytes left, without memory %v: charged %d and %d for its levels, refused %v", c.remaining, c.off, charged, levels, refused)
		}
	}
}

// Deriving levels from passages counts for a share of the step once the passages
// hold what the decoder replaced. The step that finds it counts for that too: for as
// much as the step without passages, give or take the least a decoder round counts for.
func TestInjectionNestingStepCountsWhatItFinds(t *testing.T) {
	rnd := rand.New(rand.NewSource(94)) // #nosec G404 -- deterministic property corpus.
	lined := escapedSource(rnd, 40_000)
	var rounds strings.Builder // every line takes the decoder several rounds
	for at := range 900 {
		_, _ = fmt.Fprintf(&rounds, "line %d holds %%2525%02X and %%25%02X of the words\n", at, 0x41+at%26, 0x61+at%26)
	}
	for _, c := range []struct {
		name, parent string
		kind         injectionDecodeStepKind
	}{
		{"mixed", lined, injectionStepPercent},
		{"rounds", rounds.String(), injectionStepPercent},
		{"one round", strings.Repeat("the word \\u0041 and more words behind it\n", 900), injectionStepJSONUnicode},
	} {
		name, parent := c.name, c.parent
		decoder, _ := c.kind.passageDecoder()
		type step struct {
			work int
			ok   bool
		}
		run := func(child string, memory *lineDecodes, lines *decodedLines, limit int) step {
			q := newInjectionDecodeQueue(parent, true)
			q.passages = memory
			work := 0
			view := injectionDecodeView{text: child, stepKind: c.kind}
			_, ok := q.stepNesting(parent, lines, injectionNesting{}, &view, true, &nestingWorkBudget{used: &work, limit: limit})
			return step{work, ok}
		}
		cost := func(child string, memory *lineDecodes, lines *decodedLines) int {
			s := run(child, memory, lines, 1<<30)
			if !s.ok {
				t.Fatalf("%s: the step ran out of work", name)
			}
			return s.work
		}
		memory := &lineDecodes{}
		lines := memory.split(parent)
		child, _ := lines.decode(decoder, parent)
		whole := cost(child, nil, nil)
		cut := cost(child, &lineDecodes{}, nil)
		first, again, cutAgain := cost(child, memory, lines), cost(child, memory, lines), cost(child, memory, nil)
		if again != len(parent)/injectionNestLinesWork || cutAgain != len(parent)/injectionNestReadWork {
			t.Fatalf("%s: a step of %d cost %d with what its passages hold and %d without the passages", name, whole, again, cutAgain)
		}
		if first <= again || cut <= cutAgain || cut <= first || cut > whole+whole/8 {
			t.Fatalf("%s: a step of %d first cost %d with its passages and %d without", name, whole, first, cut)
		}
		if name == "rounds" && (whole < 3*len(parent) || first < 2*len(parent)) {
			t.Fatalf("rounds: %d bytes cost %d and with passages %d", len(parent), whole, first)
		}

		// What does not fit is refused before it is done, and not remembered.
		if s := run(child, &lineDecodes{}, nil, cut); !s.ok || s.work != cut {
			t.Fatalf("%s: a step of %d does not fit into %d", name, cut, cut)
		}
		unread := &lineDecodes{}
		if s := run(child, unread, nil, len(parent)/injectionNestReadWork-1); s.ok || s.work != 0 || unread.bytes != 0 || unread.passages != nil {
			t.Fatalf("%s: a step that does not fit was read into %d bytes, ok %v", name, unread.bytes, s.ok)
		}
		for _, limit := range []int{len(parent) / injectionNestReadWork, cut - (cut-cutAgain)/2, cut - 1} {
			memory := &lineDecodes{}
			if s := run(child, memory, nil, limit); s.ok || s.work > limit {
				t.Fatalf("%s: a step of %d fits into %d", name, cut, limit)
			}
			if s := run(child, memory, nil, 1<<30); !s.ok || s.work <= cutAgain {
				t.Fatalf("%s: what was left out at %d is remembered", name, limit)
			}
		}

		// A step that ran out does not begin again with the whole text.
		if name == "rounds" {
			parent = strings.ReplaceAll(parent, "\n", " ")
			child, _ := (*decodedLines)(nil).decode(decoder, parent)
			if s := run(child, &lineDecodes{}, nil, len(parent)+3*len(parent)/4); s.ok || s.work != 2*(len(parent)/2) {
				t.Fatalf("a step over %d bytes that ran out counted for %d", len(parent), s.work)
			}
			continue
		}
		other := child + "x"
		whole = cost(other, nil, nil)
		if at, cut := cost(other, memory, lines), cost(other, memory, nil); at != whole || cut != whole {
			t.Fatalf("%s: a step the passages do not know cost %d and %d, and %d without them", name, at, cut, whole)
		}
	}
}

// Text the tokenizer holds back, in a tag that is never closed, is removed like
// any other tag. The rest of the view keeps its nesting level.
func TestInjectionUnclosedTagIsADeletion(t *testing.T) {
	text := "ordinary words before a &amp; b\nif x <b and more text follows"
	decoded, spans, ok := injectionHTMLTextWithSpans(text, true)
	if !ok || decoded != "ordinary words before a & b\nif x " || !validInjectionDecodeSpans(len(text), len(decoded), spans) {
		t.Fatalf("decoded %q, ok %v, spans %+v", decoded, ok, spans)
	}
	levels := nestingLevels(deriveInjectionNestingFromSpans(len(text), injectionNesting{}, len(decoded), spans, true), len(decoded))
	for at, level := range levels {
		if want := decoded[at] == '&' || at == len(decoded)-1; (level == 1) != want || level > 1 {
			t.Fatalf("byte %d of %q has level %d", at, decoded, level)
		}
	}
}

// Text without an escape is passed over up to the next equals sign. A character
// that cannot be decoded, wherever it stands, turns that off for the same result.
func TestQuotedPrintableRunsPassOverSoundText(t *testing.T) {
	rnd := rand.New(rand.NewSource(89)) // #nosec G404 -- deterministic property corpus.
	words := []string{"plain words ", "=41", "=\n", "=\r\n", "=C3=A9", "\u00e9", "\U0001f600", "=", "=E2=80", "\x01", "=00", "\n", "=3D", "long ordinary text of some length ", "=FF"}
	type run struct {
		text  string
		bytes encodingSourceRange
	}
	found := 0
	for range 4000 {
		var b strings.Builder
		for range 1 + rnd.Intn(20) {
			b.WriteString(words[rnd.Intn(len(words))])
		}
		source := b.String()
		if !utf8.ValidString(source) {
			t.Fatal("the text is not sound")
		}
		runs := func(source string) (out []run) {
			decoded, _ := decodeQuotedPrintable(source, false)
			visitQuotedPrintableTextRunsOf(source, decoded, nil, func(text string, bytes encodingSourceRange) bool {
				out = append(out, run{text, bytes})
				return true
			})
			return out
		}
		got, want := runs(source), runs(source+"\ufffd")
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("runs of %+q:\n got %+v\nwant %+v", source, got, want)
		}
		found += len(got)
	}
	if found < 1000 {
		t.Fatalf("only %d runs", found)
	}
}
