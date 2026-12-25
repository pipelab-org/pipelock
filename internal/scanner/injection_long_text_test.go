// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"math/rand"
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

func longTextScanner(t *testing.T) *Scanner {
	t.Helper()
	cfg := config.Defaults()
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

// Deriving levels from passages counts for a share of the step, and for no more
// than the step where the passages do not tell.
func TestInjectionNestingStepCostsAtMostTheView(t *testing.T) {
	parent := escapedSource(rand.New(rand.NewSource(94)), 40_000) // #nosec G404 -- deterministic property corpus.
	cost := func(child string, memory *lineDecodes, lines *decodedLines) int {
		q := newInjectionDecodeQueue(parent, true)
		q.passages = memory
		work := 0
		view := injectionDecodeView{text: child, stepKind: injectionStepPercent}
		if _, ok := q.stepNesting(parent, lines, injectionNesting{}, &view, true, &nestingWorkBudget{used: &work, limit: 1 << 30}); !ok {
			t.Fatal("the step ran out of work")
		}
		return work
	}
	memory := &lineDecodes{}
	lines := memory.split(parent)
	child, _ := lines.decode(passagePercent, parent)
	whole := cost(child, nil, nil)
	if at, cut := cost(child, memory, lines), cost(child, memory, nil); at > whole/injectionNestLinesWork || cut > whole/injectionNestReadWork || at < whole/8 || cut <= at {
		t.Fatalf("a step of %d cost %d with its passages and %d without", whole, at, cut)
	}
	other := child + "x"
	whole = cost(other, nil, nil)
	if at, cut := cost(other, memory, lines), cost(other, memory, nil); at != whole || cut != whole {
		t.Fatalf("a step the passages do not know cost %d and %d, and %d without them", at, cut, whole)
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
