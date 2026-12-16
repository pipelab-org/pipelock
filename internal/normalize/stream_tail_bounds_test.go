// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package normalize

import (
	"errors"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestBenignStreamTailBoundsAndBudget(t *testing.T) {
	const window = 512
	chunk := strings.Repeat(" 公園の花壇と木漏れ日", 2300)
	budget := NewStreamTailBudget(StreamTailMaxBytes + 2*StreamTailEntryBytes)
	first, second := NewStreamTail(budget), NewStreamTail(budget)
	if err := first.Retain(chunk, "", window); err != nil {
		t.Fatal(err)
	}
	for _, next := range []string{" 新しい朝", " 川辺の景色", " 静かな道"} {
		want, err := RetainStreamTail(first.String(), next, " ", window)
		if err != nil {
			t.Fatal(err)
		}
		if err := first.Retain(next, " ", window); err != nil {
			t.Fatal(err)
		}
		if got := first.String(); got != want || !utf8.ValidString(got) || len(got) > StreamTailMaxBytes {
			t.Fatalf("incremental retention differs: got %d bytes, want %d", len(got), len(want))
		}
	}
	if err := second.Retain(chunk, "", window); !errors.Is(err, ErrStreamTailBudget) {
		t.Fatalf("shared budget: got %v, want ErrStreamTailBudget", err)
	}
	// The refused tail keeps its raw window, reserved past the limit.
	raw := RetainStreamTailRaw("", chunk, "", window)
	if second.String() != raw || budget.Used() > budget.Limit()+StreamTailCost(raw) {
		t.Fatalf("kept %d bytes, charged %d bytes against %d limit", second.Len(), budget.Used(), budget.Limit())
	}
	first.Reset()
	second.Reset()
	if used := budget.Used(); used != 0 {
		t.Fatalf("charged %d bytes after reset", used)
	}
}

func TestStreamTailKeepsHexBehindLetterPadding(t *testing.T) {
	// The reassembly hex codec deletes every byte outside 0-9a-fA-F, letters
	// included, so a run of g-v joins two hex halves the same way spaces do.
	// Those letters fill every other class and must not end the hex window.
	const window = 4096
	half := strings.Repeat("4a", 20)
	for _, filler := range []string{"g", "V", "gh ij ", "x"} {
		padding := strings.Repeat(filler, 2*window/len(filler))
		got, err := RetainStreamTail("", half+padding, "", window)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(got, half) {
			t.Fatalf("%q padding evicted the hex half (%d bytes kept)", filler, len(got))
		}
	}
}

func TestStreamTailMatchableRunEndsWindow(t *testing.T) {
	// "a" belongs to the plain class and to every alphabet, so no view
	// deletes it and a full window of it ends the tail.
	const window = 4096
	prefix := "earlier text "
	filler := strings.Repeat("a", window+1)
	got, err := RetainStreamTail(prefix, filler, "", window)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(got, "earlier") {
		t.Fatalf("a full matchable window kept the earlier text (%d bytes)", len(got))
	}
}

func TestStreamTailOrdinaryProseStaysBelowTheCap(t *testing.T) {
	// Hex digits are the scarcest class in English prose, so they size the
	// tail: several windows of raw text, well short of StreamTailMaxBytes.
	const window = 4096
	vocab := strings.Fields("the gardens rivers lights greens quietly mornings windows smaller clearly stories blues warmly roads fields clouds brighter leaves homes fresher stones rounded hills softly rains trees calmly lakes longer paths newer days")
	state := uint64(1)
	var b strings.Builder
	for b.Len() < 80_000 {
		for range 24 {
			state = state*6364136223846793005 + 1442695040888963407
			b.WriteByte(' ')
			b.WriteString(vocab[(state>>33)%uint64(len(vocab))])
		}
	}
	got, err := RetainStreamTail("", b.String(), "", window)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) > StreamTailMaxBytes/2 {
		t.Fatalf("prose tail is %d bytes, want at most %d", len(got), StreamTailMaxBytes/2)
	}
	if digits := streamTailHexCount(got); digits != window {
		t.Fatalf("prose tail holds %d hex digits, want exactly %d", digits, window)
	}
}

func TestStreamTailKeepsHexSplitBySpaces(t *testing.T) {
	const window = 32
	body := strings.Repeat("ab ", 40)
	got, err := RetainStreamTail("", strings.TrimRight(body, " "), "", window)
	if err != nil {
		t.Fatal(err)
	}
	digits := 0
	for i := 0; i < len(got); i++ {
		c := got[i]
		if (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F') {
			digits++
		}
	}
	if digits < window {
		t.Fatalf("kept %d hex digits, want at least %d in %q", digits, window, got)
	}
}

func TestStreamTailReadingLog(t *testing.T) {
	// The unit ends a numeric run. Older readings still fill the other
	// alphabets at different rates. Compute the shortest suffix directly.
	const window = 32
	log := strings.Repeat("2026 06 12 ", 24) + strings.Repeat("10 10 ", 12) + " kg"
	var count [StreamTailAlphabets]int
	start := len(log)
	for count[StreamTailBase64Std] < window || count[StreamTailBase64URL] < window ||
		count[StreamTailBase32Folded] < window || count[StreamTailBase32HexFolded] < window {
		start--
		for a := range StreamTailAlphabets {
			if a.Contains(log[start]) {
				count[a]++
			}
		}
	}
	got, err := RetainStreamTail("", log, "", window)
	if err != nil || got != log[start:] {
		t.Fatalf("reading window got %d bytes, want %d, error %v", len(got), len(log)-start, err)
	}
}

func TestStreamTailLanguageChange(t *testing.T) {
	const window = 32
	for _, next := range []struct{ separator, text string }{
		{" ", strings.Repeat("morning sun ", 15)},
		{" morning ", strings.Repeat("22 ", 14)},
		{" ", "morning"},
	} {
		budget := NewStreamTailBudget(StreamTailMaxBytes + StreamTailEntryBytes)
		tail := NewStreamTail(budget)
		for _, part := range []struct{ separator, text string }{
			{"", strings.Repeat("公園の朝 ", 6000)}, next, {" ", strings.Repeat("22 ", 14)},
		} {
			want, err := RetainStreamTail(tail.String(), part.text, part.separator, window)
			if err != nil {
				t.Fatal(err)
			}
			if err := tail.Retain(part.text, part.separator, window); err != nil {
				t.Fatal(err)
			}
			if tail.String() != want || budget.Used() != StreamTailCost(want) {
				t.Errorf("incremental tail %d bytes, want %d, budget %d", tail.Len(), len(want), budget.Used())
			}
		}
	}
}

func TestStreamTailGrowingWindow(t *testing.T) {
	const window = 512
	budget := NewStreamTailBudget(StreamTailMaxBytes + StreamTailEntryBytes)
	tail := NewStreamTail(budget)
	appendAndCheck := func(text, separator string, size int) {
		t.Helper()
		want, err := RetainStreamTail(tail.String(), text, separator, size)
		if err != nil {
			t.Fatal(err)
		}
		if err := tail.Retain(text, separator, size); err != nil {
			t.Fatal(err)
		}
		if tail.String() != want || budget.Used() != StreamTailCost(want) {
			t.Fatalf("retained %d bytes, want %d, charged %d", tail.Len(), len(want), budget.Used())
		}
		if tail.hexKnown {
			if count := streamTailHexCount(want); tail.hexCount != count {
				t.Fatalf("retained count %d, want %d", tail.hexCount, count)
			}
		}
	}
	for _, end := range []struct{ text, separator string }{
		{strings.Repeat("morning walk ", 80), " "},
		{strings.Repeat("12 ", 64), " pages "},
		{strings.Repeat("24 ", 256), " "},
		{strings.Repeat("公園の朝 ", 6000), " "},
	} {
		for range 32 {
			appendAndCheck("朝日 12", " 3 ", window)
			if !tail.hexKnown {
				t.Fatal("missing count before reaching the cap")
			}
		}
		appendAndCheck(end.text, end.separator, window)
		appendAndCheck("川辺の景色", " ", 16)
		tail.Reset()
		if tail.hexKnown || tail.hexCount != 0 || budget.Used() != 0 {
			t.Fatal("retained state after reset")
		}
	}

	// Exhaust the budget while growing. The fallback must discard the
	// cached count along with the old prefix.
	appendAndCheck("朝日 12", "", window)
	remaining := budget.Limit() - budget.Used()
	if !budget.Adjust(remaining) {
		t.Fatal("could not reserve remaining budget")
	}
	next := strings.Repeat("川辺 ", 80)
	want := RetainStreamTailRaw(tail.String(), next, "", 4)
	if err := tail.Retain(next, "", 4); !errors.Is(err, ErrStreamTailBudget) {
		t.Fatalf("expected budget fallback, got %v", err)
	}
	if tail.String() != want || tail.hexKnown || tail.hexCount != 0 || budget.Used() != remaining+StreamTailCost(want) {
		t.Fatal("incorrect retention after budget fallback")
	}
}

func TestStreamTailBudgetRefusalKeepsRawWindow(t *testing.T) {
	// A refused budget costs the longer window only. The fixed raw window is
	// what streams kept before tails were budgeted, and it is still kept
	// when nothing is left, so the next message is joined as it always was.
	const window = 64
	budget := NewStreamTailBudget(StreamTailCost("short"))
	tail := NewStreamTail(budget)
	if err := tail.Retain("short", "", window); err != nil {
		t.Fatal(err)
	}
	next := strings.Repeat("morning walk ", 40)
	want := RetainStreamTailRaw("short", next, " ", window)
	if err := tail.Retain(next, " ", window); !errors.Is(err, ErrStreamTailBudget) {
		t.Fatalf("got %v, want ErrStreamTailBudget", err)
	}
	if tail.String() != want || tail.Len() < window {
		t.Fatalf("kept %d bytes, want the %d-byte raw window", tail.Len(), len(want))
	}
	if budget.Used() != StreamTailCost(want) {
		t.Fatalf("charged %d, want %d", budget.Used(), StreamTailCost(want))
	}
	other := NewStreamTail(budget)
	if err := other.Retain("x", "", window); !errors.Is(err, ErrStreamTailBudget) || other.String() != "x" {
		t.Fatalf("second tail: got %q and %v, want its raw window and ErrStreamTailBudget", other.String(), err)
	}
	tail.Reset()
	other.Reset()
	if budget.Used() != 0 {
		t.Fatalf("charged %d bytes after reset", budget.Used())
	}
}

func TestStreamTailInvalidWindowErrors(t *testing.T) {
	for _, window := range []int{0, StreamTailMaxBytes + 1} {
		got, err := RetainStreamTail("prior", "next", " ", window)
		if !errors.Is(err, ErrStreamTailLimit) || got != "" {
			t.Fatalf("RetainStreamTail(window=%d) = (%q, %v), want (\"\", ErrStreamTailLimit)", window, got, err)
		}

		budget := NewStreamTailBudget(StreamTailMaxBytes)
		tail := NewStreamTail(budget)
		if err := tail.Retain("populated tail", "", 64); err != nil {
			t.Fatalf("setup retain failed: %v", err)
		}
		beforeText := tail.String()
		beforeUsed := budget.Used()
		if err := tail.Retain("more", " ", window); !errors.Is(err, ErrStreamTailLimit) {
			t.Fatalf("StreamTail.Retain(window=%d) = %v, want ErrStreamTailLimit", window, err)
		}
		if tail.String() != beforeText || budget.Used() != beforeUsed {
			t.Fatalf("invalid window=%d mutated tail (%q -> %q) or budget (%d -> %d)",
				window, beforeText, tail.String(), beforeUsed, budget.Used())
		}
	}
}

func TestStreamTailBudgetRefusalCapsFallbackAtMaxBytes(t *testing.T) {
	// With matchableBytes == StreamTailMaxBytes and 3-byte runes, RetainStreamTailRaw
	// rounds up past 65,536 bytes. Budget refusal must still keep the tail within
	// StreamTailMaxBytes on a valid UTF-8 rune boundary.
	threeByteRunes := strings.Repeat("朝", StreamTailMaxBytes/3+10)
	budget := NewStreamTailBudget(1024)
	tail := NewStreamTail(budget)
	if err := tail.Retain(threeByteRunes, "", StreamTailMaxBytes); !errors.Is(err, ErrStreamTailBudget) {
		t.Fatalf("got %v, want ErrStreamTailBudget", err)
	}
	if tail.Len() > StreamTailMaxBytes || tail.Len() < StreamTailMaxBytes-utf8.UTFMax {
		t.Fatalf("fallback retained %d bytes, want <= %d and within one rune of cap", tail.Len(), StreamTailMaxBytes)
	}
	if !utf8.ValidString(tail.String()) {
		t.Fatal("fallback tail is not valid UTF-8")
	}
	if budget.Used() != StreamTailCost(tail.String()) {
		t.Fatalf("charged %d bytes, want %d", budget.Used(), StreamTailCost(tail.String()))
	}
}
