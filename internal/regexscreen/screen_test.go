// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package regexscreen

import (
	"math/rand"
	"regexp"
	"strings"
	"sync"
	"testing"
)

func TestScreenDifferential(t *testing.T) {
	atoms := []string{"a", "b", "[a-z]", "(?i:k)", "(?i:s)", "\\pL", ".", "(?s:.)", "(a|b)", "[^a]", "[01]", "é", "\\x{fffd}", "\\b", "\\B", "^", "$", "\\A", "\\z", "(?m:^)", "(?m:$)", "()"}
	quant := []string{"", "?", "*", "+", "{1,3}"}
	pieces := []string{"a", "b", "0", "\n", " ", "é", "K", "ſ", "\xff", "\xc3", "界"}
	rnd := rand.New(rand.NewSource(37)) // #nosec G404 -- deterministic property corpus.
	for i := range 500 {
		expr := atoms[i%len(atoms)]
		for range rnd.Intn(6) {
			expr += "(?:" + atoms[rnd.Intn(len(atoms))] + ")" + quant[rnd.Intn(len(quant))]
		}
		re := regexp.MustCompile(expr)
		s := new(Budget).New(re)
		for j := range 32 {
			var buf strings.Builder
			for range rnd.Intn(j + 1) {
				buf.WriteString(pieces[rnd.Intn(len(pieces))])
			}
			text := buf.String()
			if got, want := s.Maybe(re, text), re.MatchString(text); got != want {
				t.Fatalf("%q on %q: got %v want %v", expr, text, got, want)
			}
		}
	}
}

func TestScreenEdges(t *testing.T) {
	for expr, inputs := range map[string][]string{
		"\\A\\z": {"", "a"}, "(?m)^a$": {"ba", "b\na\nb", "a"}, "\\ba\\b": {"aa", " a!", "a", "éa"}, "\\Ba\\B": {"aaa", "a"}, "(?i)ks": {"Kſ", "KS", "xks"}, "\\x{fffd}\\z": {"\xff", "\xc3", "x"}, "a.*b": {"a\nb", "axxb"}, "(?s)a.*b": {"a\nb"}, "(a|b)*z": {"bbaz", "aa"}, "é{2}": {"éé", "é"}, "[^\\x00-\\x{10ffff}]": {"", "a"},
	} {
		re := regexp.MustCompile(expr)
		s := new(Budget).New(re)
		for _, text := range inputs {
			if s.Maybe(re, text) != re.MatchString(text) {
				t.Fatalf("%q on %q", expr, text)
			}
		}
	}
}

func TestScreenFallback(t *testing.T) {
	re := regexp.MustCompile("a{300}b")
	s := new(Budget).New(re)
	if !s.Maybe(re, strings.Repeat("a", 300)) || s.d.Load().count != maxStates {
		t.Fatal("state overflow did not defer")
	}
	original := regexp.MustCompile("a")
	bound := new(Budget).New(original)
	if bound.Maybe(original, "z") || !bound.Maybe(regexp.MustCompile("z"), "z") {
		t.Fatal("stale program")
	}
	if !new(Budget).compile("[").runFrom("", start, 0) || new(Budget).compile(strings.Repeat("a{1000}", 17)).walk != nil {
		t.Fatal("unsupported program")
	}
	d := new(Budget).compile("a")
	d.walk.generation = ^uint32(0)
	d.walk.marks[d.walk.prog.Start] = 1
	if !d.runFrom("a", start, 0) {
		t.Fatal("generation wrap lost a match")
	}
	if d.intern(' ', make([]uint32, 1)) == maybe {
		t.Fatal("unexpected overflow")
	}
	wide := make([]uint32, 257)
	for i := range wide {
		wide[i] = uint32(i)
	}
	if d.intern(' ', wide) != maybe {
		t.Fatal("wide frontier retained")
	}
	if !new(Budget).compile("é{300}").runFrom(strings.Repeat("é", 280), start, 0) {
		t.Fatal("unicode overflow")
	}
}

func TestScreenConcurrent(t *testing.T) {
	re := regexp.MustCompile("(?im)^k.*end$")
	s := new(Budget).New(re)
	// Warm ASCII transitions first so concurrent readers exercise runFast
	// alongside writers encountering non-ASCII and uncached transitions.
	if s.Maybe(re, "ordinary text") {
		t.Fatal("unexpected match on ordinary text")
	}
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			for range 50 {
				if s.Maybe(re, "ordinary text") {
					t.Error("false positive on warm ASCII")
				}
				if !s.Maybe(re, "plain\nK line END") {
					t.Error("lost match")
				}
				// Cold ASCII may return true on TryLock contention; exercise
				// concurrent state publication alongside warm readers.
				s.Maybe(re, "other ascii line")
			}
		})
	}
	wg.Wait()
}

func TestBudgetFallback(t *testing.T) {
	var b Budget
	if !b.charge(maxBytes) || b.charge(1) {
		t.Fatal("budget accounting")
	}
	re := regexp.MustCompile("a")
	screen := b.New(re)
	if !screen.Maybe(re, "b") || screen.d.Load().walk != nil || screen.d.Load().states != nil {
		t.Fatal("program cached beyond cap")
	}
	d := new(Budget).compile("a")
	d.budget.used.Store(maxBytes)
	if !d.runFrom("b", start, 0) {
		t.Fatal("state cached beyond cap")
	}
}

func TestRunFastResumeCheckpoint(t *testing.T) {
	re := regexp.MustCompile("z")
	s := new(Budget).New(re)
	prefix := strings.Repeat("x", 1024)
	if s.Maybe(re, prefix) {
		t.Fatal("unexpected match on ASCII prefix")
	}
	d := s.d.Load()
	if d == nil {
		t.Fatal("expected compiled machine")
	}
	withUnicode := prefix + "é"
	stateID, pos, _, ok := d.runFast(withUnicode)
	if ok {
		t.Fatal("expected runFast to stop at non-ASCII suffix")
	}
	if pos != len(prefix) {
		t.Fatalf("expected checkpoint at byte %d, got %d", len(prefix), pos)
	}
	if stateID < start {
		t.Fatalf("expected valid state checkpoint >= %d, got %d", start, stateID)
	}
	if s.Maybe(re, withUnicode) {
		t.Fatal("unexpected match on prefix + non-ASCII")
	}
	if !s.Maybe(re, withUnicode+"z") {
		t.Fatal("expected match after resumed non-ASCII suffix")
	}
}
