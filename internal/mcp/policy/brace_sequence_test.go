// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"context"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"mvdan.cc/sh/v3/syntax"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/testwait"
)

// braceSequenceElems parses a {x..y[..incr]} word into the sequence
// elements bash expands.
func braceSequenceElems(t *testing.T, word string) []*syntax.Word {
	t.Helper()
	f, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader("echo "+word), "")
	if err != nil {
		t.Fatalf("parse %q: %v", word, err)
	}
	w := f.Stmts[0].Cmd.(*syntax.CallExpr).Args[1]
	syntax.SplitBraces(w)
	if len(w.Parts) != 1 {
		return nil
	}
	be, ok := w.Parts[0].(*syntax.BraceExp)
	if !ok || !be.Sequence {
		return nil
	}
	return be.Elems
}

// braceSequenceCases are sequences with the words bash 5.3 expands them to.
var braceSequenceCases = []struct {
	word string
	want []string
}{
	// Zero padding: either end written 0N or -0N pads every term to the
	// longer end's width, the sign counting toward it.
	{"{01..03}", []string{"01", "02", "03"}},
	{"{1..010}", []string{"001", "002", "003", "004", "005", "006", "007", "008", "009", "010"}},
	{"{-01..2}", []string{"-01", "000", "001", "002"}},
	{"{-1..02}", []string{"-1", "00", "01", "02"}},
	{"{-05..-1}", []string{"-05", "-04", "-03", "-02", "-01"}},
	{"{1..-01}", []string{"001", "000", "-01"}},
	{"{00..2}", []string{"00", "01", "02"}},
	{"{-00..2}", []string{"000", "001", "002"}},
	{"{010..8..3}", []string{"010"}},
	// No padding: a lone 0, -0, or a sign.
	{"{0..2}", []string{"0", "1", "2"}},
	{"{-0..2}", []string{"0", "1", "2"}},
	{"{+01..3}", []string{"1", "2", "3"}},
	{"{-1..+01}", []string{"-1", "0", "1"}},
	// Steps: magnitude only, and 0 counts by 1.
	{"{1..5..0}", []string{"1", "2", "3", "4", "5"}},
	{"{1..3..-0}", []string{"1", "2", "3"}},
	{"{1..5..-2}", []string{"1", "3", "5"}},
	{"{5..1..2}", []string{"5", "3", "1"}},
	{"{1..3..01}", []string{"1", "2", "3"}},
	{"{1..2..9223372036854775807}", []string{"1"}},
	{"{9223372036854775806..9223372036854775807}", []string{"9223372036854775806", "9223372036854775807"}},
	// Letters count through the ASCII table, across the punctuation
	// between Z and a.
	{"{Z..a}", []string{"Z", "[", `\`, "]", "^", "_", "`", "a"}},
	{"{a..Z}", []string{"a", "`", "_", "^", "]", `\`, "[", "Z"}},
	{"{e..z..0}", strings.Split("e f g h i j k l m n o p q r s t u v w x y z", " ")},
	{"{a..e..-2}", []string{"a", "c", "e"}},
	{"{a..c..00}", []string{"a", "b", "c"}},
	{"{x..x..0}", []string{"x"}},
}

func TestBraceSequenceExpansion(t *testing.T) {
	for _, tc := range braceSequenceCases {
		t.Run(tc.word, func(t *testing.T) {
			elems := braceSequenceElems(t, tc.word)
			if elems == nil {
				t.Fatalf("%q is not a sequence", tc.word)
			}
			got, ok := expandBraceSequence(elems)
			if !ok || !slices.Equal(got, tc.want) {
				t.Errorf("%q = %q, %v; want %q", tc.word, got, ok, tc.want)
			}
		})
	}
	// {A..z} is 58 words: A..Z, the six between, a..z.
	got, ok := expandBraceSequence(braceSequenceElems(t, "{A..z}"))
	if !ok || len(got) != 58 || got[0] != "A" || got[57] != "z" || !slices.Contains(got, "c") {
		t.Errorf("{A..z} = %q, %v", got, ok)
	}
	// Forms bash leaves unexpanded are not expanded.
	for _, word := range []string{"{1..2..-9223372036854775808}", "{1..20..9223372036854775808}", "{1..9223372036854775808}"} {
		if elems := braceSequenceElems(t, word); elems != nil {
			if got, ok := expandBraceSequence(elems); ok {
				t.Errorf("%q expanded to %q", word, got)
			}
		}
	}
}

// TestBraceSequenceWords checks the words a letter sequence leaves after
// bash reads its \ and ` again: \ quotes the next character and goes away
// at the end of the word.
func TestBraceSequenceWords(t *testing.T) {
	w := &cwWalker{}
	f, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(`touch .envr{A..z..3}c x{Z..a} x{01..03}`), "")
	if err != nil {
		t.Fatal(err)
	}
	args := f.Stmts[0].Cmd.(*syntax.CallExpr).Args
	vals := func(i int) []string { return cwWordStrings(w.resolveWord(args[i], 0)) }
	if got := vals(1); !slices.Contains(got, ".envrc") {
		t.Errorf(".envr{A..z..3}c = %q, want .envrc from .envr\\c", got)
	}
	if got := vals(2); !slices.Contains(got, "x") || !slices.Contains(got, "x`") {
		t.Errorf("x{Z..a} = %q, want x (from x\\) and x`", got)
	}
	if got := vals(3); !slices.Equal(got, []string{"x01", "x02", "x03"}) {
		t.Errorf("x{01..03} = %q", got)
	}

	// A \ before a raw escape: bash reads them together, so .envr\c keeps
	// its backslash and is not .envrc.
	f, err = syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(`touch .envr{A..z..3}\c`), "")
	if err != nil {
		t.Fatal(err)
	}
	if got := cwWordStrings(w.resolveWord(f.Stmts[0].Cmd.(*syntax.CallExpr).Args[1], 0)); !slices.Contains(got, `.envr\c`) || slices.Contains(got, ".envrc") {
		t.Errorf(".envr{A..z..3}\\c = %q, want .envr\\c and no .envrc", got)
	}
	// A ` with text after it opens a command substitution bash cannot
	// close, and [ or ] may glob: the word names files the text does not
	// show.
	for _, cmd := range []string{"touch x{A..z..31}y", "touch x{Z..a}"} {
		if set := extractCommandWriteTargets([]string{cmd}, false); !set.opaqueTargets {
			t.Errorf("%q: want opaque targets, got %+v", cmd, set)
		}
	}

	pc := credentialRelocationConfig(t)
	pc.IncompleteAction = config.ActionBlock
	for _, cmd := range []string{
		`touch .envr{A..z}`,
		`touch .{e..z..0}nvrc`,
		`touch .envr{A..z..3}c`,
		`touch .envr{c..c..0}`,
	} {
		t.Run(cmd, func(t *testing.T) { assertShellBlockedCommandRule(t, pc, cmd) })
	}
	for _, cmd := range []string{
		`touch .claude/settings{A..z..3}json`,
		`touch .envr{A..z..3}\c`,
		`touch x{01..03}`,
	} {
		t.Run(cmd, func(t *testing.T) { assertShellUnmatched(t, pc, cmd) })
	}
}

// TestBraceSequenceMatchesBash compares expandBraceSequence with the words
// the installed bash prints for each sequence in a matrix of integer and
// single-case letter forms.
func TestBraceSequenceMatchesBash(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping real-bash comparison in -short mode")
	}
	if runtime.GOOS == "windows" {
		t.Skip("skipping POSIX bash comparison on Windows")
	}
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not found on PATH")
	}
	ends := []string{"0", "1", "-1", "3", "-3", "00", "01", "-01", "007", "-007", "10", "+2", "+02", "-0", "-00"}
	steps := []string{"", "0", "1", "2", "-2", "03", "-0", "7"}
	letters := [][2]string{{"a", "e"}, {"e", "a"}, {"A", "E"}, {"Q", "F"}, {"a", "a"}}
	var words []string
	for _, a := range ends {
		for _, b := range ends {
			for _, s := range steps {
				word := "{" + a + ".." + b
				if s != "" {
					word += ".." + s
				}
				words = append(words, word+"}")
			}
		}
	}
	for _, l := range letters {
		for _, s := range steps {
			word := "{" + l[0] + ".." + l[1]
			if s != "" {
				word += ".." + s
			}
			words = append(words, word+"}")
		}
	}
	var script strings.Builder
	for _, word := range words {
		script.WriteString("printf '%s ' " + word + "; echo\n")
	}
	ctx, cancel := context.WithTimeout(t.Context(), testwait.Deadline(10*time.Second))
	defer cancel()
	cmd := exec.CommandContext(ctx, "bash", "--noprofile", "--norc")
	cmd.Stdin = strings.NewReader(script.String())
	cmd.Env = []string{"LC_ALL=C"}
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("bash: %v", err)
	}
	lines := strings.Split(strings.TrimSuffix(string(out), "\n"), "\n")
	if len(lines) != len(words) {
		t.Fatalf("bash printed %d lines for %d words", len(lines), len(words))
	}
	for i, word := range words {
		want := strings.Fields(lines[i])
		elems := braceSequenceElems(t, word)
		if elems == nil {
			t.Errorf("%q: not parsed as a sequence; bash printed %q", word, want)
			continue
		}
		got, ok := expandBraceSequence(elems)
		if !ok || !slices.Equal(got, want) {
			t.Errorf("%q = %q, %v; bash printed %q", word, got, ok, want)
		}
	}
}
