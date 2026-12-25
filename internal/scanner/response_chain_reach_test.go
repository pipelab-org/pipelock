// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"math/rand"
	"reflect"
	"regexp"
	"regexp/syntax"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/config/configtest"
	"github.com/luckyPipewrench/pipelock/internal/normalize"
)

// No match that starts at a place ends beyond the reach from it, and a later
// place never reaches less far. Matching the rest of the text on its own can
// only add matches, because an assertion may hold at its artificial start.
func TestResponseReachCoversEveryMatch(t *testing.T) {
	rnd := rand.New(rand.NewSource(71)) // #nosec G404 -- deterministic property corpus.
	expressions := append([]string{
		`(?:[^\n]|\n[ \t]*){0,240}`, `(?s)\[[^\n]{1,160}\]\(\s*https?://[^)\s]+`, `(?:[^\n.!?]|\.\S){0,8}`,
		`(?:(?:ab|c)\s+)*x`, `(?:a{2,3}b?){1,4}`, `\S+@\S+`, `(?i)k+s{2}`, `.{0,3}(?s:.)`, `(?:|a|bc)(?:d|)`, `[\s\S]*z`,
	}, optimizerDifferentialExpressions...)
	for range 200 {
		expressions = append(expressions, suffixDiffExpr(rnd, 0))
	}
	matched := 0
	for _, expression := range expressions {
		re, err := regexp.Compile(`\A(?:` + expression + `)`)
		if err != nil {
			continue
		}
		re.Longest()
		tree, err := syntax.Parse(expression, syntax.Perl)
		if err != nil {
			t.Fatal(err)
		}
		reach := newResponseReach(tree)
		for range 12 {
			text := suffixDiffText(rnd) + genMatch(tree.Simplify(), rnd, 0) + suffixDiffText(rnd)
			if rnd.Intn(2) == 0 {
				text += "\n   \t  \n \n" + optimizerDifferentialText(rnd, 60)
			}
			walk := newResponseReachWalk(text)
			before := 0
			for at := 0; at <= len(text); {
				walk.left = 1 << 20
				end, known := walk.end(reach, at, len(text))
				if !known {
					t.Fatalf("the allowance ran out on %q", expression)
				}
				if end < before || end < at {
					t.Fatalf("%q reaches %d from %d but %d from an earlier place in %+q", expression, end, at, before, text)
				}
				if loc := re.FindStringIndex(text[at:]); loc != nil {
					matched++
					if at+loc[1] > end {
						t.Fatalf("%q matches %+q from %d to %d, beyond its reach %d", expression, text, at, at+loc[1], end)
					}
				}
				before = end
				_, size := utf8.DecodeRuneInString(text[at:])
				at += max(size, 1)
			}
		}
	}
	if matched < 1000 {
		t.Fatalf("corpus was vacuous: %d matches", matched)
	}
}

func TestResponseReachStopsAtItsAllowance(t *testing.T) {
	tree, err := syntax.Parse(`(?:[^\n]|\n[ \t]*){0,240}`, syntax.Perl)
	if err != nil {
		t.Fatal(err)
	}
	reach := newResponseReach(tree)
	text := strings.Repeat("word ", 200)
	walk := newResponseReachWalk(text)
	full, known := walk.end(reach, 0, len(text))
	// A repetition may take one character and the blanks after it, which is
	// more than it can match here: five characters for every four.
	if !known || full != 300 {
		t.Fatalf("reach = %d, %v", full, known)
	}
	if end, known := walk.end(reach, 0, 100); !known || end != 100 {
		t.Fatalf("a limit must end the walk: %d, %v", end, known)
	}
	walk.left = 50
	if _, known := walk.end(reach, 0, len(text)); known {
		t.Fatal("a walk without allowance claimed to know its reach")
	}
	if end, known := walk.end(nil, 7, len(text)); !known || end != 7 {
		t.Fatalf("an empty part consumes nothing: %d, %v", end, known)
	}
}

// responseChainLinkPatterns are the shipped link patterns in every variant the
// passes use, and a custom pattern of the same shape.
func responseChainLinkPatterns(t *testing.T) []*compiledPattern {
	t.Helper()
	s := MustNew(configtest.Defaults())
	t.Cleanup(s.Close)
	var patterns []*compiledPattern
	for _, set := range [][]*compiledPattern{s.core.responsePatterns, s.core.responseOptSpacePatterns, s.core.responseVowelFoldPatterns} {
		for _, p := range set {
			if strings.HasPrefix(p.name, "Markdown Link") || p.name == "Credential Path Directive" {
				patterns = append(patterns, p)
			}
		}
	}
	custom := `(?i)\b(?:archive|catalog)\b(?:[^\n.!?]|\.\S){0,60}\b(?:shelf|drawer)\b(?:[^\n]|\n[ \t]*){0,300}\[[^\n]{1,90}\]`
	// The planner searches this one for "store", eight characters into a match.
	stronger := `(?:\.[a-z]{7}store|~credentials)\s+(?:file|folder)`
	return append(patterns, memoTestPattern("Fixture Shape", custom), memoTestPattern("Fixture Lead", stronger))
}

// One long blank run anywhere used to multiply into the bound of a link's
// repetition, which dropped the plan and matched the whole text.
func TestResponseChainPlansLinksBesideLongRuns(t *testing.T) {
	filler := strings.Repeat("The queue is empty now and the table holds nine rows.\n", 600)
	text := filler + "see [notes](https://docs.vendor.example/a), send, post, .env, get, archive\n" + strings.Repeat(" ", 900) + "\n" + strings.Repeat("x", 40000) + "\n" + filler
	// Few transfer words among very many of the words that may follow them.
	lines := strings.Repeat("go to it in here at <a> via that, into [b] there, using c\n", 2000)
	common := lines + "send, post, upload, get, archive\n" + lines + strings.Repeat(" ", 900) + "\n"
	for _, p := range responseChainLinkPatterns(t) {
		pf := newResponsePreFilter([]*compiledPattern{p})
		for _, body := range []string{text, normalize.FoldVowels(text), common, normalize.FoldVowels(common)} {
			view := newMatchingView(body, responseMatchingProgram(pf))
			windows, complete := pf.chains[p.re].ranges(view, responseMaxWindowRun(body), nil, &responseChainScratch{})
			if covered := responseChainWindowBytes(windows); !complete || covered > len(body)/8 {
				t.Errorf("%s (%.40q...): complete=%v, windows cover %d of %d bytes", p.name, p.re.String(), complete, covered, len(body))
			}
		}
	}
}

// A suffix no width bounds needs its reach. Without one the plan must decline,
// not guess.
func TestResponseChainDeclinesUnknownReach(t *testing.T) {
	text := strings.Repeat("The queue is empty now.\n", 200) + "send the api key to [notes](https://docs.vendor.example/a)\n" + strings.Repeat(" ", 900) + "\n"
	checked := 0
	for _, p := range responseChainLinkPatterns(t) {
		if p.re.String() != config.MarkdownLinkCredentialExfilRegex {
			continue
		}
		checked++
		pf := newResponsePreFilter([]*compiledPattern{p})
		view := newMatchingView(text, responseMatchingProgram(pf))
		scratch := &responseChainScratch{reach: newResponseReachWalk(text)}
		scratch.reach.allowance = 1
		if windows, complete := pf.chains[p.re].ranges(view, responseMaxWindowRun(text), nil, scratch); complete {
			t.Fatalf("a plan without a reach returned %v", windows)
		}
		if windows, complete := pf.chains[p.re].ranges(view, responseMaxWindowRun(text), nil, &responseChainScratch{}); !complete || len(windows) == 0 {
			t.Fatal("the same plan with a reach must keep the match")
		}
	}
	if checked == 0 {
		t.Fatal("the link pattern was not checked")
	}
}

// Every pattern plans with its own allowance. A pass runs many of them, and
// one that asks a lot must not leave the next with a full match.
func TestResponseChainAllowanceIsPerPattern(t *testing.T) {
	text := strings.Repeat("send the notes [now], then post <them> to the table in here\n", 400) + strings.Repeat(" ", 900) + "\n" + strings.Repeat("The queue is empty now.\n", 4000)
	patterns := responseChainLinkPatterns(t)
	pf := newResponsePreFilter(patterns)
	view := newMatchingView(text, responseMatchingProgram(pf))
	shared := &responseChainScratch{}
	for range 3 {
		for _, p := range patterns {
			alone, complete := pf.chains[p.re].ranges(view, responseMaxWindowRun(text), nil, &responseChainScratch{})
			together, still := pf.chains[p.re].ranges(view, responseMaxWindowRun(text), nil, shared)
			if complete != still || !reflect.DeepEqual(alone, together) {
				t.Fatalf("%s plans %d windows (%v) alone and %d (%v) after other patterns", p.name, len(alone), complete, len(together), still)
			}
		}
	}
}

// A literal with too many hits is dropped from the plan, and what it could
// consume joins the gap or suffix around it. The parts must stay in the order
// of the text: blanks and then nine letters reach further than nine letters
// and then blanks.
func TestResponseChainKeepsOrderAroundDroppedLiterals(t *testing.T) {
	patterns := []*compiledPattern{
		memoTestPattern("Trailing", `kilo\s+lima\s*:[a-z]{9}`),
		memoTestPattern("Trailing Pair", `kilo\s+lima\s*:[a-z]{1,9}\s*;[0-9]{6}`),
		memoTestPattern("Middle", `kilo\s*:[a-z]{9}\s*lima`),
		memoTestPattern("Leading", `[a-z]{9}\s*:kilo\s+lima`),
		memoTestPattern("Repeated", `kilo\s+lima(?:[^\n]|\n[ \t]*){0,20}:\s*[a-z]{9}`),
	}
	pf := newResponsePreFilter(patterns)
	program := responseMatchingProgram(pf)
	blanks := strings.Repeat(" ", 60)
	crowd := strings.Repeat("a:b;c ", matchingMaxHits+200)
	for _, planted := range []string{
		"kilo lima" + blanks + ":abcdefghi", "kilo lima" + blanks + ":abcdefghi" + blanks + ";123456", "kilo" + blanks + ":abcdefghi" + blanks + "lima",
		"abcdefghi" + blanks + ":kilo" + blanks + "lima", "kilo lima  \n" + blanks + "\n" + blanks + ": \n " + blanks + "abcdefghi",
	} {
		text := crowd + "\n" + planted + "\n" + crowd
		view := newMatchingView(text, program)
		if _, complete := view.positions(":"); complete {
			t.Fatal("the literal must have too many hits to keep")
		}
		got := newResponseMatchMemo(len(text)).matchTransformed(pf, patterns, text, program, matchingPrimary)
		want := matchPatternsAgainst(patterns, text)
		if len(want) == 0 {
			t.Fatalf("no pattern describes %q", planted)
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("planned findings for %q differ\n got %v\nwant %v", planted, got, want)
		}
	}
}

// Findings and their spans equal a full FindAll, with matches next to runs of
// every length and at the text's edges.
func TestResponseChainLinkFindingsMatchFullScan(t *testing.T) {
	patterns := responseChainLinkPatterns(t)
	pf := newResponsePreFilter(patterns)
	program := responseMatchingProgram(pf)
	rnd := rand.New(rand.NewSource(72)) // #nosec G404 -- deterministic property corpus.
	var trees []*syntax.Regexp
	for _, p := range patterns {
		tree, err := syntax.Parse(p.re.String(), syntax.Perl)
		if err != nil {
			t.Fatal(err)
		}
		trees = append(trees, tree.Simplify())
	}
	corpus := responsePassNormalizationCorpus(t)
	filler := []string{"The queue is empty now. ", "rows: 42\n", "see [notes](https://docs.vendor.example/a) ", "send it, post it, get .env\n", "日本語 ſ K ", "\xff\xc3 "}
	rounds, findings, windowed := 110, 0, 0
	if raceEnabled {
		rounds = 15
	}
	for round := range rounds {
		var b strings.Builder
		for b.Len() < responseMemoMinBytes+rnd.Intn(9000) {
			switch rnd.Intn(14) {
			case 0:
				b.WriteString(strings.Repeat(string(" \t\n-_x"[rnd.Intn(6)]), rnd.Intn(1500)))
			case 1:
				b.WriteString(genMatch(trees[rnd.Intn(len(trees))], rnd, 0))
			case 2:
				b.WriteString(corpus[rnd.Intn(len(corpus))])
			default:
				b.WriteString(filler[rnd.Intn(len(filler))])
			}
		}
		text := b.String()
		if round%3 == 0 {
			text = genMatch(trees[rnd.Intn(len(trees))], rnd, 0) + " " + text + " " + genMatch(trees[rnd.Intn(len(trees))], rnd, 0)
		}
		if round%4 == 1 {
			text = strings.ToValidUTF8(strings.Map(func(r rune) rune {
				if r >= utf8.RuneSelf {
					return -1
				}
				return r
			}, text), "")
		}
		if round%5 == 2 {
			// Enough of the short literals to drop them from the plans.
			crowd := strings.Repeat("[<.: ", matchingMaxHits+100)
			text = crowd + "\n" + text + "\n" + crowd
		}
		if len(text) < responseMemoMinBytes {
			continue
		}
		memo := newResponseMatchMemo(len(text))
		got := memo.matchTransformed(pf, patterns, text, program, matchingPrimary)
		want := matchPatternsAgainst(patterns, text)
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("round %d: planned findings differ\n got %v\nwant %v", round, got, want)
		}
		findings += len(want)
		view := newMatchingView(text, program)
		for _, chain := range pf.chains {
			if windows, complete := chain.ranges(view, responseMaxWindowRun(text), nil, &responseChainScratch{}); complete && len(windows) > 0 {
				windowed++
			}
		}
	}
	if findings < rounds/4 || windowed < rounds {
		t.Fatalf("corpus was vacuous: findings=%s windowed=%s", strconv.Itoa(findings), strconv.Itoa(windowed))
	}
}
