// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"math/rand/v2"
	"reflect"
	"regexp"
	"regexp/syntax"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

// structuralPatterns mirror the shapes of prefix-free and labeled identifier
// rules: fixed digit groups, labeled digit runs, mixed letter/digit codes and
// alternations with differing run lengths.
var structuralPatterns = []string{
	`\b\d{3}-\d{2}-\d{4}\b`,
	`\b\d{5}-\d{4}\b`,
	`\b[ABFM][A-Z9]\d{7}\b`,
	`(?i)\b(acct|account)[\s:#=]{1,4}\d{6,17}\b`,
	`(?i)\b(npi)[\s:#=]{1,4}[12]\d{9}\b`,
	`\b(?:00[1-9]|0[1-9]\d|[1-578]\d{2})[\s\-](?:0[1-9]|[1-9]\d)[\s\-]\d{4}\b`,
	`\b[1-9][A-Z][A-Z0-9]\d[A-Z][A-Z0-9]\d\b`,
	`(?i)\b(mrn)[\s:#=-]{1,4}[A-Z]{0,3}\d{4,12}[A-Z]?\b`,
	`(?:\d{2}|\d{4})x\d{3}`,
	`a?\d{3}b|c\d{5}`,
	`\d+`,
	`\d*x`,
	`(?:12)+3`,
}

func TestRegexpTreeMinDigitRunIsNecessary(t *testing.T) {
	exprs := append([]string(nil), structuralPatterns...)
	for _, p := range config.Defaults().DLP.Patterns {
		exprs = append(exprs, p.Regex)
	}
	rng := rand.New(rand.NewPCG(1, 2)) // #nosec G404 -- deterministic property corpus.
	for _, expr := range exprs {
		tree, err := syntax.Parse(expr, syntax.Perl)
		if err != nil {
			t.Fatalf("parse %q: %v", expr, err)
		}
		run := regexpTreeMinDigitRun(tree)
		re := regexp.MustCompile(expr)
		matched := 0
		for range 400 {
			var b strings.Builder
			b.WriteString(randomFiller(rng))
			sampleTree(&b, tree, rng, 0)
			b.WriteString(randomFiller(rng))
			s := b.String()
			if !re.MatchString(s) {
				continue
			}
			matched++
			if !hasASCIIDigitRun([]byte(s), run) {
				t.Fatalf("%q: match %q lacks the %d-digit run the grammar claims", expr, s, run)
			}
		}
		for range 400 {
			s := randomNoise(rng)
			if re.MatchString(s) && !hasASCIIDigitRun([]byte(s), run) {
				t.Fatalf("%q: noise match %q lacks the %d-digit run", expr, s, run)
			}
		}
		_ = matched
	}
}

func TestRegexpTreeMinDigitRunValues(t *testing.T) {
	for expr, want := range map[string]int{
		`\b\d{3}-\d{2}-\d{4}\b`: 4,
		`\d{2}\d{3}`:            5,
		`(?:\d{2}|\d{4})x`:      2,
		`a?\d{3}b|c\d{5}`:       3,
		`\d*x`:                  0,
		`\d+`:                   1,
		`12a345`:                3,
		`(?:12)+3`:              3,
		`[0-9a]{9}`:             0,
		`\d\b\d`:                1,
	} {
		tree, err := syntax.Parse(expr, syntax.Perl)
		if err != nil {
			t.Fatal(err)
		}
		if got := regexpTreeMinDigitRun(tree); got != want {
			t.Errorf("%q: got %d, want %d", expr, got, want)
		}
	}
}

func randomFiller(rng *rand.Rand) string {
	const alphabet = "ab -_:#=/.x09"
	n := rng.IntN(4)
	var b strings.Builder
	for range n {
		b.WriteByte(alphabet[rng.IntN(len(alphabet))])
	}
	return b.String()
}

func randomNoise(rng *rand.Rand) string {
	const alphabet = "0123456789-- :#=abcdefxyzABFMNPRSX"
	n := 4 + rng.IntN(40)
	var b strings.Builder
	for range n {
		b.WriteByte(alphabet[rng.IntN(len(alphabet))])
	}
	return b.String()
}

// sampleTree writes a string the tree can match (assertions are skipped, so
// the caller checks the regexp before relying on the sample).
func sampleTree(b *strings.Builder, tree *syntax.Regexp, rng *rand.Rand, depth int) {
	if depth > 40 {
		return
	}
	switch tree.Op {
	case syntax.OpLiteral:
		for _, r := range tree.Rune {
			b.WriteRune(r)
		}
	case syntax.OpCharClass:
		if len(tree.Rune) < 2 {
			return
		}
		i := rng.IntN(len(tree.Rune)/2) * 2
		lo, hi := tree.Rune[i], tree.Rune[i+1]
		if hi-lo > 200 {
			hi = lo + 200
		}
		b.WriteRune(lo + rune(rng.IntN(int(hi-lo)+1))) // #nosec G115 -- hi-lo is capped at 200 above.
	case syntax.OpAnyChar, syntax.OpAnyCharNotNL:
		b.WriteByte('z')
	case syntax.OpCapture:
		sampleTree(b, tree.Sub[0], rng, depth+1)
	case syntax.OpConcat:
		for _, sub := range tree.Sub {
			sampleTree(b, sub, rng, depth+1)
		}
	case syntax.OpAlternate:
		sampleTree(b, tree.Sub[rng.IntN(len(tree.Sub))], rng, depth+1)
	case syntax.OpStar, syntax.OpPlus, syntax.OpQuest, syntax.OpRepeat:
		lo, hi := 0, 3
		switch tree.Op {
		case syntax.OpPlus:
			lo = 1
		case syntax.OpQuest:
			hi = 1
		case syntax.OpRepeat:
			lo, hi = tree.Min, tree.Max
			if hi < 0 {
				hi = lo + 3
			}
		}
		n := lo
		if hi > lo {
			n += rng.IntN(hi - lo + 1)
		}
		for range n {
			sampleTree(b, tree.Sub[0], rng, depth+1)
		}
	}
}

// TestAssembledPredecodeLongWindowParity holds the predecoded lane path to
// the streaming path on windows longer than the former 4096-byte bound.
func TestAssembledPredecodeLongWindowParity(t *testing.T) {
	t.Cleanup(func() { disableAssembledPredecodeForTest = false })
	cfg := config.Defaults()
	cfg.DLP.ScanEnv = false
	for i, expr := range structuralPatterns[:8] {
		cfg.DLP.Patterns = append(cfg.DLP.Patterns, config.DLPPattern{
			Name: "Structural Shape " + string(rune('A'+i)), Regex: expr, Severity: config.SeverityHigh,
		})
	}
	sc := MustNew(cfg)
	t.Cleanup(sc.Close)

	words := strings.Fields("the quick brown fox jumps over a lazy dog while morning light reaches quiet hills and rivers carry stories toward distant towns")
	// Fake identifiers are assembled at runtime so the source holds no literal values.
	ids := []string{"123-" + "45-" + "6789", "98765-4321", "BM1234567", "acct: 1234567890", "npi 1234567893", strings.Repeat("4111 ", 3) + "1111"}
	rng := rand.New(rand.NewPCG(7, 9)) // #nosec G404 -- deterministic property corpus.
	for _, size := range []int{4500, 9000, 18000, 36000, 60000} {
		for variant := range 6 {
			var b strings.Builder
			for b.Len() < size {
				b.WriteString(words[rng.IntN(len(words))])
				b.WriteByte(' ')
				if rng.IntN(400) == 0 {
					id := ids[rng.IntN(len(ids))]
					switch rng.IntN(4) {
					case 0:
						b.WriteString(base64.StdEncoding.EncodeToString([]byte(id)))
					case 1:
						b.WriteString(base32.StdEncoding.EncodeToString([]byte(id)))
					case 2:
						b.WriteString(hex.EncodeToString([]byte(id)))
					default:
						b.WriteString(id)
					}
					b.WriteByte(' ')
				}
			}
			text := b.String()
			if variant%2 == 1 {
				text = "A" + text
			}
			const longest = 60000
			text = text[:min(len(text), longest)]
			if len(text) > maxAssembledPredecodeBytes {
				t.Fatalf("%d-byte window no longer takes the predecoded path (limit %d)", len(text), maxAssembledPredecodeBytes)
			}
			disableAssembledPredecodeForTest = true
			wantDLP := sc.ScanTextForDLP(t.Context(), text)
			wantReceipt := sc.ScanTextForReceiptDLP(t.Context(), text)
			disableAssembledPredecodeForTest = false
			gotDLP := sc.ScanTextForDLP(t.Context(), text)
			gotReceipt := sc.ScanTextForReceiptDLP(t.Context(), text)
			if !reflect.DeepEqual(gotDLP, wantDLP) {
				t.Fatalf("size %d variant %d: text DLP differs:\ngot  %+v\nwant %+v", size, variant, gotDLP, wantDLP)
			}
			if !reflect.DeepEqual(gotReceipt, wantReceipt) {
				t.Fatalf("size %d variant %d: receipt DLP differs:\ngot  %+v\nwant %+v", size, variant, gotReceipt, wantReceipt)
			}
		}
	}
}
