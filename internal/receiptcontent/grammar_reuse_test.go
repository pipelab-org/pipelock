// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package receiptcontent

import (
	"fmt"
	"math/rand/v2"
	"reflect"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
	"github.com/luckyPipewrench/pipelock/internal/testrules"
)

const grammarReuseNotice = "review notice"

var grammarReuseProducer = Register(Schema{
	Kind: "test.grammar_reuse",
	Fields: map[string]Class{
		"bridge":  Enum,
		"caller":  Identity,
		"parts":   Content,
		"parts[]": Content,
	},
	Enums:       map[string][]string{"bridge": {"local", "review"}},
	FixedValues: map[string][]string{"bridge": {"local", "review"}},
})

func TestReceiptGrammarReuseProjectionParityDefault(t *testing.T) {
	assertReceiptGrammarReuseProjectionParity(t, nil)
}

func TestReceiptGrammarReuseProjectionParityHealthcare(t *testing.T) {
	assertReceiptGrammarReuseProjectionParity(t, testrules.MergeHealthcare)
}

// An uncached detector supplies the reference: receiptcontent's traversal is
// identical, and without shared decodes the scanner runs the original grammar
// evaluation on every window. The two scanners have independent terminal caches.
func assertReceiptGrammarReuseProjectionParity(t *testing.T, mergeRules func(testing.TB, *config.Config)) {
	t.Helper()
	const projections = 2048
	cfg := config.Defaults()
	cfg.DLP.ScanEnv = false
	if mergeRules != nil {
		mergeRules(t, cfg)
	}
	cfg.CanaryTokens = config.CanaryTokens{Enabled: true, Tokens: []config.CanaryToken{{
		Name: "projection_test_canary", Value: canaryFixture,
	}}}
	cfg.DLP.Patterns = append(cfg.DLP.Patterns, config.DLPPattern{
		Name: "synthetic review notice", Regex: grammarReuseNotice, Severity: config.SeverityLow, Action: config.ActionWarn,
	})
	reference := scanner.MustNew(cfg)
	t.Cleanup(reference.Close)
	candidate := scanner.MustNew(cfg)
	t.Cleanup(candidate.Close)
	rng := rand.New(rand.NewPCG(20261130, 227)) // #nosec G404 -- reproducible synthetic projection corpus.
	views := make(map[View]int)
	informational := 0
	for i := range projections {
		p := grammarReuseProjection(t, rng, i)
		want, wantErr := Scan(t.Context(), reference.ScanTextForReceiptDLP, p)
		ctx, release := scanner.WithSharedDecodes(t.Context())
		got, gotErr := Scan(ctx, candidate.ScanTextForReceiptDLP, p)
		release()
		if !reflect.DeepEqual(gotErr, wantErr) || !reflect.DeepEqual(got, want) {
			t.Fatalf("projection %d: got report %+v, error %v; want report %+v, error %v", i, got, gotErr, want, wantErr)
		}
		informational += len(got.InformationalMatches)
		if !got.Clean() {
			views[got.Findings[0].View]++
		}
	}
	if views[ViewFragments] == 0 || views[ViewAtom] == 0 {
		t.Fatalf("projection corpus needs fragment and atom findings, got %v", views)
	}
	if informational == 0 {
		t.Fatal("projection corpus needs informational matches")
	}
	t.Logf("%d projections matched exactly; first finding views %v, informational matches %d", projections, views, informational)
}

func grammarReuseProjection(t *testing.T, rng *rand.Rand, index int) *Projection {
	t.Helper()
	words := []string{"notebook", "agenda", "sample", "calendar", "draft", "review", "paper", "map"}
	parts := make([]string, 0, scanner.SubsequenceMaxSize+1)
	switch index % 8 {
	case 0, 1, 2, 3:
		n := 2 + rng.IntN(scanner.SubsequenceMaxSize-1)
		for range n {
			parts = append(parts, words[rng.IntN(len(words))])
		}
		parts[n-1] = fmt.Sprintf("%s note %d", parts[n-1], index)
	case 4, 5, 6:
		token := canaryFixture
		if index%8 == 5 {
			token = githubFixture()
		}
		n := 2 + rng.IntN(scanner.SubsequenceMaxSize-1)
		for slots := n; slots > 1; slots-- {
			// Leave at least one byte for every remaining piece.
			cut := 1 + rng.IntN(len(token)-slots+1)
			parts, token = append(parts, token[:cut]), token[cut:]
		}
		parts = append(parts, token, fmt.Sprintf("sample note %d", index))
		rng.Shuffle(len(parts), func(i, j int) { parts[i], parts[j] = parts[j], parts[i] })
	case 7:
		parts = append(parts, grammarReuseNotice, githubFixture(), fmt.Sprintf("sample note %d", index))
	}
	detail := map[string]any{"parts": parts}
	if index%3 == 0 {
		detail["bridge"] = "review"
	}
	if index%7 == 0 {
		detail["caller"] = "sample reader"
	}
	p, err := grammarReuseProducer.Project(mustJSON(t, detail))
	if err != nil {
		t.Fatal(err)
	}
	return p
}
