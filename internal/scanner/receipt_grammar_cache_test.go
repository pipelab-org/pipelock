// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"encoding/base32"
	"regexp"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

func TestReceiptGrammarMatchCache(t *testing.T) {
	for _, tc := range []struct {
		name   string
		accept bool
	}{
		{name: "matching", accept: true},
		{name: "nonmatching"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pattern := regexp.MustCompile("sample")
			evaluations := 0
			validator := func(string) bool {
				evaluations++
				return tc.accept
			}
			shape := &assembledShape{local: pattern, validate: &compiledPattern{re: pattern, validate: validator}}
			otherShape := &assembledShape{local: pattern, validate: &compiledPattern{re: pattern, validate: func(string) bool { return !tc.accept }}}
			ctx, release := WithSharedDecodes(t.Context())
			defer release()
			shared := sharedDecodesFrom(ctx)
			data := []byte("sample-a")
			for range 2 {
				if got := shared.receiptGrammarMatch(shape, data); got != tc.accept {
					t.Fatalf("grammar result = %v, want %v", got, tc.accept)
				}
			}
			if evaluations != 1 {
				t.Fatalf("identical grammar window evaluated %d times, want 1", evaluations)
			}
			if got := shared.receiptGrammarMatch(otherShape, data); got == tc.accept {
				t.Fatal("the cached boolean from another scanner shape affected the result")
			}
			data[len(data)-1] = 'b'
			if got := shared.receiptGrammarMatch(shape, data); got != tc.accept {
				t.Fatalf("different window result = %v, want %v", got, tc.accept)
			}
			if evaluations != 2 {
				t.Fatalf("distinct grammar windows evaluated %d times, want 2", evaluations)
			}
			data[len(data)-1] = 'a'
			_ = shared.receiptGrammarMatch(shape, data)
			if evaluations != 2 {
				t.Fatal("cached window changed when the decoder scratch bytes were reused")
			}
		})
	}
}

func TestReceiptGrammarMatchCacheDoesNotRetainOverBudget(t *testing.T) {
	cache := &sharedDecodes{receiptGrammarBytes: maxDecodeTotalBytes}
	pattern := regexp.MustCompile("sample")
	shape := &assembledShape{local: pattern}
	if !cache.receiptGrammarMatch(shape, []byte("sample")) {
		t.Fatal("cache capacity changed the grammar result")
	}
	if len(cache.receiptGrammar) != 0 || cache.receiptGrammarBytes != maxDecodeTotalBytes {
		t.Fatal("grammar cache retained an over-budget entry")
	}
}

func TestReceiptGrammarCacheWiring(t *testing.T) {
	cfg := config.Defaults()
	cfg.DLP.ScanEnv = false
	const patternName = "Synthetic record"
	cfg.DLP.Patterns = []config.DLPPattern{{Name: patternName, Regex: `[A-Z]{16}`}}
	s := MustNew(cfg)
	t.Cleanup(s.Close)
	ctx, release := WithSharedDecodes(t.Context())
	defer release()
	cache := sharedDecodesFrom(ctx)
	evaluations := 0
	for _, shape := range s.reassemblyPlan.assembled.shapes {
		if s.reassemblyPlan.patterns[shape.id].name == patternName {
			shape.validate = &compiledPattern{re: shape.local, validate: func(string) bool {
				evaluations++
				return true
			}}
		}
	}
	const fixture = "SAMPLEWINDOWTEXT"
	text := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString([]byte(fixture))
	first := 0
	for run := range 2 {
		result := s.ScanTextForReceiptDLP(ctx, text)
		if result.Clean || result.Incomplete {
			t.Fatalf("scan %d: clean=%t incomplete=%t", run, result.Clean, result.Incomplete)
		}
		if len(cache.receiptGrammar) == 0 {
			t.Fatal("receipt scanner did not populate its shared grammar cache")
		}
		if run == 0 {
			if evaluations == 0 {
				t.Fatal("fixture did not exercise the grammar validator")
			}
			first = evaluations
		} else if evaluations != first {
			t.Fatalf("second receipt scan evaluated %d cached windows", evaluations-first)
		}
	}
}
