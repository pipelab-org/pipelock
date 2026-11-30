// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"regexp"
	"testing"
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
