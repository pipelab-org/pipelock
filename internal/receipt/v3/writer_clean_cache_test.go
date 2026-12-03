// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package v3

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/receiptcontent"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

// The writer's clean cache is its only detector. A detector that refuses a
// text or cannot finish must still stop admission after the cache has
// remembered other texts as clean.
func TestWriterCleanCacheDetectorStopsAdmission(t *testing.T) {
	for _, tc := range []struct {
		name       string
		result     scanner.TextDLPResult
		incomplete bool
	}{
		{name: "finding", result: scanner.TextDLPResult{Matches: []scanner.TextDLPMatch{{PatternName: "fixture"}}}},
		{name: "incomplete", result: scanner.TextDLPResult{Incomplete: true}, incomplete: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cache, err := receiptcontent.NewCachedDetector(func(_ context.Context, text string) scanner.TextDLPResult {
				if strings.Contains(text, "seasonal catalog") {
					return tc.result
				}
				return scanner.TextDLPResult{Clean: true}
			}, receiptcontent.DefaultCleanCacheEntries)
			if err != nil {
				t.Fatal(err)
			}
			opts := writerTestOptions(t.TempDir())
			opts.Coverage.ContentScan = true
			opts.CleanCache = cache
			writer := requireWriter(t, opts, localWriterStorage())
			gate := NewEffectGate(writer)
			policy := CapturePolicy(opts.PolicyHash)

			clean := writerTestIntent("catalog")
			token, err := gate.Admit(t.Context(), clean, policy)
			if err != nil || token == nil {
				t.Fatalf("clean action returned token=%v err=%v", token != nil, err)
			}
			if err := token.SettleOnExit(t.Context()); err != nil {
				t.Fatal(err)
			}
			if cache.Len() == 0 {
				t.Fatal("clean receipt left nothing in the cache")
			}

			refused := writerTestIntent("catalog")
			refused.Session = &Session{TaskLabel: "seasonal catalog"}
			token, err = gate.Admit(t.Context(), refused, policy)
			if token != nil || err == nil {
				t.Fatalf("warm cache admitted a refused text: token=%v err=%v", token != nil, err)
			}
			if got := errors.Is(err, scanner.ErrTextDLPIncomplete); got != tc.incomplete {
				t.Fatalf("incomplete=%v for err %v, want %v", got, err, tc.incomplete)
			}
		})
	}
}
