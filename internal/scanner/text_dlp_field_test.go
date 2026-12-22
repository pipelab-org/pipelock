// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"reflect"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/testrand"
)

func TestTypedFieldMemoParity(t *testing.T) {
	s := inertTestScanner(t, true)
	rng := testrand.New(19, 3)
	for _, base := range []context.Context{t.Context(), WithInboundDirection(t.Context())} {
		scoped := WithCleanScanScope(base, "field")
		for i := range 40 {
			text := inertSegmentText(rng)
			if i == 0 {
				text = inertTestSecret
			}
			for _, scan := range []func(context.Context, string, string) TextDLPResult{s.ScanTextForDLPInboundWithTypedCardView, s.ScanTextForDLPWithTypedCardView, s.ScanTextForDLPWithProtocolSuffix} {
				for _, cards := range []string{"", text} {
					want := scan(base, text, cards)
					for range 2 {
						if got := scan(scoped, text, cards); !reflect.DeepEqual(got, want) {
							t.Fatalf("case %d: got %+v, want %+v", i, got, want)
						}
					}
				}
			}
		}
	}
}

func TestTypedFieldMemoBoundaries(t *testing.T) {
	s := inertTestScanner(t, false)
	ctx := WithCleanScanScope(t.Context(), "field")
	for _, pair := range [][2]string{{"hello", "world"}, {"hell", "oworld"}, {"hello", "world"}} {
		if r := s.ScanTextForDLPWithProtocolSuffix(ctx, pair[0], pair[1]); !r.Clean {
			t.Fatalf("unexpected result %+v", r)
		}
	}
	if n := s.CleanRequestFields(); n != 2 {
		t.Fatalf("got %d distinct protocol pairs, want 2", n)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if r := s.ScanTextForDLPWithProtocolSuffix(canceled, "hello", "world"); r.Clean || !r.Incomplete {
		t.Fatalf("canceled hit: %+v", r)
	}
}
