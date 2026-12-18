// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"reflect"
	"regexp/syntax"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

func parseExtended(t *testing.T, expr string) (done, active []string, ok bool) {
	t.Helper()
	tree, err := syntax.Parse(expr, syntax.Perl)
	if err != nil {
		t.Fatal(err)
	}
	return extendedLeadingLiteralParts(tree.Simplify())
}

// TestExtendedLeadingLiteralFallback pins the cue compiler's refusal points.
// A refusal must stay a refusal: accepting a partial literal set would drop a
// real match from the reassembly screen while the full text scan still sees it.
func TestExtendedLeadingLiteralFallback(t *testing.T) {
	long := "SECRETVALUE1234567890"
	cases := []struct {
		name    string
		expr    string
		payload string
		wantNil bool
	}{
		{"plus", `a+` + long, "aaa" + long, false},
		{"exact repeat", `(?:ab){2}` + long, "abab" + long, false},
		{"optional repeat refuses", `a{0,2}` + long, long, true},
		{"dot repeat refuses", `.{1,2}` + long, "xy" + long, true},
		{"star refuses", `a*` + long, long, true},
		{"wide class refuses", `[a-z]` + long, "q" + long, true},
		{"product overflow refuses", `(?:a|b|c|d|e|f|g|h|i)(?:j|k|l|m|n|o|p|q)` + long, "aj" + long, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			lits := reassemblyExtendedLeadingLiterals(mustParse(t, tc.expr))
			if tc.wantNil && lits != nil {
				t.Fatalf("extended literals = %q, want refusal", lits)
			}
			if !tc.wantNil && len(lits) == 0 {
				t.Fatal("extended literals refused a fixed prefix")
			}
			cfg := config.Defaults()
			cfg.Internal = nil
			cfg.DLP.Patterns = append(cfg.DLP.Patterns, config.DLPPattern{
				Name: "Extended Cue", Regex: tc.expr, Severity: config.SeverityHigh, Action: config.ActionBlock,
			})
			sc := MustNew(cfg)
			t.Cleanup(sc.Close)
			ctx, _, release := WithStreamSharedDecodes(WithInboundDirection(context.Background()))
			defer release()
			got := sc.ScanTextForDLP(ctx, tc.payload)
			fresh := MustNew(cfg)
			t.Cleanup(fresh.Close)
			want := fresh.ScanTextForDLP(WithInboundDirection(context.Background()), tc.payload)
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("incremental != full scan\n got %+v\nwant %+v", got, want)
			}
			if !findingNamed(got.Findings(), "Extended Cue") {
				t.Fatalf("both scans missed the pattern: %+v", got.Findings())
			}
		})
	}
}

func mustParse(t *testing.T, expr string) *syntax.Regexp {
	t.Helper()
	tree, err := syntax.Parse(expr, syntax.Perl)
	if err != nil {
		t.Fatal(err)
	}
	return tree
}

func TestExtendedLeadingLiteralParserInvariants(t *testing.T) {
	// syntax.Parse does not emit an empty literal or a capture with a sub
	// count other than one. Those returns stay as parser-invariant guards.
	for _, expr := range []string{`(?:)`, `(a)`, `(?:a|)`, `(?m)^a`, `\ba`} {
		tree := mustParse(t, expr)
		var walk func(*syntax.Regexp)
		walk = func(re *syntax.Regexp) {
			if re.Op == syntax.OpLiteral && len(re.Rune) == 0 {
				t.Fatalf("%s produced an empty literal", expr)
			}
			if re.Op == syntax.OpCapture && len(re.Sub) != 1 {
				t.Fatalf("%s produced a capture with %d subs", expr, len(re.Sub))
			}
			for _, sub := range re.Sub {
				walk(sub)
			}
		}
		walk(tree)
	}
}

func TestCanExtendTailRejectsUnrelatedWindow(t *testing.T) {
	cfg := config.Defaults()
	cfg.Internal = nil
	sc := MustNew(cfg)
	t.Cleanup(sc.Close)
	arena := NewStreamPhaseArena(sc.reassemblyPlan)
	if arena.CanExtendTail("") || arena.CanExtendTail(strings.Repeat("a", 64)) {
		t.Fatal("empty arena extended a tail")
	}
	first := strings.Repeat("a", 4096) + strings.Repeat("~", 100)
	if _, _, ok := arena.SyncTail(first); !ok {
		t.Fatal("sync failed")
	}
	other := strings.Repeat("z", 4096)
	if arena.CanExtendTail(other) {
		t.Fatal("unrelated window looked like an extension")
	}
	ctx, _, release := WithStreamSharedDecodes(WithInboundDirection(context.Background()))
	defer release()
	shared := contextDecodes(ctx, true)
	shared.arenaMu.Lock()
	shared.syncMatchingArenaHeld(sc, "__card_view__", 2, other)
	shared.arenaMu.Unlock()
	if _, ok := shared.lookupArenaWindowFor(strings.Repeat("z", 10), sc.reassemblyPlan); ok {
		t.Fatal("short text was bound to an arena window")
	}
	got := sc.ScanTextForDLP(ctx, other)
	fresh := MustNew(cfg)
	t.Cleanup(fresh.Close)
	want := fresh.ScanTextForDLP(WithInboundDirection(context.Background()), other)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("unrelated window diverged\n got %+v\nwant %+v", got, want)
	}
}

func TestSyncMatchingArenaIgnoresUnusableInput(t *testing.T) {
	cfg := config.Defaults()
	cfg.Internal = nil
	sc := MustNew(cfg)
	t.Cleanup(sc.Close)
	ctx, _, release := WithStreamSharedDecodes(WithInboundDirection(context.Background()))
	defer release()
	shared := contextDecodes(ctx, true)
	shared.arenaMu.Lock()
	shared.syncMatchingArenaHeld(nil, "__card_view__", 2, strings.Repeat("a", 300))
	shared.syncMatchingArenaHeld(sc, "__card_view__", 0, strings.Repeat("a", 300))
	shared.syncMatchingArenaHeld(sc, "__card_view__", 2, strings.Repeat("a", 30))
	shared.arenaMu.Unlock()
	if _, ok := shared.lookupArenaWindowFor(strings.Repeat("a", 300), sc.reassemblyPlan); ok {
		t.Fatal("rejected sync still published a window")
	}
}
