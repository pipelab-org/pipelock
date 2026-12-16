// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"context"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/normalize"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

// A2A must preserve the long and fixed scans and their warn hook order.
func TestA2ARollingDLPCardPassMatchesFullSequence(t *testing.T) {
	cfg := config.Defaults()
	cfg.DLP.Patterns = append(cfg.DLP.Patterns,
		config.DLPPattern{Name: "Long Window Marker", Regex: `zqa-[0-9]{6}`, Severity: config.SeverityLow, Action: config.ActionWarn},
		config.DLPPattern{Name: "Value Marker", Regex: `zqb-[0-9]{6}`, Severity: config.SeverityLow, Action: config.ActionWarn})
	sc := scanner.MustNew(cfg)
	defer sc.Close()
	var hooks []string
	sc.SetDLPWarnHook(func(_ context.Context, name, severity string) { hooks = append(hooks, name+"/"+severity) })

	spaced := strings.Repeat("the quiet rivers . . .   ", 400)
	card := strings.Join([]string{"4111", "1111", "1111", "1111"}, " ")
	cases := []struct{ name, tail, value string }{
		{name: "padded prose", tail: spaced, value: "and the lights"},
		{name: "japanese", tail: strings.Repeat("朝日 川辺 山道 公園 ", 600), value: "青空 白雲"},
		{name: "card in fixed window", tail: spaced + " card " + card[:9], value: card[9:] + " thanks"},
		{name: "card before fixed window", tail: "card " + card + " " + spaced, value: "and the lights"},
		{name: "card in value", tail: spaced, value: "card " + card},
		{name: "warn markers", tail: "zqa-123456 " + strings.Repeat("the quiet rivers . . .   ", 200), value: "zqb-654321 thanks"},
	}
	names := func(matches []scanner.TextDLPMatch) string {
		var out []string
		for _, m := range matches {
			out = append(out, m.PatternName+"/"+m.Encoded)
		}
		return strings.Join(out, ",")
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tail, err := normalize.RetainStreamTail("", tc.tail, "", rollingTailSize)
			if err != nil {
				t.Fatal(err)
			}
			raw := normalize.FixedWindowSuffix(tail, rollingTailSize)
			if raw == "" {
				t.Fatalf("tail of %d bytes has no separate fixed window", len(tail))
			}
			for _, cardView := range []string{raw + tc.value, tc.value} {
				hooks = nil
				want := sc.ScanTextForDLPWithTypedCardView(t.Context(), tail+tc.value, cardView)
				if want.Err() == nil {
					want = mergeInputDLP(want, sc.ScanTextForDLPWithTypedCardView(t.Context(), raw+tc.value, cardView))
				}
				wantHooks := strings.Join(hooks, ",")
				if strings.HasPrefix(tc.tail, "zqa-") && !strings.HasPrefix(wantHooks, "Long Window Marker/low,Value Marker/low") {
					t.Fatalf("reference hooks %q do not show the long window first", wantHooks)
				}
				hooks = nil
				got := scanA2ARollingDLP(t.Context(), sc, tail, tc.value, cardView)
				if got.Clean != want.Clean || got.Incomplete != want.Incomplete ||
					names(got.Matches) != names(want.Matches) || names(got.InformationalMatches) != names(want.InformationalMatches) {
					t.Fatalf("card view %d bytes: got clean=%v incomplete=%v %q %q, want clean=%v incomplete=%v %q %q", len(cardView),
						got.Clean, got.Incomplete, names(got.Matches), names(got.InformationalMatches),
						want.Clean, want.Incomplete, names(want.Matches), names(want.InformationalMatches))
				}
				if gotHooks := strings.Join(hooks, ","); gotHooks != wantHooks {
					t.Fatalf("card view %d bytes: warn hooks %q, want %q", len(cardView), gotHooks, wantHooks)
				}
			}
		})
	}
}
