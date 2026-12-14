// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/normalize"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

// The rolling scan must preserve both full scans and their hook order.
func TestRollingDLPCardPassMatchesFullSequence(t *testing.T) {
	cfg := config.Defaults()
	// Warn-only patterns make the hook order observable: one is only in the
	// long window, the other also in the fixed window.
	cfg.DLP.Patterns = append(cfg.DLP.Patterns,
		config.DLPPattern{Name: "Long Window Marker", Regex: `zqa-[0-9]{6}`, Severity: config.SeverityLow, Action: config.ActionWarn},
		config.DLPPattern{Name: "Value Marker", Regex: `zqb-[0-9]{6}`, Severity: config.SeverityLow, Action: config.ActionWarn})
	sc := scanner.MustNew(cfg)
	defer sc.Close()
	var hooks []string
	sc.SetDLPWarnHook(func(_ context.Context, name, severity string) { hooks = append(hooks, name+"/"+severity) })

	prose := strings.Repeat(`{"type":"response.output_text.delta","delta":" gardens"}`, 120)
	spaced := strings.Repeat("the quiet rivers . . .   ", 400)
	card := strings.Join([]string{"4111", "1111", "1111", "1111"}, " ")
	cases := []struct {
		name, tail, value string
		wantFinding       bool
	}{
		{name: "json prose", tail: prose, value: `{"type":"response.output_text.delta","delta":" rivers"}`},
		{name: "padded prose", tail: spaced, value: "and the lights"},
		{name: "japanese", tail: strings.Repeat("朝日 川辺 山道 公園 ", 600), value: "青空 白雲"},
		{name: "digits", tail: strings.Repeat("order 12 of 340 shipped; ", 300), value: "order 13 of 340"},
		{name: "card in fixed window", tail: spaced + " card " + card[:9], value: card[9:] + " thanks", wantFinding: true},
		{name: "card before fixed window", tail: "card " + card + " " + spaced, value: "and the lights"},
		{name: "card in value", tail: spaced, value: "card " + card, wantFinding: true},
		{name: "warn markers", tail: "zqa-123456 " + strings.Repeat("the quiet rivers . . .   ", 200), value: "zqb-654321 thanks", wantFinding: true},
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
			// Both card views the stream scanner can supply: the fixed raw
			// window itself, and a view that differs from it.
			for i, cardView := range []string{raw + tc.value, tc.value} {
				hooks = nil
				want := sc.ScanTextForDLPWithCardView(t.Context(), tail+tc.value, cardView)
				if want.Err() == nil {
					want = mergeInputDLP(want, sc.ScanTextForDLPWithCardView(t.Context(), raw+tc.value, cardView))
				}
				wantHooks := strings.Join(hooks, ",")
				if strings.HasPrefix(tc.tail, "zqa-") && !strings.HasPrefix(wantHooks, "Long Window Marker/low,Value Marker/low") {
					t.Fatalf("reference hooks %q do not show the long window first", wantHooks)
				}
				hooks = nil
				const wantFresh = 2
				var fresh, reused int
				stats := &sseViewStats{onDLP: func(_ string, hit bool) {
					if hit {
						reused++
					} else {
						fresh++
					}
				}}
				once := newSSEScanOnce(t.Context(), sc, GenericSSEScanOptions{}, stats)
				got, dropped := once.rollingDLP(tail, tc.value, cardView)
				if len(dropped) != 0 {
					t.Fatalf("dropped %d findings without suppressions", len(dropped))
				}
				label := fmt.Sprintf("card view %d bytes", len(cardView))
				if got.Clean != want.Clean || got.Incomplete != want.Incomplete ||
					names(got.Matches) != names(want.Matches) || names(got.InformationalMatches) != names(want.InformationalMatches) {
					t.Fatalf("%s: got clean=%v incomplete=%v %q %q, want clean=%v incomplete=%v %q %q", label,
						got.Clean, got.Incomplete, names(got.Matches), names(got.InformationalMatches),
						want.Clean, want.Incomplete, names(want.Matches), names(want.InformationalMatches))
				}
				// A card split across the boundary is only whole in the
				// card view that holds the window.
				if found := len(got.Findings()) > 0; i == 0 && found != tc.wantFinding {
					t.Fatalf("%s: finding=%v, want %v (%q)", label, found, tc.wantFinding, names(got.Findings()))
				}
				if fresh != wantFresh || reused != 0 {
					t.Fatalf("%s: %d fresh and %d reused scans, want %d fresh scans", label, fresh, reused, wantFresh)
				}
				// Warn hooks fire as in the plain sequence: same names, same
				// order.
				if gotHooks := strings.Join(hooks, ","); gotHooks != wantHooks {
					t.Fatalf("%s: warn hooks %q, want %q", label, gotHooks, wantHooks)
				}
			}
		})
	}
}
