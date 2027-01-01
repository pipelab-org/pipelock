// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/extract"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

func TestScanRequestBodySortedAndCardViewsDoNotDoubleChargeAllowance(t *testing.T) {
	cfg := testScannerConfig()
	cfg.DLP.ScanEnv = false
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)

	// Each field is ~2.2 MB, so the combined sorted text and source-ordered
	// card view are ~4.4 MB each: under the 8 MiB decode allowance alone, but
	// over 8 MiB if both distinct reordered views share one scan allowance.
	half := strings.Repeat("12345678 ", 245_000)
	first := "b " + half
	second := "a " + half
	sortedText := second + bodyDLPJoinSeparator + first
	atoms := []extract.DLPAtom{{Text: first, Card: first}, {Text: second, Card: second}}
	cardView := extract.JoinCardAtoms(atoms, bodyDLPJoinSeparator)

	// Prove the fixture actually crosses the single-call 8 MiB boundary when
	// both distinct views share one ScanTextForDLPWithTypedCardView call.
	// Race builds keep one large case per verdict; normal builds run them all.
	if !raceEnabled {
		if combined := sc.ScanTextForDLPWithTypedCardView(t.Context(), sortedText, cardView); !scanner.HasInspectionLimit(combined.Matches) {
			t.Fatalf("fixture must cross single-call allowance when combined, got %+v", combined)
		}
	}

	t.Run("end_to_end_json_body_scans_clean", func(t *testing.T) {
		raw, err := json.Marshal(struct {
			Z string `json:"z"`
			A string `json:"a"`
		}{Z: first, A: second})
		if err != nil {
			t.Fatalf("marshal json: %v", err)
		}
		_, res := scanRequestBody(t.Context(), BodyScanRequest{
			Body:        strings.NewReader(string(raw)),
			ContentType: contentTypeJSON,
			MaxBytes:    16 * 1024 * 1024,
			Scanner:     sc,
			Action:      config.ActionBlock,
		})
		if !res.Clean {
			t.Fatalf("expected clean body scan for distinct under-budget views, got blocked=%v reason=%q matches=%+v", !res.Clean, res.Reason, res.DLPMatches)
		}
	})

	t.Run("embedded_sigv4_mode_scans_clean", func(t *testing.T) {
		if raceEnabled {
			t.Skip("large SigV4 variant runs in normal builds")
		}
		matches := scanBodyTextViewsForDLPWithAudience(t.Context(), sc, bodyDLPViews{
			texts: []string{first, second},
			cards: []string{first, second},
			atoms: atoms,
		}, "", nil, nil, true, nil, "body", nil)
		if len(matches) != 0 {
			t.Fatalf("expected clean embedded-SigV4 scan for distinct under-budget views, got %+v", matches)
		}
	})

	t.Run("split_views_still_catch_secret_and_card", func(t *testing.T) {
		secretRaw, err := json.Marshal(struct {
			Z string `json:"z"`
			A string `json:"a"`
		}{Z: "z " + fakeGitHubToken(), A: "a benign"})
		if err != nil {
			t.Fatalf("marshal secret json: %v", err)
		}
		_, secretRes := scanRequestBody(t.Context(), BodyScanRequest{
			Body:        strings.NewReader(string(secretRaw)),
			ContentType: contentTypeJSON,
			MaxBytes:    1024 * 1024,
			Scanner:     sc,
			Action:      config.ActionBlock,
		})
		if secretRes.Clean {
			t.Fatal("expected split-view scan to block credential in out-of-order JSON fields")
		}

		// Omit rawJSON: its own card-run scan also finds this card. Sorting
		// reverses the halves, so only the source-ordered card view can.
		for _, sigV4 := range []bool{false, true} {
			cardMatches := scanBodyTextViewsForDLPWithAudience(t.Context(), sc, bodyDLPViews{
				texts: []string{"4532-0151", "1283-0366"},
				cards: []string{"4532-0151", "1283-0366"},
				atoms: []extract.DLPAtom{
					{Text: "4532-0151", Card: "4532-0151"},
					{Text: "1283-0366", Card: "1283-0366"},
				},
			}, "", nil, nil, sigV4, nil, "body", nil)
			if !scanner.HasEnforcingMatch(cardMatches) {
				t.Errorf("SigV4=%v: source-ordered card view lost the split credit card, got %+v", sigV4, cardMatches)
			}
		}
	})

	t.Run("long_card_view_is_read_in_sections", func(t *testing.T) {
		long := strings.Repeat("12345678 ", 200_000)
		for _, card := range []string{"", "4532" + "0151" + "1283" + "0366 "} {
			for _, sigV4 := range []bool{false, true} {
				if raceEnabled && sigV4 {
					continue
				}
				matches := scanBodyTextViewsForDLPWithAudience(t.Context(), sc, bodyDLPViews{
					texts: []string{"z short", "a short"},
					cards: []string{"z short", "a short"},
					atoms: []extract.DLPAtom{
						{Text: "z short", Card: long + "end " + card + "end " + long},
						{Text: "a short", Card: "a short"},
					},
				}, "", nil, nil, sigV4, nil, "body", nil)
				if scanner.HasInspectionLimit(matches) || (len(matches) > 0) != (card != "") {
					t.Errorf("SigV4=%v card=%v: %+v", sigV4, card != "", matches)
				}
			}
		}
	})
}
