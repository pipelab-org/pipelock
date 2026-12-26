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

	// Each field is ~2.88 MB, so the combined sorted text and source-ordered
	// card view are ~5.76 MB each: under the 8 MiB decode allowance alone, but
	// over 8 MiB if both distinct reordered views share one scan allowance.
	half := strings.Repeat("12345678 ", 320_000)
	first := "b " + half
	second := "a " + half
	sortedText := second + bodyDLPJoinSeparator + first
	cardView := first + bodyDLPJoinSeparator + second

	// Prove the fixture actually crosses the single-call 8 MiB boundary when
	// both distinct views share one ScanTextForDLPWithTypedCardView call.
	if combined := sc.ScanTextForDLPWithTypedCardView(t.Context(), sortedText, cardView); !scanner.HasInspectionLimit(combined.Matches) {
		t.Fatalf("fixture must cross single-call allowance when combined, got %+v", combined)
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
		matches := scanBodyTextViewsForDLPWithAudience(t.Context(), sc, bodyDLPViews{
			texts: []string{first, second},
			cards: []string{first, second},
			atoms: []extract.DLPAtom{
				{Text: first, Card: first},
				{Text: second, Card: second},
			},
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

		// Credit card split in source order across out-of-order fields must still
		// be caught by the separated source-ordered card view.
		cardRaw := `{"z":"card 4532-0151","a":"1283-0366"}`
		_, cardRes := scanRequestBody(t.Context(), BodyScanRequest{
			Body:        strings.NewReader(cardRaw),
			ContentType: contentTypeJSON,
			MaxBytes:    1024 * 1024,
			Scanner:     sc,
			Action:      config.ActionBlock,
		})
		if cardRes.Clean {
			t.Fatal("expected separated source-ordered card view to catch split credit card")
		}
	})

	t.Run("over_budget_card_view_still_refuses", func(t *testing.T) {
		over := strings.Repeat("12345678 ", 1_000_000)
		matches := scanBodyTextViewsForDLPWithAudience(t.Context(), sc, bodyDLPViews{
			texts: []string{"z short", "a short"},
			cards: []string{"z short", "a short"},
			atoms: []extract.DLPAtom{
				{Text: "z short", Card: over},
				{Text: "a short", Card: "a short"},
			},
		}, "", nil, nil, false, nil, "body", nil)
		if !scanner.HasInspectionLimit(matches) {
			t.Fatalf("expected over-budget card view to refuse with Uninspectable encoded content, got %+v", matches)
		}
	})
}
