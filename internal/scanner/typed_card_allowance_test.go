// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"slices"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/jsonnumber"
)

func TestDistinctTypedCardViewDoesNotDoubleChargeAssembledAllowance(t *testing.T) {
	t.Parallel()

	cfg := config.Defaults()
	cfg.Internal = nil
	cfg.DLP.ScanEnv = false
	sc := MustNew(cfg)
	defer sc.Close()

	// Each view fits the 8 MiB maxDecodeTotalBytes ceiling alone, and the two
	// exceed it when they share one assembledAllowance. ASCII-decodable hex pairs
	// ("41" -> 'A', "42" -> 'B') pass assembledOuterAdmits and spell no credential
	// or card number. The subtest below checks the single-view charges, which
	// depend on the prefixes as well as the length.
	const hexCharsPerView = 3 * 1024 * 1024
	textView := "note " + strings.Repeat("41", hexCharsPerView/2)
	cardView := "0000" + jsonnumber.StringBoundary + strings.Repeat("42", hexCharsPerView/2)

	t.Run("separate under-budget views do not false-refuse via public API or full scan", func(t *testing.T) {
		t.Parallel()
		charge := func(text, card string) int {
			t.Helper()
			allowance := &assembledAllowance{}
			res := sc.scanTextDLPViewsFull(context.Background(), text, card, textDLPOptions{scanSecretLeak: true, typedCardView: true}, allowance)
			if !res.Clean || allowance.used == 0 {
				t.Fatalf("view must charge the allowance and scan clean, got used=%d %+v", allowance.used, res)
			}
			return allowance.used
		}
		textUsed, cardUsed := charge(textView, ""), charge("x", cardView)
		if used := charge(textView, cardView); used != max(textUsed, cardUsed) {
			t.Fatalf("allowance used = %d, want the heavier of text %d and card %d", used, textUsed, cardUsed)
		}
		if res := sc.ScanTextForDLPWithTypedCardView(context.Background(), textView, cardView); !res.Clean {
			t.Fatalf("public: expected clean scan for distinct under-budget benign views, got %+v", res)
		}
	})

	t.Run("card secret in cardView still blocks alongside heavy textView", func(t *testing.T) {
		t.Parallel()
		card := "4532" + "0151" + "1283" + "0366"
		encodedCard := base64.StdEncoding.EncodeToString([]byte(card))
		withCard := cardView[:128] + jsonnumber.StringBoundary + encodedCard + jsonnumber.StringBoundary + cardView[128:]
		res := sc.ScanTextForDLPWithTypedCardView(context.Background(), textView, withCard)
		if res.Clean || !slices.ContainsFunc(res.Matches, func(m TextDLPMatch) bool { return m.PatternName == "Credit Card Number" }) {
			t.Fatalf("expected Credit Card Number detection in cardView, got clean=%v matches=%+v", res.Clean, res.Matches)
		}
	})

	t.Run("non-card secret in textView still blocks alongside heavy cardView", func(t *testing.T) {
		t.Parallel()
		token := "ghp_" + strings.Repeat("Z", 36)
		encodedToken := base64.StdEncoding.EncodeToString([]byte(token))
		withSecret := textView[:128] + " " + encodedToken + " " + textView[128:]
		res := sc.ScanTextForDLPWithTypedCardView(context.Background(), withSecret, cardView)
		if res.Clean || !slices.ContainsFunc(res.Matches, func(m TextDLPMatch) bool { return m.PatternName == "GitHub Token" }) {
			t.Fatalf("expected GitHub Token detection in textView, got clean=%v matches=%+v", res.Clean, res.Matches)
		}
	})

	t.Run("pre-spent caller allowance still enforces limit on cardView", func(t *testing.T) {
		t.Parallel()
		card := "4532" + "0151" + "1283" + "0366"
		encoded := reassemblyBang(hex.EncodeToString([]byte(card)))
		allowance := &assembledAllowance{used: maxDecodeTotalBytes - 1}
		res := sc.scanTextDLPViewsFull(context.Background(), "benign", encoded, textDLPOptions{scanSecretLeak: true, typedCardView: true}, allowance)
		if res.Clean || !HasInspectionLimit(res.Matches) {
			t.Fatalf("pre-spent allowance must still fail closed on cardView, got clean=%v matches=%+v", res.Clean, res.Matches)
		}
	})

	t.Run("over-budget cardView alone still fails closed outbound", func(t *testing.T) {
		t.Parallel()
		// > 8 MiB of outer-hex charging inside cardView alone must still fail closed.
		overHex := strings.Repeat("43", (maxDecodeTotalBytes/2)+64*1024)
		res := sc.ScanTextForDLPWithTypedCardView(context.Background(), "short benign text", overHex)
		if res.Clean || !HasInspectionLimit(res.Matches) {
			t.Fatalf("over-budget cardView must fail closed with Uninspectable encoded content, got clean=%v matches=%+v", res.Clean, res.Matches)
		}
	})

	t.Run("over-budget cardView inbound still reports partial warning", func(t *testing.T) {
		t.Parallel()
		overHex := strings.Repeat("43", (maxDecodeTotalBytes/2)+64*1024)
		res := sc.ScanTextForDLPInboundWithTypedCardView(context.Background(), "short benign text", overHex)
		hasPartial := slices.ContainsFunc(res.Findings(), func(m TextDLPMatch) bool {
			return m.PatternName == PartialEncodedContentPattern
		})
		if !res.Clean || !hasPartial {
			t.Fatalf("over-budget inbound cardView must stay clean with partial warning, got clean=%v findings=%+v", res.Clean, res.Findings())
		}
	})
}
