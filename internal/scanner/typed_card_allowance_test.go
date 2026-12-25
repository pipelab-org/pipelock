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

	// Build two distinct views that each charge ~5 MiB of outer-hex reassembly
	// work (under the 8 MiB maxDecodeTotalBytes ceiling on their own, but ~10 MiB
	// combined if they share one assembledAllowance). The marker in each view
	// differs so assembledChargeRegistry cannot deduplicate them.
	// Using ASCII-decodable hex pairs ("41" -> 'A', "42" -> 'B') passes
	// assembledOuterAdmits and triggers ~5 MiB of outer-hex charging per view
	// without spelling any credential or card number. Including the official AWS
	// docs example marker forces proveLargeField to decline so the public entry
	// point exercises scanTextDLPViewsFull rather than short-circuiting.
	const hexCharsPerView = 5 * 1024 * 1024 // ~2.5 MiB per hex phase x 2 phases = ~5 MiB
	awsDocsExample := "AKIA" + "IOSFODNN7EXAMPLE"
	textView := awsDocsExample + " " + strings.Repeat("41", hexCharsPerView/2)
	cardView := "0000" + jsonnumber.StringBoundary + strings.Repeat("42", hexCharsPerView/2)

	t.Run("separate under-budget views do not false-refuse via public API or full scan", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			name string
			res  TextDLPResult
		}{
			{"public", sc.ScanTextForDLPWithTypedCardView(context.Background(), textView, cardView)},
			{"full", sc.scanTextDLPViewsFull(context.Background(), textView, cardView, textDLPOptions{scanSecretLeak: true, typedCardView: true}, &assembledAllowance{})},
		} {
			if HasInspectionLimit(tc.res.Matches) {
				t.Fatalf("%s: distinct under-budget views tripped Uninspectable encoded content: %+v", tc.name, tc.res.Matches)
			}
			if !tc.res.Clean {
				t.Fatalf("%s: expected clean scan for distinct under-budget benign views, got %+v", tc.name, tc.res)
			}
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
