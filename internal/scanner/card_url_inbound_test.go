// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"encoding/base64"
	"encoding/hex"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/cardtest"
	"github.com/luckyPipewrench/pipelock/internal/config"
)

// A received URL carries many unrelated identifiers. Joining two of them can
// pass the issuer and checksum tests by chance, so a join alone is evidence to
// record, not a card. Outbound text keeps blocking the same joins because an
// agent can choose the split.
func TestCardURLInboundJoins(t *testing.T) {
	cfg := config.Defaults()
	cfg.Internal = nil
	cfg.DLP.ScanEnv = false
	s := MustNew(cfg)
	t.Cleanup(s.Close)
	pan := cardtest.Issuer("4019", 16)
	amex := cardtest.Issuer("3719", 15)
	a, b := pan[:8], pan[8:]
	const base = "https://ads.vendor.example/request?"
	for _, tc := range []struct {
		name, text string
		block      bool
	}{
		{"escaped identifier list", base + "ids=" + a + "%2C" + b + "&format=html", false},
		{"raw identifier list", base + "ids=" + a + "," + b + "&format=html", false},
		{"list in a longer list", base + "ids=" + a + "%2C" + b + "%2C31780001", false},
		{"semicolon list", base + "ids=" + a + "%3B" + b, false},
		{"pipe list", base + "ids=" + a + "%7C" + b, false},
		{"separate parameters", base + "slot=" + a + "&unit=" + b, false},
		{"uneven parameters", base + "slot=" + pan[:10] + "&unit=" + pan[10:], false},
		{"path and query", "https://ads.vendor.example/" + a + "?unit=" + b, false},
		{"path segments", "https://ads.vendor.example/" + a + "/" + b, false},
		{"malformed URL", "https://ads.vendor.example/%ZZ?slot=" + a + "&unit=" + b, false},
		{"country code is not a card key", base + "cc=DE&ids=" + a + "%2C" + b, false},
		{"nested encoded URL", base + "u=" + url.QueryEscape(base+"ids="+a+"%2C"+b), false},

		{"contiguous value", base + "n=" + pan, true},
		{"contiguous beside a list", base + "ids=" + a + "%2C" + b + "&n=" + pan, true},
		{"contiguous list item", base + "ids=31780001%2C" + pan, true},
		{"escaped digit", base + "n=%34" + pan[1:], true},
		{"contiguous path", "https://ads.vendor.example/" + pan, true},
		{"fragment", "https://ads.vendor.example/#" + pan, true},
		{"base64 value", base + "n=" + base64.StdEncoding.EncodeToString([]byte(pan)), true},
		{"dashed value", base + "n=" + cardtest.Grouped(pan, "-"), true},
		{"dashed pair", base + "n=" + a + "-" + b, true},
		{"dotted pair", base + "n=" + a + "." + b, true},
		{"line break inside a value", base + "n=" + a + "%0A" + b, true},
		{"standard groups in a list", base + "n=" + cardtest.Grouped(pan, "%2C"), true},
		{"standard groups in parameters", base + "a=" + pan[:4] + "&b=" + pan[4:8] + "&c=" + pan[8:12] + "&d=" + pan[12:], true},
		{"payment key list", base + "card=" + a + "%2C" + b, true},
		{"payment key parameters", base + "cc_number=" + a + "&rest=" + b, true},
		{"payment word before the URL", "credit card " + base + "a=" + a + "&b=" + b, true},
		{"payment word in the path", "https://pay.vendor.example/credit-card?a=" + a + "&b=" + b, true},
		{"standard groups across path and query", "https://ads.vendor.example/" + pan[:4] + "?a=" + pan[4:8] + "&b=" + pan[8:12] + "&c=" + pan[12:], true},
		{"amex groups across path and query", "https://ads.vendor.example/" + amex[:4] + "?a=" + amex[4:10] + "&b=" + amex[10:], true},
		{"dashed groups across path and one value", "https://ads.vendor.example/" + pan[:4] + "?n=" + pan[4:8] + "-" + pan[8:12] + "-" + pan[12:], true},
		{"hex card split across path and query", "https://ads.vendor.example/" + hex.EncodeToString([]byte(pan))[:8] + "?n=" + hex.EncodeToString([]byte(pan))[8:], true},
		{"payment word after the URL", base + "a=" + a + "&b=" + b + " " + strings.Repeat("x", 80) + " card number", true},
		{"payment word outside the window", base + "a=" + a + "&b=" + b + " " + strings.Repeat("x", 120) + " card number", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			text := "1. [GET] " + tc.text + " => [200]"
			in := s.ScanTextForDLPInbound(t.Context(), text)
			if in.Incomplete || in.Clean == tc.block {
				t.Fatalf("inbound block=%v, want %v: %+v", !in.Clean, tc.block, in)
			}
			if !tc.block && len(in.InformationalMatches) == 0 {
				t.Error("inbound join left no record")
			}
			if out := s.ScanTextForDLP(t.Context(), text); out.Clean {
				t.Error("outbound join stopped blocking")
			}
		})
	}
}

// Received text reaches the scanner through ScanTextForDLPInbound or through
// ScanTextForDLP with the inbound direction. Both apply the same join rule.
func TestCardURLInboundDirectionUsesTheSameJoinRule(t *testing.T) {
	cfg := config.Defaults()
	cfg.Internal = nil
	cfg.DLP.ScanEnv = false
	s := MustNew(cfg)
	t.Cleanup(s.Close)
	pan := cardtest.Issuer("4019", 16)
	list := "1. [GET] https://ads.vendor.example/request?ids=" + pan[:8] + "%2C" + pan[8:] + " => [200]"
	card := "1. [GET] https://ads.vendor.example/" + pan[:4] + "?a=" + pan[4:8] + "&b=" + pan[8:12] + "&c=" + pan[12:] + " => [200]"
	if got := s.ScanTextForDLP(WithInboundDirection(t.Context()), list); got.Incomplete || !got.Clean || len(got.InformationalMatches) == 0 {
		t.Fatalf("identifier list: %+v", got)
	}
	if got := s.ScanTextForDLP(WithInboundDirection(t.Context()), card); got.Incomplete || got.Clean {
		t.Fatalf("path query card: %+v", got)
	}
}

// Receipts keep every joined card. The inbound relief must not apply there.
func TestCardURLReceiptKeepsJoinedCards(t *testing.T) {
	cfg := config.Defaults()
	cfg.Internal = nil
	cfg.DLP.ScanEnv = false
	s := MustNew(cfg)
	t.Cleanup(s.Close)
	pan := cardtest.Issuer("4019", 16)
	text := "https://ads.vendor.example/request?ids=" + pan[:8] + "," + pan[8:]
	if got := s.ScanTextForReceiptDLP(t.Context(), text); got.Incomplete || got.Clean {
		t.Fatalf("receipt forwarded a joined card: %+v", got)
	}
}

// The join rule belongs to the built-in card detector. An operator's own Luhn
// rule can match text the card grammar doesn't know, so it must keep every
// received URL finding it had. A changed copy of the card rule counts too.
func TestCardURLInboundKeepsOperatorRules(t *testing.T) {
	pan := cardtest.Issuer("4019", 16)
	builtIn := func() config.DLPPattern {
		for _, p := range config.Defaults().DLP.Patterns {
			if p.Validator == config.ValidatorLuhn {
				return p
			}
		}
		t.Fatal("built-in card pattern missing")
		return config.DLPPattern{}
	}
	window := 100
	gated := config.DLPPattern{Name: "Invoice", Regex: `\b\d{16}\b`, Validator: config.ValidatorLuhn, Severity: config.SeverityHigh, Keywords: []string{"invoice"}, KeywordWindow: &window}
	raised := builtIn()
	raised.Severity, raised.BuiltInCreditCard = config.SeverityCritical, false // as the loader marks a changed copy
	for _, tc := range []struct {
		name    string
		pattern config.DLPPattern
		query   string
	}{
		{"custom number", config.DLPPattern{Name: "Account", Regex: `\b\d{16}\b`, Validator: config.ValidatorLuhn, Severity: config.SeverityHigh}, "a=" + pan[:8] + "&b=" + pan[8:]},
		{"custom prefix", config.DLPPattern{Name: "Account", Regex: `ACCT\d{16}`, Validator: config.ValidatorLuhn, Severity: config.SeverityHigh}, "n=%41CCT" + pan},
		{"keyword gated", gated, "invoice=" + pan[:8] + "&b=" + pan[8:]},
		{"changed severity", raised, "ids=" + pan[:8] + "%2C" + pan[8:]},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config.Defaults()
			cfg.Internal = nil
			cfg.DLP.ScanEnv = false
			cfg.DLP.Patterns = []config.DLPPattern{tc.pattern}
			s := MustNew(cfg)
			t.Cleanup(s.Close)
			text := "1. [GET] https://ads.vendor.example/request?" + tc.query + " => [200]"
			if out := s.ScanTextForDLP(t.Context(), text); out.Clean || out.Incomplete || !slices.Contains(matchNamesOf(out.Matches), tc.pattern.Name) {
				t.Fatalf("fixture doesn't match outbound: %+v", out)
			}
			if in := s.ScanTextForDLPInbound(t.Context(), text); in.Clean || in.Incomplete || !slices.Contains(matchNamesOf(in.Matches), tc.pattern.Name) {
				t.Fatalf("operator rule stopped blocking inbound: %+v", in)
			}
		})
	}
}
