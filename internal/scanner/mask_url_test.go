// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

func maskTestScanner(t *testing.T, change func(*config.Config)) *Scanner {
	t.Helper()
	cfg := config.Defaults()
	cfg.Internal = nil
	if change != nil {
		change(cfg)
	}
	sc := MustNew(cfg)
	t.Cleanup(sc.Close)
	return sc
}

func TestMaskReceivedURLValues(t *testing.T) {
	sc := maskTestScanner(t, nil)
	card := "4111" + "1111" + "1111" + "1111"
	label := strings.Repeat("0a1b2c3d", 4)
	jwt := "eyJhbGciOiJIUzI1NiJ9" + "." + "eyJpbXAiOiIxMjM0NTY3ODkwIn0" + "." + "c2lnbmF0dXJlLXZhbHVlLWhlcmUtMTIzNDU2"
	for _, tc := range []struct{ name, text, want string }{
		{"card-shaped parameter", "1. [GET] https://ads.vendor.example/x?pvsid=" + card + "&sz=300 => [200]", "1. [GET] https://ads.vendor.example/x?pvsid=[pipelock:masked]&sz=300 => [200]"},
		{"token parameter", "https://t.vendor.example/e?a=1&token=" + "abcd1234efgh" + "#top", "https://t.vendor.example/e?a=1&token=[pipelock:masked]"},
		{"card-shaped path segment", "https://img.vendor.example/a/" + card + "/b.jpg", "https://img.vendor.example/a/[pipelock:masked]/b.jpg"},
		{"root-relative link", "- /url: /item/" + card + "/view", "- /url: /item/[pipelock:masked]/view"},
		{"parenthesis in a relative link", "- /url: /cb?password=" + "abcd(efgh1234)ijkl" + "\n", "- /url: /cb?password=[pipelock:masked]\n"},
		{"relative link in Markdown", "[x](/cb?password=" + "abcdefgh1234" + ")", "[x](/cb?password=[pipelock:masked])"},
		{"JWT parameter", "https://ads.vendor.example/v?sig=" + jwt, "https://ads.vendor.example/v?sig=[pipelock:masked]"},
		{"question mark in a value", "https://t.vendor.example/e?token=" + "abcd1234?efgh/ijkl#mnop" + "&a=1", "https://t.vendor.example/e?token=[pipelock:masked]&a=1"},
		{"equals sign in a JWT", "https://t.vendor.example/e?" + strings.TrimSuffix(jwt, jwt[len(jwt)-8:]) + "=" + jwt[len(jwt)-8:], "https://t.vendor.example/e?[pipelock:masked]"},
		{"key with a slash in it", "https://t.vendor.example/a/sntr" + "ys_" + strings.Repeat("Ab1", 15) + "=_" + strings.Repeat("Cd2", 7) + "/" + strings.Repeat("Ef3", 7), "https://t.vendor.example/[pipelock:masked]"},
		{"encoded value past a question mark", "https://t.vendor.example/e?a=1;tok%65n=" + "abcd1234efgh" + "&b=2", "https://t.vendor.example/[pipelock:masked]"},
		{"encoded host", "see https://" + label + ".frame.vendor.example:8443/a.html (ok)", "see https://pipelock-masked.vendor.example:8443/a.html (ok)"},
		{"two addresses", "https://a.vendor.example/?id=" + card + ",\nplain\nhttps://b.vendor.example/?token=" + "abcd1234efgh", "https://a.vendor.example/?id=[pipelock:masked],\nplain\nhttps://b.vendor.example/?token=[pipelock:masked]"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, rules := sc.MaskReceivedURLValues(t.Context(), tc.text)
			ok := len(rules) > 0
			if !ok || got != tc.want {
				t.Fatalf("got %q ok=%v, want %q", got, ok, tc.want)
			}
			if r := sc.ScanTextForDLPInbound(t.Context(), got); !r.Clean {
				t.Errorf("masked text still refused: %+v", r.Findings())
			}
		})
	}
	// A rule only some presets ship is masked too, unless it was changed.
	for _, name := range []string{"Ethereum Address", "Own address"} {
		full := maskTestScanner(t, func(cfg *config.Config) {
			cfg.DLP.Patterns = append(cfg.DLP.Patterns, config.DLPPattern{Name: name, Regex: `0x[0-9a-fA-F]{40}\b`, Severity: config.SeverityHigh})
		})
		got, rules := full.MaskReceivedURLValues(t.Context(), "https://a.vendor.example/?id=0x"+strings.Repeat("0a1b", 10))
		if shipped := name == "Ethereum Address"; shipped != (got == "https://a.vendor.example/?id=[pipelock:masked]") || shipped != (len(rules) > 0) {
			t.Errorf("%s: got %q rules=%v", name, got, rules)
		}
	}
	// Card digits split between two parameters only join across the address.
	if got, rules := sc.MaskReceivedURLValues(t.Context(), "https://a.vendor.example/?a="+card[:8]+"&b="+card[8:]); len(rules) > 0 && !sc.ScanTextForDLPInbound(t.Context(), got).Clean {
		t.Errorf("split card left an enforcing address: %q", got)
	}
}

// A value can start in an address and end in the text after it. Unless that text
// shows the address ended, masking would deliver the rest.
func TestMaskReceivedURLValuesKeepsSplitValues(t *testing.T) {
	card := "4111" + "1111" + "1111" + "1111"
	sc := maskTestScanner(t, func(cfg *config.Config) {
		cfg.DLP.Patterns = append(cfg.DLP.Patterns, config.DLPPattern{Name: "Own value", Regex: "protecteddatum", Severity: config.SeverityHigh})
	})
	first := "https://a.vendor.example/?x=" + card + " => [200] OK\n"
	second := "https://b.vendor.example/?token="
	for name, text := range map[string]string{
		"card":                    second + card[:8] + "\n" + card[8:],
		"card in a list item":     second + card[:8] + "\n- " + card[8:],
		"card after a blank line": second + card[:8] + "\n\n" + card[8:],
		"card behind a parameter": second + card[:8] + "&x=0\n" + card[8:],
		"SSN":                     second + "219-09" + "\n-9999 end",
		"word":                    second + "protected\ndatum",
		"wrapped token":           second + "abcdefgh\nijklmnop",
		"word on the same line":   second + "abcdefgh ijklmnop",
		"three pieces":            second + "protec\nted\ndatum",
		"zero-width gap":          second + card[:8] + "\u200b\n" + card[8:],
		"combining mark":          second + "protected\n\u0301datum",
		"encoded letter":          second + "protected\n&#100;atum",
		"escaped text":            second + card[:8] + `\n` + card[8:],
		"long list word":          second + "abcdefgh\n- ijklmnopqrstuvwxyz: x",
		"several paragraphs":      second + "abcdefgh\n\nijkl\n\nmnop",
		"several list items":      second + "abcdefgh\n- ijkl\n- mnop",
		"after a full stop":       second + card[:8] + ".\n" + card[8:],
		"list words":              second + "abcdefgh\n- ijkl mnop",
		"capitals in a list":      second + "abcdefgh\n- iJKL: x",
		"glued to a label":        second + "abcdefgh\n\nNote:ijklmnop",
		"arrow without a status":  second + "abcdefgh => ijklmnop",
		"value behind a label":    second + "abcdefgh\n  - text: " + "ab12cd34ef",
		"long run behind a label": second + "abcdefgh\n\nNote:\n  " + "abcdefghijklmnopqrst",
		"character references":    second + strings.Repeat("&#52;", 8) + "\n- " + strings.Repeat("&#52;", 8),
		"text before a link":      "token " + card[:8] + "\n/" + card,
	} {
		if got, rules := sc.MaskReceivedURLValues(t.Context(), first+text); len(rules) > 0 {
			t.Errorf("%s: masked to %q, want the whole text refused", name, got)
		}
	}
	// The last two labels of a token used as a hostname look like the site.
	token := strings.Repeat("a1b2", 6)
	host := "https://" + "ey" + "J" + token + ".ey" + "J" + token + "." + token
	if got, rules := sc.MaskReceivedURLValues(t.Context(), host+"/a"); len(rules) > 0 {
		t.Errorf("token as a hostname: masked to %q, want the whole text refused", got)
	}
	host = "https://" + strings.Repeat("0a1b2c3d", 4) + "." + strings.Repeat("4e5f", 8) + ".example"
	if got, rules := sc.MaskReceivedURLValues(t.Context(), host+"/a"); len(rules) > 0 {
		t.Errorf("long name in the domain: masked to %q, want the whole text refused", got)
	}
	link := "https://a.vendor.example/?x=" + card
	for name, text := range map[string]string{
		"request list":            link + " => [200] OK\n2. [GET] " + second + "abcdefgh" + " => [200] OK",
		"address ending in a dot": link + ". => [200] OK\n2. [GET] https://b.vendor.example/ => [200] OK",
		"unfinished request":      link + "\n\nNote: 123 static requests not shown",
		"page snapshot":           "- link \"x\" [ref=e1]:\n  - /url: " + link + "\n  - text: More\n- img [ref=e2]",
		"quoted":                  "\"" + link + "\", \"Next1\"",
		"end of text":             link,
	} {
		if got, rules := sc.MaskReceivedURLValues(t.Context(), text); len(rules) == 0 || strings.Contains(got, card) {
			t.Errorf("%s: got %q rules=%v, want it masked", name, got, rules)
		}
	}
}

func TestMaskReceivedURLValuesRefusesWhole(t *testing.T) {
	key := "AKIA" + "Z7QX3M9KP2WR8TVN"
	github := "gh" + "p_" + strings.Repeat("a1B2c3", 6)
	critical := func(cfg *config.Config) {
		for i := range cfg.DLP.Patterns {
			if cfg.DLP.Patterns[i].Name == "Credential in URL" {
				cfg.DLP.Patterns[i].Severity = config.SeverityCritical
			}
		}
	}
	for _, tc := range []struct {
		name, text string
		change     func(*config.Config)
	}{
		{"AWS key in an address", "https://a.vendor.example/?k=" + key, nil},
		{"GitHub token in an address", "https://a.vendor.example/?k=" + github, nil},
		{"key beside a maskable value", "https://a.vendor.example/?token=" + "abcd1234efgh" + "&k=" + key, nil},
		{"key in a later address", "https://a.vendor.example/?token=" + "abcd1234efgh" + " https://b.vendor.example/" + github, nil},
		{"rule raised to critical", "https://a.vendor.example/?token=" + "abcd1234efgh", critical},
		{"too many parts to check", "https://a.vendor.example/?token=" + "abcd1234efgh" + strings.Repeat("&a=1", maxURLChecks), nil},
		{"nothing to mask", "https://www.vendor.example/a.html", nil},
		{"card in plain text", "card 4111" + "1111" + "1111" + "1111", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got, rules := maskTestScanner(t, tc.change).MaskReceivedURLValues(t.Context(), tc.text); len(rules) > 0 {
				t.Fatalf("masked to %q, want the whole text refused", got)
			}
		})
	}
}

func TestMaskCoversWholeMessageVeto(t *testing.T) {
	for _, tc := range []struct {
		name  string
		match TextDLPMatch
	}{
		{"critical", TextDLPMatch{PatternName: "JWT Token", Severity: config.SeverityCritical}},
		{"core", TextDLPMatch{PatternName: patternNameAWSAccessID, Severity: config.SeverityHigh}},
		{"inspection limit", uninspectableEncodedContentMatch()},
		{"rule Pipelock doesn't ship", TextDLPMatch{PatternName: "Custom", Severity: config.SeverityHigh}},
		{"bundle rule", TextDLPMatch{PatternName: "JWT Token", Bundle: "vendor", Severity: config.SeverityHigh}},
		{"found by decoding hex", TextDLPMatch{PatternName: "Credential in URL", Encoded: "hex", Severity: config.SeverityHigh}},
		{"partial inspection", TextDLPMatch{PatternName: PartialEncodedContentPattern, informational: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if MaskCovers([]TextDLPMatch{tc.match}, []string{tc.match.PatternName}) {
				t.Fatal("whole-message veto was covered by a maskable same-name rule")
			}
		})
	}
	jwt := TextDLPMatch{PatternName: "JWT Token", Severity: config.SeverityHigh}
	if !MaskCovers([]TextDLPMatch{jwt}, []string{jwt.PatternName}) {
		t.Fatal("a shipped rule below critical should remain eligible")
	}
}

func TestMaskReceivedURLValuesPartialInspection(t *testing.T) {
	sc := maskTestScanner(t, nil)
	text := "https://a.example/?token=" + "ordinaryvalue" + "&" + strings.Repeat("amp;", 100) + "#65;"
	partial := false
	for _, m := range sc.ScanTextForDLPInbound(t.Context(), text).Findings() {
		partial = partial || m.PatternName == PartialEncodedContentPattern
	}
	if !t.Run("control partial inspection", func(t *testing.T) {
		if !partial {
			t.Fatal("control must reach the entity-decoding bound")
		}
	}) {
		return
	}
	t.Run("candidate refused", func(t *testing.T) {
		if _, rules := sc.MaskReceivedURLValues(t.Context(), text); len(rules) > 0 {
			t.Fatal("partly inspected address became maskable")
		}
	})
}

func TestMaskReceivedURLValuesRejectsUnparsedLinkAfterLabel(t *testing.T) {
	sc := maskTestScanner(t, nil)
	for _, continuation := range []string{
		"//" + strings.Repeat("abcdefgh12345678", 3),
		"other://" + strings.Repeat("abcdefgh12345678", 3),
	} {
		text := "https://b.example/?token=" + "abcdefgh\n\nNote: " + continuation
		if got := sc.ScanTextForDLPInbound(t.Context(), text); got.Clean {
			t.Fatal("original continuation must be detected")
		}
		masked, rules := sc.MaskReceivedURLValues(t.Context(), text)
		if len(rules) > 0 && MaskCovers(sc.ScanTextForDLPInbound(t.Context(), text).Findings(), rules) && sc.ScanTextForDLPInbound(t.Context(), masked).Clean {
			t.Fatal("unparsed long link-shaped continuation delivered after masking")
		}
	}
	for _, link := range []string{
		"https://c.example/" + strings.Repeat("abcdefgh", 3),
		"/" + strings.Repeat("abcdefgh", 3),
	} {
		text := "https://b.example/?token=" + "abcdefgh\n\nNote: " + link
		masked, rules := sc.MaskReceivedURLValues(t.Context(), text)
		if len(rules) == 0 || !strings.Contains(masked, link) || !sc.ScanTextForDLPInbound(t.Context(), masked).Clean {
			t.Fatal("recognized link after a label must remain usable")
		}
	}
}
