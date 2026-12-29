// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

func TestAWSKeyExactFindingSpan(t *testing.T) {
	s := MustNew(testConfig())
	t.Cleanup(s.Close)
	key := "AKIA" + "Q9W8E7R6T5Y4U3I2"
	for _, text := range []string{
		"id" + key + "end",
		"asia regional planning notes " + awsJoinedSpaced(key, 4) + " and more",
	} {
		result := s.ScanTextForDLPInbound(t.Context(), text)
		if !hasAWSAccessIDMatch(result) {
			t.Fatal("missing key")
		}
		for _, m := range result.Matches {
			if m.PatternName != patternNameAWSAccessID {
				continue
			}
			view := text
			if m.Encoded == "whitespace" {
				view = compactTextDLPWhitespace(text)
			}
			if m.Encoded != "" && m.Encoded != "whitespace" {
				continue
			}
			span := m.Span()
			if got := view[span.ByteStart:span.ByteEnd]; got != key {
				t.Errorf("finding = %q; want exactly key", got)
			}
		}
	}
}

func TestAWSKeySharedDecodedCacheJoinIsolation(t *testing.T) {
	s := MustNew(testConfig())
	t.Cleanup(s.Close)
	key := "AKIA" + "Q9W8E7R6T5Y4U3I2"
	for _, padding := range []int{1, 80} {
		text := strings.Repeat("X", padding) + key + "Z"
		shared := &sharedDecodes{}
		for _, joined := range []bool{false, true, false} {
			memo := &decodingMemo{shared: shared, joinedRequests: joined, scanCtx: t.Context()}
			for _, core := range []bool{false, true} {
				matches := memo.matchDecodedKey(decodedMatchKey{scanner: s, text: text, encoding: encodingBase64, core: core})
				if got := hasAWSAccessIDMatch(TextDLPResult{Matches: matches}); got != joined {
					t.Errorf("padding=%d core=%v joined=%v matched=%v", padding, core, joined, got)
				}
			}
		}
	}
}

func TestAWSKeyRebuiltDecoy(t *testing.T) {
	s := MustNew(testConfig())
	t.Cleanup(s.Close)
	key := "AKIA" + "Q9W8E7R6T5Y4U3I2"
	decoy := "xASIA" + strings.Repeat("b", 22)
	for _, text := range []string{
		key[:9] + "." + key[9:] + ".evil.example",
		decoy + "-" + key[:9] + "." + key[9:] + ".evil.example",
		"X" + key + "Z-" + key[:9] + "." + key[9:] + ".evil.example",
	} {
		if got := s.ScanTextForDLP(t.Context(), text); !hasAWSAccessIDMatch(got) {
			t.Errorf("split key missed in %q", text)
		}
	}
}

// Scrambled case counts in decoded text too. Only a space that URL decoding may
// have made from a plus sign is no edge for it.
func TestAWSKeyEncodedScrambledCase(t *testing.T) {
	s := MustNew(testConfig())
	t.Cleanup(s.Close)
	key := scrambleCase("AKIA" + "Q9W8E7R6T5Y4U3I2")
	for text, want := range map[string]bool{
		"%41" + key[1:]:                                              true,
		"id=%41" + key[1:] + "&x=1":                                  true,
		"&#65;" + key[1:]:                                            true,
		base64.StdEncoding.EncodeToString([]byte(key)):               true,
		base64.StdEncoding.EncodeToString([]byte("a " + key + " b")): true,
		"%7A+" + key + "+b":                                          false,
	} {
		if got := hasAWSAccessIDMatch(s.ScanTextForDLP(t.Context(), text)); got != want {
			t.Errorf("scan of %q found = %v, want %v", text, got, want)
		}
		if got := hasAWSAccessIDMatch(s.ScanTextForCoreDLP(t.Context(), text)); got != want {
			t.Errorf("core scan of %q found = %v, want %v", text, got, want)
		}
	}
}

// A key split over two values is found, and a lookalike inside one value isn't
// found by joining it to another.
func TestAWSKeyJoinedText(t *testing.T) {
	s := MustNew(testConfig())
	t.Cleanup(s.Close)
	key := "AKIA" + "Q9W8E7R6T5Y4U3I2"
	chance := strings.Repeat("xY7", 8) + "aKiA" + "q9W8e7R6t5Y4u3I2" + "Zz9"
	for _, tc := range []struct {
		name        string
		left, right string
		found       bool
	}{
		{"key split between values", "ref " + key[:9], key[9:] + " end", true},
		{"key split inside longer runs", "HELLO7" + key[:9], key[9:] + "9WORLD", false},
		{"lookalike in the first piece", chance, "next", false},
		{"lookalike in the second piece", "first", chance, false},
		{"lookalike beside a split key", chance + " " + key[:9], key[9:], true},
		{"whole key at the seam", "text", key, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			joined := WithJoinedText(t.Context(), tc.left, tc.right)
			if got := hasAWSAccessIDMatch(s.ScanTextForDLP(joined, tc.left+tc.right)); got != tc.found {
				t.Errorf("joined messages found = %v, want %v", got, tc.found)
			}
			if got := hasAWSAccessIDMatch(s.ScanTextForDLPWithProtocolSuffix(t.Context(), tc.left, tc.right)); got != tc.found {
				t.Errorf("joined values found = %v, want %v", got, tc.found)
			}
		})
	}
}

// A result that is clean on its own must not answer for the same text joined
// from pieces.
func TestAWSKeyCleanResultIsNotSharedWithJoins(t *testing.T) {
	s := cleanMemoScanner(t, nil)
	pieces := []string{"HELLO7", "AKIA" + "Q9W8E", "7R6T5Y4U3I2", "9WORLD"}
	text := strings.Join(pieces, "")
	ctx := cleanMemoContext()
	if r := s.ScanRequestFieldForDLP(ctx, text, text); !r.Clean {
		t.Fatalf("matches %+v", r.Matches)
	}
	if r := s.ScanRequestFieldForDLP(WithJoinedText(ctx, pieces...), text, text); r.Clean {
		t.Error("the remembered clean result hid a split key")
	}
}

func TestAWSKeyRecoveryView(t *testing.T) {
	cfg := testConfig()
	cfg.DLP.Patterns = []config.DLPPattern{{Name: "custom fixture", Regex: "^AKIA[A-Z0-9]{16}$", Severity: config.SeverityHigh}}
	s := MustNew(cfg)
	t.Cleanup(s.Close)
	key := "AKIA" + "Q9W8E7R6T5Y4U3I2"
	result := s.ScanTextForDLPInbound(t.Context(), "prefix "+strings.Replace(key, "7", `\u0037`, 1)+" suffix")
	var original, recovered, custom bool
	for _, m := range result.Matches {
		if m.PatternName == "custom fixture" {
			if m.Encoded != "json_unicode" {
				t.Errorf("custom view = %q", m.Encoded)
			}
			custom = true
		}
		if m.PatternName != patternNameAWSAccessID {
			continue
		}
		switch m.Encoded {
		case encodingRecoveredAWS:
			recovered = true
		case "json_unicode":
			original = true
		case encodingURL:
			t.Error("unexpected URL view")
		}
	}
	if !custom {
		t.Error("missing decoded custom finding")
	}
	if !original || !recovered {
		t.Errorf("original=%v recovered=%v", original, recovered)
	}
}

func TestAWSKeyCoreJoinedText(t *testing.T) {
	s := MustNew(testConfig())
	t.Cleanup(s.Close)
	key := "AKIA" + "Q9W8E7R6T5Y4U3I2"
	pieces := []string{"HELLO7", key[:9], key[9:], "9WORLD"}
	text := strings.Join(pieces, "")
	ctx := WithJoinedText(t.Context(), pieces...)
	if !hasAWSAccessIDMatch(s.ScanTextForCoreDLP(ctx, text)) {
		t.Error("core scan lost joined field boundaries")
	}
	if !s.ScanTextForCoreDLP(t.Context(), text).Clean {
		t.Error("plain text acquired field boundaries")
	}
	if !s.ScanTextForCoreDLP(ctx, "unrelated text").Clean {
		t.Error("joined context affected unrelated text")
	}
}
