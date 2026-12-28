// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"strings"
	"testing"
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
