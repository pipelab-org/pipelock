// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"strings"
	"testing"
)

func TestAWSKeyJoinedEncodedViews(t *testing.T) {
	s := cleanMemoScanner(t, nil)
	key := "AKIA" + "Q9W8E7R6T5Y4U3I2"
	for _, prefix := range []string{"%41" + key[1:9], "%2541" + key[1:9], "&#65;" + key[1:9]} {
		left, right := "HELLO7"+prefix, key[9:]+"9WORLD"
		ctx := WithJoinedText(t.Context(), left, right)
		if got := s.ScanTextForDLP(ctx, left+right); !hasAWSAccessIDMatch(got) {
			t.Errorf("encoded join missed %q: %+v", prefix, got)
		}
	}
	for _, prefix := range []string{"%41", "&#65;"} {
		left := "HELLO7" + prefix + key[1:] + "9WORLD"
		if got := s.ScanTextForDLP(WithJoinedText(t.Context(), left, "next"), left+"next"); hasAWSAccessIDMatch(got) {
			t.Errorf("encoded lookalike wholly inside one piece matched: %+v", got)
		}
	}
}

func TestAWSKeyDecodedJoinCacheIsolation(t *testing.T) {
	s := cleanMemoScanner(t, nil)
	key := "AKIA" + "Q9W8E7R6T5Y4U3I2"
	for _, padding := range []int{1, 80} {
		left, right := strings.Repeat("X", padding)+key[:9], key[9:]+"Z"
		shared := &sharedDecodes{}
		for _, joined := range []bool{false, true, false} {
			memo := &decodingMemo{shared: shared, scanCtx: t.Context()}
			if joined {
				memo.awsJoinText = left + right
				memo.awsJoinSource = left + "\n" + right
			}
			got := memo.matchDecodedKey(decodedMatchKey{scanner: s, text: left + right, encoding: encodingBase64, core: true})
			if found := hasAWSAccessIDMatch(TextDLPResult{Matches: got}); found != joined {
				t.Errorf("padding=%d joined=%v found=%v", padding, joined, found)
			}
		}
	}
}

func TestAWSKeyJoinedNonCardCleanIsolation(t *testing.T) {
	s := cleanMemoScanner(t, nil)
	key := "AKIA" + "Q9W8E7R6T5Y4U3I2"
	left, right := "HELLO7"+key[:9], key[9:]+"9WORLD"
	ctx, release := WithSharedDecodes(t.Context())
	defer release()
	if got := s.ScanTextForDLPWithCardView(ctx, left+right, ""); !got.Clean {
		t.Fatalf("ordinary input not clean: %+v", got)
	}
	if got := s.ScanTextForDLP(WithJoinedText(ctx, left, right), left+right); !hasAWSAccessIDMatch(got) {
		t.Fatalf("shared join missed: %+v", got)
	}
}
