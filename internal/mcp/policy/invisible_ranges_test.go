// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

func TestCheckToolCallSeesPastUnicodeFormatCharacters(t *testing.T) {
	pc := New(config.MCPToolPolicy{
		Enabled: true,
		Action:  config.ActionBlock,
		Rules: []config.ToolPolicyRule{
			{Name: "Words", ToolPattern: `^note$`, ArgPattern: `(?i)\bnormalization witness\b`, Action: config.ActionBlock},
		},
	})
	for _, arg := range []string{
		"normal\u061Cization witness",
		"normalization\u206Awitness",
		"normalization witn\u0451ss",
		// A mark inside a word and a separator between words, in one value.
		"normal\u034Fization\u200Bwitness",
	} {
		if got := pc.CheckToolCall("note", []string{arg}); got.Action != config.ActionBlock {
			t.Errorf("%+q action = %q", arg, got.Action)
		}
	}
	if got := pc.CheckToolCall("note", []string{"\u0645\u0631\u062D\u0628\u0627\u061C", "\u0451\u043B\u043A\u0430"}); got.Matched {
		t.Errorf("ordinary text matched: %+v", got)
	}
}
