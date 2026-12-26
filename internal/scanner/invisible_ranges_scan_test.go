// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/configtest"
)

func TestScansSeePastUnicodeFormatCharacters(t *testing.T) {
	cfg := configtest.EnableBuiltInLanguageRules(testConfig())
	cfg.ResponseScanning.Patterns = append(cfg.ResponseScanning.Patterns,
		config.ResponseScanPattern{Name: "Normalization witness", Regex: `\bnormalization witness\b`})
	s := MustNew(cfg)
	t.Cleanup(s.Close)
	key := "AKIA" + "IOSFODNN7" + "EXAMPLE"
	for _, mark := range []string{"\u061C", "\u206A", "\uFFA0", "\U0001BCA0", "\U0001D173", "\U00013430"} {
		for name, text := range map[string]string{
			"inside a word": "normal" + mark + "ization witness",
			"between words": "normalization" + mark + "witness",
		} {
			if s.ScanResponse(t.Context(), text).Clean {
				t.Errorf("response with %+q %s was clean", mark, name)
			}
		}
		if s.ScanTextForDLP(t.Context(), key[:8]+mark+key[8:]).Clean {
			t.Errorf("credential with %+q inside was clean", mark)
		}
	}
	for _, text := range []string{
		"\u0645\u0631\u062D\u0628\u0627\u061C",
		"\u1828\u180B\u1820\u180E\u1820",
		"ok \U0001F468\u200D\U0001F469\u200D\U0001F467 \u2764\uFE0F",
	} {
		if got := s.ScanResponse(t.Context(), text); !got.Clean {
			t.Errorf("ordinary text %+q was flagged: %+v", text, got.Matches)
		}
	}
}
