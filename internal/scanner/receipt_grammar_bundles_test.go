// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner_test

import (
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
	"github.com/luckyPipewrench/pipelock/internal/testrules"
)

func TestReceiptGrammarPrefilterParity(t *testing.T) {
	for _, tc := range []struct {
		name string
		load func(testing.TB, *config.Config)
	}{
		{name: "default"},
		{name: "healthcare-phi-pii", load: testrules.MergeHealthcare},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config.Defaults()
			cfg.DLP.ScanEnv = false
			if tc.load != nil {
				tc.load(t, cfg)
			}
			s := scanner.MustNew(cfg)
			t.Cleanup(s.Close)
			scanner.CheckReceiptGrammarPrefilter(t, s)
		})
	}
}

func BenchmarkTextDLPHealthcare(b *testing.B) {
	cfg := config.Defaults()
	cfg.DLP.ScanEnv = false
	testrules.MergeHealthcare(b, cfg)
	sc := scanner.MustNew(cfg)
	b.Cleanup(sc.Close)
	text := strings.Repeat("## Report files\n| output.json | reviewed | 3 |\nThe report contains a row for each ordinary operation.\n", 2800)
	b.SetBytes(int64(len(text)))
	b.ReportAllocs()
	for b.Loop() {
		if res := sc.ScanTextForDLP(b.Context(), text); !res.Clean {
			b.Fatal(res.Matches)
		}
	}
}

func TestRegexShapeGateHealthcare(t *testing.T) {
	cfg := config.Defaults()
	cfg.DLP.ScanEnv = false
	testrules.MergeHealthcare(t, cfg)
	sc := scanner.MustNew(cfg)
	defer sc.Close()
	scanner.CheckBundleRunParity(t, sc)
}
