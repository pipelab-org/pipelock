// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner_test

import (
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
