// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner_test

import (
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
	"github.com/luckyPipewrench/pipelock/internal/testrules"
)

// TestLaneStreamWithBundle runs the large-text terminal proof against the
// published rule bundle, whose patterns add short cues and short digit runs.
func TestLaneStreamWithBundle(t *testing.T) {
	cfg := config.Defaults()
	cfg.DLP.ScanEnv = false
	testrules.MergeHealthcare(t, cfg)
	s := scanner.MustNew(cfg)
	t.Cleanup(s.Close)
	scanner.CheckLaneStream(t, s, 1200)
}
