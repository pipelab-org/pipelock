// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package session

import (
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

func TestPathPatternPrefilterParity(t *testing.T) {
	paths := []string{"", "/", "notes", "/catalog/widgets/status", "./config/file", "report[1]", "a/b/../policy", `a\security\file`, "café/file", "abc*"}
	patterns := []string{"", "*/", "*/notes", "*/config/*", "*/security/*", "*/policy*", "*/[a-z]*", "*/report[[]1]", "*/abc?", "*/abc*", "*/café/*", "*/[", "*//catalog", "/catalog/*", `*\security\*`}
	for _, target := range paths {
		candidates := preparePathCandidates(toSlash(target))
		for _, pattern := range patterns {
			want := target != "" && pattern != "" && matchPreparedPathPattern(candidates, toSlash(pattern))
			if got := candidates.matches(pattern); got != want {
				t.Errorf("target %q pattern %q: got %t, want %t", target, pattern, got, want)
			}
		}
	}
}

func BenchmarkClassifyTaintPath(b *testing.B) {
	cfg := config.Defaults()
	for _, target := range []string{"/catalog/widgets/status", "/repo/config/file", "/repo/security/file"} {
		b.Run(target, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				ClassifyPathSensitivity(target, cfg.Taint.ProtectedPaths, cfg.Taint.ElevatedPaths)
			}
		})
	}
}
