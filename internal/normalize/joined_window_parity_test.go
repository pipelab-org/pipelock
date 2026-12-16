// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package normalize

import (
	"slices"
	"testing"
)

func TestJoinedFixedWindowsByteParity(t *testing.T) {
	for _, tail := range []string{"", "morning", "朝の公園"} {
		for _, sep := range []string{"", " ", "・"} {
			for _, value := range []string{"", "clear sky", "青空"} {
				for window := 0; window <= len(tail)+1; window++ {
					want := []string{value}
					if tail != "" {
						want[0] = tail + sep + value
					}
					if window > 0 && len(tail) > window {
						want = append(want, tail[len(tail)-window:]+sep+value)
					}
					if got := JoinedFixedWindows(tail, sep, value, window); !slices.Equal(got, want) {
						t.Fatalf("window %d: got %q, want %q", window, got, want)
					}
				}
			}
		}
	}
}
