// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package testrand

import "testing"

func TestNewRepeatsPerSeedAndStream(t *testing.T) {
	draw := func(seed, stream uint64) (out [8]uint64) {
		rng := New(seed, stream)
		for i := range out {
			out[i] = rng.Uint64()
		}
		return out
	}
	if first, second := draw(3, 5), draw(3, 5); first != second {
		t.Error("one seed gave two sequences")
	}
	if draw(3, 5) == draw(4, 5) || draw(3, 5) == draw(3, 6) {
		t.Error("different seeds gave one sequence")
	}
}
