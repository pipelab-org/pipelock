// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

// Closing a compatible run at the retention limit must abandon the index.
// The scanner then evaluates the view independently.
func TestPhaseTransitionAtRunLimit(t *testing.T) {
	sc := MustNew(config.Defaults())
	t.Cleanup(sc.Close)
	arena := NewStreamPhaseArena(sc.reassemblyPlan)
	for codec := range reassemblyCodecs {
		ca := &arena.codecs[codec]
		for shapeIndex, shape := range ca.shapeList {
			for b, value := range reassemblyCodecs[codec].values {
				if value < 0 || shape.masks[codec][0][value]&1 != 0 {
					continue
				}
				track := &ca.tracks[shapeIndex*reassemblyCodecs[codec].quantum]
				track.open = true
				track.threshold = 0
				track.runs = make([]physCompatibleRun, phaseArenaMaxCuesPerLane-1)
				ca.shapeOpen[shapeIndex] = 0xff
				if arena.appendBytes(string([]byte{byte(b)})) || !arena.failed {
					t.Fatal("completed run at capacity left the index usable")
				}
				if _, _, ok := arena.SyncTail("next message"); ok {
					t.Fatal("failed index supplied the next message")
				}
				return
			}
		}
	}
	t.Fatal("expected a compiled shape with an incompatible symbol")
}
