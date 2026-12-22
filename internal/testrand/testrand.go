// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

// Package testrand draws reproducible inputs for tests and benchmarks.
package testrand

import "math/rand/v2"

// New returns a generator that yields the same inputs for the same seed and
// stream. It never produces a secret.
func New(seed, stream uint64) *rand.Rand {
	return rand.New(rand.NewPCG(seed, stream)) // #nosec G404 -- reproducible test inputs, never a secret.
}
