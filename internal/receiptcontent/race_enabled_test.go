//go:build race

// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package receiptcontent

// raceEnabled lets the exhaustive exactness sweeps stand down under the race
// detector, which multiplies their cost past the shard deadline.
const raceEnabled = true
