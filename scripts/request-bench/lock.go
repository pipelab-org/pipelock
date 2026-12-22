// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"time"
)

// lockedSequence holds the lock for one cold, restart and warm sequence.
// Waiting for another job is untimed.
func lockedSequence(ctx context.Context, path string, run func(context.Context) ([]cell, error)) ([]cell, error) {
	if path == "" {
		return run(ctx)
	}
	release, err := holdLock(path)
	if err != nil {
		return nil, err
	}
	defer release()
	bounded, cancel := context.WithTimeout(ctx, 265*time.Second)
	defer cancel()
	return run(bounded)
}
