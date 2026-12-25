// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

//go:build unix && !aix

package receipt

import (
	"math/rand/v2"
	"time"
)

// writerGoneAttempts is enough for a handful of starts to pass through the
// same probe. Each attempt that still sees a lock waits a fraction of a
// millisecond, far less than a process holds a real writer lock.
const writerGoneAttempts = 8

func writerGoneForStart(dir string, c predecessorCandidate) (bool, error) {
	for attempt := range writerGoneAttempts {
		gone, err := candidateWriterGone(dir, c)
		if err != nil || gone || attempt+1 == writerGoneAttempts {
			return gone, err
		}
		time.Sleep(time.Duration(50*(attempt+1)+rand.IntN(200)) * time.Microsecond)
	}
	return false, nil
}
