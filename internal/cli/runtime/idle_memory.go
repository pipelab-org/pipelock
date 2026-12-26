// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package runtime

import (
	"context"
	"runtime/debug"
	"runtime/metrics"
	"time"
)

const (
	// idleMemoryInterval is how long a proxy must be quiet before it returns
	// memory. A return took about 60 ms of CPU with the default rules, so one
	// per interval stays well below 1% of a core however traffic is spread.
	idleMemoryInterval = 30 * time.Second
	// idleMemoryQuiet is the allocation an idle proxy may still do in one
	// interval: heartbeats, watchers and metric scrapes.
	idleMemoryQuiet = 1 << 20
	// idleMemoryWorth is the allocation since the last return that makes
	// another one worth its garbage collection.
	idleMemoryWorth = 16 << 20
)

// returnIdleMemory gives memory the process no longer uses back to the system
// whenever it goes quiet. Go keeps the room a heap grew into for its next
// growth: up to the live size again, and startup alone fills it. One tool
// server wrapper runs per server and session, so on a workstation that room
// adds up to gigabytes which no process uses.
func returnIdleMemory(ctx context.Context, tick <-chan time.Time, allocated func() uint64, release func()) {
	last, released := allocated(), uint64(0)
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick:
		}
		now := allocated()
		quiet := now-last < idleMemoryQuiet
		last = now
		if quiet && now-released >= idleMemoryWorth {
			release()
			released = now
		}
	}
}

func startReturningIdleMemory(ctx context.Context) {
	go func() {
		ticker := time.NewTicker(idleMemoryInterval)
		defer ticker.Stop()
		returnIdleMemory(ctx, ticker.C, allocatedBytes, debug.FreeOSMemory)
	}()
}

// allocatedBytes is the total the process has ever allocated. Unlike
// runtime.ReadMemStats, reading it doesn't stop the program.
func allocatedBytes() uint64 {
	sample := []metrics.Sample{{Name: "/gc/heap/allocs:bytes"}}
	metrics.Read(sample)
	if sample[0].Value.Kind() != metrics.KindUint64 {
		return 0
	}
	return sample[0].Value.Uint64()
}
