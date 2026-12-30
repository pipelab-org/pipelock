// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"context"
	"errors"
	"runtime/metrics"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

const (
	// requestIdle is the Go memory a proxy with the default rules holds before
	// any scan, and requestScanCost what a scan holds per body byte. Both were
	// measured; docs/performance.md has the numbers.
	requestIdle     = 75 << 20
	requestScanCost = 60
	// requestMemoryPoll is how often live memory is read during a large scan.
	requestMemoryPoll = 20 * time.Millisecond
)

var (
	processRequests  atomic.Pointer[requestScans]
	errRequestMemory = errors.New(scanner.RequestMemoryReason)
)

// requestScans makes request body scans take turns under a Go memory limit. A
// quarter of the allowance is only for ordinary bodies, at least two at a time,
// so uploads don't hold up small requests. A large scan runs even when its
// estimate exceeds the allowance, because the estimate is an average. If live
// memory then really nears the limit the kernel enforces, that scan is stopped
// and its request refused, instead of the kernel killing the proxy and every other connection
// with it.
type requestScans struct {
	live func() (bytes, cycle uint64)

	mu       sync.Mutex
	safe     uint64 // what Go may use before the kernel kills the proxy, 0 if unlimited
	ordinary scanLane
	large    scanLane
	running  []*requestScan // large scans
	settled  uint64         // the collection cycle when a large scan was last stopped or ended
}

type scanLane struct {
	size, used int64
	waiting    []*requestScan
}

type requestScan struct {
	size, charge int64
	stop         context.CancelCauseFunc
	ready        chan struct{}
}

func newRequestScans(limit, safe int64) *requestScans {
	allowance := max(0, limit-requestIdle)
	return &requestScans{
		live:     liveMemory,
		safe:     uint64(max(0, safe)),
		ordinary: scanLane{size: max(allowance/4, responsePrefix*requestScanCost)},
		large:    scanLane{size: max(allowance/4*3, 1)}, // always one at a time, at least
	}
}

// admit waits for a turn to scan size bytes. The scan must use the returned
// context and call done, which is nil for a scan that needs no turn. Only the
// caller going away ends the wait early.
func (q *requestScans) admit(ctx context.Context, size int64) (scanCtx context.Context, done func(), err error) {
	if q == nil || size <= responsePrefix && scanner.RequestBodyDecodeMemoryAllowance(ctx) == 0 {
		return ctx, nil, nil
	}
	scanCtx, stop := context.WithCancelCause(ctx)
	s := &requestScan{size: size, stop: stop, ready: make(chan struct{})}
	lane := &q.ordinary
	if s.charge = size*requestScanCost + scanner.RequestBodyDecodeMemoryAllowance(ctx); s.charge > lane.size/2 {
		lane = &q.large
		s.charge = min(s.charge, lane.size)
	}
	done = func() {
		q.mu.Lock()
		defer q.mu.Unlock()
		if i := slices.Index(lane.waiting, s); i >= 0 {
			lane.waiting = slices.Delete(lane.waiting, i, i+1)
		} else {
			lane.used -= s.charge
			if lane == &q.large {
				q.running = slices.DeleteFunc(q.running, func(r *requestScan) bool { return r == s })
				_, q.settled = q.live()
			}
		}
		q.settle(lane)
		stop(nil)
	}
	q.mu.Lock()
	lane.waiting = append(lane.waiting, s)
	q.settle(lane)
	q.mu.Unlock()
	select {
	case <-s.ready:
	case <-ctx.Done():
		done()
		return ctx, nil, ctx.Err()
	}
	if lane == &q.large {
		go q.watch(scanCtx)
	}
	return scanCtx, done, nil
}

// settle starts waiting scans in arrival order. Callers hold q.mu.
func (q *requestScans) settle(lane *scanLane) {
	for len(lane.waiting) > 0 && lane.waiting[0].charge <= lane.size-lane.used {
		s := lane.waiting[0]
		lane.waiting = slices.Delete(lane.waiting, 0, 1)
		lane.used += s.charge
		if lane == &q.large {
			q.running = append(q.running, s)
		}
		close(s.ready)
	}
}

// watch checks memory until ctx's scan ends.
func (q *requestScans) watch(ctx context.Context) {
	tick := time.NewTicker(requestMemoryPoll)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			q.check()
		}
	}
}

// check stops the largest running scan when collecting garbage can no longer
// bring memory under the safe amount. A lower GOMEMLIMIT only makes scans take
// turns: Go may exceed it, so it is no reason to refuse. Garbage alone never
// counts. A stopped scan stays the largest until it ends. After a large scan is
// stopped or ends, the next stop waits for two more collections, because live
// memory still counts what that scan held until one has run in full.
func (q *requestScans) check() {
	if q.safe == 0 {
		return
	}
	live, cycle := q.live()
	q.mu.Lock()
	defer q.mu.Unlock()
	if live <= q.safe || len(q.running) == 0 || q.settled != 0 && cycle < q.settled+2 {
		return
	}
	largest := slices.MaxFunc(q.running, func(a, b *requestScan) int { return int(a.size - b.size) })
	largest.stop(errRequestMemory)
	q.settled = cycle
}

// liveMemory is the least the process can use after a collection: live objects,
// plus the stacks and runtime memory the Go limit also covers.
// https://pkg.go.dev/runtime/debug#SetMemoryLimit
func liveMemory() (bytes, cycle uint64) {
	s := []metrics.Sample{
		{Name: "/gc/cycles/total:gc-cycles"},
		{Name: "/gc/heap/live:bytes"},
		{Name: "/memory/classes/total:bytes"},
		{Name: "/memory/classes/heap/released:bytes"},
		{Name: "/memory/classes/heap/objects:bytes"},
		{Name: "/memory/classes/heap/free:bytes"},
		{Name: "/memory/classes/heap/unused:bytes"},
	}
	metrics.Read(s)
	var v [7]uint64
	for i := range s {
		if s[i].Value.Kind() != metrics.KindUint64 {
			return 0, 0
		}
		v[i] = s[i].Value.Uint64()
	}
	overhead := v[2] - v[3] - v[4] - v[5] - v[6]
	return v[1] + overhead, v[0]
}

// requestMemoryResult refuses a body whose scan was stopped, and keeps what the
// scan had already found. Informational matches are kept but are not a reason to
// refuse. Callers get no body to forward, so they refuse it in audit mode too.
func requestMemoryResult(partial BodyScanResult) BodyScanResult {
	reason := scanner.RequestMemoryReason
	if len(partial.DLPMatches) > 0 && !scanner.OnlyInformational(partial.DLPMatches) {
		reason = appendUnreadUpload("request body contains secret: "+strings.Join(dlpMatchNames(partial.DLPMatches), ", "), reason)
	} else if len(partial.InjectionMatches) > 0 {
		reason = appendUnreadUpload("request body contains prompt injection: "+strings.Join(responseMatchNames(partial.InjectionMatches), ", "), reason)
	} else if len(partial.AddressFindings) > 0 {
		reason = appendUnreadUpload("address poisoning detected: "+partial.AddressFindings[0].Explanation, reason)
	}
	return BodyScanResult{
		memoryStopHadEntropy: partial.EntropyFinding != nil,
		Action:               config.ActionBlock,
		Reason:               reason,
		DLPMatches:           partial.DLPMatches,
		AddressFindings:      partial.AddressFindings,
		InjectionMatches:     partial.InjectionMatches,
	}
}
