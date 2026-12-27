// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package runtime

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/ael"
	"github.com/luckyPipewrench/pipelock/internal/httpstream"
	"github.com/luckyPipewrench/pipelock/internal/receipt"
)

const sessionCloseReasonGracefulShutdown = "graceful_shutdown"

type receiptHeartbeatSource struct {
	emitter  func() *receipt.Emitter
	required func() bool
	reload   sync.Locker
}

func fixedHeartbeatSource(e *receipt.Emitter, required bool) receiptHeartbeatSource {
	return receiptHeartbeatSource{
		emitter:  func() *receipt.Emitter { return e },
		required: func() bool { return required },
	}
}

func (s *Server) heartbeatSource(emitter func() *receipt.Emitter) receiptHeartbeatSource {
	return receiptHeartbeatSource{
		emitter:  emitter,
		required: func() bool { return s.proxy.CurrentConfig().FlightRecorder.RequireReceipts },
		reload:   s.proxy.ReloadLock().RLocker(),
	}
}

// Hold the same read lock as request snapshots until the beat is written.
// Rotation retires the old signer before publishing its replacement.
func (src receiptHeartbeatSource) emit() (*receipt.Emitter, bool, error) {
	if src.reload != nil {
		src.reload.Lock()
		defer src.reload.Unlock()
	}
	e := src.emitter()
	if src.required() {
		return e, true, e.EmitRequiredHeartbeat()
	}
	return e, false, e.EmitHeartbeat()
}

func startReceiptHeartbeat(
	ctx context.Context,
	wg *sync.WaitGroup,
	interval time.Duration,
	src receiptHeartbeatSource,
	logW io.Writer,
	onRequiredFailure func(error),
) {
	if wg == nil || src.emitter == nil {
		return
	}
	if interval <= 0 {
		interval = time.Minute
	}
	emitHeartbeat := func() bool {
		e, required, err := src.emit()
		if err != nil && !errors.Is(err, receipt.ErrChainSealed) {
			if logW != nil {
				_, _ = fmt.Fprintf(logW, "pipelock: receipt heartbeat emit failed: %v\n", err)
			}
			if errors.Is(err, ael.ErrCapacity) {
				return false
			}
			if required {
				e.MarkUnhealthy(err)
				if onRequiredFailure != nil {
					onRequiredFailure(err)
				}
				return false
			}
		}
		return true
	}

	// Emit a first non-durable heartbeat before waiting for the cadence ticker.
	// Every production caller starts this only after its durable session_open
	// succeeds, so the paired native AEL stream is necessarily open first. This
	// makes hmax truthful even for a run that ends before one full interval.
	// Capacity stops drain leases. Other required failures quarantine the
	// writer immediately. Optional failures log and continue.
	if ctx.Err() != nil {
		return
	}
	if !emitHeartbeat() {
		return
	}
	// Cancellation can arrive while that first emission is in flight, and there is
	// no point registering a cadence loop for a lifecycle that is already over.
	// The loop would select ctx.Done() and exit immediately, so this changes no
	// observable behavior beyond not scheduling the work at all, which is also why
	// no test accompanies it: distinguishing the two requires cancelling inside
	// the emission and then racing the ticker against ctx.Done(), and a test
	// asserting that either flakes or proves nothing.
	if ctx.Err() != nil {
		return
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				if !emitHeartbeat() {
					return
				}
			case <-ctx.Done():
				return
			}
		}
	}()
}

func startStandaloneReceiptLifecycle(
	parent context.Context,
	interval time.Duration,
	e *receipt.Emitter,
	logW io.Writer,
	requireReceipts bool,
	onRequiredFailure func(error),
) func(error) {
	if !receiptEmitterReady(e) {
		return func(error) {}
	}
	ctx, cancel := context.WithCancel(parent)
	var wg sync.WaitGroup
	startReceiptHeartbeat(ctx, &wg, interval, fixedHeartbeatSource(e, requireReceipts), logW, onRequiredFailure)
	return func(drainErr error) {
		cancel()
		wg.Wait()
		// A missed drain can leave outcome receipts outstanding. Stop heartbeats
		// without claiming a complete session or group.
		if errors.Is(drainErr, httpstream.ErrShutdownIncomplete) {
			return
		}
		if err := emitSessionCloseAndTranscriptRoot(e, e.Session()); err != nil {
			reportReceiptShutdownFailure(logW, "receipt shutdown seal failed", err, requireReceipts, onRequiredFailure)
			if requireReceipts {
				e.MarkUnhealthy(err)
			}
		}
	}
}

func startStandaloneReceiptGroupLifecycle(
	parent context.Context,
	interval time.Duration,
	shards *receipt.ReceiptShardSet,
	logW io.Writer,
	requireReceipts bool,
	onRequiredFailure func(error),
) func(error) {
	if shards == nil {
		return func(error) {}
	}
	ctx, cancel := context.WithCancel(parent)
	var wg sync.WaitGroup
	for _, shard := range shards.Emitters() {
		e := shard
		startReceiptHeartbeat(ctx, &wg, interval, fixedHeartbeatSource(e, requireReceipts), logW, func(err error) {
			shards.MarkUnhealthy(err)
			if onRequiredFailure != nil {
				onRequiredFailure(err)
			}
		})
	}
	return func(drainErr error) {
		cancel()
		wg.Wait()
		// A missed drain can leave outcome receipts outstanding. Stop heartbeats
		// without claiming a complete session or group.
		if errors.Is(drainErr, httpstream.ErrShutdownIncomplete) {
			return
		}
		for _, shard := range shards.Emitters() {
			if err := emitSessionCloseAndTranscriptRoot(shard, shard.Session()); err != nil {
				reportReceiptShutdownFailure(logW, "receipt shutdown seal failed", err, requireReceipts, onRequiredFailure)
				if requireReceipts {
					shards.MarkUnhealthy(err)
				}
			}
		}
		if _, err := shards.PublishClose(); err != nil {
			reportReceiptShutdownFailure(logW, "receipt group remains incomplete", err, requireReceipts, onRequiredFailure)
			if requireReceipts {
				shards.MarkUnhealthy(err)
			}
		}
	}
}

func reportReceiptShutdownFailure(logW io.Writer, message string, err error, required bool, onRequiredFailure func(error)) {
	if logW != nil {
		_, _ = fmt.Fprintf(logW, "pipelock: %s: %v\n", message, err)
	}
	if required && onRequiredFailure != nil {
		onRequiredFailure(err)
	}
}

func emitSessionCloseAndTranscriptRoot(e *receipt.Emitter, sessionID string) error {
	if e == nil {
		return nil
	}
	if err := e.EmitSessionClose(sessionCloseReasonGracefulShutdown); err != nil && !errors.Is(err, receipt.ErrChainSealed) {
		return err
	}
	return e.EmitTranscriptRoot(sessionID)
}
