// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

const (
	responsePrefix       = 64 << 10
	responseBaseline     = 150 << 20
	responseScanCost     = 12
	responseMemoryLayer  = "response_memory"
	responseMemoryReason = "response memory admission timed out (Go memory limit)"
)

var (
	processResponses  atomic.Pointer[responseQueue]
	errResponseMemory = errors.New(responseMemoryReason)
)

// SetResponseMemoryLimit installs the shared allowance once at run startup.
// Reload changes individual read caps without replacing outstanding charges.
func SetResponseMemoryLimit(ctx context.Context, limit int64) {
	processResponses.Store(&responseQueue{stop: ctx.Done(), limit: max(0, limit-responseBaseline)})
}

type responseQueue struct {
	stop        <-chan struct{}
	mu          sync.Mutex
	limit, used int64
	waiting     []*responseLease
}

type responseLease struct {
	continuation int64 // possible structured or size-exempt continuation
	queue        *responseQueue
	charge       int64
	ready        chan struct{}
}

func (q *responseQueue) grant() {
	for len(q.waiting) > 0 {
		l := q.waiting[0]
		if q.used != 0 && l.charge > q.limit-q.used {
			return
		}
		q.waiting[0] = nil
		q.waiting = q.waiting[1:]
		q.used += l.charge
		close(l.ready)
	}
}

func (l *responseLease) acquire(ctx context.Context, q *responseQueue, charge int64) error {
	q.mu.Lock()
	l.queue = q
	l.charge = charge
	l.ready = make(chan struct{})
	q.waiting = append(q.waiting, l)
	q.grant()
	q.mu.Unlock()
	select {
	case <-l.ready:
		if ctx.Err() == nil {
			return nil
		}
	case <-ctx.Done():
	case <-q.stop:
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	select {
	case <-l.ready:
		q.used -= l.charge
	default:
		for i, w := range q.waiting {
			if w == l {
				q.waiting = slices.Delete(q.waiting, i, i+1)
				break
			}
		}
	}
	l.queue = nil
	l.charge = 0
	q.grant()
	return errResponseMemory
}

func (l *responseLease) resize(n int64) {
	if l.queue == nil {
		return
	}
	q := l.queue
	q.mu.Lock()
	q.used += n - l.charge
	l.charge = n
	q.grant()
	q.mu.Unlock()
}

func (l *responseLease) release() { l.resize(0) }

// Read one probe byte at each boundary. Never wait with a partial lease.
// Larger structured and exempt continuations retain their own immediate
// inflight checks and share the original response's reservation.
func (b *sizeExemptScanBudget) readResponse(ctx context.Context, resp *http.Response, capBytes int64, cfg *config.Config, l *responseLease) ([]byte, error) {
	q := b.responses
	if q == nil || max(capBytes, l.continuation) <= responsePrefix {
		return readSized(resp.Body, nil, resp.ContentLength, capBytes)
	}
	probe := min(int64(responsePrefix), capBytes)
	prefix, err := io.ReadAll(io.LimitReader(resp.Body, probe+1))
	if err != nil || int64(len(prefix)) <= probe {
		return prefix, err
	}
	declared := resp.ContentLength
	charge := max(capBytes, l.continuation)
	if declared >= int64(len(prefix)) && declared <= capBytes {
		charge = declared
	}
	if l.queue == nil {
		if resp.Request != nil {
			if deadline, ok := resp.Request.Context().Deadline(); ok {
				var cancel context.CancelFunc
				ctx, cancel = context.WithDeadline(ctx, deadline)
				defer cancel()
			}
		}
		if seconds := cfg.FetchProxy.TimeoutSeconds; seconds > 0 {
			var cancel context.CancelFunc
			ctx, cancel = context.WithTimeout(ctx, time.Duration(seconds)*time.Second)
			defer cancel()
		}
		if err := l.acquire(ctx, q, charge*responseScanCost); err != nil {
			return nil, err
		}
	}
	return readSized(resp.Body, prefix, declared, capBytes)
}

func readSized(r io.Reader, prefix []byte, declared, limit int64) ([]byte, error) {
	if declared <= 0 || declared < int64(len(prefix)) || declared > limit {
		if len(prefix) > 0 {
			r = io.MultiReader(bytes.NewReader(prefix), r)
		}
		return io.ReadAll(io.LimitReader(r, limit+1))
	}
	// ReadFrom needs MinRead spare bytes to avoid growing before its EOF probe.
	buf := bytes.NewBuffer(make([]byte, 0, min(declared, 32<<20)+bytes.MinRead))
	buf.Write(prefix)
	bound := limit
	if len(prefix) > 0 {
		bound = declared
	}
	_, err := buf.ReadFrom(io.LimitReader(r, bound+1-int64(len(prefix))))
	if err == nil && len(prefix) > 0 {
		if int64(buf.Len()) < declared {
			return buf.Bytes(), io.ErrUnexpectedEOF
		}
		if int64(buf.Len()) > declared {
			return nil, errors.New("response longer than declared Content-Length")
		}
	}
	return buf.Bytes(), err
}
