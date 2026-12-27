// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/mcp/transport"
)

// sseHoldbackWait is the longest block mode waits on the upstream before it
// releases a held event. Token streams emit well inside this window. A stream
// that sends one event and then waits for the client to answer would otherwise
// never deliver that event.
const sseHoldbackWait = 2 * time.Second

// maxHeldSSEBytes bounds the memory of held events. An event can carry far more
// metadata or non-text payload than the text that ages it out. Use the
// transport's single-event ceiling for all pending events together.
const maxHeldSSEBytes = transport.MaxLineSize

// heldSSEEvent is a scanned event not yet delivered to the client.
type heldSSEEvent struct {
	deliver func(id string) error
	// end is the holdback's aggregate text count just after this event.
	end int
	// size is the event's payload and non-persisted metadata in bytes.
	size int
	// id is the event's persisted SSE id, counted once per contiguous run in held.
	id string
	// queued is the holdback's waiting time when this event was held.
	queued time.Duration
}

// sseHoldback delays scanned events in block mode, so that when a later event
// completes a match, the parts that came before it have not reached the client.
// An event is delivered once rollingTailSize bytes of later text follow it,
// once the stream has waited sseHoldbackWait for the upstream since the event
// was held, or when the stream ends cleanly. Any other exit drops what is held.
//
// Only time spent waiting for the upstream counts. A slow scan must not
// release the first part of a value whose second part has already arrived.
//
// Delivery always runs on the scanning goroutine: it signs receipts, can fail,
// and shares the client connection. Only the read of the next event runs
// beside it, and only while something is held.
type sseHoldback struct {
	ctx    context.Context
	reader *transport.SSEReader
	block  bool
	// headers, when set, is flushed once when the first event is held, so the
	// client gets the response status without waiting for the event.
	headers http.Flusher
	held    []heldSSEEvent
	text    int
	bytes   int
	waited  time.Duration
}

type sseRead struct {
	event []byte
	err   error
}

// newSSEHoldback returns a holdback that delivers every event at once unless
// block is set.
func newSSEHoldback(ctx context.Context, reader *transport.SSEReader, block bool) *sseHoldback {
	return &sseHoldback{ctx: ctx, reader: reader, block: block}
}

// next returns the next upstream event, delivering held events whose wait runs
// out in the meantime. deliverErr is a failed delivery; the read it interrupted
// ends when the caller closes the body, and the reader must not be used again.
func (h *sseHoldback) next() (event []byte, readErr, deliverErr error) {
	if len(h.held) == 0 {
		event, readErr = h.reader.ReadMessage()
		return event, readErr, nil
	}
	reads := make(chan sseRead, 1)
	go func() {
		// Nothing recovers this goroutine for the caller, so a panic here
		// must end the stream and not the process.
		read := sseRead{err: fmt.Errorf("%w: reader stopped unexpectedly", ErrSSEStreamScanError)}
		defer func() {
			_ = recover()
			reads <- read
		}()
		event, err := h.reader.ReadMessage()
		read = sseRead{event: event, err: err}
	}()
	for len(h.held) > 0 {
		started := time.Now()
		timer := time.NewTimer(h.held[0].queued + sseHoldbackWait - h.waited)
		read, ok := awaitSSERead(reads, timer.C)
		timer.Stop()
		h.waited += time.Since(started)
		if ok {
			return read.event, read.err, nil
		}
		// One event per pass, so a read that finishes during a slow delivery
		// is seen before the next event goes out.
		if err := h.deliverOldest(); err != nil {
			return nil, nil, err
		}
	}
	read := <-reads
	return read.event, read.err, nil
}

// awaitSSERead waits for a read or the timeout and reports whether it got a
// read. When both are ready the read wins: it may be an event that completes a
// match or a failure, and either one must stop the held events going out.
func awaitSSERead(reads <-chan sseRead, timeout <-chan time.Time) (sseRead, bool) {
	select {
	case read := <-reads:
		return read, true
	case <-timeout:
	}
	select {
	case read := <-reads:
		return read, true
	default:
		return sseRead{}, false
	}
}

// add holds a scanned event and delivers the events that its text pushed out
// of the aggregate 4 KiB holdback window. text is the aggregate event text
// count (per-field JSON tails advance per path and are bounded by the same
// aggregate window), size is the event's payload and non-persisted metadata
// bytes, and id is the persisted SSE event ID (counted once per contiguous run
// of held events sharing the same ID). Every event counts for at least one byte
// of text, which bounds how many are held. deliver gets the ID as an argument
// and must not capture its own copy, which would keep uncounted memory alive.
func (h *sseHoldback) add(text, size int, id string, deliver func(id string) error) error {
	if !h.block {
		return deliver(id)
	}
	h.text += max(text, 1)
	// Make space only by delivering events already outside the text window.
	if err := h.release(func(ev heldSSEEvent) bool {
		return h.text-ev.end >= rollingTailSize
	}); err != nil {
		return err
	}
	charge := size
	if len(h.held) > 0 && h.held[len(h.held)-1].id == id {
		// An upstream that repeats the id field allocates an equal string for
		// every event. Keep only the one already counted.
		id = h.held[len(h.held)-1].id
	} else {
		charge += len(id)
	}
	if charge > maxHeldSSEBytes-h.bytes {
		return fmt.Errorf("%w: pending event data and metadata exceed %d bytes", ErrSSEStreamScanError, maxHeldSSEBytes)
	}
	h.bytes += charge
	h.held = append(h.held, heldSSEEvent{deliver: deliver, end: h.text, size: size, id: id, queued: h.waited})
	if h.headers != nil {
		h.headers.Flush()
		h.headers = nil
	}
	return nil
}

// releaseAll delivers everything held. It is for the end of the stream, when
// no later event can complete a match.
func (h *sseHoldback) releaseAll() error {
	return h.release(func(heldSSEEvent) bool { return true })
}

// release delivers held events in order while due reports true.
func (h *sseHoldback) release(due func(heldSSEEvent) bool) error {
	for len(h.held) > 0 && due(h.held[0]) {
		if err := h.deliverOldest(); err != nil {
			return err
		}
	}
	return nil
}

// deliverOldest delivers the first held event unless the stream is canceled.
func (h *sseHoldback) deliverOldest() error {
	if err := h.ctx.Err(); err != nil {
		return err
	}
	ev := h.held[0]
	h.held[0] = heldSSEEvent{}
	h.held = h.held[1:]
	h.bytes -= ev.size
	if len(h.held) == 0 || h.held[0].id != ev.id {
		h.bytes -= len(ev.id)
	}
	return ev.deliver(ev.id)
}
