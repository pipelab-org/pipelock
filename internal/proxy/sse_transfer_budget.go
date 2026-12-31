// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"context"
	"errors"
	"io"
	"net/http"

	"github.com/luckyPipewrench/pipelock/internal/httpstream"
	"github.com/luckyPipewrench/pipelock/internal/mcp/transport"
)

var (
	errSSETransferBudget = errors.New("SSE response exceeds remaining byte budget")
	sseUTF8BOM           = [...]byte{0xef, 0xbb, 0xbf}
)

// maxPendingSSETransferBytes bounds the memory one unfinished event can hold.
// It matches the event reader's own ceiling for scanned streams.
const maxPendingSSETransferBytes = transport.MaxLineSize

// sseTransferWriter admits whole wire events before writing any of their bytes.
// Scanners serialize an event with several writes; disabled scanners can write
// arbitrary chunks. Keeping framing here covers both without changing scanning.
// Unlimited streams retain their existing unbuffered delivery behavior.
// An event larger than maxPendingSSETransferBytes is released in
// pieces, still within the allowance. If the rest does not fit, the stream
// aborts without the blank line that would dispatch the event.
// remaining is a transfer allowance, never a buffered response scan-size limit.
type sseTransferWriter struct {
	writer      io.Writer
	flusher     http.Flusher
	remaining   int64
	written     int64
	pending     []byte
	lineBytes   int
	lineComment bool
	inEvent     bool
	cr          bool
	bomPos      uint8
	bomDone     bool
	err         error
}

func (w *sseTransferWriter) Write(p []byte) (int, error) {
	if w.err != nil {
		return 0, w.err
	}
	if isAdaptiveRefused(w.writer) {
		return len(p), nil
	}
	if w.remaining < 0 {
		return w.release(p)
	}
	for i, b := range p {
		// A CR may be followed by LF even across writes. Include the entire
		// delimiter in the event's budget before releasing it.
		if w.cr {
			w.cr = false
			if b == '\n' {
				if err := w.appendByte(b); err != nil {
					return i, err
				}
				if err := w.endLine(); err != nil {
					return i + 1, err
				}
				continue
			}
			if err := w.endLine(); err != nil {
				return i, err
			}
		}
		if err := w.appendByte(b); err != nil {
			return i, err
		}
		// Preserve and charge a single leading UTF-8 BOM, but exclude it from
		// line-1 field classification so standalone heartbeats still flush.
		if !w.bomDone {
			if b == sseUTF8BOM[w.bomPos] {
				w.bomPos++
				if w.bomPos == uint8(len(sseUTF8BOM)) {
					w.bomDone = true
				}
				continue
			}
			w.bomDone = true
			if w.bomPos > 0 {
				w.inEvent = true
				w.lineBytes += int(w.bomPos)
			}
		}
		switch b {
		case '\r':
			w.cr = true
		case '\n':
			if err := w.endLine(); err != nil {
				return i + 1, err
			}
		default:
			if w.lineBytes == 0 {
				if b == ':' {
					w.lineComment = true
				} else {
					w.inEvent = true
				}
			}
			w.lineBytes++
		}
	}
	// A blank line or standalone comment line ending in CR is complete. Do not
	// wait for a possible LF: the upstream may send nothing more until the
	// client reacts. An LF that does follow is released on its own.
	if w.cr && (w.lineBytes == 0 || (w.lineComment && !w.inEvent)) {
		if err := w.endLine(); err != nil {
			return len(p), err
		}
	}
	return len(p), nil
}

func (w *sseTransferWriter) appendByte(b byte) error {
	if int64(len(w.pending)) >= w.remaining {
		// An empty write commits the headers and sends no event bytes. It
		// reports a response that was already refused, which must not be
		// recorded as an allowed truncation.
		if _, err := w.release(nil); err != nil {
			return err
		}
		if isAdaptiveRefused(w.writer) {
			w.pending = w.pending[:0]
			return nil
		}
		w.err = errSSETransferBudget
		return w.err
	}
	if len(w.pending) >= maxPendingSSETransferBytes {
		if _, err := w.release(w.pending); err != nil {
			return err
		}
		w.pending = w.pending[:0]
	}
	w.pending = append(w.pending, b)
	return nil
}

func (w *sseTransferWriter) endLine() error {
	empty := w.lineBytes == 0
	commentOnly := !empty && w.lineComment && !w.inEvent
	w.lineBytes = 0
	w.lineComment = false
	if (!empty && !commentOnly) || len(w.pending) == 0 {
		return nil
	}
	if empty {
		w.inEvent = false
	}
	_, err := w.release(w.pending)
	w.pending = w.pending[:0]
	return err
}

func (w *sseTransferWriter) release(p []byte) (int, error) {
	if isAdaptiveRefused(w.writer) {
		return len(p), nil
	}
	n, err := (httpstream.Writer{Writer: w.writer}).Write(p)
	if isAdaptiveRefused(w.writer) {
		w.err = err
		return n, err
	}
	w.written += int64(n)
	if w.remaining >= 0 {
		w.remaining -= int64(n)
	}
	w.err = err
	return n, err
}

// isAdaptiveRefused reports whether an underlying adaptiveRefusalWriter already
// projected this response to a 403 refusal and is discarding body writes.
// A denied v3 delivery writer is excluded: it fails each write with zero bytes,
// which charges nothing and keeps the stream recorded as undelivered.
func isAdaptiveRefused(w io.Writer) bool {
	rw, ok := w.(http.ResponseWriter)
	for ok && rw != nil {
		if v3, ok := rw.(*v3DeliveryWriter); ok && v3.denied != nil {
			return false
		}
		if a, ok := rw.(*adaptiveRefusalWriter); ok && a.refused {
			return true
		}
		u, hasUnwrap := rw.(interface{ Unwrap() http.ResponseWriter })
		if !hasUnwrap {
			break
		}
		rw = u.Unwrap()
	}
	return false
}

// finish releases a final unterminated passthrough segment only on clean EOF.
// On failure pending bytes have never left this writer and are not charged.
// The scan error wins: it wraps a failed delivery, and it carries the reason
// for a stop that expired the client write, such as a native capacity stop.
func (w *sseTransferWriter) finish(ctx context.Context, scanErr error) error {
	if scanErr != nil {
		return scanErr
	}
	if w.err != nil {
		return classifySSEStreamError(ctx, w.err)
	}
	if len(w.pending) > 0 {
		_, err := w.release(w.pending)
		w.pending = nil
		if err != nil {
			return classifySSEStreamError(ctx, err)
		}
		if err := w.FlushError(); err != nil {
			return classifySSEStreamError(ctx, err)
		}
	}
	return nil
}

// Flush preserves the underlying best-effort contract, including the header
// flush used by scan holdback. Only FlushError can report a failed delivery.
func (w *sseTransferWriter) Flush() {
	if w.flusher != nil {
		w.flusher.Flush()
	}
}

func (w *sseTransferWriter) FlushError() error {
	if w.err != nil {
		return w.err
	}
	if w.flusher == nil {
		return nil
	}
	if f, ok := w.flusher.(interface{ FlushError() error }); ok {
		w.err = httpstream.Flush(f)
	} else {
		w.flusher.Flush()
	}
	return w.err
}

func (w *sseTransferWriter) CanObserveFlush() bool {
	return httpstream.CanObserveFlush(w.flusher)
}
