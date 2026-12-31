// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"errors"
	"io"
	"net/http"

	"github.com/luckyPipewrench/pipelock/internal/httpstream"
)

var errSSETransferBudget = errors.New("SSE response exceeds remaining byte budget")

// sseTransferWriter admits whole wire events before writing any of their bytes.
// Scanners serialize an event with several writes; disabled scanners can write
// arbitrary chunks. Keeping framing here covers both without changing scanning.
// Unlimited streams retain their existing unbuffered delivery behavior.
// remaining is a transfer allowance, never a buffered response scan-size limit.
type sseTransferWriter struct {
	writer    io.Writer
	flusher   http.Flusher
	remaining int64
	written   int64
	pending   []byte
	lineBytes int
	cr        bool
	err       error
}

func (w *sseTransferWriter) Write(p []byte) (int, error) {
	if w.err != nil {
		return 0, w.err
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
		switch b {
		case '\r':
			w.cr = true
		case '\n':
			if err := w.endLine(); err != nil {
				return i + 1, err
			}
		default:
			w.lineBytes++
		}
	}
	return len(p), nil
}

func (w *sseTransferWriter) appendByte(b byte) error {
	if int64(len(w.pending)) >= w.remaining {
		w.err = errSSETransferBudget
		return w.err
	}
	w.pending = append(w.pending, b)
	return nil
}

func (w *sseTransferWriter) endLine() error {
	empty := w.lineBytes == 0
	w.lineBytes = 0
	if !empty {
		return nil
	}
	_, err := w.release(w.pending)
	w.pending = w.pending[:0]
	return err
}

func (w *sseTransferWriter) release(p []byte) (int, error) {
	n, err := (httpstream.Writer{Writer: w.writer}).Write(p)
	w.written += int64(n)
	if w.remaining >= 0 {
		w.remaining -= int64(n)
	}
	w.err = err
	return n, err
}

// finish releases a final unterminated passthrough segment only on clean EOF.
// On failure pending bytes have never left this writer and are not charged.
func (w *sseTransferWriter) finish(scanErr error) error {
	if w.err != nil {
		return w.err
	}
	if scanErr != nil {
		return scanErr
	}
	if len(w.pending) > 0 {
		_, err := w.release(w.pending)
		w.pending = nil
		if err != nil {
			return err
		}
		return w.FlushError()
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
