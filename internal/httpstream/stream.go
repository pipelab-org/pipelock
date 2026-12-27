// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

// Package httpstream preserves HTTP streaming and shutdown failure semantics.
package httpstream

import (
	"context"
	"errors"
	"io"
	"net/http"
)

const (
	Incomplete = "incomplete"
	Cancelled  = "stream_cancelled"
)

type clientWriteError struct{ error }

func (e clientWriteError) Unwrap() error { return e.error }

// Writer tags downstream write errors so they cannot be attributed to the
// upstream. It intentionally hides ReaderFrom to keep copy errors distinguishable.
type Writer struct{ io.Writer }

func (w Writer) Write(p []byte) (int, error) {
	n, err := w.Writer.Write(p)
	if err == nil && n != len(p) {
		err = io.ErrShortWrite
	}
	if err != nil {
		err = clientWriteError{err}
	}
	return n, err
}

// Flush sends what f has buffered and tags a failure like a failed write, since
// a write can succeed into a buffer and only fail here. A writer that cannot
// flush says nothing about the client, so that error stays untagged.
func Flush(f interface{ FlushError() error }) error {
	err := f.FlushError()
	if err == nil || errors.Is(err, http.ErrNotSupported) {
		return err
	}
	return clientWriteError{err}
}

// Copy preserves the origin of an error while streaming a response body.
func Copy(w io.Writer, r io.Reader) (int64, error) {
	return io.Copy(Writer{w}, r)
}

// Reason distinguishes a client that went away from an incomplete upstream
// response. Consult the downstream context, not an upstream timeout's error.
// A deadline the proxy placed on that context still ends the response early,
// so only cancellation counts as the client going away.
func Reason(ctx context.Context, err error) string {
	var writeErr clientWriteError
	if errors.Is(ctx.Err(), context.Canceled) || errors.As(err, &writeErr) {
		return Cancelled
	}
	return Incomplete
}

// ClientWriteFailed reports whether err came from writing to the downstream
// client. Callers that also inspect upstream read errors can preserve this
// origin instead of inferring it from a context that may have canceled later.
func ClientWriteFailed(err error) bool {
	var writeErr clientWriteError
	return errors.As(err, &writeErr)
}

// Abort prevents net/http from emitting a clean end of body after a failed
// stream. Callers must record their outcome before calling Abort. Under an HTTP
// server, the sentinel panic closes HTTP/1 connections or resets HTTP/2 streams,
// including a server serving a hijacked CONNECT TLS connection. Without a server
// in the request context, Abort returns err so direct handler callers can stop
// processing without a panic.
func Abort(ctx context.Context, err error) error {
	if err != nil && ctx.Value(http.ServerContextKey) != nil {
		panic(http.ErrAbortHandler)
	}
	return err
}

// CanObserveFlush reports whether a flush can report a downstream write
// error. ResponseController also supports plain Flush, which cannot do so.
func CanObserveFlush(w any) bool {
	for {
		switch writer := w.(type) {
		case interface{ CanObserveFlush() bool }:
			return writer.CanObserveFlush()
		case interface {
			FlushError() error
			Unwrap() http.ResponseWriter
		}:
			w = writer.Unwrap()
		case interface{ FlushError() error }:
			return true
		case http.Flusher:
			return false
		case interface{ Unwrap() http.ResponseWriter }:
			w = writer.Unwrap()
		default:
			return false
		}
	}
}
