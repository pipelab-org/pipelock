// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package httpstream

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

type failingWriter struct {
	n   int
	err error
}

func (w failingWriter) Write([]byte) (int, error) { return w.n, w.err }

func TestStreamErrors(t *testing.T) {
	for _, tt := range []struct {
		name string
		w    io.Writer
		want error
	}{
		{"write_error", failingWriter{0, io.ErrUnexpectedEOF}, io.ErrUnexpectedEOF},
		{"short_write", failingWriter{1, nil}, io.ErrShortWrite},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Copy(tt.w, strings.NewReader("body"))
			if !errors.Is(err, tt.want) || Reason(t.Context(), err) != Cancelled {
				t.Fatalf("copy error = %v", err)
			}
		})
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	expired, cancelExpired := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer cancelExpired()
	for _, tt := range []struct {
		name string
		ctx  context.Context
		err  error
		want string
	}{
		{"upstream_short", t.Context(), io.ErrUnexpectedEOF, Incomplete},
		{"upstream_timeout", t.Context(), context.DeadlineExceeded, Incomplete},
		{"client_cancel", ctx, io.ErrUnexpectedEOF, Cancelled},
		{"proxy_deadline", expired, io.ErrUnexpectedEOF, Incomplete},
		{"upstream_pipe_closed", t.Context(), io.ErrClosedPipe, Incomplete},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := Reason(tt.ctx, tt.err); got != tt.want {
				t.Fatalf("reason=%s, want=%s", got, tt.want)
			}
		})
	}
}

type flushFunc func() error

func (f flushFunc) FlushError() error { return f() }

func TestFlushTagsClientFailure(t *testing.T) {
	for _, tt := range []struct {
		name   string
		err    error
		client bool
	}{
		{"flushed", nil, false},
		{"client_closed", io.ErrClosedPipe, true},
		{"write_deadline", os.ErrDeadlineExceeded, true},
		{"unsupported", http.ErrNotSupported, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			err := Flush(flushFunc(func() error { return tt.err }))
			if !errors.Is(err, tt.err) || ClientWriteFailed(err) != tt.client {
				t.Fatalf("flush error = %v, client failure = %t", err, ClientWriteFailed(err))
			}
		})
	}
}

func TestAbortServerContext(t *testing.T) {
	for _, server := range []bool{false, true} {
		ctx := t.Context()
		if server {
			ctx = context.WithValue(ctx, http.ServerContextKey, &http.Server{ReadHeaderTimeout: time.Second})
		}
		if err := Abort(ctx, nil); err != nil {
			t.Fatalf("abort without error = %v", err)
		}
		func() {
			defer func() {
				got := recover()
				if !server {
					if got != nil {
						t.Fatalf("non-server abort panicked: %v", got)
					}
					return
				}
				err, ok := got.(error)
				if !ok || !errors.Is(err, http.ErrAbortHandler) {
					t.Fatalf("server abort panic = %v", got)
				}
			}()
			if err := Abort(ctx, io.ErrUnexpectedEOF); !errors.Is(err, io.ErrUnexpectedEOF) {
				t.Fatalf("non-server abort error = %v", err)
			}
		}()
	}
}

func TestCanObserveFlushThroughResponseWriters(t *testing.T) {
	observable := failedFlushWriter{}
	for _, tc := range []struct {
		name   string
		writer any
		want   bool
	}{
		{"no flusher", nil, false},
		{"plain flusher", httptest.NewRecorder(), false},
		{"error flusher", observable, true},
		{"transparent wrapper", flushUnwrapper{observable}, true},
		{"plain flusher overrides underlying", plainFlushWrapper{flushUnwrapper{observable}}, false},
		{"observability override", flushObservationOverride{observable}, false},
		{"flush error wrapper over observable writer", flushErrorWrapper{flushUnwrapper{observable}}, true},
		{"flush error wrapper over plain flusher", flushErrorWrapper{flushUnwrapper{httptest.NewRecorder()}}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := CanObserveFlush(tc.writer); got != tc.want {
				t.Fatalf("CanObserveFlush = %v, want %v", got, tc.want)
			}
		})
	}
}

type flushUnwrapper struct {
	http.ResponseWriter
}

func (w flushUnwrapper) Unwrap() http.ResponseWriter { return w.ResponseWriter }

type plainFlushWrapper struct {
	flushUnwrapper
}

func (plainFlushWrapper) Flush() {}

type flushObservationOverride struct {
	failedFlushWriter
}

func (flushObservationOverride) CanObserveFlush() bool { return false }

type flushErrorWrapper struct {
	flushUnwrapper
}

func (w flushErrorWrapper) FlushError() error {
	return http.NewResponseController(w.ResponseWriter).Flush()
}
