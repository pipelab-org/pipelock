// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"context"
	"errors"
	"io"
	"net/http"
	"sync"
	"time"
)

// upstreamBodyStallTransport bounds how long an upstream response body may go
// without delivering a byte. The reverse listener has no server-wide write
// timeout, and the response-header timeout ends once headers arrive, so an
// upstream that sends headers and then stops would otherwise hold a handler
// and its connection for as long as it likes while the response is buffered
// for scanning. The window runs only while a read waits on the upstream, so
// time the consumer spends scanning or writing downstream is never counted
// as an upstream stall; when it expires the request context is canceled,
// which ends the pending read.
//
// Protocol upgrades and server-sent event streams are exempt: both are
// long-lived by design and may be idle between messages.
type upstreamBodyStallTransport struct {
	base  http.RoundTripper
	stall time.Duration
}

func (t *upstreamBodyStallTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	ctx, cancel := context.WithCancel(req.Context())
	resp, err := t.base.RoundTrip(req.WithContext(ctx))
	if err != nil || resp == nil {
		cancel()
		return resp, err
	}
	// Downstream code reads resp.Request.Context() for request-scoped state
	// and runs the response scan under it after closing the upstream body.
	// The derived context exists only to abort the upstream read, so hand back
	// the caller's request, whose context outlives the body.
	resp.Request = req
	if resp.Body == nil {
		cancel()
		return resp, nil
	}
	// A long-lived response owns the context for its lifetime; releasing it
	// here would cut it off. It is released when the body closes. An upgraded
	// body must stay an io.ReadWriteCloser, which the reverse proxy requires
	// to take over the connection.
	if resp.StatusCode == http.StatusSwitchingProtocols {
		if rw, ok := resp.Body.(io.ReadWriteCloser); ok {
			resp.Body = &cancelOnCloseRW{ReadWriteCloser: rw, cancel: cancel}
			return resp, nil
		}
		resp.Body = &cancelOnClose{ReadCloser: resp.Body, cancel: cancel}
		return resp, nil
	}
	out := detachResponse(resp)
	if HasSingleSSEContentType(resp.Header) {
		out.Body = &trailerMergingBody{ReadCloser: &cancelOnClose{ReadCloser: resp.Body, cancel: cancel}, src: resp, dst: out}
		return out, nil
	}
	body := &stallBoundBody{ReadCloser: resp.Body, cancel: cancel, stall: t.stall}
	body.timer = time.AfterFunc(t.stall, body.expire)
	body.timer.Stop()
	out.Body = &trailerMergingBody{ReadCloser: body, src: resp, dst: out}
	return out, nil
}

// detachResponse returns a copy of resp for the reverse proxy to read and
// rewrite, leaving the transport's own struct untouched.
//
// When a body is closed before EOF, net/http may drain the rest in a
// background goroutine, which writes any upstream trailers into the
// transport's *http.Response. The reverse proxy rewrites a blocked response
// after closing its upstream body, and httputil.ReverseProxy reads
// res.Trailer after closing the body it relays, so sharing one struct (or
// one Trailer map) with that goroutine is a data race. The copy owns its
// fields and its Trailer map; trailers the transport records during an
// ordinary read reach it at EOF, in the reading goroutine, through
// trailerMergingBody.
func detachResponse(resp *http.Response) *http.Response {
	out := *resp
	out.Trailer = resp.Trailer.Clone()
	return &out
}

// trailerMergingBody copies the trailers the transport recorded on src into
// dst when the body reaches EOF. The transport writes them during the Read
// that returns EOF, in this goroutine, so the copy is ordered after it.
type trailerMergingBody struct {
	io.ReadCloser
	src, dst *http.Response
}

func (b *trailerMergingBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if errors.Is(err, io.EOF) && len(b.src.Trailer) > 0 {
		if b.dst.Trailer == nil {
			b.dst.Trailer = make(http.Header, len(b.src.Trailer))
		}
		for name, values := range b.src.Trailer {
			b.dst.Trailer[name] = values
		}
	}
	return n, err
}

// cancelOnClose releases the request context when the body is closed.
type cancelOnClose struct {
	io.ReadCloser
	cancel context.CancelFunc
}

func (b *cancelOnClose) Close() error {
	err := b.ReadCloser.Close()
	b.cancel()
	return err
}

// cancelOnCloseRW is cancelOnClose for an upgraded connection body.
type cancelOnCloseRW struct {
	io.ReadWriteCloser
	cancel context.CancelFunc
}

func (b *cancelOnCloseRW) Close() error {
	err := b.ReadWriteCloser.Close()
	b.cancel()
	return err
}

// stallBoundBody cancels the upstream request when a single read waits
// longer than stall for the upstream. The timer is armed only for the
// duration of each read.
type stallBoundBody struct {
	io.ReadCloser
	cancel context.CancelFunc
	timer  *time.Timer
	stall  time.Duration
	once   sync.Once

	// Stop does not wait for an AfterFunc callback that has already started,
	// so a callback from an earlier read can run during a later one. expire
	// cancels only while a read is armed and that read has waited the full
	// window.
	mu      sync.Mutex
	armed   bool
	armedAt time.Time
}

func (b *stallBoundBody) Read(p []byte) (int, error) {
	b.mu.Lock()
	b.armed, b.armedAt = true, time.Now()
	b.mu.Unlock()
	b.timer.Reset(b.stall)
	n, err := b.ReadCloser.Read(p)
	b.mu.Lock()
	b.armed = false
	b.mu.Unlock()
	b.timer.Stop()
	return n, err
}

// expire is the stall timer callback.
func (b *stallBoundBody) expire() {
	b.mu.Lock()
	stalled := b.armed && time.Since(b.armedAt) >= b.stall
	b.mu.Unlock()
	if stalled {
		b.cancel()
	}
}

func (b *stallBoundBody) Close() error {
	err := b.ReadCloser.Close()
	b.once.Do(func() {
		b.timer.Stop()
		b.cancel()
	})
	return err
}
