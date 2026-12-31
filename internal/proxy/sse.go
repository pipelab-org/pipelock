// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strings"

	"github.com/luckyPipewrench/pipelock/internal/ael"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/httpstream"
	"github.com/luckyPipewrench/pipelock/internal/mcp"
	"github.com/luckyPipewrench/pipelock/internal/receipt"
	"github.com/luckyPipewrench/pipelock/internal/responseencoding"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

// ErrSSEResponseCompressed signals that an SSE response carries a
// non-identity Content-Encoding. The streaming scanners cannot operate
// on compressed bytes, so the caller MUST close the upstream and emit a
// fail-closed block receipt rather than forward the response.
var ErrSSEResponseCompressed = errors.New("compressed sse response cannot be scanned")

// IsSSEContentType reports whether a single response Content-Type value
// indicates a Server-Sent Events stream. Parameters are allowed, but the
// media type itself must be exactly text/event-stream.
func IsSSEContentType(contentType string) bool {
	mediaType, _, err := mime.ParseMediaType(strings.TrimSpace(contentType))
	return err == nil && strings.EqualFold(mediaType, "text/event-stream")
}

// HasSingleSSEContentType mirrors MCP transport hardening: multiple
// Content-Type values fail closed for SSE classification because there is no
// unambiguous single media type to route into the streaming scanner.
func HasSingleSSEContentType(header http.Header) bool {
	values := header.Values("Content-Type")
	return len(values) == 1 && IsSSEContentType(values[0])
}

// IsSSECompressed mirrors hasNonIdentityEncoding for the SSE path so call
// sites in forward.go, intercept.go, and reverse.go all reach the same
// conclusion about what counts as compressed.
func IsSSECompressed(h http.Header) bool {
	return responseencoding.HasNonIdentityContentEncoding(h)
}

// abortSSEStream preserves the upstream status even if no event was
// delivered, but prevents a clean end of body after a failed stream.
func abortSSEStream(ctx context.Context, flusher http.Flusher, err error) {
	if flusher != nil {
		flusher.Flush()
	}
	_ = httpstream.Abort(ctx, err)
}

// effectiveSSEAction resolves the SSE default before comparing policies.
// An omitted YAML action means block, but StricterAction ignores empty values.
func effectiveSSEAction(cfg *config.Config, isA2A bool) string {
	sse := cfg.ResponseScanning.SSEStreaming
	if sse.Action == "" {
		sse.Action = config.ActionBlock
	}
	if !isA2A {
		return sse.Action
	}
	action := cfg.A2AScanning.Action
	if cfg.ResponseScanning.Enabled {
		action = config.StricterAction(cfg.ResponseScanning.Action, action)
	}
	if sse.Enabled {
		action = config.StricterAction(sse.Action, action)
	}
	return action
}

// SSEDispatchOptions selects which streaming scanner runs for an SSE
// response. Exactly one of A2A and Generic is consulted at a time:
// IsA2A=true picks the A2A field-aware scanner, otherwise the generic
// LLM SSE scanner runs (still flushing pass-through when GenericSSE
// is nil or disabled).
type SSEDispatchOptions struct {
	nativeAdmission receipt.EmitOpts
	IsA2A           bool
	A2A             *config.A2AScanning
	GenericSSE      *config.GenericSSEScanning
	Generic         mcp.GenericSSEScanOptions
	// A2AHoldback holds A2A events because the stream's effective action, the
	// strictest of the A2A, response and event-stream actions, is not warn.
	A2AHoldback bool
	// OnDelivery, when set, runs before and after client writes and flushes
	// on whichever scanner runs (A2A, generic, or pass-through). Transports
	// use it to record exposure under the task current at each check. It runs
	// on the scanning goroutine and must be cheap: the response observer
	// suppresses repeats.
	OnDelivery func()
}

// sseDeliveryWriter records the current task's exposure on both sides of a write.
type sseDeliveryWriter struct {
	w       io.Writer
	observe func()
}

func (d sseDeliveryWriter) Write(p []byte) (int, error) {
	d.observe()
	n, err := d.w.Write(p)
	d.observe()
	return n, err
}

// sseDeliveryFlusher checks on both sides of the flush that releases buffered
// bytes to the client.
type sseDeliveryFlusher struct {
	f       http.Flusher
	observe func()
}

func (d sseDeliveryFlusher) Flush() {
	d.observe()
	defer d.observe()
	d.f.Flush()
}

type sseDeliveryErrorFlusher struct {
	sseDeliveryFlusher
}

func (d sseDeliveryErrorFlusher) FlushError() error {
	d.observe()
	defer d.observe()
	return d.f.(interface{ FlushError() error }).FlushError()
}

func (d sseDeliveryErrorFlusher) CanObserveFlush() bool {
	return httpstream.CanObserveFlush(d.f)
}

const nativeSSEFindingRecords = 2

func (p *Proxy) sseFindingDelivery(ctx context.Context, cfg *config.Config, opts receipt.EmitOpts) func(error, func() (bool, error)) error {
	if !p.v3ReceiptsEnabled() {
		return nil
	}
	return func(finding error, deliver func() (bool, error)) error {
		opts := opts
		opts.ActionID = receipt.NewActionID()
		opts.Verdict, opts.Layer, opts.Pattern = config.ActionWarn, LayerSSEStream, finding.Error()
		token, err := p.admitEffect(ctx, cfg, opts, boundaryDownstreamDelivery)
		if err != nil {
			return fmt.Errorf("%w: admit SSE finding: %w", mcp.ErrReceiptRequired, err)
		}
		defer p.settleEffect(ctx, opts, token)
		var writeErr error
		confirmErr := token.ConfirmDelivery(ctx, func() (bool, error) {
			var observed bool
			observed, writeErr = deliver()
			return observed, nil
		})
		if confirmErr != nil {
			p.logReceiptEmissionFailure(opts, confirmErr)
		}
		return writeErr
	}
}

func (p *Proxy) legacySSEFindingConfirmer(cfg *config.Config, opts receipt.EmitOpts, emit func(*config.Config, receipt.EmitOpts) error) func(error) error {
	if p.v3ReceiptsEnabled() {
		return nil
	}
	return sseFindingReceiptConfirmer(cfg, opts, emit)
}

// sseFindingReceiptConfirmer admits warned events before their wire write.
// Errors are receipt failures, not content findings: a warn-mode caller must
// terminate on them rather than treating a failed confirmation as visibility.
func sseFindingReceiptConfirmer(cfg *config.Config, opts receipt.EmitOpts, emit func(*config.Config, receipt.EmitOpts) error) func(error) error {
	if cfg == nil || !cfg.FlightRecorder.RequireReceipts {
		return nil
	}
	return func(finding error) error {
		opts, err := opts.ReserveNativeChild(nativeSSEFindingRecords)
		if err != nil {
			return err
		}
		defer opts.NativeLease.Release()
		opts.ActionID = receipt.NewActionID()
		opts.Verdict = config.ActionWarn
		opts.Layer = LayerSSEStream
		opts.Pattern = finding.Error()
		if err := emit(cfg, opts); err != nil {
			return fmt.Errorf("%w: confirm SSE response receipt: %w", mcp.ErrReceiptRequired, err)
		}
		return nil
	}
}

// DispatchSSEScan picks the appropriate streaming scanner and runs it.
// Returns nil on clean EOF, a wrapped ErrA2AStreamFinding or
// ErrSSEStreamFinding on detection, a wrapped ErrSSEStreamScanError on an
// incomplete scan, or a wrapped IO error otherwise.
//
// Caller MUST:
//   - confirm the response is NOT compressed (use IsSSECompressed first);
//   - copy response headers to w BEFORE calling so flush ordering stays correct;
//   - inspect the returned error and emit transport-appropriate receipts.
//
// The function does not own the response body and does not close it.
func DispatchSSEScan(
	ctx context.Context,
	body io.Reader,
	w io.Writer,
	flusher http.Flusher,
	sc *scanner.Scanner,
	opts SSEDispatchOptions,
) error {
	if opts.OnDelivery != nil {
		w = sseDeliveryWriter{w: w, observe: opts.OnDelivery}
		if flusher != nil {
			wrapped := sseDeliveryFlusher{f: flusher, observe: opts.OnDelivery}
			if _, ok := flusher.(interface{ FlushError() error }); ok {
				flusher = sseDeliveryErrorFlusher{wrapped}
			} else {
				flusher = wrapped
			}
		}
	}
	var err error
	if opts.IsA2A {
		err = mcp.ScanA2AStreamWithOptions(ctx, body, w, flusher, sc, mcp.A2AStreamOptions{Config: opts.A2A, Warning: opts.Generic, Holdback: opts.A2AHoldback})
	} else {
		err = mcp.ScanGenericSSEStreamWithOptions(ctx, body, w, flusher, sc, opts.GenericSSE, opts.Generic)
	}
	return classifySSEStreamError(ctx, err)
}

func classifySSEStreamError(ctx context.Context, err error) error {
	if errors.Is(err, mcp.ErrReceiptRequired) {
		return err
	}
	if ctx == nil {
		return err
	}
	cause := context.Cause(ctx)
	if isNativeCapacityStop(cause) && !IsSSEStreamFinding(err) &&
		(!IsSSEStreamScanError(err) || errors.Is(err, ctx.Err()) || errors.Is(err, cause)) {
		return ael.ErrCapacity
	}
	return err
}

// IsSSEStreamFinding reports whether err originated from a streaming
// scanner detection (A2A or generic). Use this on the caller side to
// distinguish content findings from IO/scanner errors so warn-mode and
// block-mode behave correctly.
func IsSSEStreamFinding(err error) bool {
	return errors.Is(err, mcp.ErrA2AStreamFinding) || errors.Is(err, mcp.ErrSSEStreamFinding)
}

// IsSSEStreamScanError reports whether err represents an incomplete SSE
// response scan. Unlike a stream finding, this is an enforcement failure and
// must be recorded as response_scan_error by transport consumers.
func IsSSEStreamScanError(err error) bool {
	return errors.Is(err, mcp.ErrSSEStreamScanError)
}

// LayerA2AStream is the receipt layer label used for A2A streaming
// findings on the forward proxy. Dashboards and alerts pivot on this
// label; do not change without coordinating downstream consumers.
const LayerA2AStream = "a2a_stream"

// LayerSSEStream is the receipt layer label used for generic (non-A2A)
// SSE streaming findings on every transport.
const LayerSSEStream = "sse_stream"

// LayerReverseResponseBlocked is the receipt layer label used for
// reverse-proxy fail-closed response blocks that are not finding-driven:
// compressed bodies the regex pipeline cannot inspect, oversize bodies
// that exceed the scanning limit. The Pattern field
// carries the specific reason. Forward and intercept currently emit the
// equivalent shape under "tls_response_blocked" / inline pattern strings;
// "reverse" is split out so dashboards can pivot per transport.
const LayerReverseResponseBlocked = "reverse_response_blocked"

// SSEStreamLayer returns the layer label to use when emitting receipts
// for a given dispatch outcome. A2A findings keep the existing
// LayerA2AStream label so dashboards and alerts stay continuous; generic
// findings use LayerSSEStream so they can be tracked independently.
func SSEStreamLayer(opts SSEDispatchOptions) string {
	if opts.IsA2A {
		return LayerA2AStream
	}
	return LayerSSEStream
}

// containStreamScan runs one stream's scan on a goroutine that no HTTP server
// recovers. A failure in it ends that stream as an incomplete scan, with the
// evidence of one, and leaves the process and every other connection alone.
// The panic value is dropped because it may contain response content.
func containStreamScan(scan func() error) (err error) {
	defer func() {
		if recover() != nil {
			err = fmt.Errorf("%w: scanner stopped unexpectedly", mcp.ErrSSEStreamScanError)
		}
	}()
	return scan()
}

// HijackResponseForSSE rewrites resp.Body to a streaming scanner that
// runs in a background goroutine. Used by reverse.go where there is no
// directly accessible http.ResponseWriter; httputil.ReverseProxy detects
// text/event-stream and auto-flushes per write to the client. The pipe
// here gives the scanner somewhere to write per-event without buffering.
//
// The onComplete callback fires after the scanner finishes (clean EOF,
// finding, or IO error) and is intended for receipt emission. It runs in
// the streaming goroutine; implementations must be goroutine-safe and
// must not block the caller's request lifecycle.
//
// Returns the new resp.Body so callers can assign it back. The original
// upstream body is closed by the goroutine when scanning ends.
//
// Pre-condition: the response Content-Type is text/event-stream and the
// response is NOT compressed (callers should check both first).
func HijackResponseForSSE(
	ctx context.Context,
	resp *http.Response,
	sc *scanner.Scanner,
	opts SSEDispatchOptions,
	onComplete func(error),
) io.ReadCloser {
	pr, pw := io.Pipe()
	finish, admitted := httpstream.Begin(ctx)
	if !admitted {
		_ = resp.Body.Close()
		_ = pw.CloseWithError(httpstream.ErrShutdownIncomplete)
		return pr
	}
	upstream := resp.Body

	// Ctx-cancel watcher: DispatchSSEScan only checks ctx.Done() between
	// SSE events. If the upstream is slow or hung, the scanner sits inside
	// transport.SSEReader.ReadMessage() (which calls body.Read) until
	// upstream sends bytes or closes. Without this watcher, ctx
	// cancellation does not propagate through the blocked read and the
	// goroutine + connection leak. Closing the upstream body forces the
	// read to error out promptly so the scanner returns and onComplete
	// fires. The done channel keeps the watcher from outliving the
	// streaming goroutine when the stream finishes naturally.
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = upstream.Close()
		case <-done:
		}
	}()

	go func() {
		defer finish()
		defer close(done)
		// nil flusher: httputil.ReverseProxy detects text/event-stream and
		// flushes per write to the client, so the per-event flush behavior
		// happens downstream of this pipe write.
		scanErr := containStreamScan(func() error {
			return DispatchSSEScan(ctx, upstream, httpstream.Writer{Writer: pw}, nil, sc, opts)
		})
		_ = upstream.Close()
		// Reverse-proxy outcomes are emitted after the body copier observes
		// the pipe close. Publish the final scan state first so an incomplete
		// scan can replace the provisional streaming outcome before signing.
		if onComplete != nil {
			onComplete(scanErr)
		}
		if scanErr != nil {
			_ = pw.CloseWithError(scanErr)
		} else {
			_ = pw.Close()
		}
	}()

	if opts.nativeAdmission.NativeLease != nil {
		return &nativeSSEBody{PipeReader: pr, upstream: upstream, finished: done}
	}
	return pr
}

// The handler's reservation must outlive the final stream evidence.
type nativeSSEBody struct {
	*io.PipeReader
	upstream io.Closer
	finished <-chan struct{}
}

func (b *nativeSSEBody) Close() error {
	err := b.PipeReader.Close()
	_ = b.upstream.Close()
	<-b.finished
	return err
}
