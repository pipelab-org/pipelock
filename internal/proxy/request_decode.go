// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"context"
	"errors"
	"io"
	"net/http"
	"slices"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/addressprotect"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

const (
	// Most bodies up to this size finish within the ordinary limits. Starting
	// them there keeps their smaller memory charge, so they still run side by
	// side; the few that run out retry once with the expanded limits.
	expandedRequestMinBytes = 1 << 20
	requestBodyScanTimeout  = 5 * time.Minute
	// Bound net/http's HTTP/1.1 unread-body drain on non-timeout refusals so
	// buffered remainders finish without a TCP RST while stalled peers close.
	unreadBodyDrainWindow = 250 * time.Millisecond
)

var errRequestScanTimeout = errors.New("request body scan ran out of time")

// Keep the original bounded input across attempts, including compressed bytes.
// Redaction produces a separate buffer and each attempt rebuilds scan state.
type requestBodyInput struct {
	finalize     func(*[]byte, *BodyScanResult)
	raw          []byte
	err          error
	readDone     bool
	reachedEOF   bool // net/http finished the body, even if it was oversized
	decodedBytes int
	expanded     bool
	ended        bool // the request ended before its secret scan finished
}

func (in *requestBodyInput) read(ctx context.Context, req BodyScanRequest) ([]byte, error) {
	if !in.readDone {
		in.raw, in.reachedEOF, in.err = readRequestBody(ctx, req)
		in.readDone = true
	}
	return in.raw, in.err
}

// requestBodyScanDuration keeps transport tests short without changing the default.
var requestBodyScanDuration = requestBodyScanTimeout

func scanRequestBody(ctx context.Context, req BodyScanRequest) ([]byte, BodyScanResult) {
	return scanRequestBodyWithin(ctx, req, requestBodyScanDuration)
}

// One deadline covers both attempts and their admission waits. The duration is
// internal so tests can exercise expiry without waiting five minutes.
func scanRequestBodyWithin(ctx context.Context, req BodyScanRequest, timeout time.Duration) (replay []byte, final BodyScanResult) {
	parent := ctx
	timed, cancel := context.WithTimeoutCause(parent, timeout, errRequestScanTimeout)
	defer cancel()
	ctx = requestScanContext{Context: timed, caller: parent}
	var input requestBodyInput
	defer func() {
		// Refusing unread input must not trigger net/http's blocking HTTP/1.1
		// drain. On HTTP/2 this header would send connection-wide GOAWAY. A
		// finished body has nothing to drain: net/http is already watching the
		// socket for a disconnect, and expiring that read would cancel the
		// request context as if the client had left.
		if req.responseWriter != nil && req.http1Body && !input.reachedEOF {
			req.responseWriter.Header().Set("Connection", "close")
			setDeadline := http.NewResponseController(req.responseWriter).SetReadDeadline
			if input.err != nil || ctx.Err() != nil {
				_ = setDeadline(time.Now())
				return
			}
			closer, ok := req.Body.(io.Closer)
			if !ok {
				_ = setDeadline(time.Now())
				return
			}
			// Close performs net/http's bounded unread-body drain. Preserve its
			// existing ReadTimeout: setting a future deadline here could extend
			// an earlier one. Interrupt only when our window or the caller ends,
			// and join the callback before returning the writer to net/http.
			drainCtx, cancelDrain := context.WithTimeout(parent, unreadBodyDrainWindow)
			defer cancelDrain()
			interrupted := make(chan struct{})
			stop := context.AfterFunc(drainCtx, func() {
				_ = setDeadline(time.Now())
				close(interrupted)
			})
			defer func() {
				if !stop() {
					<-interrupted
				}
				// A drain read can cancel net/http's context. The refusal was
				// settled before cleanup, so that is not an early client departure.
				final.bodyCleanupCanceled = parent.Err() != nil
			}()
			_ = closer.Close() // already refused; a drain failure cannot allow it
		}
	}()
	for {
		attemptCtx, publishWarnings := scanner.BufferScanWarnings(ctx)
		attemptCtx, publishInjection := scanner.BufferInjectionWarnings(attemptCtx)
		attemptReq := req
		var drops []droppedBodyDLPMatch
		if req.OnDroppedDLP != nil {
			attemptReq.OnDroppedDLP = func(match scanner.TextDLPMatch, reason string) {
				drops = append(drops, droppedBodyDLPMatch{match: match, reason: reason})
			}
		}
		var allows []scanner.CredentialAudienceAllow
		if req.OnCredentialAudienceAllows != nil {
			attemptReq.OnCredentialAudienceAllows = func(got []scanner.CredentialAudienceAllow) error {
				allows = append(allows, got...)
				return nil
			}
		}
		retry := false
		input.finalize = func(body *[]byte, result *BodyScanResult) {
			// A completed finding that already blocks outlives the deadline.
			timedOut := func() bool {
				return errors.Is(context.Cause(ctx), errRequestScanTimeout) && !completedFindingBlocks(*result, req)
			}
			if timedOut() {
				*body, *result = nil, requestScanTimeoutResult(result.BodyBytes)
				return
			}
			retry = ctx.Err() == nil && !input.expanded && input.decodedBytes <= expandedRequestMinBytes &&
				!req.websocketMessage() && retryBodyDecode(*result, req)
			if retry {
				return
			}
			publishInjection()
			publishWarnings()
			for _, drop := range drops {
				req.OnDroppedDLP(drop.match, drop.reason)
			}
			if timedOut() {
				*body, *result = nil, requestScanTimeoutResult(result.BodyBytes)
				return
			}
			// Publishing can end the request. A result the scan already settled
			// for an ended request keeps its own reason.
			if ctx.Err() != nil && !input.ended {
				*body, *result = stopIncompleteBodyScan(*result, ctx.Err().Error())
				return
			}
			if result.Clean && len(allows) != 0 {
				result.CredentialAudienceReceiptErr = req.OnCredentialAudienceAllows(uniqueCredentialAudienceAllows(allows))
			}
		}
		body, result := scanRequestBodyAttempt(attemptCtx, attemptReq, &input)
		if retry {
			input.expanded = true
			continue
		}
		return body, result
	}
}

func requestScanTimeoutResult(received int) BodyScanResult {
	return BodyScanResult{
		Action: config.ActionBlock, Reason: errRequestScanTimeout.Error(), ScanError: errRequestScanTimeout.Error(),
		BodyBytes: received, observed: httpEgressObservation{incomplete: true},
	}
}

// Retry only decoding exhaustion, never unread formats, parser failures,
// cancellation, or a request whose completed findings already require a block.
func retryBodyDecode(result BodyScanResult, req BodyScanRequest) bool {
	exhausted := result.ScanError == "injection inspection incomplete: decoding limit reached" ||
		slices.ContainsFunc(result.DLPMatches, func(m scanner.TextDLPMatch) bool { return m.PatternName == scanner.UninspectableEncodedContentPattern })
	if !exhausted || result.ScanError != "" && result.ScanError != "injection inspection incomplete: decoding limit reached" || result.RedactionBlockReason != "" || result.FileInspectionBlock || result.isRequestMemoryStop() {
		return false
	}
	return !completedFindingBlocks(result, req)
}

// completedFindingBlocks reports whether the caller's policy refuses the request
// for something the scan did find, apart from any limit it reached.
func completedFindingBlocks(result BodyScanResult, req BodyScanRequest) bool {
	matches := slices.DeleteFunc(slices.Clone(result.DLPMatches), scanner.TextDLPMatch.IsInspectionLimit)
	cfg := req.policy
	if cfg == nil {
		enforce := !req.AuditMode
		cfg = &config.Config{Enforce: &enforce}
		cfg.RequestBodyScanning.Action = req.Action
		cfg.RequestBodyScanning.PatternActions = req.PatternActions
	}
	enforce := cfg.EnforceEnabled()
	completed := result
	completed.DLPMatches = matches
	if shouldHardBlockBodyCriticalDLP(completed, req.Host, cfg) ||
		enforce && requestBodyDLPAction(matches, req.Action, req.PatternActions) == config.ActionBlock {
		return true
	}
	if enforce && (result.EntropyFinding != nil && result.EntropyAction == config.ActionBlock ||
		addressprotect.StrictestAction(result.AddressFindings) == config.ActionBlock) {
		return true
	}
	return shouldHardBlockBodyPromptInjection(result, req.Host, cfg)
}

// A deadline is a temporary inspection failure, not a content-policy decision.
func requestBodyRefusalStatus(result BodyScanResult) int {
	if result.ScanError == errRequestScanTimeout.Error() {
		return http.StatusServiceUnavailable
	}
	return http.StatusForbidden
}

// Keep the caller's cancellation checks observable as well as our timer.
type requestScanContext struct {
	context.Context
	caller context.Context
}

func (c requestScanContext) Err() error {
	if err := c.caller.Err(); err != nil {
		return err
	}
	return c.Context.Err()
}

// Bound the actual read, rather than leaving a reader goroutine behind when the
// scan context ends. HTTP/2 controllers interrupt only the current stream.
func readRequestBody(ctx context.Context, req BodyScanRequest) (raw []byte, reachedEOF bool, readErr error) {
	body := &bodyEOFReader{Reader: req.Body}
	var setDeadline func(time.Time) error
	if req.responseWriter != nil {
		setDeadline = http.NewResponseController(req.responseWriter).SetReadDeadline
	} else if source, ok := req.Body.(interface{ SetReadDeadline(time.Time) error }); ok {
		setDeadline = source.SetReadDeadline
	}
	if setDeadline != nil {
		// Preserve any earlier net/http ReadTimeout. Replacing it with the scan's
		// future deadline could extend that limit. On cancellation, interrupt the
		// actual read; never move the reader itself to a background goroutine.
		interrupted := make(chan struct{})
		stop := context.AfterFunc(ctx, func() {
			_ = setDeadline(time.Now())
			close(interrupted)
		})
		defer func() {
			// Join an interrupt already in flight before clearing the deadline or
			// returning the writer to net/http. It must not poison a later request.
			if !stop() {
				<-interrupted
			}
			// The size sentinel is not EOF: an oversized peer may still be stalled.
			if readErr == nil && reachedEOF {
				if err := setDeadline(time.Time{}); err != nil && !errors.Is(err, http.ErrNotSupported) {
					raw, readErr = nil, err
				}
			}
		}()
	}
	raw, readErr = io.ReadAll(io.LimitReader(body, int64(req.MaxBytes)+1))
	if readErr != nil {
		// Name the limit that ended the read. The caller can have a shorter
		// deadline than the inspection, and it is not an inspection timeout.
		if cause := context.Cause(ctx); errors.Is(cause, errRequestScanTimeout) || errors.Is(cause, context.DeadlineExceeded) {
			readErr = cause
		}
	}
	return raw, body.reachedEOF, readErr
}

// bodyEOFReader records the end of the body, which a size-limited read hides.
type bodyEOFReader struct {
	io.Reader
	reachedEOF bool
}

func (r *bodyEOFReader) Read(p []byte) (int, error) {
	n, err := r.Reader.Read(p)
	r.reachedEOF = r.reachedEOF || errors.Is(err, io.EOF)
	return n, err
}

// A socket deadline can cancel net/http's request context too. Preserve the
// inspection refusal while still recognizing a client that disconnected early.
func requestBodyClientCanceled(ctx context.Context, result BodyScanResult) bool {
	return !result.bodyCleanupCanceled && result.ScanError != errRequestScanTimeout.Error() && clientCanceledIncompleteBody(ctx, result)
}
