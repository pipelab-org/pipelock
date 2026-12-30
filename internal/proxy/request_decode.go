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
)

var errRequestScanTimeout = errors.New("request body scan ran out of time")

// Keep the original bounded input across attempts, including compressed bytes.
// Redaction produces a separate buffer and each attempt rebuilds scan state.
type requestBodyInput struct {
	finalize     func(*[]byte, *BodyScanResult)
	raw          []byte
	err          error
	readDone     bool
	decodedBytes int
	expanded     bool
	ended        bool // the request ended before its secret scan finished
}

func (in *requestBodyInput) read(req BodyScanRequest) ([]byte, error) {
	if !in.readDone {
		in.raw, in.err = io.ReadAll(io.LimitReader(req.Body, int64(req.MaxBytes)+1))
		in.readDone = true
	}
	return in.raw, in.err
}

func scanRequestBody(ctx context.Context, req BodyScanRequest) ([]byte, BodyScanResult) {
	return scanRequestBodyWithin(ctx, req, requestBodyScanTimeout)
}

// One deadline covers both attempts and their admission waits. The duration is
// internal so tests can exercise expiry without waiting five minutes.
func scanRequestBodyWithin(ctx context.Context, req BodyScanRequest, timeout time.Duration) ([]byte, BodyScanResult) {
	parent := ctx
	timed, cancel := context.WithTimeoutCause(parent, timeout, errRequestScanTimeout)
	defer cancel()
	ctx = requestScanContext{Context: timed, caller: parent}
	var input requestBodyInput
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
			// Audit mode delivers a body that was read in full when only its
			// inspection is unfinished. The caller must still be there.
			delivers := func() bool {
				return parent.Err() == nil && incompleteBodyDeliverable(*body, *result, req, requestScanExpired(ctx))
			}
			// A completed finding that already blocks outlives the deadline.
			timedOut := func() bool {
				return requestScanExpired(ctx) && !completedFindingBlocks(*result, req) && !delivers()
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
			if delivers() {
				*result = deliverIncompleteBody(*result, req, requestScanExpired(ctx))
				return
			}
			// Publishing can end the request. A result the scan already settled
			// for an ended request keeps its own reason.
			if ctx.Err() != nil && !input.ended {
				*body, *result = stopIncompleteBodyScan(*result, ctx.Err().Error())
				return
			}
			// The scan went on only to finish its other checks.
			if result.continuedPastLimit {
				*body, *result = stopIncompleteBodyScan(*result, result.ScanError)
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
