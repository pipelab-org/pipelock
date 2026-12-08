// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/luckyPipewrench/pipelock/internal/audit"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

// clientCanceledStatusText is the response body for a request whose own
// context ended before scanning finished. It is not a block.
const clientCanceledStatusText = "request canceled"

// errAirlockTerminated is the cancellation cause of an intercepted tunnel that
// the airlock ended.
var errAirlockTerminated = errors.New("airlock terminated connection")

type ctxKeyInterceptTunnelType struct{}

// ctxKeyInterceptTunnel carries an intercepted tunnel's context into the
// requests served inside it. Those requests start from a fresh base context,
// so the tunnel's own cancellation cause is not otherwise visible to them.
var ctxKeyInterceptTunnel = ctxKeyInterceptTunnelType{}

// requestClientCanceled reports that the inbound request context ended with a
// plain cancellation: the caller went away, or the proxy is shutting down. A
// deadline, a nil context, and a context that is still live are not this
// case. Neither is a cancellation the proxy made to enforce something, such
// as a revoked license or an airlock ending the tunnel the request rides in.
// Those carry their own cause and stay blocks.
func requestClientCanceled(ctx context.Context) bool {
	if ctx == nil || !errors.Is(ctx.Err(), context.Canceled) {
		return false
	}
	if !errors.Is(context.Cause(ctx), context.Canceled) {
		return false
	}
	tunnel, ok := ctx.Value(ctxKeyInterceptTunnel).(context.Context)
	if ok && tunnel.Err() != nil && !errors.Is(context.Cause(tunnel), context.Canceled) {
		return false
	}
	return true
}

// bodyResultHasFinding reports a credential, injection, address, entropy,
// or redaction finding already produced by the scan.
func bodyResultHasFinding(result BodyScanResult) bool {
	return len(result.DLPMatches) > 0 || len(result.InjectionMatches) > 0 ||
		len(result.AddressFindings) > 0 || result.EntropyFinding != nil ||
		result.RedactionBlockReason != ""
}

// clientCanceledIncompleteBody is an unfinished body scan whose request
// context was canceled and that produced no finding. Any other unfinished
// scan stays a block.
func clientCanceledIncompleteBody(ctx context.Context, result BodyScanResult) bool {
	return result.ScanError != "" && requestClientCanceled(ctx) && !bodyResultHasFinding(result)
}

// clientCanceledContextRefusal is a URL or admission result that stopped
// because the request context was canceled, rather than a completed check.
func clientCanceledContextRefusal(ctx context.Context, result scanner.Result) bool {
	return result.Scanner == scanner.ScannerContext && requestClientCanceled(ctx)
}

func logRequestCanceled(logger *audit.Logger, actx audit.LogContext, reason string) {
	if logger == nil {
		return
	}
	if reason == "" {
		reason = context.Canceled.Error()
	}
	logger.LogRequestCanceled(actx, reason)
}

// logRequestFailure logs err, an upstream round-trip or response-read failure
// that the caller answers with its own error response. When the client has
// already gone away the failure is the teardown of that request, whatever
// shape it took (context canceled, or a connection the transport closed on
// the way out), so it is recorded as a cancellation like the other client
// disconnects and not as an error. Every other failure, including a closed
// connection while the client is still connected, stays an error.
func logRequestFailure(ctx context.Context, logger *audit.Logger, actx audit.LogContext, err error) {
	if logger == nil || err == nil {
		return
	}
	if requestClientCanceled(ctx) {
		// The reason is a free string, not an error field, so apply the
		// URL-error redaction LogError would have applied.
		logRequestCanceled(logger, actx, audit.RedactedErrorText(err))
		return
	}
	logger.LogError(actx, err)
}

func writeClientCanceled(w http.ResponseWriter) {
	http.Error(w, clientCanceledStatusText, http.StatusServiceUnavailable)
}

func writeClientCanceledFetch(w http.ResponseWriter, displayURL, agent string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusServiceUnavailable)
	_ = json.NewEncoder(w).Encode(FetchResponse{
		URL:     displayURL,
		Agent:   agent,
		Blocked: false,
		Error:   clientCanceledStatusText,
	})
}

// refuseClientCanceledScan logs one cancellation and writes 503 when the
// URL admission stopped because the client went away. The caller returns
// without forwarding, counting a block, or emitting a block receipt.
func refuseClientCanceledScan(ctx context.Context, w http.ResponseWriter, logger *audit.Logger, actx audit.LogContext, result scanner.Result) bool {
	if !clientCanceledContextRefusal(ctx, result) {
		return false
	}
	logRequestCanceled(logger, actx, result.Reason)
	writeClientCanceled(w)
	return true
}
