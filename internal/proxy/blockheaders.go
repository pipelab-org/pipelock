// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bufio"
	"net"
	"net/http"
	"strings"

	"github.com/luckyPipewrench/pipelock/internal/blockreason"
	"github.com/luckyPipewrench/pipelock/internal/decide"
	"github.com/luckyPipewrench/pipelock/internal/receiptcontent"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

func reasonFromScanner(label string) blockreason.Reason {
	return reasonFromResult(scanner.Result{Scanner: label})
}

// Keep proxy-specific body and response layers separate from URL findings.
func reasonFromResult(result scanner.Result) blockreason.Reason {
	switch result.Scanner {
	case scannerLabelBodyDLP, scannerLabelAddressProtection:
		return blockreason.DLPMatch
	case scannerLabelBodyEntropy:
		return blockreason.BodyEntropy
	case scannerLabelBodyPromptInjection:
		return blockreason.PromptInjection
	case scannerLabelRedaction:
		return blockreason.RedactionFailure
	case scannerLabelUnavailable:
		return blockreason.PatternUnavailable
	default:
		return decide.URLBlockReason(result)
	}
}

// blockInfo builds a complete blockreason.Info from a scanner label.
// Used by transports whose block decision came from the URL/header pipeline.
//
// Severity and retry come from the canonical blockreason.SeverityFor and
// RetryFor tables; the local wrappers that used to live here silently
// drifted from the canonical mapping (BlockReasonOverflow was returning
// SeverityCritical locally while the canonical helper returned
// SeverityWarn), so all callers now go through the single source of truth.
//
// Uses the non-panicking blockreason.New so a missing reason-vocabulary
// update fails closed (returning a fallback ParseError Info) instead of
// panicking on the request hot path. Per CLAUDE.md: "Never panic on runtime
// input." WithLayer's validation is honored: a label that fails the
// layer-byte validator (a future scanner label with characters outside the
// alphabet) leaves the optional Layer slot unset.
func blockInfo(scannerLabel string) blockreason.Info {
	r := reasonFromScanner(scannerLabel)
	info, err := blockreason.New(r, blockreason.SeverityFor(r), blockreason.RetryFor(r))
	if err != nil {
		info = parseErrorFallback()
	}
	out, layerErr := info.WithLayer(scannerLabel)
	if layerErr != nil {
		return info
	}
	return out
}

func requestBodyBlockInfo(layer string, inspectionLimited bool) blockreason.Info {
	if inspectionLimited {
		return blockInfoFor(blockreason.RequestBodyInspectionLimit, layer)
	}
	return blockInfo(layer)
}

func blockInfoForResult(result scanner.Result) blockreason.Info {
	return blockInfoFor(reasonFromResult(result), result.Scanner)
}

// blockInfoFor builds a blockreason.Info from an explicit reason code, e.g.
// for non-scanner block sources (envelope verify, kill switch, airlock,
// budget admission, MCP tool policy). Severity and retry are derived from
// the reason per the spec; layer is set when supplied and validates.
//
// Uses blockreason.New rather than MustNew so a missing reason-vocabulary
// update fails closed instead of panicking on the request path.
func blockInfoFor(reason blockreason.Reason, layer string) blockreason.Info {
	info, err := blockreason.New(reason, blockreason.SeverityFor(reason), blockreason.RetryFor(reason))
	if err != nil {
		info = parseErrorFallback()
	}
	if layer == "" {
		return info
	}
	out, layerErr := info.WithLayer(layer)
	if layerErr != nil {
		return info
	}
	return out
}

// parseErrorFallback is the safe fail-closed Info returned when a reason
// triple cannot be constructed (would only happen on a future vocab gap).
// ParseError is the documented unknown-vocabulary sentinel; it preserves
// fail-closed semantics while still emitting a valid header set.
func parseErrorFallback() blockreason.Info {
	// blockreason.ParseError + SeverityWarn + RetryNone is in the v1
	// vocabulary, so MustNew here is provably safe and never reached on
	// the New() error path. This is package-internal init-time use, not
	// hot-path runtime input.
	return blockreason.MustNew(blockreason.ParseError, blockreason.SeverityWarn, blockreason.RetryNone)
}

// writeBlockedError adds machine-readable block metadata before writing the
// framed diagnostic body with http.Error's text headers and trailing newline.
// A browser navigation gets the static block card instead of the text.
func writeBlockedError(w http.ResponseWriter, info blockreason.Info, body string, status int) {
	info.SetHeaders(w.Header())
	if style := refusalStyleOf(w); style.htmlCard {
		writeBlockCard(w, info, style, status)
		return
	}
	writeHTTPError(w, withRequestReference(body, info.RequestID), status)
}

// withRequestReference appends the ID recorded for this block to a plain-text
// refusal. An empty or malformed ID leaves the text as it was.
func withRequestReference(body, requestID string) string {
	if !receiptcontent.ValidRequestID(requestID) || strings.Contains(body, requestID) {
		return body
	}
	return body + " [Pipelock ref: " + requestID + "]"
}

func setBodyBlockHint(w http.ResponseWriter, scannerLabel string) {
	if hint := scanner.HintForScanner(scannerLabel); hint != "" {
		w.Header().Set("X-Pipelock-Hint", hint)
	}
}

// setBodyResultHint keeps label-only hints for credential and injection blocks.
// An unread-body hold shares the parser layer with URL parse failures, so the
// agent sentence has to come from the reason or the agent is told the URL failed.
func setBodyResultHint(w http.ResponseWriter, scannerLabel, reason string) {
	if strings.HasPrefix(reason, scanner.RequestBodyInspectionLimitPrefix) {
		if guidance, ok := scanner.GuidanceForResult(scannerLabel, reason); ok {
			w.Header().Set("X-Pipelock-Hint", guidance.AgentReason)
			return
		}
	}
	if hint, ok := scanner.FindingAndUnreadAgentReason(reason); ok {
		w.Header().Set("X-Pipelock-Hint", hint)
		return
	}
	if scanner.IsUnreadBodyReason(reason) {
		if g, ok := scanner.GuidanceForResult(scannerLabel, reason); ok && g.AgentReason != "" {
			w.Header().Set("X-Pipelock-Hint", g.AgentReason)
			return
		}
	}
	setBodyBlockHint(w, scannerLabel)
}

// writeBlockedJSON is the fetch-handler analogue of writeBlockedError. The
// fetch endpoint emits a JSON FetchResponse on every block via writeJSON;
// this helper sets the X-Pipelock-Block-Reason header set first so the
// JSON body and the response headers carry consistent block metadata,
// including the request ID.
//
// Status is parameterized for forward compatibility even though every
// current fetch block path passes 403. The unparam linter exception is
// tagged below; future block paths may want 5xx (e.g., service-unavailable
// for kill-switch active when fetch surface gains kill-switch parity).
//
//nolint:unparam // status arg kept for forward compat with non-403 block paths
func writeBlockedJSON(w http.ResponseWriter, info blockreason.Info, status int, resp FetchResponse) {
	info.SetHeaders(w.Header())
	if resp.RequestID == "" && receiptcontent.ValidRequestID(info.RequestID) {
		resp.RequestID = info.RequestID
	}
	writeJSON(w, status, resp)
}

// eventLookupWriter applies to both top-level requests and requests parsed
// inside an intercepted CONNECT tunnel.
func (p *Proxy) eventLookupWriter(w http.ResponseWriter) http.ResponseWriter {
	if p == nil {
		return w
	}
	omit := p.omitEventLookupHints
	if !p.eventLookupHintsSet {
		omit = !p.logger.RecordsBlockedJSON()
	}
	if !omit {
		return w
	}
	return newLookupHintStripper(w)
}

// newLookupHintStripper wraps w so blockreason.HeaderOperator is removed
// before headers go out.
func newLookupHintStripper(w http.ResponseWriter) http.ResponseWriter {
	return newRefusalWriter(w, refusalStyle{omitLookup: true})
}

// newRefusalWriter exposes http.Flusher and http.Hijacker only when w does:
// code that type-asserts them must keep taking the same branch it takes on the
// bare writer, such as a CONNECT on a writer that cannot hijack answering 500
// rather than failing silently.
func newRefusalWriter(w http.ResponseWriter, style refusalStyle) http.ResponseWriter {
	base := &refusalWriter{ResponseWriter: w, style: style}
	_, flusher := w.(http.Flusher)
	_, hijacker := w.(http.Hijacker)
	switch {
	case flusher && hijacker:
		return &refusalFlushHijacker{refusalWriter: base}
	case flusher:
		return &refusalFlusher{refusalWriter: base}
	case hijacker:
		return &refusalHijacker{refusalWriter: base}
	default:
		return base
	}
}

// refusalStyle is how one request's refusals are presented. The lookup command
// is offered in the header and on the block card under the same flag, so the
// card can never name a command the header withholds.
type refusalStyle struct {
	omitLookup bool // no JSON file holds the event, so the command would fail
	htmlCard   bool // the client asked for a page
}

// refusalStyleOf reads the style from the writers wrapped around w.
func refusalStyleOf(w http.ResponseWriter) refusalStyle {
	var style refusalStyle
	for w != nil {
		if styled, ok := w.(interface{ refusalStyle() refusalStyle }); ok {
			found := styled.refusalStyle()
			style.omitLookup = style.omitLookup || found.omitLookup
			style.htmlCard = style.htmlCard || found.htmlCard
		}
		wrapped, ok := w.(interface{ Unwrap() http.ResponseWriter })
		if !ok {
			break
		}
		w = wrapped.Unwrap()
	}
	return style
}

// refusalWriter carries the style and removes blockreason.HeaderOperator
// before headers go out when the lookup command is omitted.
type refusalWriter struct {
	http.ResponseWriter
	style refusalStyle
}

func (w *refusalWriter) refusalStyle() refusalStyle { return w.style }

func (w *refusalWriter) strip() {
	if w.style.omitLookup {
		w.Header().Del(blockreason.HeaderOperator)
	}
}

func (w *refusalWriter) WriteHeader(status int) {
	w.strip()
	w.ResponseWriter.WriteHeader(status)
}

func (w *refusalWriter) Write(p []byte) (int, error) {
	w.strip()
	return w.ResponseWriter.Write(p)
}

// FlushError lets http.ResponseController flush through the wrapper.
func (w *refusalWriter) FlushError() error {
	w.strip()
	return http.NewResponseController(w.ResponseWriter).Flush()
}

func (w *refusalWriter) hijack() (net.Conn, *bufio.ReadWriter, error) {
	w.strip()
	return http.NewResponseController(w.ResponseWriter).Hijack()
}

func (w *refusalWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

type refusalFlusher struct{ *refusalWriter }

func (w *refusalFlusher) Flush() { _ = w.FlushError() }

type refusalHijacker struct{ *refusalWriter }

func (w *refusalHijacker) Hijack() (net.Conn, *bufio.ReadWriter, error) { return w.hijack() }

type refusalFlushHijacker struct{ *refusalWriter }

func (w *refusalFlushHijacker) Flush() { _ = w.FlushError() }

func (w *refusalFlushHijacker) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	return w.hijack()
}
