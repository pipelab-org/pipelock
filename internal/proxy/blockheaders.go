// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bufio"
	"net"
	"net/http"
	"strings"

	"github.com/luckyPipewrench/pipelock/internal/blockreason"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

// reasonFromScanner maps a scanner.Scanner* layer label to the public
// blockreason.Reason code. URL-result callers use reasonFromResult so the
// shared entropy layer can distinguish query from path findings; label-only
// callers preserve the historical path-entropy fallback.
//
// Returns blockreason.ParseError when the label is unrecognized so the helper
// is total: a missing mapping never leaves a block path emitting an empty
// header. New scanner labels MUST be added here when introduced.
func reasonFromScanner(label string) blockreason.Reason {
	switch label {
	case scanner.ScannerScheme:
		return blockreason.SchemeBlocked
	case scanner.ScannerBlocklist:
		return blockreason.DomainBlocklist
	case scanner.ScannerSSRFMetadata:
		return blockreason.SSRFMetadata
	case scanner.ScannerSSRF, scanner.ScannerCoreSSRF:
		return blockreason.SSRFPrivateIP
	case scanner.ScannerEntropy:
		return blockreason.PathEntropy
	case scanner.ScannerSubdomainEntropy:
		return blockreason.SubdomainEntropy
	case scanner.ScannerLength:
		return blockreason.URLLength
	case scanner.ScannerRateLimit:
		return blockreason.RateLimit
	case scanner.ScannerDataBudget:
		return blockreason.DataBudget
	case scanner.ScannerDLP, scanner.ScannerCoreDLP, scannerLabelBodyDLP, scannerLabelAddressProtection:
		return blockreason.DLPMatch
	case scannerLabelBodyEntropy:
		return blockreason.BodyEntropy
	case scannerLabelBodyPromptInjection:
		return blockreason.PromptInjection
	case scannerLabelRedaction:
		return blockreason.RedactionFailure
	case scannerLabelUnavailable:
		return blockreason.PatternUnavailable
	case scanner.ScannerParser, scanner.ScannerContext:
		return blockreason.ParseError
	default:
		// Unknown layer: keep the block fail-closed but emit a generic
		// reason rather than an empty header. ParseError doubles as the
		// unknown-layer sentinel because both indicate "the proxy could
		// not parse the request shape into something it understood."
		return blockreason.ParseError
	}
}

func reasonFromResult(result scanner.Result) blockreason.Reason {
	if scanner.IsQueryEntropyResult(result) {
		return blockreason.QueryEntropy
	}
	return reasonFromScanner(result.Scanner)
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
func writeBlockedError(w http.ResponseWriter, info blockreason.Info, body string, status int) {
	info.SetHeaders(w.Header())
	writeHTTPError(w, body, status)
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
// JSON body and the response headers carry consistent block metadata.
//
// Status is parameterized for forward compatibility even though every
// current fetch block path passes 403. The unparam linter exception is
// tagged below; future block paths may want 5xx (e.g., service-unavailable
// for kill-switch active when fetch surface gains kill-switch parity).
//
//nolint:unparam // status arg kept for forward compat with non-403 block paths
func writeBlockedJSON(w http.ResponseWriter, info blockreason.Info, status int, resp FetchResponse) {
	info.SetHeaders(w.Header())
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
// before headers go out. The wrapper exposes http.Flusher and http.Hijacker
// only when w does: code that type-asserts them must keep taking the same
// branch it takes on the bare writer, such as a CONNECT on a writer that
// cannot hijack answering 500 rather than failing silently.
func newLookupHintStripper(w http.ResponseWriter) http.ResponseWriter {
	base := &lookupHintStripper{ResponseWriter: w}
	_, flusher := w.(http.Flusher)
	_, hijacker := w.(http.Hijacker)
	switch {
	case flusher && hijacker:
		return &lookupHintFlushHijacker{lookupHintStripper: base}
	case flusher:
		return &lookupHintFlusher{lookupHintStripper: base}
	case hijacker:
		return &lookupHintHijacker{lookupHintStripper: base}
	default:
		return base
	}
}

// lookupHintStripper removes blockreason.HeaderOperator before headers go out.
type lookupHintStripper struct{ http.ResponseWriter }

func (w *lookupHintStripper) strip() { w.Header().Del(blockreason.HeaderOperator) }

func (w *lookupHintStripper) WriteHeader(status int) {
	w.strip()
	w.ResponseWriter.WriteHeader(status)
}

func (w *lookupHintStripper) Write(p []byte) (int, error) {
	w.strip()
	return w.ResponseWriter.Write(p)
}

// FlushError lets http.ResponseController flush through the wrapper.
func (w *lookupHintStripper) FlushError() error {
	w.strip()
	return http.NewResponseController(w.ResponseWriter).Flush()
}

func (w *lookupHintStripper) hijack() (net.Conn, *bufio.ReadWriter, error) {
	w.strip()
	return http.NewResponseController(w.ResponseWriter).Hijack()
}

func (w *lookupHintStripper) Unwrap() http.ResponseWriter { return w.ResponseWriter }

type lookupHintFlusher struct{ *lookupHintStripper }

func (w *lookupHintFlusher) Flush() { _ = w.FlushError() }

type lookupHintHijacker struct{ *lookupHintStripper }

func (w *lookupHintHijacker) Hijack() (net.Conn, *bufio.ReadWriter, error) { return w.hijack() }

type lookupHintFlushHijacker struct{ *lookupHintStripper }

func (w *lookupHintFlushHijacker) Flush() { _ = w.FlushError() }

func (w *lookupHintFlushHijacker) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	return w.hijack()
}
