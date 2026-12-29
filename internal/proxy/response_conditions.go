// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"net/http"
	"strings"

	"github.com/luckyPipewrench/pipelock/internal/blockreason"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
	"github.com/luckyPipewrench/pipelock/internal/session"
)

// applyFullResponsePolicy prepares an outbound request when req is supplied,
// and checks an origin response when resp is supplied. Client cache validators
// do not prove approval of a complete representation. Remove Range with If-Range
// so dropping a stale validator cannot turn a full response into a slice.
// Neither a bodyless 304 nor a partial 206 establishes approval of the full
// representation. Refuse both before relaying any origin headers or status.
// This does not alter WebSocket upgrade headers.
func applyFullResponsePolicy(req *http.Request, resp *http.Response) bool {
	if req != nil {
		// Request a full representation for conditional reads, including
		// QUERY (RFC 10008 section 2.6). An empty method means GET.
		// On writes, If-None-Match can prevent an overwrite (RFC 9110
		// section 13.1.2). Preserve it for the origin to evaluate.
		switch req.Method {
		case "", http.MethodGet, http.MethodHead, session.HTTPMethodQuery:
			req.Header.Del("If-None-Match")
		}
		for _, name := range []string{"If-Modified-Since", "If-Range", "Range"} {
			req.Header.Del(name)
		}
	}
	return resp == nil || (resp.StatusCode != http.StatusNotModified && resp.StatusCode != http.StatusPartialContent)
}

// fullResponseRefusal identifies the incomplete representation without treating
// the refusal as an upstream outage or an injection finding.
func fullResponseRefusal(resp *http.Response) string {
	if resp.StatusCode == http.StatusPartialContent {
		return scanner.UnboundPartialResponseReason
	}
	return scanner.UnboundNotModifiedResponseReason
}

// writeFullResponseBlock uses the same synthetic response and refusal style as
// the reverse path, including its block metadata and HTML block card for page
// loads, without copying any origin headers.
func writeFullResponseBlock(w http.ResponseWriter, requestID string) {
	info := blockInfoFor(blockreason.ResponseIncomplete, "browser_cache").WithRequestID(requestID)
	body := reverseBlockBody(w.Header(), refusalStyleOf(w), info, ReverseProxyBlockResponse{
		Error:       "response blocked by pipelock",
		Blocked:     true,
		BlockReason: string(blockreason.ResponseIncomplete),
		Direction:   scanDirectionResponse,
	})
	_, _ = writeSyntheticResponse(w, http.StatusForbidden, body)
}

const unsupportedRangeMessage = "Finite, suffix and multiple Range requests are not supported through inspection; request the complete resource without Range"

// unsupportedInspectionRange refuses partial-representation intent before any
// origin transfer. Range is removed before forwarding, so a permitted request
// receives the complete representation as a 200, which RFC 9110 section 15.3.1
// defines as the full representation rather than a slice. RFC 9110 section 14.2
// requires Range to be ignored on non-GET methods.
//
// A single open-ended byte range (bytes=N-) stays permitted: resuming clients
// that check for 206 restart on a 200 instead of failing. Finite, suffix and
// multiple ranges are refused, because a part downloader that writes the
// response at the requested offset would assemble a full replacement at the
// wrong position. If-Range cannot authorize a slice without an approved
// complete representation.
func unsupportedInspectionRange(r *http.Request) bool {
	if r.Method != http.MethodGet {
		return false
	}
	values := r.Header.Values("Range")
	if len(values) == 1 && openEndedByteRange(values[0]) {
		return false
	}
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return true
		}
	}
	return false
}

// openEndedByteRange reports whether value is exactly one first-pos range in
// the bytes unit (RFC 9110 section 14.1.2 int-range with no last-pos). The
// range unit is case-insensitive (section 14.1).
func openEndedByteRange(value string) bool {
	unit, spec, ok := strings.Cut(strings.TrimSpace(value), "=")
	if !ok || !strings.EqualFold(unit, "bytes") {
		return false
	}
	first, last, ok := strings.Cut(spec, "-")
	if !ok || last != "" || first == "" {
		return false
	}
	for _, c := range first {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

func writeUnsupportedRange(w http.ResponseWriter, requestID string) {
	writeBlockedError(w, blockInfoFor(blockreason.ResponseIncomplete, "browser_cache").WithRequestID(requestID), unsupportedRangeMessage, http.StatusForbidden)
}

// responseHasTrailers checks both the transport's trailer map and an explicit
// announcement. HTTP/1 trailers require chunked framing (RFC 9112 section 7.1.2),
// so buffered upstream bodies with trailers must not get an explicit length.
func responseHasTrailers(resp *http.Response) bool {
	return len(resp.Trailer) != 0 || len(resp.Header.Values("Trailer")) != 0
}
