// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"

	"github.com/luckyPipewrench/pipelock/internal/fileinspect"
)

// OpaqueFieldMinBytes is the size above which a binary request field gets the
// readable views that response bodies already use. Smaller fields keep the
// scan of their raw bytes, which costs little at that size.
const OpaqueFieldMinBytes = 64 << 10

// LargeOpaqueField reports a request field over OpaqueFieldMinBytes that is
// binary by the same printable-text rule as response bodies. The bytes decide;
// a declared media type is never consulted. Archives and compressed streams
// are excluded because their readers need the original bytes.
func LargeOpaqueField(text string) bool {
	if len(text) <= OpaqueFieldMinBytes {
		return false
	}
	data := []byte(text)
	if fileinspect.PrefixKind(data) != "" {
		return false
	}
	textual, err := isTextualResponseBody(context.Background(), data)
	return err == nil && !textual
}

// OpaqueFieldText returns the readable text of a field for views that join it
// with other fields. Fields that are not large and binary are returned whole.
func OpaqueFieldText(ctx context.Context, text string) string {
	if !LargeOpaqueField(text) {
		return text
	}
	data := []byte(text)
	if decoded, wide, err := decodeLikelyWideResponseBody(ctx, data); err == nil && wide {
		return decoded
	}
	views, err := opaqueResponseTextView(ctx, data)
	if err != nil {
		return text
	}
	return views.retained
}

// scanOpaqueFieldForInjection applies the response scanner's binary-body views
// to an outbound field, keeping the outbound refusal at a work limit.
func (s *Scanner) scanOpaqueFieldForInjection(ctx context.Context, text string) (out ResponseScanResult) {
	defer func() { s.setInjectionAssessment(&out, false) }()
	if ctx == nil {
		ctx = context.Background()
	}
	ctx = context.WithValue(ctx, outboundInjectionContextKey{}, true)
	data := []byte(text)
	var decoded ResponseScanResult
	if view, wide, err := decodeLikelyWideResponseBody(ctx, data); err == nil && wide {
		decoded = s.ScanResponse(ctx, view)
		if !decoded.Clean || decoded.Failed() {
			return decoded
		}
	}
	out = s.scanOpaqueResponseText(ctx, data, "", nil)
	out.InspectionIncomplete = out.InspectionIncomplete || decoded.InspectionIncomplete
	mergeResponseBodyEvidence(&out, &decoded)
	return out
}
