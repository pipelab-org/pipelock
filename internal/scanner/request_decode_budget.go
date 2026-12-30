// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import "context"

const (
	requestDecodeCandidates = 16384
	requestDecodeBytes      = 64 << 20
)

// Both candidate caps must fit replay offsets and power-of-two projection tables.
const (
	_ uint16 = requestDecodeCandidates
	_ uint16 = requestDecodeCandidates - 1 // zero is not a power of two
)

var _ [0]struct{} = [requestDecodeCandidates & (requestDecodeCandidates - 1)]struct{}{}

type requestDecodeBudgetKey struct{}

// WithRequestBodyDecodeBudget gives a complete outbound request body room for
// its joined decoding walks. URL and received-text callers keep their limits.
// It does not change the input size or nesting-depth limits.
func WithRequestBodyDecodeBudget(ctx context.Context) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, requestDecodeBudgetKey{}, true)
}

func requestBodyDecode(ctx context.Context) bool {
	return ctx != nil && ctx.Value(requestDecodeBudgetKey{}) == true
}

// requestDecodeStopped reports that an expanded walk should end early. Ordinary
// walks are short, so they finish and keep what they find after a caller leaves.
func requestDecodeStopped(ctx context.Context) bool {
	return requestBodyDecode(ctx) && scanContextDone(ctx)
}

type decodeLimits struct{ candidates, bytes int }

func decodeLimitsFor(ctx context.Context) decodeLimits {
	if requestBodyDecode(ctx) {
		return decodeLimits{requestDecodeCandidates, requestDecodeBytes}
	}
	return decodeLimits{maxDecodeCandidates, maxDecodeTotalBytes}
}

func (m *decodingMemo) limits() decodeLimits {
	if m == nil {
		return decodeLimitsFor(context.Background())
	}
	return decodeLimitsFor(m.scanCtx)
}

// RequestBodyDecodeMemoryAllowance reserves the additional live work permitted
// by the request budget. Four concurrent DLP views can each hold a decode graph
// and keyword graph; three wording views each have two retained phases. The
// proxy's existing per-input charge covers input-sized scratch and fixed state.
// This is an admission estimate, not a heap limit; live pressure still cancels.
func RequestBodyDecodeMemoryAllowance(ctx context.Context) int64 {
	if !requestBodyDecode(ctx) {
		return 0
	}
	return 14 * (requestDecodeBytes - maxDecodeTotalBytes)
}

// The reassembly budget is owned by one scan. Resolve its limit once, outside
// the per-byte charging path. A nil memo retains the ordinary test/URL limit.
func (b *assembledBudget) bytesLimit() int {
	if b.byteLimit == 0 {
		b.byteLimit = b.memo.limits().bytes
	}
	return b.byteLimit
}
