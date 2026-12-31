// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"strings"
	"testing"
)

func TestRequestDecodeBudgetScope(t *testing.T) {
	base := t.Context()
	body := WithRequestBodyDecodeBudget(base)
	for name, ctx := range map[string]context.Context{"ordinary": base, "inbound": WithInboundDirection(base), "body": body} {
		t.Run(name, func(t *testing.T) {
			got := decodeLimitsFor(ctx)
			if name == "body" {
				if got.candidates != 16384 || got.bytes != 64<<20 || RequestBodyDecodeMemoryAllowance(ctx) == 0 {
					t.Fatalf("request limits: %+v", got)
				}
			} else if got.candidates != 4096 || got.bytes != 8<<20 || RequestBodyDecodeMemoryAllowance(ctx) != 0 {
				t.Fatalf("ordinary limits changed: %+v", got)
			}
		})
	}
}

func TestRequestDecodeBudgetSharedCache(t *testing.T) {
	ctx, release := WithSharedDecodes(t.Context())
	defer release()
	shared := sharedDecodesFrom(ctx)
	text := decodeCandidateLimitText()
	for _, body := range []bool{false, true, false, true} {
		scanCtx := ctx
		if body {
			scanCtx = WithRequestBodyDecodeBudget(ctx)
		}
		memo := decodingMemo{scanCtx: scanCtx, shared: shared}
		memo.decode(text, true)
		if memo.inspectionIncomplete() == body {
			t.Fatalf("request=%v incomplete=%v", body, memo.inspectionIncomplete())
		}
	}
}

func TestRequestDecodeBudgetBoundaries(t *testing.T) {
	ctx := WithRequestBodyDecodeBudget(t.Context())
	roots := make([]decodedResult, requestDecodeCandidates+1)
	for i := range roots {
		roots[i] = decodedResult{text: string([]byte{0x80 | byte(i>>14), 0x80 | byte(i>>7&127), 0x80 | byte(i&127)})}
	}
	for _, count := range []int{requestDecodeCandidates - 1, requestDecodeCandidates, requestDecodeCandidates + 1} {
		out, complete := decodeOutboundWalk(nil, nil, roots[:count], newDecodeSeen(), outboundDecodeOptions{ctx: ctx})
		if len(out) != min(count, requestDecodeCandidates) || complete != (count <= requestDecodeCandidates) {
			t.Fatalf("candidate boundary %d: views=%d complete=%v", count, len(out), complete)
		}
	}
	for _, remaining := range []int{2, 3} {
		state := newOutboundDecodeState(nil, []string{"%21"}, newDecodeSeen(), outboundDecodeOptions{ctx: ctx, includeURL: true})
		state.freeRoots = 0
		state.consumed = requestDecodeBytes - remaining
		_, complete, paused := state.run()
		if complete != (remaining == 3) || paused || state.consumed > requestDecodeBytes {
			t.Fatalf("byte boundary %d: complete=%v paused=%v consumed=%d", remaining, complete, paused, state.consumed)
		}
	}
}

func TestRequestDecodeInvalidAlignment(t *testing.T) {
	alignment := injectionDecodeAlignment{}
	if alignment.cost() <= requestDecodeBytes {
		t.Fatal("invalid alignment could be preferred within the expanded budget")
	}
	stored, cost := alignment.prepare("ordinary text", requestDecodeBytes)
	if stored.edits != nil || cost != 0 {
		t.Fatal("invalid alignment became a packed view")
	}
}

func TestRequestDecodeEscapedAWSContext(t *testing.T) {
	key := "AKIA" + "Q9W8E7R6T5Y4U3I2"
	text := strings.Repeat("!", 3<<20) + "&amp;amp;amp;#65;" + key[1:]
	if hidesAWSKey(t.Context(), text) {
		t.Fatal("fixture did not reach the ordinary escape work limit")
	}
	ctx := WithRequestBodyDecodeBudget(t.Context())
	if !hidesAWSKey(ctx, text) {
		t.Fatal("request proof lost the escaped key")
	}
	parts := []string{text[:len(text)-8], text[len(text)-8:]}
	if got := SplitAWSAccessKeyIDsWithContext(ctx, parts); len(got) != 1 || got[0] != key {
		t.Fatal("request split-key scan lost the escaped key")
	}
}

// One wording step can produce more than the ordinary byte allowance: here a
// quoted-printable view and a Unicode-tag view of the same large text.
func TestRequestDecodeBudgetReachesWordingStep(t *testing.T) {
	flag := "\U0001F3F4\U000E0067\U000E0062\U000E0065\U000E006E\U000E0067\U000E007F"
	text := "caf=C3=A9 " + flag + " " + strings.Repeat("plain words here. ", 5<<20/18)
	for _, body := range []bool{false, true} {
		ctx := t.Context()
		if body {
			ctx = WithRequestBodyDecodeBudget(ctx)
		}
		w, err := runInjectionWalk(ctx, text, injectionWalkOptions{}, func(int, injectionDecodeView, injectionDecodeView, injectionDecodeAlignment, bool, *responseDeltaProof) bool {
			return true
		})
		if err != nil {
			t.Fatal(err)
		}
		if w.incomplete == body {
			t.Fatalf("request=%v incomplete=%v", body, w.incomplete)
		}
	}
}
