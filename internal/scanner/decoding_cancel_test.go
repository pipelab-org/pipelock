// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"strings"
	"testing"
)

// cancelAfterDecodeChecks cancels at a deterministic traversal checkpoint,
// avoiding scheduler timing in the in-progress cancellation assertion.
type cancelAfterDecodeChecks struct {
	context.Context
	cancel context.CancelFunc
	left   int
}

func (c *cancelAfterDecodeChecks) Done() <-chan struct{} {
	c.left--
	if c.left <= 0 {
		c.cancel()
	}
	return c.Context.Done()
}

func TestDecodeWalkCancellation(t *testing.T) {
	text := `\u0041`
	for range 100 {
		text = strings.ReplaceAll(text, `\`, `\u005c`)
	}
	for _, inbound := range []bool{false, true} {
		for _, checks := range []int{1, 8} {
			ctx, cancel := context.WithCancel(t.Context())
			counted := &cancelAfterDecodeChecks{Context: ctx, cancel: cancel, left: checks}
			views, complete := decodeEncodingsForScan(text, true, 0, decodeBudgetMode{
				ctx: WithRequestBodyDecodeBudget(counted), inbound: inbound, reportWorkLimits: true, skipCompression: true,
			}, nil)
			cancel()
			if complete || counted.left > 0 || len(views) >= 100 {
				t.Fatalf("inbound=%v checkpoints=%d complete=%v remaining=%d views=%d", inbound, checks, complete, counted.left, len(views))
			}
		}
	}
}

func TestDecodeCancellationKeepsFailureCause(t *testing.T) {
	ended, cancel := context.WithCancel(t.Context())
	cancel()
	// An ordinary walk is bounded, so a caller leaving does not cut it short.
	if views, complete := decodeEncodingsForScan(`\u0041`, true, 0, decodeBudgetMode{ctx: ended}, nil); !complete || len(views) == 0 {
		t.Fatal("an ended request cut an ordinary walk short")
	}
	ctx := WithRequestBodyDecodeBudget(ended)
	memo := decodingMemo{scanCtx: ctx}
	memo.recordDecode(memoDecode{complete: false})
	if !memo.inspectionIncomplete() || memo.inspectionLimitReached() {
		t.Fatal("cancellation became a content-limit finding")
	}
	memo.incomplete = true
	memo.recordDecode(memoDecode{complete: false})
	if !memo.inspectionLimitReached() {
		t.Fatal("cancellation erased an earlier work-limit refusal")
	}
	sc := inspectionLimitScanner(t)
	plain := sc.ScanTextForDLP(ctx, "ordinary response")
	if plain.Clean || plain.Err() == nil || len(plain.Findings()) != 0 {
		t.Fatal("canceled ordinary text was misclassified")
	}
	secret := sc.ScanTextForDLP(ctx, inspectionLimitAWSKey())
	if secret.Clean || secret.Err() == nil || len(secret.Findings()) == 0 || HasInspectionLimit(secret.Matches) {
		t.Fatal("cancellation lost a direct finding or invented a decode limit")
	}
}
