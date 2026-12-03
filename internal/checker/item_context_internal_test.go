// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package checker

import (
	"context"
	"testing"
)

// Context values pass the protocol's own item validation, so a checker
// client still accepts every item that carries them.
func TestSurfaceContextValidItem(t *testing.T) {
	for _, path := range []string{"docs/a.md", ""} {
		ctx := WithItemContext(context.Background(), FileFields(path)...)
		item := Item{
			ID: "i", Kind: KindText, Surface: "hook_tool_result", Transport: "decide", Direction: "response",
			ExtractionVersion: "t/v1", Parts: []Part{{ID: "p", Role: "content", Representation: "original", Text: "ok"}},
			OriginalBytes: 2, SubmittedBytes: 2, Completeness: &Completeness{Status: Complete},
			Context: SurfaceContext(ctx, "hook_tool_result"),
		}
		if !validItem(item) {
			t.Fatalf("%q: item with derived context is invalid: %+v", path, item.Context)
		}
	}
}
