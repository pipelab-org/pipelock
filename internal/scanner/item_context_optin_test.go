// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/checker"
)

// Derived context reaches only a checker whose operator opted in.
func TestItemForSendContext(t *testing.T) {
	item := checker.Item{ID: "x", Context: []checker.ContextValue{checker.ContentTypeField("text/html")}}
	if got := itemFor(checker.Policy{}, item); got.Context != nil {
		t.Fatalf("context sent without opt-in: %+v", got.Context)
	}
	if got := itemFor(checker.Policy{SendContext: true}, item); len(got.Context) != 1 {
		t.Fatalf("opted-in checker lost context: %+v", got.Context)
	}
	if len(item.Context) != 1 {
		t.Fatal("itemFor mutated the caller's item")
	}
}
