// Copyright 2026 Pipelab
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/testreceipt"
)

func TestExplainEventRefusesReceiptV3(t *testing.T) {
	sanitizer, err := newExplainEventSanitizer(config.Defaults())
	if err != nil {
		t.Fatal(err)
	}
	testreceipt.EachV3(t, func(t *testing.T, _, path string) {
		_, err := lookupExplainEvent(path, "event", sanitizer)
		testreceipt.RequiresV3Refusal(t, err, "explain event", "the audit event reader")
	})
	v3File, _ := testreceipt.V3(t, t.TempDir(), false)
	v3Bytes, err := os.ReadFile(filepath.Clean(v3File))
	if err != nil {
		t.Fatal(err)
	}
	mixed := filepath.Join(t.TempDir(), "audit.jsonl")
	content := append([]byte(`{"request_id":"req-1","action":"allow"}`+"\n"), v3Bytes...)
	if err := os.WriteFile(mixed, content, 0o600); err != nil {
		t.Fatal(err)
	}
	// Both matched and unmatched lookups must refuse line 2 as v3.
	for _, id := range []string{"req-1", "req-missing"} {
		_, err = lookupExplainEvent(mixed, id, sanitizer)
		testreceipt.RequiresV3Refusal(t, err, "explain event", "the audit event reader")
	}
	// Leading blank line before v3 must also be refused.
	leadingBlank := filepath.Join(t.TempDir(), "leading-blank.jsonl")
	if err := os.WriteFile(leadingBlank, append([]byte("\n"), v3Bytes...), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = lookupExplainEvent(leadingBlank, "req-1", sanitizer)
	testreceipt.RequiresV3Refusal(t, err, "explain event", "the audit event reader")
}
