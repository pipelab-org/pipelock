// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestRetiredPromptInjectionReasonOmitsCause(t *testing.T) {
	const marker = "cause-marker-7f3a"
	retired := &retiredPromptInjectionError{
		fields: []string{"prompt_injection_detection.checkers"},
		cause:  errors.New("yaml: line 3: " + marker),
	}
	wrapped := fmt.Errorf("loading config: %w", retired)

	reason, ok := RetiredPromptInjectionReason(wrapped)
	if !ok {
		t.Fatal("wrapped retired error not recognized")
	}
	if strings.Contains(reason, marker) {
		t.Fatalf("reason leaks the underlying cause: %q", reason)
	}
	for _, want := range []string{"prompt_injection_detection.checkers", "prompt_injection_detection.enabled", "prompt_injection_detection.action"} {
		if !strings.Contains(reason, want) {
			t.Fatalf("reason %q does not name %s", reason, want)
		}
	}
	if !strings.Contains(wrapped.Error(), marker) {
		t.Fatalf("full error should keep the cause for local logs: %q", wrapped.Error())
	}

	if reason, ok := RetiredPromptInjectionReason(errors.New("unrelated " + marker)); ok || reason != "" {
		t.Fatalf("unrelated error = (%q, %v), want (\"\", false)", reason, ok)
	}
}
