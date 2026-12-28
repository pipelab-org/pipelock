// Copyright 2026 Pipelab
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package audit

import (
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// Opening a pipe waits for a reader, which would hold up the agent's tool call.
func TestAppendHookRefusalDoesNotWaitOnAPipe(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	if err := unix.Mkfifo(path, 0o600); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- AppendHookRefusal(path, HookRefusal{RequestID: "id"}) }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("reported a refusal that was not recorded")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("waited for a reader on the audit log")
	}
}
