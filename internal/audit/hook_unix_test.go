// Copyright 2026 Pipelab
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package audit

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/luckyPipewrench/pipelock/internal/testwait"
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
	case <-time.After(testwait.Deadline(5 * time.Second)):
		t.Fatal("waited for a reader on the audit log")
	}
}

func TestAppendHookRefusalRefusesSymlinkAndActivePipe(t *testing.T) {
	t.Run("symlink to regular file", func(t *testing.T) {
		dir := t.TempDir()
		target := filepath.Join(dir, "target.txt")
		if err := os.WriteFile(target, []byte("keep\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(dir, "audit.jsonl")
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
		if err := AppendHookRefusal(link, HookRefusal{RequestID: "id"}); err == nil {
			t.Fatal("appended through a symlinked audit log")
		}
		got, err := os.ReadFile(filepath.Clean(target))
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != "keep\n" {
			t.Fatalf("symlink target modified: %q", string(got))
		}
	})

	t.Run("dangling symlink", func(t *testing.T) {
		dir := t.TempDir()
		target := filepath.Join(dir, "created.txt")
		link := filepath.Join(dir, "audit.jsonl")
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
		if err := AppendHookRefusal(link, HookRefusal{RequestID: "id"}); err == nil {
			t.Fatal("created target through a dangling symlink")
		}
		if _, err := os.Lstat(target); !os.IsNotExist(err) {
			t.Fatalf("dangling symlink target exists: %v", err)
		}
	})

	t.Run("pipe with active reader", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "audit.jsonl")
		if err := unix.Mkfifo(path, 0o600); err != nil {
			t.Fatal(err)
		}
		// Open O_RDWR so a reader is present without blocking the test goroutine.
		peer, err := os.OpenFile(filepath.Clean(path), os.O_RDWR, 0)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = peer.Close() })
		if err := AppendHookRefusal(path, HookRefusal{RequestID: "id"}); err == nil {
			t.Fatal("wrote to a named pipe with an active reader")
		}
	})
}

// Setup promises a record only when a hook could write one, and looking must
// not create the log.
func TestCheckHookAuditFile(t *testing.T) {
	dir := t.TempDir()
	path := func(name string) string { return filepath.Join(dir, name) }
	if err := os.WriteFile(path("log"), []byte("keep\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(path("log"), path("link")); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mkfifo(path("pipe"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path("read-only"), nil, 0o400); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path("closed"), 0o500); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name              string
		writable, asOwner bool
	}{
		{"log", true, false},
		{"new", true, false},
		{"link", false, false},
		{"pipe", false, false},
		{"missing/new", false, false},
		{"read-only", false, true},
		{"closed/new", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.asOwner && os.Geteuid() == 0 {
				t.Skip("root ignores file permissions")
			}
			if err := CheckHookAuditFile(path(tc.name)); (err == nil) != tc.writable {
				t.Fatalf("err = %v, want writable = %t", err, tc.writable)
			}
		})
	}
	if _, err := os.Stat(path("new")); !os.IsNotExist(err) {
		t.Fatalf("the check created the log: %v", err)
	}
	if got, err := os.ReadFile(path("log")); err != nil || string(got) != "keep\n" {
		t.Fatalf("log = %q, %v", got, err)
	}
}
