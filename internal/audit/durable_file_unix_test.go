// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package audit

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/testwait"
)

func TestOpenDurableAuditFileFailurePaths(t *testing.T) {
	for _, tc := range []struct {
		name string
		path func(t *testing.T) string
		want error
	}{
		{
			name: "missing parent",
			path: func(t *testing.T) string {
				return filepath.Join(t.TempDir(), "missing", "audit.jsonl")
			},
			want: fs.ErrNotExist,
		},
		{
			name: "directory instead of file",
			path: func(t *testing.T) string {
				return t.TempDir()
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			file, created, err := openDurableAuditFile(tc.path(t))
			if file != nil {
				_ = file.Close()
				t.Fatal("openDurableAuditFile returned a file for an unusable path")
			}
			if created {
				t.Fatal("openDurableAuditFile reported an unusable path as created")
			}
			if err == nil {
				t.Fatal("openDurableAuditFile error = nil, want failure")
			}
			if tc.want != nil && !errors.Is(err, tc.want) {
				t.Fatalf("openDurableAuditFile error = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestNewDurableFileRejectsFIFOWithoutBlocking(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.fifo")
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Fatalf("Mkfifo: %v", err)
	}

	result := make(chan error, 1)
	go func() {
		logger, err := NewDurableFile("json", path, false, false)
		if logger != nil {
			logger.Close()
		}
		result <- err
	}()

	select {
	case err := <-result:
		if err == nil {
			t.Fatal("NewDurableFile accepted FIFO")
		}
	case <-time.After(testwait.Deadline(time.Second)):
		t.Fatal("NewDurableFile blocked on FIFO without a reader")
	}
}

// RequireSingleFileLink must fail, not panic, when there is no open handle or
// the handle can no longer be inspected.
func TestRequireSingleFileLinkHandleErrors(t *testing.T) {
	if err := NewNop().RequireSingleFileLink(); err == nil || !strings.Contains(err.Error(), "not open") {
		t.Fatalf("logger without a file: err = %v", err)
	}
	f, err := os.CreateTemp(t.TempDir(), "audit-*.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	closed := &Logger{fileHandle: f}
	if err := closed.RequireSingleFileLink(); err == nil || !strings.Contains(err.Error(), "stat open audit log file") {
		t.Fatalf("closed handle: err = %v", err)
	}
}
