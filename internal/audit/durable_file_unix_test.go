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

// RecordsBlockedJSON is true only when blocked events reach a JSON file:
// console output alone is not a file explain event can open.
func TestRecordsBlockedJSON(t *testing.T) {
	dir := t.TempDir()
	for _, tc := range []struct {
		name           string
		format, output string
		includeBlocked bool
		want           bool
	}{
		{name: "json stdout", format: "json", output: "stdout", includeBlocked: true},
		{name: "text stdout", format: "text", output: "stdout", includeBlocked: true},
		{name: "json file", format: "json", output: "file", includeBlocked: true, want: true},
		{name: "text both", format: "text", output: "both", includeBlocked: true, want: true},
		{name: "file without blocked events", format: "json", output: "file"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := ""
			if tc.output != "stdout" {
				path = filepath.Join(dir, tc.name+".jsonl")
			}
			l, err := NewWithStream(tc.format, tc.output, path, false, tc.includeBlocked, &strings.Builder{})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(l.Close)
			if got := l.RecordsBlockedJSON(); got != tc.want {
				t.Fatalf("RecordsBlockedJSON = %v, want %v", got, tc.want)
			}
			if got := l.With("k", "v").RecordsBlockedJSON(); got != tc.want {
				t.Fatalf("clone RecordsBlockedJSON = %v, want %v", got, tc.want)
			}
		})
	}
	var nilLogger *Logger
	if nilLogger.RecordsBlockedJSON() {
		t.Fatal("nil logger reported a JSON audit file")
	}
}
