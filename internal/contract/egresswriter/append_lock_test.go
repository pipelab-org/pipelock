// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

//go:build unix && !aix

package egresswriter

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/egressevidence"
	"github.com/luckyPipewrench/pipelock/internal/recorder"
)

// Another writer that holds the shared append lock through a disk stall must
// delay a record, not end signed evidence.
func TestWriterOutlastsBusyAppendLock(t *testing.T) {
	dir := t.TempDir()
	cfg, decision := fixture(t, dir)
	rec, err := recorder.New(recorder.Config{Enabled: true, Dir: dir, AppendLockWait: cfg.Timeout}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rec.Close() })
	cfg.Recorder = rec
	run, err := NewRun(cfg, egressevidence.HealthScope{Generation: 1, SessionID: "sample", AgentID: "sample", DestinationID: "sample"}, true)
	if err != nil {
		t.Fatal(err)
	}
	lock, err := os.OpenFile(filepath.Clean(filepath.Join(dir, recorder.AppendLockFileName)), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	// Stop does not wait for a callback that already started, and that callback
	// uses the file descriptor. Wait for it before Close.
	done := make(chan struct{})
	timer := time.AfterFunc(1500*time.Millisecond, func() {
		_ = syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)
		close(done)
	})
	t.Cleanup(func() {
		if !timer.Stop() {
			<-done
		}
		_ = lock.Close()
	})
	started := time.Now()
	ticket, err := run.Before(t.Context(), decision)
	waited := time.Since(started)
	if err != nil || ticket == nil {
		t.Fatalf("a busy append lock ended signed evidence: %v, writer health %v", err, run.WriterHealthError())
	}
	// Less than the old one-second limit would pass without the longer wait.
	if waited < 1250*time.Millisecond {
		t.Fatalf("the record waited only %s, so this run proves nothing", waited)
	}
	if err := run.WriterHealthError(); err != nil {
		t.Fatalf("writer health after the wait: %v", err)
	}
}
