// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package runtime

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/egressevidence"
	"github.com/luckyPipewrench/pipelock/internal/recorder"
)

// The egress evidence recorder has to wait out a stall longer than the
// recorder's own default, because one lost record ends the whole run.
func TestEgressEvidenceOutlastsBusyAppendLock(t *testing.T) {
	for _, required := range []bool{true, false} {
		m, _, _, _ := newTestEgressManager(t, func(c *config.Config) { c.FlightRecorder.RequireReceipts = required })
		lock, err := os.OpenFile(filepath.Clean(filepath.Join(m.recDir, recorder.AppendLockFileName)), os.O_CREATE|os.O_RDWR, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
			t.Fatal(err)
		}
		err = holdAppendLock(lock, 1500*time.Millisecond, func() error {
			return m.active.rec.InspectSession("", func() error { return nil })
		})
		if err != nil {
			t.Fatalf("required %v: a 1.5 s stall lost a record: %v", required, err)
		}
	}
	if egressLockWait(true) != 25*time.Second || egressLockWait(false) != 5*time.Second {
		t.Fatalf("lock wait required %s optional %s", egressLockWait(true), egressLockWait(false))
	}
	if egressLockWait(true) >= egressWriteTimeout {
		t.Fatal("the lock wait leaves no time to write the record")
	}
}

// MCP evidence is a second recorder on the same directory lock. One lost
// record ends that run too, so it waits the same way.
func TestMCPEgressEvidenceOutlastsBusyAppendLock(t *testing.T) {
	for _, required := range []bool{true, false} {
		m := testMCPEvidenceManager(t, egressevidence.TransportMCPStdio, t.TempDir(), func(c *config.Config) {
			c.FlightRecorder.RequireReceipts = required
		})
		lock, err := os.OpenFile(filepath.Clean(filepath.Join(m.recDir, recorder.AppendLockFileName)), os.O_CREATE|os.O_RDWR, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
			t.Fatal(err)
		}
		err = holdAppendLock(lock, 1500*time.Millisecond, func() error {
			return m.active.rec.InspectSession("", func() error { return nil })
		})
		if err != nil {
			t.Fatalf("required %v: a 1.5 s stall lost a record: %v", required, err)
		}
	}
}

// holdAppendLock runs fn while an exclusive flock is released after wait.
// The unlock callback and Close must not overlap on the file descriptor.
func holdAppendLock(lock *os.File, wait time.Duration, fn func() error) error {
	done := make(chan struct{})
	timer := time.AfterFunc(wait, func() {
		_ = syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)
		close(done)
	})
	err := fn()
	if !timer.Stop() {
		<-done
	}
	_ = lock.Close()
	return err
}
