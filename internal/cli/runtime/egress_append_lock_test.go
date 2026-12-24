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
	"github.com/luckyPipewrench/pipelock/internal/testwait"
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

// A health check that lands while a record waits for the lock can't read the
// recorder. That must leave the run alone, and must not report the time as
// observed either.
func TestEgressHealthTickDuringAppendLockWaitKeepsRun(t *testing.T) {
	m, _, _, _ := newTestEgressManager(t, func(c *config.Config) { c.FlightRecorder.RequireReceipts = true })
	m.probeTimeout = 50 * time.Millisecond
	run := m.active.run
	lock, err := os.OpenFile(filepath.Clean(filepath.Join(m.recDir, recorder.AppendLockFileName)), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	waited := make(chan error, 1)
	rec := m.active.rec
	go func() { waited <- rec.InspectSession("", func() error { return nil }) }()
	// Tick until one probe has been held up by the waiting record.
	deadline := time.Now().Add(testwait.Deadline(5 * time.Second))
	for stalled := false; !stalled; {
		if time.Now().After(deadline) {
			t.Fatal("no health probe was held up by the waiting record")
		}
		_, stalled = m.probeGenerationHealthyBounded(t.Context(), m.active)
	}
	m.ObserveInterval(time.Now().Add(time.Second))
	if run.Interrupted() {
		t.Fatal("a health check during the lock wait ended the run")
	}
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_UN); err != nil {
		t.Fatal(err)
	}
	if err := <-waited; err != nil {
		t.Fatalf("the waiting record was lost: %v", err)
	}
	_ = lock.Close()
	m.probeTimeout = egressCloseTimeout
	m.ObserveInterval(time.Now().Add(2 * time.Second))
	if run.Interrupted() || run.WriterHealthError() != nil {
		t.Fatalf("run after the stall: interrupted %v, writer %v", run.Interrupted(), run.WriterHealthError())
	}
	run.Seal()
	if got := run.Report().Status; got != "unverified" {
		t.Fatalf("report after an unobserved interval = %q, want unverified", got)
	}
}

// A health check that does answer, and says unhealthy, still ends the run.
func TestEgressUnhealthyTickStillInterrupts(t *testing.T) {
	m, _, _, _ := newTestEgressManager(t, nil)
	run := m.active.run
	m.healthCheckFn = func() bool { return false }
	m.ObserveInterval(time.Now().Add(time.Second))
	if !run.Interrupted() {
		t.Fatal("an unhealthy recorder did not end the run")
	}
}
