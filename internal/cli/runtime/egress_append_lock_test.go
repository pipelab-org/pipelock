// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

//go:build unix && !aix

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
		err = holdAppendLock(t, lock, func() error {
			return m.active.rec.InspectSession("", func() error { return nil })
		})
		if err != nil {
			t.Fatalf("required %v: a 1.5 s stall lost a record: %v", required, err)
		}
	}
	if egressLockWait(true) != 12*time.Second || egressLockWait(false) != 5*time.Second {
		t.Fatalf("lock wait required %s optional %s", egressLockWait(true), egressLockWait(false))
	}
	if 2*egressLockWait(true) >= egressWriteTimeout {
		t.Fatal("a record and its checkpoint can't both wait within the write limit")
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
		err = holdAppendLock(t, lock, func() error {
			return m.active.rec.InspectSession("", func() error { return nil })
		})
		if err != nil {
			t.Fatalf("required %v: a 1.5 s stall lost a record: %v", required, err)
		}
	}
}

// holdAppendLock runs fn while another holder keeps the append lock for longer
// than the recorder's old one-second limit, and fails if fn waited less.
// The unlock callback and Close must not overlap on the file descriptor.
func holdAppendLock(t *testing.T, lock *os.File, fn func() error) error {
	t.Helper()
	done := make(chan struct{})
	timer := time.AfterFunc(1500*time.Millisecond, func() {
		_ = syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)
		close(done)
	})
	started := time.Now()
	err := fn()
	waited := time.Since(started)
	if !timer.Stop() {
		<-done
	}
	_ = lock.Close()
	if err == nil && waited < 1250*time.Millisecond {
		t.Fatalf("the record waited only %s, so this run proves nothing", waited)
	}
	return err
}

// A health check that lands while a record waits for the lock can't read the
// recorder. That must leave the run alone, and must not report the time as
// observed either. The same run without a stall reports clean.
func TestEgressHealthTickDuringAppendLockWaitKeepsRun(t *testing.T) {
	for name, stall := range map[string]bool{"stalled": true, "not stalled": false} {
		t.Run(name, func(t *testing.T) {
			m, _, _, _ := newTestEgressManager(t, func(c *config.Config) { c.FlightRecorder.RequireReceipts = true })
			run := m.active.run
			if stall {
				tickWhileRecordWaits(t, m)
				if run.Interrupted() {
					t.Fatal("a health check during the lock wait ended the run")
				}
			}
			m.ObserveInterval(time.Now())
			if run.Interrupted() || run.WriterHealthError() != nil {
				t.Fatalf("run after the wait: interrupted %v, writer %v", run.Interrupted(), run.WriterHealthError())
			}
			if err := m.Close(false); err != nil {
				t.Fatal(err)
			}
			want := "checked_no_findings"
			if stall {
				want = "unverified"
			}
			if got := readReportFile(t, m.recDir).Report.Status; got != want {
				t.Fatalf("report = %q, want %q", got, want)
			}
		})
	}
}

// tickWhileRecordWaits runs one health check while a record holds the recorder
// and waits for the append lock, then lets the record finish.
func tickWhileRecordWaits(t *testing.T, m *egressEvidenceManager) {
	t.Helper()
	probeTimeout := m.probeTimeout
	m.probeTimeout = 50 * time.Millisecond
	defer func() { m.probeTimeout = probeTimeout }()
	lock, err := os.OpenFile(filepath.Clean(filepath.Join(m.recDir, recorder.AppendLockFileName)), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lock.Close() }()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	waited := make(chan error, 1)
	rec := m.active.rec
	go func() { waited <- rec.InspectSession("", func() error { return nil }) }()
	deadline := time.Now().Add(testwait.Deadline(5 * time.Second))
	for stalled := false; !stalled; {
		if time.Now().After(deadline) {
			t.Fatal("no health probe was held up by the waiting record")
		}
		_, stalled = m.probeGenerationHealthyBounded(t.Context(), m.active)
	}
	m.ObserveInterval(time.Now())
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_UN); err != nil {
		t.Fatal(err)
	}
	if err := <-waited; err != nil {
		t.Fatalf("the waiting record was lost: %v", err)
	}
}

// A health check that does answer, and says unhealthy, still ends the run.
func TestEgressUnhealthyTickStillInterrupts(t *testing.T) {
	m, _, _, _ := newTestEgressManager(t, nil)
	run := m.active.run
	m.healthCheckFn = func() bool { return false }
	m.ObserveInterval(time.Now())
	if !run.Interrupted() {
		t.Fatal("an unhealthy recorder did not end the run")
	}
}
