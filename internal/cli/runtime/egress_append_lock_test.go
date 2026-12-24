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
		released := time.AfterFunc(1500*time.Millisecond, func() { _ = syscall.Flock(int(lock.Fd()), syscall.LOCK_UN) })
		err = m.active.rec.InspectSession("", func() error { return nil })
		released.Stop()
		_ = lock.Close()
		if err != nil {
			t.Fatalf("required %v: a 1.5 s stall lost a record: %v", required, err)
		}
	}
	if egressLockWait(true) >= egressWriteTimeout {
		t.Fatal("the lock wait leaves no time to write the record")
	}
}
