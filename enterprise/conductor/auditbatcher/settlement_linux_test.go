//go:build enterprise && linux

// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Elastic-2.0
// Licensed under the Elastic License 2.0. See enterprise/LICENSE.

package auditbatcher

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestQueueUnreadableRecordDuringRestartAndInspection(t *testing.T) {
	for _, stage := range []string{"pending", "inflight", "dead"} {
		t.Run(stage, func(t *testing.T) {
			dead := stage == "dead"
			q := openTestQueue(t, Config{})
			id := enqueueForRecovery(t, q, "unavailable")
			dir := q.pendingDir
			if dead {
				if _, err := q.Claim(); err != nil {
					t.Fatal(err)
				}
				if err := q.Drop(id, deliveryReasonClientError); err != nil {
					t.Fatal(err)
				}
				dir = q.deadDir
			}
			cfg := Config{Dir: q.dir, Keyring: q.keyring}

			keyDir := t.TempDir()
			keys := filepath.Join(keyDir, "keys.json")
			if err := cfg.Keyring.Save(keys); err != nil {
				t.Fatal(err)
			}

			// A write lease allows stat but makes the nonblocking record
			// read fail with EAGAIN. Only this disposable file is affected.
			path := filepath.Join(dir, id)
			f, err := os.OpenFile(filepath.Clean(path), os.O_RDWR, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = f.Close() }()
			if _, err := unix.FcntlInt(f.Fd(), unix.F_SETLEASE, unix.F_WRLCK); err != nil {
				if errors.Is(err, unix.EINVAL) || errors.Is(err, unix.EOPNOTSUPP) ||
					errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EPERM) {
					t.Skipf("write leases unavailable: %v", err)
				}
				t.Fatal(err)
			}
			if _, err := q.readRecord(path); !errors.Is(err, unix.EAGAIN) {
				t.Fatalf("expected unavailable storage, got %v", err)
			}
			if stage == "inflight" {
				if lease, err := q.Claim(); lease != nil || !errors.Is(err, unix.EAGAIN) || !errors.Is(err, errRecordReadUnavailable) {
					t.Fatalf("claim with blocked read: lease=%t err=%v", lease != nil, err)
				}
				assertStats(t, q, Stats{Inflight: 1})
				assertQueueResolved(t, q)
				path = filepath.Join(q.inflightDir, id)
			}
			if err := q.Close(); err != nil {
				t.Fatal(err)
			}
			reopened, err := Open(cfg)
			if reopened != nil {
				if err := reopened.Close(); err != nil {
					t.Fatal(err)
				}
			}
			if (dead && err != nil) || (!dead && !errors.Is(err, unix.EAGAIN)) {
				t.Fatalf("restart with unavailable record: %v", err)
			}
			if _, err := os.Stat(path); err != nil {
				t.Fatalf("record moved during restart: %v", err)
			}
			usage, err := InspectQueueKeys(cfg.Dir, 0, cfg.Keyring)
			if err != nil || usage[UnreadableRecordID] != 1 || len(usage) != 1 {
				t.Fatalf("unreadable count=%d, inspection error=%v", usage[UnreadableRecordID], err)
			}
			if _, _, err := RotateQueueKeyring(cfg.Dir, keys, filepath.Join(keyDir, "backup.json")); err == nil || !strings.Contains(err.Error(), "unreadable") {
				t.Fatalf("want rotation refused for unreadable record, got %v", err)
			}
			if err := RevokeQueueKeyringKey(cfg.Dir, keys, cfg.Keyring.ActiveKeyID()); err == nil || !strings.Contains(err.Error(), "unreadable") {
				t.Fatalf("want revocation refused for unreadable record, got %v", err)
			}
			if _, err := unix.FcntlInt(f.Fd(), unix.F_SETLEASE, unix.F_UNLCK); err != nil {
				t.Fatal(err)
			}
			restored, err := Open(cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = restored.Close() }()
			if !dead {
				lease, err := restored.Claim()
				if err != nil || lease == nil || lease.ID != id || lease.RetryCount != 0 {
					t.Fatalf("expected original batch after recovery: %v", err)
				}
				assertQueueResolved(t, restored)
				return
			}
			if _, err := restored.readRecord(path); err != nil {
				t.Fatalf("record unavailable after storage recovered: %v", err)
			}
		})
	}
}

func TestIsNoSpaceErrorUnix(t *testing.T) {
	if !isNoSpaceError(unix.ENOSPC) || !isNoSpaceError(unix.EDQUOT) {
		t.Fatal("expected ENOSPC and EDQUOT to classify as no-space errors")
	}
	if isNoSpaceError(unix.EIO) || isNoSpaceError(os.ErrPermission) {
		t.Fatal("unexpected non-space error classified as no-space")
	}
}

func assertQueueResolved(t *testing.T, q *Queue) {
	t.Helper()
	metrics := &recoveryMetrics{unresolved: true}
	q.recordQueue(metrics)
	if metrics.unresolved {
		t.Fatal("transient storage failure reported as a set-aside record")
	}
}

func TestQueueStoragePermissionRecovery(t *testing.T) {
	for _, stage := range []string{"ack-remove", "ack-sync", "retry-save", "refusal-save", "refusal-rename", "refusal-sync"} {
		t.Run(stage, func(t *testing.T) {
			q := openTestQueue(t, Config{})
			id := enqueueForRecovery(t, q, "storage")
			if _, err := q.Claim(); err != nil {
				t.Fatal(err)
			}
			change := leaseChange{id: id, reason: deliveryReasonClientError, drop: true}
			finish := func() error { return q.finishLease(&change) }
			dir := q.inflightDir
			switch stage {
			case "ack-remove", "ack-sync":
				finish = func() error { return q.Ack(id) }
			case "retry-save":
				change.drop = false
				change.reason = deliveryReasonServerError
			case "refusal-rename", "refusal-sync":
				dir = q.deadDir
			}
			if strings.HasSuffix(stage, "-sync") {
				interruptDirSync(t, dir)
			} else {
				chmodTestFixture(t, dir, 0o500)
				t.Cleanup(func() { _ = os.Chmod(dir, dirMode) })
				if unix.Access(dir, unix.W_OK) == nil {
					t.Skip("process can write to read-only directory")
				}
			}
			if err := finish(); !errors.Is(err, os.ErrPermission) {
				t.Fatalf("blocked operation: %v", err)
			}
			assertQueueResolved(t, q)
			// Keep the first attempt's time. Comparing with change.at after
			// recovery would accept a rewritten time.
			var first time.Time
			if change.at != nil {
				first = *change.at
			}
			chmodTestFixture(t, dir, dirMode)
			switch stage {
			case "ack-sync":
				assertStats(t, q, Stats{})
			case "refusal-sync":
				assertStats(t, q, Stats{Dead: 1})
			default:
				assertStats(t, q, Stats{Inflight: 1})
				before, err := q.readRecord(filepath.Join(q.inflightDir, id))
				if err != nil {
					t.Fatal(err)
				}
				if before.RetryCount != 0 || before.LastAttemptAt != nil || (before.DroppedAt != nil) != (stage == "refusal-rename") {
					t.Fatal("unexpected annotation before storage recovery")
				}
			}
			if err := finish(); err != nil {
				t.Fatal(err)
			}
			assertQueueResolved(t, q)
			switch {
			case strings.HasPrefix(stage, "ack-"):
				assertStats(t, q, Stats{})
			case change.drop:
				assertStats(t, q, Stats{Dead: 1})
				record, err := q.readRecord(filepath.Join(q.deadDir, id))
				if err != nil || record.DroppedAt == nil || !record.DroppedAt.Equal(first) || record.DroppedReason != change.reason {
					t.Fatalf("missing original refusal: %v", err)
				}
			default:
				assertStats(t, q, Stats{Pending: 1})
				lease, err := q.Claim()
				if err != nil || lease == nil || lease.ID != id || lease.RetryCount != 1 {
					t.Fatalf("expected exactly one retry: %v", err)
				}
			}
		})
	}
}

// Deny opening the directory for sync but allow the temporary file and
// rename. A retry must preserve the annotation already installed on disk.
func TestQueueRetryInstalledBeforeSync(t *testing.T) {
	q := openTestQueue(t, Config{})
	id := enqueueForRecovery(t, q, "retry-sync")
	if _, err := q.Claim(); err != nil {
		t.Fatal(err)
	}
	change := leaseChange{id: id, reason: deliveryReasonNetwork}
	interruptDirSync(t, q.inflightDir)
	if err := q.finishLease(&change); !errors.Is(err, errWriteInstalled) || !errors.Is(err, os.ErrPermission) {
		t.Fatalf("post-rename failure: %v", err)
	}
	first := *change.at
	chmodTestFixture(t, q.inflightDir, dirMode)
	assertStats(t, q, Stats{Inflight: 1})
	check := func(dir string) {
		t.Helper()
		r, err := q.readRecord(filepath.Join(dir, id))
		if err != nil || r.RetryCount != 1 || r.LastAttemptAt == nil || !r.LastAttemptAt.Equal(first) {
			t.Fatalf("expected original attempt: %v", err)
		}
	}
	check(q.inflightDir)
	if err := q.finishLease(&change); err != nil {
		t.Fatal(err)
	}
	assertStats(t, q, Stats{Pending: 1})
	check(q.pendingDir)
}
