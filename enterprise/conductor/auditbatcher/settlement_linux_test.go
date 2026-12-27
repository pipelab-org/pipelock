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

	"golang.org/x/sys/unix"
)

func TestQueueUnreadableRecordDuringRestartAndInspection(t *testing.T) {
	for _, dead := range []bool{false, true} {
		t.Run(map[bool]string{false: "pending", true: "dead"}[dead], func(t *testing.T) {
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
			if err := q.Close(); err != nil {
				t.Fatal(err)
			}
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
			reopened, err := Open(cfg)
			if reopened != nil {
				if err := reopened.Close(); err != nil {
					t.Fatal(err)
				}
			}
			if (dead && err != nil) || (!dead && !errors.Is(err, unix.EAGAIN)) {
				t.Fatalf("restart with unavailable record: %v", err)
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
