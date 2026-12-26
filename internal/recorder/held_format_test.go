// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package recorder

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/evidencename"
	"github.com/luckyPipewrench/pipelock/internal/verification"
)

const hiddenProfileShard = "evidence-hidden-0.jsonl"

// evidencePathFormatHeld reports whether this process holds a format check on
// the directory now at dir.
func evidencePathFormatHeld(dir string) bool {
	info, err := os.Stat(dir)
	return err == nil && evidenceDirFormatHeld(info)
}

// hideProfileContent puts receipt-profile content under a legacy shard name.
func hideProfileContent(t *testing.T, dir string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, hiddenProfileShard), []byte(evidencename.ReceiptProfilePrefix+"v3+json\"}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func heldRecorder(t *testing.T, dir string) *Recorder {
	t.Helper()
	if !supportsEvidenceCeremonyLock() {
		t.Skip("no evidence ceremony lock on this platform")
	}
	rec, err := New(Config{Enabled: true, Dir: dir}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rec.Close() })
	return rec
}

func readBatch(dir string, sessions ...string) error {
	return WithSessionHistories(dir, sessions, verification.Options{}, func(walk SessionHistoryWalk) error {
		for _, session := range sessions {
			if err := walk(session, func(Entry) error { return nil }); err != nil {
				return err
			}
		}
		return nil
	})
}

// The first writer in a process checks every file. Only a repeat under that
// continuously held lock may rely on the answer.
func TestHeldFormatCheckStartsComplete(t *testing.T) {
	dir := t.TempDir()
	hideProfileContent(t, dir)
	if rec, err := New(Config{Enabled: true, Dir: dir}, nil, nil); !errors.Is(err, ErrLegacyEvidenceFormat) {
		_ = rec.Close()
		t.Fatalf("first writer = %v, want refusal", err)
	}
	if evidencePathFormatHeld(dir) {
		t.Fatal("a refused directory counts as checked")
	}
	if err := WithEvidenceWriterCeremonyLock(dir, func() error { return nil }); !errors.Is(err, ErrLegacyEvidenceFormat) {
		t.Fatalf("writer after a refusal = %v, want refusal", err)
	}
}

func TestHeldFormatCheckEndsWithTheLock(t *testing.T) {
	dir := t.TempDir()
	first := heldRecorder(t, dir)
	second := heldRecorder(t, dir)
	hideProfileContent(t, dir)
	// While a checked lock is held, a repeat does not reopen settled files.
	if err := errors.Join(WithEvidenceWriterCeremonyLock(dir, func() error { return nil }), first.Close()); err != nil {
		t.Fatal(err)
	}
	if !evidencePathFormatHeld(dir) {
		t.Fatal("closing one of two writers dropped the check")
	}
	if err := second.Close(); err != nil {
		t.Fatal(err)
	}
	if evidencePathFormatHeld(dir) {
		t.Fatal("the check outlived the last lock")
	}
	if rec, err := New(Config{Enabled: true, Dir: dir}, nil, nil); !errors.Is(err, ErrLegacyEvidenceFormat) {
		_ = rec.Close()
		t.Fatalf("next start = %v, want refusal", err)
	}
}

// A second writer relies on the held check for shard content only. A profile
// name, or profile content in a ceremony log, still refuses it.
func TestHeldFormatCheckStillRefusesNextWriter(t *testing.T) {
	for name, content := range map[string]string{
		"11111111111111111111111111111111-0000000000000000.receipt-v3.jsonl": "",
		"activation-receipts.jsonl": evidencename.ReceiptProfilePrefix + "v3+json\"}\n",
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			heldRecorder(t, dir)
			if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := WithEvidenceWriterCeremonyLock(dir, func() error { return nil }); !errors.Is(err, ErrLegacyEvidenceFormat) {
				t.Errorf("next write = %v, want refusal", err)
			}
			if rec, err := New(Config{Enabled: true, Dir: dir}, nil, nil); !errors.Is(err, ErrLegacyEvidenceFormat) {
				_ = rec.Close()
				t.Errorf("next recorder = %v, want refusal", err)
			}
		})
	}
}

// A replaced directory is a different one, whatever its path.
func TestHeldFormatCheckFollowsTheDirectory(t *testing.T) {
	parent := t.TempDir()
	dir := filepath.Join(parent, "evidence")
	heldRecorder(t, dir)
	if err := errors.Join(os.Rename(dir, filepath.Join(parent, "moved")), os.Mkdir(dir, 0o750)); err != nil {
		t.Fatal(err)
	}
	hideProfileContent(t, dir)
	if err := WithEvidenceWriterCeremonyLock(dir, func() error { return nil }); !errors.Is(err, ErrLegacyEvidenceFormat) {
		t.Fatalf("writer in a replaced directory = %v, want refusal", err)
	}
	if evidencePathFormatHeld(filepath.Join(parent, "missing")) {
		t.Fatal("a missing directory counts as checked")
	}
}

// What a held lock does not vouch for: profile names, and the content of the
// sessions a start is about to rely on.
func TestHeldFormatCheckStillRefuses(t *testing.T) {
	profile := "11111111111111111111111111111111-0000000000000000.receipt-v3.jsonl"
	for name, tc := range map[string]struct {
		prepare func(t *testing.T, dir string)
		refused error
	}{
		"other session's content is settled": {prepare: hideProfileContent},
		"profile name": {prepare: func(t *testing.T, dir string) {
			if err := os.WriteFile(filepath.Join(dir, profile), nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}, refused: ErrLegacyEvidenceFormat},
		"content of a session being read": {prepare: func(t *testing.T, dir string) {
			hideProfileContent(t, dir)
			if err := os.Rename(filepath.Join(dir, hiddenProfileShard), filepath.Join(dir, "evidence-stopped-7.jsonl")); err != nil {
				t.Fatal(err)
			}
		}, refused: ErrLegacyEvidenceFormat},
		"symlink beside the logs": {prepare: func(t *testing.T, dir string) {
			if err := os.Symlink(os.DevNull, filepath.Join(dir, "link")); err != nil {
				t.Skip(err)
			}
		}, refused: ErrEvidenceRefused},
		"symlink among the native runs": {prepare: func(t *testing.T, dir string) {
			if err := errors.Join(os.Mkdir(filepath.Join(dir, "ael"), 0o750),
				os.Symlink(os.DevNull, filepath.Join(dir, "ael", "link"))); err != nil {
				t.Skip(err)
			}
		}, refused: ErrEvidenceRefused},
		"ceremony log content": {prepare: func(t *testing.T, dir string) {
			if err := os.WriteFile(filepath.Join(dir, "activation-receipts.jsonl"), []byte(evidencename.ReceiptProfilePrefix+"v3+json\"}\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}, refused: ErrLegacyEvidenceFormat},
		"receipt group content": {prepare: func(t *testing.T, dir string) {
			if err := os.WriteFile(filepath.Join(dir, "receipt-group-stopped.json"), []byte(evidencename.ReceiptProfilePrefix+"v3+json\"}\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}, refused: ErrLegacyEvidenceFormat},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			writeHistoryShard(t, dir, "stopped", 0, 2)
			heldRecorder(t, dir)
			tc.prepare(t, dir)
			err := readBatch(dir, "stopped")
			if !errors.Is(err, tc.refused) || (tc.refused == nil && err != nil) {
				t.Fatalf("batch read = %v, want %v", err, tc.refused)
			}
			_, healthErr := EvidenceDirectoryHealthForDir(dir, 0)
			if (name == "profile name" || name == "ceremony log content" || name == "receipt group content") && !errors.Is(healthErr, ErrLegacyEvidenceFormat) {
				t.Fatalf("health = %v, want refusal", healthErr)
			}
		})
	}
}

// Without a held check, nothing is settled: every reader stays complete.
func TestUnheldReadersStayComplete(t *testing.T) {
	dir := t.TempDir()
	writeHistoryShard(t, dir, "stopped", 0, 2)
	hideProfileContent(t, dir)
	if err := readBatch(dir, "stopped"); !errors.Is(err, ErrLegacyEvidenceFormat) {
		t.Fatalf("batch read = %v, want refusal", err)
	}
	if _, err := EvidenceDirectoryHealthForDir(dir, 0); !errors.Is(err, ErrLegacyEvidenceFormat) {
		t.Fatalf("health = %v, want refusal", err)
	}
}

// A held check covers files directly in the evidence folder. A second evidence
// folder below it is still found, however deep, as offline readers find it.
func TestNestedEvidenceUnderHeldLock(t *testing.T) {
	for _, where := range []string{"nested", "ael", filepath.Join("ael", "a-run"), filepath.Join("ael", "a-run", "recorders")} {
		t.Run(where, func(t *testing.T) {
			dir := t.TempDir()
			writeHistoryShard(t, dir, "stopped", 0, 2)
			heldRecorder(t, dir)
			if err := readBatch(dir, "stopped"); err != nil {
				t.Fatal(err)
			}
			nested := filepath.Join(dir, where)
			if err := os.MkdirAll(nested, 0o750); err != nil {
				t.Fatal(err)
			}
			writeHistoryShard(t, nested, "other", 0, 1)
			if err := readBatch(dir, "stopped"); err == nil || !strings.Contains(err.Error(), "multiple evidence locations") {
				t.Fatalf("start = %v, want a refusal of the second folder", err)
			}
			hideProfileContent(t, nested)
			if err := readBatch(dir, "stopped"); !errors.Is(err, ErrLegacyEvidenceFormat) {
				t.Fatalf("start = %v, want a refusal of nested profile content", err)
			}
		})
	}
}

// The held check covers files directly in the locked directory. Profile
// content that shows up in a folder below it, while a batch is open, is
// still refused. The lock is not held on that folder.
func TestNestedProfileArrivingDuringHeldBatch(t *testing.T) {
	dir := t.TempDir()
	nested := filepath.Join(dir, "ael", "a-run", "recorders")
	if err := os.MkdirAll(nested, 0o750); err != nil {
		t.Fatal(err)
	}
	writeHistoryShard(t, nested, "stopped", 0, 2)
	heldRecorder(t, dir)
	err := WithSessionHistories(dir, []string{"stopped"}, verification.Options{}, func(walk SessionHistoryWalk) error {
		hideProfileContent(t, nested)
		return walk("stopped", func(Entry) error { return nil })
	})
	if !errors.Is(err, ErrLegacyEvidenceFormat) {
		t.Fatalf("batch = %v, want refusal of profile content added below the locked directory", err)
	}
}

// A ceremony log below the locked directory is not a recorder shard, so a
// held check of the parent does not vouch for it.
func TestNestedCeremonyContentUnderHeldLock(t *testing.T) {
	dir := t.TempDir()
	writeHistoryShard(t, dir, "stopped", 0, 2)
	heldRecorder(t, dir)
	nested := filepath.Join(dir, "ael", "a-run", "recorders")
	if err := os.MkdirAll(nested, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(nested, "activation-receipts.jsonl"), []byte(evidencename.ReceiptProfilePrefix+"v3+json\"}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := readBatch(dir, "stopped"); !errors.Is(err, ErrLegacyEvidenceFormat) {
		t.Fatalf("batch = %v, want refusal of a nested ceremony log", err)
	}
}

// The held check belongs to the directory that was opened. A listing of any
// other directory probes every shard, however that directory came to be read.
func TestHeldCheckIsDecidedOnTheListedDirectory(t *testing.T) {
	parent := t.TempDir()
	dir := filepath.Join(parent, "evidence")
	heldRecorder(t, dir)
	moved := filepath.Join(parent, "moved")
	if err := errors.Join(os.Rename(dir, moved), os.Mkdir(dir, 0o750)); err != nil {
		t.Fatal(err)
	}
	hideProfileContent(t, dir)
	hideProfileContent(t, moved)
	list := func(dir string, reuse bool) error {
		_, err := eachHistoryShard(EvidenceLocation{Root: dir, Dir: dir}, reuse, func(os.DirEntry, string, uint64) error { return nil })
		return err
	}
	if err := list(dir, true); !errors.Is(err, ErrLegacyEvidenceFormat) {
		t.Fatalf("directory that took the checked path = %v, want refusal", err)
	}
	if err := list(moved, true); err != nil {
		t.Fatalf("checked directory under a new path = %v", err)
	}
	if err := list(moved, false); !errors.Is(err, ErrLegacyEvidenceFormat) {
		t.Fatalf("listing that does not reuse the check = %v, want refusal", err)
	}
}

// Admission reads the locked directory and hands the caller a path. If another
// directory takes that path meanwhile, neither one may be used or credited.
func TestLockRefusesADirectorySwappedWhileLocking(t *testing.T) {
	for name, tc := range map[string]struct {
		inLocked, inPath bool
		profile          bool
	}{
		"both clean":              {},
		"profile content locked":  {inLocked: true, profile: true},
		"profile content at path": {inPath: true},
	} {
		t.Run(name, func(t *testing.T) {
			parent := t.TempDir()
			path, parked := filepath.Join(parent, "evidence"), filepath.Join(parent, "parked")
			if err := os.Mkdir(path, 0o750); err != nil {
				t.Fatal(err)
			}
			if tc.inLocked {
				hideProfileContent(t, path)
			}
			lock, info, err := openEvidenceCeremonyLock(path)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = releaseEvidenceWriterLock(lock) })
			if err := errors.Join(os.Rename(path, parked), os.Mkdir(path, 0o750)); err != nil {
				t.Fatal(err)
			}
			if tc.inPath {
				hideProfileContent(t, path)
			}
			err = admitLockedEvidenceDir(lock, info, path)
			if err == nil || errors.Is(err, ErrLegacyEvidenceFormat) != tc.profile {
				t.Fatalf("admission = %v, want refusal (format %v)", err, tc.profile)
			}
			if evidencePathFormatHeld(path) || evidencePathFormatHeld(parked) {
				t.Fatal("a refused admission was credited")
			}
		})
	}
	t.Run("path removed", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "evidence")
		if err := os.Mkdir(path, 0o750); err != nil {
			t.Fatal(err)
		}
		lock, info, err := openEvidenceCeremonyLock(path)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = releaseEvidenceWriterLock(lock) })
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		if err := admitLockedEvidenceDir(lock, info, path); err == nil {
			t.Fatal("admitted a removed directory")
		}
	})
}
