// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package recorder

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/evidencename"
)

func TestResolveActiveEpochDirStaysFlatBelowBound(t *testing.T) {
	dir := t.TempDir()
	for i := range 3 {
		writeHistoryShard(t, dir, fmt.Sprintf("s%d", i), 0, 1)
	}
	got, err := ResolveActiveEpochDir(dir, 4)
	if err != nil {
		t.Fatalf("ResolveActiveEpochDir: %v", err)
	}
	want, err := ResolveEvidenceRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("got %q, want flat root %q", got, want)
	}
	if _, err := os.Stat(filepath.Join(dir, EpochsDirName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("epochs dir unexpectedly created below bound: %v", err)
	}
}

func TestResolveActiveEpochDirUpgradeAndRollover(t *testing.T) {
	dir := t.TempDir()
	// Pre-upgrade flat directory at the bound (4 shards).
	for i := range 4 {
		writeHistoryShard(t, dir, fmt.Sprintf("old%d", i), 0, 1)
	}
	ep1, err := ResolveActiveEpochDir(dir, 4)
	if err != nil {
		t.Fatalf("upgrade ResolveActiveEpochDir: %v", err)
	}
	wantRoot, err := ResolveEvidenceRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	wantEp1 := filepath.Join(wantRoot, EpochsDirName, "000001")
	if ep1 != wantEp1 {
		t.Fatalf("got %q, want %q", ep1, wantEp1)
	}
	// Pre-upgrade files must remain untouched in root.
	for i := range 4 {
		p := filepath.Join(dir, fmt.Sprintf("evidence-old%d-0.jsonl", i))
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("pre-upgrade file missing %s: %v", p, err)
		}
	}

	// Below bound inside epoch 1 stays in epoch 1.
	for i := range 3 {
		writeHistoryShard(t, ep1, fmt.Sprintf("e1s%d", i), 0, 1)
	}
	stillEp1, err := ResolveActiveEpochDir(dir, 4)
	if err != nil || stillEp1 != wantEp1 {
		t.Fatalf("stillEp1 = %q, %v; want %q", stillEp1, err, wantEp1)
	}

	// Reaching bound in epoch 1 rolls to epoch 2.
	writeHistoryShard(t, ep1, "e1s3", 0, 1)
	ep2, err := ResolveActiveEpochDir(dir, 4)
	if err != nil {
		t.Fatalf("rollover ResolveActiveEpochDir: %v", err)
	}
	wantEp2 := filepath.Join(wantRoot, EpochsDirName, "000002")
	if ep2 != wantEp2 {
		t.Fatalf("got %q, want %q", ep2, wantEp2)
	}
}

func TestResolveActiveEpochDirConcurrentRotation(t *testing.T) {
	dir := t.TempDir()
	for i := range 4 {
		writeHistoryShard(t, dir, fmt.Sprintf("s%d", i), 0, 1)
	}
	wantRoot, err := ResolveEvidenceRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	wantEp1 := filepath.Join(wantRoot, EpochsDirName, "000001")

	const workers = 20
	results := make([]string, workers)
	errs := make([]error, workers)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range workers {
		wg.Go(func() {
			<-start
			results[i], errs[i] = ResolveActiveEpochDir(dir, 4)
		})
	}
	close(start)
	wg.Wait()

	for i := range workers {
		if errs[i] != nil {
			t.Fatalf("worker %d error: %v", i, errs[i])
		}
		if results[i] != wantEp1 {
			t.Fatalf("worker %d got %q, want %q", i, results[i], wantEp1)
		}
	}
	hint, err := os.ReadFile(filepath.Clean(filepath.Join(wantRoot, EpochsDirName, epochCurrentFileName)))
	if err != nil || string(hint) != "000001\n" {
		t.Fatalf("hint after concurrent rotation = %q, %v", hint, err)
	}
}

func TestResolveActiveEpochDirCrashRecovery(t *testing.T) {
	t.Run("empty epochs dir recovers to 000001", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.Mkdir(filepath.Join(dir, EpochsDirName), 0o750); err != nil {
			t.Fatal(err)
		}
		got, err := ResolveActiveEpochDir(dir, 4)
		if err != nil {
			t.Fatalf("ResolveActiveEpochDir: %v", err)
		}
		if filepath.Base(got) != "000001" {
			t.Fatalf("got %q, want 000001", got)
		}
	})

	t.Run("empty latest epoch is reused", func(t *testing.T) {
		dir := t.TempDir()
		ep2 := filepath.Join(dir, EpochsDirName, "000002")
		if err := os.MkdirAll(ep2, 0o750); err != nil {
			t.Fatal(err)
		}
		got, err := ResolveActiveEpochDir(dir, 4)
		if err != nil {
			t.Fatalf("ResolveActiveEpochDir: %v", err)
		}
		if filepath.Base(got) != "000002" {
			t.Fatalf("got %q, want 000002", got)
		}
	})
}

func TestResolveActiveEpochDirFailClosed(t *testing.T) {
	t.Run("v3 profile filename refuses without creating epochs", func(t *testing.T) {
		dir := t.TempDir()
		for i := range 4 {
			writeHistoryShard(t, dir, fmt.Sprintf("s%d", i), 0, 1)
		}
		v3File := filepath.Join(dir, "11111111111111111111111111111111-0000000000000000.receipt-v3.jsonl")
		if err := os.WriteFile(v3File, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := ResolveActiveEpochDir(dir, 4); !errors.Is(err, ErrLegacyEvidenceFormat) {
			t.Fatalf("err = %v, want ErrLegacyEvidenceFormat", err)
		}
		if _, err := os.Stat(filepath.Join(dir, EpochsDirName)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("epochs dir must not be created on v3 refusal: %v", err)
		}
	})

	t.Run("v3 ceremony log content refuses", func(t *testing.T) {
		dir := t.TempDir()
		ceremony := filepath.Join(dir, "activation-receipts.jsonl")
		if err := os.WriteFile(ceremony, []byte(evidencename.ReceiptProfilePrefix+"v3+json\"}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := ResolveActiveEpochDir(dir, 4); !errors.Is(err, ErrLegacyEvidenceFormat) {
			t.Fatalf("err = %v, want ErrLegacyEvidenceFormat", err)
		}
	})

	t.Run("symlink at epochs refuses", func(t *testing.T) {
		dir := t.TempDir()
		target := t.TempDir()
		if err := os.Symlink(target, filepath.Join(dir, EpochsDirName)); err != nil {
			t.Skip(err)
		}
		if _, err := ResolveActiveEpochDir(dir, 4); !errors.Is(err, ErrEvidenceRefused) {
			t.Fatalf("err = %v, want ErrEvidenceRefused", err)
		}
	})

	t.Run("symlink inside epochs refuses", func(t *testing.T) {
		dir := t.TempDir()
		epochsDir := filepath.Join(dir, EpochsDirName)
		if err := os.Mkdir(epochsDir, 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(t.TempDir(), filepath.Join(epochsDir, "000001")); err != nil {
			t.Skip(err)
		}
		if _, err := ResolveActiveEpochDir(dir, 4); !errors.Is(err, ErrEvidenceRefused) {
			t.Fatalf("err = %v, want ErrEvidenceRefused", err)
		}
	})

	t.Run("regular file at epochs refuses", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, EpochsDirName), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := ResolveActiveEpochDir(dir, 4); !errors.Is(err, ErrEvidenceRefused) {
			t.Fatalf("err = %v, want ErrEvidenceRefused", err)
		}
	})

	t.Run("directory at epochs/current refuses before creating an epoch", func(t *testing.T) {
		dir := t.TempDir()
		epochsDir := filepath.Join(dir, EpochsDirName)
		if err := os.MkdirAll(filepath.Join(epochsDir, epochCurrentFileName), 0o750); err != nil {
			t.Fatal(err)
		}
		if _, err := ResolveActiveEpochDir(dir, 4); !errors.Is(err, ErrEvidenceRefused) {
			t.Fatalf("err = %v, want ErrEvidenceRefused", err)
		}
		if _, err := os.Lstat(filepath.Join(epochsDir, "000001")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("unexpected epoch after refusal: %v", err)
		}
	})

	t.Run("symlink at epochs/current refuses", func(t *testing.T) {
		dir := t.TempDir()
		epochsDir := filepath.Join(dir, EpochsDirName)
		if err := os.MkdirAll(filepath.Join(epochsDir, "000001"), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("/dev/null", filepath.Join(epochsDir, epochCurrentFileName)); err != nil {
			t.Skip(err)
		}
		if _, err := ResolveActiveEpochDir(dir, 4); !errors.Is(err, ErrEvidenceRefused) {
			t.Fatalf("err = %v, want ErrEvidenceRefused", err)
		}
	})
}

func TestResolveActiveEpochDirHintRecoveryAndAdvance(t *testing.T) {
	dir := t.TempDir()
	epochsDir := filepath.Join(dir, EpochsDirName)
	for _, name := range []string{"000001", "000002", "000003"} {
		if err := os.MkdirAll(filepath.Join(epochsDir, name), 0o750); err != nil {
			t.Fatal(err)
		}
	}
	// A stale hint must advance to the newest epoch and update the hint.
	if err := os.WriteFile(filepath.Join(epochsDir, epochCurrentFileName), []byte("000001\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := ResolveActiveEpochDir(dir, 4)
	if err != nil {
		t.Fatalf("stale hint ResolveActiveEpochDir: %v", err)
	}
	if filepath.Base(got) != "000003" {
		t.Fatalf("got %q, want 000003", got)
	}
	data, err := os.ReadFile(filepath.Clean(filepath.Join(epochsDir, epochCurrentFileName)))
	if err != nil || strings.TrimSpace(string(data)) != "000003" {
		t.Fatalf("updated hint = %q, %v; want 000003", string(data), err)
	}

	// Corrupt hint falls back to scan and repairs hint.
	if err := os.WriteFile(filepath.Join(epochsDir, epochCurrentFileName), []byte("not-a-number\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err = ResolveActiveEpochDir(dir, 4)
	if err != nil || filepath.Base(got) != "000003" {
		t.Fatalf("corrupt hint got %q, %v; want 000003", got, err)
	}
	data, err = os.ReadFile(filepath.Clean(filepath.Join(epochsDir, epochCurrentFileName)))
	if err != nil || string(data) != "000003\n" {
		t.Fatalf("repaired hint = %q, %v; want 000003 followed by newline", data, err)
	}
}

func TestResolveVerifyLocationsEpochManagedVsAmbiguous(t *testing.T) {
	dir := t.TempDir()
	writeHistoryShard(t, dir, "legacy", 0, 1)
	ep1 := filepath.Join(dir, EpochsDirName, "000001")
	ep2 := filepath.Join(dir, EpochsDirName, "000002")
	if err := os.MkdirAll(ep1, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(ep2, 0o750); err != nil {
		t.Fatal(err)
	}
	writeHistoryShard(t, ep1, "ep1", 0, 1)
	writeHistoryShard(t, ep2, "ep2", 0, 1)

	locs, err := ResolveVerifyLocations(dir, "")
	if err != nil {
		t.Fatalf("ResolveVerifyLocations(epoch-managed): %v", err)
	}
	if len(locs) != 3 || locs[0].ID != "" || locs[1].ID != "epochs/000001" || locs[2].ID != "epochs/000002" {
		t.Fatalf("got locations %+v, want ['', 'epochs/000001', 'epochs/000002']", locs)
	}

	// Explicit --location still narrows to one epoch.
	one, err := ResolveVerifyLocations(dir, "epochs/000001")
	if err != nil || len(one) != 1 || one[0].ID != "epochs/000001" {
		t.Fatalf("explicit location = %+v, %v", one, err)
	}

	// Adding an arbitrary non-epoch evidence directory restores ambiguity refusal.
	other := filepath.Join(dir, "other")
	if err := os.MkdirAll(other, 0o750); err != nil {
		t.Fatal(err)
	}
	writeHistoryShard(t, other, "other", 0, 1)
	if _, err := ResolveVerifyLocations(dir, ""); err == nil || !strings.Contains(err.Error(), "multiple evidence locations found") {
		t.Fatalf("ambiguous tree err = %v, want multiple evidence locations found", err)
	}
}

func TestExpireOldFilesAcrossEpochs(t *testing.T) {
	root := t.TempDir()
	ep1 := filepath.Join(root, EpochsDirName, "000001")
	ep2 := filepath.Join(root, EpochsDirName, "000002")
	for _, d := range []string{ep1, ep2} {
		if err := os.MkdirAll(d, 0o750); err != nil {
			t.Fatal(err)
		}
	}

	oldTime := time.Now().Add(-10 * 24 * time.Hour)
	for _, d := range []string{root, ep1, ep2} {
		// Signed JSONL must NEVER be deleted.
		jsonl := filepath.Join(d, "evidence-keep-0.jsonl")
		if err := os.WriteFile(jsonl, []byte("{}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(jsonl, oldTime, oldTime); err != nil {
			t.Fatal(err)
		}
		// Expired raw escrow sidecar MUST be deleted across root and every epoch.
		sidecar := filepath.Join(d, "evidence-old-0.raw.enc")
		if err := os.WriteFile(sidecar, []byte("enc"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(sidecar, oldTime, oldTime); err != nil {
			t.Fatal(err)
		}
	}

	rec, err := New(Config{Enabled: true, Dir: ep2, RetentionDays: 7, SignCheckpoints: false}, nil, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = rec.Close() }()

	// Synchronous startup expiry only touches the active epoch (O(1) in history).
	removed, err := rec.ExpireOldFiles()
	if err != nil {
		t.Fatalf("ExpireOldFiles: %v", err)
	}
	if removed != 1 {
		t.Fatalf("ExpireOldFiles removed = %d, want 1 (active ep2 only)", removed)
	}
	if _, err := os.Stat(filepath.Join(ep2, "evidence-old-0.raw.enc")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expired sidecar still exists in active ep2: %v", err)
	}
	// Historical epochs are expired separately (background retention / CLI).
	histRemoved, err := rec.ExpireHistoricalEpochs()
	if err != nil {
		t.Fatalf("ExpireHistoricalEpochs: %v", err)
	}
	if histRemoved != 2 {
		t.Fatalf("ExpireHistoricalEpochs removed = %d, want 2 (root + ep1)", histRemoved)
	}
	for _, d := range []string{root, ep1, ep2} {
		if _, err := os.Stat(filepath.Join(d, "evidence-keep-0.jsonl")); err != nil {
			t.Fatalf("JSONL unexpectedly removed in %s: %v", d, err)
		}
		if _, err := os.Stat(filepath.Join(d, "evidence-old-0.raw.enc")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expired sidecar still exists in %s: %v", d, err)
		}
	}
}

// Cancel at the first observation of progress, without racing a timer or
// depending on directory enumeration order.
type cancelAfterExpiry struct {
	context.Context
	cancel context.CancelFunc
	files  []string
}

func (c cancelAfterExpiry) Err() error {
	for _, path := range c.files {
		if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
			c.cancel()
			break
		}
	}
	return c.Context.Err()
}

func TestExpireHistoricalEpochsCancellationWithinRoot(t *testing.T) {
	if !supportsEvidenceCeremonyLock() {
		t.Skip("expiry requires evidence file locking")
	}
	root := t.TempDir()
	active := filepath.Join(root, EpochsDirName, "000001")
	rec, err := New(Config{Enabled: true, Dir: active, RetentionDays: 1}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rec.Close() }()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	sweep := cancelAfterExpiry{Context: ctx, cancel: cancel}
	old := time.Now().Add(-48 * time.Hour)
	for i := range 2 {
		path := filepath.Join(root, fmt.Sprintf("evidence-old-%d.raw.enc", i))
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(path, old, old); err != nil {
			t.Fatal(err)
		}
		sweep.files = append(sweep.files, path)
	}
	if n, err := rec.ExpireHistoricalEpochsIfDueContext(sweep, time.Hour); n != 1 || !errors.Is(err, context.Canceled) {
		t.Fatalf("interrupted sweep removed %d, err = %v, want one and cancellation", n, err)
	}
	if n, err := rec.ExpireHistoricalEpochsIfDue(time.Hour); n != 1 || err != nil {
		t.Fatalf("retry removed %d, err = %v, want remaining file", n, err)
	}
}

func TestExpireHistoricalEpochsIfDue(t *testing.T) {
	root := t.TempDir()
	epochsDir := filepath.Join(root, EpochsDirName)
	ep1 := filepath.Join(epochsDir, "000001")
	ep2 := filepath.Join(epochsDir, "000002")
	for _, d := range []string{ep1, ep2} {
		if err := os.MkdirAll(d, 0o750); err != nil {
			t.Fatal(err)
		}
	}

	oldTime := time.Now().Add(-10 * 24 * time.Hour)
	writeAgedSidecar := func(dir, name string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte("old-raw"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(p, oldTime, oldTime); err != nil {
			t.Fatal(err)
		}
		return p
	}
	writeAgedSidecar(root, "evidence-old-root-0.raw.enc")
	writeAgedSidecar(ep1, "evidence-old-ep1-0.raw.enc")

	rec, err := New(Config{Enabled: true, Dir: ep2, RetentionDays: 7, SignCheckpoints: false}, nil, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = rec.Close() }()

	if supportsEvidenceCeremonyLock() {
		// Simulate another process owning the sweep, then exiting before
		// it could publish a completion marker.
		lock, lockErr := AcquireEvidenceCeremonyLock(epochsDir)
		if lockErr != nil {
			t.Fatal(lockErr)
		}
		removed, sweepErr := rec.ExpireHistoricalEpochsIfDue(time.Hour)
		if err := lock.Close(); err != nil {
			t.Fatal(err)
		}
		if sweepErr != nil || removed != 0 {
			t.Fatalf("concurrent sweep removed %d, err = %v", removed, sweepErr)
		}
		if _, err := os.Lstat(filepath.Join(epochsDir, epochLastExpiryFileName)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("unfinished sweep published a marker: %v", err)
		}
	}
	removed, err := rec.ExpireHistoricalEpochsIfDue(time.Hour)
	if err != nil {
		t.Fatalf("first ExpireHistoricalEpochsIfDue: %v", err)
	}
	if removed != 2 {
		t.Fatalf("first removed = %d, want 2", removed)
	}

	// Second call within interval skips historical sweep in O(1).
	extra := writeAgedSidecar(root, "evidence-old-root-2.raw.enc")
	removed, err = rec.ExpireHistoricalEpochsIfDue(time.Hour)
	if err != nil {
		t.Fatalf("throttled ExpireHistoricalEpochsIfDue: %v", err)
	}
	if removed != 0 {
		t.Fatalf("throttled removed = %d, want 0", removed)
	}
	if _, err := os.Stat(extra); err != nil {
		t.Fatalf("expected extra sidecar to remain while throttled: %v", err)
	}

	// Aging the marker past interval triggers a fresh sweep.
	markerPath := filepath.Join(epochsDir, epochLastExpiryFileName)
	stale := time.Now().Add(-2 * time.Hour)
	if err := os.Chtimes(markerPath, stale, stale); err != nil {
		t.Fatal(err)
	}
	removed, err = rec.ExpireHistoricalEpochsIfDue(time.Hour)
	if err != nil {
		t.Fatalf("due ExpireHistoricalEpochsIfDue: %v", err)
	}
	if removed != 1 {
		t.Fatalf("due removed = %d, want 1", removed)
	}

	// Non-regular marker (directory or symlink) must fail closed.
	if err := os.Remove(markerPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(markerPath, 0o750); err != nil {
		t.Fatal(err)
	}
	if _, err := rec.ExpireHistoricalEpochsIfDue(time.Hour); !errors.Is(err, ErrEvidenceRefused) {
		t.Fatalf("directory marker err = %v, want ErrEvidenceRefused", err)
	}
	if _, err := rec.ExpireHistoricalEpochs(); !errors.Is(err, ErrEvidenceRefused) {
		t.Fatalf("forced expiry with directory marker err = %v, want ErrEvidenceRefused", err)
	}
	if err := os.Remove(markerPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/dev/null", markerPath); err != nil {
		t.Skip(err)
	}
	if _, err := rec.ExpireHistoricalEpochsIfDue(time.Hour); !errors.Is(err, ErrEvidenceRefused) {
		t.Fatalf("symlink marker err = %v, want ErrEvidenceRefused", err)
	}
}

func TestMarkEpochsV3SwitchedRefusesLegacyRestart(t *testing.T) {
	root := t.TempDir()
	epochsDir := filepath.Join(root, EpochsDirName)
	if err := os.MkdirAll(filepath.Join(epochsDir, "000001"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := writeEpochCurrentHint(epochsDir, 1); err != nil {
		t.Fatal(err)
	}
	if created, err := MarkEpochsV3Switched(root); err != nil || !created {
		t.Fatalf("MarkEpochsV3Switched = %t, %v; want true, nil", created, err)
	}
	if _, err := ResolveActiveEpochDir(root, 4); !errors.Is(err, ErrLegacyEvidenceFormat) {
		t.Fatalf("ResolveActiveEpochDir after v3 switch = %v, want ErrLegacyEvidenceFormat", err)
	}

	// Non-regular marker (directory or symlink) must fail closed with ErrEvidenceRefused.
	markerPath := filepath.Join(epochsDir, epochV3SwitchedFileName)
	if err := os.Remove(markerPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(markerPath, 0o750); err != nil {
		t.Fatal(err)
	}
	if _, err := ResolveActiveEpochDir(root, 4); !errors.Is(err, ErrEvidenceRefused) {
		t.Fatalf("directory v3 marker = %v, want ErrEvidenceRefused", err)
	}
	if _, err := MarkEpochsV3Switched(root); !errors.Is(err, ErrEvidenceRefused) {
		t.Fatalf("MarkEpochsV3Switched on directory marker = %v, want ErrEvidenceRefused", err)
	}
}

func TestPreviousEpochDir(t *testing.T) {
	root := t.TempDir()
	ep1 := filepath.Join(root, EpochsDirName, "000001")
	ep2 := filepath.Join(root, EpochsDirName, "000002")

	for _, tc := range []struct {
		name   string
		dir    string
		want   string
		wantOK bool
	}{
		{"first epoch maps to root", ep1, root, true},
		{"second epoch maps to first epoch", ep2, ep1, true},
		{"flat root has no previous epoch", root, "", false},
		{"non-numeric subdir is not an epoch", filepath.Join(root, EpochsDirName, "latest"), "", false},
		{"non-epochs parent is not an epoch", filepath.Join(root, "other", "000001"), "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := PreviousEpochDir(tc.dir)
			if ok != tc.wantOK || got != tc.want {
				t.Fatalf("PreviousEpochDir(%q) = (%q, %t), want (%q, %t)", tc.dir, got, ok, tc.want, tc.wantOK)
			}
		})
	}
}

func TestHistoricalExpiryMarkerWriteError(t *testing.T) {
	root := t.TempDir()
	epochs := filepath.Join(root, EpochsDirName)
	active := filepath.Join(epochs, "000001")
	if err := os.MkdirAll(active, 0o750); err != nil {
		t.Fatal(err)
	}
	rec, err := New(Config{Enabled: true, Dir: active, RetentionDays: 1}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rec.Close() }()
	if err := os.Chmod(epochs, dirPermissions&^0o200); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chmod(epochs, dirPermissions) }()
	if probe, err := os.CreateTemp(epochs, "probe"); err == nil {
		_ = probe.Close()
		t.Skip("directory permissions do not prevent writes")
	}
	if _, err := rec.ExpireHistoricalEpochsIfDue(time.Hour); !errors.Is(err, os.ErrPermission) {
		t.Fatalf("marker write error = %v, want permission error", err)
	}
	if err := os.Chmod(epochs, dirPermissions); err != nil {
		t.Fatal(err)
	}
	if _, err := rec.ExpireHistoricalEpochsIfDue(time.Hour); err != nil {
		t.Fatalf("retry: %v", err)
	}
	if _, err := os.Stat(filepath.Join(epochs, epochLastExpiryFileName)); err != nil {
		t.Fatalf("missing marker after retry: %v", err)
	}
}
