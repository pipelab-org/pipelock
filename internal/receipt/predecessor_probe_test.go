// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package receipt

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/evidencename"
	"github.com/luckyPipewrench/pipelock/internal/recorder"
	"github.com/luckyPipewrench/pipelock/internal/verification"
)

// A run whose writer can't be probed is neither verified nor linked, and the
// start says so. It doesn't stop the start: one lost lock file, as after a
// restored backup, would otherwise block every later run.
func TestPredecessorProbeFailureIsVisible(t *testing.T) {
	for _, tc := range []struct {
		name     string
		replace  func(lock string) error
		linkNote bool // an unexpected error is also named where the link is skipped
	}{
		{"missing lock file", func(string) error { return nil }, false},
		{"unusable lock file", func(lock string) error {
			if runtime.GOOS == "windows" {
				return os.Mkdir(lock, 0o750) // can't be opened as a file
			}
			return os.Symlink(lock, lock) // refused by O_NOFOLLOW
		}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, key := generateTestKey(t)
			dir := t.TempDir()
			run := startRun(t, dir, key)
			run.openAndEmit(t, 1)
			if err := errors.Join(run.e.AbortNativeAEL(), run.rec.Close()); err != nil {
				t.Fatal(err)
			}
			candidates, err := priorChainCandidates(dir, recorder.DefaultSessionBase, "")
			if err != nil || len(candidates) != 1 {
				t.Fatalf("candidates = %v, %v", candidates, err)
			}
			if found, unprobed, err := stoppedCandidates(dir, candidates, verification.Options{}, pauseBetweenProbes); err != nil || len(found) != 1 || len(unprobed) != 0 {
				t.Fatalf("control: a stopped run must be found: %v, %v, %v", found, unprobed, err)
			}

			lock := filepath.Join(dir, recorder.RunWriterLockPrefix+run.session+recorder.RunWriterLockSuffix)
			if err := errors.Join(os.Remove(lock), tc.replace(lock)); err != nil {
				t.Fatal(err)
			}
			if found, unprobed, err := stoppedCandidates(dir, candidates, verification.Options{}, pauseBetweenProbes); err != nil || len(found) != 0 || len(unprobed) != 1 {
				t.Fatalf("an unprobed run must be reported, not judged: %v, %v, %v", found, unprobed, err)
			}
			var notice bytes.Buffer
			if err := VerifyPredecessorAEL(dir, recorder.DefaultSessionBase, verification.Options{}, &notice); err != nil {
				t.Fatalf("one unprobed run stopped the start: %v", err)
			}
			if got := notice.String(); strings.Count(got, "\n") != 1 || !strings.Contains(got, "WARNING could not tell whether 1 earlier") || !strings.Contains(got, run.session) {
				t.Fatalf("notice = %q", got)
			}
			notice.Reset()
			link, err := publishPredecessorLink(linkRequest{dir: dir, base: recorder.DefaultSessionBase, self: "next", privKey: key, now: time.Now(), notice: &notice})
			if err != nil || link != nil {
				t.Fatalf("linked to an unprobed run: %v, %v", link, err)
			}
			if got := strings.Contains(notice.String(), "not linked"); got != tc.linkNote {
				t.Fatalf("link notice = %q, want one: %t", notice.String(), tc.linkNote)
			}
		})
	}
}

func TestVerifyPredecessorAELRejectsAmbiguousShard(t *testing.T) {
	_, key := generateTestKey(t)
	dir := t.TempDir()
	run := startRun(t, dir, key)
	run.openAndEmit(t, 1)
	if err := errors.Join(run.e.EmitSessionClose("complete"), run.rec.Close()); err != nil {
		t.Fatal(err)
	}
	var notice bytes.Buffer
	if err := VerifyPredecessorAEL(dir, recorder.DefaultSessionBase, verification.Options{}, &notice); err != nil {
		t.Fatalf("control: intact stopped run: %v", err)
	}
	shard := filepath.Join(dir, "evidence-"+run.session+"-0.jsonl")
	duplicate := filepath.Join(dir, "evidence-"+run.session+"-00.jsonl")
	data, err := os.ReadFile(filepath.Clean(shard))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(duplicate, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := VerifyPredecessorAEL(dir, recorder.DefaultSessionBase, verification.Options{}, &notice); !errors.Is(err, evidencename.ErrAmbiguousSeqStart) {
		t.Fatalf("ambiguous stopped run silently skipped: %v, notice %q", err, notice.String())
	}
	if _, err := publishPredecessorLink(linkRequest{dir: dir, base: recorder.DefaultSessionBase, self: "next", privKey: key, now: time.Now(), notice: &notice}); !errors.Is(err, evidencename.ErrAmbiguousSeqStart) {
		t.Fatalf("linker silently skipped ambiguous predecessor: %v, notice %q", err, notice.String())
	}
}

func TestVerifyPredecessorAELRejectsMissingListedShard(t *testing.T) {
	_, key := generateTestKey(t)
	dir := t.TempDir()
	run := startRun(t, dir, key)
	run.openAndEmit(t, 1)
	if err := errors.Join(run.e.EmitSessionClose("complete"), run.rec.Close()); err != nil {
		t.Fatal(err)
	}
	shard := filepath.Join(dir, "evidence-"+run.session+"-0.jsonl")
	if err := os.Remove(shard); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(dir, "missing"), shard); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	var notice bytes.Buffer
	if err := VerifyPredecessorAEL(dir, recorder.DefaultSessionBase, verification.Options{}, &notice); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing listed shard silently skipped: %v, notice %q", err, notice.String())
	}
}

// Another running process may expire an old shard between the listing and the
// look at the file. That is not damage and must not stop this start.
func TestListedChainCandidatesSkipsExpiredShard(t *testing.T) {
	_, key := generateTestKey(t)
	dir := t.TempDir()
	for range 2 {
		run := startRun(t, dir, key)
		run.openAndEmit(t, 1)
		if err := errors.Join(run.e.EmitSessionClose("complete"), run.rec.Close()); err != nil {
			t.Fatal(err)
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	all, err := listedChainCandidates(dir, recorder.DefaultSessionBase, "", entries)
	if err != nil || len(all) == 0 {
		t.Fatalf("control: %v, %v", all, err)
	}
	if err := os.Remove(all[0].latest); err != nil {
		t.Fatal(err)
	}
	rest, err := listedChainCandidates(dir, recorder.DefaultSessionBase, "", entries)
	if err != nil || len(rest) != len(all)-1 {
		t.Fatalf("an expired shard stopped the listing: %d of %d left, %v", len(rest), len(all), err)
	}
}
