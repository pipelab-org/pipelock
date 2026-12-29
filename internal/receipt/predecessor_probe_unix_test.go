// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

//go:build unix && !aix

package receipt

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/verification"
)

// lockFile takes a flock the way another process would: on its own descriptor.
func lockFile(t *testing.T, path string, how int) (unlock func()) {
	t.Helper()
	f, err := os.Open(filepath.Clean(path))
	if err != nil {
		t.Fatal(err)
	}
	if err := syscall.Flock(int(f.Fd()), how|syscall.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	return func() { _ = f.Close() }
}

// Another start's probe holds an exclusive lock for a moment. The run it is
// looking at is stopped and must still be verified. A live writer's shared
// lock never goes away, and that run must still be left alone.
func TestStoppedCandidatesOutlastsAnotherProbe(t *testing.T) {
	for releasedIn := 1; releasedIn <= writerProbeRounds; releasedIn++ {
		t.Run(fmt.Sprintf("released in round %d", releasedIn), func(t *testing.T) {
			dir := t.TempDir()
			var candidates []predecessorCandidate
			for _, name := range []string{"free", "probed", "live", "last"} {
				path := filepath.Join(dir, name)
				if err := os.WriteFile(path, nil, 0o600); err != nil {
					t.Fatal(err)
				}
				candidates = append(candidates, predecessorCandidate{session: name, latest: path})
			}
			t.Cleanup(lockFile(t, candidates[2].latest, syscall.LOCK_SH))
			release := lockFile(t, candidates[1].latest, syscall.LOCK_EX)
			t.Cleanup(release)
			pauses := 0
			found, _, err := stoppedCandidates(dir, candidates, verification.Options{}, func(_ verification.Options, round int) error {
				pauses++
				if round == releasedIn {
					release()
				}
				return nil
			})
			var names []string
			for _, candidate := range found {
				names = append(names, candidate.session)
			}
			want := []string{"free", "probed", "last"}
			if releasedIn == writerProbeRounds {
				want = []string{"free", "last"} // never released: indistinguishable from a writer
			}
			if err != nil || fmt.Sprint(names) != fmt.Sprint(want) {
				t.Fatalf("stopped = %v, %v; want %v", names, err, want)
			}
			// One pause per round however many runs look held.
			if pauses != writerProbeRounds-1 {
				t.Fatalf("paused %d times, want %d", pauses, writerProbeRounds-1)
			}
		})
	}
}

func TestStoppedCandidatesStopsWhenCanceled(t *testing.T) {
	path := filepath.Join(t.TempDir(), "live")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(lockFile(t, path, syscall.LOCK_SH))
	ctx, cancel := context.WithCancel(t.Context())
	_, _, err := stoppedCandidates(filepath.Dir(path), []predecessorCandidate{{session: "live", latest: path}}, verification.Options{Context: ctx}, func(options verification.Options, round int) error {
		cancel()
		return pauseBetweenProbes(options, round)
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v, want cancellation", err)
	}
	if err := pauseBetweenProbes(verification.Options{}, 1); err != nil {
		t.Fatal(err)
	}
}
