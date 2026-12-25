// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package receipt

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/recorder"
	"github.com/luckyPipewrench/pipelock/internal/verification"
)

func TestVerifyEachMatchesInOrder(t *testing.T) {
	for _, n := range []int{0, 1, maxPredecessorWorkers, 200} {
		for _, failing := range [][]int{nil, {0}, {n - 1}, {n / 3, n / 2, n - 1}} {
			fails := make(map[int]bool)
			for _, i := range failing {
				if i >= 0 && i < n {
					fails[i] = true
				}
			}
			tried := make([]atomic.Int32, n)
			err := verifyEach(n, func(i int) error {
				tried[i].Add(1)
				if fails[i] {
					return fmt.Errorf("index %d", i)
				}
				return nil
			})
			want, last := "", n-1
			for i := range n {
				if fails[i] {
					want, last = fmt.Sprintf("index %d", i), i
					break
				}
			}
			if got := fmt.Sprint(err); (want == "") != (err == nil) || (want != "" && got != want) {
				t.Fatalf("n=%d failing=%v: got %v, want %q", n, failing, err, want)
			}
			for i := range n {
				if count := tried[i].Load(); count > 1 || (i <= last && count != 1) {
					t.Fatalf("n=%d failing=%v: index %d tried %d times", n, failing, i, count)
				}
			}
		}
	}
}

// Failures that happen side by side still report the lowest index.
func TestVerifyEachReportsLowestOfConcurrentFailures(t *testing.T) {
	workers := min(maxPredecessorWorkers, runtime.GOMAXPROCS(0))
	if workers < 2 {
		t.Skip("needs two workers")
	}
	var started sync.WaitGroup
	started.Add(workers)
	err := verifyEach(workers, func(i int) error {
		started.Done()
		started.Wait() // every index is in flight before any fails
		return fmt.Errorf("index %d", i)
	})
	if err == nil || err.Error() != "index 0" {
		t.Fatalf("got %v, want index 0", err)
	}
}

// stopRuns leaves count closed runs that no run continued, oldest first.
func stopRuns(t *testing.T, dir string, count int) []string {
	t.Helper()
	_, key := generateTestKey(t)
	sessions := make([]string, count)
	for i := range sessions {
		rec := newTestRecorder(t, dir, key)
		session, err := recorder.AcquireRunSession(rec, recorder.DefaultSessionBase)
		if err != nil {
			t.Fatal(err)
		}
		// Built directly so no run links another.
		emitter := NewEmitter(EmitterConfig{Recorder: rec, PrivKey: key, Session: session})
		emitter.linked = true
		if err := errors.Join(emitter.EmitSessionOpen(), emitter.EmitSessionClose("fixture complete"), emitter.EmitTranscriptRoot(session), rec.Close()); err != nil {
			t.Fatal(err)
		}
		sessions[i] = session
	}
	return sessions
}

// Checking runs side by side must still check every one of them: damage in any
// single run, wherever it falls in the order, refuses the start and names it.
func TestVerifyPredecessorAELChecksEveryRun(t *testing.T) {
	const runs = 3 * maxPredecessorWorkers / 2
	source := t.TempDir()
	sessions := stopRuns(t, source, runs)
	seen := make(map[string]bool)
	var notice bytes.Buffer
	// The callback is deliberately not safe for concurrent use.
	err := VerifyPredecessorAEL(source, recorder.DefaultSessionBase, verification.Options{Progress: func(p verification.Progress) error {
		if p.Kind == "native_ael" {
			seen[p.Session] = true
		}
		return nil
	}}, &notice)
	if err != nil || len(seen) != runs || notice.Len() != 0 {
		t.Fatalf("intact runs: err=%v verified=%d notice=%q", err, len(seen), notice.String())
	}
	for i, session := range sessions {
		dir := t.TempDir()
		if err := os.CopyFS(dir, os.DirFS(source)); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, fmt.Sprintf("evidence-%s-0.jsonl", session))
		data, err := os.ReadFile(filepath.Clean(path))
		if err != nil {
			t.Fatal(err)
		}
		// Drop the first of the run's records; its tail stays sound.
		_, rest, _ := bytes.Cut(data, []byte("\n"))
		if err := os.WriteFile(path, rest, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := VerifyPredecessorAEL(dir, recorder.DefaultSessionBase, verification.Options{}, nil); err == nil || !strings.Contains(err.Error(), session) {
			t.Fatalf("damaged run %d of %d = %v, want a refusal naming %s", i+1, runs, err, session)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := VerifyPredecessorAEL(source, recorder.DefaultSessionBase, verification.Options{Context: ctx}, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled = %v", err)
	}
	refused := errors.New("progress refused")
	if err := VerifyPredecessorAEL(source, recorder.DefaultSessionBase, verification.Options{Progress: func(verification.Progress) error { return refused }}, nil); !errors.Is(err, refused) {
		t.Fatalf("refused progress = %v", err)
	}
}
