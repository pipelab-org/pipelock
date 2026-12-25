// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

//go:build unix && !aix

package receipt

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func TestAvailableSeesLiveWriter(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "evidence.jsonl")
	if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	writer, err := os.Open(filepath.Clean(path))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = writer.Close() })
	if err := syscall.Flock(int(writer.Fd()), syscall.LOCK_SH); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = syscall.Flock(int(writer.Fd()), syscall.LOCK_UN) })
	started := time.Now()
	if (predecessorCandidate{session: "held", latest: path}).available(dir) {
		t.Fatal("live writer was treated as stopped")
	}
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("live writer probe took %s", elapsed)
	}
}

// TestAvailableTreatsForeignProbeAsFinished starts several processes that
// probe the same stopped files together. A single exclusive probe collides
// and looks like a live writer; the retries must still report every file
// stopped.
func TestAvailableTreatsForeignProbeAsFinished(t *testing.T) {
	if os.Getenv("PIPELOCK_AVAILABLE_CHILD") == "1" {
		if err := runAvailableProbeChild(); err != nil {
			t.Fatal(err)
		}
		return
	}
	dir := t.TempDir()
	const files = 64
	for i := range files {
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("shard-%d", i)), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	bin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	const procs = 8
	errCh := make(chan error, procs)
	var wg sync.WaitGroup
	for range procs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			cmd := exec.Command(bin, "-test.run", "^TestAvailableTreatsForeignProbeAsFinished$", "-test.count=1")
			cmd.Env = append(os.Environ(), "PIPELOCK_AVAILABLE_CHILD=1", "PIPELOCK_AVAILABLE_DIR="+dir)
			out, err := cmd.CombinedOutput()
			if err != nil {
				errCh <- fmt.Errorf("%v\n%s", err, out)
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Error(err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	skipped := 0
	results := 0
	for _, entry := range entries {
		name := entry.Name()
		if len(name) < 7 || name[:7] != "result-" {
			continue
		}
		body, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		n, err := strconv.Atoi(string(body))
		if err != nil {
			t.Fatal(err)
		}
		results++
		skipped += n
	}
	if results != procs {
		t.Fatalf("probe results = %d, want %d", results, procs)
	}
	if skipped != 0 {
		t.Fatalf("%d probes treated another start as a live writer", skipped)
	}
}

func runAvailableProbeChild() error {
	dir := os.Getenv("PIPELOCK_AVAILABLE_DIR")
	const files = 64
	const trials = 30
	skipped := 0
	for range trials {
		var next atomic.Int64
		var missed atomic.Int64
		var wg sync.WaitGroup
		for range 8 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for {
					i := int(next.Add(1)) - 1
					if i >= files {
						return
					}
					candidate := predecessorCandidate{
						session: fmt.Sprintf("stopped-%d", i),
						latest:  filepath.Join(dir, fmt.Sprintf("shard-%d", i)),
					}
					if !candidate.available(dir) {
						missed.Add(1)
					}
				}
			}()
		}
		wg.Wait()
		skipped += int(missed.Load())
	}
	path := filepath.Join(dir, "result-"+strconv.Itoa(os.Getpid()))
	return os.WriteFile(path, []byte(strconv.Itoa(skipped)), 0o600)
}
