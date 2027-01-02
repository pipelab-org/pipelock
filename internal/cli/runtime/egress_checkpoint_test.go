// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package runtime

import (
	"bytes"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/egressevidence"
	"github.com/luckyPipewrench/pipelock/internal/recorder"
)

// countCheckpoints reads every recorder entry under dir.
func countCheckpoints(t *testing.T, dir string) int {
	t.Helper()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	count := 0
	err = fs.WalkDir(root.FS(), ".", func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() || filepath.Ext(path) != ".jsonl" {
			return err
		}
		data, err := root.ReadFile(path)
		count += bytes.Count(data, []byte(`"type":"checkpoint"`))
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return count
}

// A killed process keeps only the checkpoints written so far, and a witness
// covers nothing past the last one. The operator's interval has to reach these
// recorders too.
func TestEgressEvidenceUsesTheConfiguredCheckpointInterval(t *testing.T) {
	for _, interval := range []int{0, 1} {
		mut := func(cfg *config.Config) { cfg.FlightRecorder.CheckpointInterval = interval }
		check := func(t *testing.T, dir string, active *egressGeneration) {
			t.Helper()
			err := active.rec.Record(recorder.Entry{SessionID: active.run.Session(), Type: "test", Summary: "one entry"})
			if err != nil {
				t.Fatal(err)
			}
			if got := countCheckpoints(t, dir); got != interval {
				t.Errorf("%d checkpoints after one entry, want %d", got, interval)
			}
		}
		t.Run(fmt.Sprintf("reverse proxy %d", interval), func(t *testing.T) {
			m, cfg, _, _ := newTestEgressManager(t, mut)
			t.Cleanup(func() { _ = m.Close(true) })
			check(t, cfg.FlightRecorder.Dir, m.active)
		})
		t.Run(fmt.Sprintf("MCP %d", interval), func(t *testing.T) {
			dir := t.TempDir()
			check(t, dir, testMCPEvidenceManager(t, egressevidence.TransportMCPStdio, dir, mut).active)
		})
	}
}
