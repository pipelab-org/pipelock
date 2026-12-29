// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package hookaudit

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/audit"
	"github.com/luckyPipewrench/pipelock/internal/config"
)

type gatedWriter struct {
	release <-chan struct{}
}

func (g gatedWriter) Write(p []byte) (int, error) {
	<-g.release
	return len(p), nil
}

func TestRecordDoesNotBlockOnStalledStderr(t *testing.T) {
	logging := func() config.LoggingConfig {
		return config.LoggingConfig{Output: config.OutputFile, File: "audit.jsonl", IncludeBlocked: true}
	}
	for _, tc := range []struct {
		name  string
		write func(release <-chan struct{}) error
	}{
		{
			name:  "write error",
			write: func(<-chan struct{}) error { return errors.New("disk full") },
		},
		{
			name:  "write timeout",
			write: func(release <-chan struct{}) error { <-release; return nil },
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				writeRelease := make(chan struct{})
				stderrRelease := make(chan struct{})
				defer func() {
					close(writeRelease)
					close(stderrRelease)
					synctest.Wait()
				}()

				start := time.Now()
				rec := Recorder{
					Stderr: gatedWriter{release: stderrRelease},
					Client: "test",
					Tool:   "tool",
					Write: func(string, audit.HookRefusal) error {
						return tc.write(writeRelease)
					},
				}.Record(audit.HookRefusal{Scanner: "dlp", Reason: "test"}, logging)
				elapsed := time.Since(start)

				if !rec.Failed || rec.ID != "" {
					t.Fatalf("record = %+v, want Failed with empty ID", rec)
				}
				if elapsed > Deadline {
					t.Fatalf("Record took %v, exceeds Deadline %v while stderr is still gated", elapsed, Deadline)
				}
			})
		})
	}
}

func TestRecordHonorsCallerContext(t *testing.T) {
	t.Run("expired context returns immediately without loading config", func(t *testing.T) {
		// The real writer runs if the guard regresses, so keep it out of the tree.
		logFile := filepath.Join(t.TempDir(), "audit.jsonl")
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		loaded := false
		rec := Recorder{
			Context: ctx,
			Client:  "test",
			Tool:    "tool",
		}.Record(audit.HookRefusal{Scanner: "dlp", Reason: "test"}, func() config.LoggingConfig {
			loaded = true
			return config.LoggingConfig{Output: config.OutputFile, File: logFile, IncludeBlocked: true}
		})
		if !rec.Failed || rec.ID != "" || loaded {
			t.Fatalf("record = %+v, loaded = %v, want immediate failure without config load", rec, loaded)
		}
	})

	t.Run("shorter caller deadline bounds recording", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			release := make(chan struct{})
			defer func() {
				close(release)
				synctest.Wait()
			}()
			const budget = 100 * time.Millisecond
			ctx, cancel := context.WithTimeout(t.Context(), budget)
			defer cancel()

			var stderr bytes.Buffer
			start := time.Now()
			rec := Recorder{
				Context: ctx,
				Stderr:  &stderr,
				Client:  "test",
				Tool:    "tool",
				Write: func(string, audit.HookRefusal) error {
					<-release
					return nil
				},
			}.Record(audit.HookRefusal{Scanner: "dlp", Reason: "test"}, func() config.LoggingConfig {
				return config.LoggingConfig{Output: config.OutputFile, File: "audit.jsonl", IncludeBlocked: true}
			})
			elapsed := time.Since(start)
			if !rec.Failed || rec.ID != "" {
				t.Fatalf("record = %+v, want Failed with empty ID", rec)
			}
			if elapsed > budget {
				t.Fatalf("Record took %v, exceeds caller budget %v", elapsed, budget)
			}
			if !strings.Contains(stderr.String(), "could not be recorded") {
				t.Fatalf("writable stderr got no warning within the caller budget: %q", stderr.String())
			}
		})
	})
}
