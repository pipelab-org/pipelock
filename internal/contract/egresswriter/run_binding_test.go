// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package egresswriter

import (
	"errors"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/egressevidence"
	"github.com/luckyPipewrench/pipelock/internal/evidencename"
)

func TestRunRecorderBinding(t *testing.T) {
	scope := egressevidence.HealthScope{Generation: 1, AgentID: "sample", SessionID: "sample", DestinationID: "sample"}
	t.Run("generated identity", func(t *testing.T) {
		cfg, _ := fixture(t, t.TempDir())
		cfg.Session = strings.Repeat("a", 92)
		r, err := NewRun(cfg, scope, true)
		if err != nil {
			t.Fatal(err)
		}
		id := r.Scope().RunID
		if !evidencename.IsRunSession(id) || cfg.Recorder.SessionID() != id || !strings.HasPrefix(id, cfg.Session+evidencename.RunInfix) {
			t.Fatal("run identity changed")
		}
	})
	t.Run("closed recorder", func(t *testing.T) {
		cfg, _ := fixture(t, t.TempDir())
		if err := cfg.Recorder.Close(); err != nil {
			t.Fatal(err)
		}
		if r, err := NewRun(cfg, scope, true); r != nil || !errors.Is(err, ErrWriterUnavailable) || cfg.Recorder.SessionID() != "" {
			t.Fatal("closed recorder acquired a run")
		}
	})
}
