// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package receipt

import (
	"errors"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/recorder"
	"github.com/luckyPipewrench/pipelock/internal/signing"
	"github.com/luckyPipewrench/pipelock/internal/verification"
)

func newLateEmitTestEmitter(t *testing.T, dir string) (*recorder.Recorder, *Emitter, string) {
	t.Helper()
	_, priv, err := signing.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	rec, err := recorder.New(recorder.Config{
		Enabled:         true,
		Dir:             dir,
		SignCheckpoints: true,
	}, nil, priv)
	if err != nil {
		t.Fatalf("recorder.New: %v", err)
	}
	session, err := recorder.AcquireRunSession(rec, recorder.DefaultSessionBase)
	if err != nil {
		_ = rec.Close()
		t.Fatalf("AcquireRunSession: %v", err)
	}
	em := NewEmitter(EmitterConfig{
		Recorder:         rec,
		PrivKey:          priv,
		ConfigHash:       strings.Repeat("a", 64),
		Principal:        "local",
		Actor:            "pipelock",
		Session:          session,
		HeartbeatSeconds: 60,
	})
	if err := em.InitError(); err != nil {
		_ = rec.Close()
		t.Fatalf("emitter InitError: %v", err)
	}
	if err := em.EmitSessionOpen(); err != nil {
		_ = rec.Close()
		t.Fatalf("EmitSessionOpen: %v", err)
	}
	return rec, em, session
}

func TestEmitter_RefusesNonOutcomeAndLifecycleEmitAfterSessionClose(t *testing.T) {
	t.Parallel()

	dir := filepath.Join(t.TempDir(), "evidence")
	rec, em, session := newLateEmitTestEmitter(t, dir)

	if err := em.EmitSessionClose("graceful_shutdown"); err != nil {
		t.Fatalf("EmitSessionClose: %v", err)
	}

	cases := []struct {
		name string
		call func() error
	}{
		{
			name: "optional_connect_allow",
			call: func() error {
				return em.Emit(EmitOpts{
					ActionID:  NewActionID(),
					Verdict:   config.ActionAllow,
					Transport: "connect",
					Method:    http.MethodConnect,
					Target:    "api.vendor.example:443",
				})
			},
		},
		{
			name: "durable_connect_allow",
			call: func() error {
				return em.EmitDurable(EmitOpts{
					ActionID:  NewActionID(),
					Verdict:   config.ActionAllow,
					Transport: "connect",
					Method:    http.MethodConnect,
					Target:    "api.vendor.example:443",
				})
			},
		},
		{
			name: "intent_phase_receipt",
			call: func() error {
				return em.EmitDurable(EmitOpts{
					ActionID:      NewActionID(),
					Verdict:       config.ActionAllow,
					DecisionPhase: DecisionPhaseIntent,
					Transport:     "connect",
					Method:        http.MethodConnect,
					Target:        "api.vendor.example:443",
				})
			},
		},
		{
			name: "heartbeat_after_close",
			call: em.EmitHeartbeat,
		},
		{
			name: "session_open_after_close",
			call: em.EmitSessionOpen,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.call()
			if !errors.Is(err, ErrChainSealed) {
				t.Fatalf("%s after EmitSessionClose = %v, want ErrChainSealed", tc.name, err)
			}
		})
	}

	if err := em.EmitTranscriptRoot(session); err != nil {
		t.Fatalf("EmitTranscriptRoot: %v", err)
	}
	if err := rec.Close(); err != nil {
		t.Fatalf("rec.Close: %v", err)
	}

	if err := VerifyPredecessorAEL(dir, recorder.DefaultSessionBase, verification.Options{Context: t.Context()}, io.Discard); err != nil {
		t.Fatalf("VerifyPredecessorAEL failed after refused late emits: %v", err)
	}
}

func TestEmitter_ConcurrentEmitPausedAtChainLockRefusedAfterSessionClose(t *testing.T) {
	t.Parallel()

	dir := filepath.Join(t.TempDir(), "evidence")
	rec, em, session := newLateEmitTestEmitter(t, dir)

	entered := make(chan struct{})
	release := make(chan struct{})
	em.beforeChainLockForTest = func() {
		// Pause only the concurrent CONNECT emit, not EmitSessionClose.
		select {
		case <-entered:
			return
		default:
			close(entered)
			<-release
		}
	}

	emitDone := make(chan error, 1)
	go func() {
		emitDone <- em.Emit(EmitOpts{
			ActionID:  NewActionID(),
			Verdict:   config.ActionAllow,
			Transport: "connect",
			Method:    http.MethodConnect,
			Target:    "api.vendor.example:443",
		})
	}()

	<-entered
	if err := em.EmitSessionClose("graceful_shutdown"); err != nil {
		close(release)
		t.Fatalf("EmitSessionClose: %v", err)
	}
	// Release the racing CONNECT emit in the exact window between
	// EmitSessionClose and EmitTranscriptRoot.
	close(release)

	if err := <-emitDone; !errors.Is(err, ErrChainSealed) {
		t.Fatalf("racing CONNECT Emit between session_close and transcript_root = %v, want ErrChainSealed", err)
	}
	if err := em.EmitTranscriptRoot(session); err != nil {
		t.Fatalf("EmitTranscriptRoot: %v", err)
	}
	if err := rec.Close(); err != nil {
		t.Fatalf("rec.Close: %v", err)
	}

	if err := VerifyPredecessorAEL(dir, recorder.DefaultSessionBase, verification.Options{Context: t.Context()}, io.Discard); err != nil {
		t.Fatalf("VerifyPredecessorAEL failed: %v", err)
	}
}
