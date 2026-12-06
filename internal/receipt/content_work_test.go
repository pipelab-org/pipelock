//go:build !race

// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package receipt

import (
	"crypto/ed25519"
	"fmt"
	"net/http"
	"slices"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/receiptcontent"
	"github.com/luckyPipewrench/pipelock/internal/recorder"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
	"github.com/luckyPipewrench/pipelock/internal/session"
	"github.com/luckyPipewrench/pipelock/internal/testrules/receiptwork"
)

func TestActionReceiptContentWorkBudget(t *testing.T) {
	// Per-profile ceilings roughly 10-12% above measured calls and 15% above
	// the higher Go 1.26/1.27 allocation count. Lower ceilings when cold scan
	// work falls.
	budget := receiptwork.ReceiptWorkBudget{
		Default:    receiptwork.ReceiptWorkLimit{MaxCalls: 20_000, MaxAllocs: 13_250_000},
		Healthcare: receiptwork.ReceiptWorkLimit{MaxCalls: 20_000, MaxAllocs: 13_450_000},
	}
	receiptwork.ReceiptWork(t, budget, prepareActionReceiptWork)
}

func prepareActionReceiptWork(t *testing.T, cfg *config.Config, detect receiptcontent.Detector) func() {
	t.Helper()
	key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	rec, err := recorder.New(recorder.Config{Enabled: true, Dir: t.TempDir(), Redact: true}, recorder.RedactFunc(detect), key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := rec.Close(); err != nil {
			t.Error(err)
		}
	})
	policy := cfg.CanonicalPolicyHash()
	em := NewEmitter(EmitterConfig{Recorder: rec, PrivKey: key, ConfigHash: policy, Principal: "local", Actor: "pipelock"})
	if err := em.InitError(); err != nil {
		t.Fatal(err)
	}

	// Separate destinations and nonempty URL paths exercise both the initial
	// scan and the rescan after URL reduction, for the intent and outcome.
	sources := make([]session.TaintSourceRef, 10)
	for i := range sources {
		sources[i] = session.TaintSourceRef{
			URL:  fmt.Sprintf("https://source-%d.vendor.example/history", i),
			Kind: "forward_response",
		}
	}
	opts := EmitOpts{
		ActionID: NewActionID(), Target: "https://api.vendor.example/resource",
		Method: http.MethodGet, Verdict: config.ActionAllow, Transport: "forward",
		RecentTaintSources: sources,
	}
	var pair []Receipt
	for _, phase := range []string{DecisionPhaseIntent, DecisionPhaseOutcome} {
		opts.DecisionPhase = phase
		record := em.contentRecord(opts, ClassifyHTTP(opts.Method), SideEffectFromMethod(opts.Method), ReversibilityFromMethod(opts.Method), policy)
		pair = append(pair, Receipt{Version: ReceiptVersion, ActionRecord: record})
	}
	return func() {
		for _, tmpl := range pair {
			tmpl.ActionRecord.RecentTaintSources = slices.Clone(tmpl.ActionRecord.RecentTaintSources)
			// Match production's per-projection shared decode store without
			// enabling the recorder's cross-receipt clean cache.
			ctx, release := scanner.WithSharedDecodes(t.Context())
			scanned, scan, err := em.scanActionContent(ctx, tmpl)
			release()
			if err != nil || scan == nil {
				t.Fatalf("%s receipt content scan failed: %v", tmpl.ActionRecord.DecisionPhase, err)
			}
			if scanned.ActionRecord.Target != "https://api.vendor.example" {
				t.Fatalf("%s receipt target did not reduce: %q", tmpl.ActionRecord.DecisionPhase, scanned.ActionRecord.Target)
			}
		}
	}
}
