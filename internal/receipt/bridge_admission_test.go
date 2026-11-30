// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package receipt

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"math"
	"net/http"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/receiptcontent"
	"github.com/luckyPipewrench/pipelock/internal/recorder"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
	"github.com/luckyPipewrench/pipelock/internal/session"
)

func benignBridgeEmitter(t testing.TB) *Emitter {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Defaults()
	cfg.DLP.ScanEnv = false
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)
	rec, err := recorder.NewWithScanner(recorder.Config{
		Enabled: true, Dir: t.TempDir(), Redact: true, CheckpointInterval: 1000,
	}, sc, key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := rec.Close(); err != nil {
			t.Error(err)
		}
	})
	return NewEmitter(EmitterConfig{Recorder: rec, PrivKey: key, ConfigHash: testConfigHash, Principal: testPrincipal, Actor: testActor})
}

func benignBridgeOptions(sources int) EmitOpts {
	opts := EmitOpts{
		Target: "https://api.vendor.example/catalog?format=summary",
		Layer:  "outcome", Verdict: config.ActionAllow, Transport: "forward", Method: http.MethodGet,
	}
	for i := range sources {
		opts.RecentTaintSources = append(opts.RecentTaintSources, session.TaintSourceRef{
			URL: fmt.Sprintf("https://cdn.vendor.example/catalog/page-%d", i), Kind: "http_response",
			Level: session.TaintExternalUntrusted, MatchReason: "ordinary catalog response",
		})
	}
	return opts
}

func TestBenignTenSourceReceiptAdmission(t *testing.T) {
	em := benignBridgeEmitter(t)
	var wantSeq uint64
	for sources := range 11 {
		opts := benignBridgeOptions(sources)
		opts.ActionID = NewActionID()
		if err := em.EmitDurable(opts); err != nil {
			t.Fatalf("sources=%d: EmitDurable() err = %v", sources, err)
		}
		wantSeq++
	}
	snapshot, ok := em.HealthSnapshot()
	if !ok || snapshot.ChainSeq != wantSeq {
		t.Fatalf("health snapshot = %+v, available = %v, want %d durable receipts", snapshot, ok, wantSeq)
	}
}

func TestBenignProductionShapedTenSourceReceiptAdmission(t *testing.T) {
	em := benignBridgeEmitter(t)
	opts := benignBridgeOptions(10)
	opts.ActionID = NewActionID()
	opts.RequestID = "req-catalog-10src"
	opts.Agent = "catalog-agent"
	opts.SessionTaskLabel = "summarize catalog"
	for i := range opts.RecentTaintSources {
		opts.RecentTaintSources[i].Timestamp = time.Date(2026, 1, 1, 0, 0, i, 0, time.UTC)
	}
	if err := em.EmitDurable(opts); err != nil {
		t.Fatal(err)
	}
	snapshot, ok := em.HealthSnapshot()
	if !ok || snapshot.ChainSeq != 1 {
		t.Fatalf("health snapshot = %+v, available = %v, want one durable receipt", snapshot, ok)
	}
}

func TestStandardTaintSourceKindsParity(t *testing.T) {
	kinds := receiptcontent.StandardTaintSourceKinds()
	for _, want := range []string{"http_response", "mcp_response", "websocket_response", session.TaintSourceKindCrossAgent} {
		if !slices.Contains(kinds, want) {
			t.Fatalf("StandardTaintSourceKinds() = %v, missing %q", kinds, want)
		}
	}
}

func TestTenSourceReceiptWithContractAndSessionFieldsRefusesOverBudget(t *testing.T) {
	em := benignBridgeEmitter(t)
	opts := benignBridgeOptions(10)
	opts.ActionID = NewActionID()
	opts.RequestID = "req-catalog-contract"
	opts.Agent = "catalog-agent"
	opts.SessionID = "sess-catalog-1"
	opts.SessionTaskID = "task-catalog-1"
	opts.SessionTaskLabel = "summarize catalog"
	opts.ContractWinningSource = "policy-bundle"
	opts.ContractRuleID = "rule-allow-catalog"
	opts.ContractSelectorID = "sel-catalog-read"
	for i := range opts.RecentTaintSources {
		opts.RecentTaintSources[i].Timestamp = time.Date(2026, 1, 1, 0, 0, i, 0, time.UTC)
	}
	err := em.EmitDurable(opts)
	var rej *receiptcontent.RejectionError
	if !errors.As(err, &rej) || rej.View != receiptcontent.ViewBudget {
		t.Fatalf("EmitDurable() err = %v, want ViewBudget refusal", err)
	}
	snapshot, ok := em.HealthSnapshot()
	if !ok || snapshot.ChainSeq != 0 {
		t.Fatalf("health snapshot = %+v, available = %v, want an empty chain", snapshot, ok)
	}
}

func TestBenignReceiptCanceledBeforeSigning(t *testing.T) {
	em := benignBridgeEmitter(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	em.beforeChainLockForTest = cancel
	opts := benignBridgeOptions(1)
	opts.ActionID = NewActionID()
	opts.ContentScanContext = ctx
	if err := em.EmitDurable(opts); !IsContentScanCanceled(err) {
		t.Fatalf("emission returned %v, want content scan cancellation", err)
	}
	snapshot, ok := em.HealthSnapshot()
	if !ok || snapshot.ChainSeq != 0 {
		t.Fatalf("health snapshot = %+v, available = %v, want an empty chain", snapshot, ok)
	}
}

func BenchmarkBenignReceiptBridgeAdmission(b *testing.B) {
	for _, sources := range []int{1, 10} {
		b.Run(fmt.Sprintf("sources_%d/novel_target", sources), func(b *testing.B) {
			em := benignBridgeEmitter(b)
			opts := benignBridgeOptions(sources)
			baseTarget := opts.Target
			b.ReportAllocs()
			for i := 0; b.Loop(); i++ {
				opts.ActionID = NewActionID()
				opts.Target = fmt.Sprintf("%s&page=%d", baseTarget, i)
				if err := em.EmitDurable(opts); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
	b.Run("sources_10/concurrent", func(b *testing.B) {
		em := benignBridgeEmitter(b)
		template := benignBridgeOptions(10)
		var done atomic.Uint64
		b.ReportAllocs()
		b.ResetTimer()
		b.RunParallel(func(worker *testing.PB) {
			opts := template
			for worker.Next() {
				opts.ActionID = NewActionID()
				if err := em.EmitDurable(opts); err != nil {
					b.Error(err)
					return
				}
				done.Add(1)
			}
		})
		b.StopTimer()
		snapshot, ok := em.HealthSnapshot()
		completed := done.Load()
		if !ok || snapshot.ChainSeq != completed || completed > uint64(math.MaxInt) || int(completed) != b.N {
			b.Fatalf("chain sequence = %d, completed = %d, want %d", snapshot.ChainSeq, completed, b.N)
		}
	})
}
