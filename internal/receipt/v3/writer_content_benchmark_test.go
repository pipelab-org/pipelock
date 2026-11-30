// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package v3

import (
	"context"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/receiptcontent"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
	"github.com/luckyPipewrench/pipelock/internal/testrules"
)

// BenchmarkDecisionContentScan measures a cold content scan of a synthetic
// MCP tool-policy denial, without transport, signing, or receipt I/O.
func BenchmarkDecisionContentScan(b *testing.B) {
	detail := decisionContentFixture(b)
	projection, err := actionProjection.Project(detail)
	if err != nil {
		b.Fatal(err)
	}
	atoms := projection.Atoms()
	distinct := make(map[string]struct{})
	hasValue := false
	for _, atom := range atoms {
		if !atom.BridgeOnly {
			distinct[atom.Text] = struct{}{}
			hasValue = hasValue || atom.Kind == receiptcontent.AtomValue && atom.Text != ""
		}
	}
	b.Run("default", func(b *testing.B) {
		benchmarkDecisionProjection(b, config.Defaults(), projection, len(atoms), len(distinct), hasValue)
	})
	b.Run("healthcare-phi-pii", func(b *testing.B) {
		cfg := config.Defaults()
		testrules.MergeHealthcare(b, cfg)
		benchmarkDecisionProjection(b, cfg, projection, len(atoms), len(distinct), hasValue)
	})
}

func benchmarkDecisionProjection(b *testing.B, cfg *config.Config, projection *receiptcontent.Projection, atoms, atomCalls int, hasValue bool) {
	b.Helper()
	sc := scanner.MustNew(cfg)
	b.Cleanup(sc.Close)
	names := []receiptcontent.View{receiptcontent.ViewAtom, receiptcontent.ViewStructured, receiptcontent.ViewValues, receiptcontent.ViewFragments}
	var elapsed [4]time.Duration
	var calls [4]int
	var index int
	detector := func(ctx context.Context, text string) scanner.TextDLPResult {
		view := 3
		switch {
		case index < atomCalls:
			view = 0
		case index == atomCalls:
			view = 1
		case hasValue && index == atomCalls+1:
			view = 2
		}
		index++
		started := time.Now()
		result := sc.ScanTextForReceiptDLP(ctx, text)
		elapsed[view] += time.Since(started)
		calls[view]++
		return result
	}
	b.ReportAllocs()
	for b.Loop() {
		index = 0
		ctx, release := scanner.WithSharedDecodes(b.Context())
		report, err := receiptcontent.Scan(ctx, detector, projection)
		release()
		if err != nil || !report.Clean() {
			b.Fatalf("decision record: report %+v, error %v", report, err)
		}
	}
	b.ReportMetric(float64(atoms), "atoms")
	for i, view := range names {
		b.ReportMetric(float64(calls[i])/float64(b.N), string(view)+"-calls/op")
		b.ReportMetric(float64(elapsed[i].Nanoseconds())/float64(b.N), string(view)+"-detector-ns/op")
	}
}
