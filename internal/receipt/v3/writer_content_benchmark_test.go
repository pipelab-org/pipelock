// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package v3

import (
	"fmt"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/receiptcontent"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
	"github.com/luckyPipewrench/pipelock/internal/testrules"
)

// BenchmarkDecisionContentScan measures a cold content scan of a synthetic
// MCP tool-policy denial, without transport, signing, or receipt I/O.
func BenchmarkDecisionContentScan(b *testing.B) {
	for _, scanEnv := range []bool{false, true} {
		for _, tc := range []struct {
			name string
			load func(testing.TB, *config.Config)
		}{
			{name: "default"},
			{name: "healthcare-phi-pii", load: testrules.MergeHealthcare},
		} {
			b.Run(fmt.Sprintf("ScanEnv=%t/%s", scanEnv, tc.name), func(b *testing.B) {
				cfg := config.Defaults()
				cfg.DLP.ScanEnv = scanEnv
				if tc.load != nil {
					tc.load(b, cfg)
				}
				benchmarkDecisionProjection(b, cfg)
			})
		}
	}
}

func benchmarkDecisionProjection(b *testing.B, cfg *config.Config) {
	b.Helper()
	// Register the policy digest the way production does so the policy hash is
	// not projected as content.
	projection, err := actionProjection.Project(decisionContentFixtureWithPolicy(b, "sha256:"+cfg.CanonicalPolicyHash()))
	if err != nil {
		b.Fatal(err)
	}
	atoms := projection.Atoms()
	for _, atom := range atoms {
		if atom.Field == "policy.hash" {
			b.Fatal("registered policy hash projected as content")
		}
	}
	sc := scanner.MustNew(cfg)
	b.Cleanup(sc.Close)
	b.ReportAllocs()
	for b.Loop() {
		cached, err := receiptcontent.NewCachedDetector(sc.ScanTextForReceiptDLP, receiptcontent.DefaultCleanCacheEntries)
		if err != nil {
			b.Fatal(err)
		}
		ctx, release := scanner.WithSharedDecodes(b.Context())
		report, err := cached.Scan(ctx, projection)
		release()
		if err != nil || !report.Clean() {
			b.Fatalf("decision record: report %+v, error %v", report, err)
		}
	}
	b.ReportMetric(float64(len(atoms)), "atoms")
}
