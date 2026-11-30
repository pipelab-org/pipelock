// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package v3

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/receipt"
	"github.com/luckyPipewrench/pipelock/internal/recorder"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

func BenchmarkBenignV3ReceiptBridgeAdmission(b *testing.B) {
	for _, sources := range []int{1, 10} {
		b.Run(fmt.Sprintf("sources_%d", sources), func(b *testing.B) {
			opts := writerTestOptions(b.TempDir())
			cfg := config.Defaults()
			cfg.DLP.ScanEnv = false
			sc := scanner.MustNew(cfg)
			b.Cleanup(sc.Close)
			rec, err := recorder.NewWithScanner(recorder.Config{Enabled: true, Dir: b.TempDir(), Redact: true}, sc, opts.SigningKey)
			if err != nil {
				b.Fatal(err)
			}
			b.Cleanup(func() {
				if err := rec.Close(); err != nil {
					b.Error(err)
				}
			})
			opts.Coverage.ContentScan = true
			opts.RecorderSession, opts.Detector = rec.SessionID(), rec.ReceiptDetector()
			writer, err := OpenStreamWriter(b.Context(), opts)
			if err != nil {
				b.Fatal(err)
			}
			b.Cleanup(func() {
				if err := writer.Close(context.Background(), nil); err != nil {
					b.Error(err)
				}
			})
			gate := NewEffectGate(writer)
			policy := CapturePolicy(opts.PolicyHash)
			action := writerTestIntent(receipt.NewActionID())
			action.Session = &Session{}
			for i := range sources {
				action.Session.TaintSources = append(action.Session.TaintSources, TaintSource{
					Kind: "http_response", Level: 2, Timestamp: time.Unix(0, 0).UTC().Format(time.RFC3339Nano),
					URL: fmt.Sprintf("https://cdn.vendor.example/catalog/page-%d", i), MatchReason: "ordinary catalog response",
				})
			}
			b.ReportAllocs()
			for i := 0; b.Loop(); i++ {
				action.ActionID = receipt.NewActionID()
				action.Target = fmt.Sprintf("https://api.vendor.example/catalog/page-%d", i)
				token, err := gate.Admit(b.Context(), action, policy)
				if err != nil {
					b.Fatal(err)
				}
				if err := token.SettleOnExit(b.Context()); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
