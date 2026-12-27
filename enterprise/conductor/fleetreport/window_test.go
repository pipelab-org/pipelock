//go:build enterprise

// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Elastic-2.0
// Licensed under the Elastic License 2.0. See enterprise/LICENSE.

package fleetreport

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/enterprise/conductor/controlplane"
	"github.com/luckyPipewrench/pipelock/internal/receipt"
)

func TestBuildRejectsUnrepresentableWindowBeforeQuery(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sentinel := errors.New("queried evidence")
	for _, tc := range []struct {
		name       string
		start, end time.Time
	}{
		{"start", testWindowStart.Add(time.Nanosecond), testWindowStart.Add(time.Hour)},
		{"end", testWindowStart, testWindowStart.Add(time.Hour + time.Nanosecond)},
		{"within second", testWindowStart.Add(time.Nanosecond), testWindowStart.Add(2 * time.Nanosecond)},
		{"outside UTC year", testWindowStart, time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opts := namespaceOptions(t, pub)
			opts.WindowStart, opts.WindowEnd = tc.start, tc.end
			result, err := Build(t.Context(), staticEvidenceSource{err: sentinel}, opts)
			if err == nil || errors.Is(err, sentinel) || !strings.Contains(err.Error(), "window") || len(result.Envelope.Signatures) != 0 {
				t.Fatalf("invalid window reached query or signer: %v", err)
			}
		})
	}
}

func TestBuildChecksReceivedAtWindow(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	opts := namespaceOptions(t, pub)
	ev := testEvidence(t, priv, "audit-1", 1, []receipt.Receipt{testActionReceipt(t, priv, "a1", receipt.ActionRead, "allow", "fetch", "url", "low")}, 0)
	for _, tc := range []struct {
		name    string
		at      time.Time
		include bool
	}{
		{"before", opts.WindowStart.Add(-time.Nanosecond), false},
		{"start", opts.WindowStart, true},
		{"last nanosecond", opts.WindowEnd.Add(-time.Nanosecond), true},
		{"end", opts.WindowEnd, false},
		{"after", opts.WindowEnd.Add(time.Nanosecond), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := ev
			input.Summary.ReceivedAt = tc.at
			result, err := Build(t.Context(), staticEvidenceSource{evidence: []controlplane.AuditBatchEvidence{input}}, opts)
			if tc.include {
				if err != nil || len(result.Statement.Predicate.SourceBatches) != 1 {
					t.Fatalf("in-window evidence: %v", err)
				}
			} else if err == nil || !strings.Contains(err.Error(), "window") || len(result.Envelope.Signatures) != 0 {
				t.Fatalf("out-of-window evidence: %v", err)
			}
		})
	}
}
