// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"crypto/sha256"
	"fmt"
	"testing"
)

// receiptProofBenchInput is the fragment search of an ordinary required
// receipt: one destination, ten recent sources and the receipt's own labels.
// With fresh set, only the destination is new, as on a request to a host the
// session has not contacted.
func receiptProofBenchInput(request int, fresh bool) ReceiptFragmentProofInput {
	host := func(i int) string {
		return fmt.Sprintf("https://api%d.vendor-%03d.example:%d", i%7, i, 30000+i*37%20000)
	}
	in := ReceiptFragmentProofInput{
		MaxSize: 3, BridgeSize: 3,
		Bridges: []string{"action_receipt", "allow", "anonymous", "external_read", "forward", "local", "taint_safe_read_only_action"},
	}
	for i := range 10 {
		in.Parts = append(in.Parts, "forward_response", host(request+i))
	}
	in.Parts = append(in.Parts, host(request+10))
	if fresh {
		in.CoveredParts = make([]bool, len(in.Parts))
		for i := range len(in.Parts) - 1 {
			in.CoveredParts[i] = true
		}
		in.CoveredBridges = make([]bool, len(in.Bridges))
		for i := range in.CoveredBridges {
			in.CoveredBridges[i] = true
		}
	}
	return in
}

// receiptProofEarlyInput is a receipt early in a session, when few recent
// sources leave room for the four-piece search.
func receiptProofEarlyInput(request int) ReceiptFragmentProofInput {
	in := receiptProofBenchInput(request, false)
	in.Parts = append(in.Parts[:8:8], in.Parts[len(in.Parts)-1])
	in.MaxSize, in.BridgeSize = 4, 4
	for i := range in.Bridges {
		in.BridgePositions = append(in.BridgePositions, i)
	}
	for i := range in.Parts {
		in.PartPositions = append(in.PartPositions, len(in.Bridges)+i)
	}
	in.CoveredParts = make([]bool, len(in.Parts))
	for i := range 6 {
		in.CoveredParts[i] = true
	}
	in.CoveredBridges = make([]bool, len(in.Bridges))
	for i := range in.CoveredBridges {
		in.CoveredBridges[i] = true
	}
	return in
}

// receiptProofBlockedInput is the evidence record of a blocked request.
func receiptProofBlockedInput(request int) ReceiptFragmentProofInput {
	in := ReceiptFragmentProofInput{
		MaxSize: 4, BridgeSize: 4,
		Parts: []string{
			fmt.Sprintf("api%d.vendor.example", request), "dlp.core_dlp", "forward.upstream_request.url.original.target", "1",
			fmt.Sprintf("sha256:%x", sha256.Sum256([]byte{byte(request & 0xff), byte(request >> 8 & 0xff)})),
		},
		Bridges: []string{
			"block", "body_dlp", "critical", "dlp", "forward", "http_request", "proxy_decision", "request", "scanner",
			"local", "pipelock", "exact", "core_dlp", "url", "evidence_receipt",
		},
	}
	for i := range in.Bridges {
		in.BridgePositions = append(in.BridgePositions, i)
	}
	for i := range in.Parts {
		in.PartPositions = append(in.PartPositions, len(in.Bridges)+i)
	}
	return in
}

func BenchmarkReceiptFragmentProof(b *testing.B) {
	for _, mode := range []struct {
		name   string
		input  func(request int) ReceiptFragmentProofInput
		secret bool
	}{
		{"new-destination", func(i int) ReceiptFragmentProofInput { return receiptProofBenchInput(i, true) }, true},
		{"new-destination-no-secrets", func(i int) ReceiptFragmentProofInput { return receiptProofBenchInput(i, true) }, false},
		{"cold", func(i int) ReceiptFragmentProofInput { return receiptProofBenchInput(i, false) }, true},
		{"early-session", receiptProofEarlyInput, true},
		{"blocked", receiptProofBlockedInput, true},
	} {
		b.Run(mode.name, func(b *testing.B) {
			s := inertTestScanner(b, mode.secret)
			proven, request := 0, 0
			b.ReportAllocs()
			for b.Loop() {
				request++
				if s.ProveReceiptFragmentsClean(b.Context(), mode.input(request)) {
					proven++
				}
			}
			b.ReportMetric(float64(proven)/float64(request), "proven/op")
		})
	}
}
