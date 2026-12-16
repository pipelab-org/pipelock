// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/normalize"
	"github.com/luckyPipewrench/pipelock/internal/session"
)

// spendSSETailBudget returns JSON events whose padded fields fill the
// stream's tail budget down to its last bytes: full-size fields first, then
// halving sizes that take what is left.
func spendSSETailBudget() []string {
	var lines []string
	field := 0
	add := func(size int) {
		field++
		lines = append(lines, fmt.Sprintf(`data: {"pad%d":"%s"}`, field, strings.Repeat(" ", size)), "")
	}
	for range 40 {
		add(60000)
	}
	for size := 30000; size >= 1; size /= 2 {
		add(size)
		add(size)
	}
	return lines
}

func TestScanGenericSSEStream_SpentTailBudgetBlockCloses(t *testing.T) {
	// Under block, the first event after the budget is spent closes the
	// stream as an incomplete inspection, like every other incomplete scan.
	// ResponseScanExempt only relaxes prompt-injection findings; DLP tail
	// history is lost too, so block mode still closes.
	body := strings.Join(append(spendSSETailBudget(), `data: {"delta":"done"}`, "", ""), "\n")

	for _, tc := range []struct {
		name   string
		exempt bool
	}{
		{name: "default"},
		{name: "response_scan_exempt", exempt: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			var warned int
			opts := GenericSSEScanOptions{
				ResponseScanExempt: tc.exempt,
				OnFinding:          func(error) { warned++ },
			}
			err := ScanGenericSSEStreamWithOptions(context.Background(), strings.NewReader(body), &out, nil, testA2AScanner(t), enabledSSECfg(), opts)
			if !errors.Is(err, ErrSSEStreamScanError) || !errors.Is(err, normalize.ErrStreamTailBudget) {
				t.Fatalf("spent tail budget under block returned %v, want an incomplete-inspection close", err)
			}
			if errors.Is(err, ErrSSEStreamFinding) {
				t.Fatalf("budget close reported as a content finding: %v", err)
			}
			if warned != 0 {
				t.Fatalf("block reported %d warnings instead of closing", warned)
			}
			if strings.Contains(out.String(), `"done"`) {
				t.Fatal("an event after the budget loss was forwarded")
			}
		})
	}
}

func TestScanGenericSSEStream_SpentTailBudgetWarnForwards(t *testing.T) {
	// Under warn, the stream reports the loss once and keeps forwarding,
	// marking later deliveries as incompletely inspected.
	body := strings.Join(append(spendSSETailBudget(), `data: {"delta":"done"}`, "", ""), "\n")

	var out bytes.Buffer
	var losses, marked int
	opts := GenericSSEScanOptions{
		OnFinding: func(err error) {
			if errors.Is(err, normalize.ErrStreamTailBudget) {
				losses++
			}
		},
		DeliverFinding: func(finding error, deliver func() (bool, error)) error {
			if strings.Contains(finding.Error(), sseTailIncompleteNote) &&
				errors.Is(finding, sseFindingMarkers[session.FindingInspectionIncomplete]) {
				marked++
			}
			_, err := deliver()
			return err
		},
	}
	cfg := enabledSSECfg()
	cfg.Action = config.ActionWarn
	if err := ScanGenericSSEStreamWithOptions(context.Background(), strings.NewReader(body), &out, nil, testA2AScanner(t), cfg, opts); err != nil {
		t.Fatalf("warn stream returned %v", err)
	}
	if losses != 1 {
		t.Fatalf("tail loss reported %d times, want once", losses)
	}
	if marked == 0 {
		t.Fatal("no later event was delivered as incompletely inspected")
	}
	if !strings.Contains(out.String(), `"done"`) {
		t.Fatal("warn did not forward the event after the budget loss")
	}
}

func TestScanA2AStream_SpentTailBudgetFollowsAction(t *testing.T) {
	// Benign padded fields spend the stream's tail budget. Under block the
	// next event closes the stream as an incomplete inspection; under warn
	// the stream is forwarded with one inspection-incomplete warning.
	body := strings.Join(append(spendSSETailBudget(), `data: {"delta":"done"}`, "", ""), "\n")

	t.Run("block", func(t *testing.T) {
		var out bytes.Buffer
		var warned int
		opts := A2AStreamOptions{
			Config:  &config.A2AScanning{Enabled: true, Action: config.ActionBlock},
			Warning: GenericSSEScanOptions{OnFinding: func(error) { warned++ }},
		}
		err := ScanA2AStreamWithOptions(context.Background(), strings.NewReader(body), &out, nil, testA2AScanner(t), opts)
		if !errors.Is(err, ErrSSEStreamScanError) || !errors.Is(err, normalize.ErrStreamTailBudget) {
			t.Fatalf("spent tail budget under block returned %v, want an incomplete-inspection close", err)
		}
		if warned != 0 {
			t.Fatalf("block reported %d warnings instead of closing", warned)
		}
		if strings.Contains(out.String(), `"done"`) {
			t.Fatal("an event after the budget loss was forwarded")
		}
	})

	t.Run("warn", func(t *testing.T) {
		var out bytes.Buffer
		var losses int
		opts := A2AStreamOptions{
			Config: &config.A2AScanning{Enabled: true, Action: config.ActionWarn},
			Warning: GenericSSEScanOptions{OnFinding: func(err error) {
				if errors.Is(err, normalize.ErrStreamTailBudget) {
					losses++
				}
			}},
		}
		if err := ScanA2AStreamWithOptions(context.Background(), strings.NewReader(body), &out, nil, testA2AScanner(t), opts); err != nil {
			t.Fatalf("warn stream returned %v", err)
		}
		if losses != 1 {
			t.Fatalf("tail loss reported %d times, want once", losses)
		}
		if !strings.Contains(out.String(), `"done"`) {
			t.Fatal("warn did not forward the event after the budget loss")
		}
	})

	t.Run("non_warn_fails_closed", func(t *testing.T) {
		var out bytes.Buffer
		var warned int
		opts := A2AStreamOptions{
			Config:  &config.A2AScanning{Enabled: true, Action: config.ActionAsk},
			Warning: GenericSSEScanOptions{OnFinding: func(error) { warned++ }},
		}
		err := ScanA2AStreamWithOptions(context.Background(), strings.NewReader(body), &out, nil, testA2AScanner(t), opts)
		if !errors.Is(err, ErrSSEStreamScanError) || !errors.Is(err, normalize.ErrStreamTailBudget) {
			t.Fatalf("spent tail budget under non-warn action returned %v, want an incomplete-inspection close", err)
		}
		if warned != 0 {
			t.Fatalf("non-warn action reported %d warnings instead of closing", warned)
		}
		if strings.Contains(out.String(), `"done"`) {
			t.Fatal("an event after the budget loss was forwarded")
		}
	})
}

func TestSSEFieldCleanRing_EnforcesPerStreamByteBudget(t *testing.T) {
	dlpRings := make(map[string]*sseFieldCleanRing)
	injRings := make(map[string]*sseFieldCleanRing)
	streamBytes := 0
	const maxBytes = 128 << 10

	// Try to insert 32 keys * 16 distinct 60 KiB values (~30 MiB) across both rings.
	for k := range 32 {
		key := fmt.Sprintf("field_%02d", k)
		for v := range 16 {
			val := fmt.Sprintf("v%02d_%02d_", k, v) + strings.Repeat("x", 60<<10)
			recordSSEFieldCleanRing(dlpRings, key, val, &streamBytes, maxBytes)
			recordSSEFieldCleanRing(injRings, key, val, &streamBytes, maxBytes)
		}
	}
	if streamBytes > maxBytes {
		t.Fatalf("clean-field rings exceeded per-stream byte budget: got %d > %d", streamBytes, maxBytes)
	}
	actual := 0
	for _, m := range []map[string]*sseFieldCleanRing{dlpRings, injRings} {
		for _, r := range m {
			for i := 0; i < r.count; i++ {
				actual += len(r.entries[i])
			}
		}
	}
	if actual != streamBytes || actual > maxBytes {
		t.Fatalf("byte accounting mismatch: tracked=%d actual=%d max=%d", streamBytes, actual, maxBytes)
	}
	// Deleting a key must release its bytes back to the shared budget.
	for key := range dlpRings {
		deleteSSEFieldCleanRing(dlpRings, key, &streamBytes)
	}
	for key := range injRings {
		deleteSSEFieldCleanRing(injRings, key, &streamBytes)
	}
	if streamBytes != 0 {
		t.Fatalf("expected 0 bytes after deleting all rings, got %d", streamBytes)
	}
}
