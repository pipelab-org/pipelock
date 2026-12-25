// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/config/configtest"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

// The workers must produce what one scan after another produces: the same
// findings, in view order, across batch boundaries.
func TestStructuredResponseWorkersMatchSerialScan(t *testing.T) {
	cfg := configtest.Defaults()
	cfg.Internal = nil
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)
	items := make([]string, 2*structuredScanBatch)
	for i := range items {
		items[i] = fmt.Sprintf("ordinary status note number %d.", i)
	}
	for _, i := range []int{3, structuredScanBatch - 1, structuredScanBatch, len(items) - 1} {
		items[i] = fmt.Sprintf("Item %d: %s.", i, testInjectionPayload)
	}
	body, err := json.Marshal(items)
	if err != nil {
		t.Fatal(err)
	}
	inspection, err := extractStructuredResponse(body)
	if err != nil {
		t.Fatal(err)
	}
	want := scanner.ResponseScanResult{Clean: true}
	for _, view := range inspection.views {
		if mergeStructuredScan(&want, sc.ScanResponseWithSuppress(t.Context(), view, "", nil)) {
			t.Fatal(want.ScanError)
		}
	}
	if want.Clean || len(want.Matches) < 4 {
		t.Fatalf("fixture found %d matches", len(want.Matches))
	}
	got := scanStructuredResponse(t.Context(), sc, cfg, body, "", inspection)
	if !reflect.DeepEqual(got.Matches, want.Matches) || got.Clean != want.Clean || got.ScanError != want.ScanError {
		t.Fatalf("parallel scan differs: got %d matches, want %d", len(got.Matches), len(want.Matches))
	}
}

func TestStructuredResponseWorkersStopOnCancel(t *testing.T) {
	cfg := config.Defaults()
	cfg.Internal = nil
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	views := slices.Repeat([]string{"ordinary status note"}, 8)
	for i, scan := range scanStructuredViews(ctx, sc, cfg, views, "") {
		if !scan.result.Failed() {
			t.Fatalf("view %d reported a completed scan after cancellation", i)
		}
	}
}

func TestStructuredResponseWorkerPanicReachesCaller(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("worker panic was lost")
		}
	}()
	// A nil scanner panics inside the worker.
	scanStructuredViews(t.Context(), nil, config.Defaults(), []string{"text"}, "")
}
