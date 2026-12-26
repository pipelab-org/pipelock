// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package tools

import (
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

func TestDefinitionRefusalEpochAndRecovery(t *testing.T) {
	const (
		name     = "catalog"
		approved = `[{"name":"catalog","inputSchema":{"type":"object"}}]`
		changed  = `[{"name":"catalog","inputSchema":{"type":"object","additionalProperties":false}}]`
	)
	baseline := NewToolBaseline()
	cfg := &ToolScanConfig{Action: config.ActionBlock, DetectDrift: true, Baseline: baseline}
	sc := testScanner(t)
	scan := func(definitions string) ToolScanResult {
		t.Helper()
		return ScanTools(makeToolsResponse(definitions), sc, cfg)
	}
	if !scan(approved).Clean || scan(changed).Clean || cfg.RefusalForCall(name) != DefinitionDriftRefused {
		t.Fatal("a refused definition did not hold the call")
	}
	for _, variant := range []string{"Catalog", " catalog", "catalog "} {
		if got := cfg.RefusalForCall(variant); got != "" {
			t.Fatalf("name variant %q = %q, want an independent name", variant, got)
		}
	}

	// Clean scanner output alone cannot clear a refusal. A later refusal
	// supersedes the recovery even if the older clean response is delivered.
	recovery := cfg.BeginDefinitionRecovery()
	restored := scan(approved)
	if !restored.Clean || cfg.RefusalForCall(name) != DefinitionDriftRefused {
		t.Fatal("scanning a corrected definition released the hold before delivery was admitted")
	}
	var wg sync.WaitGroup
	wg.Go(func() {
		for range 20 {
			if cfg.RefusalForCall(name) != DefinitionDriftRefused {
				t.Error("a held call was admitted during a list evaluation")
			}
		}
	})
	if scan(changed).Clean {
		t.Fatal("later changed definition was accepted")
	}
	wg.Wait()
	recovery.Confirm(restored.ToolDefs, restored.ToolNames, false)
	if got := cfg.RefusalForCall(name); got != DefinitionDriftRefused {
		t.Fatalf("stale clear replaced a newer refusal: %q", got)
	}

	epoch := baseline.DriftEpoch()
	if !baseline.ResetDriftStateAtEpoch(epoch) || cfg.RefusalForCall(name) != "" {
		t.Fatal("operator reset did not clear the refusal")
	}
	stale := *cfg
	stale.ExpectedDriftEpoch = &epoch
	if got := ScanTools(makeToolsResponse(changed), sc, &stale); got.ResourceLimit == "" || cfg.RefusalForCall(name) != "" {
		t.Fatalf("old-epoch listing affected the new epoch: %+v", got)
	}
}

func TestDefinitionRefusalCapacityPreservesKnownTools(t *testing.T) {
	baseline := NewToolBaseline()
	cfg := &ToolScanConfig{Action: config.ActionBlock, DetectDrift: true, Baseline: baseline}
	baseline.CheckAndUpdate("approved", "approved hash")
	for i := range maxBaselineTools + 1 {
		baseline.EvaluateDefinition(DefinitionEvaluation{
			Name: strconv.Itoa(i), RejectedByScan: true, trackRefusal: true,
		})
	}
	for name, want := range map[string]DefinitionRefusal{
		"0": DefinitionScanRefused, strconv.Itoa(maxBaselineTools): DefinitionRefusalLimit, "approved": "",
	} {
		if got := cfg.RefusalForCall(name); got != want {
			t.Errorf("%q refusal = %q, want %q", name, got, want)
		}
	}
}

func TestDefinitionRefusalCompleteInventoryRecovery(t *testing.T) {
	const name = "status"
	baseline := NewToolBaseline()
	cfg := &ToolScanConfig{Action: config.ActionBlock, DetectDrift: true, Baseline: baseline}
	recovery := cfg.BeginDefinitionRecovery()
	refused := recovery.InspectListing(makeToolsResponse(`[{"title":"Status"}]`))
	refused.Refuse(nil, nil)
	for _, tc := range []struct {
		name     string
		recovery DefinitionRecovery
		complete bool
		want     DefinitionRefusal
	}{
		{name: "older complete listing", recovery: recovery, complete: true, want: DefinitionInventoryUnreadable},
		{name: "first page", recovery: cfg.BeginDefinitionRecovery(), want: DefinitionInventoryUnreadable},
		{name: "final continuation", recovery: cfg.BeginDefinitionRecovery(), want: DefinitionInventoryUnreadable},
		{name: "complete replacement", recovery: cfg.BeginDefinitionRecovery(), complete: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var readers sync.WaitGroup
			readers.Go(func() {
				for range 20 {
					got := cfg.RefusalForCall(name)
					if got != DefinitionInventoryUnreadable && got != tc.want {
						t.Errorf("concurrent hold = %q", got)
					}
				}
			})
			tc.recovery.Confirm(nil, nil, tc.complete)
			readers.Wait()
			if got := cfg.RefusalForCall(name); got != tc.want {
				t.Errorf("hold = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestDefinitionRecoveryCompletePageCursor(t *testing.T) {
	cfg := &ToolScanConfig{Action: config.ActionBlock, DetectDrift: true, Baseline: NewToolBaseline()}
	for _, tc := range []struct {
		name, cursor string
		want         bool
	}{
		{name: "absent", want: true},
		{name: "null", cursor: `,"nextCursor":null`, want: true},
		{name: "empty string", cursor: `,"nextCursor":""`},
		{name: "string", cursor: `,"nextCursor":"2"`},
		{name: "number", cursor: `,"nextCursor":0`},
		{name: "object", cursor: `,"nextCursor":{}`},
		{name: "alias", cursor: `,"NextCursor":"2"`},
		{name: "alias before null", cursor: `,"NextCursor":"2","nextCursor":null`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			line := []byte(`{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"read_issue"}]` + tc.cursor + `}}`)
			if got := cfg.BeginDefinitionRecovery().InspectListing(line).CompletePage; got != tc.want {
				t.Errorf("complete page = %t, want %t", got, tc.want)
			}
		})
	}
}

func TestDefinitionRefusalErrorReply(t *testing.T) {
	const (
		envelope  = `{"jsonrpc":"2.0","id":1,`
		errorObj  = `{"code":-32603,"message":"Catalog unavailable"}`
		errorOnly = `"error":` + errorObj
		catalog   = "catalog"
		status    = "status"
	)
	for _, tc := range []struct {
		name, reply string
		prior, want DefinitionRefusal
	}{
		{name: "error only", reply: envelope + errorOnly + `}`},
		{name: "null result", reply: envelope + errorOnly + `,"result":null}`},
		{name: "error data", reply: envelope + `"error":{"code":-32603,"message":"Catalog unavailable","data":{"tools":[{"name":"catalog"}],"total":1e400}}}`},
		{name: "named hold", reply: envelope + errorOnly + `}`, prior: DefinitionDriftRefused, want: DefinitionDriftRefused},
		{name: "inventory hold", reply: envelope + errorOnly + `}`, prior: DefinitionInventoryUnreadable, want: DefinitionInventoryUnreadable},
		{name: "mixed reply", reply: envelope + errorOnly + `,"result":{"tools":[{"name":"catalog"}]}}`, want: DefinitionInventoryUnreadable},
		{name: "duplicate result", reply: envelope + `"result":null,"result":null,` + errorOnly + `}`, want: DefinitionInventoryUnreadable},
		{name: "duplicate error", reply: envelope + errorOnly + `,` + errorOnly + `}`, want: DefinitionInventoryUnreadable},
		{name: "duplicate tools", reply: envelope + `"result":{"tools":[],"tools":[]}}`, want: DefinitionInventoryUnreadable},
		{name: "result alias", reply: envelope + errorOnly + `,"Result":null}`, want: DefinitionInventoryUnreadable},
		{name: "error alias", reply: envelope + `"Error":` + errorObj + `}`, want: DefinitionInventoryUnreadable},
		{name: "tools alias", reply: envelope + `"result":{"Tools":[]}}`, want: DefinitionInventoryUnreadable},
		{name: "null error", reply: envelope + `"error":null}`, want: DefinitionInventoryUnreadable},
		{name: "wrong error type", reply: envelope + `"error":[]}`, want: DefinitionInventoryUnreadable},
		{name: "missing error members", reply: envelope + `"error":{}}`, want: DefinitionInventoryUnreadable},
		{name: "missing id", reply: `{"jsonrpc":"2.0",` + errorOnly + `}`, want: DefinitionInventoryUnreadable},
		{name: "malformed response", reply: envelope + errorOnly, want: DefinitionInventoryUnreadable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			baseline := NewToolBaseline()
			cfg := &ToolScanConfig{Action: config.ActionBlock, DetectDrift: true, Baseline: baseline}
			switch tc.prior {
			case DefinitionDriftRefused:
				baseline.holdDefinitionLocked(catalog, false, tc.prior)
			case DefinitionInventoryUnreadable:
				cfg.BeginDefinitionRecovery().InspectListing(makeToolsResponse(`[{}]`)).Refuse(nil, nil)
			}
			generation := baseline.refusalGeneration
			listing := cfg.BeginDefinitionRecovery().InspectListing([]byte(tc.reply))
			if listing.CanRecover() || listing.CompletePage {
				t.Fatal("error or ambiguous reply was eligible for inventory recovery")
			}
			listing.Refuse(nil, nil)
			if tc.prior != "" && baseline.refusalGeneration != generation {
				t.Fatal("error reply changed the generation of an existing hold")
			}
			wantStatus := tc.want
			if tc.want == DefinitionDriftRefused {
				wantStatus = ""
			}
			for name, want := range map[string]DefinitionRefusal{catalog: tc.want, status: wantStatus} {
				if got := cfg.RefusalForCall(name); got != want {
					t.Errorf("%q hold = %q, want %q", name, got, want)
				}
			}
		})
	}
}

func TestDefinitionRecoveryInspectListing(t *testing.T) {
	const approved = `{"name":"catalog","inputSchema":{"type":"object"}}`
	for _, tc := range []struct {
		name, reply string
		duplicate   bool
	}{
		{name: "invalid JSON", reply: `{"jsonrpc":`},
		{name: "wrong result shape", reply: `{"jsonrpc":"2.0","id":1,"result":[]}`},
		{name: "non-object tool", reply: string(makeToolsResponse(`[42]`))},
		{name: "aliased name", reply: string(makeToolsResponse(`[{"name":"catalog","Name":"status"}]`))},
		{name: "missing name", reply: string(makeToolsResponse(`[{"title":"Catalog"}]`))},
		{name: "empty name", reply: string(makeToolsResponse(`[{"name":""}]`))},
		{name: "non-string name", reply: string(makeToolsResponse(`[{"name":42}]`))},
		{name: "duplicate name", reply: string(makeToolsResponse("[" + approved + "," + approved + "]")), duplicate: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &ToolScanConfig{Action: config.ActionBlock, DetectDrift: true, Baseline: NewToolBaseline()}
			if !ScanTools(makeToolsResponse("["+approved+"]"), testScanner(t), cfg).Clean {
				t.Fatal("could not establish approved definition")
			}
			listing := cfg.BeginDefinitionRecovery().InspectListing([]byte(tc.reply))
			if listing.CompletePage || listing.CanRecover() != tc.duplicate {
				t.Fatalf("listing eligibility: complete=%t recoverable=%t", listing.CompletePage, listing.CanRecover())
			}
			listing.Refuse(nil, nil)
			catalog, status := DefinitionInventoryUnreadable, DefinitionInventoryUnreadable
			if tc.duplicate {
				catalog, status = DefinitionInventoryRefused, ""
			}
			for name, want := range map[string]DefinitionRefusal{"catalog": catalog, "status": status} {
				if got := cfg.RefusalForCall(name); got != want {
					t.Errorf("hold for %q = %q, want %q", name, got, want)
				}
			}
		})
	}
}

func TestDefinitionRecoveryStaleEpochCannotHold(t *testing.T) {
	baseline := NewToolBaseline()
	epoch := baseline.DriftEpoch()
	cfg := &ToolScanConfig{Action: config.ActionBlock, DetectDrift: true, Baseline: baseline, ExpectedDriftEpoch: &epoch}
	reply := makeToolsResponse(`[{"name":"catalog"}]`)
	pending := cfg.BeginDefinitionRecovery().InspectListing(reply)
	if !pending.CanRecover() || !baseline.ResetDriftStateAtEpoch(epoch) {
		t.Fatal("could not create a listing from an old epoch")
	}
	stale := cfg.BeginDefinitionRecovery().InspectListing(reply)
	if stale.CanRecover() {
		t.Fatal("started recovery with a stale expected epoch")
	}
	stale.Refuse(nil, nil)
	pending.Refuse(nil, nil)
	for _, name := range []string{"catalog", "status"} {
		if got := cfg.RefusalForCall(name); got != "" {
			t.Errorf("old response held %q after reset: %q", name, got)
		}
	}
}

func TestDefinitionInventoryMissingTools(t *testing.T) {
	cfg := &ToolScanConfig{Action: config.ActionBlock, DetectDrift: true, Baseline: NewToolBaseline()}
	sc := testScanner(t)
	for _, body := range []string{`{}`, `null`, `{"nextCursor":"page-two"}`} {
		reply := []byte(`{"jsonrpc":"2.0","id":1,"result":` + body + `}`)
		result := ScanToolsForMethod(reply, sc, cfg, "tools/list")
		if !result.Clean || result.IsToolsList {
			t.Fatalf("absent inventory %s = %+v", body, result)
		}
		listing := cfg.BeginDefinitionRecovery().InspectListing(reply)
		listing.Refuse(nil, nil)
		if listing.CanRecover() || cfg.RefusalForCall("catalog") != "" {
			t.Fatalf("absent inventory %s changed tool hold state", body)
		}
	}
}

func TestDefinitionBaselineCapacityRetainsMatches(t *testing.T) {
	const baselineName = "catalog"
	baseline := NewToolBaseline()
	sc := testScanner(t)
	cfg := &ToolScanConfig{Action: config.ActionBlock, DetectDrift: true, Baseline: baseline}
	approved := makeToolsResponse(`[{"name":"catalog","inputSchema":{"type":"object"}}]`)
	if !ScanTools(approved, sc, cfg).Clean {
		t.Fatal("could not establish approved definition")
	}
	for i := range maxBaselineTools - 2 {
		baseline.CheckAndUpdate(strconv.Itoa(i), "approved")
	}
	// A competing listing fills the last slot after the capacity precheck.
	fill := sync.OnceFunc(func() { baseline.CheckAndUpdate("competing", "approved") })
	cfg.Now = func() time.Time {
		fill()
		return time.Unix(1, 0)
	}
	reply := makeToolsResponse(`[{"name":"catalog","inputSchema":{"type":"object","additionalProperties":false}},{"name":"overflow"}]`)
	got := ScanTools(reply, sc, cfg)
	if got.Clean || got.ResourceLimit != "tool_definition_baseline_capacity" || len(got.Matches) != 1 ||
		got.Matches[0].ToolName != baselineName || !got.Matches[0].DriftDetected {
		t.Fatalf("capacity result lost the drift finding: %+v", got)
	}
}
