// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package tools

import (
	"crypto/sha256"
	"encoding/json"
	"slices"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/jsonscan"
	"github.com/luckyPipewrench/pipelock/internal/mcp/jsonrpc"
	"github.com/luckyPipewrench/pipelock/internal/mcp/provenance"
	"github.com/luckyPipewrench/pipelock/internal/mcp/transport"
)

// DefinitionRefusal identifies why a previously inspected tool cannot be called.
type DefinitionRefusal string

type definitionRefusalEntry struct {
	reason     DefinitionRefusal
	generation uint64
}

const (
	DefinitionDriftRefused        DefinitionRefusal = "tool_definition_drift"
	DefinitionNewWithheld         DefinitionRefusal = "tool_new_withheld"
	DefinitionScanRefused         DefinitionRefusal = "tool_poisoning"
	DefinitionInventoryUnreadable DefinitionRefusal = "tool_inventory_unreadable"
	DefinitionInventoryRefused    DefinitionRefusal = "tool_inventory_refused"
	DefinitionRefusalLimit        DefinitionRefusal = "tool_definition_baseline_capacity"
)

// TracksDefinitionRefusals reports whether an evaluated definition can hold calls.
func (c *ToolScanConfig) TracksDefinitionRefusals() bool {
	return c != nil && c.DetectDrift && c.Action == config.ActionBlock && !c.HeaderContractsOnly
}

// RefusalForCall checks definition trust independently of client inventory.
func (c *ToolScanConfig) RefusalForCall(name string) DefinitionRefusal {
	if !c.TracksDefinitionRefusals() {
		return ""
	}
	baseline := c.DriftBaseline
	if baseline == nil {
		baseline = c.Baseline
	}
	if baseline == nil {
		return ""
	}
	return baseline.definitionRefusal(name)
}

func (tb *ToolBaseline) definitionRefusal(name string) DefinitionRefusal {
	tb.mu.Lock()
	defer tb.mu.Unlock()
	if tb.unreadableInventory != 0 {
		return DefinitionInventoryUnreadable
	}
	if name == "" {
		return ""
	}
	if reason := tb.refusedKnown[name].reason; reason != "" {
		return reason
	}
	if len(tb.refusedUnknown) != 0 {
		if reason := tb.refusedUnknown[sha256.Sum256([]byte(name))].reason; reason != "" {
			return reason
		}
	}
	if _, known := tb.hashes[name]; !known && tb.refusalCapacityReached {
		return DefinitionRefusalLimit
	}
	return ""
}

// Update refusal and drift trust in the same critical section. Diagnostic
// rejection fingerprints have different semantics and cannot authorize calls.
func (tb *ToolBaseline) recordDefinitionRefusalLocked(in DefinitionEvaluation, known bool, result DriftEvaluation) {
	var reason DefinitionRefusal
	switch {
	case in.RejectedByScan:
		reason = DefinitionScanRefused
	case slices.Contains(result.Cues, DriftCueNewTool):
		reason = DefinitionNewWithheld
	case len(result.Cues) != 0:
		reason = DefinitionDriftRefused
	}
	if reason == "" {
		return
	}
	tb.holdDefinitionLocked(in.Name, known, reason)
}

func (tb *ToolBaseline) holdDefinitionLocked(name string, known bool, reason DefinitionRefusal) {
	tb.refusalGeneration++
	entry := definitionRefusalEntry{reason: reason, generation: tb.refusalGeneration}
	if known {
		// Every key already belongs to the bounded drift baseline.
		if tb.refusedKnown == nil {
			tb.refusedKnown = make(map[string]definitionRefusalEntry)
		}
		tb.refusedKnown[name] = entry
		return
	}
	key := sha256.Sum256([]byte(name))
	if _, tracked := tb.refusedUnknown[key]; !tracked && len(tb.refusedUnknown) >= maxBaselineTools {
		// Keep existing holds. Without a slot, an absent name is ambiguous
		// until a clean definition is admitted or the operator resets trust.
		tb.refusalCapacityReached = true
		return
	}
	if tb.refusedUnknown == nil {
		tb.refusedUnknown = make(map[[32]byte]definitionRefusalEntry)
	}
	tb.refusedUnknown[key] = entry
}

// DefinitionRecovery snapshots the refusals a subsequent clean inventory can
// supersede once admitted for delivery. A new refusal for the same name or an
// operator reset invalidates that recovery.
type DefinitionRecovery struct {
	baseline    *ToolBaseline
	epoch       uint64
	generation  uint64
	HasRefusals bool
}

// BeginDefinitionRecovery records the state before scanning a visible listing.
func (c *ToolScanConfig) BeginDefinitionRecovery() DefinitionRecovery {
	if !c.TracksDefinitionRefusals() || c.ContractDiscovery {
		return DefinitionRecovery{}
	}
	baseline := c.DriftBaseline
	if baseline == nil {
		baseline = c.Baseline
	}
	if baseline == nil {
		return DefinitionRecovery{}
	}
	baseline.mu.Lock()
	defer baseline.mu.Unlock()
	if c.ExpectedDriftEpoch != nil && baseline.driftEpoch != *c.ExpectedDriftEpoch {
		return DefinitionRecovery{}
	}
	return DefinitionRecovery{
		baseline: baseline, epoch: baseline.driftEpoch, generation: baseline.refusalGeneration,
		HasRefusals: baseline.unreadableInventory != 0 || len(baseline.refusedKnown)+len(baseline.refusedUnknown) != 0,
	}
}

// Confirm clears earlier refusals for definitions in a clean list admitted for delivery.
// A failed write does not undo the evaluation. Duplicate names cannot establish
// which definition should clear a refusal.
func (r DefinitionRecovery) Confirm(defs []ToolDef, deliveredNames []string, complete bool) {
	tb := r.baseline
	if tb == nil {
		return
	}
	counts := make(map[string]int, len(defs))
	for _, def := range defs {
		counts[def.Name]++
	}
	delivered := make(map[string]bool, len(deliveredNames))
	for _, name := range deliveredNames {
		delivered[name] = true
	}
	tb.mu.Lock()
	defer tb.mu.Unlock()
	if tb.driftEpoch != r.epoch {
		return
	}
	if complete && tb.unreadableInventory <= r.generation {
		tb.unreadableInventory = 0
	}
	for _, def := range defs {
		if counts[def.Name] != 1 || !delivered[def.Name] {
			continue
		}
		key := sha256.Sum256([]byte(def.Name))
		known, unknown := tb.refusedKnown[def.Name], tb.refusedUnknown[key]
		generation := max(known.generation, unknown.generation)
		if generation == 0 || generation > r.generation {
			continue
		}
		if tb.hashes[def.Name] == hashTool(def) {
			delete(tb.refusedKnown, def.Name)
			delete(tb.refusedUnknown, key)
		}
	}
}

// DefinitionListing captures which names and definitions were approved before a
// tracked list was scanned. Scanner-side drift updates cannot approve a refusal.
type DefinitionListing struct {
	recovery     DefinitionRecovery
	changed      map[string]bool
	noInventory  bool
	CompletePage bool
}

// InspectListing compares the raw, unambiguous inventory with the drift baseline.
// It reads names independently of the rest of each definition, so other malformed
// fields can be attributed to an identifiable tool.
func (r DefinitionRecovery) InspectListing(line []byte) DefinitionListing {
	l := DefinitionListing{recovery: r}
	if r.baseline == nil || jsonrpc.ValidateMessageKeys(line) != nil {
		return l
	}
	var rpc jsonrpc.RPCResponse
	if json.Unmarshal(line, &rpc) != nil {
		return l
	}
	if len(rpc.Error) != 0 {
		l.noInventory = transport.IsValidatedErrorReplyWithoutResult(line)
		return l
	}
	switch ClassifyToolsListResult(rpc.Result) {
	case ToolsListAbsent:
		// A valid empty result omits the inventory. A non-object result
		// other than null cannot establish that the inventory was omitted.
		l.noInventory = len(rpc.Result) != 0 && (rpc.Result[0] == '{' || string(rpc.Result) == jsonrpc.Null)
		return l
	case ToolsListMalformed:
		return l
	}
	var page struct {
		Tools      []json.RawMessage `json:"tools"`
		NextCursor json.RawMessage   `json:"nextCursor"`
	}
	if json.Unmarshal(rpc.Result, &page) != nil {
		return l
	}
	definitions := make(map[string]json.RawMessage, len(page.Tools))
	unique := true
	for _, raw := range page.Tools {
		var fields map[string]json.RawMessage
		if json.Unmarshal(raw, &fields) != nil {
			return l
		}
		if jsonscan.HasKeyAlias(fields, "name") {
			return l
		}
		var name string
		if json.Unmarshal(fields["name"], &name) != nil || name == "" {
			return l
		}
		if _, duplicate := definitions[name]; duplicate {
			unique = false
			raw = nil
		}
		definitions[name] = raw
	}

	tb := r.baseline
	// Match the scanner's capacity guard: names outside the existing
	// baseline are already unapproved and need no digest work.
	approved := make(map[string]string, len(definitions))
	tb.mu.Lock()
	for name := range definitions {
		approved[name] = tb.hashes[name]
	}
	tb.mu.Unlock()

	l.changed = make(map[string]bool, len(definitions))
	for name, raw := range definitions {
		hash := approved[name]
		l.changed[name] = hash == "" || len(raw) == 0 || provenance.ToolDigestRaw(raw) != hash
	}
	l.CompletePage = unique && (len(page.NextCursor) == 0 || string(page.NextCursor) == jsonrpc.Null)
	return l
}

// CanRecover reports whether the reply carried an unambiguous inventory.
func (l DefinitionListing) CanRecover() bool {
	return l.changed != nil
}

// Refuse records an upstream inventory denial, independently of whether the
// scanner reached per-definition drift evaluation.
func (l DefinitionListing) Refuse(matches []ToolScanMatch, refused map[string]DefinitionRefusal) {
	l.refuse(matches, refused, true)
}

// RefuseNamed records individual scanner findings and filtered definitions.
func (l DefinitionListing) RefuseNamed(matches []ToolScanMatch, refused map[string]DefinitionRefusal) {
	l.refuse(matches, refused, false)
}

func (l DefinitionListing) refuse(matches []ToolScanMatch, refused map[string]DefinitionRefusal, whole bool) {
	r := l.recovery
	tb := r.baseline
	if tb == nil || l.noInventory {
		return
	}
	for _, match := range matches {
		if refused == nil {
			refused = make(map[string]DefinitionRefusal, len(matches))
		}
		reason := DefinitionScanRefused
		if len(match.Injection)+len(match.ToolPoison) == 0 {
			switch {
			case slices.Contains(match.DriftCues, DriftCueNewTool):
				reason = DefinitionNewWithheld
			case match.DriftDetected:
				reason = DefinitionDriftRefused
			}
		}
		refused[match.ToolName] = reason
	}

	tb.mu.Lock()
	defer tb.mu.Unlock()
	if tb.driftEpoch != r.epoch {
		return
	}
	if l.changed == nil {
		tb.refusalGeneration++
		tb.unreadableInventory = tb.refusalGeneration
		return
	}
	for name, changed := range l.changed {
		reason := refused[name]
		if reason == "" && whole && changed {
			reason = DefinitionInventoryRefused
		}
		if reason != "" {
			_, known := tb.hashes[name]
			tb.holdDefinitionLocked(name, known, reason)
		}
	}
}
