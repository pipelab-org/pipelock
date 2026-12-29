// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package session

import (
	"encoding/json"
	"slices"
	"strings"
)

// HostileFindingKind labels evidence that can accompany a hostile observation.
// Wording alone is warning evidence. Policy uses the session's taint level.
type HostileFindingKind string

const (
	// FindingWording comes from scanner.ResponseScanResult.Matches.
	FindingWording HostileFindingKind = "prompt_injection_wording"
	// FindingDLP comes from jsonrpc.ScanVerdict.DLPMatches or A2A DLPFindings.
	FindingDLP HostileFindingKind = "dlp"
	// FindingDLPInformational comes from DLP matches the detector classed as not
	// a secret; see scanner.OnlyNonSecretEvidence.
	FindingDLPInformational HostileFindingKind = "dlp_informational"
	// FindingToolPoisoning comes from the MCP tools/list scanner for a structural
	// fact, such as a confusable name collision. Phrase matches in a listing are
	// FindingWording.
	FindingToolPoisoning HostileFindingKind = "tool_poisoning"
	// FindingToolDrift comes from tools.ToolScanMatch.DriftDetected.
	FindingToolDrift HostileFindingKind = "tool_definition_drift"
	// FindingToolAcknowledgment comes from tools.ToolScanResult.CredentialAckApplied.
	FindingToolAcknowledgment HostileFindingKind = "tool_acknowledgment"
	// FindingURL comes from A2AScanResult.URLFindings.
	FindingURL HostileFindingKind = "url"
	// FindingEntropy comes from A2AScanResult.EntropyFinding.
	FindingEntropy HostileFindingKind = "content_entropy"
	// FindingToolProvenance comes from ProvenanceVerdictToScanVerdict.
	FindingToolProvenance HostileFindingKind = "tool_provenance"
	// FindingAgentCard comes from AgentCardScanResult drift or baseline capacity.
	FindingAgentCard HostileFindingKind = "agent_card"
	// FindingInspectionIncomplete comes from A2A inspection bounds.
	FindingInspectionIncomplete HostileFindingKind = "inspection_incomplete"
	// FindingScanError is retained for recorded state. Response paths no longer
	// produce it: a failed scan blocks delivery, so it is not exposure evidence.
	FindingScanError HostileFindingKind = "scan_error"
	// FindingSSEEventTooLarge is retained for historical recorded state. New
	// blocked SSE events do not count as hostile exposure.
	FindingSSEEventTooLarge HostileFindingKind = "sse_event_too_large"
	// FindingSSEInvalidUTF8 is retained for historical recorded state. New
	// blocked SSE events do not count as hostile exposure.
	FindingSSEInvalidUTF8 HostileFindingKind = "sse_invalid_utf8"
	// FindingUnattributed preserves legacy or aggregate hostile evidence.
	FindingUnattributed HostileFindingKind = "unattributed"
)

// MergeFindingKinds returns a bounded, canonical union. Unknown labels retain
// the fact that evidence exists without pretending its cause is understood.
func MergeFindingKinds(sets ...[]HostileFindingKind) []HostileFindingKind {
	var out []HostileFindingKind
	for _, set := range sets {
		for _, kind := range set {
			switch kind {
			case FindingWording, FindingDLP, FindingDLPInformational, FindingToolPoisoning, FindingToolDrift, FindingToolAcknowledgment,
				FindingURL, FindingEntropy, FindingToolProvenance, FindingAgentCard,
				FindingInspectionIncomplete, FindingScanError, FindingSSEEventTooLarge, FindingSSEInvalidUTF8, FindingUnattributed:
			default:
				kind = FindingUnattributed
			}
			if !slices.Contains(out, kind) {
				out = append(out, kind)
			}
		}
	}
	slices.Sort(out)
	return out
}

// OnlyWordingFindings reports whether every finding is a wording suspicion.
// Unknown kinds count as independent evidence, even before normalization.
func OnlyWordingFindings(kinds []HostileFindingKind) bool {
	if len(kinds) == 0 {
		return false
	}
	for _, kind := range kinds {
		if kind != FindingWording {
			return false
		}
	}
	return true
}

// OnlyContentFindings reports whether every finding is a DLP, URL or entropy
// match: a statement about what content carried rather than an integrity,
// provenance, inspection or unknown cause. Prompt-injection wording is
// excluded: wording alone is handled by OnlyWordingFindings, and wording
// together with a URL, secret or high-entropy value is a mixed event that
// keeps raising the session to hostile. Empty input and unknown kinds return
// false.
func OnlyContentFindings(kinds []HostileFindingKind) bool {
	if len(kinds) == 0 {
		return false
	}
	for _, kind := range kinds {
		switch kind {
		case FindingDLP, FindingDLPInformational, FindingURL, FindingEntropy:
		default:
			return false
		}
	}
	return true
}

// onlyWarningFindings reports whether kinds are warnings under the balanced
// policy: content findings alone, or wording with nothing beside it but
// informational DLP evidence. That evidence cannot enforce anything, so it does
// not turn wording into a mixed event.
func onlyWarningFindings(kinds []HostileFindingKind) bool {
	if OnlyContentFindings(kinds) {
		return true
	}
	return slices.Contains(kinds, FindingDLPInformational) && OnlyWordingFindings(slices.DeleteFunc(slices.Clone(kinds), func(kind HostileFindingKind) bool {
		return kind == FindingDLPInformational
	}))
}

// hostileMatchReason returns a deterministic, non-empty machine label for a
// hostile observation's MatchReason from its canonical finding kinds.
func hostileMatchReason(kinds []HostileFindingKind) string {
	kinds = MergeFindingKinds(kinds)
	if len(kinds) == 0 {
		return string(FindingUnattributed)
	}
	parts := make([]string, len(kinds))
	for i, kind := range kinds {
		parts[i] = string(kind)
	}
	return strings.Join(parts, ",")
}

// HostileFindingKinds returns recorded findings, including conservative recovery
// for in-memory states that predate cause attribution.
func (sr SessionRisk) HostileFindingKinds() []HostileFindingKind {
	kinds := MergeFindingKinds(sr.FindingKinds)
	if len(kinds) == 0 && (sr.PromptHit || sr.Level >= TaintExternalHostile) {
		return []HostileFindingKind{FindingUnattributed}
	}
	return kinds
}

// DescribeFindingKinds names evidence without making a live-session claim.
func DescribeFindingKinds(kinds []HostileFindingKind) string {
	kinds = MergeFindingKinds(kinds)
	if len(kinds) == 0 {
		return ""
	}
	if len(kinds) == 1 && kinds[0] == FindingWording {
		return "prompt-injection wording only"
	}
	labels := make([]string, 0, len(kinds))
	for _, kind := range kinds {
		switch kind {
		case FindingWording:
			labels = append(labels, "prompt-injection wording")
		case FindingDLP:
			labels = append(labels, "DLP")
		case FindingDLPInformational:
			labels = append(labels, "informational DLP")
		case FindingSSEEventTooLarge:
			labels = append(labels, "oversize streaming event")
		case FindingSSEInvalidUTF8:
			labels = append(labels, "invalid UTF-8 in streaming event")
		case FindingUnattributed:
			labels = append(labels, "cause not recorded (older state or aggregate finding)")
		default:
			labels = append(labels, strings.ReplaceAll(string(kind), "_", " "))
		}
	}
	return strings.Join(labels, ", ")
}

// HostileCause explains existing hostile history without predicting a verdict.
func (sr SessionRisk) HostileCause() string {
	kinds := sr.HostileFindingKinds()
	cause := DescribeFindingKinds(kinds)
	if cause == "" {
		return ""
	}
	if len(kinds) == 1 && kinds[0] == FindingUnattributed {
		return "hostile: " + cause
	}
	return "hostile because of " + cause
}

// UnmarshalJSON retains hostile legacy snapshots whose PromptHit did not record
// a cause. It never reconstructs a wording-only cause from the old boolean.
func (sr *SessionRisk) UnmarshalJSON(data []byte) error {
	type plain SessionRisk
	var decoded plain
	if err := json.Unmarshal(data, &decoded); err != nil {
		return err
	}
	*sr = SessionRisk(decoded)
	sr.FindingKinds = sr.HostileFindingKinds()
	if sr.PromptHit {
		sr.Level = maxTaintLevel(sr.Level, TaintExternalHostile)
		sr.Contaminated = true
	}
	return nil
}
