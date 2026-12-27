// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"encoding/json"
	"errors"

	"github.com/luckyPipewrench/pipelock/internal/mcp/jsonrpc"
	"github.com/luckyPipewrench/pipelock/internal/mcp/tools"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
	"github.com/luckyPipewrench/pipelock/internal/session"
)

// sseFindingCause adds runtime attribution without changing the error text or
// the sentinel that controls streaming enforcement.
func sseFindingCause(err error, kinds ...session.HostileFindingKind) error {
	causes := []error{err}
	for _, kind := range session.MergeFindingKinds(kinds) {
		if marker := sseFindingMarkers[kind]; marker != nil {
			causes = append(causes, marker)
		}
	}
	return &sseFindingCauseError{error: err, causes: causes}
}

type sseFindingCauseError struct {
	error
	causes []error
}

func (e *sseFindingCauseError) Unwrap() []error { return e.causes }

// These are the causes produced by A2ATaintFindingKinds and the generic SSE
// wording/DLP scans. Framing findings retain their existing public sentinels.
var sseFindingMarkers = map[session.HostileFindingKind]error{
	session.FindingWording:              errors.New(string(session.FindingWording)),
	session.FindingDLP:                  errors.New(string(session.FindingDLP)),
	session.FindingDLPInformational:     errors.New(string(session.FindingDLPInformational)),
	session.FindingURL:                  errors.New(string(session.FindingURL)),
	session.FindingEntropy:              errors.New(string(session.FindingEntropy)),
	session.FindingInspectionIncomplete: errors.New(string(session.FindingInspectionIncomplete)),
	session.FindingUnattributed:         errors.New(string(session.FindingUnattributed)),
}

// dlpFindingKind keeps matches that are not a secret apart from the rest, so
// they never count as independent evidence beside prompt-injection wording.
func dlpFindingKind(matches []scanner.TextDLPMatch) session.HostileFindingKind {
	if scanner.OnlyNonSecretEvidence(matches) {
		return session.FindingDLPInformational
	}
	return session.FindingDLP
}

// SSETaintFindingKinds reads structured causes from stream findings, including
// joined warn callbacks. It never derives a cause from error text.
func SSETaintFindingKinds(err error) []session.HostileFindingKind {
	var kinds []session.HostileFindingKind
	for kind, marker := range sseFindingMarkers {
		if errors.Is(err, marker) {
			kinds = append(kinds, kind)
		}
	}
	// Event framing failures are enforced before the affected event is emitted:
	// block terminates the stream and warn drops the event before continuing.
	// Keep their sentinels in the returned error for audit/receipt evidence, but
	// don't treat an undelivered event as hostile exposure.
	return session.MergeFindingKinds(kinds)
}

// ResponseTaintFindingKinds preserves the scanner's cause fields. Synthetic
// A2A matches carry explicit metadata rather than masquerading as wording.
func ResponseTaintFindingKinds(verdict jsonrpc.ScanVerdict) []session.HostileFindingKind {
	var kinds []session.HostileFindingKind
	if len(verdict.TaintFindingKinds) > 0 {
		for _, kind := range verdict.TaintFindingKinds {
			kinds = append(kinds, session.HostileFindingKind(kind))
		}
	} else if len(verdict.Matches) > 0 {
		kinds = append(kinds, session.FindingWording)
	}
	if len(verdict.DLPMatches) > 0 {
		kinds = append(kinds, dlpFindingKind(verdict.DLPMatches))
	}
	// A DLP pass that hit an inspection limit did not read all of the
	// content. Carry that as its own cause so a DLP-only warning never
	// stands in for an incomplete inspection.
	if scanner.HasInspectionLimit(verdict.DLPMatches) {
		kinds = append(kinds, session.FindingInspectionIncomplete)
	}
	for _, finding := range verdict.ToolFindings {
		if len(finding.Matches) > 0 {
			kinds = append(kinds, session.FindingWording)
		}
		kinds = append(kinds, toolPoisonFindingKinds(finding.ToolPoison)...)
		if len(finding.Matches) == 0 && len(finding.ToolPoison) == 0 && len(verdict.TaintFindingKinds) == 0 {
			kinds = append(kinds, session.FindingUnattributed)
		}
	}
	if !verdict.Clean && len(kinds) == 0 {
		kinds = append(kinds, session.FindingUnattributed)
	}
	return session.MergeFindingKinds(kinds)
}

// A2ATaintFindingKinds uses the independent A2A finding fields, never Reason text.
func A2ATaintFindingKinds(result A2AScanResult) []session.HostileFindingKind {
	var kinds []session.HostileFindingKind
	if len(result.InjectFindings) > 0 {
		kinds = append(kinds, session.FindingWording)
	}
	if len(result.DLPFindings) > 0 {
		kinds = append(kinds, dlpFindingKind(result.DLPFindings))
	}
	if len(result.URLFindings) > 0 {
		kinds = append(kinds, session.FindingURL)
	}
	if result.EntropyFinding != nil {
		kinds = append(kinds, session.FindingEntropy)
	}
	if result.BudgetExceeded || result.InspectionIncomplete {
		kinds = append(kinds, session.FindingInspectionIncomplete)
	}
	if !result.Clean && len(kinds) == 0 {
		kinds = append(kinds, session.FindingUnattributed)
	}
	return session.MergeFindingKinds(kinds)
}

func taintFindingLabels(kinds []session.HostileFindingKind) []string {
	var labels []string
	for _, kind := range kinds {
		labels = append(labels, string(kind))
	}
	return labels
}

// toolPoisonFindingKinds attributes tool-poison findings to their real cause.
// A phrase match, whether in a description, a parameter name or a bundle rule,
// is wording: suspicion that never proves the server tampered with anything,
// so it cannot latch hostile taint. Only a structural fact, such as a
// confusable name collision, keeps the tool-poisoning cause.
func toolPoisonFindingKinds(names []string) []session.HostileFindingKind {
	var kinds []session.HostileFindingKind
	for _, name := range names {
		if tools.IsPhraseOnlyToolFinding(name) {
			kinds = append(kinds, session.FindingWording)
		} else {
			kinds = append(kinds, session.FindingToolPoisoning)
		}
	}
	return kinds
}

func toolTaintFindingKinds(result tools.ToolScanResult, poisoned, acknowledged bool) []session.HostileFindingKind {
	var kinds []session.HostileFindingKind
	if poisoned {
		for _, finding := range result.Matches {
			if len(finding.Injection) > 0 {
				kinds = append(kinds, session.FindingWording)
			}
			kinds = append(kinds, toolPoisonFindingKinds(finding.ToolPoison)...)
			if finding.DriftDetected {
				kinds = append(kinds, session.FindingToolDrift)
			}
			if finding.CredentialAck != "" && finding.CredentialAck != tools.CredentialAckAcknowledged {
				kinds = append(kinds, session.FindingToolAcknowledgment)
			}
		}
		if len(kinds) == 0 {
			kinds = append(kinds, session.FindingUnattributed)
		}
	}
	if acknowledged {
		kinds = append(kinds, session.FindingToolAcknowledgment)
	}
	return session.MergeFindingKinds(kinds)
}

// mcpResponseIsWordingOnly reports a tool result refused only for
// prompt-injection wording: wording matches, no enforcing inbound DLP, no
// scan error, and taint findings, if any, that are all wording.
func mcpResponseIsWordingOnly(verdict jsonrpc.ScanVerdict) bool {
	if len(verdict.Matches) == 0 || verdict.Error != "" || len(verdict.ToolFindings) > 0 {
		return false
	}
	if len(verdict.DLPMatches) > 0 && !scanner.OnlyInformational(verdict.DLPMatches) {
		return false
	}
	if len(verdict.TaintFindingKinds) == 0 {
		return true
	}
	// Informational card-number observations carry no signal of their own;
	// drop their DLP kind so explicit A2A kinds classify like generic ones.
	var kinds []session.HostileFindingKind
	for _, kind := range ResponseTaintFindingKinds(verdict) {
		if (kind == session.FindingDLP || kind == session.FindingDLPInformational) && scanner.OnlyInformational(verdict.DLPMatches) {
			continue
		}
		kinds = append(kinds, kind)
	}
	return session.OnlyWordingFindings(kinds)
}

// toolsListResultHasOnlyTools reports a tools/list response whose result
// object holds nothing but the tools array and an optional pagination cursor.
func toolsListResultHasOnlyTools(line []byte) bool {
	var msg struct {
		Result map[string]json.RawMessage `json:"result"`
	}
	if err := json.Unmarshal(line, &msg); err != nil || msg.Result == nil {
		return false
	}
	for key := range msg.Result {
		if key != "tools" && key != "nextCursor" {
			return false
		}
	}
	_, ok := msg.Result["tools"]
	return ok
}
