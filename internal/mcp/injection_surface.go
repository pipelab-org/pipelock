// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"bytes"
	"encoding/json"
	"slices"

	"github.com/luckyPipewrench/pipelock/internal/mcp/tools"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

// toolsListRecoveryAssessment combines the envelope assessment of a tools/list
// response with the assessment of its tool descriptions. Descriptions are a
// separately selectable surface, so an envelope assessed benign must not earn
// clean credit for descriptions that were off, warned or unassessed. A list
// with no definitions earns nothing either.
func toolsListRecoveryAssessment(envelope scanner.InjectionAssessment, result tools.ToolScanResult) scanner.InjectionAssessment {
	if !result.IsToolsList {
		return envelope
	}
	if len(result.ToolDefs) == 0 && result.Assessment.Status == scanner.AssessmentNotAssessed {
		// An empty inventory has no descriptions to vouch for it. Its
		// envelope can reach here assessed (header-contract-only scanning
		// sends tools/list through the general response path), but a
		// tools/list never earns clean credit.
		return scanner.InjectionAssessment{Status: scanner.AssessmentNotAssessed}
	}
	merged := envelope.Merge(result.Assessment)
	if !merged.IsBenign() && merged.InspectionCompleted() {
		// No wording rule vouched for the descriptions.
		return scanner.InjectionAssessment{Checker: merged.Checker, Status: scanner.AssessmentNotAssessed}
	}
	return merged
}

// carriesToolsList reports whether line is a tools/list response, or a batch
// holding one.
func carriesToolsList(line []byte) bool {
	if !bytes.HasPrefix(bytes.TrimSpace(line), []byte("[")) {
		return isToolsListResponse(line)
	}
	var batch []json.RawMessage
	return json.Unmarshal(line, &batch) == nil && slices.ContainsFunc(batch, func(item json.RawMessage) bool { return isToolsListResponse(item) })
}
