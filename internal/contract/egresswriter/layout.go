// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package egresswriter

import "github.com/luckyPipewrench/pipelock/internal/egressevidence"

// The on-disk layout shared by the live writers and the offline report.
const (
	// ReportDirName holds closing reports under the flight-recorder directory.
	ReportDirName = "egress-evidence"
	// RecorderDirName, under ReportDirName, holds MCP runs recorded beside a
	// v3 receipt stream.
	RecorderDirName = "recorder"
	// ReportFileSuffix ends every closing report's filename.
	ReportFileSuffix = "last-report.json"
	// ReportFileWebSocket and ReportFileHTTPProxy are the closing reports of
	// those listeners. The reverse proxy's is ReportFileSuffix alone.
	ReportFileWebSocket = "websocket-" + ReportFileSuffix
	ReportFileHTTPProxy = "http-proxy-" + ReportFileSuffix

	SessionReverseProxy = "egress"
	SessionWebSocket    = "egress-ws"
	SessionHTTPProxy    = "egress-http"
)

// SessionMCP returns the recorder session base for one MCP transport.
func SessionMCP(mode egressevidence.Transport) string {
	return SessionReverseProxy + "-" + string(mode)
}

// Report statuses. Only a closed run whose records were read back and whose
// checks were all covered can leave StatusUnverified.
const (
	StatusUnverified        = "unverified"
	StatusCheckedNoFindings = "checked_no_findings"
	StatusFindings          = "findings"
)

// Reasons explain an unverified report. Coverage gaps add their own
// egressevidence.CoverageReason values to the same list.
const (
	ReasonRunOpen             = "run_open"
	ReasonRecordsUnreadable   = "records_unreadable"
	ReasonDecisionsIncomplete = "decisions_incomplete"
	ReasonInterrupted         = "recording_interrupted"
	ReasonCoverageUnavailable = "coverage_unavailable"
	ReasonPublishFailed       = "report_publish_failed"
)

// ReportFileMCP names one MCP process's closing report.
func ReportFileMCP(mode egressevidence.Transport, processID string) string {
	return string(mode) + "-" + processID + "-" + ReportFileSuffix
}

// KnownReason reports whether a run this version closed could give code as a
// reason. Closing reports aren't signed, so a reader checks before showing one.
func KnownReason(code string) bool {
	switch code {
	case ReasonRunOpen, ReasonRecordsUnreadable, ReasonDecisionsIncomplete, ReasonInterrupted,
		ReasonCoverageUnavailable, ReasonPublishFailed:
		return true
	}
	switch egressevidence.CoverageReason(code) {
	case egressevidence.CoverageReasonMissingInterval, egressevidence.CoverageReasonNotInstrumented,
		egressevidence.CoverageReasonCollectionDisabled, egressevidence.CoverageReasonWriterUnavailable,
		egressevidence.CoverageReasonReaderUnavailable, egressevidence.CoverageReasonRestartGap,
		egressevidence.CoverageReasonReloadGap:
		return true
	}
	return false
}

// RunReport is the durable JSON summary of one run. The live writer creates it
// unverified at startup and replaces it when the run is sealed (reload,
// capacity rotation, or graceful shutdown). It is a local file, not signed.
type RunReport struct {
	Scope        string `json:"scope"`
	ProcessID    string `json:"process_id,omitempty"`
	Generation   uint64 `json:"generation"`
	RunSession   string `json:"run_session"`
	RegistryHash string `json:"registry_hash"`
	PolicyHash   string `json:"policy_hash"`
	Report       Report `json:"report"`
}
