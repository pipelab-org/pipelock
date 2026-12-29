// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

// Package report generates HTML and JSON audit reports from JSONL event logs.
package report

import (
	"io"
	"time"
)

// BundleRuleHit records which community bundle rule triggered a detection.
// Deserialized from audit JSONL and preserved in report output.
type BundleRuleHit struct {
	RuleID        string `json:"rule_id"`
	Bundle        string `json:"bundle"`
	BundleVersion string `json:"bundle_version"`
}

// Event represents a single parsed audit log entry.
type Event struct {
	Time           time.Time       `json:"time"`
	Level          string          `json:"level"`
	Event          string          `json:"event"`
	Component      string          `json:"component,omitempty"`
	Message        string          `json:"message,omitempty"`
	Method         string          `json:"method,omitempty"`
	URL            string          `json:"url,omitempty"`
	Target         string          `json:"target,omitempty"`
	Scanner        string          `json:"scanner,omitempty"`
	Reason         string          `json:"reason,omitempty"`
	Action         string          `json:"action,omitempty"`
	ClientIP       string          `json:"client_ip,omitempty"`
	RequestID      string          `json:"request_id,omitempty"`
	StatusCode     int             `json:"status_code,omitempty"`
	SizeBytes      int             `json:"size_bytes,omitempty"`
	MatchCount     int             `json:"match_count,omitempty"`
	Patterns       []string        `json:"patterns,omitempty"`
	BundleRules    []BundleRuleHit `json:"bundle_rules,omitempty"`
	MITRETechnique string          `json:"mitre_technique,omitempty"`
	Score          float64         `json:"score,omitempty"`
	Version        string          `json:"version,omitempty"`
	ConfigHash     string          `json:"config_hash,omitempty"`
	Mode           string          `json:"mode,omitempty"`
	Pattern        string          `json:"pattern,omitempty"`
	Severity       string          `json:"severity,omitempty"`
	Session        string          `json:"session,omitempty"`
	Tool           string          `json:"tool,omitempty"`
	Direction      string          `json:"direction,omitempty"`
	Header         string          `json:"header,omitempty"`
	Listen         string          `json:"listen,omitempty"`
	Status         string          `json:"status,omitempty"`
	Detail         string          `json:"detail,omitempty"`
	Protocol       string          `json:"protocol,omitempty"`
	Transport      string          `json:"transport,omitempty"`
	Endpoint       string          `json:"endpoint,omitempty"`
	Source         string          `json:"source,omitempty"`
	DenyMessage    string          `json:"deny_message,omitempty"`
	ConnectHost    string          `json:"connect_host,omitempty"`
	SNIHost        string          `json:"sni_host,omitempty"`
	Category       string          `json:"category,omitempty"`
}

// Report is the top-level report data structure.
type Report struct {
	Title        string          `json:"title"`
	Generated    time.Time       `json:"generated"`
	Version      string          `json:"version"`
	ConfigHashes []string        `json:"config_hashes"`
	Mode         string          `json:"mode"`
	TimeRange    TimeRange       `json:"time_range"`
	Risk         RiskRating      `json:"risk"`
	Summary      Summary         `json:"summary"`
	Categories   []CategoryStats `json:"categories"`
	Domains      []DomainStats   `json:"domains"`
	Timeline     []TimeBucket    `json:"timeline"`
	Evidence     []Event         `json:"evidence"`

	// v1.3.0+ breakdowns
	DLPBreakdown       []DLPBreakdownEntry       `json:"dlp_breakdown,omitempty"`
	TransportBreakdown []TransportBreakdownEntry `json:"transport_breakdown,omitempty"`
	AgentBreakdown     []AgentBreakdownEntry     `json:"agent_breakdown,omitempty"`
	MITRETechniques    []MITRETechniqueEntry     `json:"mitre_techniques,omitempty"`
}

// DLPBreakdownEntry shows DLP hits by detection surface.
type DLPBreakdownEntry struct {
	Surface string `json:"surface"` // "URL", "Request Body", "Request Header", "MCP Arguments"
	Blocks  int    `json:"blocks"`
	Warns   int    `json:"warns"`
	Total   int    `json:"total"`
}

// TransportBreakdownEntry shows events by transport surface.
type TransportBreakdownEntry struct {
	Transport string `json:"transport"` // "HTTP Fetch", "CONNECT Tunnel", "WebSocket", "MCP"
	Blocks    int    `json:"blocks"`
	Warns     int    `json:"warns"`
	Allowed   int    `json:"allowed"`
	Total     int    `json:"total"`
}

// AgentBreakdownEntry shows events per source IP/agent.
type AgentBreakdownEntry struct {
	Agent   string `json:"agent"` // client_ip (source address)
	Blocks  int    `json:"blocks"`
	Warns   int    `json:"warns"`
	Allowed int    `json:"allowed"`
	Total   int    `json:"total"`
}

// MITRETechniqueEntry shows MITRE ATT&CK technique frequency.
type MITRETechniqueEntry struct {
	Technique string `json:"technique"`
	Count     int    `json:"count"`
}

// DomainStats shows per-domain event breakdown.
type DomainStats struct {
	Domain  string `json:"domain"`
	Total   int    `json:"total"`
	Blocks  int    `json:"blocks"`
	Warns   int    `json:"warns"`
	Allowed int    `json:"allowed"`
}

// RiskRating is Red, Yellow, or Green.
type RiskRating string

const (
	RiskRed    RiskRating = "red"
	RiskYellow RiskRating = "yellow"
	RiskGreen  RiskRating = "green"
)

// TimeRange describes the report window.
type TimeRange struct {
	Start time.Time `json:"start"`
	End   time.Time `json:"end"`
}

// Summary holds the KPI numbers.
type Summary struct {
	TotalEvents   int `json:"total_events"`
	Blocks        int `json:"blocks"`
	Warnings      int `json:"warnings"`
	Criticals     int `json:"criticals"`
	Allowed       int `json:"allowed"`
	UniqueDomains int `json:"unique_domains"`
	SkippedLines  int `json:"skipped_lines,omitempty"` // malformed JSONL lines
}

// CategoryStats groups events by attack category.
type CategoryStats struct {
	Name            string   `json:"name"`
	Count           int      `json:"count"`
	Severity        string   `json:"severity"`
	MITRETechniques []string `json:"mitre_techniques"`
	SampleEvidence  []string `json:"sample_evidence,omitempty"`
}

// TimeBucket is one slot in the timeline histogram.
type TimeBucket struct {
	Start   time.Time `json:"start"`
	Blocks  int       `json:"blocks"`
	Warns   int       `json:"warns"`
	Allowed int       `json:"allowed"`
}

// Options controls report generation.
type Options struct {
	Title       string
	MaxEvidence int  // cap on evidence appendix entries (default 100)
	Redact      bool // strip URLs/IPs from evidence
}

// defaultMaxEvidence is the evidence appendix cap when Options.MaxEvidence is 0.
const defaultMaxEvidence = 100

// DefaultTitle is used when Options.Title is empty.
const DefaultTitle = "Pipelock Agent Egress Report"

// Generate reads JSONL events, applies time filters, aggregates, and produces a Report.
func Generate(r io.Reader, popts ParseOptions, opts Options) (*Report, error) {
	events, skipped, err := parseEvents(r, popts)
	if err != nil {
		return nil, err
	}
	rpt := aggregate(events, opts)
	rpt.Summary.SkippedLines = skipped
	return rpt, nil
}
