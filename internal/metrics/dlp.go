// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package metrics

import "github.com/prometheus/client_golang/prometheus"

// registerDLPMetrics builds and registers the DLP, address protection, and
// file sentry counter set, attaching the handles to m.
func (m *Metrics) registerDLPMetrics(reg *prometheus.Registry) {
	m.bodyDLPHits = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: "pipelock",
		Name:      "body_dlp_hits_total",
		Help:      "Total request body DLP scan detections by action.",
	}, []string{"action", "agent"})

	m.bodyEntropyHits = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: "pipelock",
		Name:      "body_entropy_hits_total",
		Help:      "Total request body content-entropy detections by action.",
	}, []string{"action", "agent"})

	m.headerDLPHits = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: "pipelock",
		Name:      "header_dlp_hits_total",
		Help:      "Total request header DLP scan detections by action.",
	}, []string{"action", "agent"})

	m.bodyInjectionHits = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: "pipelock",
		Name:      "body_prompt_injection_hits_total",
		Help:      "Total request body prompt-injection detections by action.",
	}, []string{"action", "agent"})

	m.bodyRedactions = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: "pipelock",
		Name:      "body_redactions_total",
		Help:      "Total request body redactions by transport, provider parser, and class.",
	}, []string{"transport", "agent", "provider", "parser", "class"})

	m.dlpWarnMatches = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: "pipelock",
		Name:      "dlp_warn_matches_total",
		Help:      "Total warn-mode DLP matches by pattern and transport.",
	}, []string{"pattern", "transport"})

	m.dlpDroppedMatches = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: "pipelock",
		Name:      "dlp_dropped_matches_total",
		Help:      "Total deliberately non-enforced DLP matches by pattern, surface, and reason.",
	}, []string{"pattern", "surface", "reason"})

	m.dlpCredentialAudienceAllows = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: "pipelock",
		Name:      "dlp_credential_audience_allows_total",
		Help:      "Total compiled credential DLP matches allowed at their declared audience by pattern and surface.",
	}, []string{"pattern", "surface"})

	m.AddressFindings = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: "pipelock",
		Name:      "address_findings_total",
		Help:      "Address protection findings by chain and verdict.",
	}, []string{"chain", "verdict"})

	m.FileSentryFindings = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: "pipelock",
		Name:      "file_sentry_findings_total",
		Help:      "Secrets detected in agent-written files by pattern and severity.",
	}, []string{"pattern", "severity", "agent"})

	reg.MustRegister(
		m.bodyDLPHits, m.bodyEntropyHits, m.bodyInjectionHits, m.bodyRedactions, m.headerDLPHits, m.dlpWarnMatches, m.dlpDroppedMatches, m.dlpCredentialAudienceAllows,
		m.AddressFindings, m.FileSentryFindings,
	)
}

// RecordBodyDLP increments the request body DLP scan counter by action.
func (m *Metrics) RecordBodyDLP(action, agent string) {
	m.bodyDLPHits.WithLabelValues(action, agent).Inc()
	m.egress.bodyHits.Add(1)
}

// RecordBodyEntropy increments the request body content-entropy counter by action.
func (m *Metrics) RecordBodyEntropy(action, agent string) {
	m.bodyEntropyHits.WithLabelValues(action, agent).Inc()
}

// RecordBodyPromptInjection increments the request body prompt-injection counter by action.
func (m *Metrics) RecordBodyPromptInjection(action, agent string) {
	m.bodyInjectionHits.WithLabelValues(action, agent).Inc()
}

// RecordBodyRedactions increments request body redaction counters by class.
func (m *Metrics) RecordBodyRedactions(transport, agent, provider, parser, class string, count int) {
	if m == nil || count <= 0 {
		return
	}
	m.bodyRedactions.WithLabelValues(transport, agent, provider, parser, class).Add(float64(count))
	m.egress.redactions.Add(uint64(count))
}

// RecordIncompleteBodyInspection preserves the existing Prometheus series
// without counting a match in the secret-egress summary.
func (m *Metrics) RecordIncompleteBodyInspection(action, agent string) {
	if m == nil {
		return
	}
	m.bodyDLPHits.WithLabelValues(action, agent).Inc()
}

// RecordHeaderDLP increments the request header DLP scan counter by action.
func (m *Metrics) RecordHeaderDLP(action, agent string) {
	m.headerDLPHits.WithLabelValues(action, agent).Inc()
	m.egress.headerHits.Add(1)
}

// RecordIncompleteHeaderInspection preserves the existing Prometheus series
// without counting a match in the secret-egress summary.
func (m *Metrics) RecordIncompleteHeaderInspection(action, agent string) {
	if m == nil {
		return
	}
	m.headerDLPHits.WithLabelValues(action, agent).Inc()
}

// RecordDLPWarnMatch increments the warn-mode DLP counter.
func (m *Metrics) RecordDLPWarnMatch(pattern, transport string) {
	if m == nil {
		return
	}
	m.dlpWarnMatches.WithLabelValues(pattern, transport).Inc()
	m.egress.warnings.Add(1)
}

// RecordDLPDroppedMatch records a deliberately non-enforced DLP match. It is
// nil-safe because observability must not affect the scanning verdict.
func (m *Metrics) RecordDLPDroppedMatch(pattern, surface, reason string) {
	if m == nil {
		return
	}
	m.dlpDroppedMatches.WithLabelValues(pattern, surface, reason).Inc()
	m.egress.dropped.Add(1)
}

// RecordDLPCredentialAudienceAllow records a deliberate compiled credential
// allow. Its labels are bounded to built-in pattern names and fixed surfaces;
// the destination is intentionally not a metric label.
func (m *Metrics) RecordDLPCredentialAudienceAllow(pattern, surface string) {
	if m == nil {
		return
	}
	m.dlpCredentialAudienceAllows.WithLabelValues(pattern, surface).Inc()
	m.egress.allows.Add(1)
}

// RecordAddressFinding increments the address findings counter.
func (m *Metrics) RecordAddressFinding(chain, verdict string) {
	m.AddressFindings.WithLabelValues(chain, verdict).Inc()
}

// RecordFileSentryFinding increments the file sentry findings counter.
// The agent label is "true" if the write was attributed to the agent process tree.
func (m *Metrics) RecordFileSentryFinding(pattern, severity string, isAgent bool) {
	if m == nil {
		return
	}
	agent := "false"
	if isAgent {
		agent = "true"
	}
	m.FileSentryFindings.WithLabelValues(pattern, severity, agent).Inc()
}
