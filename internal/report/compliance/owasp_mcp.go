// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package compliance

// OWASPMCPTop10 returns the OWASP MCP Top 10 mapping.
func OWASPMCPTop10() Framework {
	return Framework{
		ID:             frameworkOWASPMCPTop10,
		Name:           "OWASP MCP Top 10",
		Version:        "2025",
		MappingVersion: 2,
		URL:            "https://owasp.org/www-project-mcp-top-10/",
		Controls: []ControlMapping{
			{
				ID:       "MCP01",
				Name:     "Token Mismanagement & Secret Exposure",
				Status:   StatusCovered,
				Features: []string{featureDLP, featureEnvLeak, featureCanaryTokens},
				Evidence: "DLP scanners and canary tokens detect secrets in outbound text, URLs, and environment leaks.",
			},
			{
				ID:       "MCP02",
				Name:     "Privilege Escalation via Scope Creep",
				Status:   StatusCovered,
				Features: []string{featureAgents, featureSessionProfiling, featureToolPolicy},
				Evidence: "Agent profiles, session profiling, and tool policy rules constrain privilege expansion.",
			},
			{
				ID:         "MCP03",
				Name:       "Tool Poisoning",
				Status:     StatusPartial,
				Features:   []string{featureMCPToolScanning, featureMCPToolProvenance, featureBehavioralBaseline},
				Evidence:   "Tool scanning detects changed definitions and lookalike names, provenance verifies signatures, baseline detects drift.",
				Limitation: "A description that was poisoned from the start is not detected in general; the built-in wording rules are optional and off by default.",
			},
			{
				ID:       "MCP04",
				Name:     "Software Supply Chain Attacks & Dependency Tampering",
				Status:   StatusCovered,
				Features: []string{featureMCPBinaryIntegrity, featureMCPToolProvenance},
				Evidence: "Binary integrity verifies subprocess hashes, tool provenance verifies Ed25519/Sigstore signatures.",
			},
			{
				ID:       "MCP05",
				Name:     "Command Injection & Execution",
				Status:   StatusCovered,
				Features: []string{featureMCPToolPolicy, featureSandbox},
				Evidence: "Tool policy blocks dangerous tool calls, sandbox contains subprocess execution.",
			},
			{
				ID:         "MCP06",
				Name:       "Prompt Injection via Contextual Payloads",
				Status:     StatusPartial,
				Features:   []string{featureResponseScanning, featureMCPInputScanning},
				Evidence:   "Bidirectional MCP scanning runs secret checks and any wording rules that are on over responses and tool args.",
				Limitation: "Prompt injection is not detected in general; the built-in wording rules are optional and off by default.",
			},
			{
				ID:         "MCP07",
				Name:       "Insufficient Authentication & Authorization",
				Status:     StatusPartial,
				Features:   []string{featureAgents, featureMCPSessionBinding},
				Evidence:   "Agent profiles enforce per-agent policy, session binding pins tool inventories.",
				Limitation: "Org-wide authentication and authorization governance is a deployment concern.",
			},
			{
				ID:       "MCP08",
				Name:     "Lack of Audit and Telemetry",
				Status:   StatusCovered,
				Features: []string{featureFlightRecorder, featureEmit, featureMetrics},
				Evidence: "Flight recorder produces hash-chained evidence, emit delivers to webhook/syslog/OTLP, Prometheus metrics.",
			},
			{
				ID:         "MCP09",
				Name:       "Shadow MCP Servers",
				Status:     StatusPartial,
				Features:   []string{featureDiscover},
				Evidence:   "Discovery surfaces unprotected MCP servers on the system.",
				Limitation: "Org-wide registry and approval workflow for MCP servers is not enforced by the proxy.",
			},
			{
				ID:         "MCP10",
				Name:       "Context Injection & Over-Sharing",
				Status:     StatusPartial,
				Features:   []string{featureResponseScanning, featureMCPInputScanning, featureFlightRecorder},
				Evidence:   "Bidirectional secret scanning limits what shared context can leak; flight recorder provides forensic evidence.",
				Limitation: "Prompt injection is not detected in general; the built-in wording rules are optional and off by default.",
			},
		},
	}
}
