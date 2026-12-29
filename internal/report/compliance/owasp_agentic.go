// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package compliance

// OWASPAgenticTop10 returns the OWASP Agentic Top 10 mapping.
func OWASPAgenticTop10() Framework {
	return Framework{
		ID:             frameworkOWASPAgenticTop10,
		Name:           "OWASP Agentic Top 10",
		Version:        "2026",
		MappingVersion: 3,
		URL:            "https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/",
		Controls: []ControlMapping{
			{
				ID:         "ASI01",
				Name:       "Agent Goal Hijack",
				Status:     StatusPartial,
				Features:   []string{featureMCPToolPolicy, featureForwardProxy, featureDLP, featureResponseScanning, featureSimulate, featureCanaryTokens},
				Evidence:   "Tool, destination and secret controls limit what a hijacked agent can reach or leak; response scanning runs any wording rules that are on.",
				Limitation: "Prompt injection is not detected in general; wording rules match known phrases and are optional.",
			},
			{
				ID:       "ASI02",
				Name:     "Tool Misuse and Exploitation",
				Status:   StatusCovered,
				Features: []string{featureMCPToolPolicy, featureSandbox},
				Evidence: "Tool policy rules block or defer dangerous calls, and the sandbox contains execution.",
			},
			{
				ID:         "ASI03",
				Name:       "Identity and Privilege Abuse",
				Status:     StatusPartial,
				Features:   []string{featureAgents, featureMCPSessionBinding},
				Evidence:   "Per-agent profiles enforce least-privilege policy, session binding pins tool inventories.",
				Limitation: "Identity lifecycle and credential revocation remain deployment concerns.",
			},
			{
				ID:       "ASI04",
				Name:     "Agentic Supply Chain Vulnerabilities",
				Status:   StatusCovered,
				Features: []string{featureMCPBinaryIntegrity, featureMCPToolProvenance},
				Evidence: "Binary integrity verifies subprocess hashes, tool provenance checks Ed25519 signatures.",
			},
			{
				ID:       "ASI05",
				Name:     "Unexpected Code Execution (RCE)",
				Status:   StatusCovered,
				Features: []string{featureSandbox, featureMCPToolPolicy},
				Evidence: "Landlock sandbox contains processes, with seccomp syscall filtering on linux/amd64; tool policy blocks shell execution patterns.",
			},
			{
				ID:       "ASI06",
				Name:     "Memory & Context Poisoning",
				Status:   StatusPartial,
				Features: []string{featureResponseScanning, featureFlightRecorder, featureSessionProfiling, featureAdaptiveEnforcement},
				Evidence: "Response scanning runs any wording rules that are on and the flight recorder preserves forensic evidence. When a contaminated session reaches the cross-agent observation point, Pipelock records a cross_agent taint source on that session before downstream policy gates decide delivery. MCP tools/call and recognized A2A methods reach this point after airlock containment, even with A2A scanning disabled. TLS interception records detected A2A request bodies only when A2A scanning is enabled. On MCP paths, the cross-agent observation raises adaptive-enforcement risk for a hostile session when the input gates record a blocking gate, or when risk state is unreadable; on TLS interception, readable A2A observations emit a zero-point warning while unreadable risk still fails closed.",
				// Honest scope: propagation is single-session, not cross-identity.
				Limitation: "Wording rules match known phrases and are optional. Cross-agent recording applies only to detected requests that reach the observation point on one proxied session (TLS A2A detection is disabled by default and airlock-contained MCP calls return earlier) without proving the target is another agent or that the call was delivered. Correlating distinct sessions to one logical agent (the multi-agent layer) and contamination over agent-to-agent paths that never transit the proxy remain deployment concerns, not binary-enforced.",
			},
			{
				ID:       "ASI07",
				Name:     "Insecure Inter-Agent Communication",
				Status:   StatusPartial,
				Features: []string{featureResponseScanning, featureMCPInputScanning, featureA2AScanning},
				Evidence: "Bidirectional MCP scanning inspects proxied tool traffic. When A2A scanning is on, it checks selected fields in request and response bodies, Agent Cards, and SSE events for secrets, unsafe URLs, and enabled wording rules, and URIs in the A2A-Extensions header of A2A requests for unsafe URLs.",
				// A2A scanning shipped; the residual gap is off-proxy traffic.
				Limitation: "Direct agent-to-agent traffic that never transits the proxy is outside binary enforcement; end-to-end message authentication between agents remains a deployment concern.",
			},
			{
				ID:         "ASI08",
				Name:       "Cascading Failures",
				Status:     StatusPartial,
				Features:   []string{featureSimulate, featureAdaptiveEnforcement, featureMetrics},
				Evidence:   "Simulation tests detection, adaptive enforcement escalates on threat accumulation.",
				Limitation: "Fleet-wide containment and failover policies are deployment concerns.",
			},
			{
				ID:         "ASI09",
				Name:       "Human-Agent Trust Exploitation",
				Status:     StatusPartial,
				Features:   []string{featureKillSwitch, featureMCPToolPolicy},
				Evidence:   "Kill switch, operator session task grants, and opt-in deferred MCP policy provide operator override and stop points.",
				Limitation: "Interactive terminal prompts on traffic are retired; human review behavior remains outside binary enforcement.",
			},
			{
				ID:         "ASI10",
				Name:       "Rogue Agents",
				Status:     StatusNotCovered,
				Features:   []string{featureDiscover},
				Evidence:   "Discovery surfaces unprotected MCP servers on the local system.",
				Limitation: "External runtimes and shadow deployments require org-level control.",
			},
		},
	}
}
