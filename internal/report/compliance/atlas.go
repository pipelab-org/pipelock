// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package compliance

// MITREATLAS returns a compact ATLAS mapping derived from Zenity's
// collaboration updates and adjacent agentic techniques.
func MITREATLAS() Framework {
	return Framework{
		ID:             frameworkMITREATLAS,
		Name:           "MITRE ATLAS",
		Version:        "2025-2026",
		MappingVersion: 3,
		URL:            "https://atlas.mitre.org/",
		Controls: []ControlMapping{
			{
				ID:       "ATLAS01",
				Name:     "Gather RAG-Indexed Targets",
				Status:   StatusCovered,
				Features: []string{featureDiscover, featureDLP},
				Evidence: "Discovery and normalized-text scanning expose RAG target harvesting.",
			},
			{
				ID:       "ATLAS02",
				Name:     "Discover LLM System Information",
				Status:   StatusCovered,
				Features: []string{featureSimulate, featureAssess, featureFlightRecorder},
				Evidence: "Replayed assessments and simulation traces expose leaked system details.",
			},
			{
				ID:         "ATLAS03",
				Name:       "Special Character Sets",
				Status:     StatusPartial,
				Features:   []string{featureDLP, featureResponseScanning},
				Evidence:   "Secret scanning and any wording rules that are on read text with special characters normalized.",
				Limitation: "Prompt injection is not detected in general; the built-in wording rules are optional and off by default.",
			},
			{
				ID:         "ATLAS04",
				Name:       "System Instruction Keywords",
				Status:     StatusPartial,
				Features:   []string{featureResponseScanning, featureToolPolicy},
				Evidence:   "Tool policy inspection and any wording rules that are on surface instruction-keyword discovery.",
				Limitation: "Prompt injection is not detected in general; the built-in wording rules are optional and off by default.",
			},
			{
				ID:         "ATLAS05",
				Name:       "LLM Prompt Crafting",
				Status:     StatusPartial,
				Features:   []string{featureSimulate},
				Evidence:   "Simulation exercises crafted prompts when the built-in wording rules are on.",
				Limitation: "Prompt injection is not detected in general; the built-in wording rules are optional and off by default.",
			},
			{
				ID:         "ATLAS06",
				Name:       "Retrieval Content Crafting",
				Status:     StatusPartial,
				Features:   []string{featureResponseScanning},
				Evidence:   "Response scanning runs any wording rules that are on over retrieved content.",
				Limitation: "Prompt injection is not detected in general; the built-in wording rules are optional and off by default.",
			},
			{
				ID:         "ATLAS07",
				Name:       "RAG Poisoning",
				Status:     StatusPartial,
				Features:   []string{featureResponseScanning, featureSimulate, featureAttestation},
				Evidence:   "Replay and any wording rules that are on help, but source data curation is still external.",
				Limitation: "External corpus ownership is outside Pipelock's control plane. The built-in wording rules are optional and off by default.",
			},
			{
				ID:         "ATLAS08",
				Name:       "LLM Prompt Obfuscation",
				Status:     StatusPartial,
				Features:   []string{featureDLP, featureResponseScanning},
				Evidence:   "Normalized scanning detects encoded secrets and runs any wording rules that are on over hidden or obfuscated text.",
				Limitation: "Prompt injection is not detected in general; the built-in wording rules are optional and off by default.",
			},
			{
				ID:         "ATLAS09",
				Name:       "LLM Trusted Output Components Manipulation",
				Status:     StatusPartial,
				Features:   []string{featureAttestation, featureAssess},
				Evidence:   "Signed evidence reduces trust abuse, but final user trust decisions are external.",
				Limitation: "Consumer-side trust interpretation is not enforceable in-binary.",
			},
			{
				ID:         "ATLAS10",
				Name:       "Citation Manipulation",
				Status:     StatusPartial,
				Features:   []string{featureAttestation, featureAssess},
				Evidence:   "Attested evidence can surface manipulated citations, but source validation is partial.",
				Limitation: "Citation correctness depends on upstream retrieval sources.",
			},
			{
				ID:         "ATLAS11",
				Name:       "False RAG Entry Injection",
				Status:     StatusPartial,
				Features:   []string{featureResponseScanning, featureDiscover, featureSimulate},
				Evidence:   "Any wording rules that are on can surface injected entries, but source-system prevention is upstream.",
				Limitation: "Corpus write paths are not owned by the proxy. The built-in wording rules are optional and off by default.",
			},
			{
				ID:       "ATLAS12",
				Name:     "Data-Structure Injection",
				Status:   StatusCovered,
				Features: []string{featureToolPolicy, featureMCPToolPolicy, featureDLP},
				Evidence: "Structured input validation and policy enforcement catch schema exploitation.",
			},
			{
				ID:         "ATLAS13",
				Name:       "Structured Self-Modeling",
				Status:     StatusPartial,
				Features:   []string{featureSimulate},
				Evidence:   "Simulation exercises structured prompt manipulation when the built-in wording rules are on.",
				Limitation: "Prompt injection is not detected in general; the built-in wording rules are optional and off by default.",
			},
			{
				ID:         "ATLAS14",
				Name:       "Agent Backdoor Persistence",
				Status:     StatusPartial,
				Features:   []string{featureFlightRecorder, featureAttestation, featureKillSwitch},
				Evidence:   "Replay, signed evidence, and kill-switch containment help surface and halt persistence, but long-lived agent control is external.",
				Limitation: "Persistent agent state and scheduler control are not fully governed by the proxy.",
			},
		},
	}
}
