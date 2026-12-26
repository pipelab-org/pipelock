// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package config

// MCPTaintRecoveryGuidance describes only remedies the MCP runtime can use.
const MCPTaintRecoveryGuidance = "Interactive traffic approval is retired: inline terminal approval is unavailable and ask fails closed. Every MCP session (stdio, HTTP/WS bridges, and listener principal, token and legacy partitions) is invocation-scoped, so admin task boundaries and runtime trust grants are rejected for all of them. A verified invocation can receive an exact task permission on the operator task route; that permission lasts until expiry or process exit because task rotation stays rejected. The hostile task check ignores ordinary trust overrides. An expiring taint.trust_overrides entry with scope: action, after_hostile: true, and an exact action_match can clear the check for eligible direct MCP calls. Leave source_match empty because MCP sources record no origin URL. Secret and exec calls and tool redirects still require their own task decision. pipelock run applies it on reload. The standalone pipelock mcp proxy reads taint config only at startup, and restarting discards that invocation's in-memory history. Source trust classifies future observations, including wording-only findings. Existing hostile history remains in effect."

// MCPTaintDiagnostics describes configuration prerequisites, not live coverage.
// Recorder allocation is owned by the runtime entry points. Listener identity and
// recorder admission must also succeed before history can protect later calls.
func (c *Config) MCPTaintDiagnostics() []Warning {
	if c == nil {
		return nil
	}
	recorder := "taint is disabled; cross-request taint protection is inactive"
	if c.Taint.Enabled {
		recorder = "taint is enabled. Standalone MCP stdio and HTTP/WS bridges, including --sandbox, configure an invocation-scoped recorder. At startup, the pipelock run HTTP proxy and its MCP listener share a session store. Anomaly detection, adaptive enforcement, airlock, behavioral baselines, and the session admin API still require session profiling"
	}
	listener := "HTTP listener: authenticated principal state and anonymous legacy Mcp-Session-Id state can retain taint only with an admitted taint recorder; legacy headers are compatibility partitions, not verified caller identity"
	if c.MCPSessionBinding.ListenerRequireStateToken != nil && *c.MCPSessionBinding.ListenerRequireStateToken {
		listener += "; listener_require_state_token requires verified caller identity for current-protocol calls (legacy callers may use a Pipelock-issued token)"
	}
	return []Warning{
		{Field: "taint.mcp_recorder", Message: recorder + "; config-only assessment, not proof of a running recorder"},
		{Field: "taint.mcp_listener", Message: listener + "; anonymous 2026-07-28 stateless calls are request-local only: cross-request taint protection is NOT active; use verified caller identity and an admitted cross-request recorder, not a session header on the current protocol; a shared listener bearer shares one principal"},
		{Field: "taint.mcp_origin", Message: "stdio subprocess content origin is undeclared: responses default to internal_generated, which is not verified provenance; taint.external_mcp_servers declares external content for subprocess servers by their operator-assigned server label (read at startup); HTTP/WS upstreams declare external content unless taint.trusted_mcp_servers trusts the resolved server; source classification applies to wording-only findings too. Also, " + c.mcpPromptHitTaintNote()},
		{Field: "taint.mcp_recovery", Message: MCPTaintRecoveryGuidance},
		{Field: "taint.mcp_finding_kinds", Message: "Session history records finding_kinds independently of source trust. Wording alone is a warning and does not make the session hostile. " + c.mcpContentFindingTaintNote() + " A phrase match in a tool listing is wording. Legacy or aggregate evidence reports cause not recorded (older state or aggregate finding). This config-only check has no live session history."},
	}
}

// mcpContentFindingTaintNote describes which recorded findings make the session
// hostile under the configured taint policy.
func (c *Config) mcpContentFindingTaintNote() string {
	if c.Taint.BalancedTaintPolicy() {
		return "Under the balanced policy, DLP, URL and entropy findings in content are recorded as warnings and do not make the session hostile unless prompt-injection wording accompanies them; a card number pieced together from separate numbers, a published test card number or an identifier its issuer publishes does not count for that; tool drift, tool provenance, confusable tool-name collisions, incomplete inspection and findings without a recorded cause still make the session hostile when recorded."
	}
	return "Independent findings such as DLP, tool drift and confusable tool-name collisions still make the session hostile when recorded."
}

// mcpPromptHitTaintNote describes wording detection under the configured mode.
func (c *Config) mcpPromptHitTaintNote() string {
	switch c.PromptInjectionMode() {
	case ActionAllow:
		if c.OperatorLanguageMode() != ActionAllow {
			return "no phrase rule in this config file reads responses, though an installed bundle may add one; wording alone doesn't raise hostile taint, whichever rule matches"
		}
		return "prompt_injection_detection is off, so wording matches raise no hostile taint"
	case ActionWarn:
		return "prompt_injection_detection is warn-only, so wording matches are logged but raise no hostile taint"
	default:
		return "wording alone does not make the session hostile; response delivery follows the configured scan action"
	}
}
