// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"fmt"
	"slices"
)

// ApprovalAnswerability classifies whether an approval or held-action check on
// a given surface can actually reach an operator in the current runtime.
type ApprovalAnswerability string

const (
	// ApprovalAnswerabilityInteractiveTTY means os.Stdin is a live terminal
	// wired to hitl.Approver on this surface.
	ApprovalAnswerabilityInteractiveTTY ApprovalAnswerability = "interactive_tty"
	// ApprovalAnswerabilityOperatorAPIGrant means inline terminal prompting is
	// unavailable, but an authenticated operator admin API can grant exact
	// actions for verified subjects or resolve held MCP actions.
	ApprovalAnswerabilityOperatorAPIGrant ApprovalAnswerability = "operator_api_grantable"
	// ApprovalAnswerabilityDeferResolverOnly means an MCP defer rule has a
	// configured resolver profile, without an authenticated deferred admin API.
	ApprovalAnswerabilityDeferResolverOnly ApprovalAnswerability = "defer_resolver_only"
	// ApprovalAnswerabilityUnreachableClosed means no interactive terminal or
	// runtime operator path can answer prompts on this surface; every triggered
	// ask fails closed.
	ApprovalAnswerabilityUnreachableClosed ApprovalAnswerability = "unreachable_fail_closed"
	// ApprovalAnswerabilityUnsupportedOpaque means the surface is opaque to
	// action-level inspection or lacks a resume/approval contract altogether.
	ApprovalAnswerabilityUnsupportedOpaque ApprovalAnswerability = "unsupported_opaque"
)

// ApprovalReachabilityContext supplies runtime environment facts that static
// YAML alone cannot establish.
type ApprovalReachabilityContext struct {
	StdinIsTerminal bool
	// RuntimeSurface narrows reporting for single-surface processes such as
	// standalone `pipelock mcp proxy` ("mcp_stdio", "mcp_http_upstream",
	// "mcp_http_listener", "mcp_ws"). Empty evaluates all configured surfaces
	// unless RuntimeSurfaces is set.
	RuntimeSurface string
	// RuntimeSurfaces narrows reporting for multi-surface processes such as
	// `pipelock run` so startup and reload notices cover only the transports
	// that process actually serves. When both RuntimeSurface and
	// RuntimeSurfaces are empty, all configured surfaces are evaluated (doctor).
	RuntimeSurfaces []string
	// AdminAPIConfigured overrides static detection when a running HTTP proxy
	// knows whether its authenticated session admin API is mounted.
	AdminAPIConfigured *bool
	// MCPTaskAPIConfigured overrides static detection when a running MCP proxy
	// knows whether its authenticated /api/v1/sessions/{key}/task API is mounted.
	MCPTaskAPIConfigured *bool
	// MCPDeferAPIConfigured overrides static detection when a running MCP proxy
	// knows whether its authenticated /api/v1/deferred API is mounted.
	MCPDeferAPIConfigured *bool
	// MCPListenerAuthConfigured overrides static detection when a running MCP
	// HTTP listener knows whether caller authentication (mcp_door with
	// enrollments, or --listener-auth-token-file) can bind verified task
	// subjects on incoming requests.
	MCPListenerAuthConfigured *bool
}

// ApprovalSurfaceAssessment describes approval reachability for one
// (surface, producer) pair.
type ApprovalSurfaceAssessment struct {
	Surface         string                `json:"surface"`
	Producer        string                `json:"producer"`
	Configured      bool                  `json:"configured"`
	Answerability   ApprovalAnswerability `json:"answerability"`
	ExplicitAskWarn bool                  `json:"explicit_ask_warn"`
	Detail          string                `json:"detail"`
	Next            string                `json:"next,omitempty"`
}

// AssessApprovalReachability reports, per configured surface and ask/defer
// producer, whether an approval can actually reach an operator or fails closed.
// It changes no policy or runtime decision.
func (c *Config) AssessApprovalReachability(ctx ApprovalReachabilityContext) []ApprovalSurfaceAssessment {
	if c == nil {
		return nil
	}

	taintAsks := c.Taint.Enabled && c.Taint.Policy != ModePermissive
	responseAsk := c.ResponseScanning.Enabled && c.ResponseScanning.Action == ActionAsk
	baselineAsk := c.SessionProfiling.Enabled && c.BehavioralBaseline.Enabled && c.BehavioralBaseline.DeviationAction == ActionAsk
	a2aAsk := c.A2AScanning.Enabled && c.A2AScanning.Action == ActionAsk
	mcpInputAsk := c.MCPInputScanning.Enabled && c.MCPInputScanning.Action == ActionAsk
	deferActive := c.hasMCPDeferPolicy()

	proxyAdminAPI := c.proxySessionAPIReady(ctx)
	mcpTaskAPI := c.mcpTaskAPIReady(ctx)
	mcpDeferAPI := c.mcpDeferAPIReady(ctx)
	mcpListenerAuth := c.mcpListenerAuthReady(ctx)
	hasBoundAgents := c.hasInfrastructureBoundAgent()

	include := func(surface string) bool {
		if ctx.RuntimeSurface != "" {
			return ctx.RuntimeSurface == surface
		}
		if len(ctx.RuntimeSurfaces) > 0 {
			return slices.Contains(ctx.RuntimeSurfaces, surface)
		}
		return true
	}
	runtimeScoped := ctx.RuntimeSurface != "" || len(ctx.RuntimeSurfaces) > 0
	hasAPIToken := c.EffectiveKillSwitchAPIToken() != ""

	var out []ApprovalSurfaceAssessment

	// 1. Plain HTTP forward proxy.
	if include("forward_http") && c.ForwardProxy.Enabled {
		if taintAsks {
			out = append(out, assessHTTPTaintSurface("forward_http", ctx.StdinIsTerminal, proxyAdminAPI, hasBoundAgents, c.SessionProfiling.Enabled, hasAPIToken))
		}
		if responseAsk {
			out = append(out, ApprovalSurfaceAssessment{
				Surface:         "forward_http",
				Producer:        "response_scanning",
				Configured:      true,
				Answerability:   ApprovalAnswerabilityUnreachableClosed,
				ExplicitAskWarn: true,
				Detail:          "answerability=unreachable_fail_closed: forward HTTP response_scanning.action=ask always blocks without prompting a terminal",
				Next:            "Set response_scanning.action to block, strip, or warn for forward proxy traffic.",
			})
		}
		if baselineAsk {
			out = append(out, ApprovalSurfaceAssessment{
				Surface:         "forward_http",
				Producer:        "behavioral_baseline",
				Configured:      true,
				Answerability:   ApprovalAnswerabilityUnreachableClosed,
				ExplicitAskWarn: true,
				Detail:          "answerability=unreachable_fail_closed: behavioral_baseline.deviation_action=ask blocks without prompting a terminal",
				Next:            "Set behavioral_baseline.deviation_action to block or warn to match actual enforcement.",
			})
		}
		if a2aAsk {
			out = append(out, ApprovalSurfaceAssessment{
				Surface:         "forward_http",
				Producer:        "a2a_scanning",
				Configured:      true,
				Answerability:   ApprovalAnswerabilityUnreachableClosed,
				ExplicitAskWarn: true,
				Detail:          "answerability=unreachable_fail_closed: a2a_scanning.action=ask fails closed on HTTP proxy traffic without prompting",
				Next:            "Set a2a_scanning.action to block or warn.",
			})
		}
	}

	// 2. HTTPS TLS interception.
	if include("tls_intercept") && c.ForwardProxy.Enabled && c.TLSInterception.Enabled {
		if taintAsks {
			out = append(out, assessHTTPTaintSurface("tls_intercept", ctx.StdinIsTerminal, proxyAdminAPI, hasBoundAgents, c.SessionProfiling.Enabled, hasAPIToken))
		}
		if responseAsk {
			out = append(out, ApprovalSurfaceAssessment{
				Surface:         "tls_intercept",
				Producer:        "response_scanning",
				Configured:      true,
				Answerability:   ApprovalAnswerabilityUnreachableClosed,
				ExplicitAskWarn: true,
				Detail:          "answerability=unreachable_fail_closed: TLS-intercepted response_scanning.action=ask fails closed without prompting a terminal",
				Next:            "Set response_scanning.action to block, strip, or warn.",
			})
		}
		if a2aAsk {
			out = append(out, ApprovalSurfaceAssessment{
				Surface:         "tls_intercept",
				Producer:        "a2a_scanning",
				Configured:      true,
				Answerability:   ApprovalAnswerabilityUnreachableClosed,
				ExplicitAskWarn: true,
				Detail:          "answerability=unreachable_fail_closed: TLS-intercepted a2a_scanning.action=ask fails closed without prompting",
				Next:            "Set a2a_scanning.action to block or warn.",
			})
		}
	}

	// 3. HTTPS CONNECT passthrough (opaque tunnel).
	if include("connect_passthrough") && c.ForwardProxy.Enabled && (taintAsks || responseAsk || deferActive) {
		detail := "answerability=unsupported_opaque: HTTPS CONNECT passthrough tunnels see host:port only; action-level taint approval, response-scan ask, and deferred holds cannot inspect or resume opaque tunnels"
		if c.TLSInterception.Enabled {
			detail = "answerability=unsupported_opaque: non-intercepted HTTPS CONNECT tunnels (passthrough domains or non-intercepted hosts) see host:port only; action-level approval is unavailable on those tunnels"
		}
		out = append(out, ApprovalSurfaceAssessment{
			Surface:       "connect_passthrough",
			Producer:      "transport",
			Configured:    true,
			Answerability: ApprovalAnswerabilityUnsupportedOpaque,
			Detail:        detail,
		})
	}

	// 4. /fetch endpoint.
	if include("fetch") && responseAsk {
		if ctx.StdinIsTerminal {
			out = append(out, ApprovalSurfaceAssessment{
				Surface:       "fetch",
				Producer:      "response_scanning",
				Configured:    true,
				Answerability: ApprovalAnswerabilityInteractiveTTY,
				Detail:        "answerability=interactive_tty: /fetch response_scanning.action=ask can prompt on the attached terminal",
			})
		} else {
			out = append(out, ApprovalSurfaceAssessment{
				Surface:         "fetch",
				Producer:        "response_scanning",
				Configured:      true,
				Answerability:   ApprovalAnswerabilityUnreachableClosed,
				ExplicitAskWarn: true,
				Detail:          "answerability=unreachable_fail_closed: /fetch response_scanning.action=ask has non-terminal stdin and will fail closed to 403 block",
				Next:            "Run with an interactive terminal or set response_scanning.action to block, strip, or warn.",
			})
		}
	}

	// 5. Reverse HTTP proxy.
	if include("reverse_http") && c.ReverseProxy.Enabled {
		if taintAsks {
			if ctx.StdinIsTerminal {
				out = append(out, ApprovalSurfaceAssessment{
					Surface:       "reverse_http",
					Producer:      "taint",
					Configured:    true,
					Answerability: ApprovalAnswerabilityInteractiveTTY,
					Detail:        "answerability=interactive_tty: reverse HTTP taint asks can prompt on the attached terminal; no /api/v1/sessions/{key}/task runtime grant path exists on reverse proxy",
				})
			} else {
				out = append(out, ApprovalSurfaceAssessment{
					Surface:       "reverse_http",
					Producer:      "taint",
					Configured:    true,
					Answerability: ApprovalAnswerabilityUnreachableClosed,
					Detail:        "answerability=unreachable_fail_closed: reverse HTTP taint asks have non-terminal stdin and no runtime task-grant API, so asks fail closed",
				})
			}
		}
		if responseAsk {
			out = append(out, ApprovalSurfaceAssessment{
				Surface:         "reverse_http",
				Producer:        "response_scanning",
				Configured:      true,
				Answerability:   ApprovalAnswerabilityUnreachableClosed,
				ExplicitAskWarn: true,
				Detail:          "answerability=unreachable_fail_closed: reverse HTTP response_scanning.action=ask blocks unconditionally without prompting (including in audit mode)",
				Next:            "Set response_scanning.action to block, strip, or warn.",
			})
		}
	}

	// 6. Generic WebSocket proxy (/ws).
	if include("websocket") && c.WebSocketProxy.Enabled && (taintAsks || responseAsk || deferActive) {
		detail := "answerability=unsupported_opaque: generic /ws relay is outside taint enforcement and has no deferred resume path"
		explicitWarn := false
		next := ""
		if responseAsk {
			detail = "answerability=unsupported_opaque: generic /ws relay is outside taint enforcement and response_scanning.action=ask closes the WebSocket with a policy violation without prompting"
			explicitWarn = true
			next = "Set response_scanning.action to block, strip, or warn for headless /ws traffic."
		}
		out = append(out, ApprovalSurfaceAssessment{
			Surface:         "websocket",
			Producer:        "websocket",
			Configured:      true,
			Answerability:   ApprovalAnswerabilityUnsupportedOpaque,
			ExplicitAskWarn: explicitWarn,
			Detail:          detail,
			Next:            next,
		})
	}

	// 7. MCP stdio & stdio-to-HTTP upstream (client side is stdio JSON-RPC).
	for _, surface := range []string{"mcp_stdio", "mcp_http_upstream"} {
		if !include(surface) {
			continue
		}
		if taintAsks {
			if mcpTaskAPI {
				out = append(out, ApprovalSurfaceAssessment{
					Surface:       surface,
					Producer:      "taint",
					Configured:    true,
					Answerability: ApprovalAnswerabilityOperatorAPIGrant,
					Detail:        fmt.Sprintf("answerability=operator_api_grantable: %s uses stdin for JSON-RPC so inline terminal approval is unavailable; verified invocations can receive exact grants via POST /api/v1/sessions/{key}/task", surface),
				})
			} else {
				out = append(out, ApprovalSurfaceAssessment{
					Surface:       surface,
					Producer:      "taint",
					Configured:    true,
					Answerability: ApprovalAnswerabilityUnreachableClosed,
					Detail:        fmt.Sprintf("answerability=unreachable_fail_closed: %s uses stdin for JSON-RPC (no inline terminal approval) and no authenticated MCP task API is configured (requires session_profiling.enabled, kill_switch.api_listen, and API token), so taint asks fail closed", surface),
					Next:          "Enable session_profiling and configure kill_switch.api_listen + API token for exact task grants, or declare an explicit scoped rule.",
				})
			}
		}
		if responseAsk {
			out = append(out, ApprovalSurfaceAssessment{
				Surface:         surface,
				Producer:        "response_scanning",
				Configured:      true,
				Answerability:   ApprovalAnswerabilityUnreachableClosed,
				ExplicitAskWarn: ctx.RuntimeSurface == surface,
				Detail:          fmt.Sprintf("answerability=unreachable_fail_closed: %s uses stdin for JSON-RPC so response_scanning.action=ask cannot prompt a terminal and always blocks", surface),
				Next:            "Set response_scanning.action to block, strip, or warn for stdio-facing MCP wrappers.",
			})
		}
		if mcpInputAsk || baselineAsk {
			out = append(out, ApprovalSurfaceAssessment{
				Surface:         surface,
				Producer:        "mcp_input_or_baseline",
				Configured:      true,
				Answerability:   ApprovalAnswerabilityUnreachableClosed,
				ExplicitAskWarn: mcpInputAsk || ctx.RuntimeSurface == surface,
				Detail:          fmt.Sprintf("answerability=unreachable_fail_closed: %s input/baseline ask actions always fail closed without prompting", surface),
				Next:            "Use block or warn for mcp_input_scanning and behavioral_baseline actions.",
			})
		}
		if deferActive {
			out = append(out, c.assessMCPDeferSurface(surface, mcpDeferAPI))
		}
	}

	// 8. MCP HTTP listener (--listen).
	if include("mcp_http_listener") {
		if taintAsks {
			switch {
			case ctx.StdinIsTerminal:
				out = append(out, ApprovalSurfaceAssessment{
					Surface:       "mcp_http_listener",
					Producer:      "taint",
					Configured:    true,
					Answerability: ApprovalAnswerabilityInteractiveTTY,
					Detail:        "answerability=interactive_tty: MCP HTTP listener taint asks can prompt only on the proxy process terminal; anonymous stateless callers have no cross-request taint or runtime task grant",
				})
			case mcpTaskAPI && mcpListenerAuth:
				out = append(out, ApprovalSurfaceAssessment{
					Surface:       "mcp_http_listener",
					Producer:      "taint",
					Configured:    true,
					Answerability: ApprovalAnswerabilityOperatorAPIGrant,
					Detail:        "answerability=operator_api_grantable: MCP HTTP listener stdin is non-terminal; authenticated caller sessions (mcp_door or --listener-auth-token-file) can receive exact /api/v1/sessions/{key}/task grants, while anonymous stateless callers cannot",
				})
			default:
				detail := "answerability=unreachable_fail_closed: MCP HTTP listener stdin is non-terminal and "
				switch {
				case !mcpTaskAPI && !mcpListenerAuth:
					detail += "no authenticated MCP task API (requires session_profiling.enabled, kill_switch.api_listen, and API token) or listener caller authentication (mcp_door with enrollments, or --listener-auth-token-file) is configured, so taint asks fail closed"
				case !mcpTaskAPI:
					detail += "no authenticated MCP task API is configured (requires session_profiling.enabled, kill_switch.api_listen, and API token), so taint asks fail closed"
				default:
					detail += "no listener caller authentication (mcp_door with enrollments, or --listener-auth-token-file) is configured, so unauthenticated callers have no verified task subject and cannot receive /api/v1/sessions/{key}/task grants"
				}
				out = append(out, ApprovalSurfaceAssessment{
					Surface:       "mcp_http_listener",
					Producer:      "taint",
					Configured:    true,
					Answerability: ApprovalAnswerabilityUnreachableClosed,
					Detail:        detail,
					Next:          "Configure mcp_door (with enrollments) or --listener-auth-token-file and an authenticated MCP task API for exact task grants, or declare an explicit scoped rule.",
				})
			}
		}
		if responseAsk {
			if ctx.StdinIsTerminal {
				out = append(out, ApprovalSurfaceAssessment{
					Surface:       "mcp_http_listener",
					Producer:      "response_scanning",
					Configured:    true,
					Answerability: ApprovalAnswerabilityInteractiveTTY,
					Detail:        "answerability=interactive_tty: MCP HTTP listener response_scanning.action=ask can prompt on the attached proxy process terminal",
				})
			} else {
				out = append(out, ApprovalSurfaceAssessment{
					Surface:         "mcp_http_listener",
					Producer:        "response_scanning",
					Configured:      true,
					Answerability:   ApprovalAnswerabilityUnreachableClosed,
					ExplicitAskWarn: ctx.RuntimeSurface == "mcp_http_listener",
					Detail:          "answerability=unreachable_fail_closed: MCP HTTP listener response_scanning.action=ask has non-terminal stdin and fails closed",
					Next:            "Run on an interactive terminal or set response_scanning.action to block, strip, or warn.",
				})
			}
		}
		if mcpInputAsk || baselineAsk {
			out = append(out, ApprovalSurfaceAssessment{
				Surface:         "mcp_http_listener",
				Producer:        "mcp_input_or_baseline",
				Configured:      true,
				Answerability:   ApprovalAnswerabilityUnreachableClosed,
				ExplicitAskWarn: mcpInputAsk || ctx.RuntimeSurface == "mcp_http_listener",
				Detail:          "answerability=unreachable_fail_closed: mcp_http_listener input/baseline ask actions always fail closed without prompting",
				Next:            "Use block or warn for mcp_input_scanning and behavioral_baseline actions.",
			})
		}
		if deferActive {
			out = append(out, ApprovalSurfaceAssessment{
				Surface:         "mcp_http_listener",
				Producer:        "defer",
				Configured:      true,
				Answerability:   ApprovalAnswerabilityUnsupportedOpaque,
				ExplicitAskWarn: ctx.RuntimeSurface == "mcp_http_listener",
				Detail:          "answerability=unsupported_opaque: held MCP actions (defer) are not supported on the MCP HTTP listener transport",
				Next:            "Use mcp_stdio or mcp_http_upstream for defer rules, or use block/warn on the HTTP listener.",
			})
		}
	}

	// 9. MCP over WebSocket.
	if include("mcp_ws") {
		if taintAsks {
			if mcpTaskAPI {
				out = append(out, ApprovalSurfaceAssessment{
					Surface:       "mcp_ws",
					Producer:      "taint",
					Configured:    true,
					Answerability: ApprovalAnswerabilityOperatorAPIGrant,
					Detail:        "answerability=operator_api_grantable: mcp_ws uses stdin for JSON-RPC so inline terminal approval is unavailable; verified invocations can receive exact grants via POST /api/v1/sessions/{key}/task",
				})
			} else {
				out = append(out, ApprovalSurfaceAssessment{
					Surface:       "mcp_ws",
					Producer:      "taint",
					Configured:    true,
					Answerability: ApprovalAnswerabilityUnreachableClosed,
					Detail:        "answerability=unreachable_fail_closed: mcp_ws uses stdin for JSON-RPC (no inline terminal approval) and no authenticated MCP task API is configured (requires session_profiling.enabled, kill_switch.api_listen, and API token), so taint asks fail closed",
					Next:          "Enable session_profiling and configure kill_switch.api_listen + API token for exact task grants, or declare an explicit scoped rule.",
				})
			}
		}
		if responseAsk {
			out = append(out, ApprovalSurfaceAssessment{
				Surface:         "mcp_ws",
				Producer:        "response_scanning",
				Configured:      true,
				Answerability:   ApprovalAnswerabilityUnreachableClosed,
				ExplicitAskWarn: ctx.RuntimeSurface == "mcp_ws",
				Detail:          "answerability=unreachable_fail_closed: mcp_ws uses stdin for JSON-RPC so response_scanning.action=ask cannot prompt a terminal and always blocks",
				Next:            "Set response_scanning.action to block, strip, or warn for stdio-facing MCP wrappers.",
			})
		}
		if mcpInputAsk || baselineAsk {
			out = append(out, ApprovalSurfaceAssessment{
				Surface:         "mcp_ws",
				Producer:        "mcp_input_or_baseline",
				Configured:      true,
				Answerability:   ApprovalAnswerabilityUnreachableClosed,
				ExplicitAskWarn: mcpInputAsk || ctx.RuntimeSurface == "mcp_ws",
				Detail:          "answerability=unreachable_fail_closed: mcp_ws input/baseline ask actions always fail closed without prompting",
				Next:            "Use block or warn for mcp_input_scanning and behavioral_baseline actions.",
			})
		}
		if deferActive {
			out = append(out, ApprovalSurfaceAssessment{
				Surface:         "mcp_ws",
				Producer:        "defer",
				Configured:      true,
				Answerability:   ApprovalAnswerabilityUnsupportedOpaque,
				ExplicitAskWarn: ctx.RuntimeSurface == "mcp_ws",
				Detail:          "answerability=unsupported_opaque: held MCP actions (defer) are not supported on MCP-over-WebSocket",
				Next:            "Use mcp_stdio or mcp_http_upstream for defer rules.",
			})
		}
	}

	// 10. Non-mediated sibling channels disclosed in full-config diagnostics.
	if !runtimeScoped && taintAsks {
		out = append(out,
			ApprovalSurfaceAssessment{
				Surface:       "native_hooks",
				Producer:      "channel",
				Configured:    false,
				Answerability: ApprovalAnswerabilityUnsupportedOpaque,
				Detail:        "answerability=unsupported_opaque: harness-native tools and hooks (such as local shell or CLI commands) run outside Pipelock taint/task checks unless their network traffic traverses the intercepted HTTP proxy",
			},
			ApprovalSurfaceAssessment{
				Surface:       "browser",
				Producer:      "channel",
				Configured:    false,
				Answerability: ApprovalAnswerabilityUnsupportedOpaque,
				Detail:        "answerability=unsupported_opaque: non-MCP browser automation is outside Pipelock tool-level taint checks unless browser HTTPS traffic traverses the intercepted HTTP proxy",
			},
		)
	}

	return out
}

// hasInfrastructureBoundAgent reports whether any agent profile can resolve to
// the spoof-proof "bound" identity grade. Only that grade carries a verified
// task subject on the HTTP proxy, which an exact task grant requires. A
// per-agent listener or a source_cidrs match establishes it. A profile selected
// by the X-Pipelock-Agent header (matched), or by default_agent_identity
// (config-default, even with bind_default_agent_identity), does not.
func (c *Config) hasInfrastructureBoundAgent() bool {
	for _, profile := range c.Agents {
		if len(profile.Listeners) > 0 || len(profile.SourceCIDRs) > 0 {
			return true
		}
	}
	return false
}

func assessHTTPTaintSurface(surface string, stdinIsTerminal, adminAPI, hasBoundAgents, sessionProfilingEnabled, hasAPIToken bool) ApprovalSurfaceAssessment {
	switch {
	case stdinIsTerminal:
		return ApprovalSurfaceAssessment{
			Surface:       surface,
			Producer:      "taint",
			Configured:    true,
			Answerability: ApprovalAnswerabilityInteractiveTTY,
			Detail:        fmt.Sprintf("answerability=interactive_tty: %s taint asks can prompt on the attached terminal; anonymous local sessions still cannot receive /api/v1/sessions/{key}/task grants", surface),
		}
	case adminAPI && hasBoundAgents:
		return ApprovalSurfaceAssessment{
			Surface:       surface,
			Producer:      "taint",
			Configured:    true,
			Answerability: ApprovalAnswerabilityOperatorAPIGrant,
			Detail:        fmt.Sprintf("answerability=operator_api_grantable: %s stdin is non-terminal; listener- or source_cidrs-bound agent sessions can receive exact /api/v1/sessions/{key}/task grants, while non-hostile untrusted asks on identity sessions can use /api/v1/sessions/{key}/trust", surface),
		}
	default:
		detail := fmt.Sprintf("answerability=unreachable_fail_closed: %s stdin is non-terminal and ", surface)
		switch {
		case !adminAPI && !hasBoundAgents && sessionProfilingEnabled && hasAPIToken:
			detail += "an API token is configured, but the session API is not mounted (restart required) and no listener/source_cidrs-bound agent identities are configured, so taint asks fail closed"
		case !adminAPI && !hasBoundAgents:
			detail += "no authenticated session API (requires session_profiling.enabled and API token) or listener/source_cidrs-bound agent identities are configured, so taint asks fail closed"
		case !adminAPI && !sessionProfilingEnabled && hasAPIToken:
			detail += "session_profiling.enabled is false (the session API returns 503 until profiling is enabled), so taint asks fail closed"
		case !adminAPI && !sessionProfilingEnabled:
			detail += "session_profiling.enabled is false and no authenticated session API token is configured, so taint asks fail closed"
		case !adminAPI && hasAPIToken:
			detail += "an API token is configured, but the session API is not mounted (restart required), so taint asks fail closed"
		case !adminAPI:
			detail += "no authenticated session API token is configured, so taint asks fail closed"
		default:
			detail += "no listener/source_cidrs-bound agent identities are configured (anonymous, header-declared and default-identity sessions have no verified task subject and cannot receive /api/v1/sessions/{key}/task grants; non-hostile untrusted asks can still use /api/v1/sessions/{key}/trust), so hostile task asks fail closed"
		}
		return ApprovalSurfaceAssessment{
			Surface:       surface,
			Producer:      "taint",
			Configured:    true,
			Answerability: ApprovalAnswerabilityUnreachableClosed,
			Detail:        detail,
			Next:          "Enable session_profiling, configure an authenticated session API token, and bind an agent with a per-agent listener or source_cidrs for exact task grants, or declare an explicit scoped rule.",
		}
	}
}

type mcpDeferRuleSummary struct {
	allowApprovalRules        int
	allowApprovalWithResolver int
	stepUpOnlyRules           int
	inventoryOnlyRules        int
	unresolvableRules         int
}

func (c *Config) summarizeMCPDeferRules() mcpDeferRuleSummary {
	var s mcpDeferRuleSummary
	if !c.MCPToolPolicy.Enabled {
		return s
	}
	matchedRule := false
	for _, r := range c.MCPToolPolicy.Rules {
		effectiveAction := r.Action
		if effectiveAction == "" {
			effectiveAction = c.MCPToolPolicy.Action
		}
		if effectiveAction != ActionDefer {
			continue
		}
		matchedRule = true
		rp := r.ResolutionPolicy
		if rp == nil || !rp.HasAffirmativeSignal() {
			s.unresolvableRules++
			continue
		}
		switch {
		case rp.AllowOn.Approval:
			s.allowApprovalRules++
			if rp.ResolverProfile != "" {
				if _, ok := c.MCPToolPolicy.DeferResolverProfiles[rp.ResolverProfile]; ok {
					s.allowApprovalWithResolver++
				}
			}
		case rp.AllowOn.ToolInventoryBaseline:
			// A rule that enables both tool_inventory_baseline and
			// step_up_on.approval_requests_human can still release on a clean
			// baseline confirmation, so do not classify it as step-up-only.
			s.inventoryOnlyRules++
		case rp.StepUpOn.ApprovalRequestsHuman:
			s.stepUpOnlyRules++
		}
	}
	if !matchedRule && c.MCPToolPolicy.Action == ActionDefer {
		s.unresolvableRules++
	}
	return s
}

func (c *Config) assessMCPDeferSurface(surface string, adminAPI bool) ApprovalSurfaceAssessment {
	timeout := c.Defer.TimeoutSeconds
	if timeout <= 0 {
		timeout = 2
	}
	summary := c.summarizeMCPDeferRules()
	inventoryNote := ""
	if summary.inventoryOnlyRules > 0 {
		inventoryNote = fmt.Sprintf("; %d tool_inventory_baseline-only rule(s) ignore operator approval and resolve only on baseline confirmation", summary.inventoryOnlyRules)
	}

	switch {
	case summary.unresolvableRules > 0:
		return ApprovalSurfaceAssessment{
			Surface:         surface,
			Producer:        "defer",
			Configured:      true,
			Answerability:   ApprovalAnswerabilityUnreachableClosed,
			ExplicitAskWarn: true,
			Detail:          fmt.Sprintf("answerability=unreachable_fail_closed: %s has %d defer rule(s) (timeout=%ds) without an affirmative resolution_policy, so held actions will time out closed", surface, summary.unresolvableRules, timeout),
			Next:            "Configure resolution_policy.allow_on.approval with a bound defer_resolver_profile (and optionally kill_switch.api_listen + API token for /api/v1/deferred as an additional channel), or tool_inventory_baseline, or use block/warn.",
		}
	case summary.stepUpOnlyRules > 0:
		return ApprovalSurfaceAssessment{
			Surface:         surface,
			Producer:        "defer",
			Configured:      true,
			Answerability:   ApprovalAnswerabilityUnreachableClosed,
			ExplicitAskWarn: true,
			Detail:          fmt.Sprintf("answerability=unreachable_fail_closed: %s has %d defer rule(s) (timeout=%ds) permitting only step_up_on.approval_requests_human without allow_on.approval; MCP defer release denies non-allow resolutions", surface, summary.stepUpOnlyRules, timeout),
			Next:            "Enable resolution_policy.allow_on.approval while keeping a bound defer_resolver_profile (and optionally configure /api/v1/deferred as an additional channel), or use block/warn.",
		}
	case summary.allowApprovalRules > 0:
		allApprovalBound := summary.allowApprovalWithResolver == summary.allowApprovalRules
		switch {
		case adminAPI:
			return ApprovalSurfaceAssessment{
				Surface:       surface,
				Producer:      "defer",
				Configured:    true,
				Answerability: ApprovalAnswerabilityOperatorAPIGrant,
				Detail:        fmt.Sprintf("answerability=operator_api_grantable: %s held actions (defer, timeout=%ds) with allow_on.approval can be resolved via /api/v1/deferred; defer governs mcp_tool_policy rules only, not taint asks%s", surface, timeout, inventoryNote),
			}
		case allApprovalBound:
			return ApprovalSurfaceAssessment{
				Surface:       surface,
				Producer:      "defer",
				Configured:    true,
				Answerability: ApprovalAnswerabilityDeferResolverOnly,
				Detail:        fmt.Sprintf("answerability=defer_resolver_only: %s held actions (defer, timeout=%ds) with allow_on.approval rely on bound defer_resolver_profiles with no /api/v1/deferred admin API; defer governs mcp_tool_policy rules only, not taint asks%s", surface, timeout, inventoryNote),
			}
		default:
			return ApprovalSurfaceAssessment{
				Surface:         surface,
				Producer:        "defer",
				Configured:      true,
				Answerability:   ApprovalAnswerabilityUnreachableClosed,
				ExplicitAskWarn: true,
				Detail:          fmt.Sprintf("answerability=unreachable_fail_closed: %s has defer approval rule(s) (timeout=%ds) without a bound defer_resolver_profile or authenticated /api/v1/deferred API, so held actions will time out closed", surface, timeout),
				Next:            "Bind resolution_policy.resolver_profile to an entry in defer_resolver_profiles, or configure kill_switch.api_listen and an API token.",
			}
		}
	default:
		// All active defer rules rely exclusively on tool_inventory_baseline;
		// human/operator approval cannot open them (approvalDecision resolves
		// non-permitted allow to block). Valid config, so emit info (not warn).
		return ApprovalSurfaceAssessment{
			Surface:       surface,
			Producer:      "defer",
			Configured:    true,
			Answerability: ApprovalAnswerabilityUnreachableClosed,
			Detail:        fmt.Sprintf("answerability=unreachable_fail_closed: %s defer rule(s) (timeout=%ds) allow resolution only via tool_inventory_baseline, not operator approval or defer_resolver_profiles; operator approve resolves closed", surface, timeout),
		}
	}
}

func (c *Config) hasMCPDeferPolicy() bool {
	if !c.MCPToolPolicy.Enabled {
		return false
	}
	if len(c.MCPToolPolicy.Rules) == 0 {
		return c.MCPToolPolicy.Action == ActionDefer
	}
	for _, r := range c.MCPToolPolicy.Rules {
		effectiveAction := r.Action
		if effectiveAction == "" {
			effectiveAction = c.MCPToolPolicy.Action
		}
		if effectiveAction == ActionDefer {
			return true
		}
	}
	return false
}

func (c *Config) proxySessionAPIReady(ctx ApprovalReachabilityContext) bool {
	if ctx.AdminAPIConfigured != nil {
		return *ctx.AdminAPIConfigured
	}
	return c.SessionProfiling.Enabled && c.EffectiveKillSwitchAPIToken() != ""
}

func (c *Config) mcpTaskAPIReady(ctx ApprovalReachabilityContext) bool {
	if ctx.MCPTaskAPIConfigured != nil {
		return *ctx.MCPTaskAPIConfigured
	}
	return c.SessionProfiling.Enabled && c.KillSwitch.APIListen != "" && c.EffectiveKillSwitchAPIToken() != ""
}

func (c *Config) mcpDeferAPIReady(ctx ApprovalReachabilityContext) bool {
	if ctx.MCPDeferAPIConfigured != nil {
		return *ctx.MCPDeferAPIConfigured
	}
	return c.Defer.Enabled && c.KillSwitch.APIListen != "" && c.EffectiveKillSwitchAPIToken() != ""
}

func (c *Config) mcpListenerAuthReady(ctx ApprovalReachabilityContext) bool {
	if ctx.MCPListenerAuthConfigured != nil {
		return *ctx.MCPListenerAuthConfigured
	}
	return c.MCPDoor.Enabled && len(c.MCPDoor.Enrollments) > 0
}

// FormatApprovalReachabilityNotices returns concise operator lines summarizing
// unreachable or opaque approval surfaces for startup and reload banners.
func FormatApprovalReachabilityNotices(assessments []ApprovalSurfaceAssessment) []string {
	var lines []string
	for _, a := range assessments {
		switch a.Answerability {
		case ApprovalAnswerabilityUnreachableClosed, ApprovalAnswerabilityUnsupportedOpaque:
			lines = append(lines, fmt.Sprintf("%s/%s: %s", a.Surface, a.Producer, a.Detail))
		}
	}
	return lines
}
