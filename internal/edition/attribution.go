// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package edition

// Selection methods identify the branch that supplied the label. A listener
// or source address can select policy without identifying the calling process.
const (
	SelectionListener      = "listener"
	SelectionSourceIP      = "source_ip"
	SelectionConfigDefault = "config_default"
	SelectionHeader        = "header"
	SelectionQuery         = "query"
	SelectionLaunch        = "launch"
	SelectionFallback      = "fallback"

	PolicyNamedProfile = "named_profile"
	PolicyFallback     = "fallback"
	PolicyReverse      = "reverse"

	CallerUnverified           = "unverified"
	CallerChildProxyCredential = "child_proxy_credential"
	Unreported                 = "unreported"
)

// Attribution is unsigned diagnostic metadata. Its closed vocabulary keeps
// request data out of the probe and local audit fields. It never grants trust.
type Attribution struct {
	method, policy, caller string
}

// Fields returns the selection method, applied policy class and caller proof.
// Older resolvers report none of these. Never infer them from an actor grade.
func (a Attribution) Fields() (method, policy, caller string) {
	if a.method == "" {
		return Unreported, Unreported, Unreported
	}
	return a.method, a.policy, a.caller
}

// AttributionFor records the applied policy from the actual lookup result.
// A known header or query label may still run under the fallback profile.
func (id AgentIdentity) AttributionFor(resolved *ResolvedAgent) Attribution {
	if resolved == nil || resolved.Name == "" {
		return Attribution{}
	}
	policy := PolicyNamedProfile
	if resolved.Name == ProfileDefault {
		policy = PolicyFallback
	}
	return id.attribution(policy)
}

// ReverseAttribution describes a label on a reverse route. That handler
// uses its own policy even when the label maps to a named agent profile.
func (id AgentIdentity) ReverseAttribution() Attribution {
	return id.attribution(PolicyReverse)
}

func (id AgentIdentity) attribution(policy string) Attribution {
	switch id.SelectionMethod {
	case SelectionListener, SelectionSourceIP, SelectionConfigDefault, SelectionHeader, SelectionQuery, SelectionLaunch, SelectionFallback:
		return Attribution{method: id.SelectionMethod, policy: policy, caller: CallerUnverified}
	default:
		return Attribution{}
	}
}

// LaunchAttribution records the profile selected for the MCP invocation.
// The launcher has no per-message authentication result for the MCP client.
func LaunchAttribution(requested string, resolved *ResolvedAgent) Attribution {
	id := AgentIdentity{SelectionMethod: SelectionFallback}
	if requested != "" {
		id.SelectionMethod = SelectionLaunch
	}
	a := id.AttributionFor(resolved)
	if a.method != "" {
		a.caller = Unreported
	}
	return a
}

// WithChildProxyCredential applies only to a request for which the dedicated
// child forward handler verified possession of its invocation credential.
// This establishes neither a process identity nor the identity of an MCP peer.
func (a Attribution) WithChildProxyCredential() Attribution {
	if a.method != "" {
		a.caller = CallerChildProxyCredential
	}
	return a
}
