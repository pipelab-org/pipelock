// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package proxy

import "github.com/luckyPipewrench/pipelock/internal/identitykey"

import (
	"context"
	"net/http"
	"net/url"
	"strings"

	"github.com/luckyPipewrench/pipelock/internal/envelope"
	"github.com/luckyPipewrench/pipelock/internal/scanner"

	"github.com/luckyPipewrench/pipelock/internal/edition"
)

// agentAnonymous is the fallback agent name when no header/query/context
// override identifies the caller. Used by proxy handlers for display.
// Agent resolution logic lives in internal/edition/.
// agentAnonymous mirrors identitykey.AnonymousAgent by reference, not by copy,
// so the two cannot drift. See that constant for why the agreement matters.
const agentAnonymous = identitykey.AnonymousAgent

// AgentHeader re-exports the canonical agent header from edition.
// Used by proxy tests and any proxy-internal code that needs it.
const AgentHeader = edition.AgentHeader

// agentQueryParam is the URL query parameter pipelock uses as a
// self-declared agent identity hint. Agent resolution in edition.Agent
// reads it alongside AgentHeader.
const agentQueryParam = "agent"

// forwardedClientHeaders are HTTP headers that allow a caller to
// assert the original client IP or routing path downstream. When
// pipelock acts as a forward proxy or TLS interception middlebox,
// pass-through of these headers lets a malicious caller poison
// destination log attribution, geo checks, abuse rate-limiters, and
// any auth heuristic that keys off "origin". Pipelock has its own
// verified client_ip available; it does not need attacker-supplied
// hints and must not forward them blindly. Stripping matches what
// production forward proxies typically do when they do NOT intend to
// re-author the headers authoritatively.
var forwardedClientHeaders = []string{
	"X-Forwarded-For",
	"X-Real-IP",
	"X-Forwarded-Host",
	"X-Forwarded-Proto",
	"X-Forwarded-Port",
	"Forwarded",
	"Via",
}

// stripClientIdentityHeaders removes the internal agent header and the headers a
// client can use to assert its own address or route.
func stripClientIdentityHeaders(h http.Header) {
	h.Del(AgentHeader)
	for _, name := range forwardedClientHeaders {
		h.Del(name)
	}
}

// stripInternalIdentity removes both the X-Pipelock-Agent header and
// the ?agent= query parameter from an outbound request so
// attacker-supplied identity hints cannot bleed through to downstream
// services. It also strips forwarded client-IP assertion headers
// (X-Forwarded-For, X-Real-IP, Forwarded, Via, and the related
// X-Forwarded-* family) because pipelock knows the verified client_ip
// and must not pass an attacker-supplied lie through to the backend.
//
// Without these strips, round-2 of the pre-tag gate showed:
//   - caller sending X-Pipelock-Agent: evil-actor lands that header
//     on the destination despite bind_default_agent_identity;
//   - caller sending X-Forwarded-For: 1.2.3.4 poisons the destination's
//     `origin` attribution (httpbin reported "1.2.3.4, <real-ip>").
func stripInternalIdentity(r *http.Request) {
	if r == nil {
		return
	}
	stripClientIdentityHeaders(r.Header)
	if r.URL == nil {
		return
	}
	stripAgentHint(r.URL)
}

// stripAgentHint removes the ?agent= query parameter.
func stripAgentHint(u *url.URL) {
	q := u.Query()
	if !q.Has(agentQueryParam) {
		return
	}
	q.Del(agentQueryParam)
	u.RawQuery = q.Encode()
}

const (
	// redactedAgentName stands in for a self-declared agent name that must not be
	// shown. No client name can contain brackets.
	redactedAgentName = "[redacted]"

	// reservedAgentName is how redactedAgentName reads in a signed SPIFFE label.
	reservedAgentName = "redacted"

	// maxDeclaredAgentName bounds the check, which runs under the reload lock. A
	// name is cut at 64 characters anyway.
	maxDeclaredAgentName = 256
)

// withoutSecretName replaces a self-declared agent name that holds a secret.
// The name goes into logs, receipts, session keys and signed actor labels, so it
// is replaced once, before any of them reads it. The request keeps the original
// header or query, and scanning still sees it. A match that only warns counts,
// because the request then goes through with the name in its log lines. A name
// that is too long or that no scanner could check is replaced too.
//
// Policy that matches on the name still uses the original, so hiding it changes no
// decision.
//
// The caller holds the reload lock, so a reload cannot close the scanners during
// the check. baseHeld means that the caller already holds base in use.
func withoutSecretName(r *http.Request, id edition.AgentIdentity, base, profile *scanner.Scanner, baseHeld bool) edition.AgentIdentity {
	var declared string
	switch {
	case id.Name == "" || id.Auth != envelope.ActorAuthSelfDeclared:
		return id
	case id.SelectionMethod == edition.SelectionHeader:
		declared = r.Header.Get(AgentHeader)
	case id.SelectionMethod == edition.SelectionQuery:
		declared = r.URL.Query().Get(agentQueryParam)
	default:
		return id
	}
	withheld := id
	withheld.Name, withheld.PolicyName = redactedAgentName, id.Name
	if len(declared) > maxDeclaredAgentName || strings.Trim(id.Name, "-") == reservedAgentName || base == nil {
		return withheld
	}
	// Cleaning a name can cut a secret short, and it can also complete one by
	// turning another character into an underscore. Check both forms.
	for _, name := range []string{declared, id.Name} {
		if !agentNameIsClean(r.Context(), base, name, baseHeld) ||
			profile != nil && profile != base && !agentNameIsClean(r.Context(), profile, name, false) {
			return withheld
		}
	}
	return id
}

// withPolicyAgent keeps the name that policy matches on when the shown name is a
// placeholder.
func withPolicyAgent(ctx context.Context, id edition.AgentIdentity) context.Context {
	if id.PolicyName == "" {
		return ctx
	}
	return context.WithValue(ctx, ctxKeyPolicyAgent, id.PolicyName)
}

// policyAgent returns the name that contract rules, authority grants and address
// allowlists match on. Pass it only to those three: it may hold a secret.
func policyAgent(ctx context.Context, agent string) string {
	if name, ok := ctx.Value(ctxKeyPolicyAgent).(string); ok {
		return name
	}
	return agent
}

func agentNameIsClean(ctx context.Context, sc *scanner.Scanner, name string, held bool) bool {
	// A retiring scanner refuses new users, and an existing hold still protects it.
	if !held {
		release, ok := sc.BeginUse()
		if !ok {
			return false
		}
		defer release()
	}
	result := sc.ScanTextForDLPQuiet(ctx, name)
	return result.Clean && len(result.InformationalMatches) == 0
}

// profileScanner returns the scanner of the resolved agent profile, if any.
func profileScanner(resolved *edition.ResolvedAgent) *scanner.Scanner {
	if resolved == nil {
		return nil
	}
	return resolved.Scanner
}
