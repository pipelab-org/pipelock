// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package proxy

import "github.com/luckyPipewrench/pipelock/internal/identitykey"

import (
	"context"
	"net/http"
	"net/url"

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

// redactedAgentName stands in for a self-declared agent name that holds a
// secret. Brackets keep it distinct from accepted agent names.
const redactedAgentName = "[redacted]"

// withoutSecretName replaces a self-declared agent name that holds a secret.
// The name goes into logs, receipts, session keys and signed actor labels, so it
// is replaced once, before any of them reads it. The request keeps the original
// header or query, and scanning still sees it. A match that only warns counts,
// because the request then goes through with the name in its log lines. A name
// that no scanner could check is replaced too.
func withoutSecretName(r *http.Request, id edition.AgentIdentity, base, profile *scanner.Scanner, baseHeld bool) edition.AgentIdentity {
	// Check what was sent. The cleaned name is cut at a length limit, so it can
	// hold part of a secret that no longer matches a pattern.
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
	if base == nil || !agentNameIsClean(r.Context(), base, declared, baseHeld) {
		id.Name = redactedAgentName
		return id
	}
	if profile != nil && profile != base && !agentNameIsClean(r.Context(), profile, declared, false) {
		id.Name = redactedAgentName
	}
	return id
}

func agentNameIsClean(ctx context.Context, sc *scanner.Scanner, declared string, held bool) bool {
	// Close refuses new users as soon as retirement starts. An existing
	// hold still protects this scan until the caller releases it.
	if !held {
		release, ok := sc.BeginUse()
		if !ok {
			return false
		}
		defer release()
	}
	result := sc.ScanTextForDLPQuiet(ctx, declared)
	return result.Clean && len(result.InformationalMatches) == 0
}

// profileScanner returns the scanner of the resolved agent profile, if any.
func profileScanner(resolved *edition.ResolvedAgent) *scanner.Scanner {
	if resolved == nil {
		return nil
	}
	return resolved.Scanner
}
