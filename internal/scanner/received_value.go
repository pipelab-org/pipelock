// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"slices"
	"strings"

	"github.com/luckyPipewrench/pipelock/internal/carddlp"
	"github.com/luckyPipewrench/pipelock/internal/config"
)

// receivedValueKind records what removing a rule's match from received text
// achieves. Most rules stay receivedValuePartial: they match a marker or an
// identifier beside the secret, such as a private key header, and removing that
// would hide the marker and deliver the secret.
type receivedValueKind uint8

const (
	receivedValuePartial receivedValueKind = iota
	// receivedValueWhole matches the complete sensitive value.
	receivedValueWhole
	// receivedValuePublic matches a complete identifier that its issuer
	// documents as not secret.
	receivedValuePublic
)

// ReceivedValues selects which whole values RemoveReceivedValues removes.
type ReceivedValues uint8

const (
	// ReceivedPublic selects documented public identifiers.
	ReceivedPublic ReceivedValues = 1 << iota
	// ReceivedSensitive selects card numbers and JWTs.
	ReceivedSensitive
)

func (which ReceivedValues) includes(kind receivedValueKind) bool {
	switch kind {
	case receivedValuePublic:
		return which&ReceivedPublic != 0
	case receivedValueWhole:
		return which&ReceivedSensitive != 0
	default:
		return false
	}
}

const (
	patternNameJWT                 = "JWT Token"
	patternNameGoogleOAuthClientID = "Google OAuth Client ID"
)

// classifyReceivedValue grants a kind only to unmodified shipped rules. An
// operator's own rule, a bundle rule, or a preset that raises the severity
// keeps blocking the whole response.
func classifyReceivedValue(p config.DLPPattern, builtInCard bool) receivedValueKind {
	switch {
	case builtInCard:
		return receivedValueWhole
	case !config.IsUnmodifiedShippedDLPPattern(p):
		return receivedValuePartial
	case p.Name == patternNameJWT:
		return receivedValueWhole
	case p.Name == patternNameGoogleOAuthClientID:
		// OAuth 2.0 defines the client identifier as not a secret:
		// https://www.rfc-editor.org/rfc/rfc6749#section-2.2
		return receivedValuePublic
	default:
		return receivedValuePartial
	}
}

// receivedValueKindFor resolves a finding to its rule. Findings carry a name,
// so a name shared by two rules resolves to neither.
func (s *Scanner) receivedValueKindFor(m TextDLPMatch) receivedValueKind {
	kind, seen := receivedValuePartial, false
	for _, p := range s.dlpPatterns {
		if !strings.EqualFold(p.name, m.PatternName) {
			continue
		}
		if seen || m.Bundle != "" {
			return receivedValuePartial
		}
		kind, seen = p.receivedValue, true
	}
	return kind
}

// ReceivedValuesRemovable reports whether every enforcing finding came from a
// rule whose match is the whole value. publicOnly is also true when each of
// them is a documented public identifier.
func (s *Scanner) ReceivedValuesRemovable(matches []TextDLPMatch) (removable, publicOnly bool) {
	publicOnly = true
	for _, m := range matches {
		if m.IsInformational() {
			continue
		}
		kind := s.receivedValueKindFor(m)
		if kind == receivedValuePartial {
			return false, false
		}
		removable = true
		publicOnly = publicOnly && kind == receivedValuePublic
	}
	return removable, removable && publicOnly
}

// RemoveReceivedValues replaces each whole value found in the original text
// with a label naming the rule. It searches the text itself, never offsets from
// a normalized view, so a value visible only after decoding or joining stays in
// place. The caller must rescan the result and refuse it if anything is left.
func (s *Scanner) RemoveReceivedValues(text string, which ReceivedValues) string {
	type cut struct {
		start, end int
		name       string
	}
	var cuts []cut
	for _, p := range s.dlpPatterns {
		switch {
		case !which.includes(p.receivedValue):
		case p.builtInCreditCard:
			carddlp.VisitWritten(text, func(c carddlp.Candidate) bool {
				if !c.PublicExample {
					cuts = append(cuts, cut{c.Start, c.End, p.name})
				}
				return false
			})
		default:
			for _, loc := range p.re.FindAllStringIndex(text, -1) {
				cuts = append(cuts, cut{loc[0], loc[1], p.name})
			}
		}
	}
	if len(cuts) == 0 {
		return text
	}
	slices.SortStableFunc(cuts, func(a, b cut) int { return a.start - b.start })
	var out strings.Builder
	at := 0
	for _, c := range cuts {
		if c.start >= at {
			out.WriteString(text[at:c.start])
			out.WriteString("[pipelock withheld: " + c.name + "]")
		}
		// Overlapping candidates are removed as one run.
		at = max(at, c.end)
	}
	out.WriteString(text[at:])
	return out.String()
}
