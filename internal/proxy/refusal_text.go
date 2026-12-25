// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"slices"
	"strings"

	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

// Prefixes a transport writes before the DLP pattern names in a body refusal.
const (
	bodySecretPrefix        = "request body contains secret: "
	reverseBodySecretPrefix = "DLP: "
)

// refusalText is the body refusal a person reads in the response and the log.
// The reason it starts from stays as it is on the receipt and in adaptive
// scoring, which counts a repeated denial by that exact text.
func (r BodyScanResult) refusalText(reason string) string {
	return r.withAudienceExplanation(r.withScanFailure(r.nameWhatStopped(reason)))
}

// nameWhatStopped separates patterns that only warn from the secrets a reason
// lists. Calling a warn-only match a secret sends the reader after the wrong
// value. Dropping it would lose its only log entry on some transports.
func (r BodyScanResult) nameWhatStopped(reason string) string {
	enforcing := dlpMatchNames(slices.DeleteFunc(slices.Clone(r.DLPMatches), scanner.TextDLPMatch.IsInformational))
	warning := slices.DeleteFunc(dlpMatchNames(r.DLPMatches), func(name string) bool { return slices.Contains(enforcing, name) })
	if len(warning) == 0 {
		return reason
	}
	note := scanner.RefusalWarningNote + strings.Join(warning, ", ")
	for _, prefix := range []string{bodySecretPrefix, reverseBodySecretPrefix} {
		rest, ok := strings.CutPrefix(reason, prefix+strings.Join(dlpMatchNames(r.DLPMatches), ", "))
		if !ok {
			continue
		}
		if len(enforcing) > 0 {
			return prefix + strings.Join(enforcing, ", ") + "; " + note + rest
		}
		// Every listed pattern only warns, so something else stopped it.
		cause := strings.TrimPrefix(rest, "; ")
		switch {
		case len(r.InjectionMatches) > 0:
			cause = "request body contains prompt injection: " + strings.Join(responseMatchNames(r.InjectionMatches), ", ") + rest
		case len(r.AddressFindings) > 0:
			cause = "address poisoning detected: " + r.AddressFindings[0].Explanation + rest
		case r.EntropyFinding != nil:
			cause = bodyEntropyReason(r) + rest
		}
		return appendReasonNote(cause, note)
	}
	return reason
}

// withScanFailure says when the scan itself also failed. A failed scan refuses
// the request on its own, so a reason naming only a finding would leave the
// reader to fix that and be refused again.
func (r BodyScanResult) withScanFailure(reason string) string {
	if r.ScanError == "" || strings.Contains(reason, r.ScanError) {
		return reason
	}
	return appendReasonNote(reason, scanner.RefusalScanFailedNote+r.ScanError)
}

// appendReasonNote adds note to reason. An unread upload and an undecoded body
// are recognized by their ending, so the note goes in front of that ending.
func appendReasonNote(reason, note string) string {
	if reason == "" {
		return note
	}
	for _, suffix := range []string{scanner.IncompleteFileGovernedSuffix, scanner.UnscannedEncodingSuffix} {
		if head, ok := strings.CutSuffix(reason, "; "+suffix); ok {
			return head + "; " + note + "; " + suffix
		}
	}
	return reason + "; " + note
}
