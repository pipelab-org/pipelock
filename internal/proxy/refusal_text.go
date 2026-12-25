// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"slices"
	"strings"

	"github.com/luckyPipewrench/pipelock/internal/config"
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
func (r BodyScanResult) refusalText(reason, hostname string, cfg *config.Config) string {
	return r.refusalTextWithPromptBlock(reason, hostname, cfg, r.injectionEnforces(cfg))
}

// refusalTextWithPromptBlock formats a refusal when the caller already decided
// a prompt-injection hard block under a different config (for example, a live
// reloaded WebSocket config while DLP stays on the connection's opening config).
func (r BodyScanResult) refusalTextWithPromptBlock(reason, hostname string, cfg *config.Config, promptInjectionBlocked bool) string {
	return r.withAudienceExplanation(r.withScanFailure(r.withBlockingPromptInjection(r.nameWhatStopped(reason, hostname, cfg, promptInjectionBlocked), promptInjectionBlocked)))
}

// withBlockingPromptInjection preserves blocking prompt-injection names when
// another blocking cause (such as a DLP secret plus unread upload) led reason.
func (r BodyScanResult) withBlockingPromptInjection(reason string, promptInjectionBlocked bool) string {
	if !promptInjectionBlocked || len(r.InjectionMatches) == 0 || reason == "" {
		return reason
	}
	if strings.HasPrefix(reason, "request body contains prompt injection: ") || strings.HasPrefix(reason, "prompt injection: ") {
		return reason
	}
	return appendReasonNote(reason, "request body contains prompt injection: "+strings.Join(responseMatchNames(r.InjectionMatches), ", "))
}

// nameWhatStopped separates patterns that did not stop the request from the
// secrets a reason lists. Calling a warn-only match a secret sends the reader
// after the wrong value. Dropping it would lose its only log entry on some
// transports. A configured warn is separated only when another match still
// enforces; an escalated warning keeps naming its secret.
func (r BodyScanResult) nameWhatStopped(reason, hostname string, cfg *config.Config, promptInjectionBlocked bool) string {
	var warnPhrases []string
	if len(r.InjectionMatches) > 0 && !promptInjectionBlocked {
		warnPhrases = responseMatchNames(r.InjectionMatches)
	}
	if len(r.DLPMatches) == 0 && len(warnPhrases) == 0 {
		return reason
	}
	enforcing := r.enforcingDLPNames(hostname, cfg, promptInjectionBlocked)
	warning := slices.DeleteFunc(dlpMatchNames(r.DLPMatches), func(name string) bool { return slices.Contains(enforcing, name) })
	for _, phrase := range warnPhrases {
		if !slices.Contains(warning, phrase) {
			warning = append(warning, phrase)
		}
	}
	if len(warning) > 0 {
		note := scanner.RefusalWarningNote + strings.Join(warning, ", ")
		if len(r.DLPMatches) > 0 {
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
				case promptInjectionBlocked:
					cause = "request body contains prompt injection: " + strings.Join(responseMatchNames(r.InjectionMatches), ", ") + rest
				case r.addressEnforces():
					explanation, _ := r.enforcingAddressExplanation()
					cause = "address poisoning detected: " + explanation + rest
				case r.entropyEnforces(cfg):
					cause = bodyEntropyReason(r) + rest
				}
				return appendReasonNote(cause, note)
			}
		}
		if len(warnPhrases) > 0 {
			for _, prefix := range []string{"request body contains prompt injection: ", "prompt injection: "} {
				rest, ok := strings.CutPrefix(reason, prefix+strings.Join(warnPhrases, ", "))
				if !ok {
					continue
				}
				cause := strings.TrimPrefix(rest, "; ")
				switch {
				case len(enforcing) > 0:
					cause = bodySecretPrefix + strings.Join(enforcing, ", ") + rest
				case r.addressEnforces():
					explanation, _ := r.enforcingAddressExplanation()
					cause = "address poisoning detected: " + explanation + rest
				case r.entropyEnforces(cfg):
					cause = bodyEntropyReason(r) + rest
				}
				// If nothing else stopped the request, an adaptive escalation
				// upgraded this prompt warning to a block; keep naming the phrase.
				if cause == "" && r.ScanError == "" && !r.FileInspectionBlock && !r.UnscannedEncoding && !r.isRequestMemoryStop() {
					dlpWarn := slices.DeleteFunc(dlpMatchNames(r.DLPMatches), func(name string) bool { return slices.Contains(enforcing, name) })
					if len(dlpWarn) > 0 {
						return appendReasonNote(reason, scanner.RefusalWarningNote+strings.Join(dlpWarn, ", "))
					}
					return reason
				}
				return appendReasonNote(cause, note)
			}
		}
	}
	if reason != "" {
		appendedSecrets := slices.DeleteFunc(slices.Clone(enforcing), func(name string) bool {
			return (scanner.TextDLPMatch{PatternName: name}).IsInspectionLimit()
		})
		if len(appendedSecrets) > 0 && !hasBodySecretClause(reason) {
			reason = appendReasonNote(reason, bodySecretPrefix+strings.Join(appendedSecrets, ", "))
		}
		if len(warning) > 0 && !strings.Contains(reason, scanner.RefusalWarningNote) {
			reason = appendReasonNote(reason, scanner.RefusalWarningNote+strings.Join(warning, ", "))
		}
	}
	return reason
}

// hasBodySecretClause reports whether reason already starts with a DLP secret
// clause. Transports only emit DLP clauses at the start of a reason, so
// checking only the prefix avoids matching punctuation inside other pattern names.
func hasBodySecretClause(reason string) bool {
	return strings.HasPrefix(reason, bodySecretPrefix) || strings.HasPrefix(reason, reverseBodySecretPrefix)
}

// enforcingDLPNames lists the patterns a reader should treat as what stopped
// the request. Configured warn actions use the same decision as the block, but
// only when something else stopped it: another match, a failed scan, an unread
// or undecodable upload, or a non-DLP finding. Otherwise a warning was
// escalated, and a match counts unless the scanner itself marked it
// informational.
func (r BodyScanResult) enforcingDLPNames(hostname string, cfg *config.Config, promptInjectionBlocked bool) []string {
	if cfg != nil && (r.hasNonDLPBlockingCause(cfg, promptInjectionBlocked) || slices.ContainsFunc(r.DLPMatches, func(m scanner.TextDLPMatch) bool {
		return r.matchEnforces(m, hostname, cfg)
	})) {
		return dlpMatchNames(slices.DeleteFunc(slices.Clone(r.DLPMatches), func(m scanner.TextDLPMatch) bool {
			return !r.matchEnforces(m, hostname, cfg)
		}))
	}
	return dlpMatchNames(slices.DeleteFunc(slices.Clone(r.DLPMatches), scanner.TextDLPMatch.IsInformational))
}

// hasNonDLPBlockingCause reports whether something other than a DLP match can
// stop this request on its own, so a configured warn-only DLP match is not
// mistaken for an escalated secret block.
func (r BodyScanResult) hasNonDLPBlockingCause(cfg *config.Config, promptInjectionBlocked bool) bool {
	return r.ScanError != "" || r.FileInspectionBlock || r.UnscannedEncoding || r.isRequestMemoryStop() ||
		promptInjectionBlocked || r.addressEnforces() || r.entropyEnforces(cfg)
}

// isRequestMemoryStop reports whether the scan stopped for proxy memory limits.
func (r BodyScanResult) isRequestMemoryStop() bool {
	return r.Reason == scanner.RequestMemoryReason || strings.HasSuffix(r.Reason, "; "+scanner.RequestMemoryReason)
}

// injectionEnforces reports whether prompt-injection matches enforce a block.
func (r BodyScanResult) injectionEnforces(cfg *config.Config) bool {
	return shouldHardBlockBodyPromptInjection(r, "", cfg)
}

// addressEnforces reports whether any address-protection finding enforces a block.
func (r BodyScanResult) addressEnforces() bool {
	_, ok := r.enforcingAddressExplanation()
	return ok
}

// enforcingAddressExplanation returns the explanation for the first blocking
// address-protection finding, or the first finding when actions are unset.
func (r BodyScanResult) enforcingAddressExplanation() (string, bool) {
	if len(r.AddressFindings) == 0 {
		return "", false
	}
	hasAction := false
	for _, f := range r.AddressFindings {
		if f.Action != "" {
			hasAction = true
			if f.Action == config.ActionBlock {
				return f.Explanation, true
			}
		}
	}
	if !hasAction {
		return r.AddressFindings[0].Explanation, true
	}
	return "", false
}

// entropyEnforces reports whether the entropy finding's own policy blocks.
func (r BodyScanResult) entropyEnforces(cfg *config.Config) bool {
	if r.EntropyFinding == nil {
		return false
	}
	if r.EntropyAction != "" {
		return r.EntropyAction == config.ActionBlock
	}
	if cfg != nil {
		return cfg.RequestBodyScanning.ContentEntropyAction == config.ActionBlock
	}
	return true
}

// matchEnforces reports whether this match's own policy stops the request.
// Core patterns and inspection limits stay enforcing through the existing
// hard-block and action decisions.
func (r BodyScanResult) matchEnforces(m scanner.TextDLPMatch, hostname string, cfg *config.Config) bool {
	one := r
	one.DLPMatches = []scanner.TextDLPMatch{m}
	if cfg.EnforceEnabled() && requestBodyDLPAction(one.DLPMatches, cfg.RequestBodyScanning.Action, cfg.RequestBodyScanning.PatternActions) == config.ActionBlock {
		return true
	}
	return shouldHardBlockBodyCriticalDLP(one, hostname, cfg)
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
