// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/luckyPipewrench/pipelock/internal/addressprotect"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

// bodyInjectionStop is why one wording check of a body did not finish.
type bodyInjectionStop struct {
	err     string
	limited bool // a decoding limit, not a canceled or failed scan
}

// stops records an unfinished check and reports whether the checks after it are
// skipped. With pastLimits set, a decoding limit doesn't skip them.
func (s *bodyInjectionStop) stops(r scanner.ResponseScanResult, pastLimits bool) bool {
	if !r.Failed() {
		return false
	}
	if !pastLimits || !r.InspectionIncomplete {
		*s = bodyInjectionStop{err: r.ScanError}
		return true
	}
	if s.err == "" {
		*s = bodyInjectionStop{err: r.ScanError, limited: true}
	}
	return false
}

// deliversIncomplete reports whether an unfinished scan is reported instead of
// refused.
func (req BodyScanRequest) deliversIncomplete() bool {
	return req.AuditMode && !req.RefuseIncomplete
}

// stillAudits reports that the live config for profile has enforcement off. A
// tunnel or socket keeps the config it was admitted with, so a reload to
// enforcement has to be read here to reach its next request.
func (p *Proxy) stillAudits(profile string) bool {
	if p == nil {
		return false
	}
	live := p.liveAgentConfig(profile)
	return live != nil && !live.EnforceEnabled()
}

func requestScanExpired(ctx context.Context) bool {
	return errors.Is(context.Cause(ctx), errRequestScanTimeout)
}

func isEncodedContentLimit(m scanner.TextDLPMatch) bool {
	return m.PatternName == scanner.UninspectableEncodedContentPattern
}

// incompleteBodyDeliverable reports whether audit mode forwards body although
// its scan reached the decoding limit or the deadline. Every other refusal
// stands: a body that can't be replayed, a redaction failure, a JSON number
// limit, and a completed finding that blocks in audit mode.
func incompleteBodyDeliverable(body []byte, result BodyScanResult, req BodyScanRequest, expired bool) bool {
	if !req.deliversIncomplete() || body == nil || result.RedactionBlockReason != "" || result.FileInspectionBlock ||
		result.UnscannedEncoding || result.CredentialAudienceReceiptErr != nil {
		return false
	}
	if !expired && !result.continuedPastLimit && !slices.ContainsFunc(result.DLPMatches, isEncodedContentLimit) {
		return false
	}
	result = result.withoutEncodedContentLimit()
	return !scanner.HasInspectionLimit(result.DLPMatches) && !completedFindingBlocks(result, req)
}

// withoutEncodedContentLimit leaves only completed findings. An unfinished scan
// of the redacted body can't show that an earlier finding is gone, so findings
// from before redaction count again.
func (r BodyScanResult) withoutEncodedContentLimit() BodyScanResult {
	matches := slices.DeleteFunc(slices.Clone(r.DLPMatches), isEncodedContentLimit)
	before := slices.DeleteFunc(slices.Clone(r.beforeRedaction), isEncodedContentLimit)
	if len(matches) == 0 && len(before) > 0 {
		r.RedactedDLPOnly = r.RedactionReport != nil && r.RedactionReport.Applied
	}
	r.DLPMatches = uniqueBodyDLPMatches(append(matches, before...))
	r.RedactedDLPOnly = r.RedactedDLPOnly && len(r.DLPMatches) > 0
	return r
}

// deliverIncompleteBody turns an unfinished scan into the warning audit mode
// reports. The limit moves out of the findings, so only completed findings
// choose an action or an adaptive score.
func deliverIncompleteBody(result BodyScanResult, req BodyScanRequest, expired bool) BodyScanResult {
	var limits []string
	switch {
	case expired:
		limits = append(limits, errRequestScanTimeout.Error())
	default:
		if slices.ContainsFunc(result.DLPMatches, isEncodedContentLimit) {
			limits = append(limits, scanner.WithCompressionInspectionDetail(scanner.UninspectableEncodedContentPattern, result.DLPMatches))
		}
		if result.ScanError != "" {
			limits = append(limits, result.ScanError)
		}
	}
	result = result.withoutEncodedContentLimit()
	result.Clean = false
	result.continuedPastLimit = false
	result.InspectionIncomplete = strings.Join(limits, "; ")
	result.ScanError = result.InspectionIncomplete

	result.Action = config.ActionWarn
	if len(result.DLPMatches) > 0 {
		result.Action = config.StrongestAction(result.Action, requestBodyDLPAction(result.DLPMatches, req.Action, req.PatternActions))
	}
	if result.EntropyFinding != nil {
		result.Action = config.StrongestAction(result.Action, result.EntropyAction)
	}
	if len(result.AddressFindings) > 0 {
		result.Action = config.StrongestAction(result.Action, addressprotect.StrictestAction(result.AddressFindings))
	}

	result.Reason = result.incompleteNote()
	if finding := result.leadingFinding(); finding != "" {
		result.Reason = finding + "; " + result.Reason
	}
	result.Reason = appendUnreadUpload(result.Reason, result.FileInspectionIncomplete)
	return result
}

// incompleteNote names the limit and the size, and nothing from the body.
func (r BodyScanResult) incompleteNote() string {
	return fmt.Sprintf("%s%s; %d bytes not fully checked", scanner.IncompleteBodyPrefix, r.InspectionIncomplete, r.BodyBytes)
}

// leadingFinding describes the completed finding a reason names first.
func (r BodyScanResult) leadingFinding() string {
	switch {
	case len(r.DLPMatches) > 0:
		return bodySecretPrefix + strings.Join(dlpMatchNames(r.DLPMatches), ", ")
	case len(r.InjectionMatches) > 0:
		return "request body contains prompt injection: " + strings.Join(responseMatchNames(r.InjectionMatches), ", ")
	case len(r.AddressFindings) > 0:
		return "address poisoning detected: " + r.AddressFindings[0].Explanation
	case r.EntropyFinding != nil:
		return bodyEntropyReason(r)
	}
	return ""
}

// IsIncompleteScanOnly reports a body audit mode delivers with an unfinished
// scan and no finding that is a reason to refuse. The limit is Pipelock's own
// and says nothing about the session, so it adds no score.
func (r BodyScanResult) IsIncompleteScanOnly() bool {
	return r.InspectionIncomplete != "" &&
		(len(r.DLPMatches) == 0 || scanner.OnlyInformational(r.DLPMatches)) && len(r.InjectionMatches) == 0 &&
		len(r.AddressFindings) == 0 && r.EntropyFinding == nil && !r.RedactedDLPOnly && r.RedactionBlockReason == "" &&
		r.HeaderName == "" && r.CredentialAudienceReceiptErr == nil
}
