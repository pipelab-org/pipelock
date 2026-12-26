// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"context"

	"github.com/luckyPipewrench/pipelock/internal/egressobserve"
	"github.com/luckyPipewrench/pipelock/internal/metrics"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

func egressBodyResult(r BodyScanResult) metrics.EgressResult {
	found, incomplete := egressobserve.Matches(r.DLPMatches)
	found = found || r.observed.found || r.RedactedDLPOnly || (r.RedactionReport != nil && r.RedactionReport.TotalRedactions > 0)
	// A completed body scan can also report an unrelated policy decision.
	other := len(r.InjectionMatches) != 0 || len(r.AddressFindings) != 0 || r.EntropyFinding != nil
	incomplete = incomplete || r.observed.incomplete || r.ScanError != "" || r.FileInspectionIncomplete != "" || r.FileInspectionBlock ||
		r.UnscannedEncoding || r.RedactionBlockReason != "" || r.CredentialAudienceReceiptErr != nil || (!r.Clean && !found && !other)
	return egressobserve.Result(found, incomplete)
}

// Collect evidence before policy filters remove a match.
type httpEgressObservation struct {
	found, incomplete bool
	informational     []scanner.TextDLPMatch
	// sigV4 reports an AWS signature left out of the scan: in a header, by the
	// built-in allowance; in a body, by an operator's credential route.
	sigV4 bool
	// drops are the header matches let through by an operator setting, without
	// headers the proxy strips before sending.
	drops []droppedBodyDLPMatch
}

type (
	httpEgressKey        struct{}
	issuerObservationKey struct{}
)

func (o *httpEgressObservation) withContext(ctx context.Context) context.Context {
	return context.WithValue(ctx, httpEgressKey{}, o)
}

func (o *httpEgressObservation) add(matches []scanner.TextDLPMatch) {
	if o == nil {
		return
	}
	found, incomplete := egressobserve.Matches(matches)
	o.found = o.found || found
	o.incomplete = o.incomplete || incomplete
}

func (o *httpEgressObservation) text(r scanner.TextDLPResult) {
	if o == nil {
		return
	}
	o.add(r.Matches)
	o.add(r.InformationalMatches)
	if len(r.InformationalMatches) > 0 {
		o.informational = append(o.informational, r.InformationalMatches...)
	}
	o.incomplete = o.incomplete || r.Incomplete
}

func (o httpEgressObservation) header(r *BodyScanResult) metrics.EgressResult {
	if r != nil {
		o.add(r.DLPMatches)
		o.incomplete = o.incomplete || r.ScanError != "" || r.CredentialAudienceReceiptErr != nil
	}
	return egressobserve.Result(o.found, o.incomplete)
}
