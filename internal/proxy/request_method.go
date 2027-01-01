// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"context"
	"net/http"
	"strings"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/egressobserve"
	"github.com/luckyPipewrench/pipelock/internal/metrics"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

// withheldRequestMethod stands in for a client-chosen method that DLP has not
// cleared. It matches the metrics label for unlisted methods.
const withheldRequestMethod = "OTHER"

type heldRequestMethodKey struct{}

// heldRequestMethod keeps a client-chosen method out of the request itself, so
// code that logs, signs a receipt for or measures the request cannot copy it.
type heldRequestMethod struct {
	original string
	cleared  bool
}

func heldMethod(r *http.Request) *heldRequestMethod {
	held, _ := r.Context().Value(heldRequestMethodKey{}).(*heldRequestMethod)
	return held
}

// withholdRequestMethod replaces a method that is not a known name with a
// placeholder. admitRequestMethod restores it once DLP finds nothing in it.
func withholdRequestMethod(r *http.Request) *http.Request {
	if config.KnownHTTPMethod(r.Method) || heldMethod(r) != nil {
		return r
	}
	held := r.WithContext(context.WithValue(r.Context(), heldRequestMethodKey{}, &heldRequestMethod{original: r.Method}))
	held.Method = withheldRequestMethod
	return held
}

// outboundRequestMethod returns the method the client sent, for the upstream
// request and for signatures that cover the method.
func outboundRequestMethod(r *http.Request) string {
	if held := heldMethod(r); held != nil {
		return held.original
	}
	return r.Method
}

// recordedRequestMethod returns the method that may be written to a record of
// an outbound request, which carries the original.
func recordedRequestMethod(r *http.Request) string {
	if held := heldMethod(r); held != nil && !held.cleared && r.Method == held.original {
		return withheldRequestMethod
	}
	return r.Method
}

// withRecordedRequestMethod returns r, or a copy of an outbound request whose
// method may be written to a record.
func withRecordedRequestMethod(r *http.Request) *http.Request {
	if r == nil {
		return nil
	}
	method := recordedRequestMethod(r)
	if method == r.Method {
		return r
	}
	recorded := r.WithContext(r.Context())
	recorded.Method = method
	return recorded
}

// withOutboundRequestMethod runs fn while r carries the client's method.
func withOutboundRequestMethod(r *http.Request, fn func() error) error {
	recorded := r.Method
	r.Method = outboundRequestMethod(r)
	defer func() { r.Method = recorded }()
	return fn()
}

// requestMethodFinding reports DLP evidence in a client-chosen method. err is
// set when the scan stopped, including if it had already found a match.
type requestMethodFinding struct {
	matches       []scanner.TextDLPMatch
	informational []scanner.TextDLPMatch
	err           error
	blocks        bool
}

func (f *requestMethodFinding) refused() bool { return f != nil && f.blocks }

// observed reports an enforcing match that audit mode lets through.
func (f *requestMethodFinding) observed() bool {
	return f != nil && !f.blocks && len(f.matches) > 0
}

func (f *requestMethodFinding) reason() string {
	return scanner.RequestMethodDLPPrefix + strings.Join(dlpMatchNames(f.matches), ", ")
}

// result expresses the finding as a URL-stage result for session scoring.
func (f *requestMethodFinding) result() scanner.Result {
	return scanner.Result{Scanner: scanner.ScannerDLP, Reason: f.reason(), Score: 1}
}

// admitRequestMethod scans a client-chosen method and restores it when clean.
//
// The method is part of the request line, so it follows URL policy: the scan
// does not depend on request_body_scanning, a match is refused in enforce mode,
// and a core credential or an unfinished scan is refused in audit mode too.
// Whenever anything matched, including a warn-only pattern, the returned
// request keeps the placeholder and only the upstream sees the original.
func admitRequestMethod(r *http.Request, cfg *config.Config, sc *scanner.Scanner, warn scanner.DLPWarnContext, m *metrics.Metrics) (*http.Request, *requestMethodFinding) {
	r = withholdRequestMethod(r)
	held := heldMethod(r)
	if held == nil {
		return r, nil
	}
	warn.Method = withheldRequestMethod
	check := m.BeginEgressCheck()
	result := sc.ScanTextForDLP(scanner.WithDLPWarnContext(r.Context(), warn), held.original)
	check.Finish(egressobserve.Text(result))
	if result.Clean && len(result.InformationalMatches) == 0 {
		held.cleared = true
		admitted := r.WithContext(r.Context())
		admitted.Method = held.original
		return admitted, nil
	}
	finding := &requestMethodFinding{matches: result.Matches, informational: result.InformationalMatches, err: result.Err()}
	if finding.err == nil && !result.Clean && len(result.Matches) == 0 {
		finding.err = scanner.ErrTextDLPIncomplete
	}
	finding.blocks = finding.err != nil || scanner.HasInspectionLimit(result.Matches) ||
		(len(result.Matches) > 0 && enforcedBlock(cfg, config.ActionBlock, containsCoreFloorMatch(result.Matches)))
	return r, finding
}
