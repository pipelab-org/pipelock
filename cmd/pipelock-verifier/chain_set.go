// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/luckyPipewrench/pipelock/internal/cliutil"
	contractreceipt "github.com/luckyPipewrench/pipelock/internal/contract/receipt"
	"github.com/luckyPipewrench/pipelock/internal/evidence/endproof"
	actionreceipt "github.com/luckyPipewrench/pipelock/internal/receipt"
	"github.com/luckyPipewrench/pipelock/internal/recorder"
)

// chainSetReport is the directory-mode report when the evidence directory
// holds per-run receipt chains: one chain report per run, then the base's
// restart continuity. Unlinked runs are always listed, because a passing
// result is not proof that no run's evidence is missing.
type chainSetReport struct {
	endproof.Report
	Path       string             `json:"path"`
	Base       string             `json:"base"`
	Valid      bool               `json:"valid"`
	Chains     []chainSetEntry    `json:"chains"`
	Continuity chainSetContinuity `json:"continuity"`
}

type chainSetEntry struct {
	Session string `json:"session"`
	chainReport
}

type chainSetContinuity struct {
	Healthy  bool              `json:"healthy"`
	Linked   []chainSetLink    `json:"linked"`
	Unlinked []string          `json:"unlinked"`
	Findings []chainSetFinding `json:"findings"`
}

type chainSetLink struct {
	Session            string `json:"session"`
	PredecessorSession string `json:"predecessor_session"`
	PredecessorTailSeq uint64 `json:"predecessor_tail_seq"`
	Trust              string `json:"trust"`
}

type chainSetFinding struct {
	Kind    string `json:"kind"`
	Session string `json:"session"`
	Detail  string `json:"detail"`
	// EvidenceChanged marks a finding the verifier raised because the
	// recorder changed while it was being verified, so no verdict on the
	// evidence was reached.
	EvidenceChanged bool `json:"evidence_changed,omitempty"`
}

// runChainSetIfRuns verifies the whole base when the directory holds per-run
// chains of it, and reports handled=false otherwise so the caller keeps the
// single-session path. The base is the --session value, or its base when it
// names a run session.
//
// With an explicit --session the report keeps its single-session shape, but
// the whole base is still verified and any finding in it fails the result,
// naming the offending run, as in verify-receipt: a run's standing depends on
// base facts only a base pass sees, such as whether its predecessor's tail
// matches its link, whether the predecessor has a second successor, or
// whether another chain replays it.
func runChainSetIfRuns(stdout, stderr io.Writer, location recorder.EvidenceLocation, trust chainTrust, opts chainOptions) (bool, error) {
	base := opts.sessionID
	if b, ok := actionreceipt.RunSessionBase(base); ok {
		base = b
	}
	var output, diagnostics bytes.Buffer
	var handled, consumed bool
	err := actionreceipt.WithBaseHistorySnapshot(location.Dir, base, func() error {
		consumed = true
		var consumeErr error
		handled, consumeErr = runChainSetIfRunsInner(&output, &diagnostics, location, trust, opts)
		return consumeErr
	})
	// A snapshot that failed before its consumer ran is a listing failure,
	// classified as the consumer classifies its own.
	if recorder.IsEvidenceUnavailable(err) || (err != nil && !consumed) {
		// The buffered report is void, but a JSON consumer still needs a
		// document. Text mode says incomplete, never broken: no verdict
		// was reached.
		if opts.jsonOutput {
			writeJSON(stdout, chainReport{Path: location.Dir, Error: err.Error()})
		} else {
			_, _ = fmt.Fprintf(stderr, "VERIFICATION INCOMPLETE: %s\n  error:      %s\n", location.Dir, err)
		}
		return true, evidenceContentError(err)
	}
	if _, writeErr := io.Copy(stdout, &output); writeErr != nil {
		return true, writeErr
	}
	if _, writeErr := io.Copy(stderr, &diagnostics); writeErr != nil {
		return true, writeErr
	}
	return handled, err
}

func runChainSetIfRunsInner(stdout, stderr io.Writer, location recorder.EvidenceLocation, trust chainTrust, opts chainOptions) (bool, error) {
	base := opts.sessionID
	if b, ok := actionreceipt.RunSessionBase(base); ok {
		base = b
	}
	var sessions []string
	var err error
	if opts.excludeGroups {
		sessions, err = actionreceipt.ResolveBaseSessionsExcludingReceiptGroups(location.Dir, base)
	} else {
		sessions, err = actionreceipt.ResolveBaseSessions(location.Dir, base)
	}
	if err != nil {
		return true, evidenceContentError(fmt.Errorf("listing receipt chains: %w", err))
	}
	hasRuns := false
	for _, s := range sessions {
		if _, ok := actionreceipt.RunSessionBase(s); ok {
			hasRuns = true
			break
		}
	}
	if !hasRuns {
		if len(sessions) == 0 && opts.groupForBase {
			return true, nil
		}
		return false, nil
	}
	var baseReport actionreceipt.BaseReport
	if opts.sharedBaseReport != nil {
		baseReport = *opts.sharedBaseReport
	} else {
		var err error
		baseReport, err = actionreceipt.VerifyBase(location.Dir, base, actionreceipt.BaseVerifyOptions{
			TrustedKeys:                 trust.keys,
			Endorsements:                trust.endorsements,
			ExcludeReceiptGroupSessions: opts.excludeGroups,
		})
		if err != nil {
			return true, evidenceContentError(fmt.Errorf("restart continuity check incomplete: %w", err))
		}
	}
	report := chainSetReport{
		Path:   location.Dir,
		Base:   base,
		Chains: make([]chainSetEntry, 0, len(sessions)),
		Continuity: chainSetContinuity{
			Healthy:  baseReport.Healthy(),
			Linked:   []chainSetLink{},
			Unlinked: baseReport.Unlinked(),
			Findings: []chainSetFinding{},
		},
	}
	if report.Continuity.Unlinked == nil {
		report.Continuity.Unlinked = []string{}
	}
	baseChains := make(map[string]actionreceipt.BaseChain, len(baseReport.Chains))
	for _, c := range baseReport.Chains {
		baseChains[c.Session] = c
	}
	for _, c := range baseReport.Chains {
		if c.Link == nil {
			continue
		}
		linkTrust := c.LinkTrust
		if linkTrust == "" {
			linkTrust = "untrusted"
		}
		report.Continuity.Linked = append(report.Continuity.Linked, chainSetLink{
			Session:            c.Session,
			PredecessorSession: c.Link.PredecessorSession,
			PredecessorTailSeq: c.Link.PredecessorTailSeq,
			Trust:              linkTrust,
		})
	}
	for _, f := range baseReport.Findings {
		report.Continuity.Findings = append(report.Continuity.Findings, chainSetFinding{Kind: f.Kind, Session: f.Session, Detail: f.Detail, EvidenceChanged: f.EvidenceChanged})
	}
	if opts.sessionExplicit {
		return true, runNamedChainInBase(stdout, stderr, location, report, baseReport, trust, opts)
	}
	valid := report.Continuity.Healthy
	if (opts.expectHeadHash != "" || opts.expectFinalSeq != nil) && !opts.sessionExplicit && len(sessions) > 1 {
		return true, cliutil.ExitCodeError(cliutil.ExitConfig, errors.New("endpoint pins require one selected run; pass --session"))
	}

	for _, s := range sessions {
		keys, own := actionreceipt.ScopedChainTrust(baseReport, s, trust.keys, trust.endorsements)
		chain, chainErr := sessionChainReport(location, s, chainTrust{keys: keys, endorsements: own, session: s}, opts)
		// The base check reads what a per-run report does not, such as a
		// forged receipt the per-run pass missed. A line must not say valid
		// when that check failed.
		if bc, ok := baseChains[s]; ok && !bc.Valid && chain.Valid {
			chain.Valid = false
			chain.Unpinned = false
			chain.Error = "base check: " + bc.Error
		}
		if chainErr != nil || !chain.Valid {
			valid = false
		}
		report.Chains = append(report.Chains, chainSetEntry{Session: s, chainReport: chain})
	}
	report.Valid = valid
	report.finish()
	emitChainSetReport(stdout, stderr, report, opts.jsonOutput)
	if !report.Valid {
		return true, cliutil.ExitCodeError(cliutil.ExitGeneral, errors.New(chainSetFailureReason(report)))
	}
	return true, report.Require(opts.allowPrefix)
}

func (report *chainSetReport) finish() {
	allClosed := len(report.Chains) > 0
	for _, c := range report.Chains {
		allClosed = allClosed && c.EndProof.Proven
	}
	var proof []string
	if allClosed {
		proof = []string{"selected_chain_ends"}
	}
	report.Report = endproof.New(report.Valid, "chain_set", proof...)
	if report.Valid && allClosed {
		for _, c := range report.Chains {
			if c.Unpinned {
				report.Status = "CHAIN UNPINNED"
				break
			}
		}
	}
}

// Each directory has independent run links. Preserve each chain's path
// and combine the reports only after its directory snapshot has settled.
func runEpochChains(stdout, stderr io.Writer, locations []recorder.EvidenceLocation, trust chainTrust, opts chainOptions) error {
	base := opts.sessionID
	if b, ok := actionreceipt.RunSessionBase(base); ok {
		base = b
	}
	dirs := make([]string, len(locations))
	for i, loc := range locations {
		dirs[i] = loc.Dir
	}
	sharedReport, sharedErr := actionreceipt.VerifyBaseDirs(dirs, base, actionreceipt.BaseVerifyOptions{
		TrustedKeys:                 trust.keys,
		Endorsements:                trust.endorsements,
		ExcludeReceiptGroupSessions: true,
	})
	if sharedErr != nil {
		return evidenceContentError(fmt.Errorf("restart continuity check incomplete: %w", sharedErr))
	}
	report := chainSetReport{
		Path: locations[0].Root, Base: opts.sessionID, Valid: sharedReport.Healthy(),
		Continuity: chainSetContinuity{
			Healthy:  sharedReport.Healthy(),
			Linked:   []chainSetLink{},
			Unlinked: sharedReport.Unlinked(),
			Findings: []chainSetFinding{},
		},
	}
	if report.Continuity.Unlinked == nil {
		report.Continuity.Unlinked = []string{}
	}
	for _, c := range sharedReport.Chains {
		if c.Link == nil {
			continue
		}
		linkTrust := c.LinkTrust
		if linkTrust == "" {
			linkTrust = "untrusted"
		}
		report.Continuity.Linked = append(report.Continuity.Linked, chainSetLink{
			Session:            c.Session,
			PredecessorSession: c.Link.PredecessorSession,
			PredecessorTailSeq: c.Link.PredecessorTailSeq,
			Trust:              linkTrust,
		})
	}
	for _, f := range sharedReport.Findings {
		report.Continuity.Findings = append(report.Continuity.Findings, chainSetFinding{Kind: f.Kind, Session: f.Session, Detail: f.Detail, EvidenceChanged: f.EvidenceChanged})
	}
	var result error
	for _, loc := range locations {
		local := opts
		local.sharedBaseReport = &sharedReport
		var buf bytes.Buffer
		if opts.jsonOutput {
			local.legacyJSONSpool = &buf
		}
		err := runChainLocation(stdout, stderr, "", loc, trust, local)
		if err != nil && (result == nil || cliutil.ExitCodeOf(result) == endproof.ExitPrefix) {
			result = fmt.Errorf("epoch location %s: %w", loc.Dir, err)
		}
		if err != nil && cliutil.ExitCodeOf(err) != endproof.ExitPrefix {
			report.Valid = false
		}
		if buf.Len() != 0 {
			if err := report.addLocation(buf.Bytes(), true); err != nil {
				return fmt.Errorf("decode epoch report: %w", err)
			}
		}
	}
	if !sharedReport.Healthy() {
		report.Valid = false
		if result == nil || cliutil.ExitCodeOf(result) == endproof.ExitPrefix {
			result = cliutil.ExitCodeError(cliutil.ExitGeneral, errors.New("restart continuity findings present"))
		}
	}
	if opts.jsonOutput && (len(report.Chains) != 0 || !report.Valid) {
		report.finish()
		if err := json.NewEncoder(opts.legacyJSONSpool).Encode(report); err != nil {
			return err
		}
	}
	return result
}

func (report *chainSetReport) addLocation(data []byte, sharedContinuity bool) error {
	var part chainSetReport
	if err := json.Unmarshal(data, &part); err != nil {
		return err
	}
	report.Valid = report.Valid && part.Valid
	if part.Chains == nil {
		var single chainReport
		if err := json.Unmarshal(data, &single); err != nil {
			return err
		}
		report.Chains = append(report.Chains, chainSetEntry{Session: report.Base, chainReport: single})
		return nil
	}
	report.Chains = append(report.Chains, part.Chains...)
	if !sharedContinuity {
		c := &report.Continuity
		c.Healthy = c.Healthy && part.Continuity.Healthy
		c.Linked = append(c.Linked, part.Continuity.Linked...)
		c.Unlinked = append(c.Unlinked, part.Continuity.Unlinked...)
		c.Findings = append(c.Findings, part.Continuity.Findings...)
	}
	return nil
}

// runNamedChainInBase reports the one run --session names, in the
// single-session report shape, and fails it on any finding in its base.
func runNamedChainInBase(stdout, stderr io.Writer, location recorder.EvidenceLocation, set chainSetReport, baseReport actionreceipt.BaseReport, trust chainTrust, opts chainOptions) error {
	s := opts.sessionID
	keys, own := actionreceipt.ScopedChainTrust(baseReport, s, trust.keys, trust.endorsements)
	chain, chainErr := sessionChainReport(location, s, chainTrust{keys: keys, endorsements: own, session: s}, opts)
	if chainErr == nil && chain.Valid && !baseReport.Healthy() {
		f := baseReport.Findings[0]
		chain.Valid = false
		chain.Unpinned = false
		chain.Error = fmt.Sprintf("restart continuity: %d finding(s) in base %q, first %s on %s: %s",
			len(baseReport.Findings), set.Base, f.Kind, f.Session, f.Detail)
	}
	emitChainReport(stdout, stderr, chain, opts.jsonOutput)
	if !opts.jsonOutput {
		emitContinuity(stdout, set)
	}
	if chainErr != nil {
		return evidenceContentError(fmt.Errorf("%s: %w", s, chainErr))
	}
	if !chain.Valid {
		return cliutil.ExitCodeError(cliutil.ExitGeneral, fmt.Errorf("%s: %s", s, chain.Error))
	}
	return chain.Require(opts.allowPrefix)
}

// chainSetFailureReason names what failed, for the one-line error.
func chainSetFailureReason(r chainSetReport) string {
	var failed []string
	for _, c := range r.Chains {
		if !c.Valid {
			failed = append(failed, c.Session)
		}
	}
	for _, f := range r.Continuity.Findings {
		if f.EvidenceChanged {
			return "receipt chain set not verified: the recorder changed while it was being verified, so no verdict on its evidence was reached; stop the writer and verify again, or verify an atomic snapshot of the recorder directory"
		}
	}
	parts := []string{"receipt chain set rejected"}
	if len(failed) > 0 {
		parts = append(parts, fmt.Sprintf("chain(s) failed: %s", strings.Join(failed, ", ")))
	}
	if n := len(r.Continuity.Findings); n > 0 {
		f := r.Continuity.Findings[0]
		parts = append(parts, fmt.Sprintf("%d base finding(s), first %s on %s", n, f.Kind, f.Session))
	}
	return strings.Join(parts, "; ")
}

// sessionChainReport verifies one run exactly as --session <run> does: its
// EvidenceReceipt v2 chain and its ActionReceipt v1 chain when it has both,
// else whichever one it has.
func sessionChainReport(location recorder.EvidenceLocation, session string, trust chainTrust, opts chainOptions) (chainReport, error) {
	label := fmt.Sprintf("%s (session %s)", location.Dir, session)
	v2, err := contractreceipt.ExtractEvidenceReceiptsFromResolvedSessionDir(location, session)
	if err != nil {
		return chainReport{Path: label, Error: fmt.Sprintf("extract evidence receipts: %v", err)}, err
	}
	if len(v2) > 0 {
		v1, v1Err := sessionActionReceipts(location, session)
		if v1Err != nil {
			return chainReport{Path: label, Error: fmt.Sprintf("extract receipts: %v", v1Err)}, v1Err
		}
		report, reportErr := evidenceChainReport(label, v2, trust, opts)
		return withActionChain(report, reportErr, label, v1, trust, opts)
	}
	if opts.anySet() {
		err := fmt.Errorf("EvidenceReceipt expectation flags require record_type=%s", recordTypeEvidenceV2)
		return chainReport{Path: label, Error: err.Error()}, err
	}
	receipts, err := actionreceipt.ExtractReceiptsFromResolvedSessionDir(location, session)
	if err != nil {
		return chainReport{Path: label, Error: fmt.Sprintf("extract receipts: %v", err)}, err
	}
	return actionChainReport(label, receipts, trust, opts)
}

func emitChainSetReport(stdout, stderr io.Writer, r chainSetReport, jsonMode bool) {
	if jsonMode {
		writeJSON(stdout, r)
		return
	}
	for _, c := range r.Chains {
		emitChainReport(stdout, stderr, c.chainReport, false)
	}
	emitContinuity(stdout, r)
	result := r.Status
	if result == "" {
		result = "VALID"
	}
	if !r.Valid {
		result = "INVALID"
	}
	_, _ = fmt.Fprintf(stdout, "  result:     %s\n", result)
}

// emitContinuity prints a base's restart continuity. Unlinked runs are always
// listed, because a passing result must not read as proof of continuity.
func emitContinuity(stdout io.Writer, r chainSetReport) {
	label := "RESTART CONTINUITY OK"
	if !r.Continuity.Healthy {
		label = "RESTART CONTINUITY FAILED"
	}
	chains := len(r.Chains)
	if chains == 0 {
		chains = len(r.Continuity.Linked) + len(r.Continuity.Unlinked)
	}
	_, _ = fmt.Fprintf(stdout, "%s: base %q: %d chain(s), %d linked, %d unlinked, %d link finding(s)\n",
		label, r.Base, chains, len(r.Continuity.Linked), len(r.Continuity.Unlinked), len(r.Continuity.Findings))
	for _, l := range r.Continuity.Linked {
		_, _ = fmt.Fprintf(stdout, "  linked:   %s continues %s at seq %d (%s)\n", l.Session, l.PredecessorSession, l.PredecessorTailSeq, l.Trust)
	}
	for _, s := range r.Continuity.Unlinked {
		_, _ = fmt.Fprintf(stdout, "  unlinked: %s\n", s)
	}
	for _, f := range r.Continuity.Findings {
		if f.EvidenceChanged {
			_, _ = fmt.Fprintf(stdout, "  - RECORDER CHANGED DURING VERIFICATION: %s: %s\n", f.Session, f.Detail)
			continue
		}
		_, _ = fmt.Fprintf(stdout, "  - %s: %s: %s\n", f.Kind, f.Session, f.Detail)
	}
	_, _ = fmt.Fprintln(stdout, "  Note: an unlinked run claims no predecessor. That is normal for a first run or concurrent runs,")
	_, _ = fmt.Fprintln(stdout, "  and it is also what a deleted link file looks like: this does not prove no run's evidence is missing.")
}
