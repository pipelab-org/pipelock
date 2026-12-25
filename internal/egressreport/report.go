// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

// Package egressreport reads signed secret-egress runs offline and summarizes,
// per destination, what happened to the findings they recorded. It never
// contacts a proxy, changes evidence, or treats missing evidence as clean.
package egressreport

import (
	"bytes"
	"cmp"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/luckyPipewrench/pipelock/internal/contract/egress"
	"github.com/luckyPipewrench/pipelock/internal/contract/egresswriter"
	"github.com/luckyPipewrench/pipelock/internal/contract/receipt"
	"github.com/luckyPipewrench/pipelock/internal/decide"
	ev "github.com/luckyPipewrench/pipelock/internal/egressevidence"
	"github.com/luckyPipewrench/pipelock/internal/evidencename"
	"github.com/luckyPipewrench/pipelock/internal/mcp"
	"github.com/luckyPipewrench/pipelock/internal/proxy"
	"github.com/luckyPipewrench/pipelock/internal/recorder"
	"github.com/luckyPipewrench/pipelock/internal/verification"
)

// Overall and per-run statuses. The first three match the live run reports.
const (
	StatusCheckedNoFindings = egresswriter.StatusCheckedNoFindings
	StatusFindings          = egresswriter.StatusFindings
	StatusUnverified        = egresswriter.StatusUnverified
	// StatusInvalid means evidence was present and failed verification.
	StatusInvalid = "invalid"
	// StatusNoEvidence means the directory holds no signed egress runs.
	StatusNoEvidence = "no_evidence"
)

// CoverageUnsignedReport marks coverage taken from the local closing report,
// which anyone who can write to the evidence directory could replace.
const CoverageUnsignedReport = "unsigned_closing_report"

// Reasons this reader adds to the ones the live run recorded.
const (
	ReasonNoClosingReport    = "no_closing_report"
	ReasonNoReason           = "reason_not_recorded"
	ReasonUnknownReason      = "reason_not_recognized"
	ReasonUntrustedSigner    = "untrusted_signer"
	ReasonUnknownChecks      = "unknown_check_list"
	ReasonRecordsChanged     = "records_changed_while_reading"
	ReasonRecordsTooLarge    = "records_over_read_limit"
	ReasonVerifyFailed       = "records_failed_verification"
	ReasonRecordsMissing     = "records_missing"
	ReasonRecordsMismatch    = "records_do_not_match_closing_report"
	ReasonRecordsReused      = "records_repeated_in_another_run"
	ReasonBadClosingReport   = "closing_report_invalid"
	ReasonEvidenceUnreadable = "evidence_unreadable"
	// ReasonUncheckedDirectory counts subdirectories, not runs.
	ReasonUncheckedDirectory = "subdirectory_unchecked"
)

const (
	// maxRunRecords is one intent and one outcome for each decision the
	// runtime admits to a run before it rotates.
	maxRunRecords  = 2 * 10000
	maxReportBytes = 64 * 1024
	readAttempts   = 3

	runPrincipal = "local"
	runActor     = "pipelock"
)

// Counts tallies findings by what the signed record says left the proxy.
// They count findings, not secrets or requests: one request can be checked in
// several places, and one check can record more than one.
type Counts struct {
	Findings int `json:"findings"`
	// Blocked: policy blocked the finding and nothing was sent.
	Blocked int `json:"blocked"`
	// NotSent: nothing was sent, for a reason other than this finding's policy.
	NotSent int `json:"not_sent"`
	// Redacted: the finding was selected for redaction and changed bytes left.
	Redacted int `json:"redacted"`
	// Rewritten: changed bytes left, but the record doesn't say this finding
	// was the part that was changed.
	Rewritten int `json:"rewritten"`
	// Unchanged: original bytes left, in whole or in part.
	Unchanged int `json:"unchanged"`
	// Unknown: the record can't say what left, or no outcome was recorded.
	Unknown int `json:"unknown"`
	// Contradictions: what left differs from what policy planned. These are
	// already counted in the columns above.
	Contradictions int `json:"contradictions"`
}

// Destination is one row of the map.
type Destination struct {
	// Name is a host, or empty when Withheld is set.
	Name string `json:"destination,omitempty"`
	Kind string `json:"kind"`
	// Withheld means the record left the name out because it looked sensitive.
	// Withheld rows can stand for more than one destination.
	Withheld bool `json:"withheld,omitempty"`
	Counts
}

// Detail is one rule's activity at one kind of check for one destination.
type Detail struct {
	Name      string `json:"destination,omitempty"`
	Withheld  bool   `json:"withheld,omitempty"`
	Transport string `json:"transport"`
	Location  string `json:"location"`
	Rule      string `json:"rule"`
	Handling  string `json:"handling"`
	Authority string `json:"authority,omitempty"`
	Counts
}

// Run is one recorded run and whether it can be relied on.
type Run struct {
	Session string     `json:"session"`
	Status  string     `json:"status"`
	Reasons []string   `json:"reasons,omitempty"`
	Start   *time.Time `json:"start,omitempty"`
	End     *time.Time `json:"end,omitempty"`
	// Findings is the number of verified findings read from this run.
	Findings int `json:"findings"`

	surface   string
	decisions []ev.Decision
	firstID   string
}

// RunCounts summarizes the runs behind the map.
type RunCounts struct {
	Total             int            `json:"total"`
	CheckedNoFindings int            `json:"checked_no_findings"`
	WithFindings      int            `json:"findings"`
	Unverified        int            `json:"unverified"`
	Invalid           int            `json:"invalid"`
	Reasons           map[string]int `json:"reasons,omitempty"`
}

// Exclusion names activity the map leaves out by design.
type Exclusion struct {
	Scope  string `json:"scope"`
	State  string `json:"state"`
	Reason string `json:"reason"`
	Checks int    `json:"checks"`
}

// Report is the operator view. Details and Runs are filled only on request.
type Report struct {
	Version int    `json:"version"`
	Status  string `json:"status"`
	// CoverageSource names where the claim that every check was on comes from.
	// Findings are signed. That claim is not.
	CoverageSource string `json:"coverage_source"`

	Totals       Counts        `json:"totals"`
	Destinations []Destination `json:"destinations"`
	Runs         RunCounts     `json:"runs"`
	Excluded     []Exclusion   `json:"excluded"`
	Details      []Detail      `json:"details,omitempty"`
	RunList      []Run         `json:"run_list,omitempty"`
}

// Options selects the evidence and the trusted signing keys.
type Options struct {
	Dir     string
	Keys    []ed25519.PublicKey
	Details bool
}

// Build reads every signed egress run under o.Dir.
func Build(o Options) (*Report, error) {
	if len(o.Keys) == 0 {
		return nil, errors.New("a trusted signing key is required")
	}
	known, err := knownRegistries()
	if err != nil {
		return nil, err
	}
	hooks, err := decide.HookEgressRegistry()
	if err != nil {
		return nil, fmt.Errorf("agent hook checks: %w", err)
	}
	root, err := recorder.ResolveEvidenceRoot(o.Dir)
	if err != nil {
		return nil, err
	}
	reports, badReports, err := readClosingReports(filepath.Join(root, egresswriter.ReportDirName))
	if err != nil {
		return nil, err
	}
	b := builder{keys: make(map[string]ed25519.PublicKey, len(o.Keys)), known: known, reports: reports, maxRecords: maxRunRecords}
	for _, key := range o.Keys {
		b.keys[receipt.SignerKeyID(key)] = key
	}
	if err := b.readDir(root); err != nil {
		return nil, err
	}
	// MCP keeps its runs here while v3 receipts are on. Root is refused if it
	// still holds a v3 stream, but its runs must not read as deleted if not.
	recorderDir := filepath.Join(root, egresswriter.ReportDirName, egresswriter.RecorderDirName)
	if err := b.readDir(recorderDir); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	b.addReportOnlyRuns()
	b.runs = append(b.runs, badReports...)
	b.rejectReusedRecords()
	return b.summarize(hooks, o.Details), nil
}

type builder struct {
	keys    map[string]ed25519.PublicKey
	known   map[string]map[string]*ev.Registry
	reports map[string]*closingReport
	runs    []Run
	// maxRecords is maxRunRecords outside tests.
	maxRecords int
}

// knownRegistries lists, per session base, every check list this version can
// write. A run is only interpreted against the list its records commit to.
func knownRegistries() (map[string]map[string]*ev.Registry, error) {
	out := make(map[string]map[string]*ev.Registry)
	var firstErr error
	add := func(session string, reg *ev.Registry, err error) {
		var hash string
		if err == nil {
			hash, err = egress.RegistryHash(reg)
		}
		if err != nil {
			firstErr = cmp.Or(firstErr, fmt.Errorf("check list for %s: %w", session, err))
			return
		}
		if out[session] == nil {
			out[session] = make(map[string]*ev.Registry)
		}
		out[session][hash] = reg
	}
	reg, err := proxy.HTTPProxyEgressRegistry()
	add(egresswriter.SessionHTTPProxy, reg, err)
	reg, err = proxy.WebSocketEgressRegistry()
	add(egresswriter.SessionWebSocket, reg, err)
	reg, err = proxy.WebSocketEgressRegistryForConfig(nil)
	add(egresswriter.SessionWebSocket, reg, err)
	reg, err = proxy.ReverseProxyEgressRegistry()
	add(egresswriter.SessionReverseProxy, reg, err)
	reg, err = proxy.ReverseProxyEgressRegistryForProfile("")
	add(egresswriter.SessionReverseProxy, reg, err)
	for _, mode := range []ev.Transport{
		ev.TransportMCPStdio, ev.TransportMCPHTTPListener, ev.TransportMCPHTTPUpstream, ev.TransportMCPWS,
	} {
		reg, err = mcp.MCPEgressRegistry(mode)
		add(egresswriter.SessionMCP(mode), reg, err)
	}
	return out, firstErr
}

type closingReport struct {
	egresswriter.RunReport
	duplicate bool
	used      bool
}

func (c *closingReport) closed() bool { return !c.Report.End.IsZero() }

// readClosingReports indexes the local closing reports by run. A malformed
// report becomes an invalid run so that it can't disappear from the result.
func readClosingReports(dir string) (map[string]*closingReport, []Run, error) {
	out := make(map[string]*closingReport)
	location := recorder.EvidenceLocation{Root: dir, Dir: dir}
	entries, err := recorder.ReadEvidenceLocationEntries(location)
	if errors.Is(err, os.ErrNotExist) {
		return out, nil, nil
	}
	if err != nil {
		return nil, nil, fmt.Errorf("read closing reports: %w", err)
	}
	var bad []Run
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, ".") || !strings.HasSuffix(name, egresswriter.ReportFileSuffix) {
			continue
		}
		doc, err := readClosingReport(filepath.Join(dir, name))
		if errors.Is(err, os.ErrNotExist) {
			// The writer replaces a report by rename, so the name can't be
			// briefly absent; only a failed publication removes it.
			continue
		}
		if err != nil {
			status, reason := StatusInvalid, ReasonBadClosingReport
			if recorder.IsEvidenceUnavailable(err) {
				status, reason = StatusUnverified, ReasonEvidenceUnreadable
			}
			bad = append(bad, Run{Session: reportFileLabel(name), Status: status, Reasons: []string{reason}})
			continue
		}
		if prior := out[doc.RunSession]; prior != nil {
			prior.duplicate = true
			continue
		}
		out[doc.RunSession] = &closingReport{RunReport: doc}
	}
	return out, bad, nil
}

// reportFileLabel returns the name of a closing report Pipelock could have
// written, so an operator can find a damaged one. Any other name is text from
// an unknown source, so it isn't shown.
func reportFileLabel(name string) string {
	switch name {
	case egresswriter.ReportFileSuffix, egresswriter.ReportFileWebSocket, egresswriter.ReportFileHTTPProxy:
		return name
	}
	for _, mode := range []ev.Transport{ev.TransportMCPStdio, ev.TransportMCPHTTPListener, ev.TransportMCPHTTPUpstream, ev.TransportMCPWS} {
		id := strings.TrimSuffix(strings.TrimPrefix(name, string(mode)+"-"), "-"+egresswriter.ReportFileSuffix)
		if parsed, err := uuid.Parse(id); err == nil && name == egresswriter.ReportFileMCP(mode, parsed.String()) {
			return name
		}
	}
	return "unrecognized closing report file"
}

func readClosingReport(path string) (egresswriter.RunReport, error) {
	var doc egresswriter.RunReport
	file, _, err := recorder.OpenEvidenceFile(path)
	if err != nil {
		return doc, err
	}
	defer func() { _ = file.Close() }()
	raw, err := io.ReadAll(io.LimitReader(file, maxReportBytes+1))
	if err != nil {
		return doc, err
	}
	if len(raw) > maxReportBytes {
		return doc, errors.New("closing report is too large")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if err := decoder.Decode(&doc); err != nil {
		return doc, fmt.Errorf("decode closing report: %w", err)
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return doc, errors.New("trailing data in closing report")
	}
	r, o := doc.Report, doc.Report.Observed
	switch {
	case surfaceOf(doc.RunSession) == "":
		return doc, errors.New("closing report names no egress run")
	case o.Decisions < 0 || o.Paired < 0 || o.Incomplete < 0 || o.Contradictions < 0:
		return doc, errors.New("closing report has negative counts")
	case r.Status == StatusUnverified:
		return doc, nil
	case r.Status != StatusCheckedNoFindings && r.Status != StatusFindings,
		!r.End.After(r.Start), r.Start.IsZero(), len(r.Reasons) > 0,
		(r.Status == StatusFindings) != (o.Decisions > 0), o.Incomplete > 0:
		return doc, errors.New("closing report contradicts itself")
	}
	return doc, nil
}

// surfaceOf returns the session base of a signed egress run, or "".
func surfaceOf(session string) string {
	if !evidencename.IsRunSession(session) {
		return ""
	}
	base, _, _ := strings.Cut(session, evidencename.RunInfix)
	switch base {
	case egresswriter.SessionReverseProxy, egresswriter.SessionWebSocket, egresswriter.SessionHTTPProxy,
		egresswriter.SessionMCP(ev.TransportMCPStdio), egresswriter.SessionMCP(ev.TransportMCPHTTPListener),
		egresswriter.SessionMCP(ev.TransportMCPHTTPUpstream), egresswriter.SessionMCP(ev.TransportMCPWS):
		return base
	}
	return ""
}

func (b *builder) readDir(dir string) error {
	// Other legacy receipts can share the directory. Only egress sessions are
	// selected and each one is verified below. The listing refuses v3.
	location := recorder.EvidenceLocation{Root: dir, Dir: dir}
	entries, err := recorder.ReadEvidenceLocationEntries(location)
	if err != nil {
		return fmt.Errorf("read evidence directory: %w", err)
	}
	// A run that found nothing leaves only its writer lock file.
	hasRecords := make(map[string]bool)
	for _, entry := range entries {
		name := entry.Name()
		if session, _, ok := recorder.ParseEvidenceFilename(name); ok && surfaceOf(session) != "" {
			hasRecords[session] = true
			continue
		}
		if session, ok := strings.CutPrefix(name, recorder.RunWriterLockPrefix); ok {
			session, ok = strings.CutSuffix(session, recorder.RunWriterLockSuffix)
			if ok && surfaceOf(session) != "" && !hasRecords[session] {
				hasRecords[session] = false
			}
		}
	}
	b.readRuns(location, hasRecords)
	return nil
}

type sessionWalk = recorder.SessionHistoryWalk

// readRuns reads every listed run. Reading one session lists and probes the
// whole directory, so stopped runs share a single listing. A run that is still
// being written, or a batch that didn't hold still, is read on its own.
func (b *builder) readRuns(location recorder.EvidenceLocation, hasRecords map[string]bool) {
	single := func(session string, consume func(recorder.Entry) error) error {
		return recorder.WalkSessionHistoryResolved(location, session, consume)
	}
	var stopped, rest []string
	for session, records := range hasRecords {
		gone, err := recorder.EvidenceRunWriterGone(location.Dir, session)
		if records && err == nil && gone {
			stopped = append(stopped, session)
			continue
		}
		rest = append(rest, session)
	}
	if len(stopped) > 1 {
		var runs []Run
		err := recorder.WithSessionHistories(location.Dir, stopped, verification.Options{}, func(walk sessionWalk) error {
			for _, session := range stopped {
				runs = append(runs, b.readRun(location, session, true, walk))
			}
			return nil
		})
		if err == nil {
			b.runs = append(b.runs, runs...)
			stopped = nil
		}
	}
	for _, session := range append(rest, stopped...) {
		b.runs = append(b.runs, b.readRun(location, session, hasRecords[session], single))
	}
}

func (b *builder) readRun(location recorder.EvidenceLocation, session string, hasRecords bool, walk sessionWalk) Run {
	run := Run{Session: session, Status: StatusUnverified, surface: surfaceOf(session)}
	closing := b.reports[session]
	if closing != nil {
		closing.used = true
		run.setTimes(closing.Report)
		if closing.duplicate {
			return run.invalid(ReasonBadClosingReport)
		}
	}
	var summary egress.DecisionSummary
	if hasRecords {
		var failure *runFailure
		summary, failure = b.verifyRecords(walk, &run, closing)
		if failure != nil {
			run.Status, run.Reasons = failure.status, []string{failure.reason}
			return run
		}
	}
	if closing == nil || !closing.closed() {
		run.Reasons = []string{ReasonNoClosingReport}
		if gone, err := recorder.EvidenceRunWriterGone(location.Dir, session); err == nil && !gone {
			run.Reasons = []string{egresswriter.ReasonRunOpen}
		}
		return run
	}
	if summary.Decisions == 0 && closing.Report.Observed.Decisions == 0 && closing.Report.Status != StatusUnverified {
		// Records are checked against these as they are read. Without any, even
		// if an empty file is present, the report has to stand on its own.
		_, known := b.known[run.surface][closing.RegistryHash]
		if !known || receipt.ValidatePolicyHash(receipt.NormalizePolicyHash(closing.PolicyHash)) != nil {
			run.Reasons = []string{ReasonUnknownChecks}
			return run
		}
	}
	return run.applyClosing(closing.Report, summary)
}

// applyClosing takes the coverage verdict from the closing report only if the
// records still on disk are the ones it described. A signed chain can't show
// that its newest records were removed, so the totals have to agree.
func (r Run) applyClosing(closing egresswriter.Report, summary egress.DecisionSummary) Run {
	if summary.Decisions == 0 && closing.Observed.Decisions > 0 {
		// Retention can remove records and leave the report, so all of them
		// being gone is absent evidence rather than altered evidence.
		r.Reasons = []string{ReasonRecordsMissing}
		return r
	}
	if closing.Status == StatusUnverified {
		// An unverified report may have been written without reading records
		// back, so extra records are expected and missing ones are not.
		if summary.Decisions < closing.Observed.Decisions || summary.Paired < closing.Observed.Paired {
			return r.invalid(ReasonRecordsMismatch)
		}
		r.Reasons = nil
		for _, reason := range closing.Reasons {
			if !egresswriter.KnownReason(reason) {
				reason = ReasonUnknownReason
			}
			if !slices.Contains(r.Reasons, reason) {
				r.Reasons = append(r.Reasons, reason)
			}
		}
		if len(r.Reasons) == 0 {
			r.Reasons = []string{ReasonNoReason}
		}
		return r
	}
	if summary != closing.Observed {
		return r.invalid(ReasonRecordsMismatch)
	}
	r.Status = closing.Status
	return r
}

func (r Run) invalid(reason string) Run {
	r.Status, r.Reasons = StatusInvalid, []string{reason}
	r.Findings, r.decisions = 0, nil
	return r
}

func (r *Run) setTimes(report egresswriter.Report) {
	if !report.Start.IsZero() {
		r.Start = &report.Start
	}
	if !report.End.IsZero() {
		r.End = &report.End
	}
}

type runFailure struct{ status, reason string }

func invalidRecords() *runFailure { return &runFailure{StatusInvalid, ReasonVerifyFailed} }

func (b *builder) verifyRecords(walk sessionWalk, run *Run, closing *closingReport) (egress.DecisionSummary, *runFailure) {
	var none egress.DecisionSummary
	records, err := readRecords(walk, run.Session, b.maxRecords)
	switch {
	case errors.Is(err, errTooManyRecords):
		return none, &runFailure{StatusUnverified, ReasonRecordsTooLarge}
	case errors.Is(err, recorder.ErrEvidenceChanged):
		return none, &runFailure{StatusUnverified, ReasonRecordsChanged}
	case recorder.IsEvidenceUnavailable(err), errors.Is(err, recorder.ErrTornTail):
		return none, &runFailure{StatusUnverified, ReasonEvidenceUnreadable}
	case err != nil:
		return none, invalidRecords()
	}
	if len(records) == 0 {
		return none, nil
	}
	first, err := receipt.ParseEvidenceReceipt(records[0])
	if err != nil {
		return none, invalidRecords()
	}
	last, err := receipt.ParseEvidenceReceipt(records[len(records)-1])
	if err != nil {
		return none, invalidRecords()
	}
	head, err := receipt.ReceiptHash(last)
	if err != nil {
		return none, invalidRecords()
	}
	var payload receipt.PayloadSecretEgressDecisionV1Struct
	if json.Unmarshal(first.Payload, &payload) != nil {
		return none, invalidRecords()
	}
	key, ok := b.keys[first.Signature.SignerKeyID]
	if !ok {
		return none, &runFailure{StatusUnverified, ReasonUntrustedSigner}
	}
	// Check the signature before believing the check list the record names, or
	// an edited name would pass for a different Pipelock version.
	if receipt.VerifyWithKey(first, key, first.Signature.SignerKeyID) != nil {
		return none, invalidRecords()
	}
	registry, ok := b.known[run.surface][payload.RegistryHash]
	if !ok {
		// Usually a different Pipelock version. Its findings can't be placed.
		return none, &runFailure{StatusUnverified, ReasonUnknownChecks}
	}
	policy := first.PolicyHash
	if closing != nil {
		policy = receipt.NormalizePolicyHash(closing.PolicyHash)
		if closing.RegistryHash != payload.RegistryHash {
			return none, &runFailure{StatusInvalid, ReasonRecordsMismatch}
		}
	}
	// The head comes from the records themselves, so this proves an intact,
	// signed chain from its start. applyClosing checks that it is complete.
	decisions, summary, err := egress.ReadDecisionRecords(egress.ReadScope{
		Registry: registry, PublicKey: key, LastHash: head, PolicyHash: policy,
		Principal: runPrincipal, Actor: runActor,
	}, records)
	if err != nil {
		return none, invalidRecords()
	}
	run.decisions, run.Findings, run.firstID = decisions, len(decisions), first.EventID
	return summary, nil
}

var errTooManyRecords = errors.New("run exceeds the report read limit")

// readRecords returns one run's signed records. A live writer can append
// during the read, so a changed file is read again before giving up.
func readRecords(walk sessionWalk, session string, limit int) (records [][]byte, err error) {
	for range readAttempts {
		records = nil
		var chain recorder.ChainWalker
		err = walk(session, func(e recorder.Entry) error {
			if e.SessionID != session {
				return recorder.EntrySessionError(e, session)
			}
			if err := chain.Add(e); err != nil {
				return err
			}
			if e.Type == "checkpoint" {
				return nil
			}
			if e.Type != receipt.EvidenceEntryType {
				return errors.New("unexpected record type in an egress run")
			}
			if len(records) >= limit {
				return errTooManyRecords
			}
			records = append(records, e.RawDetail)
			return nil
		})
		if !errors.Is(err, recorder.ErrEvidenceChanged) && !errors.Is(err, recorder.ErrTornTail) {
			break
		}
	}
	return records, err
}

// addReportOnlyRuns keeps a run whose recorder files are gone. Its report
// alone can't support a clean verdict.
func (b *builder) addReportOnlyRuns() {
	for session, closing := range b.reports {
		if closing.used {
			continue
		}
		run := Run{Session: session, Status: StatusUnverified, Reasons: []string{ReasonRecordsMissing}, surface: surfaceOf(session)}
		if closing.duplicate {
			run = run.invalid(ReasonBadClosingReport)
		}
		run.setTimes(closing.Report)
		b.runs = append(b.runs, run)
	}
}

// rejectReusedRecords refuses runs that share records. Each run signs its own
// first record, so a shared one means a chain was copied under another name,
// and nothing in the records says which copy is the original.
func (b *builder) rejectReusedRecords() {
	seen := make(map[string]int)
	for _, run := range b.runs {
		if run.firstID != "" {
			seen[run.firstID]++
		}
	}
	for i, run := range b.runs {
		if run.firstID != "" && seen[run.firstID] > 1 {
			b.runs[i] = run.invalid(ReasonRecordsReused)
		}
	}
}

func (b *builder) summarize(hooks *ev.Registry, details bool) *Report {
	slices.SortFunc(b.runs, func(x, y Run) int { return cmp.Compare(x.Session, y.Session) })
	out := &Report{
		Version: 1, CoverageSource: CoverageUnsignedReport, Destinations: []Destination{},
		Runs: RunCounts{Total: len(b.runs), Reasons: make(map[string]int)},
		Excluded: []Exclusion{{
			Scope: "agent_hooks", State: string(ev.CoverageOutOfScope),
			Reason: string(ev.CoverageReasonHookPlane), Checks: len(hooks.All()),
		}},
	}
	rows := make(map[Destination]*Destination)
	rules := make(map[Detail]*Detail)
	for _, run := range b.runs {
		switch run.Status {
		case StatusCheckedNoFindings:
			out.Runs.CheckedNoFindings++
		case StatusFindings:
			out.Runs.WithFindings++
		case StatusInvalid:
			out.Runs.Invalid++
		default:
			out.Runs.Unverified++
		}
		for _, reason := range run.Reasons {
			out.Runs.Reasons[reason]++
		}
		for _, d := range run.decisions {
			out.Totals.add(d)
			withheld := d.DestinationRedaction != nil
			key := Destination{Name: d.DestinationRef, Kind: string(d.DestinationKind), Withheld: withheld}
			if rows[key] == nil {
				row := key
				rows[key] = &row
			}
			rows[key].add(d)
			if !details {
				continue
			}
			detail := Detail{
				Name: d.DestinationRef, Withheld: withheld, Transport: string(d.Transport), Location: string(d.Location),
				Rule: d.RuleID, Handling: string(d.FindingDisposition), Authority: d.Authorization.Ref,
			}
			if rules[detail] == nil {
				row := detail
				rules[detail] = &row
			}
			rules[detail].add(d)
		}
	}
	for _, row := range rows {
		out.Destinations = append(out.Destinations, *row)
	}
	// Put what may have leaked first.
	slices.SortFunc(out.Destinations, func(x, y Destination) int {
		return cmp.Or(
			cmp.Compare(y.Unchanged+y.Unknown, x.Unchanged+x.Unknown), cmp.Compare(y.Findings, x.Findings),
			cmp.Compare(x.Name, y.Name), cmp.Compare(x.Kind, y.Kind),
		)
	})
	if details {
		for _, row := range rules {
			out.Details = append(out.Details, *row)
		}
		slices.SortFunc(out.Details, func(x, y Detail) int {
			return cmp.Or(
				cmp.Compare(x.Name, y.Name), cmp.Compare(x.Transport, y.Transport), cmp.Compare(x.Location, y.Location),
				cmp.Compare(x.Rule, y.Rule), cmp.Compare(x.Handling, y.Handling), cmp.Compare(x.Authority, y.Authority),
			)
		})
		out.RunList = b.runs
	}
	out.Status = out.Runs.status()
	return out
}

// NoteUnchecked records subdirectories that might hold evidence this report
// can't read. The report can't call itself complete while there are any.
// Invalid evidence stays invalid: that verdict already failed. Every other
// status, including a claim that the directory holds no runs, is unverified.
func (r *Report) NoteUnchecked(count int) {
	if count == 0 {
		return
	}
	r.Runs.Reasons[ReasonUncheckedDirectory] += count
	if r.Status != StatusInvalid {
		r.Status = StatusUnverified
	}
}

// status is only as good as the weakest run.
func (c RunCounts) status() string {
	switch {
	case c.Total == 0:
		return StatusNoEvidence
	case c.Invalid > 0:
		return StatusInvalid
	case c.Unverified > 0:
		return StatusUnverified
	case c.WithFindings > 0:
		return StatusFindings
	}
	return StatusCheckedNoFindings
}

func (c *Counts) add(d ev.Decision) {
	c.Findings++
	o := d.Outcome
	if o == nil {
		c.Unknown++
		return
	}
	sent := o.Release == ev.ReleasePartial || o.Release == ev.ReleaseComplete
	if sent && (d.PlannedByteForm == ev.ByteFormNone || (o.ByteForm != ev.ByteFormUnknown && o.ByteForm != d.PlannedByteForm)) {
		c.Contradictions++
	}
	switch {
	case o.Release == ev.ReleaseNone && d.FindingDisposition == ev.FindingBlock:
		c.Blocked++
	case o.Release == ev.ReleaseNone:
		c.NotSent++
	case sent && o.ByteForm == ev.ByteFormOriginal:
		c.Unchanged++
	case sent && o.ByteForm == ev.ByteFormTransformed && d.FindingDisposition == ev.FindingRedact:
		c.Redacted++
	case sent && o.ByteForm == ev.ByteFormTransformed:
		c.Rewritten++
	default:
		c.Unknown++
	}
}
