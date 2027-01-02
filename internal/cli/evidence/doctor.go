// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package evidence

import (
	"bytes"
	"cmp"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/ael"
	"github.com/luckyPipewrench/pipelock/internal/evidence/receiptinput"
	"github.com/luckyPipewrench/pipelock/internal/evidencename"

	"github.com/spf13/cobra"

	"github.com/luckyPipewrench/pipelock/internal/cliutil"
	contractreceipt "github.com/luckyPipewrench/pipelock/internal/contract/receipt"
	"github.com/luckyPipewrench/pipelock/internal/receipt"
	"github.com/luckyPipewrench/pipelock/internal/receipt/v3"
	"github.com/luckyPipewrench/pipelock/internal/receipt/witness"
	witnesscmd "github.com/luckyPipewrench/pipelock/internal/receipt/witness/command"
	"github.com/luckyPipewrench/pipelock/internal/recorder"
)

const (
	// maxEvidenceDoctorFindings bounds the details kept per location. The first
	// finding of each kind is always kept, so many of one kind can't hide another.
	maxEvidenceDoctorFindings = 40

	// maxEvidenceDoctorFiles bounds the doctor's own read. It is deliberately
	// larger than recorder.MaxEvidenceReadDirectoryEntries because the two caps
	// exist for different reasons: that ceiling guards the evidence READ paths
	// (query and the dashboard), where a partial read would present
	// incomplete evidence as complete, so it must fail closed. The doctor only
	// reports, so a partial view is merely incomplete rather than dangerous -
	// and refusing to read an over-cap directory would blind the one tool an
	// operator has for diagnosing exactly that state. A truncated scan is
	// therefore reported, never treated as healthy, and never allowed to exit
	// zero.
	//
	// Recorder resume is not gated by that ceiling at all. It enumerates a
	// session's shards uncapped to find the newest one holding entries, which
	// may mean skipping several empty shards, and then reads only that tail
	// under the bounded per-file limits. This budget still needs to exceed the
	// ceiling so the doctor stays useful on the over-cap directories that
	// motivated it.
	maxEvidenceDoctorFiles = receiptinput.MaxDoctorFiles

	// maxDoctorRefsPerFinding bounds per-finding detail. A directory with
	// thousands of conflicts would otherwise emit megabytes of references and
	// bury the summary an operator actually needs.
	maxDoctorRefsPerFinding = 3
)

type evidenceDoctorReport struct {
	Dir              string
	FilesRead        int
	Findings         []evidenceDoctorFinding
	Omitted          map[string]int // findings past the detail limit, by kind
	ScanTruncated    bool
	ReadIncomplete   bool
	StructuralDamage bool
	FilesSkipped     int
	// Continuity is the restart-continuity result per evidence location and
	// base, kept apart from the structural findings above: sequence and hash
	// structure says nothing about whether one run continues another.
	Continuity []doctorContinuity
	// Runs holds the recorder sessions with a valid opening or closing receipt.
	// A live proxy has no close yet.
	Runs map[string]doctorRun
}

// doctorRun is what a session's own control receipts say about it.
type doctorRun struct {
	opened time.Time
	closed bool
}

// addRuns merges what one location says about each session. A key change opens
// the same session again, so the latest opening is kept, and a close in any
// location counts.
func (r *evidenceDoctorReport) addRuns(runs map[string]doctorRun) {
	for session, run := range runs {
		seen := r.Runs[session]
		if run.opened.After(seen.opened) {
			seen.opened = run.opened
		}
		seen.closed = seen.closed || run.closed
		r.Runs[session] = seen
	}
}

// Unfinished lists the sessions with no valid close, newest first, so a run
// that was just killed is never behind old ones.
func (r evidenceDoctorReport) Unfinished() []string {
	var open []string
	for session, run := range r.Runs {
		if !run.closed {
			open = append(open, session)
		}
	}
	slices.SortFunc(open, func(a, b string) int {
		return cmp.Or(r.Runs[b].opened.Compare(r.Runs[a].opened), strings.Compare(a, b))
	})
	return open
}

// doctorContinuity is the link-file check for one base in one location.
type doctorContinuity struct {
	Dir             string
	Base            string
	Chains          int
	Linked          int
	Discontinuities []string
	Unlinked        []string
	Findings        []receipt.BaseFinding
	// Err means the base could not be enumerated: continuity is unknown.
	Err string
}

// Damaged reports structural damage or a restart-continuity link finding.
func (r evidenceDoctorReport) Damaged() bool {
	if r.StructuralDamage || r.ContinuityDamaged() {
		return true
	}
	for _, finding := range r.Findings {
		if doctorFindingDamaged(finding.Kind) {
			return true
		}
	}
	return false
}

// ContinuityDamaged reports whether any link file failed verification.
func (r evidenceDoctorReport) ContinuityDamaged() bool {
	for _, c := range r.Continuity {
		if len(c.Findings) > 0 {
			return true
		}
	}
	return false
}

// Conclusive reports whether the scan covered the whole directory and every
// continuity check completed. An inconclusive scan must never be presented as
// healthy: absence of findings over a partial view is not evidence of an
// intact chain.
func (r evidenceDoctorReport) Conclusive() bool {
	if r.ScanTruncated || r.ReadIncomplete {
		return false
	}
	for _, c := range r.Continuity {
		if c.Err != "" {
			return false
		}
	}
	return true
}

// checkDoctorContinuity verifies every link file in dir structurally. It uses
// links-only mode because the doctor holds no pinned keys: judging key trust
// here would flag every honest key change. verify-receipt judges key trust.
func checkDoctorContinuity(dir string) []doctorContinuity {
	return checkDoctorContinuityDirs(dir, []string{dir})
}

func checkDoctorContinuityDirs(labelDir string, dirs []string) []doctorContinuity {
	bases, err := receipt.ContinuityBasesDirs(dirs)
	if err != nil {
		return []doctorContinuity{{Dir: labelDir, Err: err.Error()}}
	}
	out := make([]doctorContinuity, 0, len(bases))
	for _, base := range bases {
		c := doctorContinuity{Dir: labelDir, Base: base}
		report, verifyErr := receipt.VerifyBaseDirs(dirs, base, receipt.BaseVerifyOptions{LinksOnly: true})
		if verifyErr != nil {
			c.Err = verifyErr.Error()
		} else {
			c.Chains = len(report.Chains)
			c.Linked = report.LinkCount()
			for _, chain := range report.Chains {
				if chain.RecoverySeal != nil {
					c.Discontinuities = append(c.Discontinuities, chain.Session)
				}
			}
			c.Unlinked = report.Unlinked()
			c.Findings = report.Findings
		}
		out = append(out, c)
	}
	return out
}

type evidenceDoctorFinding struct {
	Kind    string
	Message string
}

type doctorEntryRef struct {
	Session  string
	File     string
	Seq      uint64
	PrevHash string
	Hash     string
	RawRef   string
}

type doctorChainRef struct {
	Chain    string
	File     string
	Seq      uint64
	PrevHash string
	Hash     string
	Label    string
}

// doctorNativeClaim is one signed receipt run the doctor may check for a
// native close. signer and session come from the first receipt that names
// the run. A later receipt that names a different session or signer sets
// conflict and does not replace that binding: the writer lock is per session.
type doctorNativeClaim struct {
	signer   string
	session  string
	opened   time.Time // signed; zero when no open was read
	closed   bool
	conflict bool
}

type evidenceDoctor struct {
	dir              string
	location         recorder.EvidenceLocation
	filesRead        int
	findings         []evidenceDoctorFinding
	nativeRuns       map[string]doctorNativeClaim
	nativeRead       map[string]nativeSight // paths VerifyRun consumed, as first seen
	omitted          map[string]int
	scanTruncated    bool
	readIncomplete   bool
	structuralDamage bool
	filesSkipped     int
	sidecarFiles     map[string]struct{}
	recorderRefs     []doctorEntryRef
	receiptRefs      map[string][]doctorChainRef
	escrowRefs       map[string][]doctorEntryRef
	continuity       []doctorContinuity
	skipContinuity   bool
	runs             map[string]doctorRun // see evidenceDoctorReport.Runs
}

func doctorCmd() *cobra.Command {
	var prometheusTextfile string
	var receiptPins, witnessPins []string
	cmd := &cobra.Command{
		Use:   "doctor DIR",
		Short: "Detect structural damage in a flight-recorder evidence directory",
		Long: `Scan a flight-recorder evidence directory without modifying it.

The doctor reports duplicate sequence numbers, forked prev_hash values,
receipt-chain sequence collisions, raw-escrow sidecar collisions, chain gaps,
missing genesis records, and a receipt run that closed without its signed
native evidence close. It exits nonzero when damage is found so operators
can use it in CI.

Runs with no recorded end are listed: the doctor read a signed opening and no
valid close. A proxy that is still running has no close yet, so the list does
not affect the verdict or exit status. In older logs where several runs share
one session, one close counts for all of them.

Restart continuity is reported separately. Each process run writes its own
chain; a run may leave an optional signed link file naming the exact tail of
the run it continues. The doctor verifies every link file it finds and lists
the runs no link file continues. Structural checks do not establish restart
continuity: deleting a link file is not detected and makes its successor
appear unlinked. Key trust across a link is judged by verify-receipt --chain,
not here.

When a run's last shard was torn by a crash, the slot may instead hold a
signed recovery seal. A valid seal is reported as an attested discontinuity:
the damage stays a finding and the doctor still exits nonzero. A seal records
what Pipelock observed; it does not prove the damage was accidental.`,
		Args: cobra.ExactArgs(1),
		RunE: cliutil.WithOperatorPaths(func(cmd *cobra.Command, args []string) error {
			if len(receiptPins) > 0 || len(witnessPins) > 0 {
				return runWitnessDoctor(cmd, args[0], receiptPins, witnessPins)
			}
			report, err := runEvidenceDoctor(args[0])
			if err != nil {
				if writeErr := writeEvidenceCorpusMetric(prometheusTextfile, false); writeErr != nil {
					return cliutil.ExitCodeError(cliutil.ExitConfig, writeErr)
				}
				return cliutil.ExitCodeError(cliutil.ExitConfig, err)
			}
			printEvidenceDoctorReport(cmd, report)
			healthy := !report.Damaged() && report.Conclusive()
			if err := writeEvidenceCorpusMetric(prometheusTextfile, healthy); err != nil {
				return cliutil.ExitCodeError(cliutil.ExitConfig, err)
			}
			if !report.Conclusive() {
				// A finding can describe an observed bad record without giving
				// an incomplete audit a conclusive whole-corpus verdict.
				return cliutil.ExitCodeError(cliutil.ExitGeneral, errors.New("evidence doctor scan was incomplete; absence of damage not confirmed"))
			}
			if report.Damaged() && !report.ContinuityDamaged() {
				return cliutil.ExitCodeError(cliutil.ExitGeneral, errors.New("evidence doctor found structural damage"))
			}
			if report.ContinuityDamaged() {
				return cliutil.ExitCodeError(cliutil.ExitGeneral, errors.New("evidence doctor found restart-continuity link findings"))
			}
			return nil
		}),
	}
	cmd.Flags().StringVar(&prometheusTextfile, "prometheus-textfile", "", "write the corpus-integrity result in Prometheus textfile format")
	cmd.Flags().StringArrayVar(&receiptPins, "receipt-key", nil, "with --witness-key, check automatic witness coverage using this pinned Ed25519 public key (repeatable)")
	cmd.Flags().StringArrayVar(&witnessPins, "witness-key", nil, "with --receipt-key, check automatic witness coverage using this pinned ML-DSA-87 public key file (repeatable)")
	cmd.MarkFlagsRequiredTogether("receipt-key", "witness-key")
	cmd.MarkFlagsMutuallyExclusive("witness-key", "prometheus-textfile")
	return cmd
}

func runWitnessDoctor(cmd *cobra.Command, dir string, receiptPins, witnessPins []string) error {
	keys, err := v3.DecodeKeys(receiptPins)
	if err != nil {
		return cliutil.ExitCodeError(cliutil.ExitConfig, err)
	}
	for i, path := range witnessPins {
		witnessPins[i] = cliutil.OperatorPath(path)
	}
	report := witness.VerifyDirectory(cmd.Context(), dir, keys, witnessPins)
	if err := witnesscmd.RenderCoverage(cmd, report); err != nil {
		return cliutil.ExitCodeError(cliutil.ExitConfig, err)
	}
	if report.ExitCode != 0 {
		return cliutil.ExitCodeError(report.ExitCode, errors.New(report.Error))
	}
	return nil
}

// writeEvidenceCorpusMetric publishes the result of a whole-corpus audit for a
// Prometheus textfile collector. It deliberately lives on the doctor command,
// outside every proxy process: another writer's damaged historical branch must
// alert operators without becoming an in-band request gate.
func writeEvidenceCorpusMetric(path string, healthy bool) error {
	if strings.TrimSpace(path) == "" {
		return nil
	}
	value := 0
	if healthy {
		value = 1
	}
	data := fmt.Sprintf("# HELP pipelock_evidence_corpus_integrity_ok One when the most recent complete whole-corpus evidence audit found no structural damage.\n# TYPE pipelock_evidence_corpus_integrity_ok gauge\npipelock_evidence_corpus_integrity_ok %d\n# HELP pipelock_evidence_corpus_last_audit_timestamp_seconds Unix timestamp of the most recent whole-corpus evidence audit.\n# TYPE pipelock_evidence_corpus_last_audit_timestamp_seconds gauge\npipelock_evidence_corpus_last_audit_timestamp_seconds %d\n", value, time.Now().Unix())
	cleanPath := filepath.Clean(path)
	if err := os.MkdirAll(filepath.Dir(cleanPath), 0o750); err != nil {
		return fmt.Errorf("creating Prometheus textfile directory: %w", err)
	}
	tmp, err := os.CreateTemp(filepath.Dir(cleanPath), ".pipelock-evidence-corpus-*.prom")
	if err != nil {
		return fmt.Errorf("creating Prometheus textfile: %w", err)
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	if _, err := tmp.WriteString(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("writing Prometheus textfile: %w", err)
	}
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("setting Prometheus textfile mode: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("closing Prometheus textfile: %w", err)
	}
	if err := os.Rename(tmpName, cleanPath); err != nil {
		return fmt.Errorf("installing Prometheus textfile: %w", err)
	}
	return nil
}

func runEvidenceDoctor(dir string) (evidenceDoctorReport, error) {
	return runEvidenceDoctorSnapshot(dir, nil)
}

func runEvidenceDoctorSnapshot(dir string, afterScan func()) (evidenceDoctorReport, error) {
	cleanDir := filepath.Clean(dir)
	info, err := os.Stat(cleanDir)
	if err != nil {
		return evidenceDoctorReport{}, fmt.Errorf("stat evidence directory: %w", err)
	}
	if !info.IsDir() {
		return evidenceDoctorReport{}, fmt.Errorf("%q is not a directory", dir)
	}

	switch err := receiptinput.RefuseDoctorTree(cleanDir, "evidence doctor", "the evidence doctor", maxEvidenceDoctorFiles); {
	case errors.Is(err, receiptinput.ErrUnsupported):
		return evidenceDoctorReport{}, err
	case errors.Is(err, recorder.ErrEvidenceReadLimitExceeded):
		return evidenceDoctorReport{
			Dir: cleanDir, ReadIncomplete: true,
			Findings: []evidenceDoctorFinding{{Kind: "directory_read_error", Message: err.Error()}},
		}, nil
	}
	locations, err := recorder.DiscoverEvidenceLocations(cleanDir)
	if err != nil {
		// Discovery failures leave the corpus unavailable, without establishing
		// corruption. Preserve a nonzero result and a zero health metric.
		kind := "directory_read_error"
		var pathErr *os.PathError
		if errors.As(err, &pathErr) && evidencename.IsLegacyReceiptCandidate(filepath.Base(pathErr.Path)) {
			kind = "file_read_unavailable"
		}
		return evidenceDoctorReport{
			Dir:            cleanDir,
			ReadIncomplete: true,
			Findings: []evidenceDoctorFinding{{
				Kind:    kind,
				Message: "discover evidence locations: " + err.Error(),
			}},
		}, nil
	}
	if len(locations) == 0 || locations[0].ID != "" {
		locations = append([]recorder.EvidenceLocation{{Root: cleanDir, Dir: cleanDir}}, locations...)
	}
	for _, location := range locations {
		if location.Dir != cleanDir {
			if err := receiptinput.Refuse(location.Dir, "evidence doctor", "the evidence doctor"); errors.Is(err, receiptinput.ErrUnsupported) {
				return evidenceDoctorReport{}, err
			}
		}
	}
	before, err := doctorCorpusInventory(locations)
	if err != nil {
		return inconclusiveDoctorReport(cleanDir, err), nil
	}
	nativeRead := make(map[string]nativeSight)
	report, scanErr := scanEvidenceDoctorLocations(cleanDir, locations, nativeRead)
	if afterScan != nil {
		afterScan()
	}
	afterLocations, discoverErr := recorder.DiscoverEvidenceLocations(cleanDir)
	if len(afterLocations) == 0 || afterLocations[0].ID != "" {
		afterLocations = append([]recorder.EvidenceLocation{{Root: cleanDir, Dir: cleanDir}}, afterLocations...)
	}
	afterRoot, rootErr := os.Stat(cleanDir)
	after, inventoryErr := doctorCorpusInventory(afterLocations)
	if discoverErr != nil || rootErr != nil || !os.SameFile(info, afterRoot) || inventoryErr != nil || !before.stableWith(after) || !nativeStreamsUnchanged(nativeRead) {
		return inconclusiveDoctorReport(cleanDir, recorder.ErrEvidenceChanged), nil
	}
	return report, scanErr
}

func scanEvidenceDoctorLocations(cleanDir string, locations []recorder.EvidenceLocation, nativeRead map[string]nativeSight) (evidenceDoctorReport, error) {
	if len(locations) == 0 {
		locations = []recorder.EvidenceLocation{{Root: cleanDir, Dir: cleanDir}}
	}
	epochManaged := len(locations) > 1 && recorder.IsEpochManagedLocations(locations)
	report := evidenceDoctorReport{Dir: cleanDir, Omitted: make(map[string]int), Runs: make(map[string]doctorRun)}
	epochDirs := make([]string, 0, len(locations))
	for _, location := range locations {
		epochDirs = append(epochDirs, location.Dir)
		grouped, groupErr := hasReceiptGroupArtifacts(location.Dir)
		if groupErr != nil {
			return evidenceDoctorReport{}, groupErr
		}
		d := &evidenceDoctor{
			dir:            location.Dir,
			location:       location,
			sidecarFiles:   make(map[string]struct{}),
			receiptRefs:    make(map[string][]doctorChainRef),
			escrowRefs:     make(map[string][]doctorEntryRef),
			nativeRuns:     make(map[string]doctorNativeClaim),
			nativeRead:     nativeRead,
			runs:           make(map[string]doctorRun),
			skipContinuity: epochManaged,
		}
		d.scan()
		report.addRuns(d.runs)
		report.Continuity = append(report.Continuity, d.continuity...)
		report.FilesRead += d.filesRead
		report.Findings = append(report.Findings, d.findings...)
		for kind, count := range d.omitted {
			report.Omitted[kind] += count
		}
		report.ScanTruncated = report.ScanTruncated || d.scanTruncated
		report.ReadIncomplete = report.ReadIncomplete || d.readIncomplete
		report.StructuralDamage = report.StructuralDamage || d.structuralDamage
		report.FilesSkipped += d.filesSkipped
		if grouped {
			report.ReadIncomplete = true
			report.Findings = append(report.Findings, evidenceDoctorFinding{
				Kind:    "group_verification_required",
				Message: "signed receipt groups need verify-receipt --chain with trusted keys; structural doctor does not establish a complete group verdict",
			})
		}
	}
	if epochManaged {
		report.Continuity = append(report.Continuity, checkDoctorContinuityDirs(cleanDir, epochDirs)...)
	}
	return report, nil
}

func (d *evidenceDoctor) scan() {
	d.scanSnapshot(func() {
		d.scanFiles()
		if !d.skipContinuity {
			d.continuity = checkDoctorContinuity(d.dir)
		}
	})
}

func (d *evidenceDoctor) scanSnapshot(scan func()) {
	beforeRoot, err := os.Stat(d.dir)
	var before doctorInventory
	if err == nil {
		before, err = doctorCorpusInventory([]recorder.EvidenceLocation{d.location})
	}
	if err == nil {
		scan()
		after, inventoryErr := doctorCorpusInventory([]recorder.EvidenceLocation{d.location})
		afterRoot, rootErr := os.Stat(d.dir)
		if inventoryErr != nil || rootErr != nil || !os.SameFile(beforeRoot, afterRoot) || !before.stableWith(after) {
			err = recorder.ErrEvidenceChanged
		}
	}
	if err != nil {
		// Neither damage nor health is established by an unstable corpus. Do
		// not publish findings assembled from different versions of its files.
		d.findings = nil
		d.omitted = nil
		d.runs = nil
		d.structuralDamage = false
		d.readIncomplete = true
		d.continuity = []doctorContinuity{{Dir: d.dir, Err: err.Error()}}
		d.addIncompleteRead("recorder inventory", err)
	}
}

func (d *evidenceDoctor) scanFiles() {
	dirEntries, skipped, err := readEvidenceDoctorDir(d.location)
	if err != nil {
		d.readIncomplete = true
		d.addFinding("directory_read_error", "read evidence directory: "+err.Error())
		return
	}
	if skipped > 0 {
		// Fail closed on coverage: the scan saw only part of the directory, so
		// a clean result below would be unearned. Record it as a finding so the
		// verdict cannot read healthy and the command cannot exit zero.
		d.scanTruncated = true
		d.filesSkipped = skipped
	}

	jsonlFiles := make([]string, 0)
	for _, entry := range dirEntries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		switch {
		case isDoctorEvidenceJSONL(name):
			jsonlFiles = append(jsonlFiles, name)
		case isDoctorRawSidecar(name):
			d.sidecarFiles[name] = struct{}{}
		}
	}
	sort.Slice(jsonlFiles, func(i, j int) bool {
		aSession, aSeq, _ := parseDoctorEvidenceName(filepath.Base(jsonlFiles[i]), ".jsonl")
		bSession, bSeq, _ := parseDoctorEvidenceName(filepath.Base(jsonlFiles[j]), ".jsonl")
		if aSession != bSession {
			return aSession < bSession
		}
		return aSeq < bSeq
	})

	for _, path := range jsonlFiles {
		d.scanJSONL(path)
	}
	d.detectRecorderDamage()
	d.detectEscrowCollisions()
	d.detectReceiptDamage()
	d.detectNativeRunDamage()
}

func readEvidenceDoctorDir(location recorder.EvidenceLocation) ([]os.DirEntry, int, error) {
	dirEntries, err := recorder.ReadEvidenceLocationEntries(location)
	if err != nil {
		return nil, 0, err
	}
	out := make([]os.DirEntry, 0)
	skipped := 0
	for _, de := range dirEntries {
		if de.IsDir() {
			continue
		}
		name := de.Name()
		if isDoctorEvidenceJSONL(name) || isDoctorRawSidecar(name) {
			if len(out) >= maxEvidenceDoctorFiles {
				skipped++
				continue
			}
			out = append(out, de)
		}
	}
	return out, skipped, nil
}

func (d *evidenceDoctor) scanJSONL(name string) {
	data, err := recorder.ReadEvidenceLocationFileBounded(d.location, name, recorder.MaxEvidenceReadFileBytes)
	if err != nil {
		if errors.Is(err, recorder.ErrEvidenceReadLimitExceeded) {
			d.addIncompleteRead(name, err)
			return
		}
		if !errors.Is(err, recorder.ErrEvidenceRefused) {
			d.addIncompleteRead(name, err)
			return
		}
		d.addFinding("file_read_error", fmt.Sprintf("%s: %v", name, err))
		return
	}
	d.filesRead++
	path := filepath.Join(d.location.Dir, name)
	var entries []recorder.Entry
	var previous *recorder.Entry
	tailErr := recorder.InspectEvidenceTailBytes(path, data, func(entry recorder.Entry) error {
		if computed := recorder.ComputeHash(entry); computed != entry.Hash {
			return fmt.Errorf("entry hash mismatch at seq %d", entry.Sequence)
		}
		if previous != nil && (entry.Sequence != previous.Sequence+1 || entry.PrevHash != previous.Hash) {
			return errors.New("broken recorder hash link")
		}
		if err := receipt.ValidateEvidenceEntry(entry, nil); err != nil {
			return err
		}
		previous = &entry
		entries = append(entries, entry)
		return nil
	})
	if tailErr != nil {
		if errors.Is(tailErr, recorder.ErrEvidenceReadLimitExceeded) {
			d.addIncompleteRead(name, tailErr)
			return
		}
		var torn *recorder.TornTailError
		if errors.As(tailErr, &torn) {
			observedAt := time.Now().UTC().Format(time.RFC3339Nano)
			fileTime := "unknown"
			if info, statErr := os.Lstat(path); statErr == nil && info.Mode().IsRegular() {
				fileTime = info.ModTime().UTC().Format(time.RFC3339Nano)
			}
			d.addFinding("torn_tail", fmt.Sprintf("%s: byte %d, file time %s, observed at %s; damaged shard preserved", torn.Path, torn.Offset, fileTime, observedAt))
		} else {
			d.addFinding("malformed_jsonl", fmt.Sprintf("%s: %v", name, tailErr))
			return
		}
	} else {
		entries, err = recorder.ReadEntriesFromReader(bytes.NewReader(data))
		if err != nil {
			if errors.Is(err, recorder.ErrEvidenceReadLimitExceeded) {
				d.addIncompleteRead(name, err)
				return
			}
			d.addFinding("malformed_jsonl", fmt.Sprintf("%s: %v", name, err))
			return
		}
	}
	if len(entries) == 0 {
		if tailErr != nil {
			return
		}
		// A named evidence shard with no records is not normal steady state.
		// Report it rather than letting it contribute nothing: an emptied or
		// truncated shard produces no refs, so every downstream linkage check
		// would silently pass over it.
		d.addFinding("empty_evidence_file", fmt.Sprintf("%s: contains no entries", name))
		return
	}
	for _, entry := range entries {
		// Recompute rather than trust the stored hash. The doctor is what an
		// operator reaches for to tell fork damage apart from tampering, so it
		// cannot take an entry's own claim about its hash at face value: an
		// edited record whose hash field was left intact would otherwise be
		// reported healthy whenever no later record happens to reference it.
		computed := recorder.ComputeHash(entry)
		entryHashMatches := computed == entry.Hash
		if !entryHashMatches {
			d.addFinding("entry_hash_mismatch", fmt.Sprintf(
				"%s seq %d: stored hash %s does not match contents (computed %s)",
				name, entry.Sequence, shortDoctorHash(entry.Hash), shortDoctorHash(computed)))
		}
		ref := doctorEntryRef{
			Session: entry.SessionID,
			File:    name,
			Seq:     entry.Sequence,
			// Linkage is checked against the recomputed hash so a tampered
			// record cannot present a self-consistent chain.
			PrevHash: entry.PrevHash,
			Hash:     computed,
			RawRef:   entry.RawRef,
		}
		d.recorderRefs = append(d.recorderRefs, ref)
		if entry.RawRef != "" {
			d.escrowRefs[entry.RawRef] = append(d.escrowRefs[entry.RawRef], ref)
		}
		d.scanReceiptEntry(name, entry, entryHashMatches)
	}
}

func (d *evidenceDoctor) scanReceiptEntry(path string, entry recorder.Entry, entryHashMatches bool) {
	switch entry.Type {
	case "action_receipt":
		raw, ok := rawEntryDetail(entry)
		if !ok {
			d.addFinding("malformed_receipt", fmt.Sprintf("%s seq %d: action_receipt detail is not JSON", filepath.Base(path), entry.Sequence))
			return
		}
		r, err := receipt.Unmarshal(raw)
		if err != nil {
			d.addFinding("malformed_receipt", fmt.Sprintf("%s seq %d: decode action_receipt: %v", filepath.Base(path), entry.Sequence, err))
			return
		}
		hash, err := receipt.ReceiptHash(r)
		if err != nil {
			d.addFinding("malformed_receipt", fmt.Sprintf("%s seq %d: hash action_receipt: %v", filepath.Base(path), entry.Sequence, err))
			return
		}
		// Partition by session only, never by signer identity. A documented
		// signing-key rotation continues one writer chain, so keying on the
		// signer would split it and manufacture false missing-genesis and gap
		// findings in exactly the rotation case the docs say is supported. A
		// truncated signer hash is doubly unsuitable as a map key because
		// distinct keys can share a prefix. The signer stays an attribute on
		// the finding instead.
		chain := "v1 session=" + entry.SessionID
		d.receiptRefs[chain] = append(d.receiptRefs[chain], doctorChainRef{
			Chain:    chain,
			File:     filepath.Base(path),
			Seq:      r.ActionRecord.ChainSeq,
			PrevHash: r.ActionRecord.ChainPrevHash,
			Hash:     hash,
			Label:    "action_receipt signer=" + shortDoctorHash(r.SignerKey),
		})
		// The run list uses the session label from the containing entry.
		// Keep auditing damaged entries without drawing run observations from them.
		if d.noteNativeRun(entry.SessionID, r) && entryHashMatches {
			d.noteRunEnd(entry.SessionID, r.ActionRecord)
		}
	case "evidence_receipt":
		raw, ok := rawEntryDetail(entry)
		if !ok {
			d.addFinding("malformed_receipt", fmt.Sprintf("%s seq %d: evidence_receipt detail is not JSON", filepath.Base(path), entry.Sequence))
			return
		}
		var r contractreceipt.EvidenceReceipt
		if err := json.Unmarshal(raw, &r); err != nil {
			d.addFinding("malformed_receipt", fmt.Sprintf("%s seq %d: decode evidence_receipt: %v", filepath.Base(path), entry.Sequence, err))
			return
		}
		hash, err := contractreceipt.ReceiptHash(r)
		if err != nil {
			d.addFinding("malformed_receipt", fmt.Sprintf("%s seq %d: hash evidence_receipt: %v", filepath.Base(path), entry.Sequence, err))
			return
		}
		// SignerKeyID is an untrusted self-declared label, so it is not a safe
		// partition key either. Session only, signer as an attribute.
		chain := "v2 session=" + entry.SessionID
		d.receiptRefs[chain] = append(d.receiptRefs[chain], doctorChainRef{
			Chain:    chain,
			File:     filepath.Base(path),
			Seq:      r.ChainSeq,
			PrevHash: r.ChainPrevHash,
			Hash:     hash,
			Label:    string(r.PayloadKind) + " signer=" + r.Signature.SignerKeyID,
		})
	}
}

func rawEntryDetail(entry recorder.Entry) ([]byte, bool) {
	if len(entry.RawDetail) != 0 {
		return append([]byte(nil), entry.RawDetail...), true
	}
	switch detail := entry.Detail.(type) {
	case json.RawMessage:
		return append([]byte(nil), detail...), true
	default:
		data, err := json.Marshal(detail)
		if err != nil {
			return nil, false
		}
		return data, true
	}
}

func (d *evidenceDoctor) detectRecorderDamage() {
	bySessionSeq := make(map[string][]doctorEntryRef)
	bySession := make(map[string][]doctorChainRef)
	for _, ref := range d.recorderRefs {
		key := ref.Session + "\x00" + strconv.FormatUint(ref.Seq, 10)
		bySessionSeq[key] = append(bySessionSeq[key], ref)
		chain := "recorder session=" + ref.Session
		bySession[chain] = append(bySession[chain], doctorChainRef{
			Chain:    chain,
			File:     ref.File,
			Seq:      ref.Seq,
			PrevHash: ref.PrevHash,
			Hash:     ref.Hash,
			Label:    "recorder",
		})
	}
	for _, refs := range bySessionSeq {
		if len(refs) <= 1 {
			continue
		}
		session := refs[0].Session
		seq := refs[0].Seq
		d.addFinding("duplicate_recorder_seq", fmt.Sprintf(
			"session %q seq %d appears %d times: %s",
			session, seq, len(refs), formatEntryRefs(refs),
		))
		prevs := uniquePrevHashes(refs)
		if len(prevs) > 1 {
			d.addFinding("conflicting_recorder_prev_hash", fmt.Sprintf(
				"session %q seq %d has %d prev_hash values: %s",
				session, seq, len(prevs), formatEntryRefs(refs),
			))
		}
	}
	for chain, refs := range bySession {
		d.detectChainDamage(chain, refs, true)
	}
}

func (d *evidenceDoctor) detectEscrowCollisions() {
	for rawRef, refs := range d.escrowRefs {
		if len(refs) <= 1 {
			continue
		}
		d.addFinding("escrow_collision", fmt.Sprintf(
			"raw escrow sidecar %s is referenced by %d recorder entries: %s",
			rawRef, len(refs), formatEntryRefs(refs),
		))
	}
	bySeq := make(map[string][]doctorEntryRef)
	for _, ref := range d.recorderRefs {
		if _, ok := d.sidecarFiles[fmt.Sprintf("evidence-%s-%d.raw.enc", filepath.Base(ref.Session), ref.Seq)]; !ok {
			continue
		}
		key := ref.Session + "\x00" + strconv.FormatUint(ref.Seq, 10)
		bySeq[key] = append(bySeq[key], ref)
	}
	for _, refs := range bySeq {
		if len(refs) <= 1 {
			continue
		}
		d.addFinding("escrow_collision", fmt.Sprintf(
			"raw escrow sidecar evidence-%s-%d.raw.enc can hold only one payload but %d entries claim that session/seq: %s",
			filepath.Base(refs[0].Session), refs[0].Seq, len(refs), formatEntryRefs(refs),
		))
	}
}

// noteRunEnd records when a session opened and whether it closed. Files are not
// read in the order they were written, so a close always counts. A key change
// opens the same session again; its latest opening is kept.
func (d *evidenceDoctor) noteRunEnd(session string, record receipt.ActionRecord) {
	if d.runs == nil {
		return
	}
	run := d.runs[session]
	switch record.SessionControl.Kind {
	case receipt.SessionControlOpen:
		if record.Timestamp.After(run.opened) {
			run.opened = record.Timestamp
		}
	case receipt.SessionControlClose:
		run.closed = true
	default:
		return
	}
	d.runs[session] = run
}

// noteNativeRun records the run an open or close names after that receipt
// passes VerifyInternalConsistencyOnly. The doctor holds no pinned keys, so a
// receipt re-signed with a different key is not caught here; use verify-receipt
// with a trusted key. It returns whether the control passed its own checks. A
// conflict with another claim is a finding, but it can come from a damaged copy,
// so it does not decide what the run list shows.
func (d *evidenceDoctor) noteNativeRun(session string, r receipt.Receipt) bool {
	ctrl := r.ActionRecord.SessionControl
	if ctrl == nil || d.nativeRuns == nil {
		return false
	}
	// A heartbeat names no run to audit. One that carries another payload does,
	// and must not hide it behind its kind.
	if ctrl.Kind == receipt.SessionControlHeartbeat && ctrl.Heartbeat != nil && ctrl.Open == nil && ctrl.Close == nil {
		return false
	}
	if err := receipt.VerifyInternalConsistencyOnly(r); err != nil {
		d.addFinding("session_control_invalid", fmt.Sprintf("session %s chain_seq %d: %v", session, r.ActionRecord.ChainSeq, err))
		return false
	}
	run, shapeErr := nativeControlRun(ctrl)
	if shapeErr != nil {
		d.addFinding("session_control_invalid", fmt.Sprintf("session %s chain_seq %d: %v", session, r.ActionRecord.ChainSeq, shapeErr))
		return false
	}
	// The run ID becomes a directory name. Any other form, including an empty
	// one, would skip the audit or look in the wrong place and could pass for
	// a run from before native evidence.
	if r.ActionRecord.RunNonce != run || !ael.ValidRunID(run) {
		d.addFinding("session_control_invalid", fmt.Sprintf("session %s chain_seq %d: invalid run_nonce %q", session, r.ActionRecord.ChainSeq, run))
		return false
	}
	claim := d.nativeRuns[run]
	if nativeClaimDisagrees(claim, ctrl.Kind, session, r) {
		if !claim.conflict {
			claim.conflict = true
			d.addFinding("session_control_invalid", fmt.Sprintf("session %s chain_seq %d: run %s is claimed by more than one session or signer", session, r.ActionRecord.ChainSeq, run))
		}
		if ctrl.Kind == receipt.SessionControlClose {
			claim.closed = true
		}
		d.nativeRuns[run] = claim
		return true
	}
	switch ctrl.Kind {
	case receipt.SessionControlOpen:
		claim.signer = r.SignerKey
		claim.session = session
		claim.opened = r.ActionRecord.Timestamp
	case receipt.SessionControlClose:
		claim.closed = true
		if claim.session == "" {
			claim.session = session
		}
		if claim.signer == "" {
			claim.signer = r.SignerKey
		}
	}
	d.nativeRuns[run] = claim
	return true
}

// nativeControlRun returns the run id from the one payload that matches kind.
// A mismatched or missing payload is not a run the doctor may skip.
func nativeControlRun(ctrl *receipt.SessionControl) (string, error) {
	if ctrl == nil {
		return "", errors.New("missing session control")
	}
	switch ctrl.Kind {
	case receipt.SessionControlOpen:
		if ctrl.Open == nil || ctrl.Heartbeat != nil || ctrl.Close != nil {
			return "", errors.New("session_open payload does not match kind")
		}
		return ctrl.Open.RunNonce, nil
	case receipt.SessionControlClose:
		if ctrl.Close == nil || ctrl.Open != nil || ctrl.Heartbeat != nil {
			return "", errors.New("session_close payload does not match kind")
		}
		return ctrl.Close.RunNonce, nil
	case receipt.SessionControlHeartbeat:
		return "", errors.New("heartbeat payload does not match kind")
	default:
		return "", errors.New("unsupported session control kind")
	}
}

func nativeClaimDisagrees(claim doctorNativeClaim, kind receipt.SessionControlKind, session string, r receipt.Receipt) bool {
	if claim.signer != "" && claim.signer != r.SignerKey {
		return true
	}
	if claim.session != "" && claim.session != session {
		return true
	}
	return kind == receipt.SessionControlOpen && !claim.opened.IsZero() && !claim.opened.Equal(r.ActionRecord.Timestamp)
}

// detectNativeRunDamage checks the native evidence of every run whose signed
// receipt close is present. Receipt-chain verification does not read that file,
// so a missing close or an invalid record is reported here.
func (d *evidenceDoctor) detectNativeRunDamage() {
	if len(d.nativeRuns) == 0 {
		return
	}
	runs := make([]string, 0, len(d.nativeRuns))
	for run, claim := range d.nativeRuns {
		if claim.closed && claim.signer != "" {
			runs = append(runs, run)
		}
	}
	sort.Strings(runs)
	var absent []string
	for _, run := range runs {
		claim := d.nativeRuns[run]
		where := fmt.Sprintf("session %s run %s", claim.session, run)
		if _, err := os.Lstat(filepath.Join(d.dir, "ael", run)); errors.Is(err, fs.ErrNotExist) {
			absent = append(absent, run)
			continue
		} else if err != nil {
			d.addIncompleteRead(where+" native evidence", err)
			continue
		}
		// A live or unprobeable writer may still be closing. A missing lock file is
		// taken as no writer: a writer keeps its lock file and copied evidence has
		// none. Probe before reading, so a
		// stopped writer's bytes are final. A log that verifies has its signed close, so
		// it needs no such proof. The snapshot is what catches a rewrite after that
		// verify returns.
		gone, probeErr := recorder.EvidenceRunWriterGone(d.dir, claim.session)
		d.rememberNativeConsumed(run, claim.signer)
		_, err := ael.VerifyRun(d.dir, run, claim.signer)
		if err == nil {
			continue
		}
		if (probeErr != nil && !errors.Is(probeErr, fs.ErrNotExist)) || (probeErr == nil && !gone) {
			d.addIncompleteRead(where+" native evidence, whose writer may still be closing", err)
			continue
		}
		switch {
		case errors.Is(err, ael.ErrNoSignedClose):
			d.addFinding("native_close_missing", where+" has a signed receipt close and no signed native close")
		case recorder.IsEvidenceUnavailable(err), errors.Is(err, ael.ErrStreamTooLarge):
			d.addIncompleteRead(where+" native evidence", err)
		default:
			d.addFinding("native_run_invalid", fmt.Sprintf("%s native evidence does not verify: %v", where, err))
		}
	}
	// Runs from before native evidence never had a directory. One that opened
	// after another run already had native evidence should have its own, unless
	// an older binary wrote it, so it is neither damage nor health. The earlier
	// run may have crashed before its receipt close; its directory still counts.
	var firstNative time.Time
	for run, claim := range d.nativeRuns {
		if claim.opened.IsZero() {
			continue
		}
		if _, err := os.Lstat(filepath.Join(d.dir, "ael", run)); err != nil {
			if !errors.Is(err, fs.ErrNotExist) {
				d.addIncompleteRead(fmt.Sprintf("session %s run %s native evidence", claim.session, run), err)
			}
			continue
		}
		if firstNative.IsZero() || claim.opened.Before(firstNative) {
			firstNative = claim.opened
		}
	}
	older := 0
	for _, run := range absent {
		claim := d.nativeRuns[run]
		if claim.opened.IsZero() {
			// Without its signed open nothing dates the run, so it can't be
			// called older than native evidence.
			d.addIncompleteRead(fmt.Sprintf("session %s run %s native evidence", claim.session, run), errors.New("directory is missing, and no signed open says when the run started"))
			continue
		}
		if firstNative.IsZero() || !claim.opened.After(firstNative) {
			older++
			continue
		}
		d.addIncompleteRead(fmt.Sprintf("session %s run %s native evidence", claim.session, run), errors.New("directory is missing, though an earlier run has one"))
	}
	if older != 0 {
		d.addFinding("native_run_absent", fmt.Sprintf("%d closed run(s) have no native evidence directory, which is normal only for runs recorded before native evidence existed", older))
	}
}

// nativeConsumedPaths lists every file and directory VerifyRun reads for one
// finished run. The published key path is included only when signer is the
// lowercase hex key VerifyRun will accept; otherwise VerifyRun rejects the
// signer before trusting a key file.
func nativeConsumedPaths(dir, run, signerHex string) []string {
	clean := filepath.Clean(dir)
	runDir := filepath.Join(clean, "ael", run)
	paths := []string{
		filepath.Join(clean, "ael"),
		runDir,
		filepath.Join(runDir, "keys"),
		filepath.Join(runDir, "recorders"),
		filepath.Join(runDir, "manifest.json"),
		filepath.Join(runDir, "recorders", "pipelock.jsonl"),
	}
	pub, err := hex.DecodeString(signerHex)
	if err != nil || len(pub) != ed25519.PublicKeySize || strings.ToLower(signerHex) != signerHex {
		return paths
	}
	sum := sha256.Sum256(pub)
	return append(paths, filepath.Join(runDir, "keys", hex.EncodeToString(sum[:])+".pub"))
}

// rememberNativeConsumed records the identity of each path VerifyRun consumes.
// The first sight wins. A missing path stays a recorded absence so a file that
// appears later is a change. Any other stat or identity error means the audit
// cannot end healthy.
func (d *evidenceDoctor) rememberNativeConsumed(run, signer string) {
	if d.nativeRead == nil {
		d.readIncomplete = true
		return
	}
	for _, path := range nativeConsumedPaths(d.dir, run, signer) {
		if _, seen := d.nativeRead[path]; seen {
			continue
		}
		info, err := os.Lstat(path)
		if errors.Is(err, fs.ErrNotExist) {
			d.nativeRead[path] = nativeSight{absent: true}
			continue
		}
		label := path
		if rel, relErr := filepath.Rel(d.dir, path); relErr == nil {
			label = rel
		}
		if err != nil {
			d.addIncompleteRead(label, err)
			continue
		}
		identity, err := recorder.EvidenceMetadataIdentity(path, info)
		if err != nil {
			d.addIncompleteRead(label, err)
			continue
		}
		d.nativeRead[path] = nativeSight{identity: identity}
	}
}

func (d *evidenceDoctor) detectReceiptDamage() {
	for chain, refs := range d.receiptRefs {
		bySeq := make(map[uint64][]doctorChainRef)
		for _, ref := range refs {
			bySeq[ref.Seq] = append(bySeq[ref.Seq], ref)
		}
		for seq, dupes := range bySeq {
			if len(dupes) <= 1 {
				continue
			}
			d.addFinding("duplicate_receipt_chain_seq", fmt.Sprintf(
				"%s chain_seq %d appears %d times: %s",
				chain, seq, len(dupes), formatChainRefs(dupes),
			))
		}
		d.detectChainDamage(chain, refs, false)
	}
}

func (d *evidenceDoctor) detectChainDamage(chain string, refs []doctorChainRef, strictGenesis bool) {
	if len(refs) == 0 {
		return
	}
	bySeq := make(map[uint64][]doctorChainRef)
	seqs := make([]uint64, 0, len(refs))
	for _, ref := range refs {
		if _, ok := bySeq[ref.Seq]; !ok {
			seqs = append(seqs, ref.Seq)
		}
		bySeq[ref.Seq] = append(bySeq[ref.Seq], ref)
	}
	sort.Slice(seqs, func(i, j int) bool { return seqs[i] < seqs[j] })

	genesisRefs := bySeq[0]
	if len(genesisRefs) == 0 && !d.readIncomplete && !d.scanTruncated {
		d.addFinding("missing_genesis", fmt.Sprintf("%s has no seq 0 genesis; first seq is %d", chain, seqs[0]))
	} else if len(genesisRefs) > 0 && !chainHasGenesis(genesisRefs, strictGenesis) {
		d.addFinding("missing_genesis", fmt.Sprintf("%s seq 0 does not start at genesis: %s", chain, formatChainRefs(genesisRefs)))
	}

	for i := 1; i < len(seqs); i++ {
		if seqs[i] != seqs[i-1]+1 && !d.readIncomplete && !d.scanTruncated {
			d.addFinding("chain_gap", fmt.Sprintf("%s missing seq %d before seq %d", chain, seqs[i-1]+1, seqs[i]))
			break
		}
	}

	for i := 1; i < len(seqs); i++ {
		prevSeq := seqs[i-1]
		seq := seqs[i]
		prevRefs := bySeq[prevSeq]
		curRefs := bySeq[seq]
		if len(prevRefs) != 1 || len(curRefs) != 1 || seq != prevSeq+1 {
			continue
		}
		if curRefs[0].PrevHash != prevRefs[0].Hash {
			d.addFinding("prev_hash_mismatch", fmt.Sprintf(
				"%s seq %d prev_hash %s does not match seq %d hash %s (%s -> %s)",
				chain, seq, shortDoctorHash(curRefs[0].PrevHash), prevSeq, shortDoctorHash(prevRefs[0].Hash), prevRefs[0].File, curRefs[0].File,
			))
		}
	}
}

func chainHasGenesis(refs []doctorChainRef, strict bool) bool {
	for _, ref := range refs {
		if ref.PrevHash == recorder.GenesisHash {
			return true
		}
		if !strict && strings.HasPrefix(ref.PrevHash, "g1:") {
			return true
		}
	}
	return false
}

func (d *evidenceDoctor) addFinding(kind, message string) {
	if doctorFindingDamaged(kind) {
		d.structuralDamage = true
	}
	if len(d.findings) >= maxEvidenceDoctorFindings &&
		slices.ContainsFunc(d.findings, func(f evidenceDoctorFinding) bool { return f.Kind == kind }) {
		if d.omitted == nil {
			d.omitted = make(map[string]int)
		}
		d.omitted[kind]++
		return
	}
	d.findings = append(d.findings, evidenceDoctorFinding{Kind: kind, Message: message})
}

func doctorFindingDamaged(kind string) bool {
	switch kind {
	case "file_read_limit", "file_read_unavailable", "directory_read_error", "group_verification_required", "native_run_absent":
		return false
	default:
		return true
	}
}

func (d *evidenceDoctor) addIncompleteRead(name string, err error) {
	d.readIncomplete = true
	if errors.Is(err, recorder.ErrEvidenceReadLimitExceeded) {
		d.addFinding("file_read_limit", fmt.Sprintf("%s: diagnostic read budget exceeded; use verify-receipt --chain --whole-recorder with trusted signer keys for complete verification: %v", name, err))
		return
	}
	d.addFinding("file_read_unavailable", fmt.Sprintf("%s: evidence unavailable; restore access or stop the writer and retry: %v", name, err))
}

// summarizeDoctorRefs renders at most maxDoctorRefsPerFinding references and
// states how many were omitted, so a finding stays readable without hiding that
// the real count is larger.
func summarizeDoctorRefs(parts []string) string {
	sort.Strings(parts)
	if len(parts) <= maxDoctorRefsPerFinding {
		return strings.Join(parts, "; ")
	}
	shown := parts[:maxDoctorRefsPerFinding]
	return fmt.Sprintf("%s; (and %d more)", strings.Join(shown, "; "), len(parts)-maxDoctorRefsPerFinding)
}

func isDoctorEvidenceJSONL(name string) bool {
	_, _, ok := parseDoctorEvidenceName(name, ".jsonl")
	return ok
}

func isDoctorRawSidecar(name string) bool {
	_, _, ok := parseDoctorEvidenceName(name, ".raw.enc")
	return ok
}

func parseDoctorEvidenceName(name, suffix string) (string, uint64, bool) {
	name = filepath.Base(name)
	if !strings.HasPrefix(name, "evidence-") || !strings.HasSuffix(name, suffix) {
		return "", 0, false
	}
	rest := strings.TrimPrefix(name, "evidence-")
	rest = strings.TrimSuffix(rest, suffix)
	lastDash := strings.LastIndex(rest, "-")
	if tokenStart := strings.LastIndex(rest, "-raw-"); suffix == ".raw.enc" && tokenStart >= 0 && isDoctorEscrowNameToken(rest[tokenStart+len("-raw-"):]) {
		rest = rest[:tokenStart]
		lastDash = strings.LastIndex(rest, "-")
	}
	if lastDash < 0 {
		return "", 0, false
	}
	seq, err := strconv.ParseUint(rest[lastDash+1:], 10, 64)
	if err != nil {
		return "", 0, false
	}
	sessionID := rest[:lastDash]
	if sessionID == "" {
		return "", 0, false
	}
	return sessionID, seq, true
}

func isDoctorEscrowNameToken(token string) bool {
	if len(token) != 32 {
		return false
	}
	_, err := hex.DecodeString(token)
	return err == nil
}

func uniquePrevHashes(refs []doctorEntryRef) map[string]struct{} {
	out := make(map[string]struct{}, len(refs))
	for _, ref := range refs {
		out[ref.PrevHash] = struct{}{}
	}
	return out
}

func formatEntryRefs(refs []doctorEntryRef) string {
	parts := make([]string, 0, len(refs))
	for _, ref := range refs {
		parts = append(parts, fmt.Sprintf("%s seq=%d prev=%s hash=%s", ref.File, ref.Seq, shortDoctorHash(ref.PrevHash), shortDoctorHash(ref.Hash)))
	}
	return summarizeDoctorRefs(parts)
}

func formatChainRefs(refs []doctorChainRef) string {
	parts := make([]string, 0, len(refs))
	for _, ref := range refs {
		label := ref.Label
		if label == "" {
			label = "receipt"
		}
		parts = append(parts, fmt.Sprintf("%s %s seq=%d prev=%s hash=%s", ref.File, label, ref.Seq, shortDoctorHash(ref.PrevHash), shortDoctorHash(ref.Hash)))
	}
	return summarizeDoctorRefs(parts)
}

func shortDoctorHash(hash string) string {
	if len(hash) <= 12 {
		return hash
	}
	return hash[:12]
}
