// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package evidence

import (
	"fmt"
	"io"
	"sort"

	"github.com/spf13/cobra"

	"github.com/luckyPipewrench/pipelock/internal/evidence/display"
)

// This file only prints a finished report. Cleaned text must never go back into
// the audit, so nothing here returns a verdict.

// terminalSafe keeps text read from evidence from controlling the terminal.
func terminalSafe(s string) string { return display.Sanitize(s).Safe }

func printEvidenceDoctorReport(cmd *cobra.Command, report evidenceDoctorReport) {
	out := cmd.OutOrStdout()

	total := len(report.Findings)
	for _, count := range report.Omitted {
		total += count
	}

	verdict := "healthy"
	switch {
	case !report.Conclusive():
		// Absence of findings over a partial scan is not health.
		verdict = "inconclusive"
	case report.Damaged():
		verdict = "damaged"
	}
	_, _ = fmt.Fprintf(out, "evidence doctor: %s (%s, %d JSONL file(s) read)\n", verdict, report.Dir, report.FilesRead)
	if report.ScanTruncated {
		_, _ = fmt.Fprintf(out,
			"scan incomplete: skipped %d file(s) beyond the %d-file budget; absence of damage is NOT confirmed\n",
			report.FilesSkipped, maxEvidenceDoctorFiles)
	} else if report.ReadIncomplete {
		_, _ = fmt.Fprintln(out, "scan incomplete: evidence was unavailable, exceeded the diagnostic read budget, or requires signed group verification; absence of damage is NOT confirmed")
	} else if len(report.Findings) == 0 {
		_, _ = fmt.Fprintln(out, "structure: no damage found")
	} else {
		_, _ = fmt.Fprintf(out, "structure: %d finding(s)\n", total)
	}
	printDoctorUnfinished(out, report)
	printDoctorContinuity(out, report.Continuity)
	if len(report.Findings) == 0 {
		return
	}

	// Summary first. On a badly forked directory the per-finding detail runs to
	// hundreds of lines, and an operator needs the shape before the specifics.
	counts := make(map[string]int, len(report.Findings))
	kinds := make([]string, 0, len(report.Findings))
	for _, finding := range report.Findings {
		if _, seen := counts[finding.Kind]; !seen {
			kinds = append(kinds, finding.Kind)
		}
		counts[finding.Kind]++
	}
	sort.Strings(kinds)
	_, _ = fmt.Fprintf(out, "summary: %d finding(s) across %d kind(s)\n", total, len(kinds))
	for _, kind := range kinds {
		_, _ = fmt.Fprintf(out, "  %s: %d\n", kind, counts[kind]+report.Omitted[kind])
	}

	_, _ = fmt.Fprintln(out, "details:")
	for _, finding := range report.Findings {
		_, _ = fmt.Fprintf(out, "- %s: %s\n", finding.Kind, terminalSafe(finding.Message))
	}
	if total > len(report.Findings) {
		_, _ = fmt.Fprintf(out, "- output_truncated: showing %d of %d findings, with at least one of each kind\n", len(report.Findings), total)
	}
}

// maxDoctorUnfinishedShown keeps years of killed runs from burying the report.
const maxDoctorUnfinishedShown = 10

// printDoctorUnfinished names the runs that never signed a close, so "healthy"
// is not read as "every run is complete".
func printDoctorUnfinished(out io.Writer, report evidenceDoctorReport) {
	sessions := report.Unfinished()
	if len(sessions) == 0 {
		return
	}
	_, _ = fmt.Fprintf(out, "runs with no recorded end: %d\n", len(sessions))
	for i, session := range sessions {
		if i == maxDoctorUnfinishedShown {
			_, _ = fmt.Fprintf(out, "  and %d older\n", len(sessions)-i)
			break
		}
		_, _ = fmt.Fprintf(out, "  started %s: %s\n", report.Runs[session].opened.Local().Format("2006-01-02 15:04:05 -0700"), terminalSafe(session))
	}
	if !report.Conclusive() {
		_, _ = fmt.Fprintln(out, "  note: the scan was incomplete, so a run listed here may have ended normally.")
		return
	}
	if report.Damaged() {
		_, _ = fmt.Fprintln(out, "  note: reported damage may have hidden or broken a close, so a run listed here may have ended normally. Otherwise it is still going or stopped without closing its record.")
		return
	}
	_, _ = fmt.Fprintln(out, "  note: such a run is still going, or it stopped without closing its record. What it did last may be missing.")
}

// printDoctorContinuity prints restart continuity apart from structure. It
// always states the limit, because a clean structural result is the easiest
// thing to misread as proof that no run's evidence went missing.
func printDoctorContinuity(out io.Writer, results []doctorContinuity) {
	if len(results) == 0 {
		return
	}
	_, _ = fmt.Fprintln(out, "restart continuity:")
	for _, c := range results {
		if c.Err != "" {
			_, _ = fmt.Fprintf(out, "  %s: check incomplete: %s\n", terminalSafe(c.Dir), terminalSafe(c.Err))
			continue
		}
		_, _ = fmt.Fprintf(out, "  base %q in %s: %d chain(s), %d linked, %d unlinked, %d link finding(s)\n",
			c.Base, terminalSafe(c.Dir), c.Chains, c.Linked, len(c.Unlinked), len(c.Findings))
		for _, s := range c.Unlinked {
			_, _ = fmt.Fprintf(out, "    unlinked: %s\n", terminalSafe(s))
		}
		for _, s := range c.Discontinuities {
			_, _ = fmt.Fprintf(out, "    linked across attested discontinuity: %s (damage remains)\n", terminalSafe(s))
		}
		for _, f := range c.Findings {
			_, _ = fmt.Fprintf(out, "    - %s: %s: %s\n", f.Kind, terminalSafe(f.Session), terminalSafe(f.Detail))
		}
	}
	_, _ = fmt.Fprintln(out, "  note: an unlinked run claims no predecessor. That is normal for a first run or concurrent runs,")
	_, _ = fmt.Fprintln(out, "  and it is also what a deleted link file looks like: structural checks do not establish restart continuity.")
}
