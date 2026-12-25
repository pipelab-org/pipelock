// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package evidence

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/luckyPipewrench/pipelock/internal/contract/egresswriter"
	"github.com/luckyPipewrench/pipelock/internal/egressevidence"
	"github.com/luckyPipewrench/pipelock/internal/egressreport"
	"github.com/luckyPipewrench/pipelock/internal/evidence/receiptinput"
	"github.com/luckyPipewrench/pipelock/internal/recorder"
	"github.com/luckyPipewrench/pipelock/internal/signingflag"
)

// aelDirName holds one agent evidence log directory per recorder session.
const aelDirName = "ael"

type egressOptions struct {
	receiptDir     string
	trustedSigners []string
	details        bool
	json           bool
}

func egressCmd() *cobra.Command {
	opts := egressOptions{}
	cmd := &cobra.Command{
		Use:   "egress",
		Short: "Show what happened to secrets found in outgoing traffic, by destination",
		Long: `Read the signed secret-egress records in a flight-recorder directory and show,
for each destination, how many findings were blocked, redacted or sent.

The command works offline and changes nothing. Counts are findings, not secrets
or requests: one request can be checked in several places, and one check can
record more than one finding.

Read the status line first. "No findings recorded" is only reported when every
recorded run closed normally with all of its checks on. Otherwise the status is
UNVERIFIED and the report says why. An UNVERIFIED report with no findings
doesn't mean nothing was sent. The report covers recorded runs only: not the
time between them, agent hooks, responses, encrypted traffic Pipelock can't
inspect, or traffic that doesn't go through Pipelock.

The output names destination hosts, so treat it as private. It doesn't include
what a finding matched, but a hostname can contain a secret Pipelock didn't
recognize. Values forwarded under an exemption count as sent unchanged, or
rewritten if redaction changed them. --details adds run IDs, rule and permission
names, and exemption references such as exemption.suppress.<pattern> and
exemption.disabled.<pattern>, exemption.exempt_domains.<pattern>, and
exemption.sigv4_route. Don't put secrets in those names.

The command fails if there is no evidence, if any of it fails verification, or
if any of it is signed by a key you didn't trust. It doesn't fail for other
UNVERIFIED reasons, such as a run that is still recording. After a signing key
change, repeat --trusted-signer for each key. A directory in the v3 receipt
format is refused.`,
		Example: `  pipelock evidence egress --receipt-dir ./recorder \
    --trusted-signer file=./keys/flight-recorder-signing.key.pub`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			// A failed verdict is a result, not a usage mistake. Usage text
			// after the report would also break --json output.
			cmd.SilenceUsage = true
			return runEgress(cmd.OutOrStdout(), cmd.ErrOrStderr(), opts)
		},
	}
	cmd.Flags().StringVar(&opts.receiptDir, "receipt-dir", "", "flight-recorder evidence directory")
	cmd.Flags().StringArrayVar(&opts.trustedSigners, "trusted-signer", nil,
		"trusted receipt signing key as comma-separated kv pairs: "+
			"'(inline=HEX_OR_VERSIONED_PUBLIC_KEY|file=/path)[,source=LABEL]'; repeatable")
	cmd.Flags().BoolVar(&opts.details, "details", false, "also list findings by rule and every run")
	cmd.Flags().BoolVar(&opts.json, "json", false, "write JSON")
	_ = cmd.MarkFlagRequired("receipt-dir")
	_ = cmd.MarkFlagRequired("trusted-signer")
	return cmd
}

func runEgress(w, warnings io.Writer, opts egressOptions) error {
	dir, err := validateReceiptDir(opts.receiptDir)
	if err != nil {
		return err
	}
	trusted, err := signingflag.ParseTrustedSigners(opts.trustedSigners)
	if err != nil {
		return err
	}
	keys := make([]ed25519.PublicKey, 0, len(trusted))
	for keyHex := range trusted {
		key, decodeErr := hex.DecodeString(keyHex)
		if decodeErr != nil || len(key) != ed25519.PublicKeySize {
			return errors.New("--trusted-signer: invalid public key")
		}
		keys = append(keys, key)
	}
	report, err := egressreport.Build(egressreport.Options{Dir: dir, Keys: keys, Details: opts.details})
	unchecked, err := refuseEgressV3(dir, err)
	if err != nil {
		return fmt.Errorf("egress report: %w", err)
	}
	for _, path := range unchecked {
		_, _ = fmt.Fprintf(warnings, "WARNING: couldn't check %q for v3 evidence\n", path)
	}
	report.NoteUnchecked(len(unchecked))
	if opts.json {
		encoder := json.NewEncoder(w)
		encoder.SetIndent("", "  ")
		err = encoder.Encode(report)
	} else {
		_, err = io.WriteString(w, renderEgress(report))
	}
	if err != nil {
		return err
	}
	return egressVerdict(report)
}

const (
	egressCommand = "evidence egress"
	egressReader  = "the egress report"
)

// refuseEgressV3 refuses v3 evidence anywhere under dir, and returns the
// subdirectories it couldn't check. Build has already refused v3 in the
// directories it lists, however large they are. ael gains one directory per
// session, so it is listed in full here too. Everything below those is walked
// one subdirectory at a time, because each walk is capped and a busy recorder
// must stay readable.
func refuseEgressV3(dir string, buildErr error) (unchecked []string, err error) {
	if errors.Is(buildErr, recorder.ErrLegacyEvidenceFormat) {
		return nil, receiptinput.UnsupportedDirectory(egressCommand, egressReader)
	}
	if buildErr != nil {
		return nil, buildErr
	}
	reports, ael := filepath.Join(dir, egresswriter.ReportDirName), filepath.Join(dir, aelDirName)
	listed := []string{dir, reports, filepath.Join(reports, egresswriter.RecorderDirName), ael}
	for _, parent := range listed {
		if info, err := os.Lstat(parent); parent == ael && err == nil && !info.IsDir() {
			// Seen as an entry of dir above.
			continue
		}
		entries, err := os.ReadDir(parent)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil && parent == ael {
			unchecked = append(unchecked, parent)
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("check for v3 evidence: %w", err)
		}
		if parent == ael {
			finished, err := refuseListedV3(parent, entries)
			if err != nil {
				return nil, err
			}
			if !finished {
				unchecked = append(unchecked, parent)
			}
		}
		for _, entry := range entries {
			path := filepath.Join(parent, entry.Name())
			if entry.Type()&os.ModeSymlink != 0 {
				unchecked = append(unchecked, path)
				continue
			}
			if !entry.IsDir() || slices.Contains(listed, path) {
				continue
			}
			linked, walkErr := receiptinput.RefuseTreeLinks(path, egressCommand, egressReader)
			if errors.Is(walkErr, receiptinput.ErrUnsupported) {
				return nil, walkErr
			}
			if linked || walkUnfinished(path, walkErr) {
				unchecked = append(unchecked, path)
			}
		}
	}
	return unchecked, nil
}

// refuseListedV3 refuses v3 files among entries of dir. finished is false if
// any couldn't be read. Only the first error comes back, so even a file that
// vanished can stand for another that couldn't be read. ael normally holds no
// such files.
func refuseListedV3(dir string, entries []os.DirEntry) (finished bool, err error) {
	claimed, err := receiptinput.ClaimsDirectory(dir, entries)
	if claimed {
		return false, receiptinput.UnsupportedDirectory(egressCommand, egressReader)
	}
	return err == nil, nil
}

// walkUnfinished reports whether a walk of path that returned err may have left
// something unseen. A live recorder can remove path after it was listed, which
// leaves nothing to see. If only something below path is gone, the walk stopped
// there and never reached the rest.
func walkUnfinished(path string, err error) bool {
	if err == nil {
		return false
	}
	_, statErr := os.Lstat(path)
	return !errors.Is(err, os.ErrNotExist) || !errors.Is(statErr, os.ErrNotExist)
}

// egressVerdict fails when evidence is absent or doesn't verify against the
// trusted keys. Other unverified runs are ordinary, so they don't fail.
func egressVerdict(report *egressreport.Report) error {
	switch {
	case report.Status == egressreport.StatusInvalid:
		return errors.New("some egress evidence failed verification; don't rely on this report")
	case report.Status == egressreport.StatusNoEvidence:
		return errors.New("no signed egress evidence found")
	case report.Runs.Reasons[egressreport.ReasonUntrustedSigner] > 0:
		return errors.New("some egress evidence is signed by a key that isn't trusted; add its public key with --trusted-signer")
	}
	return nil
}

var egressStatusText = map[string]string{
	egressreport.StatusCheckedNoFindings: "NO FINDINGS RECORDED. Every recorded run closed normally with all of its checks on.",
	egressreport.StatusFindings:          "FINDINGS RECORDED. Every recorded run closed normally with all of its checks on.",
	egressreport.StatusUnverified:        "UNVERIFIED. Some activity may be missing from this report.",
	egressreport.StatusInvalid:           "INVALID. Some evidence failed verification and is left out. Don't rely on this report.",
	egressreport.StatusNoEvidence:        "NO EVIDENCE. This directory has no signed egress runs, so nothing can be said about what was sent.",
}

var egressReasonText = map[string]string{
	egresswriter.ReasonRunOpen:             "still recording",
	egresswriter.ReasonRecordsUnreadable:   "Pipelock couldn't read its own records back",
	egresswriter.ReasonDecisionsIncomplete: "a finding has no confirmed outcome",
	egresswriter.ReasonInterrupted:         "recording was interrupted",
	egresswriter.ReasonCoverageUnavailable: "coverage couldn't be measured",
	egresswriter.ReasonPublishFailed:       "the closing report couldn't be written normally",

	string(egressevidence.CoverageReasonMissingInterval):    "part of the run wasn't observed",
	string(egressevidence.CoverageReasonCollectionDisabled): "one or more checks are turned off in the configuration",
	string(egressevidence.CoverageReasonWriterUnavailable):  "the recorder was unhealthy for part of the run",
	string(egressevidence.CoverageReasonReloadGap):          "a configuration reload cut off part of the run",
	string(egressevidence.CoverageReasonRestartGap):         "a restart cut off part of the run",
	string(egressevidence.CoverageReasonNotInstrumented):    "one or more checks don't record evidence",
	string(egressevidence.CoverageReasonReaderUnavailable):  "evidence couldn't be read back during the run",

	egressreport.ReasonNoClosingReport:    "ended without a closing report",
	egressreport.ReasonNoReason:           "closed unverified; this Pipelock version didn't record why",
	egressreport.ReasonUnknownReason:      "closed unverified for a reason this Pipelock version doesn't know",
	egressreport.ReasonUntrustedSigner:    "signed by a key you didn't trust with --trusted-signer",
	egressreport.ReasonUnknownChecks:      "written with a check list this Pipelock version doesn't know",
	egressreport.ReasonRecordsChanged:     "records kept changing while being read",
	egressreport.ReasonRecordsTooLarge:    "too many records to read",
	egressreport.ReasonEvidenceUnreadable: "evidence couldn't be read or ends in a partial record",
	egressreport.ReasonRecordsMissing:     "records are gone (expired or deleted)",
	egressreport.ReasonVerifyFailed:       "signatures, order or contents didn't verify",
	egressreport.ReasonRecordsMismatch:    "records don't match the closing report",
	egressreport.ReasonRecordsReused:      "the same records appear under two runs",
	egressreport.ReasonUncheckedDirectory: "a subdirectory couldn't be checked for v3 evidence",
	egressreport.ReasonBadClosingReport:   "the closing report is malformed or duplicated",
}

func egressReason(code string) string {
	if text, ok := egressReasonText[code]; ok {
		return text
	}
	// Codes can come from a local file, so don't print them raw.
	return fmt.Sprintf("other reason %q", code)
}

func egressDestination(name string, withheld bool) string {
	switch {
	case withheld:
		return "(withheld: looked sensitive)"
	case name == "local_process":
		return "(local MCP server)"
	}
	return name
}

func renderEgress(r *egressreport.Report) string {
	var out strings.Builder
	line := func(format string, args ...any) { _, _ = fmt.Fprintf(&out, format+"\n", args...) }
	line("Secrets found in outgoing traffic, by destination")
	line("")
	line("Status: %s", egressStatusText[r.Status])
	switch r.Status {
	case egressreport.StatusCheckedNoFindings:
		line("        This comes from Pipelock's closing reports, which aren't signed.")
	case egressreport.StatusFindings:
		line("        Findings are signed. Whether every check was on comes from Pipelock's closing reports, which aren't.")
	}
	line("Runs:   %d total, %d with findings, %d with none, %d unverified, %d invalid",
		r.Runs.Total, r.Runs.WithFindings, r.Runs.CheckedNoFindings, r.Runs.Unverified, r.Runs.Invalid)
	reasons := slices.SortedFunc(maps.Keys(r.Runs.Reasons), func(a, b string) int {
		if n := r.Runs.Reasons[b] - r.Runs.Reasons[a]; n != 0 {
			return n
		}
		return strings.Compare(a, b)
	})
	for _, reason := range reasons {
		line("        %d: %s", r.Runs.Reasons[reason], egressReason(reason))
	}
	line("")
	if len(r.Destinations) == 0 {
		switch r.Status {
		case egressreport.StatusCheckedNoFindings:
			line("No findings in these runs.")
		case egressreport.StatusNoEvidence:
		default:
			line("No verified findings to show. That doesn't mean nothing was sent.")
		}
	} else {
		table := tabwriter.NewWriter(&out, 0, 4, 2, ' ', 0)
		_, _ = fmt.Fprintln(table, "DESTINATION\tFINDINGS\tBLOCKED\tNOT SENT\tREDACTED\tREWRITTEN\tUNCHANGED\tUNKNOWN")
		for _, d := range r.Destinations {
			_, _ = fmt.Fprintf(table, "%s\t%s\n", egressDestination(d.Name, d.Withheld), egressCounts(d.Counts))
		}
		_ = table.Flush()
		line("")
		line("Redacted: the finding was replaced before sending. Unchanged: original bytes were sent.")
		line("Rewritten: the request was changed before sending, but the record doesn't say this finding was replaced.")
		if r.Totals.Contradictions > 0 {
			line("WARNING: %d finding(s) left in a different form than policy planned.", r.Totals.Contradictions)
		}
	}
	for _, e := range r.Excluded {
		line("")
		line("Not covered: agent hook checks (%d kinds). Hooks decide outside the proxy and write no signed records.", e.Checks)
	}
	if len(r.Details) > 0 {
		line("")
		table := tabwriter.NewWriter(&out, 0, 4, 2, ' ', 0)
		_, _ = fmt.Fprintln(table, "DESTINATION\tVIA\tFOUND IN\tRULE\tHANDLING\tFINDINGS\tBLOCKED\tNOT SENT\tREDACTED\tREWRITTEN\tUNCHANGED\tUNKNOWN")
		for _, d := range r.Details {
			handling := d.Handling
			if d.Authority != "" {
				handling += " (" + d.Authority + ")"
			}
			_, _ = fmt.Fprintf(table, "%s\t%s\t%s\t%s\t%s\t%s\n", egressDestination(d.Name, d.Withheld),
				d.Transport, d.Location, d.Rule, handling, egressCounts(d.Counts))
		}
		_ = table.Flush()
	}
	if len(r.RunList) > 0 {
		line("")
		table := tabwriter.NewWriter(&out, 0, 4, 2, ' ', 0)
		_, _ = fmt.Fprintln(table, "RUN\tSTATUS\tFINDINGS\tWHY")
		for _, run := range r.RunList {
			why := make([]string, 0, len(run.Reasons))
			for _, reason := range run.Reasons {
				why = append(why, egressReason(reason))
			}
			_, _ = fmt.Fprintf(table, "%s\t%s\t%d\t%s\n", printable(run.Session), run.Status, run.Findings, strings.Join(why, "; "))
		}
		_ = table.Flush()
	}
	return out.String()
}

func egressCounts(c egressreport.Counts) string {
	return fmt.Sprintf("%d\t%d\t%d\t%d\t%d\t%d\t%d", c.Findings, c.Blocked, c.NotSent, c.Redacted, c.Rewritten, c.Unchanged, c.Unknown)
}

// printable quotes a name that holds control characters. Session names are
// validated, but a rejected closing report is listed by its filename.
func printable(name string) string {
	quoted := fmt.Sprintf("%q", name)
	if quoted == `"`+name+`"` {
		return name
	}
	return quoted
}
