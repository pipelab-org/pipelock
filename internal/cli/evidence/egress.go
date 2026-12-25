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
or requests: one request can be checked in several places.

Read the status line first. "No findings recorded" is only reported when every
recorded run closed normally with all of its checks on. Otherwise the status is
UNVERIFIED and the report says why. An UNVERIFIED report with no findings
doesn't mean nothing was sent. The report covers recorded runs only: not the
time between them, agent hooks, responses, encrypted traffic Pipelock can't
inspect, or traffic that doesn't go through Pipelock.

The output names destination hosts, so treat it as private. It never contains
the secrets themselves. --details adds rule names and run IDs.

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
	if refusal := refuseEgressV3(warnings, dir, err); refusal != nil {
		return refusal
	}
	if err != nil {
		return fmt.Errorf("egress report: %w", err)
	}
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

// refuseEgressV3 refuses v3 evidence anywhere under dir. Build has already
// screened every name in dir and its closing-report directory, however many
// there are, so only the directories below them need a walk. The walk is
// capped, so it starts below the directories that gain an entry per session.
// That keeps a busy legacy recorder readable. A subdirectory it can't finish
// is named, not skipped silently.
func refuseEgressV3(warnings io.Writer, dir string, buildErr error) error {
	refuse := func(path string) error {
		return receiptinput.RefuseTree(path, "evidence egress", "the egress report")
	}
	if buildErr != nil {
		if errors.Is(buildErr, recorder.ErrLegacyEvidenceFormat) {
			if refusal := refuse(dir); errors.Is(refusal, receiptinput.ErrUnsupported) {
				return refusal
			}
			// The reader already found v3. A capped walk must not turn that
			// into the reader's raw error or into a successful report.
			return receiptinput.UnsupportedDirectory("evidence egress", "the egress report")
		}
		return nil
	}
	reports, ael := filepath.Join(dir, egresswriter.ReportDirName), filepath.Join(dir, aelDirName)
	// Files placed directly in ael. Its session directories are walked below.
	// The tree walk gives up past its entry cap without looking at names, so
	// the full listing is checked on its own.
	if err := refuse(ael); errors.Is(err, receiptinput.ErrUnsupported) {
		return err
	}
	for _, parent := range []string{dir, reports, ael} {
		entries, err := os.ReadDir(parent)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return fmt.Errorf("check for v3 evidence: %w", err)
		}
		if parent == ael {
			claimed, claimErr := receiptinput.ClaimsDirectory(parent, entries)
			switch {
			case claimed:
				return receiptinput.UnsupportedDirectory("evidence egress", "the egress report")
			case claimErr != nil && !errors.Is(claimErr, os.ErrNotExist):
				_, _ = fmt.Fprintf(warnings, "WARNING: couldn't check %q for v3 evidence, which this report leaves out: %v\n", parent, claimErr)
			}
		}
		for _, entry := range entries {
			path := filepath.Join(parent, entry.Name())
			if !entry.IsDir() || path == reports || path == ael {
				continue
			}
			switch err := refuse(path); {
			case errors.Is(err, receiptinput.ErrUnsupported):
				return err
			case errors.Is(err, os.ErrNotExist):
				// Removed while this command was reading. Nothing remains there.
			case err != nil:
				_, _ = fmt.Fprintf(warnings, "WARNING: couldn't check %q for v3 evidence, which this report leaves out: %v\n", path, err)
			}
		}
	}
	return nil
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
	egressreport.ReasonUntrustedSigner:    "signed by a key you didn't trust with --trusted-signer",
	egressreport.ReasonUnknownChecks:      "written with a check list this Pipelock version doesn't know",
	egressreport.ReasonRecordsChanged:     "records kept changing while being read",
	egressreport.ReasonRecordsTooLarge:    "too many records to read",
	egressreport.ReasonEvidenceUnreadable: "evidence couldn't be read or ends in a partial record",
	egressreport.ReasonRecordsMissing:     "records are gone (expired or deleted)",
	egressreport.ReasonVerifyFailed:       "signatures, order or contents didn't verify",
	egressreport.ReasonRecordsMismatch:    "records don't match the closing report",
	egressreport.ReasonRecordsReused:      "the same records appear under two runs",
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
