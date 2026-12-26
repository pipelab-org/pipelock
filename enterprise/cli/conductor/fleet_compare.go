//go:build enterprise

// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Elastic-2.0
// Licensed under the Elastic License 2.0. See enterprise/LICENSE.

package conductor

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	conductorcore "github.com/luckyPipewrench/pipelock/enterprise/conductor"
	"github.com/luckyPipewrench/pipelock/internal/fleetreceipt"
	"github.com/luckyPipewrench/pipelock/internal/license"
	"github.com/luckyPipewrench/pipelock/internal/recorder"
	"github.com/luckyPipewrench/pipelock/internal/signing"
)

type fleetCompareOptions struct {
	report, reportKey, recorderDir, recorderKey         string
	orgID, fleetID, instanceID, session, licenseCRLFile string
}

var errComparisonPartial = errors.New("fleet evidence comparison found differences or unconfirmed evidence")

func fleetCompareCmd() *cobra.Command {
	var opts fleetCompareOptions
	cmd := &cobra.Command{
		Use: "compare", Short: "Compare one offline recorder run with a signed Fleet Receipt Report",
		Long: fmt.Sprintf(`Compare one stopped recorder copy with the batches listed in a signed
v2 Fleet Receipt Report. Pin both verification keys independently. The output
counts records without printing receipt contents. An exact match establishes
inclusion in this report only. It cannot establish coverage of an incident,
delivery to a caller, or continuity between runs.

For a grouped session, keep the entire group directory together. The group
must verify as complete. Its opening and first checkpoint can be local only
even if all fetch receipts match. The comparison reports that difference.

The report and the selected run are each limited to %d MiB. This covers
all files in the run together, or the entire directory for a group.
The reader allows %d directory entries across the copy, %d records in
the run and %d MiB per record. If a limit prevents comparison, keep the
complete copy. Removing files can hide gaps.

The command reads local files. It never opens a queue or the Conductor database.
It returns nonzero on differences, an unproven local end or invalid inputs.`,
			recorder.MaxEvidenceReadFileBytes>>20, recorder.MaxEvidenceReadDirectoryEntries,
			recorder.MaxEvidenceReadEntries, recorder.MaxEntryLineBytes>>20),
		Args: cobra.NoArgs, SilenceUsage: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if _, err := license.VerifyFleetWithOptions(license.FleetVerifyInputs{CRLFile: effectiveLicenseCRLFile(opts.licenseCRLFile)}); err != nil {
				return err
			}
			return runFleetCompare(cmd, opts)
		},
	}
	f := cmd.Flags()
	f.StringVar(&opts.report, "report", "", "signed Fleet Receipt Report file (required)")
	f.StringVar(&opts.reportKey, "report-key", "", "trusted report signer public key file (required)")
	f.StringVar(&opts.recorderDir, "recorder-dir", "", "offline recorder root including retained epochs (required)")
	f.StringVar(&opts.recorderKey, "recorder-key", "", "trusted recorder public key file (required)")
	f.StringVar(&opts.orgID, "org-id", "", "expected organization (required)")
	f.StringVar(&opts.fleetID, "fleet-id", "", "expected fleet (required)")
	f.StringVar(&opts.instanceID, "instance-id", "", "expected follower (required)")
	f.StringVar(&opts.session, "session", "", "exact recorder session ID for one run (required)")
	f.StringVar(&opts.licenseCRLFile, "license-crl-file", "", "signed license revocation list file; falls back to PIPELOCK_LICENSE_CRL_FILE")
	return cmd
}

func runFleetCompare(cmd *cobra.Command, opts fleetCompareOptions) error {
	for _, in := range []struct{ name, value string }{
		{"report", opts.report},
		{"report-key", opts.reportKey},
		{"recorder-dir", opts.recorderDir},
		{"recorder-key", opts.recorderKey},
		{"session", opts.session},
		{"org-id", opts.orgID},
		{"fleet-id", opts.fleetID},
		{"instance-id", opts.instanceID},
	} {
		if strings.TrimSpace(in.value) == "" {
			return fmt.Errorf("--%s is required", in.name)
		}
	}
	if conductorcore.ValidateIdentifier("org", opts.orgID) != nil || conductorcore.ValidateIdentifier("fleet", opts.fleetID) != nil || conductorcore.ValidateIdentifier("instance", opts.instanceID) != nil {
		return errors.New("invalid fleet comparison identity")
	}
	// Use the same time budget as a single fleet read. Cancellation or a
	// failed check invalidates the whole comparison before anything prints.
	ctx, cancel := context.WithTimeout(cmd.Context(), clientHTTPTimeout)
	defer cancel()
	predicate, err := readComparisonReport(opts)
	if err != nil {
		return err
	}
	key, err := comparisonPublicKey(opts.recorderKey)
	if err != nil {
		return errors.New("cannot read trusted recorder public key")
	}
	run, err := readComparisonRun(ctx, opts.recorderDir, opts.session, key)
	if err != nil {
		return err
	}
	result, err := compareRun(run, predicate, opts)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := json.NewEncoder(cmd.OutOrStdout()).Encode(result); err != nil {
		return fmt.Errorf("write comparison: %w", err)
	}
	if result.Status != comparisonMatched {
		return errComparisonPartial
	}
	return nil
}

func comparisonPublicKey(path string) (ed25519.PublicKey, error) {
	raw, err := recorder.ReadEvidenceFileBounded(path, maxReceiptInventoryBytes)
	if err != nil {
		return nil, err
	}
	return signing.ParsePublicKey(string(raw))
}

func readComparisonReport(opts fleetCompareOptions) (fleetreceipt.Predicate, error) {
	key, err := comparisonPublicKey(opts.reportKey)
	if err != nil {
		return fleetreceipt.Predicate{}, errors.New("cannot read trusted report public key")
	}
	data, err := recorder.ReadEvidenceFileBounded(opts.report, recorder.MaxEvidenceReadFileBytes)
	if err != nil {
		return fleetreceipt.Predicate{}, comparisonReadError("report", err)
	}
	env, err := fleetreceipt.UnmarshalEnvelope(data)
	if err != nil || len(env.Signatures) != 1 {
		return fleetreceipt.Predicate{}, errors.New("expected a signed Fleet Receipt Report")
	}
	// A human-readable key ID selects the supplied pin. Never derive trust
	// from a key embedded in the report, even for an unrecognized ID.
	verified, err := fleetreceipt.VerifyEnvelope(env, map[string]ed25519.PublicKey{env.Signatures[0].KeyID: key})
	if err != nil || !verified.Trusted {
		return fleetreceipt.Predicate{}, errors.New("fleet report verification failed")
	}
	p := verified.Statement.Predicate
	if p.SchemaVersion != fleetreceipt.SchemaVersionV2 {
		return fleetreceipt.Predicate{}, errors.New("comparison needs a v2 fleet report with recorder run identities")
	}
	if p.OrgID != opts.orgID || p.FleetID != opts.fleetID {
		return fleetreceipt.Predicate{}, errors.New("report does not match the requested organization and fleet")
	}
	return p, nil
}
