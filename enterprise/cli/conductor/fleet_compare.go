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
	"io"
	"io/fs"
	"strings"

	"github.com/spf13/cobra"

	conductorcore "github.com/luckyPipewrench/pipelock/enterprise/conductor"
	"github.com/luckyPipewrench/pipelock/internal/cliutil"
	"github.com/luckyPipewrench/pipelock/internal/fleetreceipt"
	"github.com/luckyPipewrench/pipelock/internal/license"
	"github.com/luckyPipewrench/pipelock/internal/recorder"
	"github.com/luckyPipewrench/pipelock/internal/signedexport"
	"github.com/luckyPipewrench/pipelock/internal/signing"
)

type fleetCompareOptions struct {
	historyApproval, historyKeyring                     string
	report, reportKey, recorderDir, recorderKey         string
	reportMLDSAPin                                      string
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

Point --recorder-dir at one stopped copy, including empty files left by
rotation. Use the exact session ID, without a path. If a record lacks its
final newline, the command gives no counts. Keep the original unchanged.
The command reads the selected run across files, with up to %d MiB per
record. The signed report can contain up to %d MiB and each public key file
up to %d MiB. Supply all three as regular files. Use paths without symlinks
for those files and the recorder directory. If the comparison exceeds %s,
it returns no verdict.

Optionally supply --history-approval and --history-keyring together to
verify encrypted copies against an independent operator record of signer
validity and custody. History never changes report counts or exit status
for valid inputs. See the receipt verification guide for the file layout.

The command reads local files. It never opens a queue or the Conductor database.
It returns nonzero on differences, an unproven local end or invalid inputs.`,
			recorder.MaxEntryLineBytes>>20, cliutil.MaxVerifierInputBytes>>20,
			maxReceiptInventoryBytes>>20, clientHTTPTimeout),
		Args: cobra.NoArgs, SilenceUsage: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			// An empty pin, as from an unset shell variable, must not turn the check off.
			if cmd.Flags().Changed(signedexport.PinFlag) && strings.TrimSpace(opts.reportMLDSAPin) == "" {
				return fmt.Errorf("--%s requires a public key", signedexport.PinFlag)
			}
			if _, err := license.VerifyFleetWithOptions(license.FleetVerifyInputs{CRLFile: effectiveLicenseCRLFile(opts.licenseCRLFile)}); err != nil {
				return err
			}
			return runFleetCompare(cmd, opts)
		},
	}
	f := cmd.Flags()
	f.StringVar(&opts.historyApproval, "history-approval", "", "trusted operator approval for detached encrypted history files")
	f.StringVar(&opts.historyKeyring, "history-keyring", "", "separate offline queue keyring for the approved files")
	f.StringVar(&opts.report, "report", "", "signed Fleet Receipt Report file (required)")
	f.StringVar(&opts.reportKey, "report-key", "", "trusted report signer public key file (required)")
	f.StringVar(&opts.reportMLDSAPin, signedexport.PinFlag, "", signedexport.PinHelp+" beside --report")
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
	if (opts.historyApproval == "") != (opts.historyKeyring == "") {
		return errors.New("supply --history-approval and --history-keyring together")
	}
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
	key, err := comparisonPublicKey("--recorder-key", opts.recorderKey)
	if err != nil {
		return err
	}
	result, err := compareRun(ctx, predicate, opts, key)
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

// Reports and pins are standalone artifacts. Keep their own byte limits
// and check the path and file identity before accepting the result.
func comparisonFileBytes(path string, limit int64) ([]byte, error) {
	resolved, err := recorder.ResolveEvidenceRoot(path)
	if err != nil {
		return nil, err
	}
	var data []byte
	err = recorder.WalkEvidenceFileReader(resolved, func(r io.ReadSeeker) error {
		var readErr error
		data, readErr = io.ReadAll(io.LimitReader(r, limit+1))
		if int64(len(data)) > limit {
			return recorder.ErrEvidenceReadLimitExceeded
		}
		return readErr
	})
	if err != nil {
		return nil, err
	}
	return data, nil
}

func comparisonPublicKey(flag, path string) (ed25519.PublicKey, error) {
	raw, err := comparisonFileBytes(path, maxReceiptInventoryBytes)
	if err != nil {
		// Keep useful error classes without printing an untrusted path.
		for _, reason := range []error{recorder.ErrEvidenceRefused, recorder.ErrEvidenceChanged, recorder.ErrEvidenceReadLimitExceeded, fs.ErrNotExist, fs.ErrPermission} {
			if errors.Is(err, reason) {
				return nil, fmt.Errorf("%s: %w (use a regular public key file without symlinks)", flag, reason)
			}
		}
		return nil, fmt.Errorf("%s: cannot read public key (use a regular file without symlinks)", flag)
	}
	key, err := signing.ParsePublicKey(string(raw))
	if err != nil {
		return nil, fmt.Errorf("%s: invalid public key", flag)
	}
	return key, nil
}

func readComparisonReport(opts fleetCompareOptions) (fleetreceipt.Predicate, error) {
	key, err := comparisonPublicKey("--report-key", opts.reportKey)
	if err != nil {
		return fleetreceipt.Predicate{}, err
	}
	data, err := comparisonFileBytes(opts.report, cliutil.MaxVerifierInputBytes)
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
	if _, err := signedexport.FleetReport.Verify(opts.report, data, opts.reportMLDSAPin); err != nil {
		return fleetreceipt.Predicate{}, fmt.Errorf("--%s: %w", signedexport.PinFlag, err)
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
