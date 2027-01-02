// Copyright 2026 Pipelab
// SPDX-License-Identifier: Apache-2.0

package witness

import (
	"context"
	"crypto/ed25519"
	"errors"
	"os"

	"github.com/luckyPipewrench/pipelock/internal/evidencewitness"
	"github.com/luckyPipewrench/pipelock/internal/pqsig"
	"github.com/luckyPipewrench/pipelock/internal/receipt/v3"
)

// VerifyV3Files checks the file-set witness profiles supported by the browser.
// Witness pins are public hex strings supplied by the caller, never by evidence.
func VerifyV3Files(ctx context.Context, paths []string, receipt ed25519.PublicKey, pins []*pqsig.PublicKey, data []byte) Report {
	report := Report{Receipt: "not_verified", Witness: "not_checked"}
	if len(paths) == 0 || len(receipt) != ed25519.PublicKeySize || len(pins) == 0 {
		return report.fail(inputError, report.Witness, errors.New("expected receipt files, both sets of pins, and a witness packet"))
	}
	for _, pin := range pins {
		if pin == nil {
			return report.fail(inputError, report.Witness, errors.New("missing witness pin"))
		}
	}
	if len(data) > maxDocument {
		return report.fail(invalid, "failed", errSize)
	}
	if headPacket(data) {
		head, err := evidencewitness.InspectV3(data)
		if errors.Is(err, evidencewitness.ErrUnsupported) {
			return report.fail(unsupported, "unsupported", err)
		}
		if err != nil {
			return report.fail(invalid, "failed", err)
		}
		if code, status, err := checkV3FilePaths(paths); err != nil {
			return report.fail(code, status, err)
		}
		result := verifyV3Position(ctx, paths, head, v3.Options{Keys: []ed25519.PublicKey{receipt}})
		if result.ExitCode != 0 {
			return result
		}
		if _, err := evidencewitness.Verify(data, pins); err != nil {
			result.Coverage = nil
			return result.fail(invalid, "failed", err)
		}
		return result
	}
	signature, code, err := decodeSignature(data)
	if err != nil {
		status := "failed"
		if code == unsupported {
			status = "unsupported"
		}
		return report.fail(code, status, err)
	}
	if code, status, err := checkV3FilePaths(paths); err != nil {
		return report.fail(code, status, err)
	}
	msg, result := prepare(ctx, paths, receipt)
	if result.ExitCode != 0 {
		if result.ExitCode == unsupported {
			result.Witness = "unsupported"
		}
		return result
	}
	return verifyClosedSignature(result, msg, pins, signature)
}

func checkV3FilePaths(paths []string) (int, string, error) {
	for _, path := range paths {
		info, err := os.Stat(path)
		if err != nil {
			return inputError, "not_checked", err
		}
		if info.IsDir() {
			return unsupported, "unsupported", errors.New("whole-directory witness verification is unsupported")
		}
	}
	return 0, "", nil
}
