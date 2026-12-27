// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package signing

import (
	"errors"
	"fmt"
	"io"

	"github.com/luckyPipewrench/pipelock/internal/recorder"
)

// VerifyRecorderEnd applies the whole-recorder verifier to an already-read
// snapshot. A missing authenticated endpoint returns false without an error;
// malformed seals, signatures, or recorder chains return an error. Callers
// must distinguish that valid prefix from a proven end.
func VerifyRecorderEnd(entries []recorder.Entry, trustedKeys []string) (bool, error) {
	return VerifyRecorderEndStream(trustedKeys, func(consume func(recorder.Entry) error) error {
		for _, entry := range entries {
			if err := consume(entry); err != nil {
				return err
			}
		}
		return nil
	})
}

// VerifyRecorderEndStream verifies the same evidence as VerifyRecorderEnd
// while the caller walks a stopped recording. A read error invalidates the
// entire result, even if the last entry seen was a valid seal.
func VerifyRecorderEndStream(trustedKeys []string, walk func(func(recorder.Entry) error) error) (bool, error) {
	if walk == nil {
		return false, errors.New("missing recorder history")
	}
	var reports []chainCLIReport
	scan := newWholeRecorderScan(trustedKeys, verifyReceiptOptions{
		CheckEnd:      true,
		AllowUnpinned: len(trustedKeys) == 0,
		// Missing anchors are reported as an unproven end, while every
		// present signature and seal still goes through the normal checks.
		AllowUnanchoredSeal: true,
		Reports:             &reports,
	})
	defer scan.close()
	if err := walk(func(entry recorder.Entry) error {
		scan.add(entry)
		return nil
	}); err != nil {
		return false, err
	}
	if err := scan.whole.Err(); err != nil {
		return false, fmt.Errorf("whole-recorder integrity: %w", err)
	}
	if err := scan.report(io.Discard, "audit packet"); err != nil {
		if isPrefixError(err) {
			return false, nil
		}
		return false, err
	}
	return len(reports) == 1 && reports[0].EndProof.Proven, nil
}
