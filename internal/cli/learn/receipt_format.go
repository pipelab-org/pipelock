// Copyright 2026 Pipelab
// SPDX-License-Identifier: Apache-2.0

package learn

import (
	"errors"
	"os"
	"path/filepath"

	"github.com/luckyPipewrench/pipelock/internal/evidence/receiptinput"
	"github.com/luckyPipewrench/pipelock/internal/evidencename"
	"github.com/luckyPipewrench/pipelock/internal/recorder"
)

func withPreparedLegacyReceiptOutput(command, output, fallback string, prepare, write func() error) error {
	if output == "" {
		output = fallback
	}
	if !filepath.IsAbs(output) {
		if prepare != nil {
			if err := prepare(); err != nil {
				return err
			}
		}
		return write()
	}
	const reader = "learn lifecycle receipts"
	if evidencename.ClaimsReceiptName(filepath.Base(filepath.Clean(output))) {
		return receiptinput.UnsupportedDirectory(command, reader)
	}
	// Promote and rollback require a provisioned parent.
	if command == "learn promote" || command == "learn rollback" {
		if _, err := existingLifecycleReceiptPath(output); err != nil {
			return err
		}
	}
	return withPreparedLegacyReceiptDirectory(command, filepath.Dir(output), prepare, func() error {
		if err := receiptinput.Refuse(output, command, reader); errors.Is(err, receiptinput.ErrUnsupported) {
			return receiptinput.UnsupportedDirectory(command, reader)
		} else if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return write()
	})
}

func withLegacyReceiptDirectory(command, dir string, write func() error) error {
	return withPreparedLegacyReceiptDirectory(command, dir, nil, write)
}

func withPreparedLegacyReceiptDirectory(command, dir string, prepare, write func() error) error {
	const reader = "learn lifecycle receipts"
	check := func() error { return receiptinput.RefuseTree(dir, command, reader) }
	checkErr := check()
	missing := errors.Is(checkErr, os.ErrNotExist)
	if checkErr != nil && !missing {
		return checkErr
	}
	if prepare != nil {
		if err := prepare(); err != nil {
			return err
		}
	}
	if missing {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return err
		}
	}
	resolved, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return err
	}
	err = recorder.WithEvidenceWriterCeremonyLock(resolved, func() error {
		if err := receiptinput.RefuseTree(resolved, command, reader); err != nil {
			return err
		}
		return write()
	})
	if errors.Is(err, recorder.ErrLegacyEvidenceFormat) {
		return receiptinput.UnsupportedDirectory(command, reader)
	}
	return err
}
