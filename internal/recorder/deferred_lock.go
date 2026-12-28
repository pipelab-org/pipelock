// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package recorder

import (
	"errors"
	"os"
	"syscall"
)

func lockDeferredFile(f *os.File, readOnly bool) error {
	if !readOnly {
		return lockEvidenceAppend(f)
	}
	// Linux NFS requires write access for an exclusive flock. Inspection
	// never appends and a shared lock still excludes every journal writer.
	err := tryLockEvidenceFileForCeremonyWrite(f)
	if errors.Is(err, syscall.EAGAIN) {
		return errAppendLockBusy
	}
	return err
}

func isWriteProtected(err error) bool { return errors.Is(err, syscall.EROFS) }
