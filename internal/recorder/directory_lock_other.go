// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package recorder

import (
	"os"
	"path/filepath"
)

// evidenceSegmentAccess is the access a writer needs to append to a segment.
const evidenceSegmentAccess = os.O_WRONLY

func openDirectoryEvidenceLock(directory *os.File) (*os.File, error) { return directory, nil }

func evidenceAdmissionDirectory(lock *os.File, _ string) (*os.File, bool, error) {
	return lock, false, nil
}

func openEvidenceReadHandle(path string) (*os.File, error) {
	return os.OpenFile(filepath.Clean(path), os.O_RDONLY|evidenceReadNoFollowFlag|evidenceReadNonblockFlag, 0)
}
