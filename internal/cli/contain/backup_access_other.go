// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

//go:build !linux

package contain

// Host installation requires Linux. Keep the existing portable backup
// comparison for callers that only exercise the file helpers.
func sameBackupAttributes(_, _ string) bool { return true }
