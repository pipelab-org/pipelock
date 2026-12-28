// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package recorder

import (
	"fmt"
	"runtime"
)

// RequiredStorageSupport reports whether this platform implements the legacy
// writer's physical reservation and rollover primitives. Receipt v3 has its
// own admission path and does not require these primitives.
func RequiredStorageSupport() error {
	if runtime.GOOS == "linux" {
		return nil
	}
	return fmt.Errorf("flight_recorder.require_receipts with legacy receipts is unsupported on %s: physical evidence reservation and rollover require Linux; run legacy required receipts on Linux", runtime.GOOS)
}
