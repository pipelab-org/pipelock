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
func RequiredStorageSupport() error { return requiredStorageSupport(runtime.GOOS) }

func requiredStorageSupport(goos string) error {
	if goos == "linux" {
		return nil
	}
	return fmt.Errorf("flight_recorder.require_receipts with legacy receipts is unsupported on %s: reserving disk space for them needs Linux; set flight_recorder.receipt_format: v3 with a new flight_recorder.dir, or turn require_receipts off", goos)
}
