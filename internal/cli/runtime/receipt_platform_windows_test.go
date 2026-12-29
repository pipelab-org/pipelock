// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package runtime

import "testing"

func TestWindowsRequiredReceiptV3Runtime(t *testing.T) {
	TestRuntimeReceiptV3Reload(t)
}
