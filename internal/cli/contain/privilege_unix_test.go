// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package contain

import (
	"strings"
	"testing"
)

func TestMissingContainPrivilegeNamesUsableRemedy(t *testing.T) {
	for _, tc := range []struct{ goos, want, reject string }{
		{"linux", "must be run as root (use sudo)", "requires Linux"},
		{"darwin", "requires Linux", "sudo"},
		{"freebsd", "requires Linux", "sudo"},
	} {
		t.Run(tc.goos, func(t *testing.T) {
			got := missingContainPrivilegeError("rollback", tc.goos).Error()
			if !strings.HasPrefix(got, "rollback ") || !strings.Contains(got, tc.want) || strings.Contains(got, tc.reject) {
				t.Fatalf("%s error = %q", tc.goos, got)
			}
		})
	}
}
