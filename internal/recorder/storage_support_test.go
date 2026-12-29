// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package recorder

import (
	"runtime"
	"strings"
	"testing"
)

func TestRequiredStorageSupport(t *testing.T) {
	if err := requiredStorageSupport("linux"); err != nil {
		t.Fatalf("linux: %v", err)
	}
	for _, goos := range []string{"windows", "darwin", "freebsd"} {
		err := requiredStorageSupport(goos)
		if err == nil {
			t.Fatalf("%s must refuse legacy required receipts", goos)
		}
		for _, want := range []string{"flight_recorder.require_receipts", goos, "receipt_format: v3"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("%s: %q lacks %q", goos, err, want)
			}
		}
	}
	if got := RequiredStorageSupport() == nil; got != (runtime.GOOS == "linux") {
		t.Fatalf("this platform supported = %t on %s", got, runtime.GOOS)
	}
}
