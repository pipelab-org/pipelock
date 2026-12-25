// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package receipt

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/ael"
)

func TestNativeAdmissionError(t *testing.T) {
	storage := &os.PathError{Op: "write", Path: filepath.Join(t.TempDir(), "receipt"), Err: os.ErrPermission}
	unavailable := fmt.Errorf("%w: %w", ael.ErrUnavailable, storage)
	for _, tc := range []struct {
		name                     string
		err                      error
		required, v3, allow, log bool
	}{
		{name: "successful", allow: true},
		{name: "legacy optional", err: unavailable, allow: true, log: true},
		{name: "legacy required", err: unavailable, required: true, log: true},
		{name: "v3 optional", err: unavailable, v3: true, log: true},
		{name: "v3 required", err: unavailable, required: true, v3: true, log: true},
		{name: "capacity", err: ael.ErrCapacity},
		{name: "unknown", err: storage, log: true},
		{name: "invalid split", err: ael.ErrInvalidLease, log: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var logged error
			got := NativeAdmissionError(tc.err, tc.required, tc.v3, func(err error) { logged = err })
			if (got == nil) != tc.allow || (logged != nil) != tc.log ||
				got != nil && !errors.Is(got, tc.err) || logged != nil && !errors.Is(logged, tc.err) {
				t.Fatalf("admission returned %v, logged %v", got, logged)
			}
			if got == nil {
				return
			}
			want := "pipelock: receipt emission failed"
			if errors.Is(got, ael.ErrCapacity) {
				want = ael.ErrCapacity.Error()
			}
			if text := NativeAdmissionRefusalText(got); text != want {
				t.Errorf("client message = %q, want %q", text, want)
			}
		})
	}
}
