// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

//go:build !go1.27

package testtls

import (
	"errors"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/certgen"
)

// mldsaCases skips, because this Go can't make ML-DSA certificates.
func mldsaCases(t *testing.T) []peerCase {
	t.Helper()
	if _, _, _, err := certgen.GenerateCAWithKeyType("Test root", time.Hour, certgen.MLDSA87); !errors.Is(err, certgen.ErrMLDSATLSUnsupported) {
		t.Fatalf("err = %v, want %v", err, certgen.ErrMLDSATLSUnsupported)
	}
	t.Skip("ML-DSA certificates need Go 1.27")
	return nil
}
