// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package sandbox

import (
	"slices"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/guard"
)

// The default sandbox grants /etc/ssl/ and /etc/pki/ as directories, which
// does not reach a CA bundle symlinked elsewhere (Arch links into
// /etc/ca-certificates/). Every CA file Guard declares must also be an exact
// read grant here, so both layers stay aligned from one list. The same holds
// for openssl.cnf, which a host can link outside /etc/ssl/.
func TestDefaultPolicy_GrantsEveryExecutionReadFile(t *testing.T) {
	files := guard.ExecutionReadFiles()
	if len(files) == 0 {
		t.Skip("no exact read files exist on this host")
	}
	policy := DefaultPolicy(t.TempDir())
	for _, file := range files {
		if !slices.Contains(policy.AllowReadFiles, file) {
			t.Errorf("default policy does not grant %s: %v", file, policy.AllowReadFiles)
		}
	}
}
