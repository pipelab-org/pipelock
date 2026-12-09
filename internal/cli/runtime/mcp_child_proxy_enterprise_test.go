//go:build enterprise && !mcp_hardening_test

// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Elastic-2.0
// Licensed under the Elastic License 2.0. See enterprise/LICENSE.

package runtime

import (
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/enterprise"
	"github.com/luckyPipewrench/pipelock/internal/edition"
)

func TestMCPChildProxyHonorsDisabledSandboxProfile(t *testing.T) {
	oldFactory := edition.NewEditionFunc
	edition.NewEditionFunc = enterprise.NewEdition
	t.Cleanup(func() { edition.NewEditionFunc = oldFactory })
	token, pub := realValidAgentsLicense(t)
	path := writeServerTestConfig(t, fmt.Sprintf(`
license_require_intermediate: false
license_key: %q
license_public_key: %q
sandbox: {enabled: true}
agents:
  fixture:
    sandbox: {enabled: false}
`, token, pub))
	child := filepath.Join(t.TempDir(), "missing-child")
	cmd := McpCmd()
	cmd.SetContext(t.Context())
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)
	cmd.SetArgs([]string{"proxy", "--child-proxy", "--config", path, "--agent", "fixture", "--", child})
	if err := cmd.Execute(); err == nil || !strings.Contains(err.Error(), "missing-child") {
		t.Fatalf("child launch returned %v, want the subprocess start error", err)
	}
}
