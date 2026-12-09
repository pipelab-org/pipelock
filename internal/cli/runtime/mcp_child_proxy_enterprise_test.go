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
	// The resolved profile decides whether the launch is sandboxed; only an
	// effectively sandboxed launch is refused.
	for _, tc := range []struct {
		name, global, profile string
		args                  []string
		refused               bool
	}{
		{name: "profile disables a global sandbox", global: "true", profile: "false", args: []string{"--agent", "fixture"}},
		{name: "profile enables the sandbox", global: "false", profile: "true", args: []string{"--agent", "fixture"}, refused: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := writeServerTestConfig(t, fmt.Sprintf(`
license_require_intermediate: false
license_key: %q
license_public_key: %q
sandbox: {enabled: %s}
agents:
  fixture:
    sandbox: {enabled: %s}
`, token, pub, tc.global, tc.profile))
			child := filepath.Join(t.TempDir(), "missing-child")
			cmd := McpCmd()
			cmd.SetContext(t.Context())
			cmd.SetOut(io.Discard)
			cmd.SetErr(io.Discard)
			args := append([]string{"proxy", "--child-proxy", "--config", path}, tc.args...)
			cmd.SetArgs(append(args, "--", child))
			err := cmd.Execute()
			if tc.refused {
				if err == nil || !strings.Contains(err.Error(), "cannot be combined with a configured sandbox") {
					t.Fatalf("sandboxed profile launch returned %v, want the sandbox refusal", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), "missing-child") {
				t.Fatalf("child launch returned %v, want the subprocess start error", err)
			}
		})
	}
}
