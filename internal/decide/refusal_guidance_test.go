// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package decide

import (
	"context"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/mcp/policy"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

// When one rule only warns and another blocks, the advice must not come from
// the rule that warned.
func TestDecide_GuidanceComesFromBlockingRule(t *testing.T) {
	cfg := config.Defaults()
	cfg.Internal = nil
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)
	const advice = "ask the user to run this command"
	for _, tc := range []struct {
		deletes, other string
		want           bool
	}{
		{config.ActionBlock, config.ActionWarn, true},
		{config.ActionWarn, config.ActionBlock, false},
	} {
		pc := policy.New(config.MCPToolPolicy{Enabled: true, Action: config.ActionWarn, Rules: []config.ToolPolicyRule{
			{Name: "Destructive File Delete", ToolPattern: `(?i)^bash$`, ArgPattern: `rm -rf`, Action: tc.deletes},
			{Name: "Build Folder", ToolPattern: `(?i)^bash$`, ArgPattern: `build`, Action: tc.other},
		}})
		d := Decide(context.Background(), cfg, sc, pc, Action{Source: "test", Kind: EventShellExecution, Shell: &ShellPayload{Command: "rm -rf build"}})
		if d.Outcome != Deny || len(d.Evidence) != 2 {
			t.Fatalf("outcome=%v evidence=%v, want a denial naming both rules", d.Outcome, d.Evidence)
		}
		if got := strings.Contains(d.AgentMessage, advice); got != tc.want {
			t.Errorf("deletes=%s: message %q has delete advice = %v, want %v", tc.deletes, d.AgentMessage, got, tc.want)
		}
	}
}
