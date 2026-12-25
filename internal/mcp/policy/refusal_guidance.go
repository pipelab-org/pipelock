// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"strings"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

const (
	agentControlFileWriteRule = "Agent Control File Write"
	destructiveFileDeleteRule = "Destructive File Delete"
)

// refusalGuidance gives the reason for a built-in rule and what the agent can do
// next. It names no way around the rule. Only rules whose refusals ordinary work
// runs into have an entry; the rest keep the plain message.
var refusalGuidance = map[string]string{
	agentControlFileWriteRule: "This file controls which tools, hooks or commands agents run, so an agent can't change it. " +
		"Tell the user the exact change you need and ask them to make it.",
	destructiveFileDeleteRule: "Recursive and forced deletes can't be undone. " +
		"Delete named files without -r or -f, or ask the user to run this command.",
}

// RefusalGuidance returns the reason and next step for the rules that decided a
// refusal, or "". A rule that only warned did not refuse the call, so its advice
// would point at the wrong thing.
func (v Verdict) RefusalGuidance() string {
	if v.Action != config.ActionBlock && v.Action != config.ActionAsk {
		return ""
	}
	return RefusalGuidance(v.DecidingRules)
}

// RefusalGuidance returns the reason and next step for each rule in rules that
// has one, joined into one string, or "".
func RefusalGuidance(rules []string) string {
	var parts []string
	seen := make(map[string]struct{}, len(rules))
	for _, rule := range rules {
		text, ok := refusalGuidance[rule]
		if _, dup := seen[rule]; !ok || dup {
			continue
		}
		seen[rule] = struct{}{}
		parts = append(parts, text)
	}
	return strings.Join(parts, " ")
}
