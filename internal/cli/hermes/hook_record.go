// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package hermes

import (
	"context"
	"io"
	"slices"
	"strings"

	"github.com/luckyPipewrench/pipelock/internal/audit"
	"github.com/luckyPipewrench/pipelock/internal/cli/hookaudit"
	"github.com/luckyPipewrench/pipelock/internal/cliutil"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

const hookClientName = "Hermes Agent"

// Fixed names for what was refused. The tool name in an event comes from the
// agent and may carry data, so it is never recorded.
const (
	hookToolTerminal = "terminal"
	hookToolOther    = "tool"
	hookToolResult   = "tool result"
	hookToolGateway  = "gateway message"
)

func hookToolLabel(event *HookEvent) string {
	switch event.HookEventName {
	case HookPreToolCall:
		if event.ToolName == hermesTerminalTool {
			return hookToolTerminal
		}
	case HookTransformToolResult:
		return hookToolResult
	case HookPreGatewayDispatch:
		return hookToolGateway
	}
	return hookToolOther
}

// hookFindings holds the rule names behind a block decision. The decision's own
// reason quotes the agent's tool name, so the audit entry is built from these.
type hookFindings struct {
	secrets, limits, wording []string
}

func appendName(names []string, name string) []string {
	if slices.Contains(names, name) {
		return names
	}
	return append(names, name)
}

func (f *hookFindings) addDLP(match scanner.TextDLPMatch) {
	if match.IsInspectionLimit() {
		f.limits = appendName(f.limits, match.PatternName)
		return
	}
	f.secrets = appendName(f.secrets, match.PatternName)
}

func (f *hookFindings) addWording(name string) { f.wording = appendName(f.wording, name) }

func (f hookFindings) merge(other hookFindings) hookFindings {
	merged := hookFindings{slices.Clone(f.secrets), slices.Clone(f.limits), slices.Clone(f.wording)}
	for _, name := range other.secrets {
		merged.secrets = appendName(merged.secrets, name)
	}
	for _, name := range other.limits {
		merged.limits = appendName(merged.limits, name)
	}
	for _, name := range other.wording {
		merged.wording = appendName(merged.wording, name)
	}
	return merged
}

// refusal names the check to record. A secret comes first, then content that
// could not be fully inspected, because both stay refused whatever the wording
// rules are set to.
func (f hookFindings) refusal() audit.HookRefusal {
	switch {
	case len(f.secrets) > 0:
		return audit.HookRefusal{Scanner: scanner.ScannerDLP, Reason: strings.Join(f.secrets, ", "), SecretPatterns: f.secrets}
	case len(f.limits) > 0:
		return audit.HookRefusal{Scanner: scanner.ScannerDLP, Reason: strings.Join(f.limits, ", "), Unfinished: true}
	case len(f.wording) > 0:
		return audit.HookRefusal{Scanner: scanner.DecideInjectionLabel, Reason: strings.Join(f.wording, ", ")}
	default:
		return problemRefusal("the content could not be checked")
	}
}

// problemRefusal is a refusal made because a check could not run. The reason
// must be fixed text: errors can quote the payload or private config values.
func problemRefusal(reason string) audit.HookRefusal {
	return audit.HookRefusal{Scanner: scanner.DecideStructuralLabel, Reason: reason}
}

// hookRecorder adds a reference to block decisions it managed to record.
type hookRecorder struct {
	ctx        context.Context
	stderr     io.Writer
	configFile string
	tool       string

	write func(path string, refusal audit.HookRefusal) error // nil outside tests
}

// reference records a block and appends its ID and lookup command to the
// reason. Any other decision, and a block that was not recorded, is returned
// as it was: recording can never turn a refusal into anything else.
func (h hookRecorder) reference(decision HookDecision, refusal audit.HookRefusal, loadLogging func() config.LoggingConfig) HookDecision {
	if decision.Decision != DecisionBlock {
		return decision
	}
	recorder := hookaudit.Recorder{Context: h.ctx, Stderr: h.stderr, Client: hookClientName, Tool: h.tool, Write: h.write}
	recorded := recorder.Record(refusal, loadLogging)
	if recorded.ID == "" {
		return decision
	}
	decision.Reason += " [Pipelock ref: " + recorded.ID + "]. Ask the operator to run: " + hookaudit.LookupCommand(recorded.ID)
	if h.configFile != "" {
		decision.Reason += hookaudit.ConfigArg(h.configFile)
	}
	return decision
}

// referenceInput is reference for a payload that could not be read. That
// happens before the config is loaded, so it is loaded here, inside the
// recording deadline. A config that does not load records nothing.
func (h hookRecorder) referenceInput(decision HookDecision, reason string) HookDecision {
	return h.reference(decision, problemRefusal(reason), func() config.LoggingConfig {
		cfg, err := cliutil.LoadConfigOrDefault(h.configFile)
		if err != nil {
			return config.LoggingConfig{}
		}
		return cfg.Logging
	})
}
