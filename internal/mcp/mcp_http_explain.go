// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"fmt"
	"io"
	"strings"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/receiptcontent"
)

// mcpInputActions is a snapshot of one scan, never a policy input. An empty
// original means the scan stopped before it assembled an action. A clean
// scan is explicit because UpgradeAction represents it with the empty string.
type mcpInputActions struct {
	content, policy, binding, chain   string
	original, afterAdaptive, baseline string
	adaptiveChecked, askFallback      bool
	baselineDeviation                 bool
}

const cleanInputAction = "clean"

// explainInputRefusal runs once on handler exit, after the last gate has
// selected the refusal. Keep this in the operator log only. In particular,
// never join separate events by RPC ID or re-read mutable session state.
func (w *mcpListenerDenialWriter) explainInputRefusal(log io.Writer) {
	d := w.terminal
	if d == nil {
		// A failed signed refusal can withhold the reply after the audit event.
		d = w.inputRefusal
	} else if !w.wroteHeader {
		return
	}
	if d == nil || d.scope.direction != "input" || !d.logger.RecordsBlocked() {
		return
	}
	id := d.scope.requestID
	actions := w.inputActions
	if id != w.opts.requestID || !receiptcontent.ValidRequestID(id) {
		id = unknownInputAction
		actions = mcpInputActions{}
	}
	original, adaptive, baseline := actions.describe()
	// Only the catalog's fixed reason belongs here. Dynamic patterns,
	// arguments, policy text and session keys stay out of this line.
	spec, _ := denialSpec(d.audit.kind)
	reason := actions.reason(spec)
	if actions.askFallback && d == w.inputRefusal {
		reason += " (ask is unsupported for input scanning)"
	}
	_, _ = fmt.Fprintf(log, "pipelock: MCP input refused request_id=%s original=%s adaptive=%s baseline=%s terminal=%s inputs=%s reason=%q\n",
		id, original, adaptive, baseline, spec.label, actions.inputs(), reason)
}

const unknownInputAction = "unknown"

func (a mcpInputActions) reason(spec mcpDenialSpec) string {
	switch spec.kind {
	case "baseline":
		return a.baselineReason()
	case "adaptive", "adaptive_clean":
		if !a.upgraded() {
			return unknownInputAction
		}
	case "policy", "input_dlp", "input_injection", "address":
		// The audit label can name a content or tool rule that contributed
		// only a warning in audit mode. Keep the label without crediting
		// that rule with a block it didn't impose.
		action := a.content
		if spec.kind == "policy" {
			action = a.policy
		}
		// A baseline block or ask refuses at any session level.
		if action == config.ActionWarn && (a.baseline == config.ActionBlock || a.baseline == config.ActionAsk) {
			return a.baselineReason()
		}
		// An ask is already refused here, so upgrading it isn't the cause.
		if a.upgraded() && a.original != config.ActionAsk {
			upgrade, _ := denialSpec("adaptive")
			return upgrade.reason
		}
		if action == config.ActionWarn {
			return unknownInputAction
		}
	}
	return firstNonEmpty(spec.reason, string(spec.kind))
}

func (a mcpInputActions) baselineReason() string {
	// A failed check and a confirmed deviation share the audit label.
	if !a.baselineDeviation {
		return "behavioral baseline (cause unknown)"
	}
	baseline, _ := denialSpec("baseline")
	return baseline.reason
}

// inputs lists the actions that went into the strictest-action comparison,
// including ties. No finding text, rule name or tool identifier is needed.
func (a mcpInputActions) inputs() string {
	if a.original == cleanInputAction {
		return "none"
	}
	var inputs []string
	for _, item := range []struct{ source, action string }{
		{"content", a.content}, {"policy", a.policy}, {"binding", a.binding}, {"chain", a.chain},
	} {
		if item.action != "" {
			inputs = append(inputs, item.source+":"+inputActionLabel(item.action))
		}
	}
	return firstNonEmpty(strings.Join(inputs, ","), unknownInputAction)
}

func (a mcpInputActions) upgraded() bool {
	return a.adaptiveChecked && a.afterAdaptive == config.ActionBlock &&
		a.original != config.ActionBlock && inputActionLabel(a.original) != unknownInputAction
}

func (a mcpInputActions) describe() (original, adaptive, baseline string) {
	original = inputActionLabel(a.original)
	if original == unknownInputAction {
		return original, unknownInputAction, unknownInputAction
	}
	adaptive = "not_checked"
	if a.adaptiveChecked {
		switch {
		case a.afterAdaptive == a.original || (a.original == cleanInputAction && a.afterAdaptive == ""):
			adaptive = "unchanged"
		case a.upgraded():
			adaptive = original + "->" + config.ActionBlock
		default:
			adaptive = unknownInputAction
		}
	}
	baseline = "none"
	if a.baseline != "" {
		baseline = inputActionLabel(a.baseline)
	}
	return original, adaptive, baseline
}

func inputActionLabel(action string) string {
	switch action {
	case cleanInputAction, config.ActionBlock, config.ActionAsk, config.ActionWarn,
		config.ActionRedirect, config.ActionDefer, config.ActionStrip, config.ActionRedact,
		config.ActionForward, config.ActionAllow:
		return action
	default:
		return unknownInputAction
	}
}
