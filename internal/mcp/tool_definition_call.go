// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"fmt"
	"io"

	"github.com/luckyPipewrench/pipelock/internal/blockreason"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/deferred"
	"github.com/luckyPipewrench/pipelock/internal/mcp/tools"
)

func deferredDefinitionRefusal(opts MCPProxyOpts, frame MCPFrame, res *deferred.Resolution, logW io.Writer) (*BlockedRequest, mcpDenialAudit) {
	if res.FinalDecision != config.ActionAllow {
		return nil, mcpDenialAudit{}
	}
	eval := MCPInputEvaluation{ContentVerdict: InputVerdict{ID: frame.ID}}
	if !applyToolDefinitionGate(opts, frame, &eval) {
		return nil, mcpDenialAudit{}
	}
	blocked, denial := toolDefinitionCallDenial(opts, eval, logW)
	res.FinalDecision = config.ActionBlock
	res.ResolutionSource = deferred.SourceToolInventory
	res.Reason = string(eval.DefinitionRefusal)
	return &blocked, denial
}

func toolDefinitionCallDenial(opts MCPProxyOpts, eval MCPInputEvaluation, logW io.Writer) (BlockedRequest, mcpDenialAudit) {
	const recovery = "restore a definition that passes scanning, then request tools/list"
	var reason, remedy string
	switch eval.DefinitionRefusal {
	case tools.DefinitionDriftRefused:
		reason, remedy = tools.ReasonDefinitionDrift, recovery
	case tools.DefinitionNewWithheld:
		reason = tools.ReasonNewTool
	case tools.DefinitionInventoryUnreadable:
		reason, remedy = "upstream tool inventory could not be read", "request a clean, complete tools/list without pagination"
	case tools.DefinitionInventoryRefused:
		reason, remedy = "tool definition was not approved in a refused inventory", recovery
	case tools.DefinitionRefusalLimit:
		reason = "tool definition baseline capacity exceeded"
	default:
		reason, remedy = "tool definition refused by tool scanning", recovery
	}
	reset := "restart the proxy and request tools/list to re-baseline"
	if cfg := opts.toolCfg(); cfg != nil && cfg.DriftRemediation != "" {
		reset = cfg.DriftRemediation
	}
	if remedy != "" {
		remedy += ", or "
	}
	remedy += reset
	message := fmt.Sprintf("pipelock: tool call blocked: %s; %s", reason, remedy)
	_, _ = fmt.Fprintln(logW, message)
	if opts.Metrics != nil {
		opts.Metrics.RecordBlocked("mcp", string(eval.DefinitionRefusal), 0, "")
	}
	return BlockedRequest{
		ID:             eval.ContentVerdict.ID,
		IsNotification: isRPCNotification(eval.ContentVerdict.ID),
		LogMessage:     message,
		ErrorCode:      -32000,
		ErrorMessage:   message,
		ErrorData:      mcpBlockReasonData(blockreason.ToolPoisoning),
	}, mcpToolDefinitionBlockAudit(reason)
}
