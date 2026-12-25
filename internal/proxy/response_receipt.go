// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"context"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/mcp"
	"github.com/luckyPipewrench/pipelock/internal/receipt"
)

// confirmResponseDecision confirms a later decision on an admitted response.
// Optional mode retains best-effort recording; required mode confirms every
// configured family before the caller changes state or delivers bytes.
func (p *Proxy) confirmResponseDecision(cfg *config.Config, opts receipt.EmitOpts, request ...context.Context) error {
	collectReceiptResponseEvidence(opts, request)
	if cfg != nil {
		opts = withReceiptConfig(opts, cfg)
	}
	if p.legacyReceiptsRequired(cfg) {
		return p.emitAllowPathReceipt(cfg, opts)
	}
	if p != nil {
		_ = p.emitReceipt(opts)
	}
	return nil
}

func (rp *ReverseProxyHandler) confirmResponseDecision(cfg *config.Config, opts receipt.EmitOpts, request ...context.Context) error {
	collectReceiptResponseEvidence(opts, request)
	if cfg != nil {
		opts = withReceiptConfig(opts, cfg)
	}
	if rp.legacyReceiptsRequired(cfg) {
		return rp.emitAllowPathReceipt(cfg, opts)
	}
	_ = rp.emitReceipt(opts)
	return nil
}

func mediaRewriteReceipt(opts receipt.EmitOpts) receipt.EmitOpts {
	opts.ActionID = receipt.NewActionID()
	opts.Verdict = config.ActionStrip
	opts.Layer = "media_policy"
	opts.Pattern = "image media rewritten"
	return opts
}

func firstReceiptShard(selected, fallback receipt.EmitOpts) receipt.EmitOpts {
	if selected.ShardSelected || selected.HasNativeAdmission() {
		return selected
	}
	return fallback
}

// a2aResponseDecisionBlocks resolves the effective A2A response action and
// reports whether the finding must block. Enabled response_scanning with
// ActionBlock or legacy ActionAsk deterministically fails closed across
// enforce modes (response scanning does not read enforce, so migrating ask
// to block preserves identical enforcement and a stricter a2a_scanning.action
// under enforce: false cannot weaken it). When the finding is observed without
// blocking, the returned receipt verdict is ActionWarn so recorded evidence
// matches delivery. Positive signature evidence on an already denied card
// stays best-effort.
func a2aResponseDecisionBlocks(cfg *config.Config, result mcp.A2AScanResult) (string, bool) {
	action := result.Action
	if action == "" && cfg != nil {
		action = cfg.A2AScanning.Action
	}
	if cfg != nil && cfg.ResponseScanning.Enabled {
		action = config.StricterAction(cfg.ResponseScanning.Action, action)
	}
	if result.Clean {
		return action, false
	}
	responseBlocks := cfg != nil && cfg.ResponseScanning.Enabled &&
		(cfg.ResponseScanning.Action == config.ActionBlock || cfg.ResponseScanning.Action == config.ActionAsk)
	blocked := responseBlocks || action == config.ActionAsk || a2aResultBlocks(cfg, action, result)
	if !blocked {
		return config.ActionWarn, false
	}
	return config.ActionBlock, true
}
