// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"errors"
	"fmt"
	"sync/atomic"

	"github.com/luckyPipewrench/pipelock/internal/audit"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/contract/proxydecision"
	"github.com/luckyPipewrench/pipelock/internal/receipt"
)

var errV2ReceiptEmit = errors.New("v2 proxydecision receipt emit failed")

// v2 action_type labels for the proxy_decision payload. They classify the
// action surface and are distinct from the v1 ActionRecord's semantic action
// class (read/write/...). Kept as constants so the mapping is auditable.
const (
	v2ActionHTTPRequest    = "http_request"
	v2ActionMCPToolCall    = "mcp_tool_call"
	v2ActionWebSocketFrame = "websocket_frame"
)

// v2DecisionFromOpts derives the v2 proxy_decision input from the v1 EmitOpts so
// the dual-emit path reuses the exact decision context the v1 receipt records.
//
// policy_sources / winning_source are GENERIC decision provenance, not
// contract-only: a contract-participated decision attributes to its real
// contract sources plus the "contract" marker and stamps the manifest/contract
// envelope; a kill-switch block attributes to the kill switch; everything else
// is a scanner decision. The v2 payload validator requires both fields
// non-empty, so every branch supplies them.
//
// The returned bool is false when the decision cannot form a valid v2 payload
// (empty target). The caller skips emission rather than logging a build error,
// keeping the v2 stream free of malformed receipts.
func v2DecisionFromOpts(opts receipt.EmitOpts) (proxydecision.Decision, bool) {
	if opts.Target == "" {
		return proxydecision.Decision{}, false
	}

	d := proxydecision.Decision{
		Storage:    opts.StorageRequest(),
		ActionType: v2ActionType(opts),
		Transport:  opts.Transport,
		Target:     opts.Target, // raw; the emitter sanitizes before signing (#676)
		Verdict:    receipt.NormalizeVerdict(opts.Verdict),
		PolicyHash: opts.PolicyHash,
	}

	switch {
	case hasContractContext(opts):
		d.WinningSource = opts.ContractWinningSource
		if d.WinningSource == "" {
			d.WinningSource = proxydecision.SourceContract
		}
		d.PolicySources = ensureSource(opts.ContractPolicySources, proxydecision.SourceContract)
		d.RuleID = opts.ContractRuleID
		d.LiveVerdict = receipt.NormalizeVerdict(opts.ContractLiveVerdict)
		d.ActiveManifestHash = opts.ActiveManifestHash
		d.ContractHash = opts.ContractHash
		d.SelectorID = opts.ContractSelectorID
		d.ContractGeneration = opts.ContractGeneration
	case opts.Layer == killSwitchLayer:
		d.WinningSource = proxydecision.SourceKillSwitch
		d.PolicySources = []string{proxydecision.SourceKillSwitch}
		d.RuleID = opts.Pattern
	default:
		d.WinningSource = proxydecision.SourceScanner
		d.PolicySources = []string{proxydecision.SourceScanner}
		d.RuleID = opts.Pattern
	}
	d.RuleID = opts.PromptInjectionPattern(d.RuleID)
	return d, true
}

func withReceiptPolicyHash(opts receipt.EmitOpts, canonicalHash string) receipt.EmitOpts {
	if opts.PolicyHash == "" {
		opts.PolicyHash = canonicalHash
	}
	return opts
}

func withReceiptConfig(opts receipt.EmitOpts, cfg *config.Config) receipt.EmitOpts {
	opts = withReceiptPolicyHash(opts, cfg.CanonicalPolicyHash())
	return receipt.WithPromptInjectionMode(opts, cfg.OperatorLanguageMode())
}

// killSwitchLayer is the EmitOpts.Layer label used by kill-switch block sites
// (forwardKillSwitchReceiptOpts and the per-transport kill-switch receipts).
const killSwitchLayer = "kill_switch"

// hasContractContext reports whether the contract evaluator participated in this
// decision. Mirrors contractgate's HasContractContext: any contract provenance
// or a stamped manifest/contract/selector means a real resolved contract
// existed for the request.
func hasContractContext(opts receipt.EmitOpts) bool {
	return opts.ContractWinningSource != "" ||
		len(opts.ContractPolicySources) > 0 ||
		opts.ActiveManifestHash != "" ||
		opts.ContractHash != "" ||
		opts.ContractSelectorID != ""
}

// v2ActionType maps the v1 EmitOpts surface to the v2 action_type enum.
func v2ActionType(opts receipt.EmitOpts) string {
	switch {
	case opts.MCPMethod != "" || opts.ToolName != "":
		return v2ActionMCPToolCall
	case opts.Transport == TransportWS:
		return v2ActionWebSocketFrame
	default:
		return v2ActionHTTPRequest
	}
}

// ensureSource returns sources with want appended when absent, preserving order
// and the existing contract policy sources. A nil/empty input yields [want].
func ensureSource(sources []string, want string) []string {
	out := make([]string, 0, len(sources)+1)
	for _, s := range sources {
		if s == want {
			out = append(out, sources...)
			return out
		}
	}
	out = append(out, sources...)
	out = append(out, want)
	return out
}

// emitV2 loads the v2 emitter from ptr and dual-emits a proxy_decision receipt
// for opts. Safe when the emitter is nil (no-op). Callers that run in
// best-effort mode may ignore the returned error; required-receipt callers use
// it to fail closed after the v1 sibling has been durably recorded.
func emitV2(ptr *atomic.Pointer[proxydecision.Emitter], opts receipt.EmitOpts, logErr func(error)) error {
	if ptr == nil {
		return nil
	}
	e := ptr.Load()
	if e == nil {
		return nil
	}
	d, ok := v2DecisionFromOpts(opts)
	if !ok {
		return nil
	}
	if err := e.Emit(d); err != nil {
		// Wrap before logging so the logged class sees the same error the
		// caller does.
		wrapped := fmt.Errorf("%w: %w", errV2ReceiptEmit, err)
		if logErr != nil {
			logErr(wrapped)
		}
		return wrapped
	}
	return nil
}

// emitRequiredV2 is the fail-closed variant for RequireReceipts paths. Once a
// v1 sibling has been durably recorded, a configured v2 emitter must either
// durably record the proxy_decision or surface why it could not. A buffered
// Emit would let the request proceed before the v2 line reached the disk.
func emitRequiredV2(ptr *atomic.Pointer[proxydecision.Emitter], opts receipt.EmitOpts, logErr func(error)) error {
	if ptr == nil {
		return nil
	}
	e := ptr.Load()
	if e == nil {
		return nil
	}
	d, ok := v2DecisionFromOpts(opts)
	if !ok {
		err := fmt.Errorf("%w: could not derive v2 decision", errV2ReceiptEmit)
		if logErr != nil {
			logErr(err)
		}
		return err
	}
	if err := e.EmitDurable(d); err != nil {
		wrapped := fmt.Errorf("%w: %w", errV2ReceiptEmit, err)
		if logErr != nil {
			logErr(wrapped)
		}
		return wrapped
	}
	return nil
}

func recordV2ReceiptEmitFailure(metrics receipt.MetricsSink) {
	if metrics != nil {
		metrics.RecordEmitFailure(receipt.FailReasonRecord)
	}
}

// logV2EmitFailure logs a v2 emit failure at error level. A failure that only
// repeats an already-latched emitter goes through limiter (nil logs every one).
// Every other failure is a fresh event and is always logged.
func logV2EmitFailure(logger *audit.Logger, limiter *receipt.FailureLog, opts receipt.EmitOpts, err error) {
	if logger == nil {
		return
	}
	ctx := audit.NewRequestLogContext(opts.RequestID)
	class := receiptFailureClass(err)
	if !errors.Is(err, proxydecision.ErrEmitterUnhealthy) {
		logger.LogError(ctx,
			fmt.Errorf("emit v2 proxy_decision verdict=%s phase=%s layer=%s failure=%s",
				receiptVerdictLabel(opts.Verdict), receiptPhaseLabel(opts.DecisionPhase), receiptLayerLabel(opts.Layer), class))
		return
	}
	// The latch refuses everything, so the class of the refusal is the class
	// of the failure that latched it; when that has no label of its own the
	// classifier reports the latch itself.
	cause := class
	if cause == receiptFailureEmitterUnhealthy {
		cause = receiptLabelOther
	}
	switch verdict, count := limiter.Observe(cause); verdict {
	case receipt.SuppressFailure:
	case receipt.LogFailureSummary:
		logger.LogError(ctx,
			fmt.Errorf("emit v2 proxy_decision repeated failure=%s cause=%s suppressed=%d window=%s",
				receiptFailureEmitterUnhealthy, cause, count, receipt.FailureSummaryInterval))
	default:
		logger.LogError(ctx,
			fmt.Errorf("emit v2 proxy_decision verdict=%s phase=%s layer=%s failure=%s cause=%s; repeats are summarized every %s",
				receiptVerdictLabel(opts.Verdict), receiptPhaseLabel(opts.DecisionPhase), receiptLayerLabel(opts.Layer),
				receiptFailureEmitterUnhealthy, cause, receipt.FailureSummaryInterval))
	}
}

// emitV2Receipt dual-emits the v2 proxy_decision for opts on the main proxy.
func (p *Proxy) emitV2Receipt(opts receipt.EmitOpts) error {
	if group := p.receiptGroupPtr.Load(); group != nil {
		return p.emitGroupV2Receipt(group, opts, false)
	}
	return emitV2(&p.v2EmitterPtr, opts, func(err error) {
		recordV2ReceiptEmitFailure(p.metrics)
		logV2EmitFailure(p.logger, &p.v2EmitFailLog, opts, err)
	})
}

func (p *Proxy) emitRequiredV2Receipt(opts receipt.EmitOpts) error {
	if group := p.receiptGroupPtr.Load(); group != nil {
		return p.emitGroupV2Receipt(group, opts, true)
	}
	return emitRequiredV2(&p.v2EmitterPtr, opts, func(err error) {
		recordV2ReceiptEmitFailure(p.metrics)
		logV2EmitFailure(p.logger, &p.v2EmitFailLog, opts, err)
	})
}

func (p *Proxy) emitGroupV2Receipt(group *receiptGroupRuntime, opts receipt.EmitOpts, required bool) error {
	emitter, err := group.v2Emitter(opts)
	if err == nil {
		var decision proxydecision.Decision
		var ok bool
		decision, ok = v2DecisionFromOpts(opts)
		if !ok {
			if !required {
				return nil
			}
			err = errors.New("could not derive v2 receipt decision")
		} else if required {
			err = emitter.EmitDurable(decision)
		} else {
			err = emitter.Emit(decision)
		}
	}
	if err != nil {
		wrapped := fmt.Errorf("%w: %w", errV2ReceiptEmit, err)
		recordV2ReceiptEmitFailure(p.metrics)
		logV2EmitFailure(p.logger, &p.v2EmitFailLog, opts, wrapped)
		return wrapped
	}
	return nil
}
