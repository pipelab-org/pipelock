// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"context"
	"fmt"
	"net/http"
	"sync"
	"sync/atomic"

	"github.com/luckyPipewrench/pipelock/internal/audit"
	"github.com/luckyPipewrench/pipelock/internal/blockreason"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/contract"
	contractruntime "github.com/luckyPipewrench/pipelock/internal/contract/runtime"
	"github.com/luckyPipewrench/pipelock/internal/receipt"
)

// Decision.Reason values the runtime evaluator emits. Aliases the typed
// blockreason vocabulary so transport call sites get a single source of
// truth. A typo in a runtime reason string fails compile here rather than
// silently dropping into writeGateBlockedError's parse_error fallback.
const (
	contractDefaultDenyReason    = string(blockreason.ContractDefaultDeny)
	contractEnforceDefaultReason = string(blockreason.ContractEnforceDefault)
	contractNonDefaultPortReason = string(blockreason.ContractNonDefaultPort)
	contractInvalidPathReason    = string(blockreason.ContractInvalidPath)
	contractObservedOnlyReason   = string(blockreason.ContractObservedOnly)
	killSwitchActiveReason       = string(blockreason.KillSwitchActive)
)

// blockLayerContract is the layer label every contract-runtime block path
// stamps onto receipts, metrics, and X-Pipelock-Block-Reason-Layer headers.
// Held as a single const so a typo on any one of the ~9 emit sites cannot
// silently route receipts into a separate label dimension.
const blockLayerContract = "contract"

// Contract-gated agent egress surfaces are /fetch, absolute-URI HTTP forward,
// CONNECT tunnel setup, and the /ws handshake. MCP HTTP/SSE uses the MCP-side
// evaluator, reverse proxy is inbound service traffic, and TLS-intercepted
// requests inherit the CONNECT setup decision before inner request scanning.
// Add new agent egress transports here unless a separate evaluator owns them.

// ContractGateInput captures the proxy-side state a single request brings to
// the contract evaluator. The helper is transport-agnostic; callers resolve
// agent identity before invoking it.
type ContractGateInput struct {
	Loader           *contractruntime.Loader
	Agent            string
	URL              string
	Method           string
	EffectiveAction  string
	ScannerVerdict   string
	ScannerMatched   bool
	PolicySources    []string
	KillSwitchActive bool
	Transport        string
}

// ContractGateOutput is the verdict and attribution metadata the proxy acts
// on. Verdict is enforcement surface; LiveVerdict and Drift are telemetry.
type ContractGateOutput struct {
	Verdict            string
	LiveVerdict        string
	PolicySources      []string
	WinningSource      string
	RuleID             string
	Reason             string
	Drift              *contractruntime.DriftEvent
	Resolved           *contractruntime.ResolvedContract
	ReceiptStub        any
	ActiveManifestHash string
	ContractHash       string
	SelectorID         string
	ContractGeneration uint64
}

// EvaluateGate resolves the active contract for the agent, evaluates the HTTP
// runtime decision sequence, and returns the verdict the proxy must enforce.
func EvaluateGate(input ContractGateInput) (ContractGateOutput, error) {
	scannerVerdict := input.ScannerVerdict
	if scannerVerdict == "" {
		scannerVerdict = config.ActionBlock
	}

	fallback := ContractGateOutput{
		Verdict:       scannerVerdict,
		LiveVerdict:   scannerVerdict,
		PolicySources: append([]string(nil), input.PolicySources...),
		WinningSource: contractruntime.WinningSourceScanner,
	}
	if input.Loader == nil {
		return fallback, nil
	}
	active := input.Loader.Current()
	if active == nil {
		return fallback, nil
	}

	var resolved *contractruntime.ResolvedContract
	if pin, ok := active.Resolve(input.Agent); ok {
		resolved = pin
	}

	decision, err := contractruntime.EvaluateHTTP(contractruntime.EvaluateOptions{
		Resolved: resolved,
		Request: contractruntime.HTTPRequest{
			URL:             input.URL,
			Method:          input.Method,
			EffectiveAction: input.EffectiveAction,
		},
		Mode:             input.Loader.Mode(),
		KillSwitchActive: input.KillSwitchActive,
		ScannerVerdict:   scannerVerdict,
		ScannerMatched:   input.ScannerMatched,
		PolicySources:    input.PolicySources,
	})
	if err != nil {
		return ContractGateOutput{}, err
	}
	out := ContractGateOutput{
		Verdict:       decision.Verdict,
		LiveVerdict:   decision.LiveVerdict,
		PolicySources: append([]string(nil), decision.PolicySources...),
		WinningSource: decision.WinningSource,
		RuleID:        decision.RuleID,
		Reason:        decision.Reason,
		Drift:         decision.Drift,
		Resolved:      resolved,
	}
	if resolved != nil {
		out.ActiveManifestHash = resolved.ActiveManifestHash
		out.ContractHash = resolved.ContractHash
		out.SelectorID = resolved.SelectorID
		out.ContractGeneration = resolved.ContractGeneration
	}
	return out, nil
}

func buildContractLoader(cfg *config.Config) (*contractruntime.Loader, error) {
	if cfg == nil || !cfg.LearnLock.Enabled {
		return nil, nil
	}
	loader, err := contractruntime.NewLoader(contractruntime.LoaderOptions{
		StoreDir:                 cfg.LearnLock.StoreDir,
		RosterPath:               cfg.LearnLock.RosterPath,
		PinnedRootFingerprint:    cfg.LearnLock.PinnedRootFingerprint,
		PinnedRootMLDSAPublicKey: cfg.LearnLock.PinnedRootMLDSAPublicKey,
		LegacyManifestHash:       cfg.LearnLock.LegacyManifestHash,
		Environment: contract.Environment{
			ID:           cfg.LearnLock.Environment.ID,
			Tenant:       cfg.LearnLock.Environment.Tenant,
			DeploymentID: cfg.LearnLock.Environment.DeploymentID,
		},
		MinSignatures: cfg.LearnLock.EffectiveMinimumSignatures(),
		Mode:          contractruntime.Mode(cfg.LearnLock.EffectiveMode()),
	}, nil)
	if err != nil {
		return nil, fmt.Errorf("contract loader init: %w", err)
	}
	return loader, nil
}

// contractWatchState tracks the single active-manifest watcher bound to the
// currently published contract loader.
type contractWatchState struct {
	mu     sync.Mutex
	ctx    context.Context // process lifecycle context; nil until start
	loader *contractruntime.Loader
	stop   func()

	// started counts watchers armed and active counts watchers still
	// running; reload tests assert the replaced loader's watcher is gone.
	started atomic.Int32
	active  atomic.Int32
}

// syncContractWatcher makes the active-manifest watcher follow whatever
// loader is published: a promoted Learn and Lock manifest then applies live
// without a restart. It is a no-op before the proxy starts (start syncs once
// the lifecycle context exists) and when the published loader is unchanged.
// A replaced loader's watcher is stopped and awaited before the new one
// arms, so a reload leaks neither a goroutine nor an fsnotify handle.
//
// A watcher failure is logged and never clears the loader: the last
// accepted contract stays in force, which is the loader's own fail-closed
// semantics for a rejected or unreadable promote.
func (p *Proxy) syncContractWatcher() {
	st := &p.contractWatch
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.ctx == nil {
		return
	}
	loader := p.currentContractLoader()
	if loader == st.loader && (loader == nil || loader.Watching()) {
		return
	}
	if st.stop != nil {
		st.stop()
		st.stop = nil
	}
	st.loader = loader
	if loader == nil {
		return
	}
	stop, err := loader.StartWatch(st.ctx, p.logContractWatchError)
	if err != nil {
		p.logContractWatchError(fmt.Errorf("active manifest watcher not running, keeping last accepted contract: %w", err))
		// Forget the loader so the next sync (start or reload) retries the
		// watch instead of treating this loader as already watched.
		st.loader = nil
		return
	}
	st.started.Add(1)
	st.active.Add(1)
	var once sync.Once
	st.stop = func() {
		stop()
		once.Do(func() { st.active.Add(-1) })
	}
}

func (p *Proxy) logContractWatchError(err error) {
	if p.logger == nil || err == nil {
		return
	}
	p.logger.LogError(audit.NewMethodLogContext("CONTRACT_WATCH"), err)
}

// startContractWatcher records the lifecycle context and starts the watcher.
func (p *Proxy) startContractWatcher(ctx context.Context) {
	p.contractWatch.mu.Lock()
	p.contractWatch.ctx = ctx
	p.contractWatch.mu.Unlock()
	p.syncContractWatcher()
}

// stopContractWatcher stops the active watcher and forbids a later sync from
// starting another (used on Close).
func (p *Proxy) stopContractWatcher() {
	st := &p.contractWatch
	st.mu.Lock()
	defer st.mu.Unlock()
	st.ctx = nil
	if st.stop != nil {
		st.stop()
		st.stop = nil
	}
	st.loader = nil
}

func (p *Proxy) currentContractLoader() *contractruntime.Loader {
	return p.contractLoaderPtr.Load()
}

func withContractReceipt(gate ContractGateOutput, opts receipt.EmitOpts) receipt.EmitOpts {
	if !gate.HasContractContext() {
		return opts
	}
	opts.ContractWinningSource = gate.WinningSource
	opts.ContractLiveVerdict = gate.LiveVerdict
	opts.ContractPolicySources = append([]string(nil), gate.PolicySources...)
	opts.ContractRuleID = gate.RuleID
	opts.ActiveManifestHash = gate.ActiveManifestHash
	opts.ContractHash = gate.ContractHash
	opts.ContractSelectorID = gate.SelectorID
	opts.ContractGeneration = gate.ContractGeneration
	return opts
}

func (gate ContractGateOutput) HasContractContext() bool {
	return gate.Resolved != nil || gate.ActiveManifestHash != "" || gate.ContractHash != ""
}

func contractBlockInfo(reason string) (blockreason.Info, bool) {
	switch reason {
	case contractDefaultDenyReason,
		contractEnforceDefaultReason,
		contractNonDefaultPortReason,
		contractInvalidPathReason,
		contractObservedOnlyReason:
		// The contract gate reports critical refusals. The remedy depends
		// on the reason, including path correction for an invalid path.
		code := blockreason.Reason(reason)
		return blockreason.Info{
			Reason:   code,
			Severity: blockreason.SeverityCritical,
			Retry:    blockreason.RetryFor(code),
			Layer:    blockLayerContract,
		}, true
	default:
		return blockreason.Info{}, false
	}
}

func gateBlockedInfo(gate ContractGateOutput) blockreason.Info {
	if gate.Reason == killSwitchActiveReason || gate.WinningSource == contractruntime.WinningSourceKillSwitch {
		return blockInfoFor(blockreason.KillSwitchActive, "kill_switch")
	}
	if gate.WinningSource == contractruntime.WinningSourceScanner {
		return blockInfoFor(blockreason.ParseError, "scanner")
	}
	if info, ok := contractBlockInfo(gate.Reason); ok {
		return info
	}
	return blockInfoFor(blockreason.ParseError, blockLayerContract)
}

func gateBlockReason(gate ContractGateOutput) string {
	if gate.Reason != "" {
		return gate.Reason
	}
	return gate.WinningSource
}

func contractEvaluationFailedGate() ContractGateOutput {
	return ContractGateOutput{
		Verdict:       config.ActionBlock,
		LiveVerdict:   config.ActionBlock,
		WinningSource: blockLayerContract,
		Reason:        "contract evaluation failed",
	}
}

func writeGateBlockedError(w http.ResponseWriter, gate ContractGateOutput, body, requestID string) {
	writeBlockedError(w, gateBlockedInfo(gate).WithRequestID(requestID), body, http.StatusForbidden)
}

func writeGateBlockedJSON(w http.ResponseWriter, gate ContractGateOutput, status int, resp FetchResponse, requestID string) {
	writeBlockedJSON(w, gateBlockedInfo(gate).WithRequestID(requestID), status, resp)
}

func scannerVerdictForGate(hasFinding bool) string {
	if hasFinding {
		return config.ActionWarn
	}
	return config.ActionAllow
}

func scannerVerdictForContinuingAction(action string, enforce bool) string {
	switch action {
	case "", config.ActionAllow:
		return config.ActionAllow
	case config.ActionBlock:
		if enforce {
			return config.ActionBlock
		}
		return config.ActionWarn
	default:
		return action
	}
}

// ForwardBlockReceiptInput is the per-request data the forward block-receipt
// helper needs. It collapses the loose arguments forwardBlockReceiptOpts would
// otherwise take.
type ForwardBlockReceiptInput struct {
	ActionID  string
	RequestID string
	Agent     string
	Method    string
	Target    string
	Layer     string
	Pattern   string
	Taint     taintDecision
}

// forwardKillSwitchReceiptOpts assembles the bare receipt for an
// absolute-URI forward request denied by the buildHandler-level kill
// switch. Agent identity is not resolved at that layer (the kill
// switch fires before resolveAgentRuntimeFromRequest), so the receipt
// carries no taint or contract context - the layer + transport + URL
// is enough to keep the audit chain unbroken.
func forwardKillSwitchReceiptOpts(actionID, requestID, method, target string) receipt.EmitOpts {
	return receipt.EmitOpts{
		ActionID:  actionID,
		Verdict:   config.ActionBlock,
		Layer:     "kill_switch",
		Pattern:   killSwitchActiveReason,
		Transport: TransportForward,
		Method:    method,
		Target:    target,
		RequestID: requestID,
	}
}

// forwardBlockReceiptOpts assembles the EmitOpts the forward-proxy block
// paths emit for contract-gate failures and contract-gate denies. Both
// callers stamp the same forward + taint context onto the receipt; the
// helper is unit-testable so the gate-fail branch in handleForwardHTTP
// does not need an integration shape that produces a malformed URL just
// to exercise the receipt fields.
func forwardBlockReceiptOpts(in ForwardBlockReceiptInput) receipt.EmitOpts {
	return receipt.EmitOpts{
		ActionID:            in.ActionID,
		Verdict:             config.ActionBlock,
		Layer:               in.Layer,
		Pattern:             in.Pattern,
		Transport:           TransportForward,
		Method:              in.Method,
		Target:              in.Target,
		RequestID:           in.RequestID,
		Agent:               in.Agent,
		SessionTaintLevel:   in.Taint.Risk.Level.String(),
		SessionContaminated: in.Taint.Risk.Contaminated,
		RecentTaintSources:  in.Taint.Risk.Sources,
		SessionTaskID:       in.Taint.Task.CurrentTaskID,
		SessionTaskLabel:    in.Taint.Task.CurrentTaskLabel,
		AuthorityKind:       in.Taint.Authority.String(),
		TaintDecision:       in.Taint.Result.Decision.String(),
		TaintDecisionReason: in.Taint.Result.Reason,
		TaskOverrideApplied: in.Taint.TaskOverrideApplied,
	}
}
