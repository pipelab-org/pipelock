// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"

	"github.com/luckyPipewrench/pipelock/internal/blockreason"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/contract"
	contractruntime "github.com/luckyPipewrench/pipelock/internal/contract/runtime"
	"github.com/luckyPipewrench/pipelock/internal/decide"
	"github.com/luckyPipewrench/pipelock/internal/egressobserve"
	"github.com/luckyPipewrench/pipelock/internal/mcp/policy"
	"github.com/luckyPipewrench/pipelock/internal/metrics"
	"github.com/luckyPipewrench/pipelock/internal/receipt"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

const (
	mcpContractURLAction = "mcp_upstream"
)

type mcpContractGateOutput struct {
	upstreamDenial     mcpDenialAudit
	upstreamURLReason  blockreason.Reason
	Verdict            string
	LiveVerdict        string
	PolicySources      []string
	WinningSource      string
	RuleID             string
	Reason             string
	Resolved           *contractruntime.ResolvedContract
	ActiveManifestHash string
	ContractHash       string
	SelectorID         string
	ContractGeneration uint64
}

// NewContractLoaderFromConfig builds the live-lock loader used by standalone
// MCP proxy invocations. Long-lived `pipelock run` listeners receive a loader
// pointer from the shared HTTP proxy instead so hot reload stays atomic.
func NewContractLoaderFromConfig(cfg *config.Config) (*contractruntime.Loader, error) {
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

func evaluateMCPUpstreamGate(ctx context.Context, upstreamURL string, opts MCPProxyOpts) (mcpContractGateOutput, error) {
	return evaluateMCPUpstreamGateForMethod(ctx, upstreamURL, http.MethodPost, opts)
}

type mcpUpstreamRateCheck struct {
	reservation     *scanner.RateReservation
	mintReservation bool
}

func evaluateMCPUpstreamGateForMethod(ctx context.Context, upstreamURL, method string, opts MCPProxyOpts) (out mcpContractGateOutput, err error) {
	out, _, err = evaluateMCPUpstreamGateWithRate(ctx, upstreamURL, method, opts, mcpUpstreamRateCheck{})
	return out, err
}

func evaluateMCPUpstreamGateWithRate(ctx context.Context, upstreamURL, method string, opts MCPProxyOpts, rate mcpUpstreamRateCheck) (out mcpContractGateOutput, minted *scanner.RateReservation, err error) {
	loader := opts.contractLoader()
	gateURL := mcpUpstreamGateURL(upstreamURL)
	var scanResult scanner.Result
	var scannerVerdict string
	var scannerMatched bool
	// Keep the winning URL check for audit and client reporting only.
	defer func() {
		if err == nil && out.Verdict == config.ActionBlock && out.WinningSource == contractruntime.WinningSourceScanner && scannerMatched {
			out.upstreamURLReason = decide.URLBlockReason(scanResult)
			out.upstreamDenial = mcpInputBlockAudit(InputVerdict{URLFindings: []scanner.Result{scanResult}})
		}
	}()

	sc := opts.scanner()
	if sc == nil {
		opts.egress.markIncomplete()
		if loader != nil && loader.Current() != nil {
			return mcpContractGateOutput{}, nil, fmt.Errorf("scanner unavailable")
		}
		return mcpContractGateOutput{
			Verdict:       config.ActionAllow,
			LiveVerdict:   config.ActionAllow,
			PolicySources: []string{contractruntime.PolicySourceScanner},
			WinningSource: contractruntime.WinningSourceScanner,
		}, nil, nil
	}
	hasLoader := loader != nil && loader.Current() != nil
	upstreamCheck := opts.Metrics.BeginEgressCheck()
	scanLiveLockUpstream := func() scanner.Result {
		if rate.reservation != nil {
			return sc.ScanWithReservation(ctx, gateURL, rate.reservation)
		}
		if rate.mintReservation {
			var res scanner.Result
			res, minted = sc.ScanConnect(ctx, gateURL)
			return res
		}
		return sc.Scan(ctx, gateURL)
	}
	// Live-lock deployments intentionally keep the full sc.Scan security
	// floor so signed contract rules cannot bypass allowlist, blocklist,
	// rate-limit, or private-address SSRF checks (operators opt private
	// upstreams in via ssrf.ip_allowlist). Without an active loader, use
	// ScanMCPUpstream to enforce URL DLP and the cloud-metadata hard floor.
	if hasLoader {
		scanResult = scanLiveLockUpstream()
	} else {
		scanResult = sc.ScanMCPUpstream(ctx, gateURL)
		// Reconcile first live-lock manifest activation before observing
		// or authorizing the upstream: if a previously empty loader
		// published its first active set while ScanMCPUpstream ran, upgrade
		// to the full live-lock scanner floor.
		if loader != nil && loader.Current() != nil {
			hasLoader = true
			scanResult = scanLiveLockUpstream()
		}
	}
	upstreamStatus := mcpUpstreamEgressStatus(ctx, sc, gateURL, scanResult)
	upstreamCheck.Finish(upstreamStatus)
	opts.egress.observe(upstreamSite, upstreamStatus, nil)
	scannerMatched = !scanResult.Allowed
	if scannerMatched {
		scannerVerdict = config.ActionBlock
	} else {
		scannerVerdict = config.ActionAllow
	}
	// The metadata SSRF hard floor applies even when no live-lock
	// contract is configured, and even if DLP matched a secret on a
	// literal cloud metadata URL first. Preserve the historical no-loader
	// allow fallback for other upstream scanner results in this narrow path.
	metadataBlocked := scannerMatched && scanResult.Scanner == scanner.ScannerSSRFMetadata
	if !metadataBlocked && !hasLoader {
		if parsed, parseErr := url.Parse(gateURL); parseErr == nil {
			host := strings.ToLower(parsed.Hostname())
			if ip := scanner.ParseIPLiteral(host); ip != nil && scanner.IsCloudMetadataIP(ip) {
				metadataBlocked = true
				scanResult = scanner.Result{
					Allowed: false,
					Reason:  fmt.Sprintf("SSRF blocked: %s is a cloud metadata endpoint", host),
					Scanner: scanner.ScannerSSRFMetadata,
					Score:   1.0,
				}
				scannerMatched = true
				scannerVerdict = config.ActionBlock
			}
		}
	}
	if metadataBlocked {
		if method == "" {
			method = http.MethodPost
		}
		out, err = evaluateMCPHTTPGate(mcpHTTPGateInput{
			opts:             opts,
			targetURL:        gateURL,
			method:           method,
			effectiveAction:  mcpContractURLAction,
			scannerVerdict:   scannerVerdict,
			scannerMatched:   scannerMatched,
			killSwitchActive: opts.KillSwitch != nil && opts.KillSwitch.IsActive(),
		})
		return out, minted, err
	}
	if !hasLoader {
		return mcpContractGateOutput{
			Verdict:       config.ActionAllow,
			LiveVerdict:   config.ActionAllow,
			PolicySources: []string{contractruntime.PolicySourceScanner},
			WinningSource: contractruntime.WinningSourceScanner,
		}, minted, nil
	}
	if method == "" {
		method = http.MethodPost
	}
	out, err = evaluateMCPHTTPGate(mcpHTTPGateInput{
		opts:             opts,
		targetURL:        gateURL,
		method:           method,
		effectiveAction:  mcpContractURLAction,
		scannerVerdict:   scannerVerdict,
		scannerMatched:   scannerMatched,
		killSwitchActive: opts.KillSwitch != nil && opts.KillSwitch.IsActive(),
	})
	return out, minted, err
}

func mcpUpstreamEgressStatus(ctx context.Context, sc *scanner.Scanner, gateURL string, scanResult scanner.Result) metrics.EgressResult {
	if scanResult.Allowed {
		return egressobserve.URL(scanResult)
	}
	switch scanResult.Scanner {
	case scanner.ScannerDLP, scanner.ScannerCoreDLP, scanner.ScannerContext, scanner.ScannerParser, scanner.ScannerScheme:
		return egressobserve.URL(scanResult)
	}
	// A non-DLP refusal (such as SSRF, allowlist, blocklist, or rate limit)
	// must not misclassify an otherwise verified DLP check as unverified. If
	// DLP already ran in scanResult, derive its status directly; if an earlier
	// stage stopped before DLP, run ScanURLDLP so findings are never missed.
	dlpEvaluated := false
	dlpFired := false
	scanResult.Decisions.Range(func(check, _ string, decision scanner.Decision) {
		if check == scanner.ScannerDLP && decision != scanner.DecisionNotEvaluated {
			dlpEvaluated = true
			dlpFired = decision&scanner.DecisionFired != 0
		}
	})
	if !dlpEvaluated {
		return egressobserve.URL(sc.ScanURLDLP(ctx, gateURL))
	}
	limited := scanner.IsURLInspectionLimitResult(scanResult)
	found := scanResult.HasStructuralExemption() || len(scanResult.WarnMatches) > 0 ||
		len(scanResult.CredentialAudienceAllows) > 0 || len(scanResult.CredentialAudienceMismatches) > 0 ||
		(!limited && dlpFired)
	return egressobserve.Result(found, limited)
}

func mcpUpstreamGateURL(upstreamURL string) string {
	parsed, err := url.Parse(upstreamURL)
	if err != nil {
		return upstreamURL
	}
	switch strings.ToLower(parsed.Scheme) {
	case "ws":
		parsed.Scheme = "http"
	case "wss":
		parsed.Scheme = "https"
	}
	return parsed.String()
}

type mcpHTTPGateInput struct {
	opts             MCPProxyOpts
	targetURL        string
	method           string
	effectiveAction  string
	scannerVerdict   string
	scannerMatched   bool
	killSwitchActive bool
}

func evaluateMCPHTTPGate(input mcpHTTPGateInput) (mcpContractGateOutput, error) {
	scannerVerdict := input.scannerVerdict
	if scannerVerdict == "" {
		scannerVerdict = config.ActionBlock
	}
	fallback := mcpContractGateOutput{
		Verdict:       scannerVerdict,
		LiveVerdict:   scannerVerdict,
		PolicySources: []string{contractruntime.PolicySourceScanner},
		WinningSource: contractruntime.WinningSourceScanner,
	}
	loader := input.opts.contractLoader()
	if loader == nil {
		return fallback, nil
	}
	active := loader.Current()
	if active == nil {
		return fallback, nil
	}
	var resolved *contractruntime.ResolvedContract
	if pin, ok := active.Resolve(mcpContractAgent(input.opts)); ok {
		resolved = pin
	}
	decision, err := contractruntime.EvaluateHTTP(contractruntime.EvaluateOptions{
		Resolved: resolved,
		Request: contractruntime.HTTPRequest{
			URL:             input.targetURL,
			Method:          input.method,
			EffectiveAction: input.effectiveAction,
		},
		Mode:             loader.Mode(),
		KillSwitchActive: input.killSwitchActive,
		ScannerVerdict:   scannerVerdict,
		ScannerMatched:   input.scannerMatched,
		PolicySources:    []string{contractruntime.PolicySourceScanner},
	})
	if err != nil {
		return mcpContractGateOutput{}, err
	}
	return mcpGateFromDecision(decision, resolved), nil
}

func evaluateMCPToolGate(frame MCPFrame, scannerVerdict string, scannerMatched bool, opts MCPProxyOpts) (mcpContractGateOutput, error) {
	callableName := mcpFrameCollisionSafeCallableIdentity(frame, frame.Method)
	if callableName == "" {
		// Live-lock contracts scope execution-time callables. Non-A2A MCP
		// protocol frames remain under the scanner, policy, taint, and
		// tool-list gates.
		return mcpContractGateOutput{Verdict: scannerVerdict, LiveVerdict: scannerVerdict}, nil
	}
	if scannerVerdict == "" {
		scannerVerdict = config.ActionBlock
	}
	fallback := mcpContractGateOutput{
		Verdict:       scannerVerdict,
		LiveVerdict:   scannerVerdict,
		PolicySources: []string{contractruntime.PolicySourceScanner},
		WinningSource: contractruntime.WinningSourceScanner,
	}
	loader := opts.contractLoader()
	if loader == nil {
		return fallback, nil
	}
	active := loader.Current()
	if active == nil {
		return fallback, nil
	}
	var resolved *contractruntime.ResolvedContract
	if pin, ok := active.Resolve(mcpContractAgent(opts)); ok {
		resolved = pin
	}
	decision, err := contractruntime.EvaluateMCP(contractruntime.EvaluateMCPOptions{
		Resolved: resolved,
		Request: contractruntime.MCPRequest{
			Server:   mcpContractServer(opts, ""),
			ToolName: callableName,
			ToolArgs: mcpToolArgsMap(json.RawMessage(mcpFrameCallableArgs(frame))),
		},
		Mode:             loader.Mode(),
		KillSwitchActive: opts.KillSwitch != nil && opts.KillSwitch.IsActive(),
		ScannerVerdict:   scannerVerdict,
		ScannerMatched:   scannerMatched,
		PolicySources:    []string{contractruntime.PolicySourceScanner},
	})
	if err != nil {
		return mcpContractGateOutput{}, err
	}
	return mcpGateFromDecision(decision, resolved), nil
}

func mcpGateFromDecision(decision contractruntime.Decision, resolved *contractruntime.ResolvedContract) mcpContractGateOutput {
	out := mcpContractGateOutput{
		Verdict:       decision.Verdict,
		LiveVerdict:   decision.LiveVerdict,
		PolicySources: append([]string(nil), decision.PolicySources...),
		WinningSource: decision.WinningSource,
		RuleID:        decision.RuleID,
		Reason:        decision.Reason,
		Resolved:      resolved,
	}
	if resolved != nil {
		out.ActiveManifestHash = resolved.ActiveManifestHash
		out.ContractHash = resolved.ContractHash
		out.SelectorID = resolved.SelectorID
		out.ContractGeneration = resolved.ContractGeneration
	}
	return out
}

func mcpContractAgent(opts MCPProxyOpts) string {
	agent := strings.TrimSpace(opts.ContractAgent)
	if agent == "" {
		return "_default"
	}
	return agent
}

func mcpContractServer(opts MCPProxyOpts, fallback string) string {
	if server := strings.TrimSpace(opts.ContractServer); server != "" {
		return server
	}
	if fallback != "" {
		return fallback
	}
	return "_default"
}

func mcpContractServerFromUpstream(upstreamURL string) string {
	u, err := url.Parse(upstreamURL)
	if err == nil && u.Hostname() != "" {
		return u.Hostname()
	}
	return strings.TrimSpace(upstreamURL)
}

func mcpContractServerFromCommand(command []string) string {
	if len(command) == 0 {
		return ""
	}
	name := filepath.Base(command[0])
	if name == "." || name == string(filepath.Separator) {
		return command[0]
	}
	return name
}

func mcpToolArgsMap(raw json.RawMessage) map[string]any {
	if len(raw) == 0 {
		return map[string]any{}
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var args map[string]any
	if err := dec.Decode(&args); err != nil || args == nil {
		return map[string]any{}
	}
	return args
}

func mcpContractBlockRequest(id json.RawMessage, gate mcpContractGateOutput, fallbackMessage string) BlockedRequest {
	reason := mcpContractBlockReason(gate)
	data, _ := json.Marshal(map[string]any{
		"block_reason":      string(reason),
		"contract_reason":   gate.Reason,
		"winning_source":    gate.WinningSource,
		"rule_id":           gate.RuleID,
		"live_verdict":      gate.LiveVerdict,
		"policy_sources":    gate.PolicySources,
		"contract_hash":     gate.ContractHash,
		"contract_selector": gate.SelectorID,
	})
	message := "pipelock: request blocked by live-lock contract"
	if fallbackMessage != "" {
		message = fallbackMessage
	}
	return BlockedRequest{
		ID:             id,
		IsNotification: isRPCNotification(id),
		LogMessage:     message,
		ErrorCode:      -32006,
		ErrorMessage:   message,
		ErrorData:      data,
	}
}

func ptrMCPBlockedRequest(br BlockedRequest) *BlockedRequest {
	return &br
}

func mcpScannerBlockReason(verdict InputVerdict, policyVerdict policy.Verdict, chainMatched bool) blockreason.Reason {
	switch {
	case len(verdict.Matches) > 0:
		return blockreason.DLPMatch
	case len(verdict.Inject) > 0:
		return blockreason.PromptInjection
	case len(verdict.URLFindings) > 0:
		return decide.URLBlockReason(verdict.URLFindings[0])
	case policyVerdict.Matched:
		return blockreason.ToolPolicyDeny
	case chainMatched:
		return blockreason.ToolChainBlocked
	default:
		return blockreason.ParseError
	}
}

func mcpBlockReasonData(reason blockreason.Reason) json.RawMessage {
	data, _ := json.Marshal(map[string]any{
		"block_reason": string(reason),
	})
	return data
}

func mcpContractBlockReason(gate mcpContractGateOutput) blockreason.Reason {
	if gate.WinningSource == contractruntime.WinningSourceKillSwitch || gate.Reason == string(blockreason.KillSwitchActive) {
		return blockreason.KillSwitchActive
	}
	if gate.WinningSource == contractruntime.WinningSourceScanner {
		// Other upstream scanner refusals, including private addresses,
		// retain the documented fallback.
		if gate.upstreamURLReason == blockreason.DomainNotAllowed {
			return gate.upstreamURLReason
		}
		return blockreason.ParseError
	}
	if reason, ok := contractruntime.BlockReasonForDecision(gate.Reason); ok {
		return reason
	}
	if gate.WinningSource == contractruntime.WinningSourceContract {
		return blockreason.ContractDefaultDeny
	}
	return blockreason.ParseError
}

// Receipt attribution for calls the live upstream contract gate refuses. The
// layer matches the listener's contract block decision; the reasons separate a
// denial from a gate that could not be evaluated.
const (
	mcpContractReceiptLayer           = "mcp_contract"
	mcpContractDeniedReason           = "contract_upstream_denied"
	mcpContractEvaluationFailedReason = "contract_upstream_evaluation_failed"
)

func mcpWithContractReceipt(opts receipt.EmitOpts, gate mcpContractGateOutput) receipt.EmitOpts {
	if gate.Resolved == nil && gate.ActiveManifestHash == "" && gate.ContractHash == "" {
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
