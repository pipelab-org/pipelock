// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/decide"
	"github.com/luckyPipewrench/pipelock/internal/mcp/policy"
	"github.com/luckyPipewrench/pipelock/internal/mcp/tools"
	"github.com/luckyPipewrench/pipelock/internal/redact"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
	"github.com/luckyPipewrench/pipelock/internal/session"
)

// observeCrossAgentEmit records cross-agent taint propagation when a
// contaminated session emits over an MCP/A2A boundary, folding the escalation
// request into eval. The cross_agent taint source (evidence) is appended in
// place so a later gate's taint snapshot — and any receipt built from it —
// carries it. The adaptive escalation signal itself is recorded by the caller,
// which owns the EscalationParams.
func observeCrossAgentEmit(eval *MCPInputEvaluation, opts MCPProxyOpts, boundary session.CrossAgentBoundary) {
	eval.CrossAgentObservation = decide.ObserveCrossAgentContamination(opts.Rec, opts.taintCfg(), boundary)
	eval.CrossAgentEscalate = eval.CrossAgentObservation.ShouldEscalate
}

// BlockingGate values identifying which inbound gate short-circuited.
// Callers switch on these to build per-gate block dispatch responses.
const (
	blockingGateA2ABody        = "a2a_body"
	blockingGateAirlockHard    = "airlock_hard"
	blockingGateAirlockMissing = "airlock_unavailable"
	blockingGateDoW            = "dow"
	blockingGateFrozenTool     = "frozen_tool"
	blockingGateToolDefinition = "tool_definition_refused"
	blockingGateChain          = "chain"
	blockingGateParseError     = "parse_error"
	blockingGateTaintBlock     = "taint_block"
	blockingGateTaintAskDenied = "taint_ask_denied"
)

const (
	mcpAirlockHardReason        = "hard airlock blocks MCP tools/call"
	mcpAirlockDrainReason       = "drain airlock blocks MCP tools/call"
	mcpAirlockUnavailableReason = "airlock tier unavailable for MCP tools/call"
	mcpAirlockInvalidReason     = "invalid airlock tier blocks MCP tools/call"
	mcpAirlockTierUnavailable   = "unavailable"
	mcpAirlockTierInvalid       = "invalid"
)

const (
	dowMissingTrustedSessionReason      = "subject identified below the minimum trust grade for denial-of-wallet enforcement"
	dowMissingTrustedSessionBudget      = "subject_identity"
	dowMissingEnforcementIdentityReason = "callable identity missing for denial-of-wallet enforcement"
	dowMissingEnforcementIdentityBudget = "callable_identity"
)

// BindingReason values populated by the stdio gate helper when a
// session binding violation fires. Callers switch on these to emit
// the right per-reason diagnostic log.
const (
	bindingReasonBatchRequest    = "session_binding:batch_request"
	bindingReasonMissingToolName = "session_binding:missing_tool_name"
	bindingReasonNoBaseline      = "session_binding:no_baseline"
	bindingReasonUnknownTool     = "session_binding:unknown_tool"
)

func frameParseErrFailsClosed(err error) bool {
	if err == nil {
		return false
	}
	// These parser errors can change the callable identity or params view
	// between policy and upstream parsers. Treat them as non-configurable
	// parse-error blocks even when content scanning is disabled.
	var block *redact.BlockError
	return errors.Is(err, ErrInvalidMethodType) || errors.As(err, &block)
}

// messageParseRefusalReason names a parse failure without the parser's details, which
// quote the message. A refusal goes to the log, the receipt and the agent, so neither a
// request nor a server may put its own text there.
func messageParseRefusalReason(err error) string {
	switch {
	case redact.IsDuplicateKeyBlock(err):
		return "duplicate JSON object key"
	case errors.Is(err, ErrInvalidMethodType):
		return ErrInvalidMethodType.Error()
	default:
		return "invalid JSON"
	}
}

// MCPInputEvaluation aggregates the outputs of the configured inbound
// gates for one MCP request. EvaluateMCPInputGates populates the
// struct in a single pass; callers consume it to merge per-gate
// actions into an effective verdict, dispatch block / warn / forward,
// record adaptive signals, and emit receipts.
//
// Zero-value fields mean the gate did not run (its config was nil or
// an earlier gate short-circuited). BlockingGate names the first gate
// that issued a block-level verdict; empty means every configured
// gate ran through. An empty BlockingGate does not mean "clean" -- the
// caller may still find reasons to warn or merge non-clean content
// with matched policy.
//
// Short-circuit semantics mirror the pre-refactor callers exactly.
// On the first block verdict EvaluateMCPInputGates returns and the
// remaining gates do not run. This preserves the stateful-gate
// ordering contract: chain detection reads session state mutated by
// DoW; taint reads session state potentially mutated by chain.
type MCPInputEvaluation struct {
	// BlockingGate names the first gate that returned a block-level
	// verdict, or empty when every configured gate ran through.
	// Values: "a2a_body", "airlock_hard", "airlock_unavailable", "dow", "chain", "parse_error",
	// "taint_block", "taint_ask_denied". Callers use this as a
	// log-framing key; block dispatch reads the per-gate fields
	// below for the specific reason / code / message shape.
	BlockingGate string

	// ContentVerdict is the ScanRequest output. Always populated
	// because content scan is the first gate.
	ContentVerdict InputVerdict

	// AirlockTier is the bounded tier or synthetic state used for audit and
	// metrics attribution when the airlock gate contains a tools/call request.
	AirlockTier string
	// AirlockReason distinguishes a hard-tier denial from a fail-closed
	// denial when an enabled airlock's per-session tier is unavailable.
	AirlockReason string

	// A2AResult is populated when a2aCfg is non-nil and enabled and
	// the method matches IsA2AMethod. A2AResult.Clean is true when
	// no findings were produced.
	A2AResult A2AScanResult

	// A2AEffectiveAction is the action A2AResult resolved to (empty
	// when A2A did not run or the result was clean). Held separately
	// so the caller can fold an A2A warn into the effective action
	// merge alongside content and policy verdicts when no gate
	// blocked.
	A2AEffectiveAction string

	// EnforcementIdentity is the per-action key used by DoW and
	// chain detection: raw tool name for ordinary tools/call, escaped
	// tool identity for reserved-prefix tools/call, or the namespaced
	// A2A method identity for A2A methods.
	EnforcementIdentity string

	// DoW fields are populated when DoWCheck is non-nil and the
	// message is a tools/call with a non-empty ToolCallName or an
	// A2A method with a baseline identity.
	DoWAllowed    bool
	DoWAction     string
	DoWReason     string
	DoWBudgetType string

	// PolicyVerdict is populated when policyCfg is non-nil.
	PolicyVerdict policy.Verdict

	// Chain fields are populated when chainMatcher is non-nil and
	// the message is a tools/call with a non-empty ToolCallName or
	// an A2A method with a baseline identity.
	// Note that chainMatcher.Record mutates session chain state on
	// every call; the gate ordering after DoW preserves the
	// pre-refactor contract that DoW-block messages do not leave a
	// chain trace.
	ChainMatched     bool
	ChainPatternName string
	ChainSeverity    string
	ChainAction      string
	ChainReason      string

	// TaintDecision is populated when the message is a tools/call or
	// A2A method. The taint evaluator reads session state potentially
	// mutated by earlier gates which is why it runs last.
	TaintDecision taintDecision

	// TaintAuditDecision preserves the raw policy result before refusal
	// formatting. TaintAuditDecisionSet is true when the decision should
	// be logged by the caller.
	TaintAuditDecision    taintDecision
	TaintAuditDecisionSet bool

	// BindingAction is the session-binding action ("block" or "warn")
	// when a binding violation was detected. Empty when binding did not
	// fire.
	BindingAction string

	// BindingReason names the binding violation:
	// "session_binding:batch_request" (batch with binding active),
	// "session_binding:missing_tool_name" (tools/call without
	// params.name), "session_binding:no_baseline" (tools/call or A2A
	// method before a baseline was established),
	// "session_binding:unknown_tool" (tools/call or A2A method not in
	// the session baseline). Empty when binding did not fire.
	BindingReason string

	DefinitionRefusal tools.DefinitionRefusal

	// FrozenToolName is the tool name that tripped the stdio frozen
	// tool gate. Empty when the gate did not run or did not block.
	FrozenToolName string

	// CrossAgentEscalate is true when a contaminated session emitted across
	// an agent boundary (A2A request or MCP tools/call) at hostile taint
	// level, or when contamination state was indeterminate (fail-closed). The
	// caller scores only an enforced denial or indeterminate state; the
	// cross_agent taint source (evidence) is already appended in-gate so the
	// taint snapshot and any receipt carry it.
	CrossAgentEscalate    bool
	CrossAgentObservation decide.CrossAgentResult
}

// otherGatesNeutral reports that no gate outside the request's content and
// tool-policy verdicts gives a refusal a reason to score. A gate whose action
// is warn is an observation that adds no points alone, so it adds none beside
// a refusal that adds none either. Every other gate action, including an
// unrecognized one, keeps the refusal scored.
func (e MCPInputEvaluation) otherGatesNeutral(baselineAction string) bool {
	observedOnly := func(action string) bool { return action == "" || action == config.ActionWarn }
	return e.BlockingGate == "" && observedOnly(e.BindingAction) && observedOnly(e.ChainAction) &&
		observedOnly(baselineAction) && (e.DoWAllowed || observedOnly(e.DoWAction)) &&
		!e.TaintAuditDecisionSet && !e.CrossAgentEscalate
}

// plainToolPolicyRefusal recognizes a completed rule block with no other
// enforced finding. Use the final content verdict so redacted DLP evidence
// still counts.
func (e MCPInputEvaluation) plainToolPolicyRefusal(content InputVerdict, scoringAction, baselineAction string) bool {
	return e.PolicyVerdict.RuleDecision && e.PolicyVerdict.Action == config.ActionBlock &&
		scoringAction == config.ActionBlock && content.Clean &&
		e.A2AEffectiveAction == "" && e.otherGatesNeutral(baselineAction)
}

// neutralInputRefusal reports a refusal whose every cause must leave the
// session score alone: a plain tool-policy rule decision (DR-481), wording in
// the request (DR-489, DR-490), or both. The request is still refused. Any
// independent gate, secret, URL, address or incomplete-inspection finding
// keeps the refusal scored.
func (e MCPInputEvaluation) neutralInputRefusal(content InputVerdict, scoringAction, baselineAction string) bool {
	if e.plainToolPolicyRefusal(content, scoringAction, baselineAction) {
		return true
	}
	if !content.IsWordingOnly() || !e.otherGatesNeutral(baselineAction) ||
		(e.A2AEffectiveAction != "" && !e.A2AResult.IsWordingOnly()) {
		return false
	}
	// An observation only leaves an enforced wording refusal alone. When the
	// refusal is a warning raised by an escalated session, the observation is
	// part of that warning and must still interrupt the clean-request streak.
	if scoringAction == config.ActionWarn &&
		(e.BindingAction != "" || e.ChainAction != "" || baselineAction != "" || (!e.DoWAllowed && e.DoWAction != "")) {
		return false
	}
	if !e.PolicyVerdict.Matched {
		return true
	}
	return e.PolicyVerdict.RuleDecision &&
		(e.PolicyVerdict.Action == config.ActionBlock || e.PolicyVerdict.Action == config.ActionWarn)
}

// a2aWordingOnlyRefusal reports an A2A refusal caused only by wording: the
// A2A scan found wording alone and the general content scan of the same
// request found nothing else, such as an address or secret.
func (e MCPInputEvaluation) a2aWordingOnlyRefusal() bool {
	return e.A2AResult.IsWordingOnly() && (e.ContentVerdict.Clean || e.ContentVerdict.IsWordingOnly())
}

func applyMCPAirlockGate(opts MCPProxyOpts, eval *MCPInputEvaluation, method string) bool {
	if method != methodToolsCall {
		return false
	}
	// An explicitly DISABLED airlock releases containment: the operator turned
	// the control off and tool calls resume. A nil config is deliberately NOT
	// treated the same way here. Nil means no airlock configuration is
	// currently reachable, which is not the same statement as "this session is
	// not contained", so a session still carrying a hard or drain tier keeps
	// being denied below. Collapsing nil into disabled would release a
	// contained session the moment its config became unavailable, which is a
	// fail-open on exactly the path containment exists for.
	if cfg := opts.airlockCfg(); cfg != nil && !cfg.Enabled {
		return false
	}
	tier, available := session.AirlockTier(opts.Rec)
	if !available {
		// No tier to read. With no configuration either there is nothing to
		// enforce, so allow. With configuration present an unreadable tier is
		// an unknown state and must fail closed.
		cfg := opts.airlockCfg()
		if cfg == nil || !cfg.Enabled {
			return false
		}
		eval.AirlockTier = mcpAirlockTierUnavailable
		eval.AirlockReason = mcpAirlockUnavailableReason
		eval.BlockingGate = blockingGateAirlockMissing
		return true
	}
	switch tier {
	case "", config.AirlockTierNone, config.AirlockTierSoft:
		return false
	case config.AirlockTierHard:
		eval.AirlockReason = mcpAirlockHardReason
	case config.AirlockTierDrain:
		eval.AirlockReason = mcpAirlockDrainReason
	default:
		eval.AirlockTier = mcpAirlockTierInvalid
		eval.AirlockReason = fmt.Sprintf("%s: %q", mcpAirlockInvalidReason, tier)
		eval.BlockingGate = blockingGateAirlockMissing
		return true
	}
	eval.AirlockTier = tier
	eval.BlockingGate = blockingGateAirlockHard
	return true
}

func mcpAirlockBlockMessage(eval MCPInputEvaluation) string {
	if eval.AirlockReason == mcpAirlockDrainReason {
		return "pipelock: tool call blocked by drain airlock"
	}
	if eval.BlockingGate == blockingGateAirlockMissing {
		if eval.AirlockTier == mcpAirlockTierInvalid {
			return "pipelock: tool call blocked because the airlock tier is invalid"
		}
		return "pipelock: tool call blocked because the airlock tier is unavailable"
	}
	return "pipelock: tool call blocked by hard airlock"
}

func mcpFrameEnforcementIdentity(frame MCPFrame, method string) string {
	// The DoW/chain/budget enforcement identity is the collision-safe callable
	// identity: a tool literally named with a reserved prefix (a2a:/tool:) is
	// namespaced away from A2A method identities, while ordinary tool names stay
	// raw so existing raw-name budget/chain configs keep matching (no fail-open).
	return mcpFrameCollisionSafeCallableIdentity(frame, method)
}

func mcpFrameCollisionSafeCallableIdentity(frame MCPFrame, method string) string {
	if frame.IsToolsCall() {
		return collisionSafeToolCallableIdentity(frame.ToolCallName)
	}
	if method == "" {
		method = frame.Method
	}
	return a2aBaselineIdentity(method)
}

func collisionSafeToolCallableIdentity(toolName string) string {
	toolName = strings.TrimSpace(toolName)
	if toolName == "" {
		return ""
	}
	if strings.HasPrefix(toolName, a2aBaselineIdentityPrefix) || strings.HasPrefix(toolName, toolBaselineIdentityPrefix) {
		return toolBaselineIdentity(toolName)
	}
	return toolName
}

func mcpFrameCallableArgs(frame MCPFrame) string {
	if frame.IsToolsCall() {
		return string(frame.Args)
	}
	params := mcpFrameParams(frame)
	if len(params) == 0 {
		return ""
	}
	return string(params)
}

func mcpFrameParams(frame MCPFrame) json.RawMessage {
	var decoded struct {
		Params json.RawMessage `json:"params"`
	}
	if err := json.Unmarshal(frame.Raw, &decoded); err != nil {
		return nil
	}
	if len(decoded.Params) == 0 || string(decoded.Params) == "null" {
		return nil
	}
	return decoded.Params
}

// applyDoWGate evaluates the denial-of-wallet gate and records the outcome on
// eval, reporting whether the caller must stop and return immediately.
//
// The HTTP and stdio gates share this rather than each carrying a copy. The
// trusted-session branch is a fail-closed security decision, and when the same
// decision exists twice a change applied to one copy leaves the other surface
// open with nothing to catch it.
func applyDoWGate(opts MCPProxyOpts, eval *MCPInputEvaluation, enforcementIdentity string, frame MCPFrame, msg []byte) bool {
	if opts.DoWCheck == nil {
		return false
	}
	if !opts.dowEnabled() {
		return false
	}
	if enforcementIdentity == "" {
		// Handshake and inventory methods have no callable identity by
		// design. DoW bills tools/call and A2A methods; blocking
		// initialize here would refuse the session handshake.
		if !dowRequiresCallableIdentity(frame, eval) {
			return false
		}
		eval.DoWAllowed = false
		eval.DoWAction = config.ActionBlock
		eval.DoWReason = dowMissingEnforcementIdentityReason
		eval.DoWBudgetType = dowMissingEnforcementIdentityBudget
		eval.BlockingGate = blockingGateDoW
		return true
	}
	subjectKey := opts.DoWSubjectKey
	if opts.DoWEnforceSubjectTrust && subjectKey == "" {
		eval.DoWAllowed = false
		eval.DoWAction = config.ActionBlock
		eval.DoWReason = dowMissingTrustedSessionReason
		eval.DoWBudgetType = dowMissingTrustedSessionBudget
		eval.BlockingGate = blockingGateDoW
		return true
	}
	allowed, action, reason, budgetType := opts.DoWCheck(subjectKey, enforcementIdentity, mcpFrameDoWArgs(frame, msg))
	eval.DoWAllowed = allowed
	eval.DoWAction = action
	eval.DoWReason = reason
	eval.DoWBudgetType = budgetType
	if !allowed && action == config.ActionBlock {
		eval.BlockingGate = blockingGateDoW
		return true
	}
	return false
}

func dowRequiresCallableIdentity(frame MCPFrame, eval *MCPInputEvaluation) bool {
	if frame.IsToolsCall() || IsA2AMethod(frame.Method) {
		return true
	}
	if eval == nil {
		return false
	}
	return eval.ContentVerdict.Method == methodToolsCall || IsA2AMethod(eval.ContentVerdict.Method)
}

func mcpFrameDoWArgs(frame MCPFrame, msg []byte) string {
	if frame.IsToolsCall() {
		return string(frame.Args)
	}
	return string(msg)
}

type sessionBindingCheck struct {
	Baseline            *tools.ToolBaseline
	UnknownAction       string
	NoBaselineAction    string
	Frame               MCPFrame
	Method              string
	ToolName            string
	EnforcementIdentity string
}

func applyToolDefinitionGate(opts MCPProxyOpts, frame MCPFrame, eval *MCPInputEvaluation) bool {
	if !frame.IsToolsCall() {
		return false
	}
	eval.DefinitionRefusal = opts.toolCfg().RefusalForCall(frame.ToolCallName)
	if eval.DefinitionRefusal == "" {
		return false
	}
	eval.BlockingGate = blockingGateToolDefinition
	return true
}

func evaluateSessionBinding(check sessionBindingCheck) (action, reason string) {
	method := check.Method
	if method == "" {
		method = check.Frame.Method
	}
	isToolCall := method == methodToolsCall
	isA2A := IsA2AMethod(method)
	if !isToolCall && !isA2A {
		return "", ""
	}
	// Gate each decision on its OWN configured action, never on UnknownAction:
	// a pre-baseline block (NoBaselineAction=block) must still fail closed even
	// when UnknownAction is unset.
	if isToolCall && check.ToolName == "" {
		if check.UnknownAction != "" {
			return check.UnknownAction, bindingReasonMissingToolName
		}
		return "", ""
	}
	// A nil baseline is an unavailable inventory, not an absent binding
	// policy. This covers tokenless listener requests, which deliberately do
	// not retain state across requests. Bound clients with a newly allocated
	// empty baseline follow the same configured no-baseline decision below.
	if check.Baseline == nil {
		if check.NoBaselineAction != "" {
			return check.NoBaselineAction, bindingReasonNoBaseline
		}
		return "", ""
	}
	if isA2A {
		// A2A binding is a separate namespace: the MCP tool baseline must not
		// satisfy or downgrade the A2A baseline state, so the no-baseline
		// decision depends only on whether an A2A method baseline exists.
		if !check.Baseline.HasA2AMethodBaseline() {
			if check.NoBaselineAction != "" {
				return check.NoBaselineAction, bindingReasonNoBaseline
			}
			return "", ""
		}
		if !check.Baseline.IsKnownA2AMethod(check.EnforcementIdentity) {
			if check.UnknownAction != "" {
				return check.UnknownAction, bindingReasonUnknownTool
			}
			return "", ""
		}
		return "", ""
	}
	if !check.Baseline.HasBaseline() {
		if check.NoBaselineAction != "" {
			return check.NoBaselineAction, bindingReasonNoBaseline
		}
		return "", ""
	}
	if !check.Baseline.IsKnownTool(check.ToolName) {
		if check.UnknownAction != "" {
			return check.UnknownAction, bindingReasonUnknownTool
		}
		return "", ""
	}
	return "", ""
}

// EvaluateMCPInputGates runs the configured inbound gates for one
// MCP request and returns their aggregated verdict. Each gate is
// nil-safe: the helper skips gates whose config is nil or whose
// preconditions are not met.
//
// Gate execution order (semantic, not cosmetic). Sequence is fixed by
// the code below; see per-gate comments for placement rationale:
//
//   - content scan via ScanRequest. Always runs. Establishes
//     ContentVerdict.ID / Method used by later short-circuit paths.
//   - hard airlock containment for tools/call. Protocol and discovery
//     methods remain available for diagnosis and recovery.
//   - A2A body scan when a2aCfg is enabled and the method matches
//     IsA2AMethod. A block verdict short-circuits the remaining
//     enforcement gates.
//   - denial-of-wallet check for tools/call with a non-empty tool name
//     or A2A method with a baseline identity.
//   - policy check against the full message bytes.
//   - chain detection for tools/call and A2A method identities.
//     Mutates chain-matcher session state; running after DoW preserves
//     the contract that DoW-block messages do not leave a chain trace.
//   - parse-error short-circuit from ContentVerdict.Error. Runs after
//     the stateful gates above so every configured gate contributes
//     its audit signals before the block verdict is emitted.
//   - taint evaluation for tools/call and A2A method identities. Reads
//     session state the earlier gates may have updated. PolicyAsk fails
//     closed immediately without interactive prompting.
//
// Adaptive signal recording, audit logging, and receipt emission
// stay in the caller because those side effects happen at the
// block-dispatch site where the transport-specific response shape
// is built. Lifting them here would hide the transport intent.
//
// scanAction, onParseError, and scanEnabled come from the caller's
// inputCfg; they are parameters rather than opts-derived so the
// helper does not have to duplicate the caller's scan-enable guard.
func EvaluateMCPInputGates(
	ctx context.Context,
	frame MCPFrame,
	msg []byte,
	sessionKey string,
	opts MCPProxyOpts,
	scanAction, onParseError string,
	scanEnabled bool,
) MCPInputEvaluation {
	eval := MCPInputEvaluation{}
	ctx = withEgressMetrics(ctx, opts.Metrics)

	sc := opts.scanner()
	policyCfg := opts.policyCfg()
	chainMatcher := opts.chainMatcher()
	a2aCfg := opts.a2aCfg()

	// content scan.
	if scanEnabled {
		inputCheck := opts.Metrics.BeginEgressCheck()
		eval.ContentVerdict = scanRequestForAgent(ctx, msg, sc, scanAction, onParseError, opts.addressProtectionAgent())
		inputCheck.Finish(mcpInputObservation(eval.ContentVerdict, true))
	} else {
		eval.ContentVerdict = InputVerdict{Clean: true}
		// Always backfill ID / Method from the frame so downstream
		// block paths (adaptive block_all, CEE) can return correct
		// JSON-RPC error responses even when content scanning is
		// disabled.
		eval.ContentVerdict.ID = frame.ID
		eval.ContentVerdict.Method = frame.Method
		// Disabling configurable input scanning must not disable the immutable
		// credential floor. Scan the already-redacted message, retain only core
		// DLP evidence, and leave every configurable finding disabled.
		if sc != nil {
			floorCheck := opts.Metrics.BeginEgressCheck()
			floorVerdict := scanRequestForAgent(ctx, msg, sc, config.ActionWarn, onParseError, opts.addressProtectionAgent())
			floorCheck.Finish(mcpInputObservation(floorVerdict, false))
			if floorVerdict.Error != "" {
				eval.ContentVerdict.Clean = false
				eval.ContentVerdict.Error = floorVerdict.Error
			}
			for _, match := range floorVerdict.Matches {
				if scanner.IsCoreCriticalMatch(match) || scanner.IsHostnameExfilMatch(match) {
					eval.ContentVerdict.Clean = false
					eval.ContentVerdict.Action = config.ActionBlock
					eval.ContentVerdict.Matches = append(eval.ContentVerdict.Matches, match)
				}
			}
			for _, finding := range floorVerdict.URLFindings {
				if scanner.IsCoreCriticalResult(finding) || scanner.IsHostnameExfilResult(finding) {
					eval.ContentVerdict.Clean = false
					eval.ContentVerdict.Action = config.ActionBlock
					eval.ContentVerdict.URLFindings = append(eval.ContentVerdict.URLFindings, finding)
				}
			}
		}
	}
	if frameParseErrFailsClosed(frame.ParseErr) {
		eval.ContentVerdict.ID = frame.ID
		eval.ContentVerdict.Method = frame.Method
		eval.ContentVerdict.Clean = false
		eval.ContentVerdict.Error = messageParseRefusalReason(frame.ParseErr)
	}

	method := eval.ContentVerdict.Method
	if method == "" {
		method = frame.Method
		if eval.ContentVerdict.ID == nil {
			eval.ContentVerdict.ID = frame.ID
		}
	}
	// Airlock containment runs before cross-agent and taint observation. A
	// contained tools/call is denied before it crosses the MCP boundary, so it
	// must not emit evidence for a crossing that never occurred.
	if applyMCPAirlockGate(opts, &eval, method) {
		return eval
	}
	if IsA2AMethod(method) {
		// Cross-agent contamination: a contaminated session emitting an
		// A2A request to a peer agent propagates taint across the boundary.
		// Recorded before the A2A content scan and enforcement gates so the
		// evidence is captured regardless of which later gate short-circuits.
		observeCrossAgentEmit(&eval, opts, session.CrossAgentBoundaryA2ARequest)

		// A2A body scan. Runs before the enforcement gates so an
		// A2A body block short-circuits them.
		if a2aCfg != nil && a2aCfg.Enabled {
			a2aCheck := opts.Metrics.BeginEgressCheck()
			eval.A2AResult = ScanA2ARequestBody(ctx, msg, sc, a2aCfg)
			a2aCheck.Finish(eval.A2AResult.EgressObservation())
			opts.egress.observe(a2aSite, eval.A2AResult.EgressObservation(), eval.A2AResult.DLPFindings)
			if !eval.A2AResult.Clean {
				action := eval.A2AResult.Action
				if action == "" {
					action = a2aCfg.Action
				}
				action = a2aAuditAction(opts.auditMode(), eval.A2AResult, action)
				eval.A2AEffectiveAction = action
				if action == config.ActionBlock {
					eval.BlockingGate = blockingGateA2ABody
					return eval
				}
			}
		}
	}

	// Cross-agent contamination for tools/call. A contaminated session emitting
	// a tool call to a tool/peer agent propagates taint across the MCP boundary.
	// Recorded BEFORE the short-circuiting DoW/binding/policy/chain/taint gates
	// so the cross_agent evidence (and the escalation request the caller acts on)
	// is captured even when a later gate blocks the emit. A2A-method emits are
	// recorded in their own block above for the same reason.
	if frame.IsToolsCall() {
		observeCrossAgentEmit(&eval, opts, session.CrossAgentBoundaryMCPToolCall)
	}

	enforcementIdentity := mcpFrameEnforcementIdentity(frame, eval.ContentVerdict.Method)
	eval.EnforcementIdentity = enforcementIdentity

	// DoW. Applies to tools/call by tool name and to A2A methods by the
	// namespaced method identity.
	if applyToolDefinitionGate(opts, frame, &eval) || applyDoWGate(opts, &eval, enforcementIdentity, frame, msg) {
		return eval
	}

	// session binding. HTTP listener traffic shares a listener-level baseline.
	// tools/call checks the raw tool inventory captured from tools/list. A2A
	// methods check a separate namespaced A2A method inventory so a real MCP
	// tool named "a2a:<method>" cannot satisfy A2A method binding.
	if toolCfg := opts.toolCfg(); toolCfg != nil {
		eval.BindingAction, eval.BindingReason = evaluateSessionBinding(sessionBindingCheck{
			Baseline:            toolCfg.Baseline,
			UnknownAction:       toolCfg.BindingUnknownAction,
			NoBaselineAction:    toolCfg.BindingNoBaselineAction,
			Frame:               frame,
			Method:              eval.ContentVerdict.Method,
			ToolName:            frame.ToolCallName,
			EnforcementIdentity: enforcementIdentity,
		})
	}

	// policy.
	if policyCfg != nil {
		if opts.ListenerDoor != nil {
			eval.PolicyVerdict = policyCfg.CheckDoorRequest(msg, opts.v3DoorIdentity)
		} else {
			eval.PolicyVerdict = policyCfg.CheckRequest(msg)
		}
	}

	// chain. Mutates chain-matcher session state; ordering
	// after DoW preserves the pre-refactor contract that DoW-block
	// messages do not leave a chain trace.
	if chainMatcher != nil && enforcementIdentity != "" {
		cv := chainMatcher.Record(sessionKey, enforcementIdentity, string(msg))
		if cv.Matched {
			eval.ChainMatched = true
			eval.ChainPatternName = cv.PatternName
			eval.ChainSeverity = cv.Severity
			action := chainAuditAction(opts.auditMode(), cv)
			eval.ChainAction = action
			eval.ChainReason = "chain:" + cv.PatternName
			if action == config.ActionBlock {
				eval.BlockingGate = blockingGateChain
				return eval
			}
		}
	}

	// parse-error short-circuit. Runs after the stateful
	// gates so every configured gate contributes its audit signals
	// before the block verdict is emitted. Matches the pre-refactor
	// ordering in scanHTTPInputDecision and ForwardScannedInput.
	if eval.ContentVerdict.Error != "" {
		eval.BlockingGate = blockingGateParseError
		return eval
	}

	// taint. Applies to tools/call and A2A method identities. PolicyAsk fails
	// closed deterministically without interactive prompting.
	taintIdentity := mcpFrameCollisionSafeCallableIdentity(frame, eval.ContentVerdict.Method)
	if taintIdentity != "" || frame.IsToolsCall() {
		// Cross-agent contamination was already observed before the
		// short-circuiting gates above; the cross_agent source is on the
		// session, so the taint snapshot below still carries it as evidence.
		taintOpts := opts
		taintOpts.TaintCfg = opts.taintCfg()
		taintOpts.TaintCfgFn = nil
		eval.TaintDecision = evaluateMCPTaskTaint(taintOpts, taintIdentity, mcpFrameCallableArgs(frame), mcpTaskAction(taintOpts, frame))
		switch eval.TaintDecision.Result.Decision {
		case session.PolicyBlock:
			eval.TaintAuditDecision = eval.TaintDecision
			eval.TaintAuditDecisionSet = true
			eval.BlockingGate = blockingGateTaintBlock
			return eval
		case session.PolicyAsk:
			eval.TaintAuditDecision = eval.TaintDecision
			eval.TaintAuditDecisionSet = true
			if eval.TaintDecision.Result.Reason == session.TaskPermissionRequired {
				resolveMCPTaskApproval(opts, &eval.TaintDecision)
				eval.TaintAuditDecision = eval.TaintDecision
				eval.BlockingGate = blockingGateTaintAskDenied
				return eval
			}
			eval.TaintDecision.approvalUnavailable = true
			eval.TaintDecision.refusalRemedy = session.TaintRemedyConfigScope
			eval.BlockingGate = blockingGateTaintAskDenied
			return eval
		}
	}

	return eval
}

// EvaluateMCPInputGatesStdio is the stdio counterpart to
// EvaluateMCPInputGates. The stdio path preserves gate ordering that
// diverges from the HTTP helper in three intentional ways, captured
// here so a single shared helper does not have to flip behavior on a
// transport switch:
//
//   - policy runs before DoW. HTTP runs policy after DoW; stdio's
//     pre-refactor order placed the policy check ahead of the
//     enforcement gates, so the policy verdict is materialized
//     before DoW or chain can short-circuit.
//   - session binding is two-phase, wrapping DoW. The batch pre-check
//     fires before DoW; the tool-name check fires after. Batches are
//     rejected earlier in the caller, so the pre-check is
//     defense-in-depth -- the helper still populates it so the
//     caller's capture-observe side effect runs identically.
//   - a frozen-tool gate sits between DoW and chain detection. HTTP
//     has no frozen-tool gate; it lives only on the stdio transport
//     to enforce airlock-hard-tier tool snapshots.
//
// Gate execution order (semantic, not cosmetic). Sequence is fixed
// by the code below; see per-gate comments for placement rationale:
//
//   - content scan via ScanRequest. Always runs. Establishes
//     ContentVerdict.ID / Method used by later short-circuit paths.
//   - hard airlock containment for tools/call. Protocol and discovery
//     methods remain available for diagnosis and recovery.
//   - A2A body scan when a2aCfg is enabled and the method matches
//     IsA2AMethod. A block verdict short-circuits the remaining gates.
//   - policy check. Populates PolicyVerdict without short-circuit;
//     the caller folds matched policy into the effective action.
//   - session binding batch pre-check. Populates BindingAction /
//     BindingReason when a batch request is seen with binding
//     active. No short-circuit -- batches are rejected earlier in
//     the caller path.
//   - tool name extraction from the frame for the tools/call gates.
//   - denial-of-wallet check for tools/call with a non-empty tool name
//     or A2A method with a baseline identity. Blocks short-circuit;
//     warns populate DoWAction.
//   - session binding callable check for tools/call and A2A method
//     identities. Overrides the batch pre-check when it fires (missing
//     tool name, no baseline, unknown callable). No short-circuit --
//     the caller folds BindingAction into the effective action merge.
//   - frozen tool enforcement. Short-circuits on a block verdict
//     when the session has a frozen snapshot and the tool is either
//     unparseable or not in the snapshot.
//   - chain detection for tools/call and A2A method identities. Mutates
//     chain-matcher session state; the 1:1 stdio architecture uses the
//     literal "default" session key. Matched patterns populate chain fields;
//     Block-action matches short-circuit.
//   - parse-error short-circuit from ContentVerdict.Error. Runs
//     after the stateful gates so audit signals are recorded before
//     the block verdict is emitted.
//   - taint evaluation for tools/call and A2A method identities. Reads
//     session state the earlier gates may have updated. PolicyAsk fails
//     closed immediately without interactive prompting.
//
// The helper populates MCPInputEvaluation without writing to
// logW, emitting audit logs, recording metrics, or firing
// capture observes. Those side effects stay in the caller at
// the block-dispatch site so the transport-specific response
// shape (JSON-RPC error codes, LogMessage strings) stays in
// the transport layer.
//
// trimmedLine is the caller's bytes.TrimSpace(msg) result,
// threaded through so the helper does not re-trim. The caller
// already computes it for the batch reject earlier in the loop.
func EvaluateMCPInputGatesStdio(
	ctx context.Context,
	frame MCPFrame,
	msg []byte,
	trimmedLine []byte,
	bindingCfg *SessionBindingConfig,
	opts MCPProxyOpts,
	scanAction, onParseError string,
) MCPInputEvaluation {
	return evaluateMCPInputGatesStdio(ctx, frame, msg, trimmedLine, bindingCfg, opts, scanAction, onParseError, true)
}

func evaluateMCPInputGatesStdio(
	ctx context.Context,
	frame MCPFrame,
	msg []byte,
	trimmedLine []byte,
	bindingCfg *SessionBindingConfig,
	opts MCPProxyOpts,
	scanAction, onParseError string,
	scanEnabled bool,
) MCPInputEvaluation {
	eval := MCPInputEvaluation{}
	ctx = withEgressMetrics(ctx, opts.Metrics)

	sc := opts.scanner()
	policyCfg := opts.policyCfg()
	chainMatcher := opts.chainMatcher()
	a2aCfg := opts.a2aCfg()

	// Content scan. Disabled stdio uses the same core-only floor as HTTP and
	// WebSocket so operator-visible enablement semantics do not vary by
	// transport.
	if scanEnabled {
		inputCheck := opts.Metrics.BeginEgressCheck()
		eval.ContentVerdict = scanRequestForAgent(ctx, msg, sc, scanAction, onParseError, opts.addressProtectionAgent())
		inputCheck.Finish(mcpInputObservation(eval.ContentVerdict, true))
	} else {
		eval.ContentVerdict = InputVerdict{Clean: true, ID: frame.ID, Method: frame.Method}
		if sc != nil {
			floorCheck := opts.Metrics.BeginEgressCheck()
			floorVerdict := scanRequestForAgent(ctx, msg, sc, config.ActionWarn, onParseError, opts.addressProtectionAgent())
			floorCheck.Finish(mcpInputObservation(floorVerdict, false))
			if floorVerdict.Error != "" {
				eval.ContentVerdict.Clean = false
				eval.ContentVerdict.Error = floorVerdict.Error
			}
			for _, match := range floorVerdict.Matches {
				if scanner.IsCoreCriticalMatch(match) || scanner.IsHostnameExfilMatch(match) {
					eval.ContentVerdict.Clean = false
					eval.ContentVerdict.Action = config.ActionBlock
					eval.ContentVerdict.Matches = append(eval.ContentVerdict.Matches, match)
				}
			}
			for _, finding := range floorVerdict.URLFindings {
				if scanner.IsCoreCriticalResult(finding) || scanner.IsHostnameExfilResult(finding) {
					eval.ContentVerdict.Clean = false
					eval.ContentVerdict.Action = config.ActionBlock
					eval.ContentVerdict.URLFindings = append(eval.ContentVerdict.URLFindings, finding)
				}
			}
		}
	}
	if frameParseErrFailsClosed(frame.ParseErr) {
		eval.ContentVerdict.ID = frame.ID
		eval.ContentVerdict.Method = frame.Method
		eval.ContentVerdict.Clean = false
		eval.ContentVerdict.Error = messageParseRefusalReason(frame.ParseErr)
	}

	method := eval.ContentVerdict.Method
	if method == "" {
		method = frame.Method
		if eval.ContentVerdict.ID == nil {
			eval.ContentVerdict.ID = frame.ID
		}
	}
	if applyMCPAirlockGate(opts, &eval, method) {
		return eval
	}
	if IsA2AMethod(method) {
		observeCrossAgentEmit(&eval, opts, session.CrossAgentBoundaryA2ARequest)

		if a2aCfg != nil && a2aCfg.Enabled {
			a2aCheck := opts.Metrics.BeginEgressCheck()
			eval.A2AResult = ScanA2ARequestBody(ctx, msg, sc, a2aCfg)
			a2aCheck.Finish(eval.A2AResult.EgressObservation())
			opts.egress.observe(a2aSite, eval.A2AResult.EgressObservation(), eval.A2AResult.DLPFindings)
			if !eval.A2AResult.Clean {
				action := eval.A2AResult.Action
				if action == "" {
					action = a2aCfg.Action
				}
				action = a2aAuditAction(opts.auditMode(), eval.A2AResult, action)
				eval.A2AEffectiveAction = action
				if action == config.ActionBlock {
					eval.BlockingGate = blockingGateA2ABody
					return eval
				}
			}
		}
	}

	// policy. No short-circuit; policy participates in the
	// effective-action merge alongside content scan and binding.
	if policyCfg != nil {
		eval.PolicyVerdict = policyCfg.CheckRequest(msg)
	}

	// session binding batch pre-check. Unreachable in
	// practice because the caller rejects batches before calling
	// the helper, but kept as a defense-in-depth signal so the
	// capture observe fires when the early reject is ever removed.
	if bindingCfg != nil && bindingCfg.Baseline != nil && len(trimmedLine) > 0 && trimmedLine[0] == '[' {
		eval.BindingAction = bindingCfg.UnknownToolAction
		eval.BindingReason = bindingReasonBatchRequest
	}

	// tool name extraction.
	toolCallName := ""
	if eval.ContentVerdict.Method == methodToolsCall {
		toolCallName = frame.ToolCallName
	}
	enforcementIdentity := mcpFrameEnforcementIdentity(frame, eval.ContentVerdict.Method)
	eval.EnforcementIdentity = enforcementIdentity

	// Cross-agent contamination for tools/call. Recorded BEFORE the
	// short-circuiting DoW/binding/frozen/chain/taint gates so the cross_agent
	// evidence and escalation request are captured even when a later gate
	// blocks the emit.
	if eval.ContentVerdict.Method == methodToolsCall {
		observeCrossAgentEmit(&eval, opts, session.CrossAgentBoundaryMCPToolCall)
	}

	// DoW. Applies to tools/call by tool name and to A2A methods by the
	// namespaced method identity.
	if applyToolDefinitionGate(opts, frame, &eval) || applyDoWGate(opts, &eval, enforcementIdentity, frame, msg) {
		return eval
	}

	// session binding callable check. Overrides the batch pre-check when it
	// fires. tools/call checks the raw tool inventory captured from tools/list.
	// A2A methods check a separate namespaced A2A method inventory so a real
	// MCP tool named "a2a:<method>" cannot satisfy A2A method binding. No
	// short-circuit.
	if bindingCfg != nil {
		if action, reason := evaluateSessionBinding(sessionBindingCheck{
			Baseline:            bindingCfg.Baseline,
			UnknownAction:       bindingCfg.UnknownToolAction,
			NoBaselineAction:    bindingCfg.NoBaselineAction,
			Frame:               frame,
			Method:              eval.ContentVerdict.Method,
			ToolName:            toolCallName,
			EnforcementIdentity: enforcementIdentity,
		}); reason != "" {
			eval.BindingAction = action
			eval.BindingReason = reason
		}
	}

	// frozen tool. Scoped to tools/call messages because this gate enforces
	// the tool inventory snapshot captured for an MCP server. A2A frames are
	// method-based callables and are not members of that frozen tool set; they
	// are covered by the method-scoped binding, DoW, chain, taint, and
	// contract gates instead. Within tools/call the gate is fail-closed: block
	// when the tool name is empty or not in the frozen set.
	if opts.ToolFreezer != nil && opts.FrozenToolStableKey != "" &&
		eval.ContentVerdict.Method == methodToolsCall &&
		opts.ToolFreezer.IsFrozen(opts.FrozenToolStableKey) {
		if toolCallName == "" || !opts.ToolFreezer.IsToolAllowed(opts.FrozenToolStableKey, toolCallName) {
			eval.FrozenToolName = toolCallName
			eval.BlockingGate = blockingGateFrozenTool
			return eval
		}
	}

	// chain detection. Stdio is 1:1 session-per-process;
	// the literal "default" session key is correct.
	if chainMatcher != nil && enforcementIdentity != "" {
		cv := chainMatcher.Record("default", enforcementIdentity, string(msg))
		if cv.Matched {
			eval.ChainMatched = true
			eval.ChainPatternName = cv.PatternName
			eval.ChainSeverity = cv.Severity
			action := chainAuditAction(opts.auditMode(), cv)
			eval.ChainAction = action
			eval.ChainReason = "chain:" + cv.PatternName
			if action == config.ActionBlock {
				eval.BlockingGate = blockingGateChain
				return eval
			}
		}
	}

	// parse-error short-circuit.
	if eval.ContentVerdict.Error != "" {
		eval.BlockingGate = blockingGateParseError
		return eval
	}

	// taint. Applies to tools/call and A2A method identities. PolicyAsk fails
	// closed deterministically without interactive prompting.
	taintIdentity := mcpFrameCollisionSafeCallableIdentity(frame, eval.ContentVerdict.Method)
	if taintIdentity != "" || frame.IsToolsCall() {
		// Cross-agent contamination was already observed before the
		// short-circuiting gates above; the cross_agent source is on the
		// session, so the taint snapshot below still carries it as evidence.
		taintOpts := opts
		taintOpts.TaintCfg = opts.taintCfg()
		taintOpts.TaintCfgFn = nil
		eval.TaintDecision = evaluateMCPTaskTaint(taintOpts, taintIdentity, mcpFrameCallableArgs(frame), mcpTaskAction(taintOpts, frame))
		switch eval.TaintDecision.Result.Decision {
		case session.PolicyBlock:
			eval.TaintAuditDecision = eval.TaintDecision
			eval.TaintAuditDecisionSet = true
			eval.BlockingGate = blockingGateTaintBlock
			return eval
		case session.PolicyAsk:
			eval.TaintAuditDecision = eval.TaintDecision
			eval.TaintAuditDecisionSet = true
			if eval.TaintDecision.Result.Reason == session.TaskPermissionRequired {
				resolveMCPTaskApproval(opts, &eval.TaintDecision)
				eval.TaintAuditDecision = eval.TaintDecision
				eval.BlockingGate = blockingGateTaintAskDenied
				return eval
			}
			eval.TaintDecision.approvalUnavailable = true
			eval.TaintDecision.refusalRemedy = session.TaintRemedyConfigScope
			eval.BlockingGate = blockingGateTaintAskDenied
			return eval
		}
	}

	return eval
}
