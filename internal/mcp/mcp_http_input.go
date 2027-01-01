// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/luckyPipewrench/pipelock/internal/audit"
	"github.com/luckyPipewrench/pipelock/internal/blockreason"
	"github.com/luckyPipewrench/pipelock/internal/capture"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/decide"
	"github.com/luckyPipewrench/pipelock/internal/deferred"
	"github.com/luckyPipewrench/pipelock/internal/mcp/a2amethods"
	"github.com/luckyPipewrench/pipelock/internal/mcp/policy"
	"github.com/luckyPipewrench/pipelock/internal/receipt"
	"github.com/luckyPipewrench/pipelock/internal/redact"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
	session "github.com/luckyPipewrench/pipelock/internal/session"
)

type httpInputDecision struct {
	Blocked            *BlockedRequest
	Synthetic          *mcpSyntheticResult
	Deferred           *DeferredRequest
	ForwardMessage     []byte
	Outcome            TrackedRequestOutcome
	admission          receipt.EmitOpts
	v3Evidence         receipt.EmitOpts
	taskFrame          MCPFrame
	taskTaint          taintDecision
	actions            mcpInputActions
	upstreamGateDenied bool
	killSwitchDenied   bool
}

const redirectResultRedirected = "redirected"

// DeferredRequest is a scanned action that must not reach the target until the
// held-action manager resolves it.
type DeferredRequest struct {
	ID                  json.RawMessage
	IsNotification      bool
	DeferID             string
	ShardIndex          int
	ShardSelected       bool
	ForwardMessage      []byte
	ToolName            string
	BaselineIdentity    string
	Method              string
	Reason              string
	SessionID           string
	SessionIDOriginal   string
	ResolutionPolicy    config.DeferResolutionPolicy
	ResolverProfile     config.DeferResolverProfile
	ResolverProfileName string
	ArgDigest           string
	Arguments           string
	authorityRef        string
	authorityCarrierErr error
	authorityFrame      MCPFrame
	taskTaint           taintDecision
}

// scanHTTPInput checks a single input message for DLP/injection/policy/CEE.
// Returns a *BlockedRequest if the message should be blocked, nil if clean.
func scanHTTPInput(msg []byte, logW io.Writer, sessionKey, auditSessionKey string, opts MCPProxyOpts) *BlockedRequest {
	return scanHTTPInputDecision(msg, logW, sessionKey, auditSessionKey, opts).Blocked
}

// scanHTTPInputDecision is the HTTP proxy equivalent of ForwardScannedInput's
// per-message logic, but returns the block verdict plus the message to forward.
// When cee is non-nil, outbound payloads are recorded for cross-request
// exfiltration detection after content scanning passes.
func scanHTTPInputDecision(msg []byte, logW io.Writer, sessionKey, auditSessionKey string, opts MCPProxyOpts) (result httpInputDecision) {
	// Strip any inbound com.pipelock/mediation from _meta before
	// parsing, scanning, or forwarding. Prevents an agent (or compromised
	// upstream that managed to send back through the listener) from
	// spoofing the envelope pipelock injects. Mirrors the equivalent
	// scrub on the stdio path at internal/mcp/input.go:213. The stdio
	// strip runs unconditionally on every inbound line; the HTTP listener
	// now matches.
	msg, authorityRef, authorityCarrierErr := extractInboundMCPAuthority(msg)

	opts = opts.snapshotScanPolicy()
	sc := opts.scanner()
	inputCfg := opts.inputCfg()
	policyCfg := opts.policyCfg()
	auditLogger := opts.AuditLogger
	var denialAudit mcpDenialAudit
	cee := opts.cee()
	rec := opts.Rec
	adaptiveCfg := opts.adaptiveCfg()
	m := opts.Metrics
	obs := opts.captureObserver()
	redactionCfg := opts.redactionConfig()
	envelopeEmitter := opts.envelopeEmitter()
	redirectRT := opts.redirectRT()
	result = httpInputDecision{ForwardMessage: msg}
	mcpMethod := ""
	toolName := ""
	actionID := ""
	var redactionReport *redact.Report
	taintEval := taintDecision{
		Authority: session.AuthorityUserBroad,
		Result:    session.PolicyDecisionResult{Decision: session.PolicyAllow, Reason: taintReasonDisabled},
	}
	receiptVerdict := ""
	receiptLayer := ""
	receiptPattern := ""
	receiptSeverity := ""
	receiptDecisionPhase := ""
	receiptDeferID := ""
	receiptResolutionPolicy := ""
	receiptResolutionSource := ""
	receiptSessionID := ""
	receiptSessionIDOriginal := ""
	var receiptContractGate *mcpContractGateOutput
	redirectReceiptEmitted := false
	requireReceipts := opts.legacyReceiptsRequired()
	receiptShard := opts.nativeAdmission

	// Parse the inbound frame once. Every gate below reads ID / Method /
	// tool fields from this frame instead of re-parsing. Redaction may
	// rewrite argument values; the frame is re-parsed after redaction so
	// downstream gates (DoW, taint) see the redacted args while
	// ID / Method / ToolCallName stay stable.
	frame := ParseMCPFrame(msg)
	baselineIdentity := mcpFrameBaselineIdentity(frame)
	defer func() {
		if result.upstreamGateDenied || result.killSwitchDenied {
			return
		}
		if result.Blocked != nil && result.Blocked.SyntheticResponse != nil {
			result.Synthetic = &mcpSyntheticResult{response: result.Blocked.SyntheticResponse, notification: result.Blocked.IsNotification, logMessage: result.Blocked.LogMessage}
			result.Blocked = nil
		}
		if result.Blocked != nil {
			if opts.receiptEffects.enabled {
				result.Blocked.v3Evidence = result.v3Evidence
				refusal := mcpV3ReplyEvidence(result.v3Evidence)
				result.Blocked.v3RefusalErr = opts.refuseV3Reply(opts.warnContext(), refusal)
				result.Blocked.v3RefusalSigned = result.Blocked.v3RefusalErr == nil
				if result.Blocked.v3RefusalSigned {
					result.Blocked.v3RefusalID = refusal.ActionID
					denialAudit.recordedID = refusal.ActionID
				}
			}
			denialAudit.policyHash = opts.PolicyHash
			result.Blocked = inputMCPDenial(opts, denialAudit, result.Blocked)
		}
	}()
	defer func() {
		if result.upstreamGateDenied || result.killSwitchDenied {
			return
		}
		if result.Blocked == nil && result.Deferred == nil && receiptVerdict != config.ActionRedirect {
			result.taskFrame = frame
			result.taskTaint = taintEval
			if reason := mcpTaskReleaseRefusal(opts, frame, taintEval, false); reason != "" {
				refusalReason := taintEval.recordTaskReleaseRefusal(reason)
				receiptLayer, receiptPattern, receiptSeverity = mcpReceiptLayerTaint, refusalReason, taintReceiptSeverity(taintEval)
				denialAudit = mcpTaintDenialAudit()
				receiptVerdict = config.ActionBlock
				result.Blocked = &BlockedRequest{
					ID: frame.ID, IsNotification: isRPCNotification(frame.ID),
					ErrorCode: -32002, ErrorMessage: "pipelock: " + reason,
				}
			}
		}
		if redirectReceiptEmitted && receiptVerdict == config.ActionRedirect {
			return
		}
		// A2A methods are not tools/call, so actionID stays empty on the
		// tools/call path above. Mint an actionID lazily only when an A2A request
		// needs a receipt: always for blocks, and for clean allows only when
		// require_receipts is on. tools/call already carries its own actionID, so
		// that path keeps its existing receipt behavior.
		emitActionID := actionID
		emitTarget := toolName
		emitVerdict := receiptVerdict
		if result.Blocked == nil && (requireReceipts && isRequiredReceiptMetadataMethod(mcpMethod) || mcpMethod == "initialize" || mcpMethod == "tools/list") {
			// initialize and tools/list are ordinary mediated handshake actions.
			// They do not carry a tool name or an envelope, but strict evidence
			// still needs an action identity before the HTTP bridge forwards them.
			if emitActionID == "" {
				emitActionID = receipt.NewActionID()
			}
			if emitTarget == "" {
				emitTarget = mcpMethod
			}
			if emitVerdict == "" {
				emitVerdict = config.ActionAllow
				if isRequiredReceiptHandshakeNotification(mcpMethod, frame.ID) {
					emitVerdict = config.ActionForward
				}
			}
		}
		if IsA2AMethod(mcpMethod) {
			if emitActionID == "" {
				switch {
				case receiptVerdict != "":
					// A2A block path: mint an actionID here so the block still leaves a
					// policy-hash-bearing receipt, matching the other applicable block
					// surfaces. tools/call already carries its own actionID, so that
					// path never reaches this branch.
					emitActionID = receipt.NewActionID()
				case result.Blocked == nil:
					// A clean A2A allow otherwise leaves both actionID and receiptVerdict
					// empty, so emitMCPToolReceipt drops the emission (ActionID == "") and
					// the request forwards with no receipt. Under require_receipts that is
					// a hole in the every-allow-is-provable guarantee, so mint an actionID
					// and record an explicit allow verdict. The emission-failure guard
					// below then fails closed before the caller forwards. When
					// require_receipts is off this branch is skipped, preserving the
					// default of no receipt on a clean A2A allow (no receipt spam).
					emitActionID = receipt.NewActionID()
					emitVerdict = config.ActionAllow
				}
			}
			// A2A frames carry no tool name, but the receipt record requires a
			// non-empty target. Use the A2A method name (e.g. SendMessage) as the
			// action target. ClassifyMCPTool only consults the tool name for
			// tools/call, so this leaves the action type unaffected.
			if emitActionID != "" && emitTarget == "" {
				emitTarget = mcpMethod
			}
		}
		requiredReceipt := (requireReceipts && result.Blocked == nil) || receiptVerdict == config.ActionDefer
		if emitActionID != "" && opts.ReceiptGroup != nil && opts.ReceiptGroup.Shards != nil {
			receiptShard = opts.ReceiptGroup.Shards.Admit(receiptShard)
		}
		receiptOpts := mcpToolReceiptOpts{
			denial:            &denialAudit,
			ProxyOpts:         opts,
			Shard:             receiptShard,
			Log:               logW,
			Transport:         opts.Transport,
			RedactionProfile:  redactionCfg.Profile,
			ActionID:          emitActionID,
			MCPMethod:         mcpMethod,
			ToolName:          emitTarget,
			Verdict:           emitVerdict,
			Layer:             receiptLayer,
			Pattern:           receiptPattern,
			Severity:          receiptSeverity,
			Decision:          taintEval,
			Report:            redactionReport,
			ContractGate:      receiptContractGate,
			RequireReceipts:   requireReceipts,
			RequireReceipt:    requiredReceipt,
			DecisionPhase:     receiptDecisionPhase,
			DeferID:           receiptDeferID,
			ResolutionPolicy:  receiptResolutionPolicy,
			ResolutionSource:  receiptResolutionSource,
			SessionID:         receiptSessionID,
			SessionIDOriginal: receiptSessionIDOriginal,
		}
		if redirectReceiptEmitted && receiptVerdict == config.ActionBlock {
			receiptOpts.ParentActionID = actionID
			receiptOpts.ActionID = receipt.NewActionID()
		}
		if result.Blocked == nil && result.Deferred == nil && emitVerdict == config.ActionAllow && isPairedMCPMethod(mcpMethod) {
			result.Outcome.Method = mcpMethod
			receiptOpts.Outcome = &result.Outcome
		}
		if opts.receiptEffects.enabled {
			result.v3Evidence = opts.withReceiptPolicyHash(receiptOpts.receiptOptions())
			result.v3Evidence.RequestID = canonicalID(frame.ID)
			result.v3Evidence.Method = frame.Method
			result.v3Evidence.Target = firstNonEmpty(result.v3Evidence.Target, firstNonEmpty(frame.ToolCallName, frame.Method))
			if result.Blocked != nil {
				result.v3Evidence.ActionID, result.v3Evidence.ParentActionID = "", ""
			}
		}
		if opts.receiptEffects.enabled && result.Deferred != nil {
			return
		}
		if err := emitMCPToolReceipt(receiptOpts); err != nil && requiredReceipt && result.Blocked == nil {
			result.Outcome.Receipt.Layer = "receipt_emission"
			result.Outcome.settle(logW, opts, mcpOutcomeStatusBlocked, -1, "receipt_emission_failed")
			result.Outcome = TrackedRequestOutcome{}
			denialAudit = mcpOperationalBlockAudit(scanner.AuditReceiptEmission, "mcp_input", mcpReceiptEmissionReason)
			result.Deferred = nil
			result.Blocked = &BlockedRequest{
				ID:             frame.ID,
				IsNotification: isRPCNotification(frame.ID),
				LogMessage:     "receipt emission failed",
				ErrorCode:      -32007,
				ErrorMessage:   requiredReceiptFailureMessage(err),
				ErrorData:      mcpBlockReasonData(blockreason.ReceiptEmissionFailed),
			}
			return
		}
		if emitVerdict == config.ActionForward && result.Blocked == nil {
			result.admission = receiptOpts.receiptOptions()
		}
		if result.Deferred != nil {
			result.Deferred.ShardIndex = receiptShard.ShardIndex
			result.Deferred.ShardSelected = receiptShard.ShardSelected
		}
	}()
	// Registered after the receipt finalizer so it runs first. A failed
	// authority check clears pending allow evidence and replaces the forward
	// result before the caller can perform any upstream write.
	defer func() {
		if result.Blocked != nil {
			return
		}
		if result.Deferred != nil {
			// Release needs the effective frame even without an authority verifier.
			result.Deferred.authorityFrame = frame
			result.Deferred.authorityRef = authorityRef
			result.Deferred.authorityCarrierErr = authorityCarrierErr
			return
		}
		if opts.verifyDefinition != nil && opts.KillSwitch != nil && opts.KillSwitch.IsActiveMCP(msg).Active {
			result.killSwitchDenied = true
			result.Deferred = nil
			result.Outcome = TrackedRequestOutcome{}
			result.Blocked = &BlockedRequest{
				ID:             frame.ID,
				IsNotification: isRPCNotification(frame.ID),
				LogMessage:     "blocked (kill switch active)",
				ErrorCode:      -32004,
				ErrorMessage:   "pipelock: " + mcpKillSwitchReason,
				ErrorData:      mcpBlockReasonData(blockreason.KillSwitchActive),
			}
			return
		}
		if err := authorizeMCP(opts.warnContext(), authorityRef, authorityCarrierErr, frame, opts); err != nil {
			denialAudit = mcpAuthorityDenialAudit()
			result.Blocked = authorityBlockedRequest(frame)
			result.Deferred = nil
			result.Outcome = TrackedRequestOutcome{}
			receiptVerdict = config.ActionBlock
			receiptLayer, receiptPattern, receiptSeverity = authorityReceiptAttribution()
			if actionID == "" {
				actionID = receipt.NewActionID()
			}
			if toolName == "" {
				toolName = mcpMethod
			}
		}
	}()

	// Helper: record an adaptive signal and handle escalation side-effects.
	// Eliminates repeated nil/enabled guards at every call site.
	hadAdaptiveFinding := false
	recordAdaptiveFinding := func(sig session.SignalType, scannerName, reason string) {
		hadAdaptiveFinding = true
		if adaptiveCfg != nil && adaptiveCfg.Enabled {
			recordMCPAdaptiveSignal(opts, rec, sig, decide.EscalationParams{
				Threshold:     adaptiveCfg.EscalationThreshold,
				Logger:        auditLogger,
				Metrics:       m,
				ConsoleWriter: logW,
				Session:       auditSessionKey,
				DenialScanner: scannerName,
				DenialReason:  reason,
				PolicyHash:    opts.receiptPolicyHash(),
			})
		}
	}
	recordAdaptiveSignal := func(sig session.SignalType) {
		recordAdaptiveFinding(sig, "", "")
	}

	// On-entry de-escalation: recover sessions stuck at block_all.
	// Runs before any per-message action so both clean and non-clean
	// messages benefit from recovery.
	if rec != nil {
		tryRecoverSession(rec, adaptiveCfg, adaptiveRecoveryContextWithWarnContext(adaptiveRecoveryContext{
			sessionKey: auditSessionKey,
			reason:     adaptiveRecoveryTimer,
			logger:     auditLogger,
			metrics:    m,
		}, opts.warnContext()))
	}

	// Reject JSON-RPC batch requests unconditionally. MCP does not use
	// batch messages, and the response path already drops batch arrays
	// (proxy.go, proxy_http.go upstream handler). Forwarding a batch
	// would produce a response blackhole. Rejecting here also closes the
	// verdict.Method gap where per-call checks (DoW, chain, A2A) were
	// silently skipped because the aggregated verdict had no Method. The
	// message format is not evidence about the session, so the refusal adds
	// no score.
	if trimmed := bytes.TrimSpace(msg); len(trimmed) > 0 && trimmed[0] == '[' {
		denialAudit = mcpInputGateBlockAudit(scanner.AuditMCPProtocol, mcpBatchReason, audit.BlockClassProtective)
		_, _ = fmt.Fprintf(logW, "pipelock: input: blocked batch request (not supported by MCP)\n")
		receiptVerdict = config.ActionBlock
		result.Blocked = &BlockedRequest{
			ID:           frame.ID,
			ErrorCode:    -32600,
			ErrorMessage: "pipelock: batch requests are not supported by MCP",
		}
		return result
	}

	// Determine input scanning parameters before redaction so block-mode
	// DLP can enforce on the original tool arguments. Warn mode still
	// redacts before forwarding below.
	action := config.ActionWarn
	onParseError := config.ActionBlock
	if inputCfg != nil && inputCfg.Enabled {
		action = inputCfg.Action
		onParseError = inputCfg.OnParseError
	}
	scanEnabled := inputCfg != nil && inputCfg.Enabled

	// Build the scan context once so pre-redaction and post-redaction
	// scans share the same DLPWarnContext.
	inputScanCtx := opts.egress.withContext(opts.warnContext())
	wc := scanner.DLPWarnContextFromCtx(inputScanCtx)
	if policyHash := opts.receiptPolicyHash(); policyHash != "" {
		wc.PolicyHash = policyHash
	}
	if wc.Transport == "" {
		wc.Transport = transportMCPHTTP
	}
	inputScanCtx = scanner.WithDLPWarnContext(inputScanCtx, wc)

	if pendingToolName := frame.ToolCallName; pendingToolName != "" {
		toolName = pendingToolName
		mcpMethod = methodToolsCall
		actionID = receipt.NewActionID()
	} else if IsA2AMethod(frame.Method) {
		// A2A methods (SendMessage, GetTask, ...) are not tools/call, so they
		// carry no actionID up front. Record the method now so an early-return
		// block path (pre-redaction content scan, redaction error) still
		// attributes the receipt to the A2A method; the deferred emitter
		// assigns the actionID lazily when the request is actually blocked.
		if canonical, ok := a2amethods.Canonical(frame.Method); ok {
			mcpMethod = canonical
		}
	}
	var preRedactionDLP []scanner.TextDLPMatch
	if scanEnabled && redactionCfg.Matcher != nil {
		inputScanCtx = withEgressMetrics(inputScanCtx, m)
		originalCheck := m.BeginEgressCheck()
		originalVerdict := scanRequestForAgent(inputScanCtx, msg, sc, action, onParseError, opts.addressProtectionAgent())
		originalCheck.Finish(mcpInputObservation(originalVerdict, true))
		if !originalVerdict.Clean && originalVerdict.Error == "" && preRedactionBlock(originalVerdict, action) &&
			auditContentAction(opts.auditMode(), originalVerdict, action) == config.ActionBlock {
			receiptLayer, receiptPattern, receiptSeverity = contentScanAttribution(originalVerdict)
			_, _ = fmt.Fprintf(logW, "pipelock: input: blocked (%s)\n", joinInputVerdictReasons(originalVerdict))
			denialAudit = mcpInputBlockAudit(originalVerdict)
			recordAdaptiveSignal(preRedactionSignal(originalVerdict))
			receiptVerdict = config.ActionBlock
			result.Blocked = &BlockedRequest{
				ID:             originalVerdict.ID,
				IsNotification: isRPCNotification(originalVerdict.ID),
				LogMessage:     "blocked",
				ErrorCode:      -32001,
				ErrorMessage:   "pipelock: request blocked by MCP input scanning",
				ErrorData:      mcpBlockReasonData(mcpScannerBlockReason(originalVerdict, policy.Verdict{}, false)),
			}
			return result
		}
		// Not blocked before redaction: remember the pre-redaction DLP findings
		// so evidence survives if redaction scrubs them and the post-redaction
		// rescan is clean (see restoreRedactedDLPEvidence).
		if originalVerdict.Error == "" {
			preRedactionDLP = originalVerdict.Matches
		}
	}
	rewrittenMsg, report, redactErr := applyMCPToolCallRedactionWithConfig(msg, redactionCfg)
	if redactErr != nil {
		denialAudit = mcpInputGateBlockAudit(scanner.AuditRedaction, mcpRedactionReason, mcpRedactionBlockClass(redactErr))
		var blockErr *redact.BlockError
		reason := redactErr.Error()
		if errors.As(redactErr, &blockErr) {
			reason = "tool arguments redaction blocked: " + string(blockErr.Reason)
		}
		_, _ = fmt.Fprintf(logW, "pipelock: input: blocked (%s)\n", reason)
		recordAdaptiveSignal(session.SignalBlock)
		receiptLayer, receiptPattern, receiptSeverity = redactionBlockAttribution(redactErr)
		receiptVerdict = config.ActionBlock
		result.Blocked = &BlockedRequest{
			ID:             frame.ID,
			IsNotification: isRPCNotification(frame.ID),
			LogMessage:     "blocked (redaction)",
			ErrorCode:      -32001,
			ErrorMessage:   "pipelock: request blocked by MCP redaction",
		}
		return result
	}
	msg = rewrittenMsg
	result.ForwardMessage = rewrittenMsg
	redactionReport = report
	// Redaction may have rewritten argument values; re-parse so
	// downstream gates (DoW, taint) see the redacted args.
	frame = ParseMCPFrame(msg)

	// Evaluate every configured gate in one pass. The helper returns
	// a composite verdict and the first gate that short-circuited,
	// preserving per-gate block semantics and ordering.
	eval := EvaluateMCPInputGates(inputScanCtx, frame, msg, sessionKey, opts, action, onParseError, scanEnabled)
	canVerifyDefinition := opts.verifyDefinition != nil && (eval.BindingReason == "" || eval.BindingReason == bindingReasonNoBaseline)
	if canVerifyDefinition {
		eval.BindingAction, eval.BindingReason = "", ""
	}
	// Preserve cross-agent exposure evidence on every gate outcome. Only
	// enforced denials or unreadable risk state add enforcement points.
	if eval.CrossAgentEscalate {
		recordAdaptiveSignal(eval.CrossAgentObservation.AdaptiveSignal(eval.BlockingGate != ""))
	}
	verdict := eval.ContentVerdict
	policyVerdict := eval.PolicyVerdict
	receiptLayer, receiptPattern, receiptSeverity = pickAttribution(eval)

	mcpMethod = verdict.Method
	if canonical, ok := a2amethods.Canonical(mcpMethod); ok {
		mcpMethod = canonical
		verdict.Method = canonical
	}
	// Redaction evidence floor: if redaction scrubbed a pre-redaction DLP
	// finding and the post-redaction rescan is clean, restore the finding as a
	// warn so the request forwards scrubbed but the match is still recorded.
	// Refresh the receipt attribution from the restored verdict.
	verdict = restoreRedactedDLPEvidence(verdict, preRedactionDLP, redactionReport, action)
	if opts.egress != nil {
		opts.egress.transformed = redactionReport != nil && redactionReport.Applied && redactionReport.TotalRedactions > 0
		opts.egress.redacted = verdict.RedactedDLPOnly
		if verdict.Error != "" {
			opts.egress.incomplete = true
		}
	}
	if verdict.RedactedDLPOnly {
		eval.ContentVerdict = verdict
		receiptLayer, receiptPattern, receiptSeverity = pickAttribution(eval)
	}
	if verdict.Method == methodToolsCall {
		if actionID == "" {
			actionID = receipt.NewActionID()
		}
		toolName = frame.ToolCallName
	}
	enforcementTarget := toolName
	if enforcementTarget == "" {
		enforcementTarget = eval.EnforcementIdentity
	}
	enforcementKind := "tools/call"
	if toolName == "" && enforcementTarget != "" {
		enforcementKind = "mcp method"
	}
	captureActionClass := captureMCPFrameActionClass(enforcementTarget, verdict.Method, mcpFrameCallableArgs(frame))
	logTaintDecision := func() {
		if auditLogger == nil {
			return
		}
		decision := eval.TaintDecision
		if eval.TaintAuditDecisionSet {
			decision = eval.TaintAuditDecision
		}
		auditLogger.LogTaintDecision(
			mustMCPAuditContext(auditLogger, "MCP", enforcementTarget),
			audit.TaintDecision{
				TaintLevel:  decision.Risk.Level.String(),
				ActionClass: decision.ActionClass.String(),
				Sensitivity: decision.Sensitivity.String(),
				Authority:   decision.Authority.String(),
				Decision:    decision.Result.Decision.String(),
				Reason:      decision.Result.Reason,
				SourceURL:   decision.Risk.SecurityOriginURL(),
				SourceKind:  decision.Risk.SecurityOriginKind(),
			},
		)
	}

	// Dispatch block-level gate verdicts. Per-gate log / audit /
	// metrics / adaptive-signal side effects live here so the
	// transport-specific response shape (JSON-RPC error codes,
	// LogMessage strings) stays in the transport layer.
	switch eval.BlockingGate {
	case blockingGateA2ABody:
		class, reason := mcpA2AGateAudit(eval.A2AResult)
		denialAudit = mcpInputGateBlockAudit(scanner.AuditA2AScan, reason, class)
		_, _ = fmt.Fprintf(logW, "pipelock: a2a input: blocked (%s)\n", eval.A2AResult.Reason)
		switch {
		case eval.A2AResult.IsAdaptiveNeutral():
			// Score-neutral: infrastructure errors (e.g. DNS resolver timeout
			// on an embedded A2A URL field) block the request (fail-closed)
			// but must not feed adaptive enforcement. Resolver wobble is not
			// evidence of agent misbehavior.
		case eval.a2aWordingOnlyRefusal():
			recordAdaptiveFinding(session.WordingRefusalSignal(), "a2a", eval.A2AResult.Reason)
		case eval.A2AResult.IsConfigMismatch():
			recordAdaptiveFinding(session.SignalNearMiss, "a2a", eval.A2AResult.Reason)
		default:
			recordAdaptiveFinding(session.SignalBlock, "a2a", eval.A2AResult.Reason)
		}
		receiptVerdict = config.ActionBlock
		result.Blocked = &BlockedRequest{
			ID:             verdict.ID,
			IsNotification: isRPCNotification(verdict.ID),
			LogMessage:     "blocked (a2a input scanning)",
			ErrorCode:      -32001,
			ErrorMessage:   "pipelock: request blocked by A2A input scanning",
		}
		return result
	case blockingGateAirlockHard, blockingGateAirlockMissing:
		denialAudit = mcpAirlockDenialAudit()
		blockMessage := mcpAirlockDiagnostic(eval, opts, rec, logW)
		_, _ = fmt.Fprintf(logW, "%s: %q\n", blockMessage, enforcementTarget)
		if auditLogger != nil {
			warnCtx := scanner.DLPWarnContextFromCtx(opts.warnContext())
			auditLogger.LogAirlockDenyReason(audit.AirlockDenyOptions{
				SessionKey:      auditSessionKey,
				Tier:            eval.AirlockTier,
				Transport:       firstNonEmpty(opts.Transport, transportMCPHTTP),
				Method:          methodToolsCall,
				Reason:          eval.AirlockReason,
				ClientIP:        warnCtx.ClientIP,
				RequestID:       canonicalID(verdict.ID),
				HTTPCorrelation: true,
			})
		}
		if m != nil {
			m.RecordAirlockDenial(eval.AirlockTier, "mcp", methodToolsCall)
		}
		receiptVerdict = config.ActionBlock
		result.Blocked = &BlockedRequest{
			ID:             verdict.ID,
			IsNotification: isRPCNotification(verdict.ID),
			LogMessage:     "blocked (airlock)",
			ErrorCode:      -32001,
			ErrorMessage:   blockMessage,
			ErrorData:      mcpBlockReasonData(blockreason.AirlockActive),
		}
		return result
	case blockingGateDoW:
		_, _ = fmt.Fprintf(logW, "pipelock: %s %q DoW %s: %s (%s)\n",
			enforcementKind, enforcementTarget, eval.DoWAction, eval.DoWReason, eval.DoWBudgetType)
		denialAudit = mcpDoWDenialAudit(opts, enforcementTarget, eval.DoWReason)
		recordDoWMetric(m, config.ActionBlock, opts)
		recordAdaptiveFinding(session.SignalBlock, scanner.ScannerDenialOfWallet, eval.DoWReason)
		receiptVerdict = config.ActionBlock
		result.Blocked = &BlockedRequest{ID: verdict.ID, IsNotification: isRPCNotification(verdict.ID), ErrorCode: -32600, ErrorMessage: "pipelock: " + eval.DoWReason}
		return result
	case blockingGateToolDefinition:
		blocked, reason := toolDefinitionCallDenial(opts, eval, logW)
		denialAudit = reason
		receiptVerdict = config.ActionBlock
		result.Blocked = &blocked
		return result
	case blockingGateChain:
		_, _ = fmt.Fprintf(logW, "pipelock: chain detected: %s (severity=%s, action=%s)\n",
			eval.ChainPatternName, eval.ChainSeverity, eval.ChainAction)
		denialAudit = mcpChainBlockAudit(eval.ChainPatternName)
		if auditLogger != nil {
			auditLogger.LogChainDetection(eval.ChainPatternName, eval.ChainSeverity, eval.ChainAction, enforcementTarget, auditSessionKey)
		}
		recordAdaptiveFinding(session.SignalBlock, "chain", eval.ChainPatternName)
		receiptVerdict = config.ActionBlock
		result.Blocked = &BlockedRequest{
			ID:             verdict.ID,
			IsNotification: isRPCNotification(verdict.ID),
			LogMessage:     fmt.Sprintf("chain pattern %q blocked", eval.ChainPatternName),
			ErrorCode:      -32004,
			ErrorMessage:   fmt.Sprintf("tool call blocked: chain pattern %q detected", eval.ChainPatternName),
		}
		return result
	case blockingGateParseError:
		_, _ = fmt.Fprintf(logW, "pipelock: input: %s\n", verdict.Error)
		denialAudit = mcpInputBlockAudit(verdict)
		receiptVerdict = config.ActionBlock
		result.Blocked = &BlockedRequest{
			ID:             verdict.ID,
			IsNotification: isRPCNotification(verdict.ID),
			LogMessage:     "blocked (parse error)",
			ErrorCode:      jsonRPCErrorCodeForInputError(verdict.Error),
		}
		return result
	case blockingGateTaintBlock, blockingGateTaintAskDenied:
		taintEval = eval.TaintDecision
		denialAudit = mcpTaintDenialAudit()
		logTaintDecision()
		receiptVerdict = config.ActionBlock
		result.Blocked = &BlockedRequest{
			ID:             verdict.ID,
			IsNotification: isRPCNotification(verdict.ID),
			LogMessage:     "blocked by taint policy",
			ErrorCode:      -32002,
			ErrorMessage:   eval.TaintDecision.refusalMessage(),
			ErrorData:      eval.TaintDecision.refusalData(),
		}
		return result
	}

	// Non-blocking warn-level side effects from gates that did not
	// short-circuit. A2A warn logs and records a near-miss unless the
	// finding is adaptive-neutral; DoW warn logs, records an anomaly,
	// and records a near-miss. These happen after the switch so block
	// dispatches skip them.
	if eval.TaintDecision.Result.Reason == session.TaintTrustOverrideAfterHostile {
		logTaintDecision()
	}
	if !eval.A2AResult.Clean && eval.A2AEffectiveAction != "" && eval.A2AEffectiveAction != config.ActionBlock {
		_, _ = fmt.Fprintf(logW, "pipelock: a2a input: warning (%s)\n", eval.A2AResult.Reason)
		if !eval.A2AResult.IsAdaptiveNeutral() {
			recordAdaptiveFinding(session.SignalWarning, "a2a", eval.A2AResult.Reason)
		}
	}
	if eval.DoWAction != "" && !eval.DoWAllowed && eval.DoWAction != config.ActionBlock {
		_, _ = fmt.Fprintf(logW, "pipelock: %s %q DoW %s: %s (%s)\n",
			enforcementKind, enforcementTarget, eval.DoWAction, eval.DoWReason, eval.DoWBudgetType)
		if auditLogger != nil {
			auditLogger.LogAnomaly(mustMCPDoWAuditContext(auditLogger, enforcementTarget, opts), scanner.ScannerDenialOfWallet, eval.DoWReason, 0)
		}
		recordDoWMetric(m, config.ActionWarn, opts)
		recordAdaptiveFinding(session.SignalWarning, scanner.ScannerDenialOfWallet, eval.DoWReason)
	}
	// Chain warn has already been recorded as ChainAction on eval;
	// log it here so the action-merge section below can fold it in.
	if eval.ChainMatched && eval.ChainAction != config.ActionBlock {
		_, _ = fmt.Fprintf(logW, "pipelock: chain detected: %s (severity=%s, action=%s)\n",
			eval.ChainPatternName, eval.ChainSeverity, eval.ChainAction)
		if auditLogger != nil {
			auditLogger.LogChainDetection(eval.ChainPatternName, eval.ChainSeverity, eval.ChainAction, enforcementTarget, auditSessionKey)
		}
	}

	const unverifiedDefinitionReason = "session_binding:definition_unverified"
	taintEval = eval.TaintDecision
	bindingAction := auditObservedAction(opts.auditMode(), eval.BindingAction)
	bindingReason := eval.BindingReason
	chainAction := eval.ChainAction
	chainReason := eval.ChainReason
	recordBindingViolation := func(reason, effAction string) {
		switch reason {
		case bindingReasonMissingToolName:
			_, _ = fmt.Fprintf(logW, "pipelock: tools/call missing params.name\n")
		case bindingReasonNoBaseline:
			_, _ = fmt.Fprintf(logW, "pipelock: %s %q before baseline established\n", enforcementKind, enforcementTarget)
		case bindingReasonUnknownTool:
			_, _ = fmt.Fprintf(logW, "pipelock: %s %q not in session baseline\n", enforcementKind, enforcementTarget)
		default:
			_, _ = fmt.Fprintf(logW, "pipelock: %s %q session binding violation: %s\n", enforcementKind, enforcementTarget, reason)
		}
		obs.ObserveToolPolicyVerdict(context.Background(), &capture.ToolPolicyRecord{
			Subsurface:        "session_binding",
			Transport:         opts.Transport,
			SessionID:         captureSessionID(opts.Transport),
			SessionIDOriginal: captureSessionIDOriginal(opts.Transport),
			ConfigHash:        opts.captureConfigHash(),
			Profile:           opts.captureProfile(),
			ActionClass:       captureActionClass,
			Request: capture.CaptureRequest{
				ToolName:  enforcementTarget,
				MCPMethod: verdict.Method,
				RPCID:     captureRPCID(verdict.ID),
			},
			RawFindings: []capture.Finding{{
				Kind:       capture.KindSessionBinding,
				ToolName:   enforcementTarget,
				PolicyRule: reason,
				Action:     effAction,
			}},
			EffectiveAction: effAction,
			Outcome:         captureOutcome(effAction, false),
		})
	}
	failUpstreamGate := func() httpInputDecision {
		result.upstreamGateDenied = true
		result.Blocked = &BlockedRequest{
			ID:             verdict.ID,
			IsNotification: isRPCNotification(verdict.ID),
			LogMessage:     "blocked (contract upstream denied)",
			ErrorCode:      -32000,
			ErrorMessage:   "pipelock: upstream URL blocked by live-lock contract",
			ErrorData:      mcpBlockReasonData(blockreason.ContractDefaultDeny),
		}
		return result
	}
	failKillSwitch := func() httpInputDecision {
		result.killSwitchDenied = true
		result.Blocked = &BlockedRequest{
			ID:             verdict.ID,
			IsNotification: isRPCNotification(verdict.ID),
			LogMessage:     "blocked (kill switch active)",
			ErrorCode:      -32004,
			ErrorMessage:   "pipelock: " + mcpKillSwitchReason,
			ErrorData:      mcpBlockReasonData(blockreason.KillSwitchActive),
		}
		return result
	}
	if bindingReason != "" {
		recordBindingViolation(bindingReason, bindingAction)
	}

	// All clean - proceed (with block_all and CEE checks).
	if verdict.Clean && !policyVerdict.Matched && bindingAction == "" && chainAction == "" {
		result.actions.original = cleanInputAction
		baselineWarnDetail := ""
		if baselineIdentity != "" {
			baselineDecision := checkMCPToolCallBaselineAttempt(opts, baselineMetricsRecorder(opts, rec), baselineIdentity)
			result.actions.baseline = baselineDecision.Action
			result.actions.baselineDeviation = baselineDecision.Deviation
			switch baselineDecision.Action {
			case config.ActionBlock, config.ActionAsk:
				_, _ = fmt.Fprintf(logW, "pipelock: input: blocked (%s)\n", baselineDecision.Detail)
				denialAudit = mcpBaselineBlockAudit()
				recordAdaptiveSignal(session.SignalBlock)
				receiptVerdict = config.ActionBlock
				errMsg := ""
				if baselineDecision.Action == config.ActionAsk {
					result.actions.askFallback = true
					errMsg = "pipelock: MCP request blocked by behavioral baseline"
				}
				result.Blocked = &BlockedRequest{
					ID:             verdict.ID,
					IsNotification: isRPCNotification(verdict.ID),
					LogMessage:     "blocked (baseline deviation)",
					ErrorCode:      -32001,
					ErrorMessage:   errMsg,
				}
				return result
			case config.ActionWarn:
				baselineWarnDetail = baselineDecision.Detail
				_, _ = fmt.Fprintf(logW, "pipelock: input: warning (%s)\n", baselineDecision.Detail)
				recordAdaptiveSignal(session.SignalWarning)
			}
		}
		// block_all enforcement: deny ALL traffic (including clean) when the
		// session is at an escalation level with block_all=true.
		var cleanAction string
		if rec != nil {
			cleanAction = decide.UpgradeAction("", rec.EscalationLevel(), adaptiveCfg)
			result.actions.adaptiveChecked = true
			result.actions.afterAdaptive = cleanAction
		}
		if cleanAction == config.ActionBlock {
			_, _ = fmt.Fprintf(logW, "pipelock: adaptive upgrade (clean) -> block (level %s)\n", session.EscalationLabel(rec.EscalationLevel()))
			denialAudit = mcpCleanAdaptiveBlockAudit()
			if m != nil {
				m.RecordAdaptiveUpgrade("", config.ActionBlock, session.EscalationLabel(rec.EscalationLevel()))
			}
			receiptVerdict = config.ActionBlock
			result.Blocked = &BlockedRequest{
				ID:             verdict.ID,
				IsNotification: isRPCNotification(verdict.ID),
				LogMessage:     "blocked (session deny)",
				ErrorCode:      -32001,
				ErrorMessage:   mcpAdaptiveBlockMessage(rec, adaptiveCfg, "session_deny", logW),
			}
			return result
		}
		// Cross-request exfiltration check on clean outbound messages.
		// The MCP session key is the CEE key verbatim. It is issued by the
		// transport, not supplied by the caller, so there is no self-declared
		// agent name to namespace by. Namespacing CEE state by a
		// caller-controlled name would let a client rotate that name to
		// partition a secret across buckets and evade accumulation.
		ceeKey := sessionKey
		inspectionMode, fallbackReason, matchedPattern, ceeBlockKind := "", "", "", ""
		var ceeContributors []json.RawMessage
		ceeOpts := ceeRecordMCPOptions{
			audit:          opts.auditMode(),
			denialAudit:    &denialAudit,
			sessionKey:     ceeKey,
			entropyPayload: msg,
			frame:          frame,
			cee:            cee,
			sc:             sc,
			logW:           logW,
			logger:         auditLogger,
			inspectionMode: &inspectionMode,
			fallbackReason: &fallbackReason,
			matchedPattern: &matchedPattern,
			blockKind:      &ceeBlockKind,
			contributors:   &ceeContributors,
			egress:         opts.egress,
		}
		if reason := ceeRecordMCP(ceeOpts); reason != "" {
			// Capture: record CEE verdict.
			obs.ObserveCEEVerdict(context.Background(), &capture.CEERecord{
				Subsurface:        "cee_mcp_http",
				Transport:         opts.Transport,
				SessionID:         captureSessionID(opts.Transport),
				SessionIDOriginal: captureSessionIDOriginal(opts.Transport),
				ConfigHash:        opts.captureConfigHash(),
				Profile:           opts.captureProfile(),
				ActionClass:       captureActionClass,
				Request:           capture.CaptureRequest{RPCID: captureRPCID(verdict.ID), CEEContributors: ceeContributors},
				RawFindings: []capture.Finding{{
					Kind:   capture.KindCEE,
					Action: config.ActionBlock,
				}},
				EffectiveAction: config.ActionBlock,
				Outcome:         capture.OutcomeBlocked,
				InspectionMode:  inspectionMode,
				FallbackReason:  fallbackReason,
			})
			// A method that carries neither a tool call nor required receipt
			// metadata never minted a receipt identity, and the emitter drops a
			// receipt with an empty action ID. Mint one here so a CEE block on
			// any method leaves evidence, matching the authorization path in
			// the deferred finalizer above.
			if actionID == "" {
				actionID = receipt.NewActionID()
			}
			if toolName == "" {
				toolName = mcpMethod
			}
			receiptVerdict = config.ActionBlock
			receiptLayer = "cross_request"
			receiptPattern = ceeBlockKind
			if matchedPattern != "" {
				receiptPattern = matchedPattern
			}
			receiptSeverity = "critical"
			result.Blocked = &BlockedRequest{
				ID:             verdict.ID,
				IsNotification: isRPCNotification(verdict.ID),
				LogMessage:     "CEE blocked",
				ErrorCode:      -32005,
				ErrorMessage:   fmt.Sprintf("pipelock: %s", reason),
			}
			return result
		}
		contractGate, contractErr := evaluateMCPToolGate(frame, config.ActionAllow, false, opts)
		if contractErr != nil {
			denialAudit = mcpInputGateBlockAudit(scanner.AuditContract, mcpContractEvalReason, audit.BlockClassInfrastructureError)
			_, _ = fmt.Fprintf(logW, "pipelock: contract tool-call evaluation failed: %v\n", contractErr)
			receiptVerdict = config.ActionBlock
			result.Blocked = &BlockedRequest{
				ID:             verdict.ID,
				IsNotification: isRPCNotification(verdict.ID),
				LogMessage:     "contract tool-call evaluation failed",
				ErrorCode:      -32006,
				ErrorMessage:   "pipelock: contract tool-call evaluation failed",
			}
			return result
		}
		if contractGate.Verdict == config.ActionBlock {
			denialAudit = mcpInputGateBlockAudit(scanner.AuditContract, mcpContractDenyAuditReason, audit.BlockClassProtective)
			_, _ = fmt.Fprintf(logW, "pipelock: contract blocked %s %q (%s)\n", enforcementKind, enforcementTarget, contractGate.Reason)
			receiptVerdict = config.ActionBlock
			receiptContractGate = &contractGate
			result.Blocked = ptrMCPBlockedRequest(mcpContractBlockRequest(verdict.ID, contractGate, "pipelock: request blocked by live-lock contract"))
			return result
		}
		if canVerifyDefinition {
			blockCleanUnverified := func(unavailable bool) httpInputDecision {
				recordBindingViolation(unverifiedDefinitionReason, config.ActionBlock)
				eval.BindingAction, eval.BindingReason = config.ActionBlock, unverifiedDefinitionReason
				receiptLayer, receiptPattern, receiptSeverity = pickAttribution(eval)
				result.actions.binding = config.ActionBlock
				result.actions.original = config.ActionBlock
				if rec != nil {
					result.actions.adaptiveChecked = true
					result.actions.afterAdaptive = config.ActionBlock
				}
				blockReasons := []string{unverifiedDefinitionReason}
				if baselineWarnDetail != "" {
					blockReasons = append(blockReasons, baselineWarnDetail)
				}
				_, _ = fmt.Fprintf(logW, "pipelock: input: blocked (%s)\n", joinStrings(blockReasons))
				denialAudit = mcpInputDecisionBlockAudit(verdict, false, policyVerdict, config.ActionBlock, "", "", result.actions.baseline)
				if !unavailable {
					recordAdaptiveFinding(session.SignalBlock, "mcp_input", joinStrings(blockReasons))
				}
				receiptVerdict = config.ActionBlock
				result.Blocked = &BlockedRequest{
					ID:             verdict.ID,
					IsNotification: isRPCNotification(verdict.ID),
					LogMessage:     "blocked",
					ErrorCode:      -32000,
					ErrorMessage:   "pipelock: " + unverifiedDefinitionReason,
					ErrorData:      mcpBlockReasonData(blockreason.SessionBinding),
				}
				return result
			}
			switch opts.verifyDefinition() {
			case definitionVerifyMatched:
			case definitionVerifyUpstreamDenied:
				return failUpstreamGate()
			case definitionVerifyKillSwitch:
				return failKillSwitch()
			case definitionVerifyUnavailable:
				return blockCleanUnverified(true)
			default:
				return blockCleanUnverified(false)
			}
		}
		if actionID != "" {
			var decorateErr error
			result.ForwardMessage, decorateErr = decorateMCPToolMessage(msg, envelopeEmitter, actionID, mcpMethod, toolName, config.ActionAllow, taintEval)
			if decorateErr != nil {
				denialAudit = mcpInputGateBlockAudit(scanner.AuditMediationEnvelope, mcpEnvelopeReason, audit.BlockClassInfrastructureError)
				result.Blocked = &BlockedRequest{
					ID:             verdict.ID,
					IsNotification: isRPCNotification(verdict.ID),
					LogMessage:     "mediation envelope injection failed",
					ErrorCode:      -32002,
					ErrorMessage:   "pipelock: mediation envelope injection failed",
				}
				return result
			}
			receiptVerdict = config.ActionAllow
			receiptContractGate = &contractGate
		}
		if !hadAdaptiveFinding {
			recordCleanSession(rec, adaptiveCfg, true, adaptiveRecoveryContextWithWarnContext(adaptiveRecoveryContext{
				assessment: verdict.Assessment,
				sessionKey: auditSessionKey,
				reason:     adaptiveRecoveryClean,
				requestID:  canonicalID(verdict.ID),
				logger:     auditLogger,
				metrics:    m,
			}, opts.warnContext()))
		}
		return result
	}

	// Build reasons.
	reasons := inputVerdictReasons(verdict)
	for _, r := range policyVerdict.Rules {
		reasons = append(reasons, "policy:"+r)
	}
	reasons = append(reasons, policyVerdict.Notes...)
	if bindingReason != "" {
		reasons = append(reasons, bindingReason)
	}
	if chainReason != "" {
		reasons = append(reasons, chainReason)
	}

	// Determine effective action (strictest wins).
	// mergeAction sets effectiveAction to the stricter of cur and next,
	// handling the initial empty state correctly (empty = no action yet).
	effectiveAction := ""
	mergeAction := func(cur, next string) string {
		if cur == "" {
			return next
		}
		return policy.StricterAction(cur, next)
	}
	if !verdict.Clean {
		effectiveAction = auditContentAction(opts.auditMode(), verdict, action)
		result.actions.content = effectiveAction
	}
	if policyVerdict.Matched {
		policyAction := policyAuditAction(opts.auditMode(), policyVerdict)
		result.actions.policy = policyAction
		effectiveAction = mergeAction(effectiveAction, policyAction)
	}
	result.actions.binding = bindingAction
	result.actions.chain = chainAction
	if bindingAction != "" {
		effectiveAction = mergeAction(effectiveAction, bindingAction)
	}
	if chainAction != "" {
		effectiveAction = mergeAction(effectiveAction, chainAction)
	}

	isNotification := isRPCNotification(verdict.ID)

	// Error code/message based on what triggered.
	errCode := 0
	errMsg := ""
	if verdict.Clean && policyVerdict.Matched {
		errCode = -32002
		errMsg = policyBlockedMessage(policyVerdict)
	}
	if bindingReason != "" && bindingAction == config.ActionBlock {
		errCode = -32000
		errMsg = "pipelock: " + bindingReason
	}

	// Escalation upgrade: may promote warn/ask to block for elevated sessions.
	entropyOnlyDecision := verdict.IsEntropyOnly() && !policyVerdict.Matched && bindingAction == "" && chainAction == ""
	numberOnlyDecision := verdict.IsInformationalCardRuns() && !policyVerdict.Matched && bindingAction == "" && chainAction == ""
	originalAction := effectiveAction
	scoringAction := originalAction
	result.actions.original = originalAction
	if rec != nil && !entropyOnlyDecision && !numberOnlyDecision {
		effectiveAction = decide.UpgradeAction(effectiveAction, rec.EscalationLevel(), adaptiveCfg)
		result.actions.adaptiveChecked = true
		result.actions.afterAdaptive = effectiveAction
	}
	if effectiveAction != originalAction {
		errMsg = mcpAdaptiveBlockMessage(rec, adaptiveCfg, "mcp_input", logW)
		levelLabel := session.EscalationLabel(rec.EscalationLevel())
		_, _ = fmt.Fprintf(logW, "pipelock: adaptive upgrade %s -> %s (level %s)\n", originalAction, effectiveAction, levelLabel)
		if auditLogger != nil {
			auditLogger.LogAdaptiveUpgrade(auditSessionKey, levelLabel, originalAction, effectiveAction, "mcp_input", "", "")
		}
		if m != nil {
			m.RecordAdaptiveUpgrade(originalAction, effectiveAction, levelLabel)
		}
	}

	baselineAction := ""
	if baselineIdentity != "" {
		baselineDecision := checkMCPToolCallBaselineAttempt(opts, baselineMetricsRecorder(opts, rec), baselineIdentity)
		if baselineDecision.Action != "" {
			baselineAction = baselineDecision.Action
			result.actions.baseline = baselineAction
			result.actions.baselineDeviation = baselineDecision.Deviation
			reasons = append(reasons, baselineDecision.Detail)
			effectiveAction = mergeAction(effectiveAction, baselineDecision.Action)
			scoringAction = mergeAction(scoringAction, baselineDecision.Action)
			if baselineDecision.Action == config.ActionAsk {
				errCode = -32001
				errMsg = "pipelock: MCP request blocked by behavioral baseline"
			}
		}
	}
	definitionUnavailable := false
	var preVerifyReasons []string
	var (
		deferGateEvaluated bool
		deferContractGate  mcpContractGateOutput
		deferContractErr   error
		warnCEEEvaluated   bool
		warnCEEReason      string
		warnCEEInspectMode string
		warnCEEFallback    string
		warnCEEPattern     string
		warnCEEBlockKind   string
		warnCEEContrib     []json.RawMessage
		warnGateEvaluated  bool
		warnContractGate   mcpContractGateOutput
		warnContractErr    error
		// A refusal that skipped verification must stay a refusal.
		redirectRefusal string
	)
	if canVerifyDefinition {
		shouldVerify := false
		switch effectiveAction {
		case config.ActionBlock, config.ActionAsk:
		case config.ActionRedirect:
			trimmedMsg := bytes.TrimSpace(msg)
			hasProfile := false
			if policyCfg != nil {
				_, hasProfile = policyCfg.RedirectProfiles[policyVerdict.RedirectProfile]
			}
			redirectRefusal = mcpTaskReleaseRefusal(opts, frame, taintEval, true)
			shouldVerify = !opts.receiptEffects.enabled &&
				redirectRefusal == "" &&
				(len(trimmedMsg) == 0 || trimmedMsg[0] != '[') &&
				hasProfile
		case config.ActionDefer:
			deferContractGate, deferContractErr = evaluateMCPToolGate(frame, effectiveAction, len(reasons) > 0, opts)
			deferGateEvaluated = true
			shouldVerify = deferContractErr == nil &&
				deferContractGate.Verdict != config.ActionBlock &&
				deferred.ValidateAction(opts.Transport, config.ActionDefer) == nil &&
				deferredAdmissionError(opts.deferManager(), requireReceipts && !opts.receiptEffects.enabled) == nil
		default:
			warnCEEReason = ceeRecordMCP(ceeRecordMCPOptions{
				audit:          opts.auditMode(),
				denialAudit:    &denialAudit,
				sessionKey:     sessionKey,
				entropyPayload: msg,
				frame:          frame,
				cee:            cee,
				sc:             sc,
				logW:           logW,
				logger:         auditLogger,
				inspectionMode: &warnCEEInspectMode,
				fallbackReason: &warnCEEFallback,
				matchedPattern: &warnCEEPattern,
				blockKind:      &warnCEEBlockKind,
				contributors:   &warnCEEContrib,
				egress:         opts.egress,
			})
			warnCEEEvaluated = true
			if warnCEEReason == "" {
				warnContractGate, warnContractErr = evaluateMCPToolGate(frame, effectiveAction, len(reasons) > 0, opts)
				warnGateEvaluated = true
				shouldVerify = warnContractErr == nil && warnContractGate.Verdict != config.ActionBlock
			}
		}
		if shouldVerify {
			switch opts.verifyDefinition() {
			case definitionVerifyMatched:
			case definitionVerifyUpstreamDenied:
				return failUpstreamGate()
			case definitionVerifyKillSwitch:
				return failKillSwitch()
			case definitionVerifyUnavailable:
				definitionUnavailable = true
				preVerifyReasons = append([]string(nil), reasons...)
				bindingAction = config.ActionBlock
				bindingReason = unverifiedDefinitionReason
			default:
				bindingAction = config.ActionBlock
				bindingReason = unverifiedDefinitionReason
			}
			if bindingReason != "" {
				recordBindingViolation(bindingReason, bindingAction)
				eval.BindingAction, eval.BindingReason = bindingAction, bindingReason
				receiptLayer, receiptPattern, receiptSeverity = pickAttribution(eval)
				reasons = append(reasons, bindingReason)
				result.actions.binding = bindingAction
				result.actions.original = config.ActionBlock
				if result.actions.adaptiveChecked {
					result.actions.afterAdaptive = config.ActionBlock
				}
				effectiveAction = config.ActionBlock
				errCode = -32000
				errMsg = "pipelock: " + bindingReason
				if !definitionUnavailable {
					entropyOnlyDecision = false
					numberOnlyDecision = false
					scoringAction = config.ActionBlock
				}
			}
		}
	}
	// Deferral stores its correlation ID before the receipt finalizer runs.
	// Metadata must share that ID with the deferred receipt and its resolution.
	if effectiveAction == config.ActionDefer && actionID == "" &&
		(opts.receiptEffects.enabled || IsA2AMethod(verdict.Method) || (requireReceipts && isRequiredReceiptMetadataMethod(verdict.Method))) {
		actionID = receipt.NewActionID()
	}

	// Capture: record DLP/injection input verdict before action dispatch so
	// block/ask/redirect/warn all preserve the same replay metadata.
	if !verdict.Clean {
		var rawFindings []capture.Finding
		rawFindings = append(rawFindings, dlpMatchesToFindings(verdict.Matches)...)
		rawFindings = append(rawFindings, responseMatchesToFindings(verdict.Inject, effectiveAction)...)
		rawFindings = append(rawFindings, urlFindingsToCapture(verdict.URLFindings)...)
		rawFindings = append(rawFindings, addressFindingsToCapture(verdict.AddressFindings)...)
		obs.ObserveDLPVerdict(context.Background(), &capture.DLPVerdictRecord{
			Subsurface:        "dlp_mcp_input",
			Transport:         opts.Transport,
			SessionID:         captureSessionID(opts.Transport),
			SessionIDOriginal: captureSessionIDOriginal(opts.Transport),
			ConfigHash:        opts.captureConfigHash(),
			Profile:           opts.captureProfile(),
			ActionClass:       captureActionClass,
			Request:           capture.CaptureRequest{RPCID: captureRPCID(verdict.ID)},
			TransformKind:     capture.TransformJoinedFields,
			RawFindings:       rawFindings,
			EffectiveAction:   effectiveAction,
			Outcome:           captureOutcome(effectiveAction, false),
		})
	}

	// Capture: record tool-policy verdict when policy matched. Mirrors the
	// stdio path (ForwardScannedInput) so a tool-policy hit produces a
	// mcp_tool_policy evidence entry on the HTTP transport too. Without this
	// the HTTP path enforced policy but never captured the verdict — a
	// transport-parity gap surfaced by the key-free capture work (#696).
	if policyVerdict.Matched {
		var policyFindings []capture.Finding
		for _, r := range policyVerdict.Rules {
			policyFindings = append(policyFindings, capture.Finding{
				Kind:       capture.KindToolPolicy,
				PolicyRule: r,
				Action:     policyVerdict.Action,
			})
		}
		obs.ObserveToolPolicyVerdict(context.Background(), &capture.ToolPolicyRecord{
			Subsurface:        "mcp_tool_policy",
			Transport:         opts.Transport,
			SessionID:         captureSessionID(opts.Transport),
			SessionIDOriginal: captureSessionIDOriginal(opts.Transport),
			ConfigHash:        opts.captureConfigHash(),
			Profile:           opts.captureProfile(),
			ActionClass:       captureActionClass,
			Request: capture.CaptureRequest{
				ToolName:     toolName,
				ToolArgsJSON: string(frame.Args),
				MCPMethod:    verdict.Method,
				RPCID:        captureRPCID(verdict.ID),
			},
			RawFindings:     policyFindings,
			EffectiveAction: effectiveAction,
			Outcome:         captureOutcome(effectiveAction, false),
		})
	}

	contentBlock := inputBlockedByContent(verdict, action)
	switch effectiveAction {
	case config.ActionBlock:
		_, _ = fmt.Fprintf(logW, "pipelock: input: blocked (%s)\n", joinStrings(reasons))
		denialAudit = mcpInputDecisionBlockAudit(verdict, contentBlock, policyVerdict, bindingAction, chainAction, eval.ChainPatternName, baselineAction)
		switch {
		case definitionUnavailable:
			if scoringAction == config.ActionWarn && !entropyOnlyDecision && !numberOnlyDecision && len(preVerifyReasons) > 0 {
				recordAdaptiveFinding(session.SignalWarning, "mcp_input", joinStrings(preVerifyReasons))
			}
		case entropyOnlyDecision, eval.plainToolPolicyRefusal(verdict, scoringAction, baselineAction):
		case eval.neutralInputRefusal(verdict, scoringAction, baselineAction):
			recordAdaptiveFinding(session.WordingRefusalSignal(), "mcp_input", joinStrings(reasons))
		default:
			recordAdaptiveFinding(decide.UpgradedWarningSignal(scoringAction, session.SignalBlock), "mcp_input", joinStrings(reasons))
		}
		receiptVerdict = effectiveAction
		blockReason := mcpScannerBlockReason(verdict, policyVerdict, chainAction != "")
		if bindingReason != "" && bindingAction == config.ActionBlock {
			blockReason = blockreason.SessionBinding
		}
		result.Blocked = &BlockedRequest{
			ID:             verdict.ID,
			IsNotification: isNotification,
			LogMessage:     "blocked",
			ErrorCode:      errCode,
			ErrorMessage:   errMsg,
			ErrorData:      mcpBlockReasonData(blockReason),
		}
		return result
	case config.ActionRedirect:
		if opts.receiptEffects.enabled {
			denialAudit = mcpInputGateBlockAudit(scanner.AuditMCPRedirect, mcpV3RedirectRefusal, audit.BlockClassProtective)
			receiptVerdict = config.ActionBlock
			result.Blocked = &BlockedRequest{
				ID: verdict.ID, IsNotification: isNotification,
				LogMessage: mcpV3RedirectRefusal, ErrorCode: -32002, ErrorMessage: mcpV3RedirectRefusal,
			}
			return result
		}
		reason := redirectRefusal
		if reason == "" {
			reason = mcpTaskReleaseRefusal(opts, frame, taintEval, true)
		}
		if reason != "" {
			refusalReason := taintEval.recordTaskReleaseRefusal(reason)
			receiptLayer, receiptPattern, receiptSeverity = mcpReceiptLayerTaint, refusalReason, taintReceiptSeverity(taintEval)
			denialAudit = mcpTaintDenialAudit()
			receiptVerdict = config.ActionBlock
			result.Blocked = &BlockedRequest{
				ID: frame.ID, IsNotification: isRPCNotification(frame.ID),
				ErrorCode: -32002, ErrorMessage: "pipelock: " + reason,
			}
			return result
		}
		// Batch requests cannot be redirected element-by-element. Fail closed.
		trimmedMsg := bytes.TrimSpace(msg)
		if len(trimmedMsg) > 0 && trimmedMsg[0] == '[' {
			denialAudit = mcpInputGateBlockAudit(scanner.AuditMCPRedirect, mcpRedirectBatchReason, audit.BlockClassProtective)
			_, _ = fmt.Fprintf(logW, "pipelock: input: blocked batch (%s) [redirect not supported for batches]\n", joinStrings(reasons))
			recordAdaptiveSignal(session.SignalBlock)
			receiptVerdict = config.ActionBlock
			result.Blocked = &BlockedRequest{
				ID: verdict.ID, IsNotification: isNotification,
				LogMessage: "blocked (batch redirect)", ErrorCode: -32002, ErrorMessage: errPolicyBlocked,
			}
			return result
		}
		if policyCfg == nil {
			// No policy config - fail closed.
			denialAudit = mcpInputGateBlockAudit(scanner.AuditMCPRedirect, mcpRedirectProfileReason, audit.BlockClassConfigMismatch)
			_, _ = fmt.Fprintf(logW, "pipelock: input: blocked (%s) [redirect without policy config]\n", joinStrings(reasons))
			recordAdaptiveSignal(session.SignalBlock)
			receiptVerdict = config.ActionBlock
			result.Blocked = &BlockedRequest{
				ID: verdict.ID, IsNotification: isNotification,
				LogMessage: "blocked (no policy config)", ErrorCode: -32002, ErrorMessage: errPolicyBlocked,
			}
			return result
		}
		profile, ok := policyCfg.RedirectProfiles[policyVerdict.RedirectProfile]
		if !ok {
			denialAudit = mcpInputGateBlockAudit(scanner.AuditMCPRedirect, mcpRedirectProfileReason, audit.BlockClassConfigMismatch)
			_, _ = fmt.Fprintf(logW, "pipelock: input: blocked (%s) [redirect profile %q not found]\n", joinStrings(reasons), policyVerdict.RedirectProfile)
			recordAdaptiveSignal(session.SignalBlock)
			receiptVerdict = config.ActionBlock
			result.Blocked = &BlockedRequest{
				ID: verdict.ID, IsNotification: isNotification,
				LogMessage: "blocked (redirect profile missing)", ErrorCode: -32002, ErrorMessage: errPolicyBlocked,
			}
			return result
		}
		toolName, toolArgs := extractToolCallFields(msg)
		policyRuleName := ""
		if len(policyVerdict.Rules) > 0 {
			policyRuleName = policyVerdict.Rules[0]
		}
		if requireReceipts {
			if opts.ReceiptGroup != nil && opts.ReceiptGroup.Shards != nil {
				receiptShard = opts.ReceiptGroup.Shards.Admit(receiptShard)
			}
			if err := emitMCPToolReceipt(mcpToolReceiptOpts{
				ProxyOpts: opts,
				Shard:     receiptShard, Log: logW,
				Transport: opts.Transport, ActionID: actionID, MCPMethod: mcpMethod,
				ToolName: toolName, Verdict: config.ActionRedirect,
				Layer: receiptLayer, Pattern: receiptPattern, Severity: receiptSeverity,
				Decision: taintEval, Report: redactionReport, RedactionProfile: redactionCfg.Profile,
				RequireReceipt: true, RequireReceipts: true,
			}); err != nil {
				denialAudit = mcpOperationalBlockAudit(scanner.AuditReceiptEmission, "mcp_input", mcpReceiptEmissionReason)
				receiptVerdict = config.ActionBlock
				result.Blocked = &BlockedRequest{
					ID: verdict.ID, IsNotification: isNotification,
					LogMessage: "receipt emission failed", ErrorCode: -32007,
					ErrorMessage: requiredReceiptFailureMessage(err),
					ErrorData:    mcpBlockReasonData(blockreason.ReceiptEmissionFailed),
				}
				return result
			}
			redirectReceiptEmitted = true
		}
		redirectResult := executeRedirect(profile, policyVerdict.RedirectProfile, verdict.ID, toolArgs, policyRuleName, redirectRT)
		// Determine final outcome before audit logging so the event
		// reflects the actual result delivered to the client.
		var br *BlockedRequest
		finalResult := "blocked"
		if redirectResult.Success {
			// Scan redirect handler output for prompt injection AND DLP before
			// sending to client. Handler output is untrusted - it could contain
			// secrets or injection payloads.
			scanVerdict := scanResponseOpts(redirectResult.Response, sc, ResponseScanOptions{Context: inputScanCtx}, false)
			wc := scanner.DLPWarnContextFromCtx(inputScanCtx)
			if wc.Transport == "" {
				wc.Transport = transportMCPHTTP
			}
			wc.Method = mcpWarnMethod
			wc.Resource = mcpWarnResource(verdict.Method, msg)
			if policyHash := opts.receiptPolicyHash(); policyHash != "" {
				wc.PolicyHash = policyHash
			}
			httpWarnCtx := scanner.WithDLPWarnContext(inputScanCtx, wc)
			dlpResult := sc.ScanTextForDLP(scanner.WithInboundDirection(httpWarnCtx), string(redirectResult.Response))
			finalResponseVerdict := mergeRedirectResponseDLP(scanVerdict, dlpResult)
			responseAction := config.ActionRedirect
			if !finalResponseVerdict.Clean {
				responseAction = config.ActionBlock
			}
			obs.ObserveResponseVerdict(context.Background(), &capture.ResponseVerdictRecord{
				Subsurface:        "response_redirect_output",
				Transport:         opts.Transport,
				SessionID:         captureSessionID(opts.Transport),
				SessionIDOriginal: captureSessionIDOriginal(opts.Transport),
				ConfigHash:        opts.captureConfigHash(),
				Profile:           opts.captureProfile(),
				ActionClass:       captureActionClass,
				Request:           capture.CaptureRequest{RPCID: captureRPCID(verdict.ID)},
				TransformKind:     capture.TransformRedirectOutput,
				WirePayload:       redirectResult.Response,
				RawFindings:       append(responseMatchesToFindings(finalResponseVerdict.Matches, responseAction), dlpMatchesToFindingsWithAction(finalResponseVerdict.DLPMatches, responseAction)...),
				EffectiveAction:   responseAction,
				Outcome:           captureOutcome(responseAction, finalResponseVerdict.Clean),
			})
			if !finalResponseVerdict.Clean {
				receiptLayer = mcpReceiptLayerResponse
				receiptPattern, receiptSeverity = redirectResponseAttribution(finalResponseVerdict)
			}
			if finalResponseVerdict.Error != "" {
				denialAudit = mcpResponseInspectionBlockAudit(finalResponseVerdict.Error)
				br = &BlockedRequest{
					ID: verdict.ID, IsNotification: isNotification,
					LogMessage: "blocked (redirect output scan failed)", ErrorCode: -32001,
					ErrorMessage: "pipelock: redirect handler output scan failed",
					ErrorData:    mcpBlockReasonData(blockreason.ParseError),
				}
			} else if !scanVerdict.Clean {
				denialAudit = mcpRedirectOutputBlockAudit(scanner.AuditMCPRedirectOutputInjection, mcpRedirectOutputInjectionReason)
				_, _ = fmt.Fprintf(logW, "pipelock: input: blocked redirect response (injection detected in handler output)\n")
				recordAdaptiveSignal(session.SignalBlock)
				br = &BlockedRequest{
					ID: verdict.ID, IsNotification: isNotification,
					LogMessage: "blocked (redirect output injection)", ErrorCode: -32001,
					ErrorMessage: "pipelock: redirect handler output blocked by response scanning",
				}
			} else if !dlpResult.Clean {
				denialAudit = mcpRedirectOutputBlockAudit(scanner.AuditMCPRedirectOutputDLP, mcpRedirectOutputDLPReason)
				pattern := patternUnknown
				if len(dlpResult.Matches) > 0 {
					pattern = dlpResult.Matches[0].PatternName
				}
				_, _ = fmt.Fprintf(logW, "pipelock: input: blocked redirect response (DLP match in handler output: %s)\n", pattern)
				recordAdaptiveSignal(session.SignalBlock)
				br = &BlockedRequest{
					ID: verdict.ID, IsNotification: isNotification,
					LogMessage: "blocked (redirect output DLP)", ErrorCode: -32001,
					ErrorMessage: "pipelock: redirect handler output blocked by DLP scanning",
				}
			} else {
				finalResult = redirectResultRedirected
				_, _ = fmt.Fprintf(logW, "pipelock: input: redirected via profile %q (%dms)\n", policyVerdict.RedirectProfile, redirectResult.LatencyMs)
				br = &BlockedRequest{
					ID: verdict.ID, IsNotification: isNotification,
					LogMessage: "redirected", SyntheticResponse: redirectResult.Response,
				}
			}
		} else {
			// Redirect handler failed - fall through to block (fail-closed).
			denialAudit = mcpInputGateBlockAudit(scanner.AuditMCPRedirect, mcpRedirectHandlerReason, audit.BlockClassInfrastructureError)
			_, _ = fmt.Fprintf(logW, "pipelock: input: blocked (%s) [redirect failed: %s]\n", joinStrings(reasons), redirectResult.Error)
			recordAdaptiveSignal(session.SignalBlock)
			br = &BlockedRequest{
				ID: verdict.ID, IsNotification: isNotification,
				LogMessage: "blocked (redirect failed)", ErrorCode: -32002, ErrorMessage: errPolicyBlocked,
			}
		}
		if auditLogger != nil {
			auditLogger.LogToolRedirect(audit.ToolRedirectEvent{
				SessionID:       auditSessionKey,
				ToolName:        toolName,
				ArgsDigest:      argsDigest(toolArgs),
				RedirectProfile: policyVerdict.RedirectProfile,
				RedirectReason:  profile.Reason,
				PolicyRule:      policyRuleName,
				Result:          finalResult,
				LatencyMs:       redirectResult.LatencyMs,
			})
		}
		if finalResult == redirectResultRedirected {
			receiptVerdict = config.ActionRedirect
		} else {
			receiptVerdict = config.ActionBlock
		}
		result.Blocked = br
		return result
	case config.ActionDefer:
		contractGate, contractErr := deferContractGate, deferContractErr
		if !deferGateEvaluated {
			contractGate, contractErr = evaluateMCPToolGate(frame, effectiveAction, len(reasons) > 0, opts)
		}
		if contractErr != nil {
			denialAudit = mcpInputGateBlockAudit(scanner.AuditContract, mcpContractEvalReason, audit.BlockClassInfrastructureError)
			_, _ = fmt.Fprintf(logW, "pipelock: contract tool-call evaluation failed: %v\n", contractErr)
			receiptVerdict = config.ActionBlock
			result.Blocked = &BlockedRequest{
				ID:             verdict.ID,
				IsNotification: isRPCNotification(verdict.ID),
				LogMessage:     "contract tool-call evaluation failed",
				ErrorCode:      -32006,
				ErrorMessage:   "pipelock: contract tool-call evaluation failed",
			}
			return result
		}
		if contractGate.Verdict == config.ActionBlock {
			denialAudit = mcpInputGateBlockAudit(scanner.AuditContract, mcpContractDenyAuditReason, audit.BlockClassProtective)
			_, _ = fmt.Fprintf(logW, "pipelock: contract blocked %s %q (%s)\n", enforcementKind, enforcementTarget, contractGate.Reason)
			receiptVerdict = config.ActionBlock
			receiptContractGate = &contractGate
			result.Blocked = ptrMCPBlockedRequest(mcpContractBlockRequest(verdict.ID, contractGate, "pipelock: request blocked by live-lock contract"))
			return result
		}
		manager := opts.deferManager()
		if err := deferred.ValidateAction(opts.Transport, config.ActionDefer); err != nil {
			denialAudit = mcpInputGateBlockAudit(scanner.AuditMCPDefer, mcpDeferUnsupportedReason, audit.BlockClassConfigMismatch)
			_, _ = fmt.Fprintf(logW, "pipelock: input: blocked (%s) [%v]\n", joinStrings(reasons), err)
			recordAdaptiveSignal(session.SignalBlock)
			receiptVerdict = config.ActionBlock
			result.Blocked = &BlockedRequest{
				ID:             verdict.ID,
				IsNotification: isNotification,
				LogMessage:     "blocked (defer unsupported)",
				ErrorCode:      -32002,
				ErrorMessage:   err.Error(),
			}
			return result
		}
		if err := deferredAdmissionError(manager, requireReceipts && !opts.receiptEffects.enabled); err != nil {
			denialAudit = mcpInputGateBlockAudit(scanner.AuditMCPDefer, mcpDeferDisabledReason, audit.BlockClassConfigMismatch)
			_, _ = fmt.Fprintf(logW, "pipelock: input: blocked (%s) [%v]\n", joinStrings(reasons), err)
			recordAdaptiveSignal(session.SignalBlock)
			receiptVerdict = config.ActionBlock
			result.Blocked = &BlockedRequest{
				ID:             verdict.ID,
				IsNotification: isNotification,
				LogMessage:     "blocked (defer disabled)",
				ErrorCode:      -32002,
				ErrorMessage:   deferredAdmissionMessage(err),
			}
			return result
		}
		receiptVerdict = config.ActionDefer
		receiptDecisionPhase = receipt.DecisionPhaseDefer
		receiptDeferID = actionID
		receiptResolutionPolicy = deferred.ReceiptPolicyString(manager.Policy(), policyVerdict.ResolutionPolicy)
		receiptSessionID = sessionKey
		receiptSessionIDOriginal = auditSessionKey
		_, toolArgs := extractToolCallFields(result.ForwardMessage)
		resolverProfileName := policyVerdict.ResolutionPolicy.ResolverProfile
		var resolverProfile config.DeferResolverProfile
		if resolverProfileName != "" && policyCfg != nil {
			resolverProfile = policyCfg.DeferResolverProfiles[resolverProfileName]
		}
		result.Deferred = &DeferredRequest{
			ID:                  verdict.ID,
			IsNotification:      isNotification,
			DeferID:             actionID,
			ForwardMessage:      result.ForwardMessage,
			ToolName:            toolName,
			BaselineIdentity:    baselineIdentity,
			Method:              verdict.Method,
			Reason:              joinStrings(reasons),
			SessionID:           sessionKey,
			SessionIDOriginal:   auditSessionKey,
			ResolutionPolicy:    policyVerdict.ResolutionPolicy,
			ResolverProfile:     resolverProfile,
			ResolverProfileName: resolverProfileName,
			ArgDigest:           argsDigest(toolArgs),
			Arguments:           toolArgs,
			taskTaint:           taintEval,
		}
		return result
	case config.ActionAsk:
		// HITL for input scanning is impractical - fall back to block (same as stdio proxy).
		result.actions.askFallback = true
		_, _ = fmt.Fprintf(logW, "pipelock: input: blocked (%s) [ask not supported for input scanning]\n", joinStrings(reasons))
		denialAudit = mcpInputDecisionBlockAudit(verdict, contentBlock || (!verdict.Clean && !policyVerdict.Matched && bindingAction == "" && chainAction == "" && baselineAction == ""), policyVerdict, bindingAction, chainAction, eval.ChainPatternName, baselineAction)
		if eval.neutralInputRefusal(verdict, scoringAction, baselineAction) {
			recordAdaptiveSignal(session.WordingRefusalSignal())
		} else {
			recordAdaptiveSignal(session.SignalBlock)
		}
		receiptVerdict = config.ActionBlock
		result.Blocked = &BlockedRequest{
			ID:             verdict.ID,
			IsNotification: isNotification,
			LogMessage:     "blocked (ask fallback)",
			ErrorCode:      errCode,
			ErrorMessage:   errMsg,
		}
		return result
	default: // warn
		if len(reasons) > 0 {
			_, _ = fmt.Fprintf(logW, "pipelock: input: warning (%s)\n", joinStrings(reasons))
			if !entropyOnlyDecision && !numberOnlyDecision {
				recordAdaptiveFinding(session.SignalWarning, "mcp_input", joinStrings(reasons))
			}
		}
		// Cross-request exfiltration check even in warn mode.
		// The MCP session key is the CEE key verbatim. It is issued by the
		// transport, not supplied by the caller, so there is no self-declared
		// agent name to namespace by. Namespacing CEE state by a
		// caller-controlled name would let a client rotate that name to
		// partition a secret across buckets and evade accumulation.
		ceeKey := sessionKey
		inspectionMode, fallbackReason, matchedPattern, ceeBlockKind := warnCEEInspectMode, warnCEEFallback, warnCEEPattern, warnCEEBlockKind
		ceeContributors := warnCEEContrib
		reason := warnCEEReason
		if !warnCEEEvaluated {
			ceeOpts := ceeRecordMCPOptions{
				audit:          opts.auditMode(),
				denialAudit:    &denialAudit,
				sessionKey:     ceeKey,
				entropyPayload: msg,
				frame:          frame,
				cee:            cee,
				sc:             sc,
				logW:           logW,
				logger:         auditLogger,
				inspectionMode: &inspectionMode,
				fallbackReason: &fallbackReason,
				matchedPattern: &matchedPattern,
				blockKind:      &ceeBlockKind,
				contributors:   &ceeContributors,
				egress:         opts.egress,
			}
			reason = ceeRecordMCP(ceeOpts)
		}
		if reason != "" {
			// Capture: record CEE verdict (warn-path).
			obs.ObserveCEEVerdict(context.Background(), &capture.CEERecord{
				Subsurface:        "cee_mcp_http",
				Transport:         opts.Transport,
				SessionID:         captureSessionID(opts.Transport),
				SessionIDOriginal: captureSessionIDOriginal(opts.Transport),
				ConfigHash:        opts.captureConfigHash(),
				Profile:           opts.captureProfile(),
				ActionClass:       captureActionClass,
				Request:           capture.CaptureRequest{RPCID: captureRPCID(verdict.ID), CEEContributors: ceeContributors},
				RawFindings: []capture.Finding{{
					Kind:   capture.KindCEE,
					Action: config.ActionBlock,
				}},
				EffectiveAction: config.ActionBlock,
				Outcome:         capture.OutcomeBlocked,
				InspectionMode:  inspectionMode,
				FallbackReason:  fallbackReason,
			})
			// A method that carries neither a tool call nor required receipt
			// metadata never minted a receipt identity, and the emitter drops a
			// receipt with an empty action ID. Mint one here so a CEE block on
			// any method leaves evidence, matching the authorization path in
			// the deferred finalizer above.
			if actionID == "" {
				actionID = receipt.NewActionID()
			}
			if toolName == "" {
				toolName = mcpMethod
			}
			receiptVerdict = config.ActionBlock
			receiptLayer = "cross_request"
			receiptPattern = ceeBlockKind
			if matchedPattern != "" {
				receiptPattern = matchedPattern
			}
			receiptSeverity = "critical"
			result.Blocked = &BlockedRequest{
				ID:             verdict.ID,
				IsNotification: isRPCNotification(verdict.ID),
				LogMessage:     "CEE blocked",
				ErrorCode:      -32005,
				ErrorMessage:   fmt.Sprintf("pipelock: %s", reason),
			}
			return result
		}
		contractGate, contractErr := warnContractGate, warnContractErr
		if !warnGateEvaluated {
			contractGate, contractErr = evaluateMCPToolGate(frame, effectiveAction, len(reasons) > 0, opts)
		}
		if contractErr != nil {
			denialAudit = mcpInputGateBlockAudit(scanner.AuditContract, mcpContractEvalReason, audit.BlockClassInfrastructureError)
			_, _ = fmt.Fprintf(logW, "pipelock: contract tool-call evaluation failed: %v\n", contractErr)
			receiptVerdict = config.ActionBlock
			result.Blocked = &BlockedRequest{
				ID:             verdict.ID,
				IsNotification: isRPCNotification(verdict.ID),
				LogMessage:     "contract tool-call evaluation failed",
				ErrorCode:      -32006,
				ErrorMessage:   "pipelock: contract tool-call evaluation failed",
			}
			return result
		}
		if contractGate.Verdict == config.ActionBlock {
			denialAudit = mcpInputGateBlockAudit(scanner.AuditContract, mcpContractDenyAuditReason, audit.BlockClassProtective)
			_, _ = fmt.Fprintf(logW, "pipelock: contract blocked %s %q (%s)\n", enforcementKind, enforcementTarget, contractGate.Reason)
			receiptVerdict = config.ActionBlock
			receiptContractGate = &contractGate
			result.Blocked = ptrMCPBlockedRequest(mcpContractBlockRequest(verdict.ID, contractGate, "pipelock: request blocked by live-lock contract"))
			return result
		}
		if verdict.Method == methodToolsCall {
			var decorateErr error
			result.ForwardMessage, decorateErr = decorateMCPToolMessage(msg, envelopeEmitter, actionID, verdict.Method, toolName, config.ActionWarn, taintEval)
			if decorateErr != nil {
				denialAudit = mcpInputGateBlockAudit(scanner.AuditMediationEnvelope, mcpEnvelopeReason, audit.BlockClassInfrastructureError)
				result.Blocked = &BlockedRequest{
					ID:             verdict.ID,
					IsNotification: isRPCNotification(verdict.ID),
					LogMessage:     "mediation envelope injection failed",
					ErrorCode:      -32002,
					ErrorMessage:   "pipelock: mediation envelope injection failed",
				}
				return result
			}
			receiptVerdict = config.ActionWarn
			receiptContractGate = &contractGate
		}
		return result // forward
	}
}
