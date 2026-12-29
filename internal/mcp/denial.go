// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"errors"
	"io"
	"sync"

	"github.com/luckyPipewrench/pipelock/internal/audit"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/mcp/transport"
	"github.com/luckyPipewrench/pipelock/internal/receipt"
	"github.com/luckyPipewrench/pipelock/internal/receiptcontent"
)

type mcpDenialAudit struct {
	recordedID string
	policyHash string
	kind       mcpDenialKind
	pattern    string
	context    *audit.LogContext
	detail     audit.BlockDetail
}

type mcpDenialScope struct {
	transport string
	direction string
	method    string
	requestID string
}

type mcpTerminalDecision struct {
	once         sync.Once
	audit        mcpDenialAudit
	scope        mcpDenialScope
	logger       *audit.Logger
	projectReply func([]byte) []byte
}

type mcpDenial struct {
	decision *mcpTerminalDecision
	reply    []byte
	framed   bool // HTTP/SSE bytes have already passed the message projection
}

type (
	mcpDenialAdapter  interface{ deliverDeniedReply([]byte) error }
	mcpDeniedDelivery func([]byte) error
)

func (f mcpDeniedDelivery) deliverDeniedReply(reply []byte) error { return f(reply) }

// newMCPDenial allocates identity at the terminal decision, never by RPC ID.
// Unknown descriptors preserve enforcement and use a fixed operational event.
func newMCPDenial(opts MCPProxyOpts, descriptor mcpDenialAudit, direction string, reply []byte) *mcpDenial {
	if _, valid := denialSpec(descriptor.kind); !valid {
		descriptor = mcpDenialAudit{kind: "unclassified"}
	}
	method := "MCP"
	if spec, _ := denialSpec(descriptor.kind); spec.resource == "mcp-input" {
		method = "CEE"
	}
	create := func() *mcpTerminalDecision {
		requestID := opts.requestID
		if requestID == "" {
			requestID = receiptcontent.NewRequestID()
		}
		terminal := &mcpTerminalDecision{
			audit: descriptor, logger: opts.AuditLogger,
			scope: mcpDenialScope{transport: firstNonEmpty(opts.Transport, transportMCPStdio), direction: direction, method: method, requestID: requestID},
		}
		if !descriptor.keepsOwnRefusal() {
			terminal.projectReply = func(reply []byte) []byte { return adaptiveDeniedReply(opts, reply) }
		}
		return terminal
	}
	terminal := create
	if opts.denialTerminal != nil {
		terminal = func() *mcpTerminalDecision { return opts.denialTerminal.load(create) }
	}
	return &mcpDenial{decision: terminal(), reply: reply}
}

// finishMCPDenial owns the one canonical emission attempt. Sink failure never
// changes enforcement. Delivery is attempted after audit, including silent drops.
func finishMCPDenial(d *mcpDenial, adapter mcpDenialAdapter) error {
	d.decision.once.Do(func() {
		terminal := d.decision
		if terminal.logger == nil {
			return
		}
		spec, _ := denialSpec(terminal.audit.kind)
		reason := spec.reason
		if reason == "" || (spec.kind == "cee_fragment_decode_limit" && terminal.audit.pattern != "") {
			reason = terminal.audit.pattern
		}
		if reason == "" {
			reason = spec.label
		}
		ctx := mustMCPAuditContext(terminal.logger, terminal.scope.method, spec.resource).WithMCPProtocolMarker()
		if terminal.audit.context != nil {
			ctx = *terminal.audit.context
		}
		ctx = ctx.WithMCPRoute(terminal.scope.transport, terminal.scope.direction).WithRequestID(terminal.scope.requestID)
		ctx = ctx.WithDecisionEvidence(terminal.audit.recordedID, terminal.audit.policyHash)
		detail := terminal.audit.detail
		detail.Class = spec.class
		terminal.logger.LogMCPBlocked(ctx, spec.label, reason, detail)
	})
	reply := d.reply
	if !d.framed {
		if d.decision.projectReply != nil {
			reply = d.decision.projectReply(reply)
		}
		reply = d.decision.referenceReply(reply)
	}
	if err := adapter.deliverDeniedReply(reply); err != nil {
		return &mcpFinalizedDenialError{err: err}
	}
	return nil
}

func dropMCPDenial(opts MCPProxyOpts, descriptor mcpDenialAudit, direction string) {
	if direction == "response" && opts.responseDropped != nil {
		opts.responseDropped()
	}
	_ = finishMCPDenial(newMCPDenial(opts, descriptor, direction, nil), mcpDeniedDelivery(func([]byte) error { return nil }))
}

func mcpInputDenialEvidence(opts MCPProxyOpts, frame MCPFrame, descriptor mcpDenialAudit, evidence receipt.EmitOpts) receipt.EmitOpts {
	evidence.Transport = firstNonEmpty(evidence.Transport, opts.Transport)
	evidence.RequestID = canonicalID(frame.ID)
	evidence.Method = firstNonEmpty(evidence.Method, frame.Method)
	evidence.Target = firstNonEmpty(evidence.Target, firstNonEmpty(frame.ToolCallName, frame.Method))
	evidence.Layer = firstNonEmpty(evidence.Layer, mcpReceiptLayerInput)
	evidence.Pattern = firstNonEmpty(evidence.Pattern, descriptor.pattern)
	evidence.Severity = firstNonEmpty(evidence.Severity, config.SeverityHigh)
	return opts.withReceiptPolicyHash(evidence)
}

func dropMCPInputNotification(opts MCPProxyOpts, logW io.Writer, descriptor mcpDenialAudit, frame MCPFrame) {
	dropMCPDenial(opts, descriptor, "input")
	if !opts.receiptEffects.enabled {
		return
	}
	evidence := mcpInputDenialEvidence(opts, frame, descriptor, receipt.EmitOpts{})
	logMCPV3Error(logW, opts.refuseV3Reply(opts.warnContext(), mcpV3ReplyEvidence(evidence)))
}

// mcpSignedDenial is a v3 refusal recorded ahead of its delivery.
type mcpSignedDenial struct {
	id, policyHash string // empty when the refusal could not be recorded
	deliver        func([]byte) error
}

// writeMCPDenial replaces *reply with the bytes handed to the client, so the
// caller's outcome evidence counts what was sent.
func writeMCPDenial(opts MCPProxyOpts, descriptor mcpDenialAudit, writer transport.MessageWriter, reply *[]byte) error {
	signed := mcpSignedDenial{deliver: func(reply []byte) error { return deliverMCPDeniedMessage(writer, reply) }}
	if signer, ok := writer.(interface{ signDenial([]byte) mcpSignedDenial }); ok {
		// Record the refusal before the audit event so the event can name it.
		signed = signer.signDenial(*reply)
	} else if opts.signResponseDenial != nil {
		signed.id, signed.policyHash = opts.signResponseDenial()
	}
	if signed.id != "" {
		descriptor.recordedID, descriptor.policyHash = signed.id, signed.policyHash
	}
	d := newMCPDenial(opts, descriptor, "response", *reply)
	return finishMCPDenial(d, mcpDeniedDelivery(func(delivered []byte) error {
		*reply = delivered
		if opts.responseDenial != nil {
			opts.responseDenial(d.decision)
		}
		return signed.deliver(delivered)
	}))
}

// sendMCPDenial is the stdio input handoff adapter. Notification suppression is
// downstream of finalization, so notifications leave the same canonical event.
func sendMCPDenial(opts MCPProxyOpts, descriptor mcpDenialAudit, br BlockedRequest, out chan<- BlockedRequest) {
	d := newMCPDenial(opts, descriptor, "input", nil)
	br.terminal = d.decision
	adaptiveBlockedRequest(opts, descriptor, &br)
	_ = finishMCPDenial(d, mcpDeniedDelivery(func([]byte) error { out <- br; return nil }))
}

// inputMCPDenial is the HTTP/WS input result adapter. The decision pointer is
// retained in the handoff so a later wire adapter can reuse its emission state.
func inputMCPDenial(opts MCPProxyOpts, descriptor mcpDenialAudit, br *BlockedRequest) *BlockedRequest {
	if br == nil {
		return nil
	}
	d := newMCPDenial(opts, descriptor, "input", nil)
	br.terminal = d.decision
	adaptiveBlockedRequest(opts, descriptor, br)
	_ = finishMCPDenial(d, mcpDeniedDelivery(func([]byte) error { return nil }))
	return br
}

// Successful redirects are synthetic results, never terminal denials.
type mcpSyntheticResult struct {
	response     []byte
	notification bool
	logMessage   string
}

// The legacy channel is a wire handoff only. Success has a separate typed
// disposition before entering it and never acquires a terminal denial.
func sendMCPSynthetic(result mcpSyntheticResult, out chan<- BlockedRequest) {
	out <- BlockedRequest{SyntheticResponse: result.response, IsNotification: result.notification, LogMessage: result.logMessage}
}

func deliverMCPSynthetic(result *mcpSyntheticResult, writer transport.MessageWriter) error {
	if result.notification {
		return nil
	}
	return writer.WriteMessage(result.response)
}

func writeMCPResponseDisposition(opts MCPProxyOpts, descriptor mcpDenialAudit, writer transport.MessageWriter, reply *[]byte, denied bool) error {
	if denied {
		return writeMCPDenial(opts, descriptor, writer, reply)
	}
	return writeMCPForwardedMessage(writer, *reply)
}

func writeMCPForwardedMessage(writer transport.MessageWriter, msg []byte) error {
	return writer.WriteMessage(msg)
}

// writeMCPMessageBefore runs beforeWrite after delivery checks and before the
// first write. Writers with their own admission checks pass it to the next
// writer after those checks succeed.
func writeMCPMessageBefore(writer transport.MessageWriter, msg []byte, beforeWrite func()) error {
	if beforeWrite != nil {
		if guarded, ok := writer.(interface{ writeMessageBefore([]byte, func()) error }); ok {
			return guarded.writeMessageBefore(msg, beforeWrite)
		}
		beforeWrite()
	}
	return writer.WriteMessage(msg)
}

// deliverMCPInputResult preserves the shared terminal identity across input
// handoff and wire delivery. Successful synthetic redirects have no denial.
func deliverMCPInputResult(opts MCPProxyOpts, br BlockedRequest, writer transport.MessageWriter) error {
	var delivered []byte
	return deliverMCPInputReply(opts, br, writer, &delivered)
}

// deliverMCPInputReply also stores the refusal it handed to the client.
func deliverMCPInputReply(opts MCPProxyOpts, br BlockedRequest, writer transport.MessageWriter, delivered *[]byte) error {
	var reply []byte
	if br.SyntheticResponse != nil {
		reply = br.SyntheticResponse
	} else {
		reply = blockRequestResponse(br)
	}
	if br.terminal == nil && br.SyntheticResponse != nil {
		if br.IsNotification {
			return nil
		}
		return writer.WriteMessage(reply)
	}
	terminal := br.terminal
	if terminal == nil {
		terminal = newMCPDenial(opts, mcpDenialAudit{}, "input", nil).decision
	}
	return finishMCPDenial(&mcpDenial{decision: terminal, reply: reply}, mcpDeniedDelivery(func(reply []byte) error {
		*delivered = reply
		if local, ok := writer.(*mcpV3LocalWriter); ok {
			return local.writeInputDenial(br, reply)
		}
		if br.IsNotification {
			return nil
		}
		return deliverMCPDeniedMessage(writer, reply)
	}))
}

func writeMCPInputDenial(opts MCPProxyOpts, descriptor mcpDenialAudit, writer transport.MessageWriter, frame MCPFrame, reply []byte) error {
	return writeMCPInputDenialReply(opts, descriptor, writer, frame, &reply)
}

// writeMCPInputDenialReply replaces *reply with the bytes handed to the client.
func writeMCPInputDenialReply(opts MCPProxyOpts, descriptor mcpDenialAudit, writer transport.MessageWriter, frame MCPFrame, reply *[]byte) error {
	br := BlockedRequest{ID: frame.ID, SyntheticResponse: *reply}
	br.v3Evidence = mcpInputDenialEvidence(opts, frame, descriptor, receipt.EmitOpts{})
	inputMCPDenial(opts, descriptor, &br)
	return deliverMCPInputReply(opts, br, writer, reply)
}

// mcpDeferredTerminal shares one decision across retries of a held call's
// terminal callback. Separate holds, even with equal RPC IDs, get fresh slots.
type mcpDeferredTerminal struct {
	once     sync.Once
	decision *mcpTerminalDecision
}

func (s *mcpDeferredTerminal) load(create func() *mcpTerminalDecision) *mcpTerminalDecision {
	s.once.Do(func() { s.decision = create() })
	return s.decision
}

// Revocation-aware writers retain their final gate for denied replies, without
// turning a failed error delivery into a second terminal decision.
func deliverMCPDeniedMessage(writer transport.MessageWriter, reply []byte) error {
	if denied, ok := writer.(interface{ writeDeniedMessage([]byte) error }); ok {
		return denied.writeDeniedMessage(reply)
	}
	return writer.WriteMessage(reply)
}

// Carry finalization through existing error wrapping so listener fallbacks do
// not create a second event when delivery of an already denied frame fails.
type mcpFinalizedDenialError struct{ err error }

func (e *mcpFinalizedDenialError) Error() string { return e.err.Error() }
func (e *mcpFinalizedDenialError) Unwrap() error { return e.err }

func mcpDenialWasFinalized(err error) bool {
	var denied *mcpFinalizedDenialError
	return errors.As(err, &denied)
}
