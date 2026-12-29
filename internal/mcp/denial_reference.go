// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"bytes"
	"encoding/json"
	"strings"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/decide"
	"github.com/luckyPipewrench/pipelock/internal/receipt"
	"github.com/luckyPipewrench/pipelock/internal/receiptcontent"
)

// uniformRefusalMessage is the one message every block_all refusal carries.
// An ID in it would tell the caller which refusal it got.
var uniformRefusalMessage = "pipelock: " + decide.AdaptiveBlockMessage("session_deny")

const rpcErrorRequestIDKey = "request_id"

// referenceReply adds the audited request ID to a refusal the caller is about
// to receive, in error.data.request_id and error.message. It adds nothing when
// no audit event carries the ID. The lookup command needs a JSON file that
// explain event can open, the same condition the HTTP headers use. Applying it
// twice changes nothing, so adapters can each finish the same reply.
func (t *mcpTerminalDecision) referenceReply(reply []byte) []byte {
	if t == nil || !t.logger.RecordsBlocked() || !receiptcontent.ValidRequestID(t.scope.requestID) {
		return reply
	}
	trimmed := bytes.TrimSpace(reply)
	if len(trimmed) == 0 {
		return reply
	}
	if trimmed[0] != '[' {
		return t.referenceError(reply)
	}
	var members []json.RawMessage
	if json.Unmarshal(trimmed, &members) != nil {
		return reply
	}
	for i := range members {
		members[i] = t.referenceError(members[i])
	}
	batch, err := json.Marshal(members)
	if err != nil {
		return reply
	}
	return batch
}

// referenceError returns anything that is not one of Pipelock's own error
// objects unchanged, byte for byte.
func (t *mcpTerminalDecision) referenceError(reply []byte) []byte {
	var envelope struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      json.RawMessage `json:"id"`
		Error   *rpcErrorDetail `json:"error"`
	}
	decoder := json.NewDecoder(bytes.NewReader(reply))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&envelope) != nil || envelope.Error == nil || envelope.Error.Message == uniformRefusalMessage {
		return reply
	}
	id, detail := t.scope.requestID, *envelope.Error
	if !strings.Contains(detail.Message, id) {
		detail.Message += " [Pipelock ref: " + id + "]"
		if t.logger.RecordsBlockedJSON() {
			detail.Message += ". Ask the operator to run: pipelock explain event " + id
		}
	}
	// Data that is not an object keeps its shape; the message still has the ID.
	fields := map[string]json.RawMessage{}
	if data := bytes.TrimSpace(detail.Data); len(data) == 0 || json.Unmarshal(data, &fields) == nil {
		if fields == nil { // a JSON null
			fields = map[string]json.RawMessage{}
		}
		fields[rpcErrorRequestIDKey], _ = json.Marshal(id)
		detail.Data, _ = json.Marshal(fields)
	}
	referenced, err := json.Marshal(rpcError{JSONRPC: envelope.JSONRPC, ID: envelope.ID, Error: detail})
	if err != nil {
		return reply
	}
	return referenced
}

// linkBlockedResponse signs a blocked response under the request ID its audit
// event will carry, so the event and the receipt name each other. The client's
// JSON-RPC ID cannot join them: two sessions can both send 1. The signed target
// still holds it. Without an audit event the receipt keeps the JSON-RPC ID.
// The ID is minted here because the receipt is signed before the denial.
func (o *MCPProxyOpts) linkBlockedResponse(evidence *receipt.EmitOpts) {
	if evidence.Verdict != config.ActionBlock || !o.AuditLogger.RecordsBlocked() {
		return
	}
	o.ensureDenialRequestID()
	if o.requestID != "" {
		evidence.RequestID = o.requestID
	}
}

// ensureDenialRequestID mints the ID that this message's receipt and denial
// share, unless a listener already chose one for its request.
func (o *MCPProxyOpts) ensureDenialRequestID() {
	if o.requestID == "" {
		o.requestID = receiptcontent.NewRequestID()
	}
}
