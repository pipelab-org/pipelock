// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package mcp

import "github.com/luckyPipewrench/pipelock/internal/mcp/transport"

// serverIdentityMessageWriter checks again at the output boundary. A reload
// may occur during scanning or a wait for operator approval, after the
// per-message admission check has passed.
type serverIdentityMessageWriter struct {
	writer transport.MessageWriter
	opts   MCPProxyOpts
}

func (w *serverIdentityMessageWriter) WriteMessage(msg []byte) error {
	return w.writeMessageBefore(msg, nil)
}

func (w *serverIdentityMessageWriter) writeMessageBefore(msg []byte, beforeWrite func()) error {
	if err := w.opts.checkServerIdentity(); err != nil {
		dropMCPDenial(w.opts, mcpIdentityMcpResponseDenialAudit(), "response")
		return &mcpFinalizedDenialError{err: err}
	}
	return writeMCPMessageBefore(w.writer, msg, beforeWrite)
}

func (w *serverIdentityMessageWriter) writeDeniedMessage(msg []byte) error {
	if err := w.opts.checkServerIdentity(); err != nil {
		return err
	}
	return deliverMCPDeniedMessage(w.writer, msg)
}
