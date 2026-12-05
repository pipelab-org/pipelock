// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package runtime

import (
	"fmt"
	"io"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/hitl"
)

func needsHITLApprover(cfg *config.Config) bool {
	if cfg == nil {
		return false
	}
	if cfg.ResponseScanning.Action == config.ActionAsk {
		return true
	}
	return cfg.Taint.Enabled && cfg.Taint.Policy != config.ModePermissive
}

func newRuntimeApprover(cfg *config.Config) *hitl.Approver {
	if !needsHITLApprover(cfg) {
		return nil
	}
	return hitl.New(cfg.ResponseScanning.AskTimeoutSeconds)
}

func approverIsTerminal(a *hitl.Approver) bool {
	return a != nil && a.IsTerminal()
}

func emitApprovalReachabilityNotices(w io.Writer, prefix string, cfg *config.Config, ctx config.ApprovalReachabilityContext) {
	if w == nil || cfg == nil {
		return
	}
	for _, line := range config.FormatApprovalReachabilityNotices(cfg.AssessApprovalReachability(ctx)) {
		_, _ = fmt.Fprintf(w, "%s%s\n", prefix, line)
	}
}

func (s *Server) adminSessionAPIReady(cfg *config.Config) bool {
	if s == nil || s.proxy == nil || cfg == nil {
		return false
	}
	return s.proxy.SessionAPI() != nil && cfg.EffectiveKillSwitchAPIToken() != "" && cfg.SessionProfiling.Enabled
}

func (s *Server) approvalReachabilityContext(cfg *config.Config) config.ApprovalReachabilityContext {
	adminAPIReady := s.adminSessionAPIReady(cfg)
	surfaces := []string{"forward_http", "tls_intercept", "connect_passthrough", "fetch", "reverse_http", "websocket"}
	ctx := config.ApprovalReachabilityContext{
		StdinIsTerminal:    s.approverIsTerminal,
		RuntimeSurfaces:    surfaces,
		AdminAPIConfigured: &adminAPIReady,
	}
	if s.hasMCPListen {
		ctx.RuntimeSurfaces = append(ctx.RuntimeSurfaces, "mcp_http_listener")
		// pipelock run --mcp-listen shares s.proxy.SessionStore() with the
		// admin session API, so authenticated listener sessions can receive
		// /api/v1/sessions/{key}/task grants whenever the admin session API is
		// mounted and active.
		mcpTaskReady := adminAPIReady
		mcpDeferReady := false
		mcpListenerAuth := s.mcpListenerBearerToken != "" || s.opts.MCPAuthTokenFile != ""
		ctx.MCPTaskAPIConfigured = &mcpTaskReady
		ctx.MCPDeferAPIConfigured = &mcpDeferReady
		ctx.MCPListenerAuthConfigured = &mcpListenerAuth
	}
	return ctx
}
