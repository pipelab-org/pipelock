// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"context"
	"encoding/json"

	"github.com/luckyPipewrench/pipelock/internal/mcp/tools"
	"github.com/luckyPipewrench/pipelock/internal/mcp/transport"
)

// A flight belongs to one authenticated listener state. Never cache a positive
// result across calls or share a result across upstream sessions.
type definitionFlight struct {
	session, protocol, tool, digest string
	version                         uint64
	done                            chan struct{}
	matched                         bool
	// leaderEnded marks a failure caused by the initiating request ending. It
	// says nothing about the upstream definition, so followers retry it.
	leaderEnded bool
}

func (d mcpContractDiscoveryRequest) verifyApproved(digest string) bool {
	if digest == "" || d.state.revoked.Load() {
		return false
	}
	ctx, cancel := context.WithTimeout(d.request.Context(), upstreamIdleReadTimeout)
	defer cancel()
	state := d.state
	session := d.request.Header.Get("Mcp-Session-Id")
	protocol := d.request.Header.Get(listenerProtocolVersion)
	for ctx.Err() == nil {
		state.discoveryMu.Lock()
		f := state.verification
		leader := f == nil
		if leader {
			f = &definitionFlight{session: session, protocol: protocol, tool: d.tool, digest: digest, version: state.inventoryVersion.Load(), done: make(chan struct{})}
			state.verification = f
		}
		state.discoveryMu.Unlock()
		if leader {
			f.matched = d.matchInventory(ctx, f)
			f.leaderEnded = ctx.Err() != nil
			state.discoveryMu.Lock()
			state.verification = nil
			close(f.done)
			state.discoveryMu.Unlock()
		} else {
			select {
			case <-ctx.Done():
				return false
			case <-f.done:
			}
			if f.session != session || f.protocol != protocol || f.tool != d.tool || f.digest != digest {
				continue
			}
			if !f.matched && f.leaderEnded {
				continue
			}
		}
		if !f.matched || state.contractMu.RLock(ctx) != nil {
			return false
		}
		defer state.contractMu.RUnlock()
		cfg := d.opts.toolCfg()
		return ctx.Err() == nil && !state.revoked.Load() && state.inventoryVersion.Load() == f.version &&
			cfg != nil && cfg.RefusalForCall(d.tool) == "" && (!state.baseline.HasBaseline() || state.baseline.IsKnownTool(d.tool))
	}
	return false
}

func (d mcpContractDiscoveryRequest) matchInventory(ctx context.Context, f *definitionFlight) bool {
	d.requireOriginal = true
	var matched tools.ToolDef
	remaining := transport.MaxLineSize
	seen := make(map[string]bool)
	cursors := make(map[string]bool)
	var cursor *string
	for {
		line, err := d.page(ctx, cursor, &remaining)
		if err != nil {
			return false
		}
		var response struct {
			Result struct {
				Tools []tools.ToolDef `json:"tools"`
				Next  *string         `json:"nextCursor"`
			} `json:"result"`
		}
		if json.Unmarshal(line, &response) != nil || response.Result.Tools == nil {
			return false
		}
		for _, def := range response.Result.Tools {
			if seen[def.Name] || def.Name == "" {
				return false
			}
			seen[def.Name] = true
			if def.Name == d.tool {
				if !def.MatchesDefinition(f.digest) {
					return false
				}
				matched = def
			}
		}
		cursor = response.Result.Next
		if cursor == nil {
			if !seen[d.tool] || ctx.Err() != nil {
				return false
			}
			if !d.opts.validateToolHeaders {
				return true
			}
			// Use this same inspected definition for the header contract. Never
			// replace a known restriction or seed the caller's name inventory.
			if d.state.contractMu.Lock(ctx) != nil {
				return false
			}
			defer d.state.contractMu.Unlock()
			if d.state.inventoryVersion.Load() != f.version {
				return false
			}
			var err error
			active := d.state.commitIfActive(func() {
				if d.state.baseline.HeaderContract(d.tool).State == tools.HeaderContractUnknown {
					err = d.state.baseline.SetToolHeaderBindings([]tools.ToolDef{matched})
				}
			})
			return active && err == nil
		}
		if cursors[*cursor] {
			return false
		}
		cursors[*cursor] = true
	}
}
