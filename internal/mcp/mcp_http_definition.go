// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/luckyPipewrench/pipelock/internal/mcp/tools"
	"github.com/luckyPipewrench/pipelock/internal/mcp/transport"
	"github.com/luckyPipewrench/pipelock/internal/normalize"
)

type definitionVerifyOutcome uint8

const (
	definitionVerifyMismatch definitionVerifyOutcome = iota
	definitionVerifyMatched
	definitionVerifyUnavailable
	definitionVerifyUpstreamDenied
	definitionVerifyKillSwitch
)

// A flight belongs to one authenticated listener state. Never cache a positive
// result across calls or share a result across upstream sessions.
type definitionFlight struct {
	session, protocol, tool, digest string
	version                         uint64
	done                            chan struct{}
	outcome                         definitionVerifyOutcome
	// leaderEnded marks a failure caused by the initiating request ending. It
	// says nothing about the upstream definition, so followers retry it.
	leaderEnded bool
}

func (d mcpContractDiscoveryRequest) verifyApproved(digest string) definitionVerifyOutcome {
	if digest == "" || d.state.revoked.Load() {
		return definitionVerifyMismatch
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
			f.outcome = d.matchInventory(ctx, f)
			f.leaderEnded = ctx.Err() != nil
			state.discoveryMu.Lock()
			state.verification = nil
			close(f.done)
			state.discoveryMu.Unlock()
		} else {
			if d.onFollowerWait != nil {
				d.onFollowerWait()
			}
			select {
			case <-ctx.Done():
				return definitionVerifyUnavailable
			case <-f.done:
			}
			if f.session != session || f.protocol != protocol || f.tool != d.tool || f.digest != digest {
				continue
			}
			if f.outcome != definitionVerifyMatched && f.leaderEnded {
				continue
			}
		}
		if f.outcome != definitionVerifyMatched {
			return f.outcome
		}
		if state.contractMu.RLock(ctx) != nil {
			return definitionVerifyUnavailable
		}
		defer state.contractMu.RUnlock()
		if ctx.Err() != nil {
			return definitionVerifyUnavailable
		}
		if state.revoked.Load() {
			return definitionVerifyMismatch
		}
		if state.inventoryVersion.Load() != f.version {
			return definitionVerifyUnavailable
		}
		cfg := d.opts.toolCfg()
		if cfg == nil || cfg.RefusalForCall(d.tool) != "" || (state.baseline.HasBaseline() && !state.baseline.IsKnownTool(d.tool)) {
			return definitionVerifyMismatch
		}
		return definitionVerifyMatched
	}
	return definitionVerifyUnavailable
}

func (d mcpContractDiscoveryRequest) matchInventory(ctx context.Context, f *definitionFlight) definitionVerifyOutcome {
	d.requireOriginal = true
	var matched tools.ToolDef
	found := false
	remaining := transport.MaxLineSize
	seen := make(map[string]bool)
	cursors := make(map[string]bool)
	var cursor *string
	for {
		line, err := d.page(ctx, cursor, &remaining)
		if err != nil {
			if errors.Is(err, errDiscoveryInventoryMismatch) {
				return definitionVerifyMismatch
			}
			return definitionVerifyUnavailable
		}
		var response struct {
			Result struct {
				Tools []tools.ToolDef `json:"tools"`
				Next  *string         `json:"nextCursor"`
			} `json:"result"`
		}
		if json.Unmarshal(line, &response) != nil || response.Result.Tools == nil {
			return definitionVerifyMismatch
		}
		for _, def := range response.Result.Tools {
			normalized := normalize.ForMatching(def.Name)
			if def.Name == "" || normalized == "" || seen[normalized] {
				return definitionVerifyMismatch
			}
			seen[normalized] = true
			if def.Name == d.tool {
				if !def.MatchesDefinition(f.digest) {
					return definitionVerifyMismatch
				}
				matched = def
				found = true
			}
		}
		cursor = response.Result.Next
		if cursor == nil {
			if !found {
				return definitionVerifyMismatch
			}
			if ctx.Err() != nil {
				return definitionVerifyUnavailable
			}
			if !d.opts.validateToolHeaders {
				return definitionVerifyMatched
			}
			// Use this same inspected definition for the header contract. Never
			// replace a known restriction or seed the caller's name inventory.
			if d.state.contractMu.Lock(ctx) != nil {
				return definitionVerifyUnavailable
			}
			defer d.state.contractMu.Unlock()
			if d.state.inventoryVersion.Load() != f.version {
				return definitionVerifyUnavailable
			}
			var err error
			active := d.state.commitIfActive(func() {
				if err = ctx.Err(); err != nil {
					return
				}
				if d.state.baseline.HeaderContract(d.tool).State == tools.HeaderContractUnknown {
					err = d.state.baseline.SetToolHeaderBindings([]tools.ToolDef{matched})
				}
			})
			if !active || err != nil {
				return definitionVerifyUnavailable
			}
			return definitionVerifyMatched
		}
		if cursors[*cursor] {
			return definitionVerifyMismatch
		}
		cursors[*cursor] = true
	}
}
