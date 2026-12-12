// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"bytes"
	"encoding/json"
	"regexp"
	"strconv"
	"strings"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/jsonscan"
	"github.com/luckyPipewrench/pipelock/internal/mcp/jsonrpc"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

// Only immutable subprocess options can authorize partial delivery.
type networkListingBinding struct{ name, digest, revision, policy string }

func (o MCPProxyOpts) networkListingBinding() networkListingBinding {
	if !o.PartialNetworkResults || o.Transport != transportMCPStdio ||
		o.PolicyServerName == "" || o.ServerName != o.PolicyServerName || o.ServerBinding == "" ||
		o.ServerIdentityFn != nil || o.ResponseActionOverrideFn != nil || o.ResponseTrustClassFn != nil ||
		o.ResponseActionOverride != config.ActionBlock || o.ResponseTrustClass != config.ResponseTrustUntrusted {
		return networkListingBinding{}
	}
	return networkListingBinding{o.PolicyServerName, o.ServerBinding, o.ServerRevision, o.receiptPolicyHash()}
}

// Accept only the numbered, successful GET subset of the inline listing.
// Request numbers can have gaps and are references for later detail calls.
var (
	networkRow = regexp.MustCompile(`^([1-9][0-9]*)\. \[GET\] (https://([a-zA-Z0-9.-]+)/[!-~]*) => \[200\] OK$`)
	frameLabel = regexp.MustCompile(`^[0-9a-f]{32}\.`)
)

func (o MCPProxyOpts) partialNetworkResponse(line []byte, binding networkListingBinding, v jsonrpc.ScanVerdict, sc *scanner.Scanner) []byte {
	if binding.name == "" || binding != o.networkListingBinding() || v.Action != config.ActionBlock || v.Error != "" ||
		len(v.Matches)+len(v.Unscanned)+len(v.ToolFindings) != 0 || len(v.DLPMatches) == 0 {
		return nil
	}
	for _, m := range v.DLPMatches {
		if !scanner.IsHostnameExfilMatch(m) {
			return nil
		}
	}
	text, ok := networkListingText(line, v.ID)
	if !ok {
		return nil
	}
	ctx := o.warnContext()
	partial, ok := withholdNetworkRow(text, func(url, host string) bool {
		result := sc.ScanTextForDLPInbound(ctx, url)
		matches := result.Findings()
		if result.Err() != nil || len(matches) != 1 || !scanner.IsHostnameExfilMatch(matches[0]) {
			return false
		}
		span := matches[0].Span()
		return span.ViewLabel == "raw_text" && span.ByteStart == len("https://") && span.ByteEnd == span.ByteStart+len(host)
	})
	if !ok {
		return nil
	}
	result, err := json.Marshal(jsonrpc.ToolResult{Content: []jsonrpc.ContentBlock{{Type: "text", Text: partial}}})
	if err != nil {
		return nil
	}
	out, err := json.Marshal(jsonrpc.RPCResponse{JSONRPC: jsonrpc.Version, ID: v.ID, Result: result})
	if err != nil {
		return nil
	}
	// Use fresh, unsuppressed scans without repeating observation callbacks.
	if checked := ScanResponseOpts(out, sc, ResponseScanOptions{Context: ctx}); !checked.Clean || checked.Error != "" || len(checked.Unscanned) != 0 {
		return nil
	}
	if raw := sc.ScanResponse(ctx, string(out)); !raw.Clean || raw.Failed() || ctx.Err() != nil {
		return nil
	}
	return out
}

func withholdNetworkRow(text string, flagged func(string, string) bool) (string, bool) {
	const heading = "### Result\n"
	rows, ok := strings.CutPrefix(text, heading)
	if !ok {
		return "", false
	}
	var kept strings.Builder
	kept.WriteString(heading + "This network listing is incomplete. One request was withheld.")
	var prev uint64
	var withheld, retained bool

	for row := range strings.SplitSeq(rows, "\n") {
		parts := networkRow.FindStringSubmatch(row)
		if parts == nil {
			return "", false
		}
		index, err := strconv.ParseUint(parts[1], 10, 64)
		if err != nil || index <= prev {
			return "", false
		}
		prev = index
		if frameLabel.MatchString(parts[3]) {
			if withheld {
				return "", false
			}
			// Attribute the finding to this URL alone. Never splice normalized offsets into wire bytes.
			if !flagged(parts[2], parts[3]) {
				return "", false
			}
			withheld = true
			continue
		}
		kept.WriteByte('\n')
		kept.WriteString(row)
		retained = true
	}
	if !withheld || !retained {
		return "", false
	}
	return kept.String(), true
}

func networkListingText(line, id []byte) (string, bool) {
	if jsonscan.RejectDuplicateKeys(line) != nil {
		return "", false
	}
	var envelope, result map[string]json.RawMessage
	var content []map[string]string
	if json.Unmarshal(line, &envelope) != nil || len(envelope) != 3 ||
		string(envelope["jsonrpc"]) != `"2.0"` || !bytes.Equal(envelope["id"], id) ||
		json.Unmarshal(envelope["result"], &result) != nil || len(result) != 1 ||
		json.Unmarshal(result["content"], &content) != nil || len(content) != 1 ||
		len(content[0]) != 2 || content[0]["type"] != "text" {
		return "", false
	}
	text, ok := content[0]["text"]
	return text, ok
}
