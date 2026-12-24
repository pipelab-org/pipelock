// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"bytes"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/mcp/jsonrpc"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

// ResolveReceivedValues decides whether a response refused only for values it
// contains can still be delivered. It returns the action and message to deliver,
// or an empty action when the refusal stands.
//
//   - Only public identifiers: the original message, recorded as a warning.
//   - Card numbers or JWTs: the message with those values removed, and only when
//     the operator set response_scanning.action to strip.
//
// Either way, the message with every such value removed must pass the response
// scan that refused the original. Anything left over keeps the refusal: another
// secret, injection wording, or a value outside the fields strip can rewrite.
func ResolveReceivedValues(line []byte, v jsonrpc.ScanVerdict, sc *scanner.Scanner, opts ResponseScanOptions) (string, []byte) {
	if v.Error != "" || len(v.Matches)+len(v.Unscanned)+len(v.ToolFindings) != 0 {
		return "", nil
	}
	removable, publicOnly := sc.ReceivedValuesRemovable(v.DLPMatches)
	if !removable || (!publicOnly && sc.ResponseAction() != config.ActionStrip) {
		return "", nil
	}
	bare, err := removeReceivedValues(line, sc, false)
	if err != nil || bytes.Equal(bare, line) || verifyStrippedResponse(bare, sc, opts.scanContext(), opts) != nil {
		return "", nil
	}
	if publicOnly {
		return config.ActionWarn, line
	}
	// The scan above cleared everything except the public identifiers this
	// second pass keeps.
	kept, err := removeReceivedValues(line, sc, true)
	if err != nil {
		return "", nil
	}
	return config.ActionStrip, kept
}

func removeReceivedValues(line []byte, sc *scanner.Scanner, keepPublic bool) ([]byte, error) {
	return stripResponseDepth(line, func(text string) scanner.ResponseScanResult {
		if removed := sc.RemoveReceivedValues(text, keepPublic); removed != text {
			return scanner.ResponseScanResult{TransformedContent: removed}
		}
		return scanner.ResponseScanResult{Clean: true}
	}, 0)
}
