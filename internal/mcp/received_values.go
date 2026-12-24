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
// Either way, the message without the values that decision covers must pass the
// response scan that refused the original. Anything left over keeps the refusal:
// another secret, injection wording, or a value outside the fields strip can
// rewrite.
func ResolveReceivedValues(line []byte, v jsonrpc.ScanVerdict, sc *scanner.Scanner, opts ResponseScanOptions) (string, []byte) {
	if v.Error != "" || len(v.Matches)+len(v.Unscanned)+len(v.ToolFindings) != 0 {
		return "", nil
	}
	removable, publicOnly := sc.ReceivedValuesRemovable(v.DLPMatches)
	if !removable {
		return "", nil
	}
	// Removing only the public identifiers leaves any card or JWT in place for
	// the scan to find, so delivering the original can't carry one along.
	if publicOnly && cleanWithout(line, sc, opts, scanner.ReceivedPublic) {
		return config.ActionWarn, line
	}
	if sc.ResponseAction() != config.ActionStrip || !cleanWithout(line, sc, opts, scanner.ReceivedPublic|scanner.ReceivedSensitive) {
		return "", nil
	}
	// That scan cleared everything except the public identifiers kept here.
	kept, err := removeReceivedValues(line, sc, scanner.ReceivedSensitive)
	if err != nil || bytes.Equal(kept, line) {
		return "", nil
	}
	return config.ActionStrip, kept
}

func cleanWithout(line []byte, sc *scanner.Scanner, opts ResponseScanOptions, which scanner.ReceivedValues) bool {
	removed, err := removeReceivedValues(line, sc, which)
	return err == nil && !bytes.Equal(removed, line) && verifyStrippedResponse(removed, sc, opts.scanContext(), opts) == nil
}

func removeReceivedValues(line []byte, sc *scanner.Scanner, which scanner.ReceivedValues) ([]byte, error) {
	return stripResponseDepth(line, func(text string) scanner.ResponseScanResult {
		if removed := sc.RemoveReceivedValues(text, which); removed != text {
			return scanner.ResponseScanResult{TransformedContent: removed}
		}
		return scanner.ResponseScanResult{Clean: true}
	}, 0)
}
