// Copyright 2026 Pipelab
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"bytes"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"github.com/luckyPipewrench/pipelock/internal/config"
	scannerpkg "github.com/luckyPipewrench/pipelock/internal/scanner"
)

// ProtocolHook marks a decision made by an agent hook. A hook answers one tool
// call before the agent runs it. No request passed through Pipelock.
const ProtocolHook = "hook"

// HookRefusal is one tool call an agent hook refused. Tool and Reason must be
// fixed names, never text the agent supplied: a command or path can hold the
// very secret that caused the refusal.
type HookRefusal struct {
	RequestID      string
	Client         string // for example "Claude Code"
	Tool           string
	Scanner        string
	Reason         string
	Rule           bool     // Reason names the tool policy rules that matched
	PolicyRules    []string // deciding mcp_tool_policy.rules names, if any
	SecretPatterns []string // deciding DLP secret pattern names, if any
	Unfinished     bool     // DLP stopped at a decode or inspection limit, with no secret found
}

// HookFoundSecret reports whether a hook refused a tool call over its content.
func HookFoundSecret(scanner string) bool {
	return scanner == scannerpkg.ScannerDLP || scanner == scannerpkg.ScannerCoreDLP
}

// AppendHookRefusal adds one refusal to the local audit log. Each hook runs in
// its own short process, so the line goes out in a single append. Success means
// the whole line was written, and only then may the caller show its ID.
func AppendHookRefusal(path string, refusal HookRefusal) (err error) {
	var line bytes.Buffer
	logger, err := NewWithStream(config.DefaultLogFormat, config.DefaultLogOutput, "", false, true, &line)
	if err != nil {
		return fmt.Errorf("encode hook refusal: %w", err)
	}
	policyRules := refusal.PolicyRules
	if len(policyRules) == 0 && refusal.Rule && refusal.Reason != "" {
		policyRules = []string{refusal.Reason}
	}
	secretPatterns := refusal.SecretPatterns
	if len(secretPatterns) == 0 && !refusal.Unfinished && HookFoundSecret(refusal.Scanner) && refusal.Reason != "" && len(policyRules) == 0 {
		secretPatterns = []string{refusal.Reason}
	}
	pattern, hint, blockClass := "", "", ""
	if refusal.Unfinished {
		blockClass = BlockClassInfrastructureError
	}
	switch {
	case len(policyRules) > 0:
		hint = "This matched mcp_tool_policy.rules in your Pipelock config: " + strings.Join(policyRules, ", ") + ". If you did not want this action, there is nothing to change."
		if len(secretPatterns) > 0 {
			pattern = strings.Join(secretPatterns, ", ")
		}
	case refusal.Unfinished:
		guidance, _ := scannerpkg.GuidanceForResultWithPatterns(refusal.Scanner, refusal.Reason, []string{refusal.Reason})
		hint = guidance.OperatorKnob
	case len(secretPatterns) > 0:
		// The shared advice for a secret is about web addresses, which a hook
		// does not check. The pattern name is what helps here.
		pattern = strings.Join(secretPatterns, ", ")
	default:
		hint = scannerpkg.OperatorHintForResult(refusal.Scanner, refusal.Reason)
	}
	newLogEntry(logger.zl.Warn(), EventBlocked).
		str("method", "TOOL").
		str("resource", refusal.Client+": "+refusal.Tool).
		str("request_id", refusal.RequestID).
		str("scanner", refusal.Scanner).
		str("reason", refusal.Reason).
		optStr("pattern", pattern).
		optStr("block_class", blockClass).
		optStr("remediation_hint", hint).
		str("protocol", ProtocolHook).
		msg("tool call refused")

	clean := filepath.Clean(path)
	file, err := openHookAuditFile(clean)
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := file.Close(); err == nil && closeErr != nil {
			err = fmt.Errorf("close audit log: %w", closeErr)
		}
	}()
	n, err := file.Write(line.Bytes())
	if err == nil && n != line.Len() {
		err = io.ErrShortWrite
	}
	if err != nil {
		return fmt.Errorf("write audit log: %w", err)
	}
	return nil
}
