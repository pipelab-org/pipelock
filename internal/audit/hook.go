// Copyright 2026 Pipelab
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"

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
	RequestID string
	Client    string // for example "Claude Code"
	Tool      string
	Scanner   string
	Reason    string
	Rule      bool // Reason names the tool policy rules that matched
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
	pattern, hint := "", scannerpkg.OperatorHintForResult(refusal.Scanner, refusal.Reason)
	switch {
	case HookFoundSecret(refusal.Scanner):
		// The shared advice for a secret is about web addresses, which a hook
		// does not check. The rule name is what helps here.
		pattern, hint = refusal.Reason, ""
	case refusal.Rule:
		hint = "This matched mcp_tool_policy.rules in your Pipelock config: " + refusal.Reason + ". If you did not want this action, there is nothing to change."
	}
	newLogEntry(logger.zl.Warn(), EventBlocked).
		str("method", "TOOL").
		str("resource", refusal.Client+": "+refusal.Tool).
		str("request_id", refusal.RequestID).
		str("scanner", refusal.Scanner).
		str("reason", refusal.Reason).
		optStr("pattern", pattern).
		optStr("remediation_hint", hint).
		str("protocol", ProtocolHook).
		msg("tool call refused")

	clean := filepath.Clean(path)
	// Opening a pipe for writing would wait for a reader and stall the agent.
	info, err := os.Stat(clean)
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return fmt.Errorf("check audit log: %w", err)
	case !info.Mode().IsRegular():
		return errors.New("audit log is not a regular file")
	}
	file, err := os.OpenFile(clean, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("open audit log: %w", err)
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
