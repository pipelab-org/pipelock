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
	"strings"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/config"
	scannerpkg "github.com/luckyPipewrench/pipelock/internal/scanner"
)

// ProtocolHook marks a decision made by an agent hook. A hook answers one tool
// call before the agent runs it. No request passed through Pipelock.
const ProtocolHook = "hook"

// MaxLogLineBytes is the longest audit log line that "pipelock explain event"
// reads. One longer line would stop it from reading the whole log.
const MaxLogLineBytes = 1 << 20

// HookRefusal is one tool call an agent hook refused. Tool and Reason must be
// fixed names, never text the agent supplied: a command or path can hold the
// very secret that caused the refusal.
type HookRefusal struct {
	RequestID      string
	Client         string // for example "Claude Code"
	Tool           string
	Scanner        string
	Reason         string
	PolicyRules    []string // deciding mcp_tool_policy.rules names, if any
	SecretPatterns []string // deciding DLP secret pattern names, if any
	Unfinished     bool     // DLP stopped at a decode or inspection limit, with no secret found
}

// HookFoundSecret reports whether a hook refused a tool call over its content.
func HookFoundSecret(scanner string) bool {
	return scanner == scannerpkg.ScannerDLP || scanner == scannerpkg.ScannerCoreDLP
}

// CheckHookAuditFile reports why a hook run by this user could not record a
// refusal at path. It creates and changes nothing.
func CheckHookAuditFile(path string) error {
	clean := filepath.Clean(path)
	file, err := openExistingHookAuditFile(clean)
	if errors.Is(err, fs.ErrNotExist) {
		return checkHookAuditDir(filepath.Dir(clean))
	}
	if err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("close audit log: %w", err)
	}
	return nil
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
	// The shared advice for a secret is about web addresses, which a hook does
	// not check, so a refused secret gets its pattern name and no advice.
	pattern, hint, blockClass := strings.Join(refusal.SecretPatterns, ", "), "", ""
	if refusal.Unfinished {
		blockClass = BlockClassInfrastructureError
	}
	switch {
	case len(refusal.PolicyRules) > 0:
		hint = "This matched mcp_tool_policy.rules in your Pipelock config: " + strings.Join(refusal.PolicyRules, ", ") + ". If you did not want this action, there is nothing to change."
	case refusal.Unfinished:
		guidance, _ := scannerpkg.GuidanceForResultWithPatterns(refusal.Scanner, refusal.Reason, []string{refusal.Reason})
		hint = guidance.OperatorKnob
	case pattern == "":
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

	entry := line.Bytes()
	if len(entry) >= MaxLogLineBytes {
		return errors.New("the entry is too long for the audit log")
	}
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
	// Another program can be part way through writing its line, so look again
	// before deciding. Being wrong costs only a blank line, which readers skip.
	unfinished, err := endsMidLine(file)
	for wait := time.Millisecond; err == nil && unfinished && wait < 16*time.Millisecond; wait *= 2 {
		time.Sleep(wait)
		unfinished, err = endsMidLine(file)
	}
	if err != nil {
		return fmt.Errorf("read audit log: %w", err)
	}
	if unfinished {
		// An earlier write was cut off. Without this, both lines are unreadable.
		entry = append([]byte("\n"), entry...)
	}
	n, err := file.Write(entry)
	if err == nil && n != len(entry) {
		err = io.ErrShortWrite
	}
	if err != nil {
		if n > 0 {
			_, _ = file.WriteString("\n") // keep the next entry readable if there is room
		}
		return fmt.Errorf("write audit log: %w", err)
	}
	return nil
}

// endsMidLine reports whether the log holds text after its last line break.
func endsMidLine(file *os.File) (bool, error) {
	info, err := file.Stat()
	if err != nil || info.Size() == 0 {
		return false, err
	}
	last := make([]byte, 1)
	if _, err := file.ReadAt(last, info.Size()-1); err != nil {
		return false, err
	}
	return last[0] != '\n', nil
}
