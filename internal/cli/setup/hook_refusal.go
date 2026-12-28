// Copyright 2026 Pipelab
// SPDX-License-Identifier: Apache-2.0

package setup

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/google/uuid"

	"github.com/luckyPipewrench/pipelock/internal/audit"
	"github.com/luckyPipewrench/pipelock/internal/cliutil"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/decide"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

const (
	claudeClientName = "Claude Code"
	cursorClientName = "Cursor"

	hookToolMCP   = "MCP tool"
	hookToolOther = "tool"
)

// hookRefusals records what an agent hook refused, so the person can look it
// up after the agent has moved on. Recording never changes the decision.
type hookRefusals struct {
	stderr     io.Writer
	logging    config.LoggingConfig
	configFile string
	client     string
	tool       string // a fixed name; agent-supplied names may carry data
}

type hookRecord struct {
	id     string
	failed bool
}

// record adds the refusal to the configured audit log and returns the result.
func (h hookRefusals) record(refusal audit.HookRefusal) hookRecord {
	if !h.logging.RecordsBlockedToFile() {
		return hookRecord{}
	}
	id := uuid.NewString()
	refusal.RequestID = id
	refusal.Client = h.client
	refusal.Tool = h.tool
	if err := audit.AppendHookRefusal(h.logging.File, refusal); err != nil {
		_, _ = fmt.Fprintf(h.stderr, "pipelock: the tool call was refused, but the refusal could not be recorded: %v\n", err)
		return hookRecord{failed: true}
	}
	return hookRecord{id: id}
}

func (h hookRefusals) recordDecision(decision decide.Decision) hookRecord {
	scannerName, reason := decision.Refusal()
	policyRules, secretPatterns, unfinished := decision.RefusalDetails()
	return h.record(audit.HookRefusal{
		Scanner:        scannerName,
		Reason:         reason,
		PolicyRules:    policyRules,
		SecretPatterns: secretPatterns,
		Unfinished:     unfinished,
	})
}

// recordProblem records a refusal made before any check ran.
func (h hookRefusals) recordProblem(reason string) hookRecord {
	return h.record(audit.HookRefusal{
		Scanner: scanner.DecideStructuralLabel,
		Reason:  reason,
	})
}

// recordInputProblem records a refusal made because the hook's own input could
// not be read. That happens before the config is loaded, so load it here.
func (h hookRefusals) recordInputProblem(reason string) hookRecord {
	cfg, err := loadCursorConfig(h.configFile)
	if err != nil {
		return hookRecord{}
	}
	h.logging, h.tool = cfg.Logging, hookToolOther
	return h.recordProblem(reason)
}

// lookup is the command that explains one recorded refusal. It names the
// config only when the command would not find that config by itself.
func (h hookRefusals) lookup(id string) string {
	command := "pipelock explain event " + id
	if h.configFile == "" {
		return command
	}
	path, err := filepath.Abs(h.configFile)
	if err != nil {
		path = h.configFile
	}
	// The person's terminal may not have the agent's PIPELOCK_CONFIG.
	if found, err := cliutil.DiscoverConfigPathStrict(); err == nil && path == found && os.Getenv("PIPELOCK_CONFIG") == "" {
		return command
	}
	return command + " --config " + cliutil.QuoteCommandArg(path, runtime.GOOS)
}

// forPerson adds the lookup command or reports a failed write.
func (h hookRefusals) forPerson(message string, record hookRecord) string {
	switch {
	case record.failed:
		return sentence(message) + " The refusal could not be recorded. Check that logging.file points to a regular file you can read and write and is not a symbolic link."
	case record.id != "":
		return sentence(message) + " To see what happened: " + h.lookup(record.id)
	default:
		return message
	}
}

const hookStopInstruction = "Do not retry it or look for another way. Tell the person it was stopped"

// forAgent adds stop and handoff instructions to the existing agent message.
func (r hookRecord) forAgent(message string) string {
	if message != "" {
		message = sentence(message) + " "
	}
	if r.id != "" {
		return message + hookStopInstruction + " and give them event ID " + r.id + "."
	}
	return message + hookStopInstruction + "."
}

// forBoth serves clients that show the person and the agent the same text.
func (h hookRefusals) forBoth(message string, record hookRecord) string {
	if record.id != "" {
		return record.forAgent(message) + " To see what happened: " + h.lookup(record.id)
	}
	return record.forAgent(h.forPerson(message, record))
}

func sentence(message string) string {
	if message == "" || strings.HasSuffix(message, ".") {
		return message
	}
	return message + "."
}

// hookRecordNote tells the person at setup whether refusals will be kept.
func hookRecordNote(configFile, setupCommand string) string {
	if configFile == "" {
		return "Refused tool calls will not be recorded, because no saved Pipelock config was found. To keep a record, run pipelock init, then " + setupCommand + " again.\n"
	}
	cfg, err := config.Load(configFile)
	if err != nil {
		// The error can quote policy values, so name the command that shows it.
		return "Warning: this config could not be loaded, so the hooks will refuse every tool call until it is fixed. To see the problem: pipelock check --config " +
			cliutil.QuoteCommandArg(configFile, runtime.GOOS) + "\n"
	}
	if !cfg.Logging.RecordsBlockedToFile() {
		return "Refused tool calls will not be recorded, because this config keeps no log of blocked requests.\n"
	}
	if err := audit.CheckHookAuditFile(cfg.Logging.File); err != nil {
		return "Warning: refused tool calls will not be recorded, because the audit log cannot be written: " + err.Error() + "\nCheck that logging.file (" + cfg.Logging.File +
			") is a regular file you can read and write, in an existing folder and is not a symbolic link, then run " + setupCommand + " again.\n"
	}
	h := hookRefusals{configFile: configFile}
	return "Refused tool calls are recorded in " + cfg.Logging.File + ". To see them: " + h.lookup("--blocked") + "\nAllowed tool calls are not recorded.\n"
}
