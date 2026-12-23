// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package setup

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/luckyPipewrench/pipelock/internal/securefile"
)

// Match the project preflight limit for inspecting settings.
const maxClaudeDoctorSettingsBytes = 1 << 20

// ClaudeHookFailurePolicy inspects the settings file managed by Claude setup.
// A nonempty repair command means a failure of a managed hook can let a tool
// call proceed.
func ClaudeHookFailurePolicy(project bool) (path, repair string, installed bool, err error) {
	dir, err := claudeSettingsDir(project)
	if err != nil {
		return "", "", false, err
	}
	path = filepath.Join(dir, "settings.json")
	resolved, err := filepath.EvalSymlinks(path)
	if errors.Is(err, os.ErrNotExist) {
		if _, statErr := os.Lstat(path); errors.Is(statErr, os.ErrNotExist) {
			return path, "", false, nil
		}
	}
	if err != nil {
		return path, "", false, fmt.Errorf("resolving settings: %w", err)
	}
	data, err := securefile.Read(resolved, securefile.Options{
		MaxBytes: maxClaudeDoctorSettingsBytes, RejectSymlink: true,
	})
	if err != nil {
		return path, "", false, fmt.Errorf("reading settings: %w", err)
	}
	if len(data) == 0 {
		return path, "", false, nil // setup treats an empty file as fresh settings
	}
	settings, raw, err := parseClaudeSettingsRaw(data)
	if err != nil {
		return path, "", false, fmt.Errorf("parsing settings: %w", err)
	}
	command := ""
	for _, group := range settings.Hooks[claudeHookEventPreToolUse] {
		for _, hook := range group.Hooks {
			if !isClaudePipelockHook(hook) {
				continue
			}
			if installed && hook.Command != command {
				return path, "", true, errors.New("installed Pipelock hooks differ, and setup keeps one; rerun setup with the --config you want")
			}
			installed, command = true, hook.Command
			if !claudeHookGatesEveryCall(group, hook) && repair == "" {
				repair = claudeHookRepairCommand(project, hook.Command)
			}
		}
	}
	var disabled bool
	if installed && json.Unmarshal(raw["disableAllHooks"], &disabled) == nil && disabled {
		return path, "", true, errors.New("disableAllHooks is true, so the Pipelock hook never runs; remove that setting")
	}
	return path, repair, installed, nil
}

// claudeHookGatesEveryCall reports whether Claude Code waits for the hook on
// every tool call and blocks the call when the hook fails. Field meanings:
// https://code.claude.com/docs/en/hooks
func claudeHookGatesEveryCall(group claudeMatcherGroup, hook claudeHookEntry) bool {
	switch group.Matcher {
	case claudeToolMatcher, "*", "":
	default:
		return false
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(hook.raw, &fields) != nil {
		return false
	}
	// These run the hook in the background or only for some calls.
	for name, harmless := range map[string]string{"async": "false", "asyncRewake": "false", "if": `""`} {
		if value, set := fields[name]; set && string(value) != harmless && string(value) != "null" {
			return false
		}
	}
	return hook.OnFailure == claudeHookFailureBlock
}

func claudeHookRepairCommand(project bool, hookCommand string) string {
	command := "pipelock claude setup --global"
	if project {
		command = "pipelock claude setup --project"
	}
	// Ownership detection already validated the generated command shape.
	args, _ := splitHookCommandFields(hookCommand)
	if len(args) == 5 {
		command += " --config " + shellQuote(args[4])
	}
	return command
}
