// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package setup

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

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
		// A rejected CLAUDE_CONFIG_DIR must not hide an earlier install.
		home, homeErr := defaultClaudeDir()
		if project || homeErr != nil {
			return "", "", false, err
		}
		oldPath, _, _, found, oldErr := inspectClaudeHooks(home, false)
		if !found && oldErr == nil {
			return "", "", false, err
		}
		return oldPath, "", found, err
	}
	path, repair, _, installed, err = inspectClaudeHooks(dir, project)
	if err != nil || installed {
		return path, repair, installed, err
	}
	legacy := legacyClaudeDir(project, dir)
	if legacy == "" {
		return path, "", false, nil
	}
	oldPath, _, reinstall, found, err := inspectClaudeHooks(legacy, false)
	if found {
		if reinstall == "" {
			reinstall = "pipelock claude setup --global with the --config you want"
		}
		return oldPath, "", true, fmt.Errorf("CLAUDE_CONFIG_DIR is %s, so Claude Code started from this environment doesn't read the hook in %s; run %s", dir, oldPath, reinstall)
	}
	if err != nil {
		return oldPath, "", false, err
	}
	return path, "", false, nil
}

// inspectClaudeHooks reads one settings file. reinstall is the setup command
// that keeps the installed hook's --config; it is empty when hooks differ.
func inspectClaudeHooks(dir string, project bool) (path, repair, reinstall string, installed bool, err error) {
	path = filepath.Join(dir, "settings.json")
	settings, _, err := readClaudeSettings(path)
	if settings == nil || err != nil {
		return path, "", "", false, err
	}
	config := ""
	for _, group := range settings.Hooks[claudeHookEventPreToolUse] {
		for _, hook := range group.Hooks {
			if !isClaudePipelockHook(hook) {
				continue
			}
			// Ownership detection already validated the command shape.
			args, _ := splitHookCommandFields(hook.Command)
			next := strings.Join(args[3:], " ")
			if installed && next != config {
				return path, "", "", true, errors.New("installed Pipelock hooks differ, and setup keeps one; rerun setup with the --config you want")
			}
			installed, config = true, next
			reinstall = claudeHookRepairCommand(project, hook.Command)
			if !claudeHookGatesEveryCall(group, hook) && repair == "" {
				repair = reinstall
			}
		}
	}
	if installed {
		source, unread := claudeHooksDisabledBy()
		if source == "" && unread != "" {
			return path, "", reinstall, true, fmt.Errorf("could not read %s, which may set disableAllHooks; run /hooks in Claude Code to see whether the Pipelock hook is active", unread)
		}
		if source != "" {
			return path, "", reinstall, true, fmt.Errorf("disableAllHooks is true in %s, so the Pipelock hook may not run. Run /hooks in Claude Code to check. Removing the setting turns every other hook back on too", source)
		}
	}
	return path, repair, reinstall, installed, nil
}

// sameFile compares files or directories, following symbolic links.
func sameFile(a, b string) bool {
	infoA, errA := os.Stat(a)
	infoB, errB := os.Stat(b)
	return errA == nil && errB == nil && os.SameFile(infoA, infoB)
}

// readClaudeSettings returns nil settings for a missing or empty file, which
// setup treats as fresh.
func readClaudeSettings(path string) (*claudeSettings, map[string]json.RawMessage, error) {
	data, err := readClaudeSettingsFile(path)
	if err != nil || len(data) == 0 {
		return nil, nil, err
	}
	settings, raw, err := parseClaudeSettingsRaw(data)
	if err != nil {
		return nil, nil, fmt.Errorf("parsing settings: %w", err)
	}
	return settings, raw, nil
}

// readClaudeSettingsFile returns no data for a missing file.
func readClaudeSettingsFile(path string) ([]byte, error) {
	resolved, err := filepath.EvalSymlinks(path)
	if errors.Is(err, os.ErrNotExist) {
		if _, statErr := os.Lstat(path); errors.Is(statErr, os.ErrNotExist) {
			return nil, nil
		}
	}
	if err != nil {
		return nil, fmt.Errorf("resolving settings: %w", err)
	}
	data, err := securefile.Read(resolved, securefile.Options{
		MaxBytes: maxClaudeDoctorSettingsBytes, RejectSymlink: true,
	})
	if err != nil {
		return nil, fmt.Errorf("reading settings: %w", err)
	}
	return data, nil
}

// claudeManagedSettingsPath is the file an administrator can deploy. Policies
// delivered another way, such as MDM, aren't visible here:
// https://code.claude.com/docs/en/managed-settings
var claudeManagedSettingsPath = func() string {
	switch runtime.GOOS {
	case "darwin":
		return "/Library/Application Support/ClaudeCode/managed-settings.json"
	case "windows":
		return `C:\Program Files\ClaudeCode\managed-settings.json`
	default:
		return "/etc/claude-code/managed-settings.json"
	}
}

// claudeHooksDisabledBy names a settings file that sets disableAllHooks. Claude
// Code decides which of its files wins, and may reject one; doctor only points
// at the setting: https://code.claude.com/docs/en/settings#settings-precedence
// unread names a file or folder that could hold the setting but couldn't be
// read.
func claudeHooksDisabledBy() (source, unread string) {
	managed := claudeManagedSettingsPath()
	paths := []string{managed}
	dropIns := strings.TrimSuffix(managed, ".json") + ".d"
	entries, err := os.ReadDir(dropIns)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		unread = dropIns
	}
	for _, entry := range entries {
		if filepath.Ext(entry.Name()) == ".json" {
			paths = append(paths, filepath.Join(dropIns, entry.Name()))
		}
	}
	if dir, err := claudeSettingsDir(true); err == nil {
		paths = append(paths, filepath.Join(dir, "settings.local.json"), filepath.Join(dir, "settings.json"))
	}
	if dir := os.Getenv("CLAUDE_CONFIG_DIR"); dir != "" {
		paths = append(paths, filepath.Join(dir, "settings.json"))
	} else if dir, err := claudeSettingsDir(false); err == nil {
		paths = append(paths, filepath.Join(dir, "settings.json"))
	}
	for _, path := range paths {
		data, err := readClaudeSettingsFile(path)
		var raw map[string]json.RawMessage // hooks this file sets don't matter here
		if err == nil && len(data) != 0 {
			err = json.Unmarshal(data, &raw)
		}
		if err != nil {
			unread = path
			continue
		}
		var disabled bool
		if json.Unmarshal(raw["disableAllHooks"], &disabled) == nil && disabled {
			return path, ""
		}
	}
	return "", unread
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
	if len(args) >= 5 && args[3] == "--config" {
		command += " --config " + shellQuote(args[4])
	}
	return command
}
