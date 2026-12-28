// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package setup

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/luckyPipewrench/pipelock/internal/cliutil"
	"github.com/luckyPipewrench/pipelock/internal/decide"
	"github.com/luckyPipewrench/pipelock/internal/mcp/policy"
	"github.com/luckyPipewrench/pipelock/internal/rules"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
	"github.com/spf13/cobra"
)

const (
	decisionAllow = "allow"
	decisionDeny  = "deny"

	// claudeHookEventPreToolUse is the hook event name for pre-tool-use hooks.
	claudeHookEventPreToolUse = "PreToolUse"
)

// claudeCodePayload is the JSON structure Claude Code sends on stdin.
type claudeCodePayload struct {
	SessionID     string          `json:"session_id"`
	HookEventName string          `json:"hook_event_name"`
	ToolName      string          `json:"tool_name"`
	ToolInput     json.RawMessage `json:"tool_input"`
	ToolUseID     string          `json:"tool_use_id"`
	// Cwd is the session's working directory, where a pathless Grep searches.
	Cwd string `json:"cwd"`
}

// Tool-specific input structs parsed from tool_input.

type bashToolInput struct {
	Command     string `json:"command"`
	Description string `json:"description"`
}

type webFetchToolInput struct {
	URL string `json:"url"`
}

type writeToolInput struct {
	FilePath string `json:"file_path"`
	Content  string `json:"content"`
}

type editToolInput struct {
	FilePath  string `json:"file_path"`
	OldString string `json:"old_string"`
	NewString string `json:"new_string"`
}

// readToolInput is Claude Code's built-in Read tool schema.
type readToolInput struct {
	FilePath string `json:"file_path"`
}

// grepToolInput is Claude Code's built-in Grep tool schema. Only the fields
// pipelock acts on are declared; Grep prints matching file contents, so a
// populated path is a file (or directory) read, not just a name lookup.
type grepToolInput struct {
	Path string `json:"path"`
}

// notebookEditToolInput is Claude Code's built-in NotebookEdit tool schema.
// Only the fields pipelock acts on are declared.
type notebookEditToolInput struct {
	NotebookPath string `json:"notebook_path"`
	NewSource    string `json:"new_source"`
}

// claudeCodeHookOutput is the hook-specific output for Claude Code.
type claudeCodeHookOutput struct {
	HookEventName            string `json:"hookEventName"`
	PermissionDecision       string `json:"permissionDecision"`
	PermissionDecisionReason string `json:"permissionDecisionReason,omitempty"`
}

// claudeCodeFullResponse is the complete JSON response to Claude Code.
type claudeCodeFullResponse struct {
	HookSpecificOutput claudeCodeHookOutput `json:"hookSpecificOutput"`
}

func ClaudeCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "claude",
		Short: "Claude Code integration",
		Long: `Commands for integrating pipelock with Claude Code hooks.

The hook subcommand is called by Claude Code before agent actions and returns
allow/deny decisions via structured JSON.

The setup subcommand writes hooks to Claude Code's settings.json.
The remove subcommand removes pipelock hooks from settings.json.`,
	}

	cmd.AddCommand(
		claudeHookCmd(),
		claudeSetupCmd(),
		claudeRemoveCmd(),
	)

	return cmd
}

func claudeHookCmd() *cobra.Command {
	var (
		configFile  string
		settingsDir string
		exitCode    bool
	)

	cmd := &cobra.Command{
		Use:   "hook",
		Short: "Evaluate a Claude Code hook event from stdin",
		Long: `Reads a Claude Code hook event as JSON from stdin and writes an allow/deny
decision as JSON to stdout.

Without --config, uses a security-focused default profile with tool policy
enabled and MCP input scanning. With --config, respects all settings from
the provided file.

By default, always exits 0 and writes structured JSON with permissionDecision.
With --exit-code, exits 0 for allow and 2 for deny. Warnings and denial reasons go to stderr.`,
		SilenceUsage:  true,
		SilenceErrors: true,
		Args:          cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runClaudeHook(cmd, configFile, settingsDir, exitCode)
		},
	}

	cmd.Flags().StringVarP(&configFile, "config", "c", "", "path to pipelock config file")
	cmd.Flags().StringVar(&settingsDir, "settings-dir", "", "also protect control files in this absolute Claude Code settings directory")
	cmd.Flags().BoolVar(&exitCode, "exit-code", false, "use exit code 2 for deny instead of structured JSON")

	return cmd
}

// runClaudeHook is the core hook logic for Claude Code.
// In default mode, it guarantees valid JSON on stdout and exit 0 in all paths.
// In exit-code mode, it exits 0 for allow and returns ExitCodeError(2) for deny.
func runClaudeHook(cmd *cobra.Command, configFile, settingsDir string, exitCodeMode bool) (retErr error) {
	stdout := cmd.OutOrStdout()

	// Panic recovery: fail-closed in both modes.
	defer func() {
		if r := recover(); r != nil {
			if exitCodeMode {
				_, _ = fmt.Fprintln(cmd.ErrOrStderr(), "pipelock: internal error")
				retErr = cliutil.ExitCodeError(2, errors.New("internal error"))
			} else {
				writeClaudeResponse(stdout, claudeCodeFullResponse{
					HookSpecificOutput: claudeCodeHookOutput{
						HookEventName:            claudeHookEventPreToolUse,
						PermissionDecision:       decisionDeny,
						PermissionDecisionReason: "pipelock: internal error",
					},
				})
			}
		}
	}()

	// Read stdin with size cap (reuses maxStdinBytes from cursor.go).
	reader := io.LimitReader(cmd.InOrStdin(), maxStdinBytes+1)
	data, err := io.ReadAll(reader)
	if err != nil || len(data) == 0 {
		return claudeResult(cmd, exitCodeMode, claudeHookEventPreToolUse, decisionDeny, "pipelock: failed to read stdin")
	}

	if len(data) > maxStdinBytes {
		return claudeResult(cmd, exitCodeMode, claudeHookEventPreToolUse, decisionDeny, "pipelock: input too large")
	}

	// Parse the hook payload.
	var payload claudeCodePayload
	if err := json.Unmarshal(data, &payload); err != nil {
		return claudeResult(cmd, exitCodeMode, claudeHookEventPreToolUse, decisionDeny, "pipelock: invalid JSON input")
	}

	// Fail-closed on unsupported hook events. Today pipelock only scans PreToolUse;
	// other Claude Code hook events (UserPromptSubmit, Notification, Stop, SubagentStop,
	// PostToolUse, PreCompact, SessionStart) have no scanner path. Returning allow for
	// those would let secrets and injection through unscanned. Empty event name is
	// treated as PreToolUse for backwards compatibility with configs that pre-date
	// this check.
	if payload.HookEventName != "" && payload.HookEventName != claudeHookEventPreToolUse {
		return claudeResult(cmd, exitCodeMode, payload.HookEventName, decisionDeny,
			"pipelock: hook event "+payload.HookEventName+" is not supported by pipelock claude hook; remove this hook entry or upgrade pipelock when support lands")
	}

	// Load or build config (reuses cursor hook config defaults).
	cfg, err := loadCursorConfig(configFile)
	if err != nil {
		return claudeResult(cmd, exitCodeMode, payload.HookEventName, decisionDeny,
			"pipelock: config error: "+err.Error())
	}

	refusals := hookRefusals{
		stderr: cmd.ErrOrStderr(), logging: cfg.Logging, configFile: configFile,
		client: claudeClientName, tool: claudeToolLabel(payload.ToolName),
	}
	// Claude Code shows one reason to both the person and the agent.
	refuse := func(reason, id string) error {
		return claudeResult(cmd, exitCodeMode, payload.HookEventName, decisionDeny, refusals.forBoth(reason, id))
	}

	// Merge community rules into config before building scanner.
	// Keep stdout JSON contract intact; warnings go to stderr.
	if err := reportBundleLoadResult(cmd.ErrOrStderr(), cfg, rules.MergeIntoConfig(cfg, cliutil.Version)); err != nil {
		return refuse("pipelock: "+err.Error(), refusals.recordProblem("an installed rule bundle could not be loaded"))
	}

	// Route tool_name to decide.Action.
	action, err := claudePayloadToAction(payload)
	if err != nil {
		// Known tool with unparseable tool_input or credential-dir Grep: fail-closed.
		problem := "the tool input could not be read"
		var grepErr grepCredentialDirError
		if errors.As(err, &grepErr) {
			problem = "the search target covers a credential directory"
		}
		return refuse("pipelock: "+err.Error(), refusals.recordProblem(problem))
	}

	// Build scanner and policy. A shell command is code about to run, so its
	// scanner treats an environment lookup assignment as code, not a credential,
	// and lets literal private destinations through the core SSRF floor.
	// The allowlist is on this scanner only. The loaded config is not copied
	// or mutated, so a WebFetch event built from the same file keeps the floor.
	shellEvent := action.Kind == decide.EventShellExecution
	sc, err := scanner.NewWithOptions(cfg, scanner.Options{
		ToolCommandEnvLookups: shellEvent,
		ShellPrivateLiterals:  shellEvent,
	})
	if err != nil {
		return refuse("pipelock: the checks could not start", refusals.recordProblem("the checks could not start"))
	}
	defer sc.Close()
	pc := policy.New(cfg.MCPToolPolicy)
	// The agent's file tools act on this host, so a submitted path is also
	// matched by the file it resolves to here.
	pc.EnableLocalPathIdentity()
	if settingsDir != "" {
		if !filepath.IsAbs(settingsDir) {
			return refuse("pipelock: --settings-dir must be an absolute path", refusals.recordProblem("--settings-dir must be an absolute path"))
		}
		pc.AddClaudeConfigDir(settingsDir)
	}
	// A relative path in tool_input is relative to the session's directory,
	// which is the payload's cwd and not necessarily this process's.
	if filepath.IsAbs(payload.Cwd) {
		pc.AddLocalPathBases(payload.Cwd)
	}

	// Decide.
	decision := decide.Decide(cmd.Context(), cfg, sc, pc, *action)
	logIncompleteCheck(cmd, decision)
	// Path-routed built-in tools add file-path policy on top of the content
	// scan every tool_input string gets on the generic path; they must not
	// lose it. Deny from either wins.
	if decision.Outcome != decide.Deny && claudePathRoutedTools[payload.ToolName] {
		generic := decide.Decide(cmd.Context(), cfg, sc, pc, claudeGenericAction(payload))
		logIncompleteCheck(cmd, generic)
		decision = mergeClaudeDecisions(decision, generic)
	}

	if decision.Outcome == decide.Deny {
		return refuse(decision.UserMessage, refusals.recordDecision(decision))
	}
	return claudeResult(cmd, exitCodeMode, payload.HookEventName, decisionAllow, decision.UserMessage)
}

// claudeToolLabel names a tool for the local record. Tool names come from the
// agent, so anything outside the built-in set is reported by kind.
func claudeToolLabel(name string) string {
	switch name {
	case "Bash", "WebFetch", "Write", "Edit", "Read", "Grep", "Glob", "NotebookEdit":
		return name
	}
	if strings.HasPrefix(name, "mcp__") {
		return hookToolMCP
	}
	return hookToolOther
}

// mergeClaudeDecisions combines the path decision with the generic content
// scan for a path-routed tool. A deny from the generic scan wins. Otherwise the
// call is allowed and keeps every warning either decision produced, so a
// silent generic allow cannot erase a path warning.
func mergeClaudeDecisions(path, generic decide.Decision) decide.Decision {
	if generic.Outcome == decide.Deny {
		return generic
	}
	switch {
	case path.UserMessage == "" || path.UserMessage == generic.UserMessage:
		return generic
	case generic.UserMessage == "":
		generic.UserMessage = path.UserMessage
	default:
		generic.UserMessage = path.UserMessage + "\n" + generic.UserMessage
	}
	return generic
}

// logIncompleteCheck writes the incomplete tool policy check line, if any,
// to stderr (see decide.IncompleteCheckLine).
func logIncompleteCheck(cmd *cobra.Command, d decide.Decision) {
	if line := decide.IncompleteCheckLine(d); line != "" {
		_, _ = fmt.Fprintln(cmd.ErrOrStderr(), line)
	}
}

// claudeResult writes the response (JSON or exit code) based on mode.
func claudeResult(cmd *cobra.Command, exitCodeMode bool, hookEventName, permission, reason string) error {
	if exitCodeMode {
		if reason != "" {
			_, _ = fmt.Fprintln(cmd.ErrOrStderr(), reason)
		}
		if permission == decisionDeny {
			return cliutil.ExitCodeError(2, errors.New("action denied"))
		}
		return nil
	}

	writeClaudeResponse(cmd.OutOrStdout(), claudeCodeFullResponse{
		HookSpecificOutput: claudeCodeHookOutput{
			HookEventName:            hookEventName,
			PermissionDecision:       permission,
			PermissionDecisionReason: reason,
		},
	})
	return nil
}

// claudePathRoutedTools are built-in tools claudePayloadToAction routes to a
// file-path event. runClaudeHook also runs the generic content scan for them.
var claudePathRoutedTools = map[string]bool{"Read": true, "Grep": true, "NotebookEdit": true}

// claudeGenericAction is the catch-all: DLP and injection over every string in
// tool_input, for tools without a tool-aware pipeline.
func claudeGenericAction(p claudeCodePayload) decide.Action {
	return decide.Action{
		Source: "claude-code",
		Kind:   decide.EventToolUse,
		ToolUse: &decide.ToolUsePayload{
			ToolName:  p.ToolName,
			ToolInput: string(p.ToolInput),
		},
	}
}

// grepCredentialDirError marks a Grep refusal over a protected credential
// directory so local hook records distinguish it from unreadable JSON input
// without echoing the path into the audit log.
type grepCredentialDirError struct{ msg string }

func (e grepCredentialDirError) Error() string { return e.msg }

// claudePayloadToAction routes a Claude Code tool_name to a decide.Action.
// Known built-in tools (Bash, WebFetch, Write, Edit, Read, Grep, NotebookEdit)
// and MCP tools route to their tool-aware scanning pipelines. Read's file_path
// and Grep's populated path field carry the same credential-path policy as
// other file reads (decide.EventReadFile), because both return file contents
// to the agent. NotebookEdit's notebook_path is a write target, so it routes
// like Write/Edit. Glob is deliberately left on the generic catch-all below:
// it returns matching file NAMES only, never file content, so there is no
// content-disclosure surface for the file-path policy to guard. Everything
// else (Glob included) falls through to a generic catch-all that runs DLP +
// injection on every string in tool_input, so unknown or future tools cannot
// silently exfiltrate secrets.
// Returns error for known tools with unparseable tool_input (fail-closed).
func claudePayloadToAction(p claudeCodePayload) (*decide.Action, error) {
	if strings.TrimSpace(string(p.ToolInput)) == "null" {
		return nil, errors.New("tool_input must not be null")
	}

	action := decide.Action{Source: "claude-code"}

	switch {
	case p.ToolName == "Bash":
		var input bashToolInput
		if err := json.Unmarshal(p.ToolInput, &input); err != nil {
			return nil, fmt.Errorf("parsing Bash tool_input: %w", err)
		}
		action.Kind = decide.EventShellExecution
		action.Shell = &decide.ShellPayload{Command: input.Command}
		return &action, nil

	case p.ToolName == "WebFetch":
		var input webFetchToolInput
		if err := json.Unmarshal(p.ToolInput, &input); err != nil {
			return nil, fmt.Errorf("parsing WebFetch tool_input: %w", err)
		}
		action.Kind = decide.EventWebFetch
		action.WebFetch = &decide.WebFetchPayload{URL: input.URL}
		return &action, nil

	case p.ToolName == "Write":
		var input writeToolInput
		if err := json.Unmarshal(p.ToolInput, &input); err != nil {
			return nil, fmt.Errorf("parsing Write tool_input: %w", err)
		}
		action.Kind = decide.EventWriteFile
		action.Write = &decide.WritePayload{
			FilePath: input.FilePath,
			Content:  input.Content,
		}
		return &action, nil

	case p.ToolName == "Edit":
		var input editToolInput
		if err := json.Unmarshal(p.ToolInput, &input); err != nil {
			return nil, fmt.Errorf("parsing Edit tool_input: %w", err)
		}
		action.Kind = decide.EventWriteFile
		action.Write = &decide.WritePayload{
			FilePath:  input.FilePath,
			Content:   input.NewString,
			OldString: input.OldString,
		}
		return &action, nil

	case p.ToolName == "Read":
		var input readToolInput
		if err := json.Unmarshal(p.ToolInput, &input); err != nil {
			return nil, fmt.Errorf("parsing Read tool_input: %w", err)
		}
		action.Kind = decide.EventReadFile
		action.File = &decide.FilePayload{FilePath: input.FilePath}
		return &action, nil

	case p.ToolName == "Grep":
		var input grepToolInput
		if err := json.Unmarshal(p.ToolInput, &input); err != nil {
			return nil, fmt.Errorf("parsing Grep tool_input: %w", err)
		}
		// A recursive search reads every file under its target, so a target
		// that is, contains, or sits inside a credential directory is refused
		// before any path is checked. A pathless search targets the session's
		// working directory.
		target := input.Path
		if target == "" {
			target = p.Cwd
		}
		if target == "" {
			// No path and no cwd: the search runs in the hook's own
			// working directory, so check that instead of skipping.
			target = "."
		}
		if dir, ok := grepTargetCoversCredentialDir(target, p.Cwd); ok {
			return nil, grepCredentialDirError{msg: fmt.Sprintf("refusing Grep over %s, which covers the credential directory %s; search a narrower path", target, dir)}
		}
		if input.Path != "" {
			// Grep prints matching file contents, so a populated path is a
			// file-path read and gets the same credential-path policy as
			// Read. An empty path searches the working directory tree with
			// no single file identity to check, so it keeps the generic
			// catch-all, which still scans the pattern/glob strings for DLP
			// and injection.
			action.Kind = decide.EventReadFile
			action.File = &decide.FilePayload{FilePath: input.Path}
			return &action, nil
		}
		generic := claudeGenericAction(p)
		return &generic, nil

	case p.ToolName == "NotebookEdit":
		var input notebookEditToolInput
		if err := json.Unmarshal(p.ToolInput, &input); err != nil {
			return nil, fmt.Errorf("parsing NotebookEdit tool_input: %w", err)
		}
		if input.NotebookPath != "" {
			// NotebookEdit writes cell content into the notebook file, so it
			// is a write, not a read: route it like Write/Edit.
			action.Kind = decide.EventWriteFile
			action.Write = &decide.WritePayload{
				FilePath: input.NotebookPath,
				Content:  input.NewSource,
			}
			return &action, nil
		}
		generic := claudeGenericAction(p)
		return &generic, nil

	case strings.HasPrefix(p.ToolName, "mcp__"):
		// MCP tool name format: mcp__<server>__<tool>
		parts := strings.SplitN(p.ToolName, "__", 3)
		server := ""
		toolName := p.ToolName
		if len(parts) >= 3 {
			server = parts[1]
			toolName = parts[2]
		}
		action.Kind = decide.EventMCPExecution
		action.MCP = &decide.MCPPayload{
			Server:    server,
			ToolName:  toolName,
			ToolInput: string(p.ToolInput),
		}
		return &action, nil

	default:
		// Generic catch-all: scan every string in tool_input for DLP +
		// injection. Closes the fail-open path for tools we don't parse
		// specifically (WebSearch, Task, Glob, future tools, etc.).
		generic := claudeGenericAction(p)
		return &generic, nil
	}
}

// writeClaudeResponse marshals the response to JSON and writes it to w.
// On marshal failure, writes a hardcoded deny response.
func writeClaudeResponse(w io.Writer, resp claudeCodeFullResponse) {
	data, err := json.Marshal(resp)
	if err != nil {
		// Hardcoded fallback: if we can't even marshal, write raw JSON.
		_, _ = io.WriteString(w, `{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"pipelock: marshal error"}}`)
		_, _ = io.WriteString(w, "\n")
		return
	}
	_, _ = w.Write(data)
	_, _ = io.WriteString(w, "\n")
}

// ---------------------------------------------------------------------------
// Settings.json types and merge/remove logic
// ---------------------------------------------------------------------------

// claudeSettings represents the hooks section of Claude Code's settings.json.
type claudeSettings struct {
	Hooks map[string][]claudeMatcherGroup `json:"hooks"`
}

// claudeMatcherGroup is one matcher + its hooks within a hook event.
type claudeMatcherGroup struct {
	Matcher string            `json:"matcher,omitempty"`
	Hooks   []claudeHookEntry `json:"hooks"`
	raw     map[string]json.RawMessage
	isNull  bool
}

func (g *claudeMatcherGroup) UnmarshalJSON(data []byte) error {
	g.isNull = string(data) == "null"
	type group claudeMatcherGroup
	if err := json.Unmarshal(data, (*group)(g)); err != nil {
		return err
	}
	if err := json.Unmarshal(data, &g.raw); err != nil {
		return err
	}
	// encoding/json also accepts "Matcher" or "Hooks", but Claude Code reads
	// only the lowercase names. Refuse a group the two would read differently.
	for name := range g.raw {
		for _, field := range []string{"matcher", "hooks"} {
			if name != field && strings.EqualFold(name, field) {
				return fmt.Errorf("unsupported hook group field %q; use %q", name, field)
			}
		}
	}
	return nil
}

func (g claudeMatcherGroup) MarshalJSON() ([]byte, error) {
	if g.isNull {
		return []byte("null"), nil
	}
	fields := make(map[string]any, len(g.raw)+2)
	for name, value := range g.raw {
		fields[name] = value
	}
	if g.raw == nil && g.Matcher != "" {
		fields["matcher"] = g.Matcher
	}
	if _, present := fields["hooks"]; present || g.Hooks != nil || g.raw == nil {
		fields["hooks"] = g.Hooks
	}
	return json.Marshal(fields)
}

// claudeHookEntry keeps the original JSON for hooks belonging to the user.
type claudeHookEntry struct {
	Type      string `json:"type"`
	Command   string `json:"command"`
	Timeout   int    `json:"timeout,omitempty"`
	OnFailure string `json:"onFailure,omitempty"`
	raw       json.RawMessage
}

func (h *claudeHookEntry) UnmarshalJSON(data []byte) error {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return err
	}
	hookField(fields, "type", &h.Type)
	hookField(fields, "command", &h.Command)
	hookField(fields, "timeout", &h.Timeout)
	hookField(fields, "onFailure", &h.OnFailure)
	return h.raw.UnmarshalJSON(data)
}

// hookField reads one field of an installed hook. A value of another type
// belongs to the user: it leaves dst empty, so the hook is not taken for a
// Pipelock hook, and raw keeps it unchanged.
func hookField[T any](fields map[string]json.RawMessage, name string, dst *T) {
	var value T
	if json.Unmarshal(fields[name], &value) == nil {
		*dst = value
	}
}

func (h claudeHookEntry) MarshalJSON() ([]byte, error) {
	if h.raw != nil {
		return h.raw, nil
	}
	type entry claudeHookEntry
	return json.Marshal(entry(h))
}

const claudeHookFailureBlock = "block"

// claudeHookTimeout is the default timeout (seconds) for pipelock hook entries.
const claudeHookTimeout = 10

// claudeToolMatcher matches every tool call. Built-in tools (Bash, WebFetch,
// Write, Edit, Read, Grep, NotebookEdit) and MCP tools route to tool-aware
// scanning; all others fall through to a generic DLP + injection catch-all
// in claudePayloadToAction.
const claudeToolMatcher = ".*"

// parseClaudeSettings parses the hooks section from settings.json data.
func parseClaudeSettings(data []byte) (*claudeSettings, error) {
	var settings claudeSettings
	if err := json.Unmarshal(data, &settings); err != nil {
		return nil, err
	}
	if settings.Hooks == nil {
		settings.Hooks = make(map[string][]claudeMatcherGroup)
	}
	return &settings, nil
}

// isClaudePipelockHook returns true if a hook entry was installed by pipelock.
// Match the exact generated forms so removal leaves user commands alone.
func isClaudePipelockHook(h claudeHookEntry) bool {
	return h.Type == "command" && isGeneratedPipelockHookCommand(h.Command, "claude")
}

// mergeClaudeHooks updates the first installed catch-all hook in place,
// removing duplicates. A hook in a narrower group is moved to a catch-all.
func mergeClaudeHooks(settings *claudeSettings, exe, configFile, settingsDir string) *claudeSettings {
	command := shellQuote(exe) + " claude hook"
	if configFile != "" {
		command += " --config " + shellQuote(configFile)
	}
	if settingsDir != "" {
		command += " --settings-dir " + shellQuote(settingsDir)
	}
	hook := claudeHookEntry{
		Type: "command", Command: command, Timeout: claudeHookTimeout, OnFailure: claudeHookFailureBlock,
	}

	result := &claudeSettings{Hooks: maps.Clone(settings.Hooks)}
	if result.Hooks == nil {
		result.Hooks = make(map[string][]claudeMatcherGroup)
	}
	groups, replaced := rewriteClaudeHookGroups(settings.Hooks[claudeHookEventPreToolUse], &hook)
	if !replaced {
		groups = append(groups, claudeMatcherGroup{Matcher: claudeToolMatcher, Hooks: []claudeHookEntry{hook}})
	}
	result.Hooks[claudeHookEventPreToolUse] = groups
	return result
}

func removeClaudeHooks(settings *claudeSettings) *claudeSettings {
	result := &claudeSettings{Hooks: maps.Clone(settings.Hooks)}
	for event, groups := range settings.Hooks {
		kept, _ := rewriteClaudeHookGroups(groups, nil)
		if len(groups) != 0 && len(kept) == 0 {
			delete(result.Hooks, event)
		} else {
			result.Hooks[event] = kept
		}
	}
	return result
}

func (g claudeMatcherGroup) hasExtraFields() bool {
	for field := range g.raw {
		if field != "matcher" && field != "hooks" {
			return true
		}
	}
	return false
}

func rewriteClaudeHookGroups(groups []claudeMatcherGroup, replacement *claudeHookEntry) ([]claudeMatcherGroup, bool) {
	if len(groups) == 0 {
		return groups, false
	}
	kept := make([]claudeMatcherGroup, 0, len(groups))
	replaced := false
	for _, group := range groups {
		hooks := make([]claudeHookEntry, 0, len(group.Hooks))
		changed := false
		for _, hook := range group.Hooks {
			if !isClaudePipelockHook(hook) {
				hooks = append(hooks, hook)
				continue
			}
			changed = true
			if replacement != nil && !replaced && group.Matcher == claudeToolMatcher {
				hooks = append(hooks, *replacement)
				replaced = true
			}
		}
		if changed {
			if len(hooks) == 0 && !group.hasExtraFields() {
				continue
			}
			group.Hooks = hooks
		}
		kept = append(kept, group)
	}
	return kept, replaced
}

// ---------------------------------------------------------------------------
// Setup command
// ---------------------------------------------------------------------------

func claudeSetupCmd() *cobra.Command {
	var (
		global     bool
		project    bool
		dryRun     bool
		configFile string
		quiet      bool
	)

	cmd := &cobra.Command{
		Use:   "setup",
		Short: "Install pipelock hooks into Claude Code",
		Long: `Writes hooks to Claude Code's settings.json so that Claude Code asks
pipelock before it runs any tool.

User settings are in ~/.claude/settings.json unless CLAUDE_CONFIG_DIR
sets an absolute directory for settings.json. Use --project
to write to .claude/settings.json in the current directory.

If settings.json already exists, pipelock entries are merged without
overwriting other hooks or settings. A .bak backup is created before
modification. Runs are idempotent: running twice produces the same result.`,
		SilenceUsage:  true,
		SilenceErrors: true,
		Args:          cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runClaudeSetup(cmd, global, project, dryRun, configFile, quiet)
		},
	}

	cmd.Flags().BoolVar(&global, "global", false, "install to user settings (default)")
	cmd.Flags().BoolVar(&project, "project", false, "install to .claude/settings.json in current directory")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "show what would be written without modifying files")
	cmd.Flags().StringVarP(&configFile, "config", "c", "", "path to pipelock config file for installed hooks")
	cmd.Flags().BoolVar(&quiet, "quiet", false, "suppress config provenance output")

	return cmd
}

func runClaudeSetup(cmd *cobra.Command, global, project, dryRun bool, configFile string, quiet bool) error {
	if global && project {
		return fmt.Errorf("--global and --project are mutually exclusive")
	}

	resolvedConfig, err := cliutil.ResolveConfigForInstall(configFile)
	if err != nil {
		return err
	}
	cliutil.WriteInstallConfigProvenance(cmd.ErrOrStderr(), "claude setup", resolvedConfig, quiet)

	// Determine target path.
	targetPath, err := ClaudeSetupTarget(project)
	if err != nil {
		return err
	}
	targetDir := filepath.Dir(targetPath)

	// Find pipelock binary path.
	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("finding pipelock binary: %w", err)
	}
	exe, err = filepath.EvalSymlinks(exe)
	if err != nil {
		return fmt.Errorf("resolving pipelock binary path: %w", err)
	}

	// Read existing settings.json (raw bytes to preserve unknown fields).
	var rawData []byte
	existingData, readErr := os.ReadFile(filepath.Clean(targetPath))
	if readErr != nil && !errors.Is(readErr, os.ErrNotExist) {
		return fmt.Errorf("reading existing %s: %w", targetPath, readErr)
	}
	if readErr == nil {
		rawData = existingData
	}

	// Parse or create settings.
	settings, rawMap, err := parseClaudeSettingsRaw(rawData)
	if err != nil {
		return fmt.Errorf("parsing existing %s: %w", targetPath, err)
	}

	// Keep the selected profile protected even when the hook is launched
	// without the setup environment. Project commands never use the override.
	var settingsDir string
	if !project {
		settingsDir = os.Getenv("CLAUDE_CONFIG_DIR")
	}
	merged := mergeClaudeHooks(settings, exe, resolvedConfig.Path, settingsDir)

	// Serialize with raw field preservation.
	output, err := marshalClaudeSettings(merged, rawMap)
	if err != nil {
		return fmt.Errorf("marshaling settings.json: %w", err)
	}

	if dryRun {
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Would write to %s:\n%s", targetPath, output)
		return nil
	}

	if err := writeClaudeSettingsFile(cmd, targetPath, targetDir, existingData, readErr, output); err != nil {
		return err
	}
	_, _ = fmt.Fprint(cmd.OutOrStdout(), hookRoutingNote+hookRecordNote(resolvedConfig.Path, "pipelock claude setup"))
	return nil
}

// ---------------------------------------------------------------------------
// Remove command
// ---------------------------------------------------------------------------

func claudeRemoveCmd() *cobra.Command {
	var (
		global  bool
		project bool
		dryRun  bool
	)

	cmd := &cobra.Command{
		Use:   "remove",
		Short: "Remove pipelock hooks from Claude Code",
		Long: `Removes all pipelock-managed hooks from Claude Code's settings.json.
Global removal checks both the absolute CLAUDE_CONFIG_DIR, when set,
and ~/.claude for hooks installed before the directory changed.
Non-pipelock hooks and all other settings are preserved.

A .bak backup is created before modification.`,
		SilenceUsage:  true,
		SilenceErrors: true,
		Args:          cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runClaudeRemove(cmd, global, project, dryRun)
		},
	}

	cmd.Flags().BoolVar(&global, "global", false, "remove from user settings and ~/.claude/settings.json (default)")
	cmd.Flags().BoolVar(&project, "project", false, "remove from .claude/settings.json in current directory")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "show what would be written without modifying files")

	return cmd
}

func runClaudeRemove(cmd *cobra.Command, global, project, dryRun bool) error {
	if global && project {
		return fmt.Errorf("--global and --project are mutually exclusive")
	}

	targetDir, legacy, err := claudeWriteDirs(project)
	if err != nil {
		return err
	}
	err = removeClaudeHooksAt(cmd, targetDir, dryRun)
	if legacy != "" {
		err = errors.Join(err, removeClaudeHooksAt(cmd, legacy, dryRun))
	}
	return err
}

func removeClaudeHooksAt(cmd *cobra.Command, targetDir string, dryRun bool) error {
	targetPath := filepath.Join(targetDir, "settings.json")

	// Read existing settings.json.
	existingData, readErr := os.ReadFile(filepath.Clean(targetPath))
	if readErr != nil {
		if errors.Is(readErr, os.ErrNotExist) {
			_, _ = fmt.Fprintln(cmd.OutOrStdout(), "no settings.json found, nothing to remove")
			return nil
		}
		return fmt.Errorf("reading %s: %w", targetPath, readErr)
	}

	settings, rawMap, err := parseClaudeSettingsRaw(existingData)
	if err != nil {
		return fmt.Errorf("parsing %s: %w", targetPath, err)
	}

	if !hasClaudeHooks(settings) {
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "No Pipelock hooks in %s, nothing to remove\n", targetPath)
		return nil
	}
	removed := removeClaudeHooks(settings)

	output, err := marshalClaudeSettings(removed, rawMap)
	if err != nil {
		return fmt.Errorf("marshaling settings.json: %w", err)
	}

	if dryRun {
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Would write to %s:\n%s", targetPath, output)
		return nil
	}

	return writeClaudeSettingsFile(cmd, targetPath, targetDir, existingData, readErr, output)
}

// ---------------------------------------------------------------------------
// Shared helpers for setup/remove
// ---------------------------------------------------------------------------

func hasClaudeHooks(settings *claudeSettings) bool {
	for _, groups := range settings.Hooks {
		for _, group := range groups {
			if slices.ContainsFunc(group.Hooks, isClaudePipelockHook) {
				return true
			}
		}
	}
	return false
}

// claudeSettingsDir returns the directory for settings.json.
func claudeSettingsDir(project bool) (string, error) {
	if project {
		return filepath.Join(".", ".claude"), nil
	}
	if dir := os.Getenv("CLAUDE_CONFIG_DIR"); dir != "" {
		if !filepath.IsAbs(dir) {
			return "", errors.New("CLAUDE_CONFIG_DIR must be an absolute path")
		}
		return filepath.Clean(dir), nil
	}
	return defaultClaudeDir()
}

// claudeWriteDirs returns the setup target and any additional removal
// target. If one profile links to the other's settings file, rename only
// the backing file so both profiles keep sharing it.
func claudeWriteDirs(project bool) (string, string, error) {
	dir, err := claudeSettingsDir(project)
	if err != nil {
		return "", "", err
	}
	legacy := legacyClaudeDir(project, dir)
	activePath := filepath.Join(dir, "settings.json")
	oldPath := filepath.Join(legacy, "settings.json")
	if legacy == "" {
		return dir, "", nil
	}
	if !sameFile(activePath, oldPath) {
		return dir, legacy, nil
	}
	active, err := os.Lstat(activePath)
	if err != nil {
		return "", "", fmt.Errorf("checking active settings: %w", err)
	}
	old, err := os.Lstat(oldPath)
	if err != nil {
		return "", "", fmt.Errorf("checking default settings: %w", err)
	}
	switch {
	case active.Mode().IsRegular() && old.Mode().IsRegular():
		// Hard links are separate directory entries. Remove from both.
		return dir, legacy, nil
	case active.Mode().IsRegular():
		return dir, "", nil
	case old.Mode().IsRegular():
		return legacy, "", nil
	default:
		return "", "", errors.New("both profiles link to a shared settings file outside the two paths; edit that file directly")
	}
}

// ClaudeSetupTarget returns the settings file that setup writes, or the reason
// setup refuses to write one.
func ClaudeSetupTarget(project bool) (string, error) {
	dir, legacy, err := claudeWriteDirs(project)
	if err != nil {
		return "", err
	}
	path := filepath.Join(dir, "settings.json")
	// Only setup creates a missing settings file. Removal can skip a
	// dangling link and still clean the other profile.
	dest, err := os.Readlink(path)
	if err != nil {
		return path, nil
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		return path, nil
	}
	// Preserve .. for the filesystem to resolve after any intermediate
	// symlink. Join and Dir would collapse those components too early.
	if !filepath.IsAbs(dest) {
		dest = dir + string(filepath.Separator) + dest
	}
	parent, name := filepath.Split(dest)
	target := filepath.Join(legacy, "settings.json")
	if legacy != "" && (dest == target || name == filepath.Base(target) && sameFile(parent, legacy)) {
		if _, err := os.Lstat(target); errors.Is(err, os.ErrNotExist) {
			return target, nil
		}
	}
	return "", fmt.Errorf("cannot verify the missing target of %s; repair the link before setup", path)
}

// Older versions always installed global hooks under the home directory.
// Without a home directory there is no such location to check.
func legacyClaudeDir(project bool, active string) string {
	if project || os.Getenv("CLAUDE_CONFIG_DIR") == "" {
		return ""
	}
	dir, err := defaultClaudeDir()
	if err != nil || dir == active || sameFile(dir, active) {
		return ""
	}
	return dir
}

func defaultClaudeDir() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("finding home directory: %w", err)
	}
	return filepath.Join(home, ".claude"), nil
}

// parseClaudeSettingsRaw parses settings.json while preserving unknown fields
// via a raw JSON map. Returns the parsed hooks settings and the raw map for
// round-tripping. Handles nil/empty data as fresh settings.
func parseClaudeSettingsRaw(data []byte) (*claudeSettings, map[string]json.RawMessage, error) {
	rawMap := make(map[string]json.RawMessage)

	if len(data) == 0 {
		return &claudeSettings{Hooks: make(map[string][]claudeMatcherGroup)}, rawMap, nil
	}

	if err := json.Unmarshal(data, &rawMap); err != nil {
		return nil, nil, err
	}

	settings := &claudeSettings{Hooks: make(map[string][]claudeMatcherGroup)}
	if rawMap == nil {
		return nil, nil, fmt.Errorf("expected a settings object")
	}
	if hooksRaw, ok := rawMap["hooks"]; ok {
		if err := json.Unmarshal(hooksRaw, &settings.Hooks); err != nil {
			return nil, nil, fmt.Errorf("parsing hooks section: %w", err)
		}
	}

	return settings, rawMap, nil
}

// marshalClaudeSettings serializes settings back to JSON, merging the hooks
// section into the raw map to preserve unknown fields.
func marshalClaudeSettings(settings *claudeSettings, rawMap map[string]json.RawMessage) ([]byte, error) {
	hooksJSON, err := json.Marshal(settings.Hooks)
	if err != nil {
		return nil, err
	}

	if rawMap == nil {
		rawMap = make(map[string]json.RawMessage)
	}
	rawMap["hooks"] = hooksJSON

	output, err := json.MarshalIndent(rawMap, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(output, '\n'), nil
}

// writeClaudeSettingsFile writes settings.json atomically with backup.
func writeClaudeSettingsFile(cmd *cobra.Command, targetPath, targetDir string, existingData []byte, readErr error, output []byte) error {
	// Create directory if needed.
	if err := os.MkdirAll(targetDir, 0o750); err != nil {
		return fmt.Errorf("creating directory %s: %w", targetDir, err)
	}

	// Backup existing file.
	if readErr == nil {
		backupPath := targetPath + ".bak"
		if err := os.WriteFile(backupPath, existingData, 0o600); err != nil {
			return fmt.Errorf("creating backup %s: %w", backupPath, err)
		}
	}

	// Atomic write: temp file + chmod + rename.
	tmpFile, err := os.CreateTemp(targetDir, "settings-*.json.tmp")
	if err != nil {
		return fmt.Errorf("creating temp file: %w", err)
	}
	tmpPath := tmpFile.Name()

	if _, err := tmpFile.Write(output); err != nil {
		_ = tmpFile.Close()
		_ = os.Remove(tmpPath)
		return fmt.Errorf("writing temp file: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("closing temp file: %w", err)
	}

	if err := os.Chmod(tmpPath, 0o600); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("setting permissions: %w", err)
	}

	if err := os.Rename(tmpPath, targetPath); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("renaming temp file to %s: %w", targetPath, err)
	}

	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Updated hook settings in %s\n", targetPath)
	return nil
}

// hookRoutingNote separates an installed hook from traffic mediation. Hooks
// decide each tool call before it runs; the agent's network traffic does not
// pass through Pipelock unless a proxy route or containment is set up too.
const hookRoutingNote = "These hooks check each tool call before it runs. They do not route the agent's network traffic through Pipelock; for that, run pipelock run and point the agent at it, or use pipelock contain.\n"

// claudeGrepCredentialDirs are locations the shipped Credential File Access
// rule protects, each with one file the rule denies, so a parity test fails
// if the rule and this list disagree. A relative dir is a home directory
// whose every file is sensitive: a search of it, inside it, or above it is
// refused. An absolute dir holds one sensitive file (probe): only a search
// whose target contains that file is refused.
var claudeGrepCredentialDirs = []struct{ dir, probe string }{
	{".ssh", "id_ed25519"},
	{".aws", "credentials"},
	{"/etc", "shadow"},
}

// claudeGrepCredentialDirPath returns the absolute path of a listed dir.
func claudeGrepCredentialDirPath(home, dir string) string {
	if filepath.IsAbs(dir) {
		return dir
	}
	return filepath.Join(home, dir)
}

// grepTargetCoversCredentialDir reports whether a recursive search of target
// would read inside a credential directory: the target is one, sits inside
// one, or is an ancestor of one. Paths are resolved against cwd, "~" expands
// to the home directory, and symlinks are followed where they exist.
func grepTargetCoversCredentialDir(target, cwd string) (string, bool) {
	if target == "" {
		return "", false
	}
	homes := grepCredentialHomes()
	if len(homes) == 0 {
		// Without the home directory the credential directories cannot be
		// located, so refuse rather than let the search run unchecked.
		return "an unresolvable home directory", true
	}
	for _, home := range homes {
		if dir, ok := grepTargetCoversCredentialDirUnder(home, target, cwd); ok {
			return dir, true
		}
	}
	return "", false
}

// accountHomeDir overrides the account-database home lookup in tests. Nil
// uses the policy package's lookup, so the Grep check and the tool-policy
// resolver protect the same homes.
var accountHomeDir func() (string, error)

// grepCredentialHomes returns every distinct absolute home directory whose
// credential directories a search must not cover. The tool-policy resolver
// builds its protected locations from the same set.
func grepCredentialHomes() []string {
	return policy.CredentialHomes(accountHomeDir)
}

// grepTargetCoversCredentialDirUnder is grepTargetCoversCredentialDir for one
// home directory.
func grepTargetCoversCredentialDirUnder(home, target, cwd string) (string, bool) {
	resolve := func(path string) string {
		if resolved, err := filepath.EvalSymlinks(path); err == nil {
			return resolved
		}
		return filepath.Clean(path)
	}
	// Build the absolute target by concatenation, not filepath.Join or Abs:
	// both clean lexically, which turns "link/.." into the link's parent
	// before the link is followed. EvalSymlinks then applies ".." to the
	// resolved path, as the kernel does.
	switch {
	case target == "~":
		target = home
	case strings.HasPrefix(target, "~/"):
		target = home + string(filepath.Separator) + target[2:]
	case !filepath.IsAbs(target):
		target = cwd + string(filepath.Separator) + target
		if cwd == "" {
			target = target[1:]
		}
	}
	// A relative cwd, or none, is relative to this process's directory.
	// Anchor it so every comparison below is between absolute paths.
	if !filepath.IsAbs(target) {
		wd, err := os.Getwd()
		if err != nil {
			return "an unresolvable working directory", true
		}
		target = wd + string(filepath.Separator) + target
	}
	resolved, err := filepath.EvalSymlinks(target)
	switch {
	case err == nil:
		target = resolved
	case hasDotDotSegment(target):
		// A ".." that cannot be resolved against the real filesystem could
		// land anywhere, so refuse rather than fall back to a lexical guess.
		return "an unresolvable path containing ..", true
	default:
		target = filepath.Clean(target)
	}
	// A single regular file is not a recursive search: the file-path policy
	// that follows decides it, including the SSH public-key exception.
	if info, err := os.Stat(target); err == nil && info.Mode().IsRegular() {
		return "", false
	}
	for _, c := range claudeGrepCredentialDirs {
		listed := claudeGrepCredentialDirPath(home, c.dir)
		if filepath.IsAbs(c.dir) {
			file := filepath.Join(listed, c.probe)
			for _, protected := range []string{file, resolve(file)} {
				if pathWithin(protected, target) {
					return file, true
				}
			}
			continue
		}
		for _, dir := range []string{listed, resolve(listed)} {
			if pathWithin(target, dir) || pathWithin(dir, target) {
				return listed, true
			}
		}
	}
	return "", false
}

// pathWithin reports whether path is dir or lies below it.
func pathWithin(path, dir string) bool {
	rel, err := filepath.Rel(dir, path)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel)
}

// hasDotDotSegment reports whether path contains a ".." element.
func hasDotDotSegment(path string) bool {
	for _, part := range strings.Split(filepath.ToSlash(path), "/") {
		if part == ".." {
			return true
		}
	}
	return false
}
