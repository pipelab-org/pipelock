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

	"github.com/luckyPipewrench/pipelock/internal/cliutil"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/decide"
	"github.com/luckyPipewrench/pipelock/internal/mcp/policy"
	"github.com/luckyPipewrench/pipelock/internal/rules"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
	"github.com/spf13/cobra"
)

// maxStdinBytes is the maximum stdin payload size for the hook command.
// Read cap+1 bytes so we can distinguish "exactly at cap" from "over cap".
const maxStdinBytes = 10 << 20 // 10 MB

// cursorResponse is the JSON format Cursor expects on stdout.
type cursorResponse struct {
	Permission   string `json:"permission"`
	UserMessage  string `json:"user_message,omitempty"`
	AgentMessage string `json:"agent_message,omitempty"`
}

// cursorHookPayload holds the common fields plus all event-specific fields
// from Cursor hook stdin. Only fields relevant to the event type are populated.
type cursorHookPayload struct {
	HookEventName  string `json:"hook_event_name"`
	ConversationID string `json:"conversation_id"`
	GenerationID   string `json:"generation_id"`

	// beforeShellExecution
	Command string `json:"command"`
	CWD     string `json:"cwd"`

	// beforeMCPExecution
	Server    string `json:"server"`
	ToolName  string `json:"tool_name"`
	ToolInput string `json:"tool_input"`

	// beforeReadFile
	FilePath string `json:"file_path"`
	Content  string `json:"content"`
}

// hooksJSON represents Cursor's hooks.json file structure (version 1).
// Hooks is keyed by event name, each mapping to an array of hook entries.
type hooksJSON struct {
	Version int                    `json:"version"`
	Hooks   map[string][]hookEntry `json:"hooks"`
	raw     map[string]json.RawMessage
}

func (h hooksJSON) MarshalJSON() ([]byte, error) {
	fields := maps.Clone(h.raw)
	if fields == nil {
		fields = make(map[string]json.RawMessage)
	}
	version, err := json.Marshal(h.Version)
	if err != nil {
		return nil, err
	}
	hooks, err := json.Marshal(h.Hooks)
	if err != nil {
		return nil, err
	}
	fields["version"] = version
	fields["hooks"] = hooks
	return json.Marshal(fields)
}

// hookEntry keeps the original JSON for hooks belonging to the user.
type hookEntry struct {
	Type       string   `json:"type,omitempty"`
	Command    string   `json:"command"`
	Args       []string `json:"args,omitempty"`
	Timeout    int      `json:"timeout,omitempty"`
	FailClosed bool     `json:"failClosed,omitempty"`
	raw        json.RawMessage
}

func (h *hookEntry) UnmarshalJSON(data []byte) error {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return err
	}
	hookField(fields, "type", &h.Type)
	hookField(fields, "command", &h.Command)
	hookField(fields, "args", &h.Args)
	hookField(fields, "timeout", &h.Timeout)
	hookField(fields, "failClosed", &h.FailClosed)
	return h.raw.UnmarshalJSON(data)
}

func (h hookEntry) MarshalJSON() ([]byte, error) {
	if h.raw != nil {
		return h.raw, nil
	}
	type entry hookEntry
	return json.Marshal(entry(h))
}

// parseHooksJSON accepts the current event map and the pre-v0.3.4 flat array.
func parseHooksJSON(data []byte) (*hooksJSON, error) {
	result := &hooksJSON{Version: 1, Hooks: make(map[string][]hookEntry)}
	if err := json.Unmarshal(data, &result.raw); err != nil {
		return nil, fmt.Errorf("unrecognized hooks.json format: %w", err)
	}
	if version, ok := result.raw["version"]; ok {
		if err := json.Unmarshal(version, &result.Version); err != nil {
			return nil, fmt.Errorf("parsing hooks.json version: %w", err)
		}
		result.Version = max(1, result.Version)
	}

	raw := result.raw["hooks"]
	if len(raw) == 0 || string(raw) == "null" {
		return result, nil
	}
	if raw[0] != '[' {
		if err := json.Unmarshal(raw, &result.Hooks); err != nil {
			return nil, fmt.Errorf("parsing hooks section: %w", err)
		}
		return result, nil
	}

	var legacy []map[string]json.RawMessage
	if err := json.Unmarshal(raw, &legacy); err != nil {
		return nil, fmt.Errorf("parsing legacy hooks: %w", err)
	}
	for _, fields := range legacy {
		var event string
		if rawEvent, ok := fields["event"]; ok {
			if err := json.Unmarshal(rawEvent, &event); err != nil {
				return nil, fmt.Errorf("parsing legacy hook event: %w", err)
			}
		}
		if event == "" {
			return nil, errors.New("legacy hook has no event")
		}
		delete(fields, "event")
		data, err := json.Marshal(fields)
		if err != nil {
			return nil, err
		}
		var hook hookEntry
		if err := json.Unmarshal(data, &hook); err != nil {
			return nil, fmt.Errorf("parsing legacy hook: %w", err)
		}
		result.Hooks[event] = append(result.Hooks[event], hook)
	}
	return result, nil
}

func CursorCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "cursor",
		Short: "Cursor IDE integration",
		Long: `Commands for integrating pipelock with Cursor IDE hooks.

The hook subcommand is called by Cursor before agent actions (shell commands,
MCP tool calls, file reads) and returns allow/deny decisions.

The install subcommand writes hooks.json to register pipelock with Cursor.`,
	}

	cmd.AddCommand(
		cursorHookCmd(),
		cursorInstallCmd(),
		cursorRemoveCmd(),
	)

	return cmd
}

func cursorHookCmd() *cobra.Command {
	var configFile string

	cmd := &cobra.Command{
		Use:   "hook",
		Short: "Evaluate a Cursor hook event from stdin",
		Long: `Reads a Cursor hook event as JSON from stdin and writes an allow/deny
decision as JSON to stdout.

Without --config, uses a security-focused default profile with tool policy
enabled (9 default rules including destructive delete, reverse shell, credential
file access, etc.) and MCP input scanning. This differs from pipelock's base
defaults which have tool policy disabled.

With --config, respects all settings from the provided file, including explicit
"enabled: false" on any feature.

Always exits 0. The "permission" field in the JSON response is the authoritative
decision. Diagnostics go to stderr only.`,
		SilenceUsage:  true,
		SilenceErrors: true,
		Args:          cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runCursorHook(cmd, configFile)
		},
	}

	cmd.Flags().StringVarP(&configFile, "config", "c", "", "path to pipelock config file")

	return cmd
}

// runCursorHook is the core hook logic, separated for testability.
// It guarantees valid JSON on stdout and exit 0 in all paths.
func runCursorHook(cmd *cobra.Command, configFile string) error {
	stdout := cmd.OutOrStdout()

	// Panic recovery: always produce valid deny JSON.
	defer func() {
		if r := recover(); r != nil {
			writeResponse(stdout, cursorResponse{
				Permission:  decisionDeny,
				UserMessage: "pipelock: internal error",
			})
		}
	}()

	// Read stdin with size cap.
	reader := io.LimitReader(cmd.InOrStdin(), maxStdinBytes+1)
	data, err := io.ReadAll(reader)
	if err != nil {
		writeResponse(stdout, cursorResponse{
			Permission:  decisionDeny,
			UserMessage: "pipelock: failed to read stdin",
		})
		return nil //nolint:nilerr // always exit 0
	}

	if len(data) > maxStdinBytes {
		writeResponse(stdout, cursorResponse{
			Permission:  decisionDeny,
			UserMessage: "pipelock: input too large",
		})
		return nil
	}

	// Parse the hook payload.
	var payload cursorHookPayload
	if err := json.Unmarshal(data, &payload); err != nil {
		writeResponse(stdout, cursorResponse{
			Permission:  decisionDeny,
			UserMessage: "pipelock: invalid JSON input",
		})
		return nil
	}

	// Load or build config.
	cfg, err := loadCursorConfig(configFile)
	if err != nil {
		writeResponse(stdout, cursorResponse{
			Permission:  decisionDeny,
			UserMessage: "pipelock: config error: " + err.Error(),
		})
		return nil
	}

	refusals := hookRefusals{
		stderr: cmd.ErrOrStderr(), logging: cfg.Logging, configFile: configFile,
		client: cursorClientName, tool: cursorToolLabel(payload.HookEventName),
	}

	// Merge community rules into config before building scanner.
	// Keep stdout JSON contract intact; warnings go to stderr.
	if err := reportBundleLoadResult(cmd.ErrOrStderr(), cfg, rules.MergeIntoConfig(cfg, cliutil.Version)); err != nil {
		id := refusals.recordProblem("an installed rule bundle could not be loaded")
		resp := cursorResponse{Permission: decisionDeny, UserMessage: refusals.forPerson("pipelock: "+err.Error(), id)}
		if id != "" {
			resp.AgentMessage = refusals.forAgent("pipelock: an installed rule bundle could not be loaded", id)
		}
		writeResponse(stdout, resp)
		return nil
	}

	// Build action from payload.
	action := payloadToAction(payload)

	// Build scanner and policy. A shell command is code about to run, so its
	// scanner treats an environment lookup assignment as code, not a credential,
	// and lets literal private destinations through the core SSRF floor.
	// The allowlist is on this scanner only. The loaded config is not copied
	// or mutated, so other event kinds built from the same file keep the floor.
	shellEvent := action.Kind == decide.EventShellExecution
	sc, err := scanner.NewWithOptions(cfg, scanner.Options{
		ToolCommandEnvLookups: shellEvent,
		ShellPrivateLiterals:  shellEvent,
	})
	if err != nil {
		const problem = "the checks could not start"
		id := refusals.recordProblem(problem)
		writeResponse(stdout, cursorResponse{
			Permission: decisionDeny, UserMessage: refusals.forPerson("pipelock: "+problem, id), AgentMessage: refusals.forAgent("pipelock: "+problem, id),
		})
		return nil
	}
	defer sc.Close()
	pc := policy.New(cfg.MCPToolPolicy)
	// The agent's file tools act on this host, so a submitted path is also
	// matched by the file it resolves to here.
	pc.EnableLocalPathIdentity()
	// A relative path in the payload is relative to the session's directory,
	// which is the payload's cwd and not necessarily this process's.
	if filepath.IsAbs(payload.CWD) {
		pc.AddLocalPathBases(payload.CWD)
	}

	// Decide.
	decision := decide.Decide(cmd.Context(), cfg, sc, pc, action)
	logIncompleteCheck(cmd, decision)

	// Map to Cursor response.
	resp := cursorResponse{
		Permission:   string(decision.Outcome),
		UserMessage:  decision.SafeUserMessage(),
		AgentMessage: decision.AgentMessage,
	}
	if decision.Outcome == decide.Deny {
		id := refusals.recordDecision(decision)
		resp.UserMessage = refusals.forPerson(resp.UserMessage, id)
		resp.AgentMessage = refusals.forAgent(resp.AgentMessage, id)
	}

	writeResponse(stdout, resp)
	return nil
}

func cursorToolLabel(event string) string {
	switch decide.EventKind(event) {
	case decide.EventShellExecution:
		return "shell command"
	case decide.EventMCPExecution:
		return hookToolMCP
	case decide.EventReadFile:
		return "file read"
	}
	return hookToolOther
}

// loadCursorConfig builds a config for the hook. With --config, loads the file
// and respects operator intent. Without --config, builds cursor-specific
// defaults with tool policy enabled.
func loadCursorConfig(configFile string) (*config.Config, error) {
	var cfg *config.Config

	if configFile != "" {
		var err error
		cfg, err = config.Load(configFile)
		if err != nil {
			return nil, fmt.Errorf("loading %s: %w", configFile, err)
		}
	} else {
		cfg = config.Defaults()

		// Enable tool policy with default rules for out-of-the-box protection.
		cfg.MCPToolPolicy = config.MCPToolPolicy{
			Enabled: true,
			Action:  config.ActionBlock,
			Rules:   policy.DefaultToolPolicyRules(),
		}

		// Enable MCP input scanning.
		cfg.MCPInputScanning.Enabled = true
		cfg.MCPInputScanning.Action = config.ActionBlock

		// Enable response scanning so the operator's own wording rules apply.
		cfg.ResponseScanning.Enabled = true
		cfg.ResponseScanning.Action = config.ActionBlock
	}

	cfg.ApplyDefaults()

	// Hook-specific overrides applied AFTER ApplyDefaults, which would
	// repopulate Internal with default CIDRs if it were nil beforehand.
	cfg.Internal = nil      // No DNS needed, skip SSRF checks.
	cfg.DLP.ScanEnv = false // Hook process env != agent env.

	return cfg, nil
}

// payloadToAction converts a Cursor hook payload to a decide.Action.
func payloadToAction(p cursorHookPayload) decide.Action {
	action := decide.Action{
		Source: "cursor",
		Kind:   decide.EventKind(p.HookEventName),
	}

	switch decide.EventKind(p.HookEventName) {
	case decide.EventShellExecution:
		action.Shell = &decide.ShellPayload{
			Command: p.Command,
			CWD:     p.CWD,
		}
	case decide.EventMCPExecution:
		action.MCP = &decide.MCPPayload{
			Server:    p.Server,
			ToolName:  p.ToolName,
			ToolInput: p.ToolInput,
			Command:   p.Command,
		}
	case decide.EventReadFile:
		action.File = &decide.FilePayload{
			FilePath: p.FilePath,
			Content:  p.Content,
		}
	}

	return action
}

// writeResponse marshals a cursorResponse to JSON and writes it to w.
// On marshal failure, writes a hardcoded deny response.
func writeResponse(w io.Writer, resp cursorResponse) {
	data, err := json.Marshal(resp)
	if err != nil {
		// Hardcoded fallback: if we can't even marshal, write raw JSON.
		_, _ = io.WriteString(w, `{"permission":"deny","user_message":"pipelock: marshal error"}`)
		_, _ = io.WriteString(w, "\n")
		return
	}
	_, _ = w.Write(data)
	_, _ = io.WriteString(w, "\n")
}

func cursorInstallCmd() *cobra.Command {
	var (
		global     bool
		project    bool
		dryRun     bool
		configFile string
		quiet      bool
	)

	cmd := &cobra.Command{
		Use:   "install",
		Short: "Install pipelock hooks into Cursor",
		Long: `Writes hooks.json to register pipelock as a Cursor hook for all
security-relevant events (shell execution, MCP tool calls, file reads).

By default writes to ~/.cursor/hooks.json (user-level). Use --project to
write to .cursor/hooks.json in the current directory (project-level).

If hooks.json already exists, pipelock entries are merged in without
overwriting other hooks. A .bak backup is created before modification.
Runs are idempotent: running twice produces the same result.`,
		SilenceUsage:  true,
		SilenceErrors: true,
		Args:          cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runCursorInstall(cmd, global, project, dryRun, configFile, quiet)
		},
	}

	cmd.Flags().BoolVar(&global, "global", false, "install to ~/.cursor/hooks.json (default when no scope flag given)")
	cmd.Flags().BoolVar(&project, "project", false, "install to .cursor/hooks.json in current directory")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "show what would be written without modifying files")
	cmd.Flags().StringVarP(&configFile, "config", "c", "", "path to pipelock config file for installed hooks")
	cmd.Flags().BoolVar(&quiet, "quiet", false, "suppress config provenance output")

	return cmd
}

func runCursorInstall(cmd *cobra.Command, global, project, dryRun bool, configFile string, quiet bool) error {
	if global && project {
		return fmt.Errorf("--global and --project are mutually exclusive")
	}

	resolvedConfig, err := cliutil.ResolveConfigForInstall(configFile)
	if err != nil {
		return err
	}
	cliutil.WriteInstallConfigProvenance(cmd.ErrOrStderr(), "cursor install", resolvedConfig, quiet)

	// Determine target path. When neither flag is set, defaults to global.
	targetDir, err := cursorHooksDir(project)
	if err != nil {
		return err
	}
	targetPath := filepath.Join(targetDir, "hooks.json")

	// Find pipelock binary path.
	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("finding pipelock binary: %w", err)
	}
	exe, err = filepath.EvalSymlinks(exe)
	if err != nil {
		return fmt.Errorf("resolving pipelock binary path: %w", err)
	}

	// Build the hook entries.
	newEntries := buildHookEntries(exe, resolvedConfig.Path)

	// Load existing hooks.json if present.
	existing := &hooksJSON{Version: 1, Hooks: make(map[string][]hookEntry)}
	existingData, readErr := os.ReadFile(filepath.Clean(targetPath))
	if readErr != nil && !errors.Is(readErr, os.ErrNotExist) {
		return fmt.Errorf("reading existing %s: %w", targetPath, readErr)
	}
	if readErr == nil {
		// File exists: parse it (supports both current and legacy formats).
		parsed, err := parseHooksJSON(existingData)
		if err != nil {
			return fmt.Errorf("parsing existing %s: %w", targetPath, err)
		}
		existing = parsed
	}

	// Merge: add new entries that don't already exist.
	merged := mergeHooks(existing, newEntries)

	// Marshal the result.
	output, err := json.MarshalIndent(merged, "", "  ")
	if err != nil {
		return fmt.Errorf("marshaling hooks.json: %w", err)
	}
	output = append(output, '\n')

	if dryRun {
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Would write to %s:\n%s", targetPath, output)
		return nil
	}

	// Backup existing file.
	if readErr == nil {
		backupPath := targetPath + ".bak"
		if err := os.WriteFile(backupPath, existingData, 0o600); err != nil {
			return fmt.Errorf("creating backup %s: %w", backupPath, err)
		}
	}
	if err := writeCursorHooksFile(targetDir, targetPath, output); err != nil {
		return err
	}

	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Installed pipelock hooks to %s\n", targetPath)
	_, _ = fmt.Fprint(cmd.OutOrStdout(), hookRoutingNote+hookRecordNote(resolvedConfig.Path, "pipelock cursor install"))
	return nil
}

func cursorRemoveCmd() *cobra.Command {
	var (
		global  bool
		project bool
		dryRun  bool
	)

	cmd := &cobra.Command{
		Use:   "remove",
		Short: "Remove pipelock hooks from Cursor",
		Long: `Removes pipelock-managed hooks from Cursor hooks.json.
Non-pipelock hooks are preserved. A .bak backup is created before modification.`,
		SilenceUsage:  true,
		SilenceErrors: true,
		Args:          cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runCursorRemove(cmd, global, project, dryRun)
		},
	}

	cmd.Flags().BoolVar(&global, "global", false, "remove from ~/.cursor/hooks.json (default when no scope flag given)")
	cmd.Flags().BoolVar(&project, "project", false, "remove from .cursor/hooks.json in current directory")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "show what would be written without modifying files")
	return cmd
}

func runCursorRemove(cmd *cobra.Command, global, project, dryRun bool) error {
	if global && project {
		return fmt.Errorf("--global and --project are mutually exclusive")
	}

	targetDir, err := cursorHooksDir(project)
	if err != nil {
		return err
	}
	targetPath := filepath.Join(targetDir, "hooks.json")

	existingData, readErr := os.ReadFile(filepath.Clean(targetPath))
	if readErr != nil {
		if errors.Is(readErr, os.ErrNotExist) {
			_, _ = fmt.Fprintln(cmd.OutOrStdout(), "no hooks.json found, nothing to remove")
			return nil
		}
		return fmt.Errorf("reading existing %s: %w", targetPath, readErr)
	}
	existing, err := parseHooksJSON(existingData)
	if err != nil {
		return fmt.Errorf("parsing existing %s: %w", targetPath, err)
	}

	result, removed := removeCursorHooks(existing)
	if removed == 0 {
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "No pipelock hooks found in %s\n", targetPath)
		return nil
	}

	output, err := json.MarshalIndent(result, "", "  ")
	if err != nil {
		return fmt.Errorf("marshaling hooks.json: %w", err)
	}
	output = append(output, '\n')

	if dryRun {
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Would write to %s (%d removed):\n%s", targetPath, removed, output)
		return nil
	}

	backupPath := targetPath + ".bak"
	if err := os.WriteFile(backupPath, existingData, 0o600); err != nil {
		return fmt.Errorf("creating backup %s: %w", backupPath, err)
	}
	if err := writeCursorHooksFile(targetDir, targetPath, output); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Removed %d pipelock hook(s) from %s\n", removed, targetPath)
	return nil
}

// cursorHookTimeout is the default timeout (seconds) for pipelock hook entries.
const cursorHookTimeout = 10

// buildHookEntries creates the 3 hook entries for pipelock, keyed by event name.
func buildHookEntries(exe, configFile string) map[string][]hookEntry {
	events := []string{
		"beforeShellExecution",
		"beforeMCPExecution",
		"beforeReadFile",
	}

	quoted := shellQuote(exe)
	result := make(map[string][]hookEntry, len(events))
	for _, event := range events {
		command := quoted + " cursor hook"
		if configFile != "" {
			command += " --config " + shellQuote(configFile)
		}
		result[event] = []hookEntry{{
			Command:    command,
			Timeout:    cursorHookTimeout,
			FailClosed: true,
		}}
	}
	return result
}

// shellQuote renders one argument for the shell that runs a hook command.
func shellQuote(s string) string {
	return cliutil.QuoteCommandArg(s, "linux")
}

// mergeHooks adds new pipelock entries to existing hooks. If a pipelock
// entry already exists for an event, it is replaced with the new entry so
// that binary path changes and timeout updates take effect. Non-pipelock
// hooks are preserved. Extra stale pipelock entries for the same event are
// dropped (deduplication).
func mergeHooks(existing *hooksJSON, newEntries map[string][]hookEntry) *hooksJSON {
	result, _ := removeCursorHooks(existing)
	for event, entries := range newEntries {
		result.Hooks[event] = append(result.Hooks[event], entries...)
	}
	return result
}

func removeCursorHooks(existing *hooksJSON) (*hooksJSON, int) {
	result := &hooksJSON{
		Version: max(1, existing.Version),
		Hooks:   make(map[string][]hookEntry, len(existing.Hooks)),
		raw:     existing.raw,
	}
	removed := 0
	for event, entries := range existing.Hooks {
		kept := slices.DeleteFunc(slices.Clone(entries), isPipelockHook)
		removed += len(entries) - len(kept)
		if len(entries) == 0 || len(kept) != 0 {
			result.Hooks[event] = kept
		}
	}
	return result, removed
}

// isPipelockHook returns true if a hook entry is a pipelock cursor hook.
// buildHookEntries only ever produces two forms: "<binary> cursor hook" (bare)
// or "<binary> cursor hook --config <path>". Match exactly those so an
// unrelated user hook that merely contains "cursor hook" mid-command is never
// clobbered on install or remove.
func isPipelockHook(h hookEntry) bool {
	return (h.Type == "" || h.Type == "command") && isGeneratedPipelockHookCommand(h.Command, "cursor")
}

func cursorHooksDir(project bool) (string, error) {
	if project {
		return filepath.Join(".", ".cursor"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("finding home directory: %w", err)
	}
	return filepath.Join(home, ".cursor"), nil
}

func writeCursorHooksFile(targetDir, targetPath string, output []byte) error {
	if err := os.MkdirAll(targetDir, 0o750); err != nil {
		return fmt.Errorf("creating directory %s: %w", targetDir, err)
	}
	return vscodeAtomicWrite(targetPath, output, targetDir)
}
