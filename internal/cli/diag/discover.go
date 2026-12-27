// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package diag

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/spf13/cobra"

	"github.com/luckyPipewrench/pipelock/internal/cliutil"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/discover"
)

func DiscoverCmd() *cobra.Command {
	return discoverCmd(cliutil.DiscoverConfigPathStrict)
}

func discoverCmd(findConfig func() (string, error)) *cobra.Command {
	var jsonOutput bool
	var generate bool
	var configPath string
	var homeDir string
	var claudeConfigDirs []string
	var projectDirs []string

	cmd := &cobra.Command{
		Use:   "discover",
		Short: "Scan for AI agent configs and report MCP server protection status",
		Long: `Scan the local machine for AI agent client configurations (Claude Code,
Claude Desktop, Codex, Grok, Cursor, VS Code, Cline, Continue.dev, JetBrains/Junie, Zed
stable, Zed Preview, Flatpak Zed stable, Flatpak Zed Preview) and report
which MCP servers are configured, their protection status, and risk level.

Claude Code configs under CLAUDE_CONFIG_DIR (<dir>/.claude.json) are included
when that variable is set and --home is not, and for every --claude-config-dir.
Codex configs under CODEX_HOME (<dir>/config.toml) are included when that
variable is set and --home is not.

Registered trusted Codex projects are included. --project adds a Codex/Grok
working directory; without --home, the current directory is included too.
Wrapper detection is a file observation: unchecked client launch settings
leave wrapped entries unconfirmed. See docs/cli/discover.md for coverage.

--generate previews changes without editing client files. New wrappers use
your saved Pipelock config. With --home, also pass --config to choose it.

Exit codes:
  0  No servers found, or every server has confirmed protection evidence
  1  Unprotected, unconfirmed, unknown, or unparseable configs found
  2  Usage or runtime error

Examples:
  pipelock discover
  pipelock discover --json
  pipelock discover --generate
  pipelock discover --generate --config ./pipelock.yaml
  pipelock discover --home /home/otheruser
  pipelock discover --claude-config-dir /home/me/.claude-work`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			// An explicit --home suppresses ambient directory overrides and
			// implicit cwd; those inputs describe this user, not that one.
			var opts discover.Options
			if homeDir == "" {
				h, err := os.UserHomeDir()
				if err != nil {
					return cliutil.ExitCodeError(2, fmt.Errorf("determining home directory: %w", err))
				}
				homeDir = h
				opts = discover.AmbientOptions(os.Getenv)
			}
			opts.ClaudeConfigDirs = append(opts.ClaudeConfigDirs, claudeConfigDirs...)
			opts.ProjectDirs = append(opts.ProjectDirs, projectDirs...)

			report, err := discover.DiscoverWithOptions(homeDir, opts)
			if err != nil {
				return cliutil.ExitCodeError(2, fmt.Errorf("discovery failed: %w", err))
			}

			if cmd.Flags().Changed("config") && (!generate || jsonOutput || configPath == "") {
				return cliutil.ExitCodeError(2, errors.New("use --config PATH with 'pipelock discover --generate' and omit --json"))
			}
			if jsonOutput {
				return printDiscoverJSON(cmd, report)
			}

			printDiscoverHuman(cmd, report, generate)

			if generate {
				policy, err := wrapperConfigForPreview(report, configPath, cmd.Flags().Changed("home"), findConfig)
				// Command-only repairs preserve the existing arguments and do
				// not depend on the policy selected for new wrappers.
				printDiscoverGenerate(cmd, report, policy)
				if err != nil {
					return cliutil.ExitCodeError(2, err)
				}
			}

			if report.Summary.Unprotected > 0 || report.Summary.Unknown > 0 || report.Summary.Unconfirmed > 0 || report.Summary.ParseErrors > 0 {
				return &cliutil.ExitError{
					Err:  errors.New("unprotected, unconfirmed, or unknown MCP servers or config parse errors found"),
					Code: 1,
				}
			}

			return nil
		},
	}

	cmd.Flags().StringArrayVar(&projectDirs, "project", nil, "Inspect Codex/Grok project files for this working directory (repeatable; absolute path)")
	cmd.Flags().BoolVar(&jsonOutput, "json", false, "Output machine-readable JSON")
	cmd.Flags().BoolVar(&generate, "generate", false, "Print pipelock wrapper suggestions for unprotected servers")
	cmd.Flags().StringVarP(&configPath, "config", "c", "", "Pipelock config for new wrappers (with --generate)")
	cmd.Flags().StringVar(&homeDir, "home", "", "Override home directory (default: $HOME)")
	cmd.Flags().StringArrayVar(&claudeConfigDirs, "claude-config-dir", nil, "Also inspect <dir>/.claude.json for a Claude Code CLAUDE_CONFIG_DIR (repeatable; absolute path)")

	return cmd
}

type wrapperConfig struct {
	path           string
	metricsEnabled bool
	apiListen      bool
	relativePaths  []string // Setting names that depend on the client's working directory.
	recorderAdvice string
}

// Only the path goes into the client settings. The proxy loads it on each launch.
func wrapperConfigForPreview(report *discover.Report, path string, alternateHome bool, findConfig func() (string, error)) (wrapperConfig, error) {
	if !slices.ContainsFunc(report.Servers, func(s discover.MCPServer) bool {
		return s.Protection == discover.Unprotected && s.NeedsWrapperConfig()
	}) {
		return wrapperConfig{}, nil
	}
	if path == "" && alternateHome {
		return wrapperConfig{}, errors.New("with --home, add --config PATH to choose the Pipelock config for that client")
	}
	if path == "" {
		// An override is a choice, even when that file has disappeared.
		path = os.Getenv("PIPELOCK_CONFIG")
	}
	if path == "" {
		found, err := findConfig()
		if err != nil {
			// The search stats files without reading them, so its error names
			// the path and problem but never config contents.
			return wrapperConfig{}, fmt.Errorf("cannot use the saved Pipelock config for new wrappers: %w. Fix that file or pass --config PATH to choose another", err)
		}
		if found == "" {
			return wrapperConfig{}, errors.New("no Pipelock config found. Run 'pipelock init' first or use 'pipelock discover --generate --config PATH' with an existing file")
		}
		path = found
	}
	resolved, err := cliutil.CheckInstallConfigPath(path)
	if errors.Is(err, os.ErrNotExist) {
		return wrapperConfig{}, fmt.Errorf("config file %q not found. Restore the file or pass --config PATH to choose another", path)
	}
	if err != nil {
		return wrapperConfig{}, fmt.Errorf("cannot use Pipelock config: %w. Check permissions or pass --config PATH to choose another", err)
	}
	if !utf8.ValidString(resolved) {
		return wrapperConfig{}, errors.New("the Pipelock config path cannot be represented in the client settings. Use --config with a UTF-8 path")
	}
	cfg, err := config.Load(resolved)
	if err != nil {
		// Parser errors can quote private values from the config.
		return wrapperConfig{}, fmt.Errorf("invalid or unreadable Pipelock config %q. Check the file and its permissions or pass --config PATH to choose another", resolved)
	}
	if err := cliutil.CheckMCPWrapperConfig(cfg, resolved); err != nil {
		return wrapperConfig{}, err
	}
	return wrapperConfig{
		path:           resolved,
		metricsEnabled: cfg.MetricsListen != "",
		apiListen:      cfg.KillSwitch.APIListen != "" && (cfg.Defer.Enabled || cfg.SessionProfiling.Enabled),
		relativePaths:  clientRelativePaths(cfg),
		recorderAdvice: wrapperRecorderAdvice(cfg),
	}, nil
}

// Discovery does not open the evidence directory. Describe the startup
// constraints without assuming that the directory is fresh or idle.
func wrapperRecorderAdvice(cfg *config.Config) string {
	rec := cfg.FlightRecorder
	switch {
	case rec.Dir == "":
		return ""
	case !rec.Enabled:
		// Recovery still checks the legacy journal and needs a signed receipt.
		return "Recording is off. In flight_recorder.dir, pending calls can prevent startup. After the previous proxy stops, recover them with the original recorder and signing key."
	case rec.ReceiptChainCount() > 1:
		return "Warning: with flight_recorder.receipt_chains above 1, a recorder directory accepts one running proxy at a time. Give each proxy its own flight_recorder.dir in a separate config."
	case rec.ReceiptFormat == config.ReceiptFormatV3:
		return "Warning: only one proxy can write v3 receipts per directory. Give each proxy a fresh flight_recorder.dir in a separate config. Launching can switch a legacy directory to v3 even if startup fails."
	}
	var advice []string
	if cfg.HasMCPDeferPolicy() {
		advice = append(advice, "This policy can hold calls. Give each running proxy its own flight_recorder.dir in a separate config.")
	}
	if rec.ReceiptFormat == "" {
		advice = append(advice, "If flight_recorder.dir already uses v3, a second writer cannot start.")
	}
	return strings.Join(advice, " ")
}

// clientRelativePaths names the settings a stdio wrapper would resolve from the
// client's working directory. config.Load already makes other relative paths,
// such as dlp.secrets_file, absolute from the config file's directory.
func clientRelativePaths(cfg *config.Config) []string {
	rec, integrity := cfg.FlightRecorder, cfg.MCPBinaryIntegrity
	var names []string
	for _, setting := range []struct {
		name, path string
		used       bool
	}{
		// MCP restart recovery uses the directory even with recording off.
		{"flight_recorder.dir", rec.Dir, true},
		{"flight_recorder.signing_key_path", rec.SigningKeyPath, rec.Enabled},
		{"kill_switch.sentinel_file", cfg.KillSwitch.SentinelFile, true},
		{"rules.rules_dir", cfg.Rules.RulesDir, true},
		{"mcp_binary_integrity.manifest_path", integrity.ManifestPath, integrity.Enabled},
		{"mcp_binary_integrity.signature_path", integrity.SignaturePath, integrity.Enabled && integrity.RequireSignature},
		{"mcp_binary_integrity.keystore", integrity.Keystore, integrity.Enabled && integrity.RequireSignature},
		{"behavioral_baseline.profile_dir", cfg.BehavioralBaseline.ProfileDir, cfg.BehavioralBaseline.Enabled},
		{"mcp_tool_policy.quarantine_dir", cfg.MCPToolPolicy.QuarantineDir, true},
		{"sandbox.workspace", cfg.Sandbox.Workspace, cfg.Sandbox.Enabled},
	} {
		if setting.used && setting.path != "" && !filepath.IsAbs(setting.path) {
			names = append(names, setting.name)
		}
	}
	return names
}

func printDiscoverJSON(cmd *cobra.Command, report *discover.Report) error {
	enc := json.NewEncoder(cmd.OutOrStdout())
	enc.SetIndent("", "  ")
	safeReport := discover.RedactReportForOutput(report)
	// The SOPS subset is an operator-facing discover detail. Keep it out of
	// shared Summary JSON, which assess embeds and posture signs separately.
	output := struct {
		Clients []discover.ClientConfig `json:"clients"`
		Servers []discover.MCPServer    `json:"servers"`
		Summary struct {
			discover.Summary
			SOPSExecEnv int `json:"sops_exec_env"`
		} `json:"summary"`
	}{Clients: safeReport.Clients, Servers: safeReport.Servers}
	output.Summary.Summary = safeReport.Summary
	output.Summary.SOPSExecEnv = safeReport.Summary.SOPSExecEnv
	if err := enc.Encode(output); err != nil {
		return cliutil.ExitCodeError(2, fmt.Errorf("encoding JSON: %w", err))
	}

	if report.Summary.Unprotected > 0 || report.Summary.Unknown > 0 || report.Summary.Unconfirmed > 0 || report.Summary.ParseErrors > 0 {
		return &cliutil.ExitError{
			Err:  errors.New("unprotected, unconfirmed, or unknown MCP servers or config parse errors found"),
			Code: 1,
		}
	}
	return nil
}

func printDiscoverHuman(cmd *cobra.Command, report *discover.Report, generate bool) {
	w := cmd.OutOrStdout()
	safeReport := discover.RedactReportForOutput(report)

	_, _ = fmt.Fprintln(w, "Pipelock Discovery")
	_, _ = fmt.Fprintln(w, "==================")
	_, _ = fmt.Fprintln(w)

	if len(safeReport.Clients) == 0 {
		_, _ = fmt.Fprintln(w, "No AI agent configs found.")
		_, _ = fmt.Fprintln(w)
		return
	}

	_, _ = fmt.Fprintf(w, "Configs found: %d\n", len(safeReport.Clients))
	for _, c := range safeReport.Clients {
		if c.ParseError != "" {
			_, _ = fmt.Fprintf(w, "  %-16s %-50s PARSE ERROR\n", c.Client, c.ConfigPath)
		} else {
			_, _ = fmt.Fprintf(w, "  %-16s %-50s %d server(s)\n", c.Client, c.ConfigPath, c.ServerCount)
		}
	}
	_, _ = fmt.Fprintln(w)

	if safeReport.Summary.ParseErrors > 0 {
		_, _ = fmt.Fprintf(w, "Parse errors: %d config(s) could not be read\n", safeReport.Summary.ParseErrors)
		for _, c := range safeReport.Clients {
			if c.ParseError != "" {
				_, _ = fmt.Fprintf(w, "  %s: %s\n", c.ConfigPath, c.ParseError)
			}
		}
		_, _ = fmt.Fprintln(w)
	}

	_, _ = fmt.Fprintf(w, "MCP Servers: %d total\n", safeReport.Summary.TotalServers)
	_, _ = fmt.Fprintf(w, "  Protected (pipelock):  %d\n", safeReport.Summary.ProtectedPipelock)
	_, _ = fmt.Fprintf(w, "  Protected (other):     %d\n", safeReport.Summary.ProtectedOther)
	_, _ = fmt.Fprintf(w, "  Unprotected:           %d\n", safeReport.Summary.Unprotected)
	_, _ = fmt.Fprintf(w, "    via sops exec-env:   %d\n", safeReport.Summary.SOPSExecEnv)
	_, _ = fmt.Fprintf(w, "  Unconfirmed:           %d\n", safeReport.Summary.Unconfirmed)
	_, _ = fmt.Fprintf(w, "  Unknown:               %d\n", safeReport.Summary.Unknown)
	_, _ = fmt.Fprintf(w, "  Marked enabled=false:  %d (still counted above)\n", safeReport.Summary.Disabled)
	_, _ = fmt.Fprintln(w)

	// List unprotected servers sorted by risk
	unprotected := false
	for _, s := range safeReport.Servers {
		if s.Protection == discover.Unprotected || s.Protection == discover.Unknown || s.Protection == discover.Unconfirmed {
			if !unprotected {
				_, _ = fmt.Fprintln(w, "Servers needing attention:")
				unprotected = true
			}
			risk := strings.ToUpper(string(s.Risk))
			desc := serverDescription(s)
			if s.ProjectPath != "" {
				desc += fmt.Sprintf(" (project: %s)", s.ProjectPath)
			}
			_, _ = fmt.Fprintf(w, "  [%-6s] [%-16s] %-20s %s\n",
				risk, s.Client, s.ServerName, desc)
			_, _ = fmt.Fprintf(w, "           %s: %s\n", s.Protection, s.Evidence)
			for _, warn := range s.ParseWarnings {
				_, _ = fmt.Fprintf(w, "           WARNING: %s\n", warn)
			}
		}
	}

	if safeReport.Summary.Unconfirmed > 0 {
		printWrapperNextSteps(w)
	}
	if !generate && safeReport.Summary.Unprotected > 0 {
		_, _ = fmt.Fprintln(w)
		_, _ = fmt.Fprintln(w, "Use --generate to print pipelock wrapper suggestions.")
	} else if !unprotected && safeReport.Summary.TotalServers > 0 {
		_, _ = fmt.Fprintln(w, "All servers are protected.")
	}
	_, _ = fmt.Fprintln(w, "Use --json for machine-readable output.")
}

func printDiscoverGenerate(cmd *cobra.Command, report *discover.Report, policy wrapperConfig) {
	w := cmd.OutOrStdout()
	printed := false
	if report.Summary.Unconfirmed > 0 {
		_, _ = fmt.Fprintln(w, "Unconfirmed entries already contain a wrapper. Check project files, profiles, plugins and launch overrides. Adding another wrapper cannot confirm what the client launches.")
	}

	for _, s := range report.Servers {
		if s.Protection != discover.Unprotected || (policy.path == "" && s.NeedsWrapperConfig()) {
			continue
		}
		if !printed {
			_, _ = fmt.Fprintln(w)
			_, _ = fmt.Fprintln(w, "Wrapper suggestions:")
			_, _ = fmt.Fprintln(w, "====================")
			_, _ = fmt.Fprintln(w, "No files changed. Apply only the entry you need and keep unrelated settings.")
			if policy.path != "" {
				if slices.ContainsFunc(report.Servers, func(server discover.MCPServer) bool {
					return server.Client == "codex" && server.Protection == discover.Unprotected && server.NeedsWrapperConfig()
				}) {
					_, _ = fmt.Fprintln(w, "For Codex user settings, preview automatic changes with 'pipelock codex install --dry-run --config PATH' using the same Pipelock config.")
				}
				_, _ = fmt.Fprintln(w, "New wrappers read the config at launch. Use a file and folders only trusted people can change.")
			} else {
				_, _ = fmt.Fprintln(w, "Existing wrappers only. Keep their arguments and check the config they already name.")
			}
			if policy.metricsEnabled {
				_, _ = fmt.Fprintln(w, "Warning: metrics_listen opens an unauthenticated listener. Each running proxy needs its own port. Use separate configs or omit metrics_listen in a shared wrapper config.")
			}
			if policy.apiListen {
				_, _ = fmt.Fprintln(w, "Warning: a wrapper can fail to start while another proxy holds the kill_switch.api_listen port. Give each proxy its own port in a separate config.")
			}
			if len(policy.relativePaths) > 0 {
				_, _ = fmt.Fprintf(w, "Warning: some relative paths in this config use the client's working directory, so a wrapper can miss the intended files. Use absolute paths for %s.\n", strings.Join(policy.relativePaths, ", "))
			}
			if policy.recorderAdvice != "" {
				_, _ = fmt.Fprintln(w, policy.recorderAdvice)
			}
			_, _ = fmt.Fprintln(w, "Sensitive argument and URL values are redacted; copy real values from the local config when applying.")
			if report.Summary.Unconfirmed == 0 {
				printWrapperNextSteps(w)
			}
			printed = true
		}
		_, _ = fmt.Fprintln(w)
		safeServer := discover.RedactServerForOutput(s)
		if s.ProjectPath != "" {
			_, _ = fmt.Fprintf(w, "Server: %s (%s, project: %s)\n", s.ServerName, s.Client, s.ProjectPath)
		} else {
			_, _ = fmt.Fprintf(w, "Server: %s (%s)\n", s.ServerName, s.Client)
		}
		suggestion := discover.GenerateWrapper(safeServer, policy.path)
		_, _ = fmt.Fprintf(w, "Config: %s\n", safeServer.ConfigPath)
		_, _ = fmt.Fprintln(w, suggestion)
	}
}

// printWrapperNextSteps applies once a client uses a wrapper. Print it before
// the suggestions so the last one stays easy to copy.
func printWrapperNextSteps(w io.Writer) {
	_, _ = fmt.Fprintln(w, "Once a wrapper is in place, restart the client and try a harmless tool. Discovery only reads files, so a working wrapper still appears as unconfirmed.")
	_, _ = fmt.Fprintln(w, "To test a refusal with a local echo tool, use the fake key from the init test URL. Never use a real key.")
	_, _ = fmt.Fprintln(w, "For a refusal, run 'pipelock explain event --blocked' with the wrapper's --config path. Allowed calls may be absent from the audit log.")
}

func serverDescription(s discover.MCPServer) string {
	if s.Command != "" {
		parts := []string{s.Command}
		parts = append(parts, s.Args...)
		return strings.Join(parts, " ")
	}
	if s.URL != "" {
		return s.URL
	}
	return "(unknown)"
}
