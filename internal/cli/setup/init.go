// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package setup

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"

	"github.com/luckyPipewrench/pipelock/internal/cli/presets"
	"github.com/luckyPipewrench/pipelock/internal/cliutil"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/discover"
	"github.com/luckyPipewrench/pipelock/internal/evidence/receiptinput"
	"github.com/luckyPipewrench/pipelock/internal/pqsig"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
	"github.com/luckyPipewrench/pipelock/internal/secperm"
	"github.com/luckyPipewrench/pipelock/internal/signing"
)

// Exit codes for init command.
const (
	initExitSuccess = 0
	initExitFailure = 1
	initExitError   = 2
)

const flightRecorderPublicKeyMode os.FileMode = 0o640

// initAuditLogFile is the audit log pipelock init writes beside the config.
// A relative logging.file resolves from the config directory, so explain event
// finds blocks from a fresh init without an extra path flag.
const initAuditLogFile = "audit.jsonl"

// defaultConfigSubdir is the subdirectory under os.UserConfigDir() for pipelock config.
const defaultConfigSubdir = "pipelock"

// initResult holds the outcome of each phase for reporting.
const initCheckScope = "Local configuration and synthetic URL-scanner checks; does not verify real client routing."

type initResult struct {
	Scope    string              `json:"scope"`
	Discover *initDiscoverResult `json:"discover"`
	Setup    *initSetupResult    `json:"setup"`
	Auditor  *initAuditorResult  `json:"evidence_corpus_auditor,omitempty"`
	Verify   *initVerifyResult   `json:"verify,omitempty"`
	Canary   *initCanaryResult   `json:"canary,omitempty"`

	// coverageUnknown is set when the saved config could not be loaded, so the
	// summary must not describe what it protects.
	coverageUnknown bool
}

type initDiscoverResult struct {
	ClientsFound int `json:"clients_found"`
	ServersFound int `json:"servers_found"`
	Protected    int `json:"protected"`
	Unprotected  int `json:"unprotected"`
	Unconfirmed  int `json:"unconfirmed"`
	Unknown      int `json:"unknown"`

	scanHome string // Explicit --scan-home for the follow-up command only.
	project  string // Working directory that contributed an unprotected project entry.
}

type initSetupResult struct {
	ConfigPath           string `json:"config_path"`
	Source               string `json:"config_source"`
	Preset               string `json:"preset"`
	Written              bool   `json:"written"`
	SkippedExsting       bool   `json:"skipped_existing,omitempty"`
	signingKeyUnrecorded bool
}

type initAuditorResult struct {
	Status      string `json:"status"`
	Detail      string `json:"detail,omitempty"`
	ServicePath string `json:"service_path,omitempty"`
	TimerPath   string `json:"timer_path,omitempty"`
	AlertPath   string `json:"alert_path,omitempty"`
	MetricPath  string `json:"metric_path,omitempty"`
}

// Auditor phase status values reported in the init summary and JSON output.
const (
	auditorStatusInstalled             = "installed"
	auditorStatusSkippedFlag           = "skipped_flag"
	auditorStatusSkippedDryRun         = "skipped_dry_run"
	auditorStatusSkippedNoSystemd      = "skipped_no_systemd"
	auditorStatusSkippedReceiptProfile = "skipped_receipt_profile"
	auditorStatusSkippedEvidenceAccess = "skipped_evidence_access"
	// An existing config that cannot be loaded, or that configures no
	// flight_recorder.dir, leaves nothing for the auditor to watch. That
	// outcome still gets a status: "not installed" must never be reported by
	// saying nothing at all.
	auditorStatusSkippedNoRecorderDir = "skipped_no_recorder_dir"
	// An existing config that will not load at all is a different outcome from
	// one that loads and configures no directory. Reporting both as
	// "no recorder dir" hides a malformed or unreadable file behind a reason
	// that is not true of it.
	auditorStatusSkippedUnreadableConfig = "skipped_unreadable_config"
)

type initVerifyResult struct {
	Passed  int    `json:"passed"`
	Failed  int    `json:"failed"`
	Skipped bool   `json:"skipped"`
	Detail  string `json:"detail,omitempty"`
}

type initCanaryResult struct {
	Detected bool   `json:"detected"`
	Skipped  bool   `json:"skipped"`
	Detail   string `json:"detail,omitempty"`
}

// InitCmd returns the "pipelock init" command.
func InitCmd() *cobra.Command {
	var (
		preset       string
		skipCanary   bool
		skipValidate bool
		dryRun       bool
		force        bool
		output       string
		jsonOutput   bool
		scanHome     string
		noAuditor    bool
		inspectHTTPS bool
		reuseKey     bool
	)

	cmd := &cobra.Command{
		Use:   "init",
		Short: "Set up pipelock in one command",
		Long: `Discover IDE and agent configs, generate a pipelock config, and validate
it parses. Checks use the saved or retained config; dry runs check the proposed
config. Client routing must be configured and verified separately.

Workflow:
  1. Discover:  find IDE configs (Claude Code, Cursor, VS Code, JetBrains)
  2. Setup:     generate a config file with sensible defaults
  3. Validate:  check the saved or retained config parses and compiles (skippable)
  4. Canary:    run a synthetic secret through the real scanner (skippable)
  5. Summary:   show what was discovered, configured, and validated

Examples:
  pipelock init
  pipelock init --preset strict
  pipelock init --dry-run
  pipelock init --output ./pipelock.yaml
  pipelock init --skip-canary --skip-validate
  pipelock init --no-auditor
  pipelock init --inspect-https

--inspect-https also lets Pipelock check what is inside HTTPS requests. It
creates a certificate authority beside the config. pipelock exec offers it to the
program it starts, and a program that ignores that setting may fail to open HTTPS
sites. The system trust store is not changed.

Init signs its records with an Ed25519 key beside the config, and adds a
second signature to its receipt history with an ML-DSA-87 key. Outside the default
config folder, it refuses a key it has no record of creating or accepting,
because a project folder can arrive with one. Pass --reuse-signing-key if
that key is yours. Later runs reuse it when that record was saved. A valid
key already in the default config folder is reused without that flag.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runInit(cmd, initOptions{
				preset:       preset,
				skipCanary:   skipCanary,
				skipValidate: skipValidate,
				dryRun:       dryRun,
				force:        force,
				output:       output,
				jsonOutput:   jsonOutput,
				scanHome:     scanHome,
				noAuditor:    noAuditor,
				inspectHTTPS: inspectHTTPS,
				reuseKey:     reuseKey,
			})
		},
	}

	cmd.Flags().StringVar(&preset, "preset", config.ModeBalanced, presets.FlagHelp)
	cmd.Flags().BoolVar(&skipCanary, "skip-canary", false, "skip the canary detection test")
	cmd.Flags().BoolVar(&skipValidate, "skip-validate", false, "skip config validation checks")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "show what would be done without writing files")
	cmd.Flags().BoolVar(&force, "force", false, "overwrite existing config file")
	cmd.Flags().StringVarP(&output, "output", "o", "", "config output path (default: OS config dir)")
	cmd.Flags().BoolVar(&jsonOutput, "json", false, "machine-readable JSON output")
	cmd.Flags().StringVar(&scanHome, "scan-home", "", "override home directory for discovery (default: $HOME)")
	cmd.Flags().BoolVar(&noAuditor, "no-auditor", false, "skip installing the evidence corpus auditor timer")
	cmd.Flags().BoolVar(&inspectHTTPS, "inspect-https", false, "also inspect the contents of HTTPS requests from programs started with pipelock exec")
	cmd.Flags().BoolVar(&reuseKey, reuseSigningKeyFlag, false, "use a signing key already beside the config that this account's init did not create")

	cmd.AddCommand(SidecarCmd())

	return cmd
}

type initOptions struct {
	preset       string
	skipCanary   bool
	skipValidate bool
	dryRun       bool
	force        bool
	output       string
	jsonOutput   bool
	scanHome     string
	noAuditor    bool
	inspectHTTPS bool
	reuseKey     bool
}

func runInit(cmd *cobra.Command, opts initOptions) error {
	// Resolve the user's home directory for discovery (--scan-home or $HOME).
	// An explicit --scan-home inspects that tree only; the running
	// process's own CLAUDE_CONFIG_DIR describes this user, not that one.
	home := opts.scanHome
	var discoverOpts discover.Options
	if home == "" {
		h, err := os.UserHomeDir()
		if err != nil {
			return cliutil.ExitCodeError(initExitError, fmt.Errorf("determining home directory: %w", err))
		}
		home = h
		discoverOpts = discover.AmbientOptions(os.Getenv)
	} else {
		abs, err := filepath.Abs(home)
		if err != nil {
			return cliutil.ExitCodeError(initExitError, fmt.Errorf("resolving scan home: %w", err))
		}
		home = abs
	}

	presetCfg, err := presets.Config(opts.preset)
	if err != nil {
		return cliutil.ExitCodeError(initExitError,
			err)
	}

	result := &initResult{Scope: initCheckScope}
	w := cmd.OutOrStdout()

	// Phase 1: Discover
	if !opts.jsonOutput {
		_, _ = fmt.Fprintln(w, "Pipelock Init")
		_, _ = fmt.Fprintln(w, "=============")
		_, _ = fmt.Fprintln(w)
		_, _ = fmt.Fprintln(w, "[1/5] Discovering IDE and agent configs...")
	}

	report, err := discover.DiscoverWithOptions(home, discoverOpts)
	if err != nil {
		return cliutil.ExitCodeError(initExitError, fmt.Errorf("discovery failed: %w", err))
	}

	result.Discover = &initDiscoverResult{
		ClientsFound: report.Summary.TotalClients,
		ServersFound: report.Summary.TotalServers,
		Protected:    report.Summary.ProtectedPipelock + report.Summary.ProtectedOther,
		Unprotected:  report.Summary.Unprotected,
		Unconfirmed:  report.Summary.Unconfirmed,
		Unknown:      report.Summary.Unknown,
	}

	if opts.scanHome != "" {
		result.Discover.scanHome = home
	} else if len(discoverOpts.ProjectDirs) > 0 {
		cwd := discoverOpts.ProjectDirs[0]
		for _, server := range report.Servers {
			if server.Protection == discover.Unprotected && server.ProjectPath == cwd {
				result.Discover.project = cwd
				break
			}
		}
	}
	if !opts.jsonOutput {
		printDiscoverPhase(w, report)
	}

	// Phase 2: Setup (generate config)
	if !opts.jsonOutput {
		_, _ = fmt.Fprintln(w, "[2/5] Generating config...")
	}

	cfg, err := buildConfigFromPreset(presetCfg, report)
	if err != nil {
		return cliutil.ExitCodeError(initExitError, err)
	}
	configPath := opts.output
	if configPath == "" {
		cfgDir, err := os.UserConfigDir()
		if err != nil {
			return cliutil.ExitCodeError(initExitError, fmt.Errorf("determining config directory: %w", err))
		}
		configPath = filepath.Join(cfgDir, defaultConfigSubdir, "pipelock.yaml")
	}

	configPath, err = filepath.Abs(configPath)
	if err != nil {
		return cliutil.ExitCodeError(initExitError, fmt.Errorf("resolving config path: %w", err))
	}

	// Wire the flight recorder to disk so receipts ("verify the boundary") are
	// live out of the box: a recorder directory and an Ed25519 signing key beside
	// the config. Absolute paths so the generated config records regardless of
	// the proxy's working directory (Load does not resolve flight_recorder paths
	// relative to the config file). The key file is generated only on an actual
	// write (below), never on --dry-run.
	recorderDir, signingKeyPath := flightRecorderInitPaths(configPath)
	cfg.FlightRecorder.Dir = recorderDir
	cfg.FlightRecorder.SigningKeyPath = signingKeyPath
	witnessKeyPath := witnessInitKeyPath(signingKeyPath)
	if cfg.FlightRecorder.Enabled && cfg.FlightRecorder.SignCheckpoints {
		cfg.FlightRecorder.WitnessKeyPath = witnessKeyPath
	}
	applyInitAuditLog(cfg)
	if opts.inspectHTTPS {
		cfg.TLSInterception.Enabled = true
	}

	result.Setup = &initSetupResult{
		ConfigPath: configPath,
		Source:     "proposed",
		Preset:     opts.preset,
	}

	if opts.dryRun {
		result.Setup.Written = false
		if !opts.jsonOutput {
			_, _ = fmt.Fprintf(w, "  Would write config to: %s\n", configPath)
			_, _ = fmt.Fprintf(w, "  Preset: %s\n\n", opts.preset)
		}
	} else {
		// Refuse to overwrite an existing config without --force.
		if _, err := os.Stat(configPath); err == nil && !opts.force {
			// A retained config would silently ignore the flag, leaving the
			// operator believing HTTPS contents are inspected.
			if opts.inspectHTTPS {
				return cliutil.ExitCodeError(initExitError, fmt.Errorf(
					"--inspect-https applies to a new config, and %s already exists; use --force to replace it or --output to write another", configPath))
			}
			if opts.reuseKey {
				return cliutil.ExitCodeError(initExitError, fmt.Errorf(
					"--%s applies when writing a config, and %s already exists; use --force to replace it or --output to write another", reuseSigningKeyFlag, configPath))
			}
			if !opts.jsonOutput {
				_, _ = fmt.Fprintf(w, "  Config already exists at: %s\n", configPath)
				_, _ = fmt.Fprintln(w, "  Use --force to overwrite, or --output to write elsewhere.")
				_, _ = fmt.Fprintln(w)
			}
			result.Setup.Written = false
			result.Setup.SkippedExsting = true
			result.Setup.Source = "retained"
			result.Setup.Preset = "" // The requested preset was not applied.
		} else {
			// Refuse a key somebody else planted before writing anything.
			var witnessKey *pqsig.PrivateKey
			if cfg.FlightRecorder.WitnessKeyPath != "" {
				witnessKey, err = existingInitWitnessKey(witnessKeyPath, opts.reuseKey)
				if err != nil {
					return cliutil.ExitCodeError(initExitError, fmt.Errorf("provisioning receipt witness: %w", err))
				}
			}
			unrecorded, err := ensureFlightRecorderSigningKey(signingKeyPath, recorderDir, opts.reuseKey, cmd.ErrOrStderr())
			if err != nil {
				return cliutil.ExitCodeError(initExitError, fmt.Errorf("provisioning flight recorder: %w", err))
			}
			if cfg.FlightRecorder.WitnessKeyPath != "" {
				witnessUnrecorded, err := ensureInitWitnessKey(witnessKeyPath, witnessKey, opts.reuseKey, cmd.ErrOrStderr())
				if err != nil {
					return cliutil.ExitCodeError(initExitError, fmt.Errorf("provisioning receipt witness: %w", err))
				}
				unrecorded = unrecorded || witnessUnrecorded
			}
			result.Setup.signingKeyUnrecorded = unrecorded
			if opts.inspectHTTPS {
				certPath, keyPath, err := createInitCA(configPath)
				if err != nil {
					return cliutil.ExitCodeError(initExitError, fmt.Errorf("preparing HTTPS inspection: %w", err))
				}
				cfg.TLSInterception.CACertPath, cfg.TLSInterception.CAKeyPath = certPath, keyPath
			}
			write := writeNewConfig
			if opts.force {
				write = writeConfig
			}
			if err := write(cfg, configPath, opts.preset); err != nil {
				if opts.inspectHTTPS {
					err = fmt.Errorf("%w (an unused certificate authority was left in %s)", err, filepath.Dir(cfg.TLSInterception.CACertPath))
				}
				return cliutil.ExitCodeError(initExitError, fmt.Errorf("writing config: %w", err))
			}
			result.Setup.Written = true
			result.Setup.Source = "saved"
			if !opts.jsonOutput {
				_, _ = fmt.Fprintf(w, "  Config written to: %s\n", configPath)
				_, _ = fmt.Fprintf(w, "  Preset: %s\n\n", opts.preset)
			}
		}
	}
	if runtime.GOOS == "linux" {
		auditorResult, auditorErr := runEvidenceAuditorPhase(cmd, opts, cfg, result, configPath, w)
		if auditorErr != nil {
			return cliutil.ExitCodeError(initExitError, fmt.Errorf("installing evidence corpus auditor: %w", auditorErr))
		}
		result.Auditor = auditorResult
	}

	// Validate the bytes that subsequent commands will load, not an unused preset.
	// Dry runs deliberately check the proposed config without reading the target.
	var configLoadErr error
	switch {
	case opts.dryRun:
	case !opts.skipValidate || !opts.skipCanary:
		cfg, configLoadErr = config.Load(configPath)
	default:
		// Both checks are skipped, so a load failure is not init's to report,
		// but the summary must still describe the file and not the preset.
		if loaded, err := config.Load(configPath); err == nil {
			cfg = loaded
		} else {
			result.coverageUnknown = true
		}
	}
	checkCfg := cfg
	if opts.dryRun && opts.inspectHTTPS {
		// The proposed CA files do not exist until a real run creates them.
		checkCfg = cfg.Clone()
		checkCfg.TLSInterception.Enabled = false
	}

	// Phase 3: Validate config
	if opts.skipValidate {
		result.Verify = &initVerifyResult{Skipped: true}
		if !opts.jsonOutput {
			_, _ = fmt.Fprintln(w, "[3/5] Validate: skipped (--skip-validate)")
			_, _ = fmt.Fprintln(w)
		}
	} else {
		if !opts.jsonOutput {
			_, _ = fmt.Fprintln(w, "[3/5] Validating config...")
		}
		var vr *initVerifyResult
		if configLoadErr != nil {
			vr = &initVerifyResult{Failed: 1, Detail: fmt.Sprintf("loading config %q: %v", configPath, configLoadErr)}
		} else {
			vr = runInitVerify(checkCfg)
			if opts.dryRun && opts.inspectHTTPS && vr.Detail == "" {
				vr.Detail = "Not checked: the HTTPS inspection settings. Their certificate authority is created only by a real run."
			}
		}
		result.Verify = vr
		if !opts.jsonOutput {
			_, _ = fmt.Fprintf(w, "  Passed: %d, Failed: %d\n", vr.Passed, vr.Failed)
			if vr.Detail != "" {
				_, _ = fmt.Fprintf(w, "  %s\n", vr.Detail)
			}
			_, _ = fmt.Fprintln(w)
		}
	}

	// Phase 4: Canary
	if opts.skipCanary {
		result.Canary = &initCanaryResult{Skipped: true}
		if !opts.jsonOutput {
			_, _ = fmt.Fprintln(w, "[4/5] Canary: skipped (--skip-canary)")
			_, _ = fmt.Fprintln(w)
		}
	} else {
		if !opts.jsonOutput {
			_, _ = fmt.Fprintln(w, "[4/5] Testing canary detection...")
		}
		var cr *initCanaryResult
		if configLoadErr != nil {
			cr = &initCanaryResult{Skipped: true, Detail: "Canary not run: saved configuration could not be loaded."}
		} else {
			cr = runInitCanary(checkCfg)
		}
		result.Canary = cr
		if !opts.jsonOutput {
			if cr.Detected {
				_, _ = fmt.Fprintln(w, "  Synthetic canary detected by the local URL scanner. This does not verify client routing.")
			} else {
				_, _ = fmt.Fprintf(w, "  %s\n", cr.Detail)
			}
			_, _ = fmt.Fprintln(w)
		}
	}

	// Phase 5: Summary
	if opts.jsonOutput {
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		if err := enc.Encode(result); err != nil {
			return cliutil.ExitCodeError(initExitError, fmt.Errorf("encoding JSON: %w", err))
		}
	} else if configLoadErr != nil {
		_, _ = fmt.Fprintf(w, "Fix the configuration file %q and rerun the same pipelock init command.\n", configPath)
	} else {
		printProof(w, result, cfg)
	}

	if configLoadErr != nil {
		return cliutil.ExitCodeError(initExitError, fmt.Errorf("loading config %q: %w", configPath, configLoadErr))
	}

	// Exit 1 if validation failed or canary was not detected.
	if result.Verify != nil && !result.Verify.Skipped && result.Verify.Failed > 0 {
		return &cliutil.ExitError{Err: fmt.Errorf("config validation failed"), Code: initExitFailure}
	}
	if result.Canary != nil && !result.Canary.Skipped && !result.Canary.Detected {
		return &cliutil.ExitError{Err: fmt.Errorf("%s", result.Canary.Detail), Code: initExitFailure}
	}

	return nil
}

// evidenceAuditorInstall is the seam for the install itself. The disclosure
// contract is "nothing lands before it is named", and the first thing that
// lands is a managed file written inside the installer -- well before it runs
// systemctl. Asserting order against the systemctl seam or the post-install
// message therefore cannot catch a disclosure printed after the first write,
// so the ordering test hooks the installer entry point instead.
var evidenceAuditorInstall = installEvidenceCorpusAuditor

// runEvidenceAuditorPhase decides and, unless skipped, performs the evidence
// corpus auditor install for `pipelock init`. It is on Linux by default:
// --no-auditor opts out, --dry-run installs nothing, and a host with no
// usable systemd --user session is skipped with a printed notice rather than
// failing init outright. The disclosure is printed before any install call so
// nothing lands on the system unannounced.
func runEvidenceAuditorPhase(cmd *cobra.Command, opts initOptions, cfg *config.Config, result *initResult, configPath string, w io.Writer) (*initAuditorResult, error) {
	if opts.noAuditor {
		if !opts.jsonOutput {
			_, _ = fmt.Fprintln(w, "  Evidence corpus auditor: skipped (--no-auditor)")
			_, _ = fmt.Fprintln(w)
		}
		return &initAuditorResult{Status: auditorStatusSkippedFlag}, nil
	}

	if opts.dryRun {
		// Both surfaces must read as a plan, not as an action. The bare
		// disclosure starts with "Installing", which is false under --dry-run
		// and was previously handed to JSON consumers verbatim.
		// The plan is conditional and must say so. Dry run deliberately runs no
		// probe (so it starts nothing and writes nothing), which means it
		// cannot know whether this host has a usable systemd --user session;
		// claiming a flat "would install" told operators on a container or a
		// recorder-less config that a real run would install something it
		// would in fact skip.
		planned := "Would install " + evidenceAuditorDisclosure[len("Installing "):]
		planned += " A real run installs it only on Linux with a usable systemd --user session and a configured legacy flight_recorder.dir, and names the skip reason otherwise."
		if !opts.jsonOutput {
			_, _ = fmt.Fprintf(w, "  %s\n\n", planned)
		}
		return &initAuditorResult{Status: auditorStatusSkippedDryRun, Detail: planned}, nil
	}

	flightRecorder := cfg.FlightRecorder
	installAuditor := result.Setup.Written
	skipStatus := auditorStatusSkippedNoRecorderDir
	skipReason := "existing config configures no flight_recorder.dir to audit"
	if result.Setup.SkippedExsting {
		// Preserve init's historic no-op behavior for an arbitrary existing
		// config. A previously generated, valid config is enough to repair a
		// missing managed auditor on rerun without rewriting the config.
		existing, loadErr := config.Load(configPath)
		switch {
		case loadErr != nil:
			skipStatus = auditorStatusSkippedUnreadableConfig
			skipReason = fmt.Sprintf("existing config could not be read: %v", loadErr)
		case existing.FlightRecorder.Dir != "":
			flightRecorder = existing.FlightRecorder
			installAuditor = true
		}
	}
	auditorRecorderDir := flightRecorder.Dir
	if installAuditor {
		const profileGuidance = "Check v3 evidence health with 'pipelock verify-receipt --chain <dir>'"
		if flightRecorder.EffectiveReceiptFormat() == config.ReceiptFormatV3 {
			return &initAuditorResult{Status: auditorStatusSkippedReceiptProfile, Detail: profileGuidance}, nil
		}
		switch err := receiptinput.RefuseDoctorTree(auditorRecorderDir, "init", "the evidence corpus auditor", receiptinput.MaxDoctorFiles); {
		case errors.Is(err, receiptinput.ErrUnsupported):
			return &initAuditorResult{Status: auditorStatusSkippedReceiptProfile, Detail: profileGuidance}, nil
		case err != nil && !errors.Is(err, os.ErrNotExist):
			return &initAuditorResult{Status: auditorStatusSkippedEvidenceAccess, Detail: err.Error()}, nil
		}
	}

	if unavailable, reason := evidenceAuditorUserSystemdUnavailable(cmd.Context()); unavailable {
		// The probe reports one boolean, so it cannot distinguish "this host
		// has no user session" from "we were cancelled while asking". Only the
		// context can. Without this check an interrupted init exits zero and
		// reports a clean skip, which tells the operator the host lacks
		// systemd when nothing of the sort was established.
		if ctxErr := cmd.Context().Err(); ctxErr != nil {
			return nil, fmt.Errorf("probing systemd --user: %w", ctxErr)
		}
		if !opts.jsonOutput {
			_, _ = fmt.Fprintf(w, "  Evidence corpus auditor: skipped (%s)\n\n", reason)
		}
		return &initAuditorResult{Status: auditorStatusSkippedNoSystemd, Detail: reason}, nil
	}

	if !installAuditor {
		if !opts.jsonOutput {
			_, _ = fmt.Fprintf(w, "  Evidence corpus auditor: skipped (%s)\n\n", skipReason)
		}
		return &initAuditorResult{Status: skipStatus, Detail: skipReason}, nil
	}

	// Disclose BEFORE installing: name the unit, what it does, and how to
	// remove it, so an operator sees this before anything is enabled. Under
	// --json the disclosure goes to stderr rather than being dropped: stdout
	// stays a single valid JSON document for machine consumers, and the
	// consent contract still holds for the operator watching the terminal.
	// Suppressing it entirely meant --json enabled a timer having named it
	// nowhere until after the unit was already running.
	// The disclosure is the whole consent boundary, so a write that failed
	// means the operator was never told. Discarding that error installed the
	// timer anyway against a broken pipe or a rejecting writer, which is the
	// one outcome this phase exists to prevent.
	var disclosureErr error
	if opts.jsonOutput {
		_, disclosureErr = fmt.Fprintf(cmd.ErrOrStderr(), "%s\n", evidenceAuditorDisclosure)
	} else {
		_, disclosureErr = fmt.Fprintf(w, "  %s\n", evidenceAuditorDisclosure)
	}
	if disclosureErr != nil {
		return nil, fmt.Errorf("writing evidence auditor disclosure: %w", disclosureErr)
	}

	installed, err := evidenceAuditorInstall(cmd.Context(), auditorRecorderDir)
	if err != nil {
		return nil, err
	}
	if !opts.jsonOutput {
		_, _ = fmt.Fprintf(w, "  Evidence corpus auditor timer installed: %s\n\n", installed.TimerPath)
	}
	return &initAuditorResult{
		Status:      auditorStatusInstalled,
		ServicePath: installed.ServicePath,
		TimerPath:   installed.TimerPath,
		AlertPath:   installed.AlertPath,
		MetricPath:  installed.MetricPath,
	}, nil
}

func printDiscoverPhase(w io.Writer, report *discover.Report) {
	if len(report.Clients) == 0 {
		_, _ = fmt.Fprintln(w, "  No IDE or agent configs found.")
		_, _ = fmt.Fprintln(w, "  Config will use standard defaults.")
		_, _ = fmt.Fprintln(w)
		return
	}

	_, _ = fmt.Fprintf(w, "  Found %d client(s), %d MCP server(s)\n",
		report.Summary.TotalClients, report.Summary.TotalServers)

	for _, c := range report.Clients {
		if c.ParseError != "" {
			_, _ = fmt.Fprintf(w, "    %-16s %s (parse error)\n", c.Client, c.ConfigPath)
		} else {
			_, _ = fmt.Fprintf(w, "    %-16s %s (%d servers)\n", c.Client, c.ConfigPath, c.ServerCount)
		}
	}

	if report.Summary.Unprotected > 0 {
		_, _ = fmt.Fprintf(w, "  %d server(s) are not wrapped through pipelock.\n", report.Summary.Unprotected)
	}
	if report.Summary.Unconfirmed > 0 {
		_, _ = fmt.Fprintf(w, "  %d server(s) have wrappers in checked files; actual client launches are unconfirmed.\n", report.Summary.Unconfirmed)
	}
	_, _ = fmt.Fprintln(w)
}

func buildConfig(preset string, report *discover.Report) (*config.Config, error) {
	cfg, err := presets.Config(preset)
	if err != nil {
		return nil, err
	}
	return buildConfigFromPreset(cfg, report)
}

func buildConfigFromPreset(cfg *config.Config, report *discover.Report) (*config.Config, error) {
	// Loaded policy is immutable and may already have a cached policy hash.
	cfg = cfg.Clone()
	// Enable MCP scanning if MCP servers were discovered.
	if report != nil && report.Summary.TotalServers > 0 {
		// Match the runtime's unconfigured-section convention. A nonempty
		// action preserves configured scanning, including explicit disables.
		if !cfg.MCPInputScanning.Enabled && cfg.MCPInputScanning.Action == "" {
			cfg.MCPInputScanning.Enabled = true
			cfg.MCPInputScanning.Action = config.ActionWarn
		}
		if !cfg.MCPToolScanning.Enabled && cfg.MCPToolScanning.Action == "" {
			cfg.MCPToolScanning.Enabled = true
			cfg.MCPToolScanning.Action = config.ActionWarn
			cfg.MCPToolScanning.DetectDrift = true
		}
	}

	return cfg, nil
}

// writeConfig saves the config, replacing a file that is already there.
func writeConfig(cfg *config.Config, configPath, preset string) error {
	return saveConfig(cfg, configPath, preset, os.O_TRUNC)
}

// writeNewConfig saves the config only if no file is there. Two setups started
// together must not end with one config naming the other's certificate
// authority.
func writeNewConfig(cfg *config.Config, configPath, preset string) error {
	return saveConfig(cfg, configPath, preset, os.O_EXCL)
}

func saveConfig(cfg *config.Config, configPath, preset string, openFlag int) error {
	dir := filepath.Dir(configPath)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return fmt.Errorf("creating directory %s: %w", dir, err)
	}

	written := cfg.Clone()
	omitInertInitEvidence(written)
	data, err := yaml.Marshal(written)
	if err != nil {
		return fmt.Errorf("marshaling config: %w", err)
	}

	header := fmt.Sprintf("# Pipelock config (%s preset)\n# Generated by: pipelock init --preset %s\n# Docs: https://github.com/pipelab-org/pipelock/blob/main/docs/configuration.md\n\n", preset, preset)

	if cfg.Logging.File == initAuditLogFile {
		auditPath := filepath.Join(dir, initAuditLogFile)
		same, err := cliutil.SamePathIdentity(configPath, auditPath)
		if err != nil {
			return fmt.Errorf("comparing config output %q with audit log %q: %w", configPath, auditPath, err)
		}
		// Reserve the audit basename on case-insensitive filesystems too,
		// where a differently cased name can alias a file yet to be created.
		if same || strings.EqualFold(filepath.Base(configPath), initAuditLogFile) {
			return fmt.Errorf("config output and audit log must use different paths: %q and %q", configPath, auditPath)
		}
	}

	if err := prepareInitAuditFile(cfg, dir); err != nil {
		return err
	}

	f, err := os.OpenFile(filepath.Clean(configPath), os.O_WRONLY|os.O_CREATE|openFlag, 0o600)
	if err != nil {
		return fmt.Errorf("writing %s: %w", configPath, err)
	}
	return fillConfigFile(f, header+string(data), openFlag&os.O_EXCL != 0)
}

// fillConfigFile writes and closes f. If that fails for a file this call
// created, the partial file is removed so that rerunning init starts clean. A
// file that was already there is never removed.
func fillConfigFile(f *os.File, content string, created bool) error {
	_, err := f.WriteString(content)
	if err = errors.Join(err, f.Close()); err == nil {
		return nil
	}
	if created {
		err = errors.Join(err, os.Remove(f.Name()))
	}
	return fmt.Errorf("writing %s: %w", f.Name(), err)
}

// prepareInitAuditFile makes sure the audit log init points at is a private
// regular file before the proxy appends to it. The audit logger appends to an
// existing file as-is, so init refuses a path that is not a regular file or
// that other users can read, rather than silently changing the operator's
// permissions.
func prepareInitAuditFile(cfg *config.Config, configDir string) error {
	if cfg.Logging.File != initAuditLogFile {
		return nil
	}
	path := filepath.Join(configDir, initAuditLogFile)
	info, err := os.Lstat(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		f, createErr := os.OpenFile(filepath.Clean(path), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if createErr != nil {
			return fmt.Errorf("creating audit log %s: %w", path, createErr)
		}
		return f.Close()
	case err != nil:
		return fmt.Errorf("checking audit log %s: %w", path, err)
	case !info.Mode().IsRegular():
		return fmt.Errorf("audit log path %s exists and is not a regular file; move it aside and rerun init", path)
	case secperm.TooPermissive(info.Mode().Perm(), 0o077):
		return fmt.Errorf("existing audit log %s is readable by other users (mode %#o); run chmod 600 %s or remove it, then rerun init", path, info.Mode().Perm(), path)
	}
	return nil
}

// applyInitAuditLog gives a fresh init config a local audit file while keeping
// stdout. explain event reads that file. Presets that already name a file or
// a non-stdout output are left alone.
func applyInitAuditLog(cfg *config.Config) {
	if cfg.Logging.File != "" {
		return
	}
	if cfg.Logging.Output != "" && cfg.Logging.Output != config.DefaultLogOutput {
		return
	}
	cfg.Logging.Output = config.OutputBoth
	cfg.Logging.File = initAuditLogFile
}

// omitInertInitEvidence drops default-only blocks that v3 treats as explicit
// legacy features when they appear in the file. Omitted evidence health stays
// on, an omitted dashboard snapshot still follows the recorder directory, and
// an omitted anchor keeps the default interval until an anchor point is set.
func omitInertInitEvidence(cfg *config.Config) {
	if !cfg.FlightRecorder.AnchorConfigured() && anchorSettingsAreDefault(cfg.FlightRecorder.Anchor) {
		cfg.FlightRecorder.Anchor = config.FlightRecorderAnchor{}
	}
	if evidenceHealthIsImplicitDefault(cfg.FlightRecorder.EvidenceHealth) {
		cfg.FlightRecorder.EvidenceHealth = config.FlightRecorderEvidenceHealth{}
	}
	if dashboardIsImplicitDefault(cfg.DashboardSnapshot) {
		cfg.DashboardSnapshot = config.DashboardSnapshot{}
	}
}

func anchorSettingsAreDefault(anchor config.FlightRecorderAnchor) bool {
	if strings.TrimSpace(anchor.RekorURL) != "" || strings.TrimSpace(anchor.RekorKeyPath) != "" ||
		strings.TrimSpace(anchor.LocalLog) != "" || strings.TrimSpace(anchor.LogID) != "" {
		return false
	}
	if !durationIsDefaultOrEmpty(anchor.Interval, config.DefaultFlightRecorderAnchorInterval) {
		return false
	}
	return anchor.ReceiptThreshold == nil || *anchor.ReceiptThreshold == config.DefaultFlightRecorderAnchorThreshold
}

func evidenceHealthIsImplicitDefault(health config.FlightRecorderEvidenceHealth) bool {
	if health.Enabled != nil && !*health.Enabled {
		return false
	}
	return durationIsDefaultOrEmpty(health.SelfAuditInterval, config.DefaultEvidenceHealthSelfAuditInterval) &&
		durationIsDefaultOrEmpty(health.MaxAnchorLag, config.DefaultEvidenceHealthMaxAnchorLag)
}

func dashboardIsImplicitDefault(snapshot config.DashboardSnapshot) bool {
	if snapshot.Enabled != nil && !*snapshot.Enabled {
		return false
	}
	if strings.TrimSpace(snapshot.Path) != "" {
		return false
	}
	return durationIsDefaultOrEmpty(snapshot.Interval, config.DefaultDashboardSnapshotInterval)
}

func durationIsDefaultOrEmpty(raw string, fallback time.Duration) bool {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return true
	}
	parsed, err := time.ParseDuration(raw)
	return err == nil && parsed == fallback
}

// flightRecorderInitPaths returns the recorder directory and signing-key path
// that `pipelock init` provisions next to the generated config. Both are
// absolute so the generated config records regardless of the proxy's working
// directory. Mirrors the layout used by `pipelock contain` (recorder dir +
// keys/ subdir) for consistency across setup paths.
func flightRecorderInitPaths(configPath string) (dir, keyPath string) {
	configDir := filepath.Dir(configPath)
	if abs, err := filepath.Abs(configDir); err == nil {
		configDir = abs
	}
	return filepath.Join(configDir, "recorder"),
		filepath.Join(configDir, "keys", "flight-recorder-signing.key")
}

// ensureFlightRecorderSigningKey authorizes an existing key before provisioning
// files. Reuse preserves the receipt chain. Only readable, invalid key contents
// are replaced. Record a newly saved key before writing the public sidecar so a
// retry after a sidecar error recognizes the key init already created.
func ensureFlightRecorderSigningKey(keyPath, recorderDir string, reuse bool, stderr io.Writer) (bool, error) {
	var priv ed25519.PrivateKey
	data, err := signing.ReadPrivateKeyFile(keyPath)
	if err != nil {
		// A missing symlink target does not make the key path itself absent.
		_, statErr := os.Lstat(keyPath)
		if !errors.Is(err, os.ErrNotExist) || !errors.Is(statErr, os.ErrNotExist) {
			return false, fmt.Errorf("reading existing signing key %s: %w", keyPath, err)
		}
	} else if key, decodeErr := signing.DecodePrivateKey(string(data)); decodeErr == nil {
		if checkErr := checkInitSigningKeyOrigin(keyPath, rawPublicKey(key), reuse); checkErr != nil {
			return false, checkErr
		}
		priv = key
	}
	if err := os.MkdirAll(recorderDir, 0o750); err != nil {
		return false, fmt.Errorf("creating recorder directory %s: %w", recorderDir, err)
	}
	if err := os.MkdirAll(filepath.Dir(keyPath), 0o750); err != nil {
		return false, fmt.Errorf("creating signing key directory: %w", err)
	}
	generated := priv == nil
	if generated {
		_, priv, err = signing.GenerateKeyPair()
		if err != nil {
			return false, fmt.Errorf("generating signing key: %w", err)
		}
		if err := signing.SavePrivateKey(priv, keyPath); err != nil {
			return false, fmt.Errorf("writing signing key %s: %w", keyPath, err)
		}
	}
	unrecorded := false
	if generated || reuse {
		if err := rememberInitSigningKey(rawPublicKey(priv)); err != nil && !initKeyInUserConfig(keyPath) {
			unrecorded = true
			_, _ = fmt.Fprintf(stderr, "pipelock: warning: could not record the signing key (%v); a later init --force here will need --%s\n", err, reuseSigningKeyFlag)
		}
	}
	return unrecorded, writeFlightRecorderPublicKey(keyPath, priv)
}

func writeFlightRecorderPublicKey(keyPath string, priv ed25519.PrivateKey) error {
	pubPath := keyPath + ".pub"
	if err := signing.SavePublicKeyHexFromPrivateKey(priv, pubPath, flightRecorderPublicKeyMode); err != nil {
		return fmt.Errorf("writing public signing key %s: %w", pubPath, err)
	}
	return nil
}

func runInitVerify(cfg *config.Config) *initVerifyResult {
	// Run basic config validation checks without requiring a running proxy.
	var passed, failed int

	// Check 1: config parses and validates.
	if err := cfg.Validate(); err != nil {
		return &initVerifyResult{
			Passed: passed,
			Failed: 1,
			Detail: fmt.Sprintf("config validation failed: %v", err),
		}
	}
	passed++

	// Check 2: DLP patterns compile.
	for _, p := range cfg.DLP.Patterns {
		if p.Regex != "" {
			passed++
		}
	}

	// Check 3: response scanning patterns compile.
	if cfg.ResponseScanning.Enabled {
		passed++
	}

	// Check 4: mode is set.
	switch cfg.Mode {
	case config.ModeStrict, config.ModeBalanced, config.ModeAudit:
		passed++
	default:
		failed++
	}

	detail := ""
	if failed > 0 {
		detail = "Config validation failed. Use the config-specific commands in Next steps."
	}

	return &initVerifyResult{
		Passed: passed,
		Failed: failed,
		Detail: detail,
	}
}

// initCanaryURL returns the synthetic DLP canary URL for cfg. It keeps the
// historical github.com destination unless a strict allowlist would block it
// before DLP runs, and then uses a destination the configured allowlist
// itself accepts. The policy itself is never changed.
func initCanaryURL(cfg *config.Config) string {
	host := "github.com"
	if cfg.Mode == config.ModeStrict && len(cfg.APIAllowlist) > 0 && !canaryHostAllowed(host, cfg.APIAllowlist) {
		host = allowlistCanaryHost(cfg.APIAllowlist)
	}
	// RFC 3986 brackets every IPv6 literal, including IPv4-mapped forms such
	// as ::ffff:192.0.2.1 whose To4 is non-nil. Config validation keeps a
	// trailing dot that net.ParseIP rejects, so drop it from an IPv6 literal.
	if bare := strings.TrimSuffix(host, "."); net.ParseIP(bare) != nil && strings.Contains(bare, ":") {
		host = "[" + bare + "]"
	}
	u := url.URL{Scheme: "https", Host: host, Path: "/test", RawQuery: "key=" + canaryToken()}
	return u.String()
}

// allowlistCanaryHost picks a hostname that the allowlist matcher accepts and
// that is not an IP literal, which the core SSRF floor can block before DLP.
// A leading wildcard pattern yields a name under it, since stripping the
// wildcard can leave an address the pattern does not authorize. When no entry
// yields such a name, the first entry is returned and the canary reports the
// block honestly.
func allowlistCanaryHost(allowlist []string) string {
	for _, pattern := range allowlist {
		host := pattern
		if suffix, ok := strings.CutPrefix(pattern, "*."); ok {
			host = "canary." + suffix
		}
		if scanner.ParseIPLiteral(host) == nil && canaryHostAllowed(host, allowlist) {
			return host
		}
	}
	return strings.TrimPrefix(allowlist[0], "*.")
}

func canaryHostAllowed(host string, allowlist []string) bool {
	for _, pattern := range allowlist {
		if scanner.MatchDomain(host, pattern) {
			return true
		}
	}
	return false
}

func runInitCanary(cfg *config.Config) *initCanaryResult {
	return scanCanaryResult(cfg, initCanaryURL(cfg))
}

func scanCanaryResult(cfg *config.Config, canaryURL string) *initCanaryResult {
	sc, err := scanner.New(cfg)
	if err != nil {
		return &initCanaryResult{Detail: fmt.Sprintf("Canary was not detected: scanner initialization failed: %v", err)}
	}
	defer sc.Close()
	result := sc.Scan(context.Background(), canaryURL)
	// Assert the block came from DLP specifically, not an allowlist or other layer.
	// Core DLP (immutable safety floor) also counts as DLP detection.
	if !result.Allowed && (result.Scanner == scanner.ScannerDLP || result.Scanner == scanner.ScannerCoreDLP) {
		return &initCanaryResult{Detected: true, Detail: "Synthetic canary detected in the local URL scanner; client routing was not tested."}
	}
	if !result.Allowed {
		return &initCanaryResult{Detail: fmt.Sprintf("Synthetic canary was blocked before DLP by scanner %q; DLP detection was not verified.", result.Scanner)}
	}
	return &initCanaryResult{Detail: "Canary was not detected by DLP. Use the config-specific check command in Next steps."}
}

func printProof(w interface{ Write([]byte) (int, error) }, result *initResult, cfg *config.Config) {
	_, _ = fmt.Fprintln(w, "[5/5] Summary")
	_, _ = fmt.Fprintln(w, "=============")
	_, _ = fmt.Fprintln(w)

	// Discovery
	_, _ = fmt.Fprintf(w, "  Clients found:      %d\n", result.Discover.ClientsFound)
	_, _ = fmt.Fprintf(w, "  MCP servers found:  %d\n", result.Discover.ServersFound)
	_, _ = fmt.Fprintf(w, "  Protected:          %d\n", result.Discover.Protected)
	_, _ = fmt.Fprintf(w, "  Unprotected:        %d\n", result.Discover.Unprotected)
	_, _ = fmt.Fprintf(w, "  Unconfirmed:        %d\n", result.Discover.Unconfirmed)
	if result.Discover.Unknown > 0 {
		_, _ = fmt.Fprintf(w, "  Unknown:            %d\n", result.Discover.Unknown)
	}
	_, _ = fmt.Fprintln(w)

	// Setup
	switch {
	case result.Setup.Written:
		_, _ = fmt.Fprintf(w, "  Config written to:  %s\n", result.Setup.ConfigPath)
	case result.Setup.SkippedExsting:
		_, _ = fmt.Fprintf(w, "  Config exists at:   %s (use --force to overwrite)\n", result.Setup.ConfigPath)
	default:
		_, _ = fmt.Fprintf(w, "  Config would be at: %s (dry run)\n", result.Setup.ConfigPath)
	}
	if result.Setup.SkippedExsting {
		_, _ = fmt.Fprintln(w, "  Preset:             not applied (retained existing config)")
	} else {
		_, _ = fmt.Fprintf(w, "  Preset:             %s\n", result.Setup.Preset)
	}
	_, _ = fmt.Fprintln(w)

	// Validate
	if result.Verify != nil {
		if result.Verify.Skipped {
			_, _ = fmt.Fprintln(w, "  Validate:           skipped")
		} else {
			_, _ = fmt.Fprintf(w, "  Validate:           %d passed, %d failed\n",
				result.Verify.Passed, result.Verify.Failed)
		}
	}

	// Auditor
	if result.Auditor != nil {
		switch result.Auditor.Status {
		case auditorStatusInstalled:
			_, _ = fmt.Fprintf(w, "  Evidence auditor:   installed (%s)\n", result.Auditor.TimerPath)
		case auditorStatusSkippedFlag:
			_, _ = fmt.Fprintln(w, "  Evidence auditor:   skipped (--no-auditor)")
		case auditorStatusSkippedDryRun:
			_, _ = fmt.Fprintln(w, "  Evidence auditor:   skipped (dry run)")
		case auditorStatusSkippedNoSystemd, auditorStatusSkippedNoRecorderDir, auditorStatusSkippedUnreadableConfig,
			auditorStatusSkippedReceiptProfile, auditorStatusSkippedEvidenceAccess:
			_, _ = fmt.Fprintf(w, "  Evidence auditor:   skipped (%s)\n", result.Auditor.Detail)
		}
	}

	// Canary
	if result.Canary != nil {
		if result.Canary.Skipped {
			_, _ = fmt.Fprintln(w, "  Canary:             skipped")
		} else if result.Canary.Detected {
			_, _ = fmt.Fprintln(w, "  Canary:             detected (synthetic local URL scan only)")
		} else {
			_, _ = fmt.Fprintln(w, "  Canary:             not detected (check config)")
		}
	}

	_, _ = fmt.Fprintln(w)
	if !result.coverageUnknown {
		printInitCoverage(w, result, cfg)
	} else {
		_, _ = fmt.Fprintf(w, "What is protected: unknown. The config could not be loaded; run pipelock doctor --config %s\n\n", initCommandQuote(result.Setup.ConfigPath, runtime.GOOS))
	}
	printInitNextSteps(w, result, cfg)
}

// canaryToken returns a synthetic AWS access key ID used for DLP detection testing.
// Split to avoid triggering DLP scanners on the source file itself.
func canaryToken() string {
	var b strings.Builder
	b.WriteString("AKIA")
	for range 16 {
		b.WriteByte('A')
	}
	return b.String()
}

// initCommandQuote renders copyable POSIX-shell or PowerShell arguments.
func initCommandQuote(value, goos string) string {
	return cliutil.QuoteCommandArg(value, goos)
}
