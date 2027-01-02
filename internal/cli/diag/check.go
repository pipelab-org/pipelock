// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package diag

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/spf13/cobra"

	"github.com/luckyPipewrench/pipelock/internal/cliutil"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/license"
	"github.com/luckyPipewrench/pipelock/internal/loginjwt"
	"github.com/luckyPipewrench/pipelock/internal/mcp/door"
	"github.com/luckyPipewrench/pipelock/internal/receipt/v3"
	"github.com/luckyPipewrench/pipelock/internal/recorder"
	"github.com/luckyPipewrench/pipelock/internal/rules"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
	"github.com/luckyPipewrench/pipelock/internal/serviceenv"
	"github.com/luckyPipewrench/pipelock/internal/signing"
)

// ErrURLBlocked is returned when pipelock check --url detects a blocked URL.
var ErrURLBlocked = errors.New("url blocked")

// requiredStorageSupport is a variable so tests can reach the refusal on Linux.
var requiredStorageSupport = recorder.RequiredStorageSupport

func CheckCmd() *cobra.Command {
	return checkCmdWithServiceValidator(serviceenv.Check, os.Executable)
}

func checkCmdWithServiceValidator(validate func(context.Context, serviceenv.CheckOptions) error, executable func() (string, error)) *cobra.Command {
	var configFile string
	var scanURL string
	var service string
	var requireBuildCompatibility bool
	var resolveRuntimeCredentials bool

	cmd := &cobra.Command{
		Use:   "check",
		Short: "Validate config or scan a URL",
		Long: `Validate a Pipelock config file and optionally scan a URL to test scanner behavior.

Examples:
  pipelock check --config pipelock.yaml
  pipelock check --config /etc/pipelock/pipelock.yaml --service pipelock
  pipelock check --config pipelock.yaml --url https://example.com
  pipelock check --url https://pastebin.com/raw/abc123`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) (retErr error) {
			// A warning is advisory. Losing the report is an error, but
			// preserve an existing validation failure or blocked verdict.
			out := bufio.NewWriter(cmd.OutOrStdout())
			defer func() {
				if err := out.Flush(); err != nil && retErr == nil {
					retErr = fmt.Errorf("write check report: %w", err)
				}
			}()

			if cmd.Flags().Changed("service") {
				if configFile == "" || configFile == "-" || scanURL != "" {
					return errors.New("--service requires a config file and cannot be combined with --url")
				}
				path, err := filepath.Abs(configFile)
				if err != nil {
					return errors.New("cannot resolve candidate config path")
				}
				binary, err := executable()
				if err != nil {
					return errors.New("cannot locate config validator")
				}
				if err := validate(cmd.Context(), serviceenv.CheckOptions{Binary: binary, ConfigFile: path, Service: service, RequireBuildCompatibility: requireBuildCompatibility}); err != nil {
					return cliutil.ExitCodeError(cliutil.ExitConfig, err)
				}
				_, _ = fmt.Fprintln(out, "Config validation: OK (valid for pipelock.service configuration environment)")
				return nil
			}
			// Load and validate config
			var cfg *config.Config
			if configFile != "" {
				var err error
				if resolveRuntimeCredentials {
					cfg, err = config.LoadForRuntime(configFile)
				} else {
					cfg, err = config.Load(configFile)
				}
				if err != nil {
					cmd.PrintErrf("Config validation FAILED: %v\n", err)
					return err
				}
				if requireBuildCompatibility {
					if err := checkBuildConfigCompatibility(cfg); err != nil {
						cmd.PrintErrf("Config validation FAILED: %v\n", err)
						return err
					}
				}
				_, _ = fmt.Fprintln(out, "Config validation: OK")
				if cfg.KillSwitch.APITokenFile != "" && !resolveRuntimeCredentials {
					_, _ = fmt.Fprintln(out, "  Runtime credential file not checked; use --service pipelock to validate it in the service environment")
				}
				_, _ = fmt.Fprintf(out, "  Mode:           %s\n", cfg.Mode)
				_, _ = fmt.Fprintf(out, "  Listen:         %s\n", cfg.FetchProxy.Listen)
				_, _ = fmt.Fprintf(out, "  API allowlist:  %d domains\n", len(cfg.APIAllowlist))
				_, _ = fmt.Fprintf(out, "  Blocklist:      %d patterns\n", len(cfg.FetchProxy.Monitoring.Blocklist))
				_, _ = fmt.Fprintf(out, "  DLP patterns:   %d rules\n", len(cfg.DLP.Patterns))
				_, _ = fmt.Fprintf(out, "  Entropy thresh: %.1f bits\n", cfg.FetchProxy.Monitoring.EntropyThreshold)
				_, _ = fmt.Fprintf(out, "  Max URL length: %d bytes\n", cfg.FetchProxy.Monitoring.MaxURLLength)
				if cfg.MCPDoor.Enabled {
					switch cfg.MCPDoor.Mode {
					case config.MCPDoorJWT:
						_, _ = fmt.Fprintln(out, "  MCP door: local JWT verification with operator-pinned public JWKS")
					case config.MCPDoorIntrospection:
						_, _ = fmt.Fprintln(out, "  MCP door: online introspection with a client secret")
					}
					_, _ = fmt.Fprintln(out, "  Verifier material: checked locally with the listener's own startup check")
					_, _ = fmt.Fprintln(out, "  Issuer acceptance of that material, OAuth discovery, issuer reachability and end-to-end calls: not tested")
				}
			} else {
				cfg = config.Defaults()
				_, _ = fmt.Fprintln(out, "Using default config (no --config specified)")
			}

			// Surface the validator's own advisory warnings. Load()
			// discards them, and this command is the one an operator runs to
			// find out whether a config is sound, so hiding them here means a
			// config-checking command reporting OK on a config that startup
			// and reload both warn about. Reproduced before this: an
			// api_allowlist naming a messaging domain emitted one warning from
			// validation and appeared nowhere in this output.
			//
			// These do NOT change the exit code. This command is usable in CI,
			// and the existing warnings fire on legitimate configurations, so
			// failing on one would get the command taken back out of the
			// pipeline - which costs more than the warning buys.
			if cfg != nil {
				if validationWarnings, _ := cfg.ValidateWithWarnings(); len(validationWarnings) > 0 {
					for _, w := range validationWarnings {
						_, _ = fmt.Fprintf(out, "\n  [WARNING] %s: %s\n", w.Field, w.Message)
					}
				}
			}

			if cfg.FlightRecorder.RequireReceipts && cfg.FlightRecorder.EffectiveReceiptFormat() != config.ReceiptFormatV3 {
				if platformErr := requiredStorageSupport(); platformErr != nil {
					if selected, selectErr := v3.DirectoryHasV3(cfg.FlightRecorder.Dir); selectErr != nil || !selected {
						_, _ = fmt.Fprintf(out, "\n  [WARNING] %s\n", platformErr)
					}
				}
			}

			// Surface semantic advisories (same checks as doctor,
			// non-fatal so exit 0 is preserved unless already failing).
			for _, advisory := range checkConfigAdvisories(cfg) {
				_, _ = fmt.Fprintf(out, "\n  [ADVISORY] %s\n", advisory)
			}
			if advisory := availableUnconfiguredAdvisory(cfg); advisory != "" {
				_, _ = fmt.Fprintf(out, "\n  [INFO] %s\n", advisory)
			}

			// Optionally scan a URL
			if scanURL != "" {
				_, _ = fmt.Fprintf(out, "\nScanning URL: %s\n", scanURL)
				// Show progress before the scan. The writer retains any
				// error for the final flush even if this one fails.
				_ = out.Flush()
				bundleResult := rules.MergeIntoConfig(cfg, cliutil.Version)
				for _, e := range bundleResult.Errors {
					cmd.PrintErrf("pipelock: warning: bundle %s: %s\n", e.Name, e.Reason)
				}
				for _, w := range bundleResult.Warnings {
					cmd.PrintErrf("pipelock: %s\n", w)
				}
				sc, err := scanner.New(cfg)
				if err != nil {
					return cliutil.ExitCodeError(2, fmt.Errorf("create scanner: %w", err))
				}
				defer sc.Close()
				result := sc.Scan(cmd.Context(), scanURL)
				if result.Allowed {
					_, _ = fmt.Fprintln(out, "  Result:  ALLOWED")
				} else {
					_, _ = fmt.Fprintln(out, "  Result:  BLOCKED")
					_, _ = fmt.Fprintf(out, "  Scanner: %s\n", result.Scanner)
					_, _ = fmt.Fprintf(out, "  Reason:  %s\n", result.Reason)
				}
				_, _ = fmt.Fprintf(out, "  Score:   %.2f\n", result.Score)

				if !result.Allowed {
					return ErrURLBlocked
				}
			}

			return nil
		},
	}

	cmd.Flags().StringVarP(&configFile, "config", "c", "", "config file path to validate")
	cmd.Flags().StringVar(&scanURL, "url", "", "URL to scan through the configured scanners")
	cmd.Flags().StringVar(&service, "service", "", "validate with the local system pipelock.service configuration environment and static identity (Linux)")
	cmd.Flags().BoolVar(&resolveRuntimeCredentials, "resolve-runtime-credentials", false, "read runtime credential files in the validator environment")
	_ = cmd.Flags().MarkHidden("resolve-runtime-credentials")
	cmd.Flags().BoolVar(&requireBuildCompatibility, "require-build-compatibility", false, "require this build to enforce every configured capability")
	_ = cmd.Flags().MarkHidden("require-build-compatibility")

	return cmd
}

// checkBuildConfigCompatibility rejects configuration that this build can
// parse but cannot enforce. contain install executes the candidate binary's
// check command before replacing the installed binary, so this guard prevents
// a core/dev build from silently removing named-profile listeners.
func checkBuildConfigCompatibility(cfg *config.Config) error {
	if config.ValidateAgentsFunc != nil {
		return nil
	}
	for name := range cfg.Agents {
		if name != "_default" {
			return errors.New("named agent profiles require an enterprise build")
		}
	}
	return nil
}

// checkConfigAdvisories returns non-fatal advisory messages for the loaded
// config. These mirror doctor checks but are surfaced in check so that CI
// running only "pipelock check" still sees semantic inertness warnings.
func checkConfigAdvisories(cfg *config.Config) []string {
	var advisories []string

	// Ordinary check validates the file. Only the installer requires a
	// compatible build, but both should explain an unavailable route.
	if config.ValidateAgentsFunc == nil && cfg.Containment.AgentListener != "" {
		advisories = append(advisories, "this build cannot open containment.agent_listener. Use a build with profile support and check the service account's license.")
	} else if checkBuildConfigCompatibility(cfg) != nil {
		advisories = append(advisories, "this build cannot apply named agent profiles or open their listeners. Use a build with profile support and check the service account's license.")
	} else if config.ValidateAgentsFunc == nil && len(cfg.Agents["_default"].Listeners) != 0 {
		advisories = append(advisories, "this build cannot open listeners declared by agent profiles, including _default. Use a build with profile support.")
	}

	for _, other := range cliutil.ProfileConflictSummary(cfg) {
		advisories = append(advisories, "a declared profile listener conflicts with "+other+". Choose distinct addresses in the configuration.")
	}

	// Inert suppress entries (mirrors checkDoctorSuppressEntries).
	for _, check := range checkDoctorConfigSemantics(cfg) {
		if check.Status == doctorStatusWarn && check.Detail != "" {
			advisories = append(advisories, check.Detail)
		}
	}

	if cfg.MCPDoor.Enabled {
		advisories = append(advisories, mcpDoorFileAdvisories(cfg.MCPDoor)...)
	}

	// Flight recorder enabled but inert (no dir configured).
	if cfg.FlightRecorder.Enabled && cfg.FlightRecorder.Dir == "" {
		advisories = append(advisories, "flight_recorder is enabled but dir is unset; no receipts will be written")
	}

	// Content scanners don't cover HTTPS when the forward proxy accepts CONNECT
	// tunnels but TLS interception is off (opaque tunnel, host-level only).
	if msg, ok := cfg.TLSInterceptionCoverageAdvisory(); ok {
		advisories = append(advisories, msg)
	}

	// A budget pinned to principal-grade subject identification refuses every
	// tool call in this build, because no shipped path resolves an
	// authenticated MCP principal. Operators must see that here, not one
	// refusal at a time in production.
	if msg, ok := cfg.DoWPrincipalTrustAdvisory(); ok {
		advisories = append(advisories, msg)
	}

	if cfg.Conductor.Enabled {
		_, err := license.VerifyFleetWithOptions(fleetVerifyInputsFromConfig(cfg))
		if err != nil {
			advisories = append(advisories,
				"conductor.enabled is true but no license granting the \"fleet\" feature was found; "+
					"the proxy will refuse to start (install an Enterprise license with fleet or set PIPELOCK_LICENSE_KEY)")
		}
	}

	// A conductor follower with no keyring configured runs its durable audit
	// queue UNENCRYPTED at rest. That is a supported compatibility posture, but
	// the operator must see it here before deploy, not infer it from the runtime
	// startup log.
	if cfg.Conductor.Enabled && strings.TrimSpace(cfg.Conductor.DurableAuditQueueKeyring) == "" {
		advisories = append(advisories,
			"conductor.durable_audit_queue_keyring is unset; the durable audit queue runs UNENCRYPTED at rest "+
				"(set it to enable AES-GCM encryption of queued audit records)")
	}

	if cfg.Conductor.Enabled && cfg.FlightRecorder.SigningKeyPath != "" {
		advisories = append(advisories, conductorSigningKeyAdvisories(cfg)...)
	}

	return advisories
}

func fleetVerifyInputsFromConfig(cfg *config.Config) license.FleetVerifyInputs {
	return license.FleetVerifyInputs{
		LicenseKey:       cfg.LicenseKey,
		PublicKeyHex:     cfg.LicensePublicKey,
		CRLFile:          cfg.LicenseCRLFile,
		RootMLDSA:        cfg.LicenseMLDSARoots,
		IntermediateFile: cfg.LicenseIntermediateFile,
		IntermediateCert: cfg.LicenseIntermediateCert,
		RequireSet:       true,
		Require:          cfg.LicenseRequireIntermediateResolved,
		MaxAge:           cfg.LicenseCRLMaxAgeResolved,
	}
}

// conductorSigningKeyAdvisories checks for mismatched key IDs and missing key
// files when conductor.enabled is true and flight_recorder.signing_key_path is
// set. Returns zero or more advisory strings.
func conductorSigningKeyAdvisories(cfg *config.Config) []string {
	var out []string
	keyPath := filepath.Clean(cfg.FlightRecorder.SigningKeyPath)
	// Read once: this read's failure is the missing/unreadable-file case, and the
	// same bytes feed the key_id advisory below (no untestable second read).
	data, err := os.ReadFile(keyPath) // #nosec G304 -- path comes from validated config
	if err != nil {
		out = append(out, fmt.Sprintf(
			"flight_recorder.signing_key_path %q cannot be loaded; the proxy will fail to start (required when conductor.enabled): %v",
			cfg.FlightRecorder.SigningKeyPath, err))
		return out
	}
	// Validate the file loads the way the runtime loads it (catches malformed or
	// too-permissive keys that would pass a shape check but fail at startup).
	priv, err := signing.LoadPrivateKeyFile(keyPath)
	if err != nil {
		out = append(out, fmt.Sprintf(
			"flight_recorder.signing_key_path %q is not a usable signing key; the proxy will fail to start (required when conductor.enabled): %v",
			cfg.FlightRecorder.SigningKeyPath, err))
		return out
	}
	for i := range priv {
		priv[i] = 0
	}

	// If the key file is a JSON keypair with a key_id field, check whether
	// conductor.recorder_key_id matches.
	var kf struct {
		KeyID string `json:"key_id"`
	}
	if json.Unmarshal(data, &kf) != nil || kf.KeyID == "" {
		// Raw (non-JSON) key or JSON without key_id — skip silently.
		return out
	}
	if cfg.Conductor.RecorderKeyID != "" && cfg.Conductor.RecorderKeyID != kf.KeyID {
		out = append(out, fmt.Sprintf(
			"conductor.recorder_key_id %q does not match the key_id %q in flight_recorder.signing_key_path; "+
				"omit recorder_key_id to auto-derive from instance_id, or set it to match",
			cfg.Conductor.RecorderKeyID, kf.KeyID))
	}
	return out
}

// mcpDoorJWKSNeeds describes a key set the configured algorithms can use.
func mcpDoorJWKSNeeds(configured []string) string {
	algorithms, err := loginjwt.Algorithms(configured)
	if err != nil {
		return fmt.Sprintf("Fix mcp_door.signing_algorithms first: %v.", err)
	}
	var names, kinds []string
	for _, algorithm := range algorithms {
		names = append(names, string(algorithm))
		if algorithm == jose.RS256 {
			kinds = append(kinds, "An RSA key needs at least 2048 bits, and alg must be RS256 if it is set.")
		} else {
			kinds = append(kinds, fmt.Sprintf("An %s key needs kty AKP, alg %s and its public key in pub.", algorithm, algorithm))
		}
	}
	return "Use a JWKS with at least one public key for " + strings.Join(names, ", ") + ", with distinct key IDs. " + strings.Join(kinds, " ") +
		" If they are set, use must be sig and key_ops must include verify. Remove every private key field. Group and other users must not have write access."
}

// mcpDoorFileAdvisories reports verifier material that would stop the MCP
// listener from starting. It never contacts the issuer.
func mcpDoorFileAdvisories(cfg config.MCPDoor) []string {
	field, path := "jwks_file", cfg.JWKSFile
	needs := mcpDoorJWKSNeeds(cfg.SigningAlgorithms)
	if cfg.Mode == config.MCPDoorIntrospection {
		field, path = "client_secret_file", cfg.ClientSecretFile
		needs = "Use a non-empty one-line secret of at most 8192 bytes with owner-only permissions."
	}
	// Use the listener's constructor so check and startup can't disagree about
	// permissions or contents. It reads the file and makes no connection; the
	// dialer refuses in case that ever changes.
	verifier, err := door.New(door.Options{
		Config: cfg,
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			return nil, errors.New("pipelock check does not contact the issuer")
		},
	})
	if err == nil {
		verifier.Close()
		return nil
	}
	// The listener cleans the path before reading it. Classify its refusal
	// using that same path.
	if !pathReadableFile(filepath.Clean(path)) {
		return []string{fmt.Sprintf(
			"mcp_door.%s %q is not a readable regular file; pipelock mcp proxy --listen will fail to start",
			field, path,
		)}
	}
	return []string{fmt.Sprintf(
		"mcp_door.%s %q is readable but unusable; pipelock mcp proxy --listen will fail to start. %s A symlink must resolve within its directory.",
		field, path, needs,
	)}
}
