//go:build enterprise

// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Elastic-2.0
// Licensed under the Elastic License 2.0. See enterprise/LICENSE.

package entcli

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/atomicfile"
	"github.com/luckyPipewrench/pipelock/internal/cliutil"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/license"
	"github.com/luckyPipewrench/pipelock/internal/pqsig"
	"github.com/luckyPipewrench/pipelock/internal/signing"
	"github.com/spf13/cobra"
)

const (
	licenseDefaultDir    = ".config/pipelock"
	licensePrivKeyFile   = "license.key"
	licensePubKeyFile    = "license.pub"
	licenseLedgerFile    = "licenses.jsonl"
	licenseStatusInvalid = "invalid"
	licenseStatusMissing = "missing"
	licenseStatusValid   = "valid"
)

// LicenseCmd returns the license command tree: keygen, issue, inspect, install.
func LicenseCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "license",
		Short: "Manage license keys for premium features",
	}
	cmd.AddCommand(
		licenseKeygenCmd(),
		licenseIssueCmd(),
		licenseInspectCmd(),
		licenseInstallCmd(),
		licenseStatusCmd(),
		licenseCRLCmd(),
		licenseIntermediateCmd(),
	)
	return cmd
}

func licenseKeygenCmd() *cobra.Command {
	var outDir string

	cmd := &cobra.Command{
		Use:   "keygen",
		Short: "Generate Ed25519 keypair for signing license tokens",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if outDir == "" {
				home, err := os.UserHomeDir()
				if err != nil {
					return fmt.Errorf("find home dir: %w", err)
				}
				outDir = filepath.Join(home, licenseDefaultDir)
			}
			if err := os.MkdirAll(outDir, 0o750); err != nil {
				return fmt.Errorf("create output dir: %w", err)
			}

			privPath := filepath.Join(outDir, licensePrivKeyFile)
			pubPath := filepath.Join(outDir, licensePubKeyFile)

			// Refuse to overwrite existing keys.
			if _, err := os.Stat(privPath); err == nil {
				return fmt.Errorf("private key already exists at %s (delete it first to regenerate)", privPath)
			}

			pub, priv, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				return fmt.Errorf("generate keypair: %w", err)
			}

			if err := signing.SavePrivateKey(priv, privPath); err != nil {
				return fmt.Errorf("save private key: %w", err)
			}
			if err := signing.SavePublicKey(pub, pubPath); err != nil {
				return fmt.Errorf("save public key: %w", err)
			}

			pubHex := hex.EncodeToString(pub)

			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Keypair generated:\n")
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  Private key: %s (KEEP SECRET, back up securely)\n", privPath)
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  Public key:  %s\n", pubPath)
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "\nPublic key (hex, for ldflags or config):\n  %s\n", pubHex)
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "\nBuild with embedded key:\n")
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  go build -ldflags \"-X github.com/luckyPipewrench/pipelock/internal/license.PublicKeyHex=%s\" ./cmd/pipelock\n", pubHex)
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "\nFor dev builds, set license_public_key in your config YAML.\n")
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Official releases use the embedded key (ldflags) and ignore the config field.\n")

			return nil
		},
	}

	cmd.Flags().StringVar(&outDir, "out", "", "output directory (default: ~/.config/pipelock)")
	return cmd
}

func licenseIssueCmd() *cobra.Command {
	var (
		keyPath        string
		email          string
		org            string
		expiresStr     string
		features       []string
		ledgerPath     string
		tier           string
		subscriptionID string
		breakGlass     bool
		exportPath     string
		mldsaPath      string
		mldsaRoot      bool
	)

	cmd := &cobra.Command{
		Use:   "issue",
		Short: "Issue a signed license token",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if keyPath == "" {
				home, err := os.UserHomeDir()
				if err != nil {
					return fmt.Errorf("find home dir: %w", err)
				}
				keyPath = filepath.Join(home, licenseDefaultDir, licensePrivKeyFile)
			}
			if email == "" {
				return fmt.Errorf("--email is required")
			}
			if mldsaRoot && mldsaPath == "" {
				return fmt.Errorf("--mldsa-root requires --mldsa-key")
			}
			// Resolve the ledger default before validating it. Checking the flag
			// value alone would skip the effective path whenever --ledger is
			// omitted, which is the common case.
			if ledgerPath == "" {
				ledgerPath = filepath.Join(filepath.Dir(keyPath), licenseLedgerFile)
			}
			// An output path that resolves to the signing key destroys it. The
			// export writer renames over its target and the ledger writer appends
			// to it, so both would replace the key with issuance output and report
			// success. Refuse before anything is signed or written.
			protected := map[string]string{"the signing key": keyPath}
			if mldsaPath != "" {
				protected["the ML-DSA signing key"] = mldsaPath
			}
			if err := cliutil.RefuseOutputAliases(
				protected,
				map[string]string{"--export": exportPath, "--ledger": ledgerPath},
			); err != nil {
				return err
			}
			// Drop empty feature entries (e.g. from `--features ""`) so a blank
			// flag yields a genuinely featureless free token rather than a token
			// carrying an empty-string "feature".
			features = nonEmptyStrings(features)
			if !cmd.Flags().Changed("features") {
				features = []string{license.FeatureAgents}
			}

			var expiresAt int64
			if expiresStr != "" {
				t, err := time.Parse(time.DateOnly, expiresStr)
				if err != nil {
					return fmt.Errorf("parse --expires (use YYYY-MM-DD): %w", err)
				}
				expiresAt = t.Unix()
			}

			// Generate a short unique ID from random bytes.
			idBytes := make([]byte, 6) // 12 hex chars
			if _, err := rand.Read(idBytes); err != nil {
				return fmt.Errorf("generate license ID: %w", err)
			}

			lic := license.License{
				ID:             "lic_" + hex.EncodeToString(idBytes),
				Email:          email,
				Org:            org,
				IssuedAt:       time.Now().Unix(),
				ExpiresAt:      expiresAt,
				Features:       features,
				Tier:           tier,
				SubscriptionID: subscriptionID,
			}

			// ISSUANCE GATE. The standalone CLI must not mint a paid/revocable
			// token the service cannot revoke. Gate on the CAPABILITY itself (any
			// non-free feature, paid tier, subscription, or a no-expiry paid
			// token), NOT on --tier/--subscription-id, which an issuer can omit.
			// --break-glass is the audited offline emergency-signing escape the
			// key-custody runbook depends on.
			if reason, gated := paidIssuanceReason(lic); gated && !breakGlass {
				return fmt.Errorf("refusing to issue a paid/revocable license from the standalone CLI: %s.\n"+
					"Paid tokens must be minted by the license service so they land in the signed "+
					"import table and can be revoked. For an offline emergency signing, re-run with "+
					"--break-glass (audited) and import the emitted --export into the service",
					reason)
			}

			priv, err := signing.LoadPrivateKeyFile(keyPath)
			if err != nil {
				return fmt.Errorf("load private key: %w", err)
			}

			var pq *pqsig.PrivateKey
			if mldsaPath != "" {
				purpose := license.PurposeIssuerMLDSA
				if mldsaRoot {
					purpose = license.PurposeRootMLDSA
				}
				pq, err = pqsig.LoadKeyFile(mldsaPath, purpose)
				if err != nil {
					return fmt.Errorf("load ML-DSA private key: %w", err)
				}
			}
			var token string
			if pq == nil {
				token, err = license.Issue(lic, priv)
			} else {
				token, err = license.IssueDual(lic, priv, pq)
			}
			if err != nil {
				return fmt.Errorf("issue license: %w", err)
			}

			// Break-glass paid issuance emits a SIGNED export so the service can
			// import the token into its revocation surface. Refuse silent
			// break-glass: an emergency paid mint that cannot be imported is a
			// blind spot.
			if breakGlass {
				if reason, gated := paidIssuanceReason(lic); gated {
					if exportPath == "" {
						return fmt.Errorf("--break-glass minting a paid token (%s) requires --export "+
							"<path> so the service can import it into the signed revocation table", reason)
					}
					if err := writeIssuanceExport(exportPath, token, lic, priv, pq); err != nil {
						return fmt.Errorf("write signed issuance export: %w", err)
					}
				}
			}

			// Append to ledger for tracking.
			if err := appendLedger(ledgerPath, lic, token,
				protected); err != nil {
				_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "WARNING: failed to write ledger: %v\n", err)
			}

			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "License issued:\n")
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  ID:       %s\n", lic.ID)
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  Email:    %s\n", lic.Email)
			if lic.Org != "" {
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  Org:      %s\n", lic.Org)
			}
			if lic.Tier != "" {
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  Tier:     %s\n", lic.Tier)
			}
			if lic.SubscriptionID != "" {
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  Sub ID:   %s\n", lic.SubscriptionID)
			}
			if lic.ExpiresAt > 0 {
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  Expires:  %s\n", time.Unix(lic.ExpiresAt, 0).UTC().Format(time.DateOnly))
			} else {
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  Expires:  never\n")
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  Features: %v\n", lic.Features)
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  Ledger:   %s\n", ledgerPath)
			if breakGlass && exportPath != "" {
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  Export:   %s (break-glass; import into the license service)\n", exportPath)
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "\nToken (put this in license_key config field):\n%s\n", token)

			return nil
		},
	}

	cmd.Flags().StringVar(&keyPath, "key", "", "path to private key (default: ~/.config/pipelock/license.key)")
	cmd.Flags().StringVar(&mldsaPath, "mldsa-key", "", "ML-DSA issuer seed file to issue a v2 token")
	cmd.Flags().BoolVar(&mldsaRoot, "mldsa-root", false, "use a license-root ML-DSA seed for direct root issuance")
	cmd.Flags().StringVar(&email, "email", "", "customer email (required)")
	cmd.Flags().StringVar(&org, "org", "", "organization name")
	cmd.Flags().StringVar(&expiresStr, "expires", "", "expiration date YYYY-MM-DD (omit for no expiration)")
	cmd.Flags().StringSliceVar(&features, "features", nil, "feature list (default: [agents])")
	cmd.Flags().StringVar(&ledgerPath, "ledger", "", "ledger file path (default: alongside private key)")
	cmd.Flags().StringVar(&tier, "tier", "", "license tier (e.g. pro, founding_pro)")
	cmd.Flags().StringVar(&subscriptionID, "subscription-id", "", "external billing subscription ID")
	cmd.Flags().BoolVar(&breakGlass, "break-glass", false,
		"override the issuance gate to mint a paid/revocable token offline (emergency only; requires --export)")
	cmd.Flags().StringVar(&exportPath, "export", "",
		"write a signed issuance export to this path (for importing a break-glass paid token into the license service)")
	return cmd
}

// freeFeatures lists license features that do NOT require a paid subscription.
// The Free tier needs no license at all, so this set is currently EMPTY: every
// shipped feature (agents, assess, fleet) is a paid capability. The set exists
// so a genuinely free feature, if one is ever introduced, can be issued by the
// standalone CLI without break-glass.
var freeFeatures = map[string]struct{}{}

// paidIssuanceReason reports whether a license carries a paid/revocable
// capability and, if so, a human-readable reason. It gates on the CAPABILITY
// itself — never on the --tier/--subscription-id flags, which an issuer can omit
// to slip a paid token past a label-based gate (the exact bypass class to
// avoid). The checks, in order:
//
//   - any feature not in freeFeatures (all current features are paid);
//   - a non-empty tier string;
//   - a non-empty subscription id;
//   - a token with NO expiry that still carries any paid marker (a perpetual
//     paid token is the most dangerous to mint outside the revocation surface).
func paidIssuanceReason(lic license.License) (string, bool) {
	for _, f := range lic.Features {
		if strings.TrimSpace(f) == "" {
			continue // empty entry is not a capability
		}
		if _, free := freeFeatures[f]; !free {
			return fmt.Sprintf("paid feature %q", f), true
		}
	}
	if strings.TrimSpace(lic.Tier) != "" {
		return fmt.Sprintf("paid tier %q", lic.Tier), true
	}
	if strings.TrimSpace(lic.SubscriptionID) != "" {
		return fmt.Sprintf("subscription id %q", lic.SubscriptionID), true
	}
	// A no-expiry token with any feature at all is a perpetual paid grant.
	if lic.ExpiresAt <= 0 && len(lic.Features) > 0 {
		return "perpetual (no-expiry) token with features", true
	}
	return "", false
}

// nonEmptyStrings returns s with empty / whitespace-only entries removed.
func nonEmptyStrings(s []string) []string {
	out := s[:0:0]
	for _, v := range s {
		if strings.TrimSpace(v) != "" {
			out = append(out, v)
		}
	}
	return out
}

// writeIssuanceExport signs an issuance export for a break-glass paid token and
// atomically writes it to path (0600). The export lets the license service
// import the token into its signed revocation table.
func writeIssuanceExport(path, token string, lic license.License, priv ed25519.PrivateKey, pq *pqsig.PrivateKey) error {
	featuresJSON, err := json.Marshal(lic.Features)
	if err != nil {
		return fmt.Errorf("marshal features: %w", err)
	}
	payload := license.BuildIssuanceExportFromToken(token, lic, string(featuresJSON), time.Now())
	var export license.IssuanceExport
	if pq == nil {
		export, err = license.SignIssuanceExport(payload, priv)
	} else {
		export, err = license.SignIssuanceExportDual(payload, priv, pq)
	}
	if err != nil {
		return fmt.Errorf("sign export: %w", err)
	}
	data, err := json.MarshalIndent(export, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal export: %w", err)
	}
	if err := atomicfile.Write(path, append(data, '\n'), 0o600); err != nil {
		return fmt.Errorf("write export file: %w", err)
	}
	return nil
}

func licenseInspectCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "inspect TOKEN",
		Short: "Decode and display a license token (does not verify signature)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			lic, err := license.DecodeUnverified(args[0])
			if err != nil {
				return fmt.Errorf("decode token: %w", err)
			}

			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "License contents (signature NOT verified):\n")
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  ID:       %s\n", lic.ID)
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  Email:    %s\n", lic.Email)
			if lic.Org != "" {
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  Org:      %s\n", lic.Org)
			}
			if lic.Tier != "" {
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  Tier:     %s\n", lic.Tier)
			}
			if lic.SubscriptionID != "" {
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  Sub ID:   %s\n", lic.SubscriptionID)
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  Issued:   %s\n", time.Unix(lic.IssuedAt, 0).UTC().Format(time.RFC3339))
			if lic.ExpiresAt > 0 {
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  Expires:  %s\n", time.Unix(lic.ExpiresAt, 0).UTC().Format(time.DateOnly))
				if time.Now().Unix() > lic.ExpiresAt {
					_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  Status:   EXPIRED (signature not checked)\n")
				} else {
					_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  Status:   not expired (signature not checked)\n")
				}
			} else {
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  Expires:  never\n")
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "\n  WARNING: inspect does not verify the signature.\n"+
				"  This token may be forged or tampered. Run pipelock with this token to verify at startup.\n")
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  Features: %v\n", lic.Features)

			return nil
		},
	}
	return cmd
}

type licenseStatusReport struct {
	Status              string   `json:"status"`
	LicenseID           string   `json:"license_id,omitempty"`
	Org                 string   `json:"org,omitempty"`
	Features            []string `json:"features,omitempty"`
	Tier                string   `json:"tier,omitempty"`
	SubscriptionID      string   `json:"subscription_id,omitempty"`
	ExpiresAt           string   `json:"expires_at,omitempty"`
	DaysRemaining       int      `json:"days_remaining,omitempty"`
	WarningBand         int      `json:"warning_band,omitempty"`
	Severity            string   `json:"severity,omitempty"`
	Warning             string   `json:"warning,omitempty"`
	CRLConfigured       bool     `json:"crl_configured"`
	CRLExpiresAt        string   `json:"crl_expires_at,omitempty"`
	CRLSHA256           string   `json:"crl_sha256,omitempty"`
	Intermediate        bool     `json:"intermediate_configured"`
	RequireIntermediate bool     `json:"require_intermediate"`
	Reason              string   `json:"reason,omitempty"`
}

func licenseStatusCmd() *cobra.Command {
	var (
		configFile string
		crlFile    string
		jsonOutput bool
	)
	cmd := &cobra.Command{
		Use:   "status",
		Short: "Verify the configured license and show renewal status",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			report, err := buildLicenseStatusReport(configFile, crlFile)
			if jsonOutput {
				enc := json.NewEncoder(cmd.OutOrStdout())
				enc.SetIndent("", "  ")
				if encErr := enc.Encode(report); encErr != nil {
					return fmt.Errorf("encode license status JSON: %w", encErr)
				}
			} else {
				printLicenseStatus(cmd, report)
			}
			if err != nil {
				return cliutil.ExitCodeError(1, err)
			}
			return nil
		},
	}
	cmd.Flags().StringVarP(&configFile, "config", "c", "", "config file (default: discovered config or built-in defaults)")
	cmd.Flags().StringVar(&crlFile, "crl", "", "signed CRL file override")
	cmd.Flags().BoolVar(&jsonOutput, "json", false, "output status as JSON")
	return cmd
}

func buildLicenseStatusReport(configFile, crlFile string) (licenseStatusReport, error) {
	cfg, err := loadLicenseStatusConfig(configFile)
	if err != nil {
		return licenseStatusReport{Status: licenseStatusInvalid, Reason: err.Error()}, err
	}
	report := licenseStatusReport{}
	if cfg.LicenseKey == "" {
		err := errors.New("no license key configured")
		report.Status = licenseStatusMissing
		report.Reason = err.Error()
		return report, err
	}
	pubKey, err := licenseStatusPublicKey(cfg)
	if err != nil {
		report.Status = licenseStatusInvalid
		report.Reason = err.Error()
		return report, err
	}
	if crlFile == "" {
		crlFile = cfg.LicenseCRLFile
	}
	keys := cfg.LicenseMLDSARoots
	if keys == nil {
		keys = license.ResolveMLDSARoots(cfg.LicenseMLDSAPublicKeyFile)
	}
	report.Intermediate = len(cfg.LicenseIntermediateCert) > 0
	report.RequireIntermediate = cfg.LicenseRequireIntermediateResolved
	require := cfg.LicenseRequireIntermediateResolved
	maxAge := cfg.LicenseCRLMaxAgeResolved
	var crl *license.CRL
	if crlFile != "" {
		report.CRLConfigured = true
		loaded, crlErr := license.LoadAndVerifyCRLForToken(crlFile, cfg.LicenseKey, license.VerifyOptions{
			RootPub: pubKey, RootMLDSA: keys, RequireIntermediate: require, MaxAge: maxAge,
		})
		if crlErr != nil {
			report.Status = licenseStatusInvalid
			report.Reason = crlErr.Error()
			return report, crlErr
		}
		crl = &loaded
		report.CRLExpiresAt = time.Unix(loaded.Payload.ExpiresAt, 0).UTC().Format(time.DateOnly)
		report.CRLSHA256 = loaded.SHA256
	} else if require {
		err := errors.New("license_require_intermediate is on but no CRL is configured (a signed CRL is required)")
		report.Status = licenseStatusInvalid
		report.Reason = err.Error()
		return report, err
	}

	lic, err := license.VerifyTokenWithOptions(cfg.LicenseKey, license.VerifyOptions{
		Intermediate:        cfg.LicenseIntermediateCert,
		RequireIntermediate: require,
		CRL:                 crl,
		RootPub:             pubKey,
		RootMLDSA:           keys,
		Now:                 time.Now(),
		MaxAge:              maxAge,
	})
	report.LicenseID = lic.ID
	report.Tier = lic.Tier
	report.SubscriptionID = lic.SubscriptionID
	// Features and org come from the token this command just VERIFIED. Without
	// them status answered "are you licensed" but not "for what", so an operator
	// asking the question that actually matters, whether fleet or agents is live,
	// had to fall back to `license inspect`, which prints features and states
	// plainly that it does not check the signature. That left no single verified
	// view of entitlements: the command that verifies would not show them and the
	// one that showed them would not verify.
	report.Org = lic.Org
	report.Features = lic.Features
	if lic.ExpiresAt > 0 {
		report.ExpiresAt = time.Unix(lic.ExpiresAt, 0).UTC().Format(time.DateOnly)
		warn := license.ExpiryStatus(lic, time.Now())
		report.DaysRemaining = warn.DaysRemaining
		report.WarningBand = warn.ThresholdDays
		report.Severity = warn.Severity
		report.Warning = warn.Message()
	}
	if err != nil {
		switch {
		case errors.Is(err, license.ErrLicenseRevoked):
			report.Status = "revoked"
		case errors.Is(err, license.ErrLicenseExpired):
			report.Status = "expired"
		default:
			report.Status = licenseStatusInvalid
		}
		report.Reason = err.Error()
		return report, err
	}
	report.Status = licenseStatusValid
	return report, nil
}

func loadLicenseStatusConfig(configFile string) (*config.Config, error) {
	if configFile == "" {
		configFile = cliutil.DiscoverConfigPath()
	}
	if configFile == "" {
		cfg := config.Defaults()
		applyLicenseStatusEnv(cfg)
		return cfg, nil
	}
	cfg, err := config.Load(configFile)
	if err != nil {
		return nil, fmt.Errorf("loading config %q: %w", configFile, err)
	}
	// Load resolves the license key, public key, and CRL path from env, but
	// not the intermediate certificate file — at runtime the fleet gate reads
	// PIPELOCK_LICENSE_INTERMEDIATE_FILE itself. Apply the same env fallback
	// here so status agrees with the runtime when the intermediate is
	// supplied only via env. The empty-field guards make this a no-op for
	// everything Load already resolved.
	applyLicenseStatusEnv(cfg)
	return cfg, nil
}

// applyLicenseStatusEnv fills unset license fields from the environment,
// mirroring the fallbacks the runtime applies at verification time. Fallback
// only: a non-empty configured value always wins here. (Load gives
// PIPELOCK_LICENSE_KEY priority over config-file values; that never conflicts
// with this helper because a field Load resolved is non-empty and the guard
// skips it.)
func applyLicenseStatusEnv(cfg *config.Config) {
	if cfg == nil {
		return
	}
	if cfg.LicenseKey == "" {
		cfg.LicenseKey = strings.TrimSpace(os.Getenv(config.EnvLicenseKey))
	}
	if cfg.LicensePublicKey == "" {
		cfg.LicensePublicKey = strings.TrimSpace(os.Getenv(config.EnvLicensePublicKey))
	}
	if cfg.LicenseCRLFile == "" {
		cfg.LicenseCRLFile = strings.TrimSpace(os.Getenv(config.EnvLicenseCRLFile))
	}
	// Materialize require-intermediate from env when the config did not set it,
	// so status agrees with the runtime resolver. A malformed env value resolves
	// to TRUE and records the error, mirroring resolveLicenseRequireIntermediate
	// in config/load.go — status must report what the runtime actually enforces
	// (fail closed), not a display-vs-reality divergence.
	if cfg.LicenseRequireIntermediate == nil {
		if raw, ok := os.LookupEnv(license.EnvLicenseRequireIntermediate); ok {
			trimmed := strings.TrimSpace(raw)
			if trimmed == "" {
				cfg.LicenseRequireIntermediateResolved = false
			} else if v, err := strconv.ParseBool(trimmed); err == nil {
				cfg.LicenseRequireIntermediateResolved = v
			} else {
				cfg.LicenseRequireIntermediateResolved = true
				cfg.LicenseRequireIntermediateEnvError = fmt.Sprintf("%q is not a boolean", trimmed)
			}
		}
	}
	// Materialize the CRL freshness window from env when the config did not set
	// it, so status reports the window the runtime actually enforces. A
	// malformed/non-positive value clamps to DefaultCRLMaxAge (never disables the
	// check), mirroring resolveLicenseCRLMaxAge in config/load.go.
	if strings.TrimSpace(cfg.LicenseCRLMaxAge) == "" {
		if raw, ok := os.LookupEnv(config.EnvLicenseCRLMaxAge); ok {
			trimmed := strings.TrimSpace(raw)
			if d, err := time.ParseDuration(trimmed); err == nil && d > 0 {
				cfg.LicenseCRLMaxAgeResolved = d
			} else if trimmed != "" {
				cfg.LicenseCRLMaxAgeResolved = license.DefaultCRLMaxAge
				cfg.LicenseCRLMaxAgeError = fmt.Sprintf("%q is not a valid positive duration", trimmed)
			}
		}
	}
	if cfg.LicenseIntermediateFile == "" {
		intermediateFile := strings.TrimSpace(os.Getenv(license.EnvLicenseIntermediateFile))
		if intermediateFile == "" {
			return
		}
		cfg.LicenseIntermediateFile = intermediateFile
		data, err := license.LoadIntermediateCertFile(intermediateFile)
		if err != nil {
			cfg.LicenseIntermediateLoadError = err.Error()
			cfg.LicenseIntermediateCert = []byte("configured intermediate certificate unavailable")
			return
		}
		cfg.LicenseIntermediateCert = data
		cfg.LicenseIntermediateLoadError = ""
	}
}

func licenseStatusPublicKey(cfg *config.Config) (ed25519.PublicKey, error) {
	if key := license.EmbeddedPublicKey(); key != nil {
		return key, nil
	}
	if cfg.LicensePublicKey == "" {
		return nil, errors.New("no license public key available")
	}
	keyBytes, err := hex.DecodeString(cfg.LicensePublicKey)
	if err != nil || len(keyBytes) != ed25519.PublicKeySize {
		return nil, errors.New("invalid license public key")
	}
	return ed25519.PublicKey(keyBytes), nil
}

func printLicenseStatus(cmd *cobra.Command, report licenseStatusReport) {
	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "License status: %s\n", report.Status)
	if report.LicenseID != "" {
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  ID:       %s\n", report.LicenseID)
	}
	if report.Org != "" {
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  Org:      %s\n", report.Org)
	}
	if report.Tier != "" {
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  Tier:     %s\n", report.Tier)
	}
	if len(report.Features) > 0 {
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  Features: %s\n", strings.Join(report.Features, ", "))
	}
	if report.SubscriptionID != "" {
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  Sub ID:   %s\n", report.SubscriptionID)
	}
	if report.ExpiresAt != "" {
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  Expires:  %s (%d day(s) remaining)\n", report.ExpiresAt, report.DaysRemaining)
		if report.Warning != "" {
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  Warning:  %s\n", report.Warning)
		}
	} else if report.Status == licenseStatusValid {
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  Expires:  never\n")
	}
	if report.CRLConfigured {
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  CRL:      configured")
		if report.CRLExpiresAt != "" {
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), " (expires %s)", report.CRLExpiresAt)
		}
		_, _ = fmt.Fprintln(cmd.OutOrStdout())
		if report.CRLSHA256 != "" {
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  CRL SHA:  %s\n", report.CRLSHA256)
		}
	}
	if report.Intermediate {
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  Chain:    intermediate certificate configured\n")
	}
	if report.Reason != "" {
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  Reason:   %s\n", report.Reason)
	}
}

// licenseDefaultTokenFile is the default filename for installed license tokens.
const licenseDefaultTokenFile = "license.token"

func licenseInstallCmd() *cobra.Command {
	var tokenPath string

	cmd := &cobra.Command{
		Use:   "install TOKEN",
		Short: "Install a license token to a file for pipelock to read at startup",
		Long: `Writes the license token to a file. Point your config at this file
with license_file, or set PIPELOCK_LICENSE_KEY to the token value.

Default path: ~/.config/pipelock/license.token`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			token := args[0]

			// Decode to validate format before writing.
			lic, err := license.DecodeUnverified(token)
			if err != nil {
				return fmt.Errorf("invalid license token: %w", err)
			}

			if tokenPath == "" {
				home, err := os.UserHomeDir()
				if err != nil {
					return fmt.Errorf("find home dir: %w", err)
				}
				tokenPath = filepath.Join(home, licenseDefaultDir, licenseDefaultTokenFile)
			}

			// Ensure parent directory exists.
			dir := filepath.Dir(tokenPath)
			if err := os.MkdirAll(dir, 0o750); err != nil {
				return fmt.Errorf("create directory %s: %w", dir, err)
			}

			// Atomic write: temp file then rename to prevent partial writes.
			cleanPath := filepath.Clean(tokenPath)
			tmpPath := cleanPath + ".tmp"
			if err := os.WriteFile(tmpPath, []byte(token+"\n"), 0o600); err != nil {
				return fmt.Errorf("write license file: %w", err)
			}
			if err := os.Rename(tmpPath, cleanPath); err != nil {
				_ = os.Remove(tmpPath)
				return fmt.Errorf("install license file: %w", err)
			}

			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "License installed:\n")
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  ID:       %s\n", lic.ID)
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  Email:    %s\n", lic.Email)
			if lic.ExpiresAt > 0 {
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  Expires:  %s\n", time.Unix(lic.ExpiresAt, 0).UTC().Format(time.DateOnly))
			} else {
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  Expires:  never\n")
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  Path:     %s\n", cleanPath)
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "\nAdd to your pipelock config:\n")
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  license_file: %s\n", cleanPath)
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "\nRestart pipelock to activate.\n")

			return nil
		},
	}

	cmd.Flags().StringVar(&tokenPath, "path", "", "file path to write the token (default: ~/.config/pipelock/license.token)")
	return cmd
}

// ledgerEntry records an issued license for tracking.
type ledgerEntry struct {
	ID             string   `json:"id"`
	Email          string   `json:"email"`
	Org            string   `json:"org,omitempty"`
	Tier           string   `json:"tier,omitempty"`
	SubscriptionID string   `json:"subscription_id,omitempty"`
	IssuedAt       string   `json:"issued_at"`
	ExpiresAt      string   `json:"expires_at,omitempty"`
	Features       []string `json:"features"`
	TokenHash      string   `json:"token_hash"`
}

func appendLedger(path string, lic license.License, token string, protected map[string]string) error {
	// Store a truncated SHA-256 hash instead of the raw token.
	// 16 bytes (32 hex chars) is enough for log correlation but
	// not enough to reconstruct the credential.
	h := sha256.Sum256([]byte(token))
	entry := ledgerEntry{
		ID:             lic.ID,
		Email:          lic.Email,
		Org:            lic.Org,
		Tier:           lic.Tier,
		SubscriptionID: lic.SubscriptionID,
		IssuedAt:       time.Unix(lic.IssuedAt, 0).UTC().Format(time.RFC3339),
		Features:       lic.Features,
		TokenHash:      hex.EncodeToString(h[:16]),
	}
	if lic.ExpiresAt > 0 {
		entry.ExpiresAt = time.Unix(lic.ExpiresAt, 0).UTC().Format(time.DateOnly)
	}
	data, err := json.Marshal(entry)
	if err != nil {
		return err
	}
	data = append(data, '\n')

	cleanPath := filepath.Clean(path)

	// Reject symlinks to prevent writing to unexpected locations.
	if info, err := os.Lstat(cleanPath); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("ledger path %s is a symlink (not allowed for security)", cleanPath)
		}
	}

	f, err := os.OpenFile(cleanPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	// The pathname checks above happen before this open, so a writable ledger
	// directory leaves a window in which the path can be swapped for a link to a
	// protected file. Re-verify what was actually opened, by descriptor, and
	// refuse before writing. A pathname check alone cannot pin a mutable
	// namespace; this closes the window between the check and the write.
	if err := cliutil.RefuseOpenedFileAliases(f, protected); err != nil {
		closeErr := f.Close()
		if closeErr != nil {
			return errors.Join(err, closeErr)
		}
		return err
	}
	if _, err = f.Write(data); err != nil {
		closeErr := f.Close()
		if closeErr != nil {
			return errors.Join(err, closeErr)
		}
		return err
	}
	return f.Close()
}
