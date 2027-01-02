// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package assess

import (
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/luckyPipewrench/pipelock/internal/cliutil"
	"github.com/luckyPipewrench/pipelock/internal/jsonscan"
	"github.com/luckyPipewrench/pipelock/internal/report/attestation"
	"github.com/luckyPipewrench/pipelock/internal/signing"
)

// Exit code constants for assess verify.
const (
	verifyExitTamperedArtifact = 1
	verifyExitBadSignature     = 2
	verifyExitUnsigned         = 3
)

// assessVerifyCmd creates the cobra command for "assess verify".
func assessVerifyCmd() *cobra.Command {
	var (
		agent       string
		keystoreDir string
		jsonOutput  bool
	)

	cmd := &cobra.Command{
		Use:   "verify <run-dir>",
		Short: "Verify artifact integrity and optional signature of an assessment",
		Long: `Check artifact hashes (integrity) and optionally verify the manifest
signature (authenticity) for a finalized assessment.

Exit codes:
  0 = integrity + authenticity verified (signed)
  1 = integrity check failed (tampered artifact)
  2 = signature verification failed (bad signature)
  3 = integrity verified, no signature present (unsigned)

Examples:
  pipelock assess verify assessment-a1b2c3d4/
  pipelock assess verify assessment-a1b2c3d4/ --agent claude-code`,
		Args:          cobra.ExactArgs(1),
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			out := cmd.OutOrStdout()

			exitCode, err := runAssessVerify(args[0], agent, keystoreDir)
			if err != nil {
				return cliutil.ExitCodeError(exitCode, err)
			}

			if jsonOutput {
				result := map[string]interface{}{
					"exit_code": exitCode,
					"signed":    exitCode == 0,
					"integrity": exitCode != verifyExitTamperedArtifact,
				}
				enc := json.NewEncoder(out)
				enc.SetIndent("", "  ")
				if encErr := enc.Encode(result); encErr != nil {
					return encErr
				}
				if exitCode == verifyExitUnsigned {
					return cliutil.ExitCodeError(verifyExitUnsigned, fmt.Errorf("integrity verified, no signature"))
				}
				return nil
			}

			switch exitCode {
			case 0:
				_, _ = fmt.Fprintln(out, "Integrity + authenticity: verified")
			case verifyExitUnsigned:
				_, _ = fmt.Fprintln(out, "Integrity: verified (unsigned)")
				return cliutil.ExitCodeError(verifyExitUnsigned, fmt.Errorf("integrity verified, no signature"))
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&agent, "agent", "", "agent name for signature verification (or set PIPELOCK_AGENT)")
	cmd.Flags().StringVar(&keystoreDir, "keystore", "", "keystore directory (default ~/.pipelock)")
	cmd.Flags().BoolVar(&jsonOutput, "json", false, "machine-readable output")

	return cmd
}

// runAssessVerify is the testable core of assess verify.
// Returns (0, nil) for integrity+authenticity OK,
// (1, err) for tampered artifact,
// (2, err) for bad signature,
// (3, nil) for integrity OK but unsigned.
func runAssessVerify(runDir, agent, keystoreDir string) (int, error) {
	cleanDir := filepath.Clean(runDir)
	manifestPath := filepath.Join(cleanDir, "manifest.json")

	// Step 1: read manifest.
	manifestBytes, err := readAssessVerifyFile(manifestPath)
	if err != nil {
		return 1, fmt.Errorf("reading manifest: %w", err)
	}

	var manifest AssessManifest
	if err := json.Unmarshal(manifestBytes, &manifest); err != nil {
		return 1, fmt.Errorf("parsing manifest: %w", err)
	}
	if err := jsonscan.RejectNonCanonicalFields(manifestBytes, &manifest); err != nil {
		return 1, fmt.Errorf("parsing manifest: %w", err)
	}

	// Step 2: verify status is finalized.
	if manifest.Status != assessStatusFinalized {
		return 1, fmt.Errorf("assessment status is %q, expected %q", manifest.Status, assessStatusFinalized)
	}

	// Step 3: verify artifact hashes.
	// Validate that each artifact path stays within the run directory to prevent
	// a malicious bundle from directing hashing at arbitrary files via "../" segments
	// or absolute paths.
	for name, expectedHash := range manifest.Artifacts {
		artifactPath := filepath.Join(cleanDir, name)

		// Resolve symlinks before containment check to prevent symlink escape.
		resolvedPath, resolveErr := filepath.EvalSymlinks(artifactPath)
		if resolveErr != nil {
			return verifyExitTamperedArtifact, fmt.Errorf("integrity check failed: %s: %w", name, resolveErr)
		}
		resolvedDir, resolveErr := filepath.EvalSymlinks(cleanDir)
		if resolveErr != nil {
			return verifyExitTamperedArtifact, fmt.Errorf("resolving run dir: %w", resolveErr)
		}
		rel, relErr := filepath.Rel(resolvedDir, resolvedPath)
		if relErr != nil || strings.HasPrefix(rel, "..") {
			return verifyExitTamperedArtifact, fmt.Errorf("integrity check failed: %s: path escapes run directory", name)
		}

		actualHash, err := hashAssessVerifyFile(resolvedPath)
		if err != nil {
			return verifyExitTamperedArtifact, fmt.Errorf("integrity check failed: %s: %w", name, err)
		}
		if actualHash != expectedHash {
			return verifyExitTamperedArtifact, fmt.Errorf("integrity check failed: %s", name)
		}
	}

	// Step 4: check for signature file.
	sigPath := manifestPath + signing.SigExtension
	if _, err := os.Stat(sigPath); err != nil {
		if os.IsNotExist(err) {
			// No signature - integrity only.
			return verifyExitUnsigned, nil
		}
		return verifyExitTamperedArtifact, fmt.Errorf("stat signature: %w", err)
	}

	// Step 5: load public key and verify signature. When no agent is named,
	// prefer the one recorded inside the signed manifest over the default,
	// so a bundle signed under a different identity resolves the key it was
	// actually signed with instead of failing against an unrelated default.
	agentName, err := resolveAssessSigningAgent(agent, manifest.SignerAgent)
	if err != nil {
		return verifyExitBadSignature, fmt.Errorf("resolving agent: %w", err)
	}

	dir, err := cliutil.ResolveKeystoreDir(keystoreDir)
	if err != nil {
		return verifyExitBadSignature, fmt.Errorf("resolving keystore: %w", err)
	}
	ks := signing.NewKeystore(dir)

	key, err := ks.ResolveVerifyKey(agentName)
	if err != nil {
		return verifyExitBadSignature, err
	}
	pubKey := key.Ed25519

	// The manifest records the fingerprint of the key that signed it. If the
	// local keystore holds a different key under that agent name, the
	// signature check below would fail with an opaque error; worse, a bundle
	// resigned under a substituted key of the same name would otherwise look
	// indistinguishable. Compare first and say plainly which key was expected.
	if want := manifest.SignerKeyFingerprint; want != "" {
		if got := attestation.KeyFingerprint(pubKey); got != want {
			return verifyExitBadSignature, fmt.Errorf(
				"signer key mismatch for agent %q: manifest was signed by key %s but the local keystore holds %s",
				agentName, want, got)
		}
	}

	sig, err := loadAssessVerifySignature(sigPath)
	if err != nil {
		return verifyExitBadSignature, fmt.Errorf("loading signature: %w", err)
	}

	if !ed25519.Verify(pubKey, manifestBytes, sig) {
		return verifyExitBadSignature, fmt.Errorf("signature verification failed")
	}
	if err := key.VerifyPartner(manifestBytes, sigPath); err != nil {
		return verifyExitBadSignature, err
	}

	return 0, nil
}

// assessStatusCmd creates the cobra command for "assess status".
func assessStatusCmd() *cobra.Command {
	var jsonOutput bool

	cmd := &cobra.Command{
		Use:   "status <run-dir>",
		Short: "Show status and metadata for an assessment run",
		Long: `Display the run ID, status, config, timestamps, artifact count,
and signing state of an assessment run directory.

Examples:
  pipelock assess status assessment-a1b2c3d4/
  pipelock assess status assessment-a1b2c3d4/ --json`,
		Args:          cobra.ExactArgs(1),
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			if jsonOutput {
				return runAssessStatusJSON(cmd, args[0])
			}
			return runAssessStatus(cmd, args[0])
		},
	}

	cmd.Flags().BoolVar(&jsonOutput, "json", false, "machine-readable output")

	return cmd
}

// runAssessStatus prints human-readable status for a run directory.
func runAssessStatus(cmd *cobra.Command, runDir string) error {
	manifest, signed, err := loadAssessStatusManifest(runDir)
	if err != nil {
		return err
	}

	out := cmd.OutOrStdout()
	_, _ = fmt.Fprintf(out, "Run ID:     %s\n", manifest.RunID)
	_, _ = fmt.Fprintf(out, "Status:     %s\n", manifest.Status)
	_, _ = fmt.Fprintf(out, "Config:     %s\n", manifest.ConfigFile)
	_, _ = fmt.Fprintf(out, "Started:    %s\n", manifest.StartedAt.Format("2006-01-02T15:04:05Z"))

	if manifest.CompletedAt != nil {
		_, _ = fmt.Fprintf(out, "Completed:  %s\n", manifest.CompletedAt.Format("2006-01-02T15:04:05Z"))
	}
	if manifest.FinalizedAt != nil {
		_, _ = fmt.Fprintf(out, "Finalized:  %s\n", manifest.FinalizedAt.Format("2006-01-02T15:04:05Z"))
	}

	_, _ = fmt.Fprintf(out, "Artifacts:  %d\n", len(manifest.Artifacts))
	_, _ = fmt.Fprintf(out, "Signed:     %v\n", signed)

	return nil
}

// runAssessStatusJSON prints JSON status for a run directory.
func runAssessStatusJSON(cmd *cobra.Command, runDir string) error {
	manifest, signed, err := loadAssessStatusManifest(runDir)
	if err != nil {
		return err
	}

	result := map[string]interface{}{
		"run_id":         manifest.RunID,
		"status":         manifest.Status,
		"config_file":    manifest.ConfigFile,
		"started_at":     manifest.StartedAt,
		"completed_at":   manifest.CompletedAt,
		"finalized_at":   manifest.FinalizedAt,
		"artifact_count": len(manifest.Artifacts),
		"signed":         signed,
	}

	enc := json.NewEncoder(cmd.OutOrStdout())
	enc.SetIndent("", "  ")
	return enc.Encode(result)
}

// loadAssessStatusManifest reads the manifest from runDir and checks for a sig file.
func loadAssessStatusManifest(runDir string) (manifest AssessManifest, signed bool, err error) {
	cleanDir := filepath.Clean(runDir)
	manifestPath := filepath.Join(cleanDir, "manifest.json")

	data, err := readAssessVerifyFile(manifestPath)
	if err != nil {
		return manifest, false, fmt.Errorf("reading manifest: %w", err)
	}

	if err := json.Unmarshal(data, &manifest); err != nil {
		return manifest, false, fmt.Errorf("parsing manifest: %w", err)
	}
	if err := jsonscan.RejectNonCanonicalFields(data, &manifest); err != nil {
		return AssessManifest{}, false, fmt.Errorf("parsing manifest: %w", err)
	}

	sigPath := manifestPath + signing.SigExtension
	if _, statErr := os.Stat(sigPath); statErr != nil {
		if !os.IsNotExist(statErr) {
			return manifest, false, fmt.Errorf("stat signature: %w", statErr)
		}
		// IsNotExist: no signature file - unsigned.
	} else {
		signed = true
	}

	return manifest, signed, nil
}
