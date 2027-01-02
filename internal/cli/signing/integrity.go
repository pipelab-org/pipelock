// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package signing

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/luckyPipewrench/pipelock/internal/cliutil"
	"github.com/luckyPipewrench/pipelock/internal/integrity"
	"github.com/luckyPipewrench/pipelock/internal/pqsig"
	"github.com/luckyPipewrench/pipelock/internal/securefile"
	domsigning "github.com/luckyPipewrench/pipelock/internal/signing"
)

// ErrIntegrityViolation is returned when pipelock integrity check finds violations.
var ErrIntegrityViolation = errors.New("integrity violations found")

// IntegrityCmd returns the "integrity" cobra command tree.
func IntegrityCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "integrity",
		Short: "File integrity monitoring for agent workspaces",
		Long: `Generate, check, and update SHA256 integrity manifests for agent
workspace directories. Detects unauthorized file modifications, additions,
and deletions.

Examples:
  pipelock integrity init /path/to/workspace
  pipelock integrity check /path/to/workspace
  pipelock integrity update /path/to/workspace`,
	}

	cmd.AddCommand(integrityInitCmd())
	cmd.AddCommand(integrityCheckCmd())
	cmd.AddCommand(integrityUpdateCmd())
	return cmd
}

func integrityInitCmd() *cobra.Command {
	var manifestPath string
	var excludes []string
	var signManifest bool
	var agentName string
	var keystoreDir string

	cmd := &cobra.Command{
		Use:   "init [directory]",
		Short: "Generate a new integrity manifest for a workspace",
		Long: `Walks the directory, computes SHA256 hashes for every file, and writes
an integrity manifest. The manifest records file hashes, sizes, and permissions.
A symlinked workspace root is resolved first. Inside the workspace, the walk
records each symbolic link by its target without opening the target. Paths and
link targets must be valid UTF-8; check reports any that are not as violations.
Named pipes, sockets and devices can't be recorded: exclude or remove them.

In a Git directory, hooks, configuration and other files that change what Git
does are recorded. Data Git rewrites during ordinary use (objects, refs, logs,
the index) is not, and check says so. Replacement refs are recorded, except in a
reftable repository. A Git directory added later is reported.
To leave Git directories out completely, use --exclude .git.

The manifest is saved as .integrity-manifest.json in the target directory by default.

Examples:
  pipelock integrity init .
  pipelock integrity init /path/to/workspace --exclude "*.log" --exclude "tmp/**"
  pipelock integrity init . --manifest /secure/location/manifest.json
  pipelock integrity init . --sign --agent claude-code`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			dir, err := resolveDir(args)
			if err != nil {
				return err
			}

			if err := integrity.ValidateNewExcludes(excludes); err != nil {
				return err
			}

			mPath := resolveManifestPath(manifestPath, dir)
			if _, statErr := os.Stat(mPath); statErr == nil {
				return fmt.Errorf("manifest already exists at %s (use 'update' to regenerate)", mPath)
			} else if !errors.Is(statErr, os.ErrNotExist) {
				return fmt.Errorf("checking for existing manifest: %w", statErr)
			}

			omit, err := manifestFiles(mPath, dir, signManifest)
			if err != nil {
				return err
			}
			m, err := integrity.Generate(dir, excludes, omit...)
			if err != nil {
				return err
			}

			if err := m.Save(mPath); err != nil {
				return err
			}

			out := cmd.OutOrStdout()
			_, _ = fmt.Fprintf(out,
				"Manifest created: %s (%d %s)\n", mPath, len(m.Files), pluralFile(len(m.Files)))
			writeGitDirs(out, "Git directories recorded without the data Git rewrites:", m.GitDirs)

			if signManifest {
				if err := signManifestFile(mPath, agentName, keystoreDir, out); err != nil {
					return err
				}
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&manifestPath, "manifest", "", "manifest file path (default: .integrity-manifest.json in target dir)")
	cmd.Flags().StringArrayVar(&excludes, "exclude", nil, "glob patterns to exclude (repeatable)")
	cmd.Flags().BoolVar(&signManifest, "sign", false, "sign the manifest with an agent key")
	cmd.Flags().StringVar(&agentName, "agent", "", "agent name for signing (or set PIPELOCK_AGENT)")
	cmd.Flags().StringVar(&keystoreDir, "keystore", "", "keystore directory (default ~/.pipelock)")
	return cmd
}

func integrityCheckCmd() *cobra.Command {
	var manifestPath string
	var jsonOutput bool
	var verifySignature bool
	var agentName string
	var keystoreDir string

	cmd := &cobra.Command{
		Use:   "check [directory]",
		Short: "Check workspace integrity against stored manifest",
		Long: `Compares the current state of a directory against a previously generated
integrity manifest. Reports any modified, added, or removed files.

The result lists what was not checked: the data Git rewrites during ordinary
use, excluded patterns, and Git directories outside the workspace. A manifest
made by an older release did not cover Git directories or files named like the
manifest, so check reports them until you review them and run update.

Returns a non-zero exit code if violations are found or an error occurs.

Use --verify to validate the manifest's Ed25519 signature before trusting it.

Examples:
  pipelock integrity check /path/to/workspace
  pipelock integrity check . --json
  pipelock integrity check . --manifest /secure/location/manifest.json
  pipelock integrity check . --verify --agent claude-code`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			dir, err := resolveDir(args)
			if err != nil {
				return err
			}

			mPath := resolveManifestPath(manifestPath, dir)
			out := cmd.OutOrStdout()

			// Verify and parse one authenticated manifest snapshot.
			var m *integrity.Manifest
			if verifySignature {
				status := out
				if jsonOutput {
					status = cmd.ErrOrStderr() // keep stdout valid JSON
				}
				m, err = verifyManifestFile(mPath, agentName, keystoreDir, status)
				if err != nil {
					return err
				}
			} else {
				m, err = integrity.Load(mPath)
				if err != nil {
					return fmt.Errorf("loading manifest: %w", err)
				}
			}

			omit, err := manifestFiles(mPath, dir, false)
			if err != nil {
				return err
			}
			result, err := integrity.Inspect(dir, m, omit...)
			if err != nil {
				return err
			}

			// Sort violations for deterministic output.
			violations := result.Violations
			sort.SliceStable(violations, func(i, j int) bool {
				return violations[i].Path < violations[j].Path
			})

			if jsonOutput {
				if err := writeJSONCheck(out, result); err != nil {
					return err
				}
			} else {
				writeTextCheck(out, result)
			}

			if len(violations) > 0 {
				return ErrIntegrityViolation
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&manifestPath, "manifest", "", "manifest file path (default: .integrity-manifest.json in target dir)")
	cmd.Flags().BoolVar(&jsonOutput, "json", false, "output results as JSON")
	cmd.Flags().BoolVar(&verifySignature, "verify", false, "verify manifest signature before checking")
	cmd.Flags().StringVar(&agentName, "agent", "", "agent name for signature verification (or set PIPELOCK_AGENT)")
	cmd.Flags().StringVar(&keystoreDir, "keystore", "", "keystore directory (default ~/.pipelock)")
	return cmd
}

// checkResult is the JSON output structure for integrity check.
type checkResult struct {
	OK               bool                  `json:"ok"`
	Violations       []integrity.Violation `json:"violations"`
	NotChecked       []integrity.Unchecked `json:"not_checked"`
	PredatesCoverage bool                  `json:"manifest_predates_coverage,omitempty"`
}

func writeJSONCheck(out io.Writer, checked *integrity.Result) error {
	result := checkResult{
		OK:               len(checked.Violations) == 0,
		Violations:       checked.Violations,
		NotChecked:       checked.NotChecked,
		PredatesCoverage: checked.PredatesCoverage,
	}
	if result.Violations == nil {
		result.Violations = []integrity.Violation{}
	}
	if result.NotChecked == nil {
		result.NotChecked = []integrity.Unchecked{}
	}

	data, err := json.MarshalIndent(result, "", "  ")
	if err != nil {
		return fmt.Errorf("marshaling JSON: %w", err)
	}
	_, _ = fmt.Fprintln(out, string(data))
	return nil
}

func writeTextCheck(out io.Writer, result *integrity.Result) {
	switch {
	case len(result.Violations) > 0:
		writeViolations(out, result)
	case len(result.NotChecked) > 0:
		_, _ = fmt.Fprintln(out, "All checked files match manifest.")
	default:
		_, _ = fmt.Fprintln(out, "All files match manifest.")
	}
	if len(result.NotChecked) == 0 {
		return
	}
	_, _ = fmt.Fprintln(out, "\nNot checked:")
	for _, u := range result.NotChecked {
		_, _ = fmt.Fprintf(out, "  %s (%s)\n", displayPath(u.Path), describeUnchecked(u.Reason))
	}
}

func describeUnchecked(reason string) string {
	switch reason {
	case integrity.UncheckedGitData:
		return "data Git rewrites: objects, refs, logs, index"
	case integrity.UncheckedExternalGitDir:
		return "its Git directory is outside the workspace or can't be found"
	case integrity.UncheckedExclude:
		return "excluded by pattern"
	default:
		return reason
	}
}

// displayPath keeps a file name from adding lines or control codes to output.
func displayPath(path string) string {
	if strings.IndexFunc(path, func(r rune) bool { return !strconv.IsPrint(r) }) >= 0 {
		return strconv.Quote(path)
	}
	return path
}

func writeViolations(out io.Writer, result *integrity.Result) {
	_, _ = fmt.Fprintf(out, "Integrity check: %d violation(s) found\n\n", len(result.Violations))

	var unrecordable bool
	for _, v := range result.Violations {
		unrecordable = unrecordable || v.Unrepresentable()
		path := displayPath(v.Path)
		switch v.Type {
		case integrity.ViolationModified:
			_, _ = fmt.Fprintf(out, "  MODIFIED  %s\n", path)
			_, _ = fmt.Fprintf(out, "    expected: %s\n", describeEntry(v.Expected, v.ExpectedSymlink))
			_, _ = fmt.Fprintf(out, "    actual:   %s\n\n", describeEntry(v.Actual, v.ActualSymlink))
		case integrity.ViolationAdded:
			_, _ = fmt.Fprintf(out, "  ADDED     %s\n", path)
			if v.Actual != "" && len(v.Actual) != sha256HexLen {
				_, _ = fmt.Fprintf(out, "    %s\n\n", v.Actual)
				continue
			}
			_, _ = fmt.Fprintf(out, "    not in manifest (unexpected new file)\n\n")
		case integrity.ViolationRemoved:
			_, _ = fmt.Fprintf(out, "  REMOVED   %s\n", path)
			_, _ = fmt.Fprintf(out, "    in manifest but missing from disk\n\n")
		case integrity.ViolationPermissions:
			_, _ = fmt.Fprintf(out, "  PERMS     %s\n", path)
			_, _ = fmt.Fprintf(out, "    expected: %s\n", v.Expected)
			_, _ = fmt.Fprintf(out, "    actual:   %s\n\n", v.Actual)
		}
	}

	if result.PredatesCoverage {
		_, _ = fmt.Fprintln(out, "This manifest was made by an older release, which did not check Git directories or files named")
		_, _ = fmt.Fprintln(out, "like the manifest. Entries there may be old. Review them, especially Git hooks and config, before you update.")
	}
	if unrecordable {
		_, _ = fmt.Fprintln(out, "Some entries can't be recorded. Remove, rename or exclude them before updating the manifest.")
		return
	}
	_, _ = fmt.Fprintln(out, "Run 'pipelock integrity update' after reviewing changes.")
}

// writeGitDirs lists Git directories under a heading, or nothing if none.
func writeGitDirs(out io.Writer, heading string, dirs []string) {
	if len(dirs) == 0 {
		return
	}
	_, _ = fmt.Fprintln(out, heading)
	for _, dir := range dirs {
		_, _ = fmt.Fprintf(out, "  %s\n", displayPath(dir))
	}
}

// sha256HexLen is the length of a file hash in a manifest or violation.
const sha256HexLen = 64

// describeEntry renders one side of a modified violation for text output.
func describeEntry(hash, symlink string) string {
	switch {
	case symlink != "":
		return "symlink -> " + strconv.Quote(symlink)
	case len(hash) == sha256HexLen:
		return "sha256:" + hash
	default:
		return hash
	}
}

func integrityUpdateCmd() *cobra.Command {
	var manifestPath string
	var excludes []string
	var signManifest bool
	var agentName string
	var keystoreDir string

	cmd := &cobra.Command{
		Use:   "update [directory]",
		Short: "Update manifest to reflect current workspace state",
		Long: `Re-scans the directory and overwrites the existing manifest with current
file hashes. Use this after reviewing and approving changes detected by 'check'.

Updating accepts everything in the workspace, so run check first. That matters
most for a manifest made by an older release, which did not cover Git
directories: review Git hooks and configuration before the first update.

Run one writer at a time. Before that first update, let any older updates finish
and keep a trusted copy of the manifest and its signature. Older versions refuse
to load the new manifest, but an update that already loaded the old one can
still overwrite it and drop the new records.

If --exclude flags are provided, they replace the excludes in the existing manifest.
Otherwise, the existing excludes are preserved.

Examples:
  pipelock integrity update /path/to/workspace
  pipelock integrity update . --exclude "*.log" --exclude "tmp/**"
  pipelock integrity update . --sign --agent claude-code`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			dir, err := resolveDir(args)
			if err != nil {
				return err
			}

			mPath := resolveManifestPath(manifestPath, dir)

			// Load existing manifest to preserve created time and excludes.
			existing, err := integrity.Load(mPath)
			if err != nil {
				return fmt.Errorf("loading existing manifest: %w", err)
			}

			// Use existing excludes unless overridden.
			useExcludes := existing.Excludes
			if len(excludes) > 0 {
				if err := integrity.ValidateNewExcludes(excludes); err != nil {
					return err
				}
				useExcludes = excludes
			}

			omit, err := manifestFiles(mPath, dir, signManifest)
			if err != nil {
				return err
			}
			m, err := integrity.Generate(dir, useExcludes, omit...)
			if err != nil {
				return err
			}

			// Preserve original creation time.
			m.Created = existing.Created

			if err := m.Save(mPath); err != nil {
				return err
			}

			out := cmd.OutOrStdout()
			_, _ = fmt.Fprintf(out,
				"Manifest updated: %s (%d %s)\n", mPath, len(m.Files), pluralFile(len(m.Files)))
			writeGitDirs(out, "Git directories newly recorded, without the data Git rewrites:",
				slices.DeleteFunc(slices.Clone(m.GitDirs), func(d string) bool { return slices.Contains(existing.GitDirs, d) }))

			if signManifest {
				if err := signManifestFile(mPath, agentName, keystoreDir, out); err != nil {
					return err
				}
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&manifestPath, "manifest", "", "manifest file path (default: .integrity-manifest.json in target dir)")
	cmd.Flags().StringArrayVar(&excludes, "exclude", nil, "glob patterns to exclude (repeatable, replaces existing)")
	cmd.Flags().BoolVar(&signManifest, "sign", false, "sign the manifest with an agent key")
	cmd.Flags().StringVar(&agentName, "agent", "", "agent name for signing (or set PIPELOCK_AGENT)")
	cmd.Flags().StringVar(&keystoreDir, "keystore", "", "keystore directory (default ~/.pipelock)")
	return cmd
}

// resolveDir resolves the target directory from command args, defaulting to ".".
func resolveDir(args []string) (string, error) {
	dir := "."
	if len(args) > 0 {
		dir = args[0]
	}

	abs, err := filepath.Abs(dir)
	if err != nil {
		return "", fmt.Errorf("resolving directory: %w", err)
	}

	info, err := os.Stat(abs)
	if err != nil {
		return "", fmt.Errorf("accessing directory: %w", err)
	}
	if !info.IsDir() {
		return "", fmt.Errorf("%s is not a directory", abs)
	}

	return abs, nil
}

func resolveManifestPath(explicit, dir string) string {
	if explicit != "" {
		if abs, err := filepath.Abs(explicit); err == nil {
			return abs
		}
		return explicit
	}
	return filepath.Join(dir, integrity.DefaultManifestFile)
}

// manifestFiles returns the exact workspace paths a walk leaves out: the
// manifest, and its signatures. Treating them as a name or glob would also
// leave out unrelated files. A file at the signature's path that is not a
// signature is not left out, unless signing is about to replace or remove it.
func manifestFiles(manifestPath, dir string, willSign bool) ([]string, error) {
	// Either directory may be reached through a link. Resolve only the
	// parent of the manifest, since init hasn't created the file yet.
	root, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return nil, fmt.Errorf("resolving workspace root: %w", err)
	}
	parent, err := filepath.EvalSymlinks(filepath.Dir(manifestPath))
	if err != nil {
		return nil, fmt.Errorf("resolving manifest directory: %w", err)
	}
	rel, err := filepath.Rel(root, filepath.Join(parent, filepath.Base(manifestPath)))
	if err != nil || !filepath.IsLocal(rel) {
		return nil, nil // outside the workspace, so the walk never meets it
	}
	rel = filepath.ToSlash(rel)
	files := []string{rel}
	if willSign || isSignatureFile(manifestPath+domsigning.SigExtension) {
		files = append(files, rel+domsigning.SigExtension)
	}
	partnerPath := manifestPath + domsigning.SigExtension + domsigning.PartnerSigExtension
	if willSign || isPartnerSignatureFile(partnerPath) {
		files = append(files, rel+domsigning.SigExtension+domsigning.PartnerSigExtension)
	}
	return files, nil
}

func isSignatureFile(path string) bool {
	data, err := securefile.Read(path, securefile.Options{MaxBytes: domsigning.MaxSignatureFileBytes, RejectSymlink: true})
	if err != nil {
		return false
	}
	_, err = domsigning.DecodeSignature(data)
	return err == nil
}

func isPartnerSignatureFile(path string) bool {
	data, err := securefile.Read(path, securefile.Options{MaxBytes: int64(pqsig.SignatureLineSize + 1), RejectSymlink: true})
	if err != nil {
		return false
	}
	line := strings.TrimSuffix(string(data), "\n")
	return len(line) == pqsig.SignatureLineSize && pqsig.ValidateLine(line) == nil
}

func pluralFile(n int) string {
	if n == 1 {
		return "file"
	}
	return "files"
}

// signManifestFile signs a manifest file and saves the detached signature.
func signManifestFile(mPath, agentName, keystoreDir string, out io.Writer) error {
	agent, err := cliutil.ResolveAgentName(agentName)
	if err != nil {
		return err
	}

	dir, err := cliutil.ResolveKeystoreDir(keystoreDir)
	if err != nil {
		return err
	}
	ks := domsigning.NewKeystore(dir)

	if _, err := ks.SignFile(agent, mPath, ""); err != nil {
		return fmt.Errorf("signing manifest as agent %q: %w", agent, err)
	}

	_, _ = fmt.Fprintf(out, "Manifest signed by agent %q\n", agent)
	return nil
}

// verifyManifestFile verifies a manifest's detached signature.
func verifyManifestFile(mPath, agentName, keystoreDir string, out io.Writer) (*integrity.Manifest, error) {
	agent, err := cliutil.ResolveAgentName(agentName)
	if err != nil {
		return nil, err
	}

	dir, err := cliutil.ResolveKeystoreDir(keystoreDir)
	if err != nil {
		return nil, err
	}
	ks := domsigning.NewKeystore(dir)

	key, err := ks.ResolveVerifyKey(agent)
	if err != nil {
		return nil, fmt.Errorf("loading key for agent %q: %w", agent, err)
	}

	m, err := integrity.LoadVerified(mPath, key)
	if err != nil {
		return nil, fmt.Errorf("manifest signature verification failed: %w", err)
	}

	_, _ = fmt.Fprintf(out, "Manifest signature verified (agent: %s)\n", agent)
	return m, nil
}
