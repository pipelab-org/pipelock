// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package setup

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/spf13/cobra"
)

// Zed integration wraps the MCP servers declared in Zed's settings.json
// `context_servers` block so that every tool call, response, and description
// is scanned bidirectionally by pipelock. Zed's MCP config shape is identical
// to Cline's (no `type` field; transport inferred from `command` vs `url`),
// so the install path delegates to wrapClineServer. What is unique is that
// Zed supports settings.json in multiple scopes and install channels:
// project-local, native stable, native Preview, Flatpak stable, and Flatpak
// Preview. The installer scans all of them by default so an operator's
// project MCP servers and global MCP servers are wrapped in one command. Use
// --path to operate on a single explicit file (parity with the other
// installers).

const (
	zedConfigFilename       = "settings.json"
	zedUserConfigSubdir     = "zed"
	zedPreviewConfigSubdir  = "zed-preview"
	zedProjectConfigDir     = ".zed"
	zedServersKey           = "context_servers"
	zedDefaultConfigDir     = ".config" // joined under HOME when XDG_CONFIG_HOME is unset
	zedFlatpakAppStableDir  = "dev.zed.Zed"
	zedFlatpakAppPreviewDir = "dev.zed.Zed.Preview"
)

// ZedCmd returns the `pipelock zed` command tree.
func ZedCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "zed",
		Short: "Zed integration",
		Long: `Commands for integrating pipelock with Zed's MCP context_servers support.

Zed is MCP-native, so install rewrites the settings.json file so that every
context server runs through pipelock's MCP proxy. All tool calls, responses,
and descriptions are scanned bidirectionally.

By default install scans project-local, native stable, native Preview,
Flatpak stable, and Flatpak Preview settings.json locations, wrapping every
existing file. Use --path to target a single explicit file.

The install subcommand rewrites settings.json to route MCP servers through
pipelock. The remove subcommand restores the original config from the
_pipelock metadata field. Both commands are idempotent.`,
	}

	cmd.AddCommand(
		zedInstallCmd(),
		zedRemoveCmd(),
	)

	return cmd
}

func zedInstallCmd() *cobra.Command {
	var (
		path       string
		dryRun     bool
		configFile string
	)

	cmd := &cobra.Command{
		Use:   "install",
		Short: "Wrap Zed context_servers through pipelock",
		Long: `Rewrites Zed's settings.json to route all context_servers through
pipelock's MCP proxy. Stdio servers (entries with "command") get their
command wrapped. Remote servers (entries with "url") are converted to
stdio with --upstream. Header values, if present, land in a 0o600
header sidecar file referenced via --header-file so secrets never
appear in /proc/<pid>/cmdline.

Default discovery scans:
  - <cwd>/.zed/settings.json                                     (project)
  - $XDG_CONFIG_HOME/zed/settings.json                           (native stable)
  - $XDG_CONFIG_HOME/zed-preview/settings.json                   (native preview)
  - ~/.var/app/dev.zed.Zed/config/zed/settings.json              (Flatpak stable)
  - ~/.var/app/dev.zed.Zed.Preview/config/zed-preview/settings.json (Flatpak preview)

Each file that exists is wrapped independently with its own .bak backup.
If none exist, install prints a friendly hint listing every probed path
and exits 0. Use --path to target a single specific file, in which case
the file is created if it does not exist (matching the behavior of
pipelock cline install).

Already-wrapped servers are skipped (idempotent). Non-server top-level
fields in settings.json are preserved.`,
		SilenceUsage:  true,
		SilenceErrors: true,
		Args:          cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runZedInstall(cmd, path, dryRun, configFile)
		},
	}

	cmd.Flags().StringVar(&path, "path", "", "single settings.json to operate on (default: scan project, native, and Flatpak)")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "show what would be written without modifying files")
	cmd.Flags().StringVarP(&configFile, "config", "c", "", "path to pipelock config file for --config passthrough")

	addSkipServerFlag(cmd)
	return cmd
}

func zedRemoveCmd() *cobra.Command {
	var (
		path   string
		dryRun bool
	)

	cmd := &cobra.Command{
		Use:   "remove",
		Short: "Remove pipelock wrapping from Zed context_servers",
		Long: `Restores Zed's settings.json by unwrapping context_servers that were
wrapped by pipelock install. Original server configurations are restored
from the _pipelock metadata field. Non-wrapped servers are left unchanged.

Default discovery is the same as install. Use --path to target a single
specific file.`,
		SilenceUsage:  true,
		SilenceErrors: true,
		Args:          cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runZedRemove(cmd, path, dryRun)
		},
	}

	cmd.Flags().StringVar(&path, "path", "", "single settings.json to operate on (default: scan project, native, and Flatpak)")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "show what would be written without modifying files")

	return cmd
}

// xdgConfigDir returns $XDG_CONFIG_HOME when set, otherwise $HOME/.config.
// This is the convention used by Zed (and most XDG-aware Linux apps) for the
// native install. Flatpak Zed uses a separate per-app config root that is NOT
// affected by the operator's outer XDG_CONFIG_HOME (see zedFlatpakConfigPath).
func xdgConfigDir() (string, error) {
	if xdg := os.Getenv("XDG_CONFIG_HOME"); xdg != "" {
		return xdg, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("finding home directory: %w", err)
	}
	return filepath.Join(home, zedDefaultConfigDir), nil
}

// zedUserConfigPath returns the native-install user-level settings.json
// location (stable channel). Zed uses the same path on Linux and macOS per
// Zed's official docs (https://zed.dev/docs/configuring-zed); the legacy
// macOS path under ~/Library/Application Support is not the current default.
func zedUserConfigPath() (string, error) {
	root, err := xdgConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(root, zedUserConfigSubdir, zedConfigFilename), nil
}

// zedUserPreviewConfigPath returns the native-install Zed Preview channel
// settings.json location. Zed Preview is a separate binary that ships ahead
// of the stable channel and stores its config under "zed-preview" rather
// than "zed"; users who follow both channels need both wraps.
func zedUserPreviewConfigPath() (string, error) {
	root, err := xdgConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(root, zedPreviewConfigSubdir, zedConfigFilename), nil
}

// zedFlatpakConfigPath returns the Flatpak-sandboxed settings.json location
// for the given Flatpak app id and channel-config subdir. Flatpak apps store
// config under $HOME/.var/app/<app-id>/config/ regardless of the operator's
// outer $XDG_CONFIG_HOME, because the sandbox rewrites XDG paths inside the
// container. The operator running `pipelock zed install` is OUTSIDE the
// sandbox, so we have to spell out the Flatpak path explicitly; the outer
// XDG_CONFIG_HOME does not apply to it.
func zedFlatpakConfigPath(appID, channelSubdir string) (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("finding home directory: %w", err)
	}
	return filepath.Join(home, ".var", "app", appID, "config", channelSubdir, zedConfigFilename), nil
}

// zedProjectConfigPath returns <cwd>/.zed/settings.json. The path is always
// returned (even when the file does not exist); callers decide whether to
// act on it. Returning an error here would mean "I cannot derive the path,"
// which is different from "the path is derivable but the file is absent".
func zedProjectConfigPath() (string, error) {
	cwd, err := os.Getwd()
	if err != nil {
		return "", fmt.Errorf("finding current directory: %w", err)
	}
	return filepath.Join(cwd, zedProjectConfigDir, zedConfigFilename), nil
}

// zedDiscoveryResult describes the outcome of resolving install/remove
// targets. existingPaths is the subset of candidatePaths that exist on disk
// and is what install/remove actually operate on in default-discovery mode.
type zedDiscoveryResult struct {
	candidatePaths []string
	existingPaths  []string
}

// zedDefaultCandidates returns the ordered list of settings.json paths the
// default-discovery flow probes. The ordering is deliberate: project scope
// first (most-specific) so the friendly output names the local override
// before the user-level config; then the native channels (stable, preview);
// then the Flatpak channels (stable, preview). Each path is reported in the
// "no Zed settings.json found" message even when absent so the operator can
// see what was looked for.
func zedDefaultCandidates() ([]string, error) {
	project, err := zedProjectConfigPath()
	if err != nil {
		return nil, err
	}
	userStable, err := zedUserConfigPath()
	if err != nil {
		return nil, err
	}
	userPreview, err := zedUserPreviewConfigPath()
	if err != nil {
		return nil, err
	}
	flatpakStable, err := zedFlatpakConfigPath(zedFlatpakAppStableDir, zedUserConfigSubdir)
	if err != nil {
		return nil, err
	}
	flatpakPreview, err := zedFlatpakConfigPath(zedFlatpakAppPreviewDir, zedPreviewConfigSubdir)
	if err != nil {
		return nil, err
	}
	return []string{project, userStable, userPreview, flatpakStable, flatpakPreview}, nil
}

// resolveZedTargets returns the paths the command should operate on. When
// override is set, only that path is returned (and is treated as required,
// even if missing - install creates it, remove no-ops on it). When override
// is empty, every default-discovery candidate is probed; only the ones that
// exist are returned in existingPaths, but candidatePaths always carries
// every probed location so the "no settings.json found" message can name
// what was looked for. Stat errors other than os.ErrNotExist surface as an
// error so a permission-denied probe on the operator's settings.json never
// silently leaves MCP servers unwrapped.
func resolveZedTargets(override string) (zedDiscoveryResult, error) {
	if override != "" {
		clean := filepath.Clean(override)
		return zedDiscoveryResult{
			candidatePaths: []string{clean},
			existingPaths:  []string{clean},
		}, nil
	}

	candidates, err := zedDefaultCandidates()
	if err != nil {
		return zedDiscoveryResult{}, err
	}
	existing := make([]string, 0, len(candidates))
	var seen []os.FileInfo
	for _, p := range candidates {
		info, statErr := os.Stat(p)
		if statErr != nil {
			if errors.Is(statErr, os.ErrNotExist) {
				continue
			}
			return zedDiscoveryResult{}, fmt.Errorf("checking Zed settings path %s: %w", p, statErr)
		}
		dir, err := os.Stat(filepath.Dir(p))
		if err != nil {
			return zedDiscoveryResult{}, fmt.Errorf("checking Zed settings folder %s: %w", filepath.Dir(p), err)
		}
		// Two candidates can be in one folder, reached through a link. A linked
		// file isn't skipped: writing it replaces the link, not its target.
		if info.IsDir() || slices.ContainsFunc(seen, func(other os.FileInfo) bool { return os.SameFile(dir, other) }) {
			continue
		}
		seen = append(seen, dir)
		existing = append(existing, p)
	}

	// Writing a linked file replaces the link, so do it while its target still
	// has the contents read through it.
	slices.SortStableFunc(existing, func(a, b string) int { return linkHops(b) - linkHops(a) })

	return zedDiscoveryResult{
		candidatePaths: candidates,
		existingPaths:  existing,
	}, nil
}

// linkHops counts the links between a settings path and the file it opens.
func linkHops(path string) int {
	const most = 40 // the caller already opened the path, so this isn't a loop
	for hops := range most {
		// Resolve the folder first: a ".." after a folder link leaves the
		// folder it points to, which joining the text would get wrong.
		dir, name := filepath.Split(path)
		if dir == "" {
			dir = "."
		}
		dir, err := filepath.EvalSymlinks(dir)
		if err != nil {
			return hops
		}
		target, err := os.Readlink(filepath.Join(dir, name))
		if err != nil {
			return hops
		}
		if !filepath.IsAbs(target) {
			target = dir + string(filepath.Separator) + target
		}
		path = target
	}
	return most
}

func runZedInstall(cmd *cobra.Command, override string, dryRun bool, configFile string) error {
	targets, err := resolveZedTargets(override)
	if err != nil {
		return err
	}
	native := newNativeServers(cmd)
	paths := targets.existingPaths
	if override == "" && len(paths) == 0 {
		if err := native.validate(); err != nil {
			return err
		}
		// Default discovery with no file present: name every path we probed
		// so the operator can decide whether to point --path at a custom
		// location, install Zed in a different channel, or bootstrap one
		// of the defaults.
		_, _ = fmt.Fprintln(cmd.OutOrStdout(), "No Zed settings.json found at any default location:")
		for _, p := range targets.candidatePaths {
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  %s\n", p)
		}
		_, _ = fmt.Fprintln(cmd.OutOrStdout(), "Run `pipelock zed install --path <file>` to create one explicitly.")
		return nil
	}

	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("finding pipelock binary: %w", err)
	}
	exe, err = filepath.EvalSymlinks(exe)
	if err != nil {
		return fmt.Errorf("resolving pipelock binary path: %w", err)
	}

	configFile = discoverConfigForWrap(cmd, configFile)

	files := make([]zedTarget, 0, len(paths))
	for _, path := range paths {
		cfg, data, err := readZedConfig(path)
		if err != nil {
			return err
		}
		native.addEntries(cfg.Servers)
		files = append(files, zedTarget{path: path, config: cfg, data: data})
	}
	if err := native.validate(); err != nil {
		return err
	}
	for _, file := range files {
		if err := installZedPath(cmd, file, exe, configFile, dryRun, native); err != nil {
			native.reportCommitted(cmd)
			return err
		}
	}
	native.report(cmd, dryRun)
	return nil
}

type zedTarget struct {
	path   string
	config *mcpConfig
	data   []byte
}

func installZedPath(cmd *cobra.Command, file zedTarget, exe, configFile string, dryRun bool, native *nativeServers) error {
	targetPath, cfg, existingData := file.path, file.config, file.data
	var restoring []restoredServer
	for name, server := range cfg.Servers {
		if native.skip(name) && isRestorableWrapper(server) {
			restoring = append(restoring, restoredServer{
				entry:       fmt.Sprintf("%q in %s", name, targetPath),
				unsandboxed: argsSandboxed(wrapperArgs(server)),
			})
		}
	}
	slices.SortFunc(restoring, func(a, b restoredServer) int { return strings.Compare(a.entry, b.entry) })
	nativeCleanup, restoredNative, err := restoreNamedServers(native, cfg.Servers, targetPath, unwrapVscodeServer)
	if err != nil {
		return err
	}

	wrapped := 0
	skipped := 0
	var sidecarOps []sidecarOp
	for name, server := range cfg.Servers {
		if native.skip(name) {
			continue
		}
		if isWrappedBySelf(server) {
			skipped++
			continue
		}
		warnForeignWrapper(cmd.ErrOrStderr(), name, server)

		newServer, meta, plan, wrapErr := wrapClineServer(server, exe, configFile, targetPath, name)
		if wrapErr != nil {
			if isNormalizationFailure(wrapErr) {
				return fmt.Errorf("server %q: %w", name, wrapErr)
			}
			_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "warning: skipping server %q in %s: %v\n", name, targetPath, wrapErr)
			continue
		}

		metaJSON, err := json.Marshal(meta)
		if err != nil {
			return fmt.Errorf("marshaling metadata for %q in %s: %w", name, targetPath, err)
		}
		var metaMap interface{}
		if err := json.Unmarshal(metaJSON, &metaMap); err != nil {
			return fmt.Errorf("unmarshaling metadata for %q in %s: %w", name, targetPath, err)
		}
		newServer[mcpFieldPipelock] = metaMap

		cfg.Servers[name] = newServer
		if plan != nil {
			sidecarOps = append(sidecarOps, *plan)
		}
		native.wrappedRemote = native.wrappedRemote || meta.OriginalURL != ""
		wrapped++
	}

	if len(native.requested) != 0 && wrapped == 0 && !restoredNative {
		return nil
	}

	output, err := marshalMCPConfig(existingData, cfg, zedServersKey)
	if err != nil {
		return fmt.Errorf("marshaling %s: %w", targetPath, err)
	}

	if dryRun {
		_, _ = fmt.Fprintf(cmd.OutOrStdout(),
			"Would write to %s (%d wrapped, %d already wrapped):\n%s",
			targetPath, wrapped, skipped, output)
		return nil
	}

	targetDir := filepath.Dir(targetPath)
	if err := os.MkdirAll(targetDir, 0o750); err != nil {
		return fmt.Errorf("creating directory %s: %w", targetDir, err)
	}

	// Every file is read before the first write, so this one may be stale.
	current, err := os.ReadFile(filepath.Clean(targetPath))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("rereading %s: %w", targetPath, err)
	}
	if !bytes.Equal(current, existingData) {
		return fmt.Errorf("%s changed during the install and was left alone; run the install again", targetPath)
	}

	if len(existingData) > 0 {
		if err := writeInstallerBackup(targetPath, existingData); err != nil {
			return fmt.Errorf("creating backup: %w", err)
		}
	}

	// Sidecars first so a sidecar failure leaves the operator's config
	// untouched; applySidecarOps rolls back partial writes internally.
	if err := applySidecarOps(sidecarOps); err != nil {
		return fmt.Errorf("writing header sidecar: %w", err)
	}

	if err := vscodeAtomicWrite(targetPath, output, targetDir); err != nil {
		return errors.Join(err, rollbackSidecarWrites(sidecarOps))
	}
	native.committed = append(native.committed, restoring...)

	if err := applySidecarOps(nativeCleanup); err != nil {
		return fmt.Errorf("configuration was restored but sidecar cleanup failed: %w", err)
	}

	_, _ = fmt.Fprintf(cmd.OutOrStdout(),
		"Wrapped %d server(s) in %s (%d already wrapped)\n",
		wrapped, targetPath, skipped)
	if wrapped > 0 {
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Restart Zed to activate pipelock scanning.\n")
	}
	return nil
}

func runZedRemove(cmd *cobra.Command, override string, dryRun bool) error {
	targets, err := resolveZedTargets(override)
	if err != nil {
		return err
	}
	paths := targets.existingPaths
	if override == "" && len(paths) == 0 {
		_, _ = fmt.Fprintln(cmd.OutOrStdout(), "No Zed settings.json found at any default location:")
		for _, p := range targets.candidatePaths {
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  %s\n", p)
		}
		return nil
	}

	for _, targetPath := range paths {
		if err := removeZedPath(cmd, targetPath, dryRun); err != nil {
			return err
		}
	}
	return nil
}

func removeZedPath(cmd *cobra.Command, targetPath string, dryRun bool) error {
	cfg, existingData, parseErr := readZedConfig(targetPath)
	if parseErr != nil {
		return parseErr
	}
	if len(existingData) == 0 {
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "No %s found at %s\n", zedConfigFilename, targetPath)
		return nil
	}

	unwrapped := 0
	var sidecarOps []sidecarOp
	for name, server := range cfg.Servers {
		if !isRestorableWrapper(server) {
			warnUnrestorableWrapper(cmd.ErrOrStderr(), name, server)
			continue
		}

		restored, plan, unwrapErr := unwrapVscodeServer(server, targetPath, name)
		if unwrapErr != nil {
			_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "warning: could not unwrap %q in %s: %v\n", name, targetPath, unwrapErr)
			continue
		}

		cfg.Servers[name] = restored
		if plan != nil {
			sidecarOps = append(sidecarOps, *plan)
		}
		unwrapped++
	}

	output, err := marshalMCPConfig(existingData, cfg, zedServersKey)
	if err != nil {
		return fmt.Errorf("marshaling %s: %w", targetPath, err)
	}

	if dryRun {
		_, _ = fmt.Fprintf(cmd.OutOrStdout(),
			"Would write to %s (%d unwrapped):\n%s",
			targetPath, unwrapped, output)
		return nil
	}

	if err := writeInstallerBackup(targetPath, existingData); err != nil {
		return fmt.Errorf("creating backup: %w", err)
	}

	targetDir := filepath.Dir(targetPath)
	if err := vscodeAtomicWrite(targetPath, output, targetDir); err != nil {
		return err
	}

	// Sidecars are deleted only after the restored config commits, so a
	// partial failure leaves the wrapped config + carriers consistent.
	_ = applySidecarOps(sidecarOps)

	_, _ = fmt.Fprintf(cmd.OutOrStdout(),
		"Unwrapped %d server(s) in %s\n", unwrapped, targetPath)
	if unwrapped > 0 {
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Restart Zed to apply changes.\n")
	}
	return nil
}

// readZedConfig reads and parses a Zed settings.json. A missing file produces
// an empty config rather than an error so the install path can create new
// files when --path points at one that does not yet exist (consistent with
// cline install).
func readZedConfig(path string) (*mcpConfig, []byte, error) {
	return readMCPConfig(path, zedServersKey)
}
