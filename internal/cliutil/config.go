// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package cliutil

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/secperm"
)

var defaultSystemConfigPath = SystemConfigPath(runtime.GOOS)

// SystemConfigPath returns the machine-wide config location for goos, or "" where
// there is none that can be trusted. On Windows /etc resolves to a folder at the
// drive root that any local user can create, and Pipelock cannot read the file's
// ACL, so discovery there stays within the user's own directories.
func SystemConfigPath(goos string) string {
	if goos == "windows" {
		return ""
	}
	return "/etc/pipelock/pipelock.yaml"
}

// LoadConfigOrDefault loads a config file if path is non-empty, otherwise
// returns the built-in defaults.
func LoadConfigOrDefault(path string) (*config.Config, error) {
	if path != "" {
		cfg, err := config.Load(path)
		if err != nil {
			return nil, fmt.Errorf("loading config %q: %w", path, err)
		}
		return cfg, nil
	}
	return config.Defaults(), nil
}

// ResolveConfigForInspection picks the config a read-only command describes. An
// explicit path wins. Otherwise it returns the config Pipelock would discover,
// so `pipelock status` after `pipelock init` describes the file init saved.
// An empty path means none was found and built-in defaults apply. A config that
// exists but is unsafe or unreadable is an error: describing built-in defaults
// in its place would misreport the operator's protection.
func ResolveConfigForInspection(path string) (string, error) {
	if path != "" {
		return path, nil
	}
	found, err := DiscoverConfigPathStrict()
	if err != nil {
		return "", fmt.Errorf("a saved config was found but cannot be used; pass --config to choose one: %w", err)
	}
	if found == "" {
		return "", nil
	}
	f, err := os.Open(filepath.Clean(found))
	if err != nil {
		return "", fmt.Errorf("a saved config was found but cannot be read; pass --config to choose one: %w", err)
	}
	_ = f.Close()
	return found, nil
}

// DiscoveredConfigError explains a load failure for a config the user did not
// name, and says what they can do about it. It returns err unchanged when the
// user named the file.
func DiscoveredConfigError(named, resolved string, err error) error {
	if err == nil || named != "" || resolved == "" {
		return err
	}
	return fmt.Errorf("the saved config %s was found but could not be used; run this as a user who can read the files it names, or pass --config to choose another: %w", resolved, err)
}

// InstallConfigResolution records the config path embedded into an installed
// hook/wrapper and the source used to choose it.
type InstallConfigResolution struct {
	Path     string
	Source   string
	Explicit bool
}

// CheckInstallConfigPath makes a named path absolute and checks file metadata.
// Callers must still load and validate the contents before suggesting it.
func CheckInstallConfigPath(path string) (string, error) {
	clean, err := filepath.Abs(filepath.Clean(path))
	if err != nil {
		return "", fmt.Errorf("resolving config path %q: %w", path, err)
	}
	if err := ConfigPathIsSecure(clean); err != nil {
		return "", err
	}
	return clean, nil
}

// ResolveConfigForInstall resolves the config an installer should embed into
// generated hook or wrapper commands. It intentionally never checks cwd-local
// pipelock.yaml files; install-time config must be stable and operator-owned,
// not dependent on the directory the agent later runs from.
func ResolveConfigForInstall(path string) (InstallConfigResolution, error) {
	return resolveInstallConfig(path, "")
}

// ResolveMCPConfigForInstall also checks that the installed stdio wrapper
// can use the selected config. Hook installers do not run an MCP proxy.
func ResolveMCPConfigForInstall(path string) (InstallConfigResolution, error) {
	return resolveInstallConfig(path, "--config")
}

func resolveInstallConfig(path, wrapperFlag string) (InstallConfigResolution, error) {
	// A wrapper installer stops here, so name the flag that gets past it.
	refuse := func(err error) (InstallConfigResolution, error) {
		if wrapperFlag != "" {
			err = fmt.Errorf("%w. Check the file's contents, owner and permissions or pass %s PATH to choose another", err, wrapperFlag)
		}
		return InstallConfigResolution{}, err
	}
	var resolved InstallConfigResolution
	var err error
	if path != "" {
		resolved.Path, err = CheckInstallConfigPath(path)
		resolved.Source, resolved.Explicit = "explicit --config", true
	} else {
		resolved.Path, err = DiscoverConfigPathStrict()
		resolved.Source = "auto-discovered"
	}
	if err != nil {
		return refuse(err)
	}
	if resolved.Path == "" {
		return InstallConfigResolution{Source: "built-in defaults"}, nil
	}
	cfg, err := config.Load(resolved.Path)
	if err != nil {
		if wrapperFlag != "" {
			return InstallConfigResolution{}, MCPConfigLoadError(resolved.Path, wrapperFlag)
		}
		if !resolved.Explicit {
			return refuse(fmt.Errorf("loading discovered config %q: %w", resolved.Path, err))
		}
		return refuse(fmt.Errorf("loading config %q: %w", resolved.Path, err))
	}
	if wrapperFlag != "" {
		if err := checkMCPWrapperConfig(cfg, resolved.Path, wrapperFlag); err != nil {
			return InstallConfigResolution{}, err
		}
	}
	return resolved, nil
}

// MCPConfigLoadError reports a config that failed to load without the parser
// error, which can include private policy values. It names the command that
// shows the reason, since the cause may be another file the config refers to.
func MCPConfigLoadError(path, flag string) error {
	return fmt.Errorf("invalid or unreadable Pipelock config %q. Fix the config or pass %s PATH to choose another. To see the problem, run: pipelock check --config %s", path, flag, QuoteCommandArg(path, runtime.GOOS))
}

// CheckMCPWrapperConfig checks settings a generated stdio wrapper cannot honor.
func CheckMCPWrapperConfig(cfg *config.Config, path string) error {
	return checkMCPWrapperConfig(cfg, path, "--config")
}

func checkMCPWrapperConfig(cfg *config.Config, path, flag string) error {
	if cfg.MCPDoor.Enabled {
		return fmt.Errorf("config %q enables mcp_door, which requires 'pipelock mcp proxy --listen'. Generated wrappers use stdio. Connect to the configured listener or pass %s PATH with a config for stdio wrappers", path, flag)
	}
	if cfg.UsesManagedMetrics() {
		return fmt.Errorf("config %q uses containment.metrics_exposure, which standalone MCP wrappers cannot enforce. Keep the managed config unchanged. Pass %s PATH with a separate wrapper config that keeps your request policy and omits metrics_listen", path, flag)
	}
	return nil
}

// ResolveMCPWrapperPath is for installers supporting config passthrough.
// They allow an explicit path to be provisioned later. Never apply that
// exception to an existing file, a missing dependency or automatic discovery.
func ResolveMCPWrapperPath(w io.Writer, path, flag string) (string, error) {
	if path != "" {
		abs, err := filepath.Abs(path)
		if err != nil {
			return "", fmt.Errorf("resolving config path %q: %w", path, err)
		}
		if _, err := os.Lstat(abs); os.IsNotExist(err) {
			_, _ = fmt.Fprintf(w, "warning: the wrapped MCP proxy cannot start until you create a valid config at %q.\n", abs)
			return abs, nil
		}
	}
	resolved, err := resolveInstallConfig(path, flag)
	if err != nil {
		return "", err
	}
	if resolved.Path == "" {
		warnMCPDefaults(w, flag)
	} else if !resolved.Explicit {
		_, _ = fmt.Fprintf(w, "pipelock: using config %s for the wrapped MCP proxy.\n", resolved.Path)
	}
	return resolved.Path, nil
}

func warnMCPDefaults(w io.Writer, flag string) {
	_, _ = fmt.Fprintf(w, "warning: no pipelock config found. The wrapped MCP proxy will run with built-in defaults. MCP input scanning, tool scanning, and tool policy still run, but no receipts are recorded. Pass %s PATH to use your own settings.\n", flag)
}

// WriteInstallConfigProvenance reports the config an installer embedded. Keep
// this operator-facing; generated hooks may later run from arbitrary working
// directories, so the install output must make the trust boundary explicit.
func WriteInstallConfigProvenance(w io.Writer, surface string, resolved InstallConfigResolution, quiet bool) {
	if quiet || w == nil {
		return
	}
	if resolved.Path != "" {
		_, _ = fmt.Fprintf(w, "pipelock %s: config: %s (%s)\n", surface, resolved.Path, resolved.Source)
		return
	}
	_, _ = fmt.Fprintf(w, "pipelock %s: config: built-in defaults; no PIPELOCK_CONFIG, user config, or system config was found\n", surface)
	_, _ = fmt.Fprintln(w, "pipelock: the installed integration will use built-in defaults until reinstalled with --config or a standard config path exists")
}

// ConfigPathIsSecure verifies that a discovered config file is safe to trust.
// On Unix it rejects group/other-writable files and files not owned by root, the
// invoking user, or Pipelock's dedicated service account. The contain-managed
// /etc/pipelock path is service-owned on installed systems, while the contained
// agent remains a separate UID and must not be able to mutate it.
func ConfigPathIsSecure(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("stat config %q: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("config %q is not a regular file", path)
	}
	if secperm.TooPermissive(info.Mode().Perm(), 0o022) {
		return fmt.Errorf("config %q is writable by group or other", path)
	}
	ownerUID, ok := configPathOwnerUID(info)
	if !ok {
		return nil
	}
	if !configOwnershipSecure(ownerUID, currentEUID()) {
		return fmt.Errorf("config %q is owned by uid %d, not root or the invoking user", path, ownerUID)
	}
	return nil
}

func configOwnershipSecure(ownerUID, euid int) bool {
	return ownerUID == 0 || ownerUID == euid || configPathOwnerTrusted(ownerUID)
}

// DiscoverConfigPath returns the first config file pipelock would naturally
// look at, or empty string if none of the candidates exist. Search order
// mirrors the systemd unit and CLI convention:
//
//  1. $PIPELOCK_CONFIG (operator override)
//  2. $XDG_CONFIG_HOME/pipelock/pipelock.yaml
//  3. ~/.config/pipelock/pipelock.yaml
//  4. the platform config directory `pipelock init` writes to, when it differs
//     (~/Library/Application Support on macOS, %AppData% on Windows)
//  5. /etc/pipelock/pipelock.yaml, except on Windows
//
// Returns the absolute path on first hit and the empty string when nothing
// is found. Callers decide how to react to the empty-string return - for
// instance, the IDE install commands embed the discovered path into the
// wrapped argv so the spawned subprocess loads the same config as the
// operator's main pipelock service.
func DiscoverConfigPath() string {
	return discoverConfigPath(defaultSystemConfigPath)
}

// DiscoverConfigPathStrict returns the first secure config file pipelock would
// naturally look at. Unlike DiscoverConfigPath, candidate files that exist but
// are non-regular, unreadable, or unsafe are returned as errors instead of
// being silently skipped. Use this for security-sensitive commands where
// falling back to defaults would hide an unsafe operator config.
func DiscoverConfigPathStrict() (string, error) {
	return discoverConfigPathStrict(defaultSystemConfigPath)
}

func configPathCandidates(systemPath string) []string {
	candidates := []string{}

	if env := os.Getenv("PIPELOCK_CONFIG"); env != "" {
		candidates = append(candidates, env)
	}
	if xdg := os.Getenv("XDG_CONFIG_HOME"); xdg != "" {
		candidates = append(candidates, filepath.Join(xdg, "pipelock", "pipelock.yaml"))
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		candidates = append(candidates, filepath.Join(home, ".config", "pipelock", "pipelock.yaml"))
	}
	// `pipelock init` saves under the platform config directory, which is not
	// ~/.config on macOS and Windows.
	if dir, err := os.UserConfigDir(); err == nil && dir != "" {
		if candidate := filepath.Join(dir, "pipelock", "pipelock.yaml"); !slices.Contains(candidates, candidate) {
			candidates = append(candidates, candidate)
		}
	}
	if systemPath != "" {
		candidates = append(candidates, systemPath)
	}
	return candidates
}

func discoverConfigPath(systemPath string) string {
	for _, c := range configPathCandidates(systemPath) {
		clean, err := filepath.Abs(filepath.Clean(c))
		if err != nil {
			continue
		}
		info, err := os.Stat(clean)
		if err == nil && info.Mode().IsRegular() && ConfigPathIsSecure(clean) == nil {
			return clean
		}
	}
	return ""
}

func discoverConfigPathStrict(systemPath string) (string, error) {
	for _, c := range configPathCandidates(systemPath) {
		clean, err := filepath.Abs(filepath.Clean(c))
		if err != nil {
			return "", fmt.Errorf("resolving config path %q: %w", c, err)
		}
		info, err := os.Stat(clean)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return "", fmt.Errorf("stat config %q: %w", clean, err)
		}
		if !info.Mode().IsRegular() {
			return "", fmt.Errorf("config %q is not a regular file", clean)
		}
		if err := ConfigPathIsSecure(clean); err != nil {
			return "", err
		}
		return clean, nil
	}
	return "", nil
}
