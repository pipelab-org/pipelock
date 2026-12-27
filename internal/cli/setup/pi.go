// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package setup

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/cliutil"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/spf13/cobra"
)

const (
	piConfigDirEnv       = "PI_CODING_AGENT_DIR"
	piConfigDirname      = ".pi/agent"
	piSettingsFilename   = "settings.json"
	piHTTPProxyKey       = "httpProxy"
	piDefaultProfile     = "pi"
	piStateSuffix        = ".pipelock-pi-state.json"
	piLockFilename       = ".pipelock-pi.lock"
	piStateVersion       = 1
	piStatePhasePrepared = "prepared"
	piStatePhaseActive   = "active"
	piStatePhaseRemoving = "removing"
)

type piState struct {
	Version         int             `json:"version"`
	Phase           string          `json:"phase"`
	Proxy           string          `json:"proxy"`
	SettingsExisted bool            `json:"settings_existed"`
	HadHTTPProxy    bool            `json:"had_http_proxy"`
	PriorHTTPProxy  json.RawMessage `json:"prior_http_proxy,omitempty"`
}

// PiCmd returns the `pipelock pi` command tree.
func PiCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "pi",
		Short: "Pi coding-agent integration",
		Long: `Configure Pi's supported global HTTP proxy setting for a named Pipelock agent listener.

Pi sets HTTP_PROXY and HTTPS_PROXY from its global httpProxy setting. Install
checks the named listener in the configuration file. It cannot verify that the
service opened the listener or that a request came from Pi.`,
	}
	cmd.AddCommand(piInstallCmd(), piRemoveCmd())
	return cmd
}

func piInstallCmd() *cobra.Command {
	var configPath, profile, proxyURL string
	var dryRun bool
	cmd := &cobra.Command{
		Use:           "install",
		Short:         "Configure Pi to use a named Pipelock listener",
		SilenceUsage:  true,
		SilenceErrors: true,
		Args:          cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runPiInstall(cmd, configPath, profile, proxyURL, dryRun)
		},
	}
	cmd.Flags().StringVarP(&configPath, "config", "c", "", "path to Pipelock config with the named Pi listener")
	cmd.Flags().StringVar(&profile, "profile", piDefaultProfile, "named Pipelock agent profile for Pi")
	cmd.Flags().StringVar(&proxyURL, "proxy", "", "HTTP URL for the named Pipelock listener")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "show the change without modifying Pi settings")
	_ = cmd.MarkFlagRequired("config")
	_ = cmd.MarkFlagRequired("proxy")
	return cmd
}

func piRemoveCmd() *cobra.Command {
	var dryRun bool
	cmd := &cobra.Command{
		Use:           "remove",
		Short:         "Restore Pi's previous HTTP proxy setting",
		SilenceUsage:  true,
		SilenceErrors: true,
		Args:          cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runPiRemove(cmd, dryRun)
		},
	}
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "show the restoration without modifying Pi settings")
	return cmd
}

func piSettingsPath() (string, error) {
	if configDir := os.Getenv(piConfigDirEnv); configDir != "" {
		return filepath.Join(configDir, piSettingsFilename), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("finding home directory: %w", err)
	}
	return filepath.Join(home, piConfigDirname, piSettingsFilename), nil
}

type piUpdate struct {
	cmd    *cobra.Command
	unlock func()
}

// Both files can be replaced. Keep a stable, empty lock file beside them
// so a later opener cannot lock a different file while an update is active.
// Previews must work without creating files or the settings directory.
func beginPiUpdate(cmd *cobra.Command, settingsPath string, dryRun bool) (*piUpdate, error) {
	if dryRun {
		return &piUpdate{cmd: cmd}, nil
	}
	path := filepath.Join(filepath.Dir(settingsPath), piLockFilename)
	unlock, err := lockPiFile(path)
	if err != nil {
		return nil, piLockError(path, err)
	}
	return &piUpdate{cmd: cmd, unlock: unlock}, nil
}

func piLockError(path string, err error) error {
	var linkErr *os.LinkError
	advice := "Check permissions and wait for any other Pi setup command to finish"
	switch {
	case errors.As(err, &linkErr):
		advice = "Check permissions and hard link support on the local filesystem"
	case errors.Is(err, errors.ErrUnsupported):
		advice = "Use a platform and local filesystem that support file locking"
	case errors.Is(err, os.ErrNotExist):
		advice = "Check the Pi settings directory and retry"
	}
	return fmt.Errorf("cannot lock Pi settings using %s. %s: %w", path, advice, err)
}

func (u *piUpdate) close() {
	if u.unlock != nil {
		u.unlock()
		u.unlock = nil
	}
}

func runPiInstall(cmd *cobra.Command, configPath, profile, proxyURL string, dryRun bool) error {
	if err := validatePiProfile(configPath, profile, proxyURL); err != nil {
		return err
	}
	settingsPath, err := piSettingsPath()
	if err != nil {
		return err
	}
	if !dryRun {
		if err := os.MkdirAll(filepath.Dir(settingsPath), 0o750); err != nil {
			return fmt.Errorf("creating Pi config directory: %w", err)
		}
	}
	update, err := beginPiUpdate(cmd, settingsPath, dryRun)
	if err != nil {
		return err
	}
	defer update.close()
	settings, existingData, err := readPiSettings(settingsPath)
	if err != nil {
		return err
	}
	statePath := piStatePath(settingsPath)
	state, found, err := readPiState(statePath)
	if err != nil {
		return err
	}
	if found {
		if state.Phase == piStatePhaseRemoving {
			return errors.New("interrupted Pi removal. Run pipelock pi remove --dry-run to preview recovery before retrying removal")
		}
		if state.Phase == piStatePhasePrepared {
			if state.Proxy != proxyURL {
				return errors.New("interrupted Pi install targets a different proxy; rerun with the recorded proxy before changing it")
			}
			if dryRun {
				if !piHTTPProxyMatches(settings, state.Proxy) && !piSettingsMatchPrior(settings, state) {
					return errors.New("the Pi settings changed during an interrupted install; refusing to overwrite the current setting")
				}
				return update.report("Would recover interrupted Pi installation at %s through %s\n", settingsPath, proxyURL)
			}
			recovered, err := recoverPreparedPiInstall(statePath, state, settings)
			if err != nil {
				return err
			}
			if recovered {
				return update.report("Recovered Pi integration at %s through %s using profile %q\n", settingsPath, proxyURL, profile)
			}
			found = false
		}
	}
	if found {
		if state.Phase == piStatePhaseActive && state.Proxy == proxyURL && piHTTPProxyMatches(settings, proxyURL) {
			return update.report("Pi is already configured to use %s for profile %q\n", proxyURL, profile)
		}
		return fmt.Errorf("the Pi integration state at %s is %q or does not match settings; refusing to overwrite it", statePath, state.Phase)
	}

	prior, hadPrior := settings[piHTTPProxyKey]
	settings[piHTTPProxyKey], err = json.Marshal(proxyURL)
	if err != nil {
		return fmt.Errorf("marshaling Pi proxy URL: %w", err)
	}
	output, err := marshalPiSettings(settings)
	if err != nil {
		return err
	}
	if dryRun {
		return update.report("Would set %s in %s to %q for Pipelock profile %q:\n%s", piHTTPProxyKey, settingsPath, proxyURL, profile, output)
	}
	state = piState{Version: piStateVersion, Phase: piStatePhasePrepared, Proxy: proxyURL, SettingsExisted: existingData != nil, HadHTTPProxy: hadPrior, PriorHTTPProxy: prior}
	if err := writePiState(statePath, state); err != nil {
		return err
	}
	if err := vscodeAtomicWrite(settingsPath, output, filepath.Dir(settingsPath)); err != nil {
		return fmt.Errorf("writing Pi settings after recording recovery state: %w", err)
	}
	state.Phase = piStatePhaseActive
	if err := writePiState(statePath, state); err != nil {
		return fmt.Errorf("recording active Pi integration state: %w", err)
	}
	return update.report("Configured Pi in %s to use Pipelock profile %q at %s. Confirm Pipelock opened the listener before restarting Pi.\n", settingsPath, profile, proxyURL)
}

// recoverPreparedPiInstall handles the two unambiguous outcomes of an
// interrupted install. A target match means the settings rename completed and
// only activation state was interrupted. A match for the recorded prior value
// means the settings rename did not happen, so the prepared state can be
// removed before a fresh install. Other values may be operator changes.
func recoverPreparedPiInstall(statePath string, state piState, settings map[string]json.RawMessage) (bool, error) {
	if piHTTPProxyMatches(settings, state.Proxy) {
		state.Phase = piStatePhaseActive
		if err := writePiState(statePath, state); err != nil {
			return false, fmt.Errorf("recording recovered Pi integration state: %w", err)
		}
		return true, nil
	}
	if !piSettingsMatchPrior(settings, state) {
		return false, errors.New("the Pi settings changed during an interrupted install; refusing to overwrite the current setting")
	}
	return false, clearInterruptedPiState(statePath)
}

func clearInterruptedPiState(statePath string) error {
	if err := os.Remove(statePath); err != nil {
		return fmt.Errorf("removing stale Pi integration state: %w", err)
	}
	return nil
}

// The lock itself can disappear between publication and open. Only a
// missing directory implies that the recovery record is absent too.
func piLockDirMissing(settingsPath string, lockErr error) bool {
	if !errors.Is(lockErr, os.ErrNotExist) {
		return false
	}
	_, err := os.Stat(filepath.Dir(settingsPath))
	return errors.Is(err, os.ErrNotExist)
}

func runPiRemove(cmd *cobra.Command, dryRun bool) error {
	settingsPath, err := piSettingsPath()
	if err != nil {
		return err
	}
	statePath := piStatePath(settingsPath)
	noState := func() error {
		return fmt.Errorf("no Pi integration state found at %s; refusing to guess the previous proxy setting", statePath)
	}
	update, err := beginPiUpdate(cmd, settingsPath, dryRun)
	if err != nil {
		if piLockDirMissing(settingsPath, err) {
			return noState()
		}
		return err
	}
	defer update.close()
	state, found, err := readPiState(statePath)
	if err != nil {
		return err
	}
	if !found {
		return noState()
	}
	settings, _, err := readPiSettings(settingsPath)
	if err != nil {
		return err
	}
	// Either operation can stop on either side of the settings write.
	// If the previous value is in place, only the record needs cleanup.
	// A saved target still takes the normal restoration path.
	if (state.Phase == piStatePhasePrepared || state.Phase == piStatePhaseRemoving) && piSettingsMatchPrior(settings, state) {
		if dryRun {
			return update.report("Would clear the interrupted Pi operation record at %s without changing Pi settings.\n", statePath)
		}
		if err := clearInterruptedPiState(statePath); err != nil {
			return err
		}
		return update.report("Cleared the interrupted Pi operation record at %s without changing Pi settings.\n", statePath)
	}
	if !piHTTPProxyMatches(settings, state.Proxy) {
		return errors.New("the Pi httpProxy changed after installation; refusing to overwrite the current setting")
	}
	if state.HadHTTPProxy {
		settings[piHTTPProxyKey] = state.PriorHTTPProxy
	} else {
		delete(settings, piHTTPProxyKey)
	}
	output, err := marshalPiSettings(settings)
	if err != nil {
		return err
	}
	removeFile := !state.SettingsExisted && len(settings) == 0
	if dryRun {
		switch {
		case removeFile:
			return update.report("Would remove %s, which pipelock pi install created.\n", settingsPath)
		case state.HadHTTPProxy:
			return update.report("Would restore Pi's previous %s in %s:\n%s", piHTTPProxyKey, settingsPath, output)
		default:
			return update.report("Would remove %s from %s (Pi had no proxy setting before install):\n%s", piHTTPProxyKey, settingsPath, output)
		}
	}
	state.Phase = piStatePhaseRemoving
	if err := writePiState(statePath, state); err != nil {
		return fmt.Errorf("recording Pi removal state: %w", err)
	}
	if removeFile {
		if err := os.Remove(settingsPath); err != nil {
			return fmt.Errorf("removing newly created Pi settings after recording recovery state: %w", err)
		}
	} else if err := vscodeAtomicWrite(settingsPath, output, filepath.Dir(settingsPath)); err != nil {
		return fmt.Errorf("restoring Pi settings after recording recovery state: %w", err)
	}
	if err := os.Remove(statePath); err != nil {
		return fmt.Errorf("removing Pi integration state after restoring settings: %w", err)
	}
	switch {
	case removeFile:
		return update.report("Removed %s, which pipelock pi install created. Restart Pi to apply it.\n", settingsPath)
	case state.HadHTTPProxy:
		return update.report("Restored Pi's previous HTTP proxy setting in %s. Restart Pi to apply it.\n", settingsPath)
	default:
		return update.report("Removed the Pipelock HTTP proxy setting from %s; Pi had none before install. Restart Pi to apply it.\n", settingsPath)
	}
}

// The update is complete. A stalled output stream must not delay rollback.
func (u *piUpdate) report(format string, args ...any) error {
	if u.unlock == nil {
		format = "Preview only. Concurrent updates can change the result before you apply it.\n" + format
	}
	u.close()
	if _, err := fmt.Fprintf(u.cmd.OutOrStdout(), format, args...); err != nil {
		return fmt.Errorf("the Pi command completed but could not write its report: %w", err)
	}
	return nil
}

func validatePiProfile(configPath, profile, proxyURL string) error {
	if profile == "" || profile == "_default" {
		return fmt.Errorf("the Pi requires a named Pipelock profile, not %q", profile)
	}
	listener, err := piListenerAddress(proxyURL)
	if err != nil {
		return err
	}
	cfg, err := config.LoadForInspection(filepath.Clean(configPath))
	if err != nil {
		return fmt.Errorf("loading Pipelock config: %w", err)
	}
	if !cfg.ForwardProxy.Enabled {
		return errors.New("the Pipelock forward_proxy.enabled must be true for Pi's HTTP proxy setting")
	}
	agent, found := cfg.Agents[profile]
	if !found {
		return fmt.Errorf("the Pipelock config does not define named profile %q", profile)
	}
	if !slices.Contains(agent.Listeners, listener) {
		return fmt.Errorf("the Pipelock profile %q has no listener matching %q", profile, listener)
	}
	// Inspection skips the normal load step that removes expired grants.
	if _, err := cfg.LapseExpiredContainmentGrants(time.Now()); err != nil {
		return fmt.Errorf("checking containment service addresses: %w", err)
	}
	if conflict := cliutil.ProfileListenerConflict(cfg, profile, listener); conflict != "" {
		return fmt.Errorf("listener %q for profile %q conflicts with %s. Keep the Pi address and move the conflicting listener or service, or remove the duplicate entry. To undo an interrupted install, run pipelock pi remove --dry-run first", listener, profile, conflict)
	}
	return nil
}

func piListenerAddress(proxyURL string) (string, error) {
	u, err := url.ParseRequestURI(proxyURL)
	if err != nil {
		return "", fmt.Errorf("parsing Pi proxy URL: %w", err)
	}
	if u.Scheme != "http" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return "", errors.New("the Pi proxy URL must be an http URL with only a host and port")
	}
	host, port, err := net.SplitHostPort(u.Host)
	if err != nil || host == "" || port == "" {
		return "", errors.New("the Pi proxy URL must include a host and port")
	}
	portNumber, err := strconv.ParseUint(port, 10, 16)
	if err != nil || portNumber == 0 {
		return "", errors.New("the Pi proxy URL must include a port from 1 to 65535")
	}
	return net.JoinHostPort(host, port), nil
}

func readPiSettings(path string) (map[string]json.RawMessage, []byte, error) {
	data, err := os.ReadFile(filepath.Clean(path))
	if errors.Is(err, os.ErrNotExist) {
		return make(map[string]json.RawMessage), nil, nil
	}
	if err != nil {
		return nil, nil, fmt.Errorf("reading Pi settings %s: %w", path, err)
	}
	settings := make(map[string]json.RawMessage)
	if len(bytes.TrimSpace(data)) == 0 {
		return settings, data, nil
	}
	if err := json.Unmarshal(data, &settings); err != nil {
		return nil, nil, fmt.Errorf("parsing Pi settings %s: %w", path, err)
	}
	if settings == nil {
		return nil, nil, fmt.Errorf("parsing Pi settings %s: expected a JSON object", path)
	}
	return settings, data, nil
}

func marshalPiSettings(settings map[string]json.RawMessage) ([]byte, error) {
	data, err := json.MarshalIndent(settings, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshaling Pi settings: %w", err)
	}
	return append(data, '\n'), nil
}

func piStatePath(settingsPath string) string {
	return settingsPath + piStateSuffix
}

func readPiState(path string) (piState, bool, error) {
	data, err := os.ReadFile(filepath.Clean(path))
	if errors.Is(err, os.ErrNotExist) {
		return piState{}, false, nil
	}
	if err != nil {
		return piState{}, false, fmt.Errorf("reading Pi integration state %s: %w", path, err)
	}
	// Version 1 always writes both flags. A missing flag cannot tell us
	// whether removal may delete the settings file or its proxy setting.
	var record struct {
		piState
		SettingsExisted *bool `json:"settings_existed"`
		HadHTTPProxy    *bool `json:"had_http_proxy"`
	}
	if err := json.Unmarshal(data, &record); err != nil {
		return piState{}, false, fmt.Errorf("parsing Pi integration state %s: %w", path, err)
	}
	state := record.piState
	if state.Version != piStateVersion || state.Proxy == "" || (state.Phase != piStatePhasePrepared && state.Phase != piStatePhaseActive && state.Phase != piStatePhaseRemoving) {
		return piState{}, false, fmt.Errorf("the Pi integration state %s is invalid; refusing to guess recovery", path)
	}
	if record.SettingsExisted == nil || record.HadHTTPProxy == nil {
		return piState{}, false, fmt.Errorf("the Pi integration state %s is incomplete; refusing to guess recovery", path)
	}
	state.SettingsExisted, state.HadHTTPProxy = *record.SettingsExisted, *record.HadHTTPProxy
	if state.HadHTTPProxy && !state.SettingsExisted {
		return piState{}, false, fmt.Errorf("the Pi integration state %s has inconsistent proxy history; refusing to guess recovery", path)
	}
	if state.HadHTTPProxy && (len(state.PriorHTTPProxy) == 0 || !json.Valid(state.PriorHTTPProxy)) {
		return piState{}, false, fmt.Errorf("the Pi integration state %s has an invalid prior httpProxy; refusing to guess recovery", path)
	}
	if !state.HadHTTPProxy && len(state.PriorHTTPProxy) != 0 {
		return piState{}, false, fmt.Errorf("the Pi integration state %s has an unexpected prior httpProxy; refusing to guess recovery", path)
	}
	return state, true, nil
}

func writePiState(path string, state piState) error {
	data, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return fmt.Errorf("marshaling Pi integration state: %w", err)
	}
	if err := vscodeAtomicWrite(path, append(data, '\n'), filepath.Dir(path)); err != nil {
		return fmt.Errorf("writing Pi integration state %s: %w", path, err)
	}
	return nil
}

func piHTTPProxyMatches(settings map[string]json.RawMessage, proxyURL string) bool {
	value, found := settings[piHTTPProxyKey]
	if !found {
		return false
	}
	var configured *string
	return json.Unmarshal(value, &configured) == nil && configured != nil && *configured == proxyURL
}

func piSettingsMatchPrior(settings map[string]json.RawMessage, state piState) bool {
	value, found := settings[piHTTPProxyKey]
	if state.HadHTTPProxy != found {
		return false
	}
	if !found {
		return true
	}
	// The state writer can escape characters that Pi saved literally.
	var proxy *string
	if json.Unmarshal(state.PriorHTTPProxy, &proxy) == nil && proxy != nil {
		return piHTTPProxyMatches(settings, *proxy)
	}
	var current, prior bytes.Buffer
	return json.Compact(&current, value) == nil && json.Compact(&prior, state.PriorHTTPProxy) == nil && bytes.Equal(current.Bytes(), prior.Bytes())
}
