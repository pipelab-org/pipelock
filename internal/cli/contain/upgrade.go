// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

// This file implements `pipelock contain upgrade`, a containment-aware
// one-command upgrade that atomically replaces the deployed binary, re-pins
// the integrity hash, restarts the service, and verifies the containment
// boundary, restoring the binary, pin, and migrated unit on failure.
//
// Checked 2026-08-03: no existing contain subcommand performs this lifecycle.
// `pipelock update` (internal/cli/selfupdate) replaces the binary but is
// unaware of the containment integrity pin, leaving probe 10 stale.
// `pipelock contain install --pipelock-binary` re-pins but requires the
// operator to have already obtained and verified the candidate binary.
// This command bridges the gap.

package contain

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"

	"github.com/luckyPipewrench/pipelock/internal/cliutil"
	"github.com/luckyPipewrench/pipelock/internal/config"
)

// upgradeOpts collects flag-derived state for the upgrade subcommand.
type upgradeOpts struct {
	version string
}

// upgradeEnv is the injectable dependency surface for the upgrade orchestration.
// Every external operation is a function value so tests can exercise the full
// fail-closed/rollback logic against temp dirs and fake binaries.
type upgradeEnv struct {
	out    io.Writer
	errOut io.Writer

	// Filesystem operations.
	stat       func(path string) (os.FileInfo, error)
	readFile   func(path string) ([]byte, error)
	writeFile  func(path string, contents []byte, mode os.FileMode) error
	mkdirAll   func(path string, mode os.FileMode) error
	hashFile   func(path string) (string, error)
	removeFile func(path string) error

	// Subprocess execution.
	runCmd runCommand

	// File inspection (Lstat does not follow symlinks).
	lstat func(path string) (os.FileInfo, error)

	// Ownership operations (nil in unit tests against temp dirs).
	lookupUser lookupUserFunc
	chown      func(path string, uid, gid int) error
	chmod      func(path string, mode os.FileMode) error

	// Paths.
	proxyUserName  string
	pipelockTarget string
	configPath     string
	integrityDir   string
	integrityPin   string
	serviceName    string
	unitPath       string
	nftRulesPath   string

	// Readiness.
	readinessTimeout time.Duration
}

func defaultUpgradeEnv(out, errOut io.Writer) *upgradeEnv {
	return &upgradeEnv{
		out:              out,
		errOut:           errOut,
		stat:             os.Stat,
		lstat:            os.Lstat,
		readFile:         os.ReadFile,
		writeFile:        writeFileAtomic,
		mkdirAll:         os.MkdirAll,
		hashFile:         sha256HexOfFile,
		removeFile:       os.Remove,
		runCmd:           realRunCommand,
		lookupUser:       user.Lookup,
		chown:            os.Chown,
		chmod:            os.Chmod,
		proxyUserName:    defaultProxyUser,
		pipelockTarget:   defaultPipelockTarget,
		configPath:       filepath.Join(defaultConfigDir, "pipelock.yaml"),
		integrityDir:     defaultIntegrityDir,
		integrityPin:     defaultIntegrityPin,
		serviceName:      defaultServiceName,
		unitPath:         defaultSystemUnitPath,
		nftRulesPath:     defaultNFTRulesPath,
		readinessTimeout: installReadinessTimeout,
	}
}

func upgradeCmd() *cobra.Command {
	var opts upgradeOpts

	cmd := &cobra.Command{
		Use:   "upgrade",
		Short: "Download, verify, and install a new pipelock release with containment integrity re-pin",
		Long: `Perform a containment-aware upgrade of the pipelock binary.

The upgrade is FAIL-CLOSED at every step:

  1. Download and verify the candidate release by invoking the DEPLOYED
     binary's 'pipelock update', which verifies the release manifest,
     checksums, and signatures fail-closed before replacing itself.
  2. Re-pin the integrity hash against the newly deployed binary.
  3. Restart the pipelock systemd service and wait for readiness.
  4. Run 'contain verify' on the installed proxy port and require exit 0
     (every probe passed).

If any step after binary replacement fails, the previous binary, integrity
pin, and any migrated service unit are restored before exit.

This eliminates the gap between 'pipelock update' and the containment
integrity pin: an ordinary update leaves the pin stale, causing probe 10
to report a mismatch on a host that is actually healthy.

The deployed binary verifies the release signature, even when you run this
command from another copy. If the deployed binary lacks the release keyring,
the update stops. Verify the new file's signature, checksum and attestation
separately. Run the independently verified binary itself. This example
assumes you're the operator and the verified file is /opt/next/pipelock.

  sudo /opt/next/pipelock contain install --dry-run

For a root job, specify --operator-user. Review the plan before repeating
the command without --dry-run.

Must be run as root.

Exit codes:
  0  Upgrade completed and verified.
  1  Upgrade failed; previous state restored, or the error names each
     rollback step that could not be restored.
  2  Precondition error (not root, deployed binary missing or not a regular file, or no integrity pin).`,
		SilenceUsage:  true,
		SilenceErrors: true,
		Args:          cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := requireContainPrivilege("upgrade"); err != nil {
				return cliutil.ExitCodeError(cliutil.ExitConfig, err)
			}
			env := defaultUpgradeEnv(cmd.OutOrStdout(), cmd.ErrOrStderr())
			return runUpgrade(cmd.Context(), env, opts)
		},
	}

	cmd.Flags().StringVar(&opts.version, "version", "", "install a specific release tag (e.g. v3.2.0) instead of the latest")

	return cmd
}

const localReinstallHint = "Run the independently verified binary itself to preview the repair, for example 'sudo /opt/next/pipelock contain install --dry-run' as the operator"

var (
	errUpgradeVerify    = errors.New("post-upgrade verification failed")
	errUpgradeRestart   = errors.New("service restart failed")
	errUpgradeRepin     = errors.New("integrity re-pin failed")
	errUpgradeRollback  = errors.New("rollback failed")
	errUpgradeUpdate    = errors.New("pipelock update failed")
	errUpgradeIntegrity = errors.New("pre-upgrade integrity check failed")
	errUpgradeConfig    = errors.New("managed config preflight failed")
)

func runUpgrade(ctx context.Context, env *upgradeEnv, opts upgradeOpts) error {
	w := env.out

	// NOTE: there is deliberately NO invoker-side release-keyring preflight
	// here. An earlier draft checked releasetrust.PublicKeyringHex, which is
	// linked into whichever binary INVOKED this command, and then delegated
	// the actual verified update to the DEPLOYED binary at env.pipelockTarget.
	// Those are different artifacts whenever the operator runs a copy that is
	// not the deployed one, so the check decided about one binary while the
	// consequence landed on another.

	// ── Step 1: verify the deployed binary is a regular, non-symlink file ─
	target := filepath.Clean(env.pipelockTarget)
	info, lstatErr := env.lstat(target)
	if lstatErr != nil {
		return cliutil.ExitCodeError(cliutil.ExitConfig, fmt.Errorf(
			"deployed binary not found at %s: %w", target, lstatErr))
	}
	if !info.Mode().IsRegular() {
		return cliutil.ExitCodeError(cliutil.ExitConfig, fmt.Errorf(
			"deployed binary at %s is not a regular file (mode %s); refusing to execute",
			target, info.Mode()))
	}

	// ── Step 2: verify binary against integrity pin BEFORE executing it ──
	// This is the critical pre-execution check: if the binary has been
	// tampered with, the pin (written by our own installer at a known-good
	// time) will not match. We hash with the trusted in-process
	// implementation and compare with constant-time equality, so a
	// compromised binary never gets root execution.
	oldPin, oldPinErr := env.readFile(env.integrityPin)
	switch {
	case oldPinErr == nil:
		// Pin exists — verify the deployed binary against it.
		pinned := strings.TrimSpace(string(oldPin))
		if _, decErr := hex.DecodeString(pinned); decErr != nil || len(pinned) != sha256HexLen ||
			pinned != strings.ToLower(pinned) {
			return cliutil.ExitCodeError(cliutil.ExitGeneral, fmt.Errorf(
				"%w: pin file %s contains malformed SHA-256 (length %d)",
				errUpgradeIntegrity, env.integrityPin, len(pinned)))
		}
		currentHash, hashErr := env.hashFile(target)
		if hashErr != nil {
			return cliutil.ExitCodeError(cliutil.ExitGeneral, fmt.Errorf(
				"%w: hash deployed binary %s: %w", errUpgradeIntegrity, target, hashErr))
		}
		if subtle.ConstantTimeCompare([]byte(currentHash), []byte(pinned)) != 1 {
			return cliutil.ExitCodeError(cliutil.ExitGeneral, fmt.Errorf(
				"%w: deployed binary hash does not match integrity pin (possible tampering). "+
					"Investigate the mismatch before reinstalling. %s",
				errUpgradeIntegrity, localReinstallHint))
		}
		_, _ = fmt.Fprintln(w, "pre-upgrade integrity check passed")
	case errors.Is(oldPinErr, fs.ErrNotExist):
		// No pin file — this is a first install or the pin was never written.
		// FAIL-CLOSED: refuse to execute an unpinned binary as root.
		return cliutil.ExitCodeError(cliutil.ExitConfig, fmt.Errorf(
			"%w: no integrity pin at %s. Cannot verify the deployed binary before running it as root. "+
				"%s. For first setup, supply --config to the verified installer",
			errUpgradeIntegrity, env.integrityPin, localReinstallHint))
	default:
		// Pin file exists but is unreadable (permission error, I/O error).
		// FAIL-CLOSED: an unreadable pin could be tamper evidence.
		return cliutil.ExitCodeError(cliutil.ExitGeneral, fmt.Errorf(
			"%w: cannot read integrity pin %s: %w (refusing to proceed; "+
				"an unreadable pin may indicate tampering)",
			errUpgradeIntegrity, env.integrityPin, oldPinErr))
	}

	// The deployed binary was verified against its pin above before this check
	// executes it. Keep this before backup, replacement, re-pinning, or service
	// restart so a host whose managed config drifted out of containment posture
	// stops with its running service untouched.
	_, _ = fmt.Fprintln(w, "validating containment managed config...")
	proxyPort, err := preflightUpgradeManagedConfig(ctx, env)
	if err != nil {
		return cliutil.ExitCodeError(cliutil.ExitConfig, fmt.Errorf("%w: %w", errUpgradeConfig, err))
	}
	_, _ = fmt.Fprintln(w, "  managed config accepted")

	// ── Step 3: back up the current binary ──────────────────────────────
	_, _ = fmt.Fprintln(w, "backing up current binary...")
	backupPath := target + ".upgrade-bak"
	if err := upgradeCopyFile(env, target, backupPath); err != nil {
		return cliutil.ExitCodeError(cliutil.ExitGeneral, fmt.Errorf(
			"backing up current binary: %w", err))
	}
	_, _ = fmt.Fprintf(w, "  backup at %s\n", backupPath)

	// ── Rollback helper ─────────────────────────────────────────────────
	// Direction: restores binary FIRST (so the pin is always consistent
	// with whatever is on disk), then pin and unit, then best-effort restart.
	var restoreUnit func() error
	rollbackAll := func() error {
		var errs []error
		_, _ = fmt.Fprintln(w, "restoring previous binary...")
		if binErr := upgradeCopyFile(env, backupPath, target); binErr != nil {
			errs = append(errs, fmt.Errorf("restore binary: %w", binErr))
		}
		_, _ = fmt.Fprintln(w, "restoring previous integrity pin...")
		if pinErr := env.writeFile(env.integrityPin, oldPin, modePinSecret); pinErr != nil {
			errs = append(errs, fmt.Errorf("restore pin: %w", pinErr))
		} else if ownErr := upgradeRestorePinOwnership(env); ownErr != nil {
			// The rollback path must hand the pin back to the proxy user for
			// the same reason the forward path does: this command runs as
			// root, so a pin written here is root-owned, and the service that
			// reads it does not run as root. Restoring the contents but not
			// the ownership would leave a rolled-back host reporting a false
			// integrity mismatch -- the exact failure this command exists to
			// eliminate, reintroduced through its own recovery path.
			errs = append(errs, fmt.Errorf("restore pin ownership: %w", ownErr))
		}
		if restoreUnit != nil {
			if err := restoreUnit(); err != nil {
				errs = append(errs, fmt.Errorf("restore service unit: %w", err))
			}
		}
		if err := upgradeDaemonReload(ctx, env); err != nil {
			errs = append(errs, fmt.Errorf("daemon-reload after rollback: %w", err))
		}
		if _, code, rErr := env.runCmd(ctx, "systemctl", "restart", env.serviceName); rErr != nil || code != 0 {
			_, _ = fmt.Fprintf(env.errOut,
				"warning: best-effort restart of %s after rollback did not succeed (code %d, err %v)\n",
				env.serviceName, code, rErr)
		}
		if len(errs) > 0 {
			return fmt.Errorf("%w: %w", errUpgradeRollback, errors.Join(errs...))
		}
		return nil
	}

	// ── Step 4: download, verify, and install the candidate ─────────────
	_, _ = fmt.Fprintln(w, "downloading and verifying candidate release...")
	version, updateErr := upgradeRunUpdate(ctx, env, opts)
	if updateErr != nil {
		// Check whether the binary actually changed before doing a full
		// rollback with service restart. A network/signature failure that
		// aborted before touching the binary should not restart a healthy
		// service.
		newHash, hashErr := env.hashFile(target)
		backupHash, bkHashErr := env.hashFile(backupPath)
		binaryChanged := hashErr != nil || bkHashErr != nil || newHash != backupHash

		if binaryChanged {
			if rbErr := rollbackAll(); rbErr != nil {
				return cliutil.ExitCodeError(cliutil.ExitGeneral, errors.Join(
					fmt.Errorf("%w: %w", errUpgradeUpdate, updateErr),
					fmt.Errorf("%w (backup retained at %s)", rbErr, backupPath)))
			}
		}
		_ = env.removeFile(backupPath)
		if binaryChanged {
			return cliutil.ExitCodeError(cliutil.ExitGeneral, fmt.Errorf(
				"%w: %w (rolled back)", errUpgradeUpdate, updateErr))
		}
		return cliutil.ExitCodeError(cliutil.ExitGeneral, fmt.Errorf(
			"%w: %w", errUpgradeUpdate, updateErr))
	}
	_, _ = fmt.Fprintf(w, "  installed %s\n", version)

	// ── Step 5: re-pin integrity against the new binary ─────────────────
	_, _ = fmt.Fprintln(w, "re-pinning binary integrity...")
	if err := upgradeRepinIntegrity(env); err != nil {
		_, _ = fmt.Fprintf(env.errOut, "re-pin failed: %v\n", err)
		if rbErr := rollbackAll(); rbErr != nil {
			return cliutil.ExitCodeError(cliutil.ExitGeneral, errors.Join(
				fmt.Errorf("%w: %w", errUpgradeRepin, err),
				fmt.Errorf("%w (backup retained at %s)", rbErr, backupPath)))
		}
		return cliutil.ExitCodeError(cliutil.ExitGeneral, fmt.Errorf(
			"%w: %w (rolled back)", errUpgradeRepin, err))
	}
	_, _ = fmt.Fprintln(w, "  integrity pin updated")

	// ── Step 5b: carry the containment marker onto an older unit ────────
	// A unit written before the containment runtime guard existed carries no
	// marker, so the guard would stay inactive on exactly the hosts this command
	// is meant to bring current. Upgrade already reloads and restarts, so this is
	// the one moment the correction costs nothing extra.
	// The stop timeout rides the same moment: an upgraded host otherwise keeps
	// systemd's default stop budget, which a receipt-group close can outlast.
	var unitErr error
	restoreUnit, unitErr = upgradeMigrateUnit(env)
	if err := unitErr; err != nil {
		_, _ = fmt.Fprintf(env.errOut, "unit update failed: %v\n", err)
		if rbErr := rollbackAll(); rbErr != nil {
			return cliutil.ExitCodeError(cliutil.ExitGeneral, errors.Join(
				fmt.Errorf("%w: %w", errUpgradeConfig, err),
				fmt.Errorf("%w (backup retained at %s)", rbErr, backupPath)))
		}
		return cliutil.ExitCodeError(cliutil.ExitGeneral, fmt.Errorf("%w: %w", errUpgradeConfig, err))
	}

	// ── Step 6: restart the pipelock service ────────────────────────────
	_, _ = fmt.Fprintln(w, "restarting pipelock service...")
	if err := upgradeRestartAndWait(ctx, env); err != nil {
		_, _ = fmt.Fprintf(env.errOut, "restart failed: %v\n", err)
		if rbErr := rollbackAll(); rbErr != nil {
			return cliutil.ExitCodeError(cliutil.ExitGeneral, errors.Join(
				fmt.Errorf("%w: %w", errUpgradeRestart, err),
				fmt.Errorf("%w (backup retained at %s)", rbErr, backupPath)))
		}
		return cliutil.ExitCodeError(cliutil.ExitGeneral, fmt.Errorf(
			"%w: %w (rolled back)", errUpgradeRestart, err))
	}
	_, _ = fmt.Fprintln(w, "  service restarted and ready")

	// ── Step 7: final verification ──────────────────────────────────────
	_, _ = fmt.Fprintln(w, "running post-upgrade verification...")
	if err := upgradePostVerify(ctx, env, proxyPort); err != nil {
		_, _ = fmt.Fprintf(env.errOut, "post-upgrade verify failed: %v\n", err)
		if rbErr := rollbackAll(); rbErr != nil {
			return cliutil.ExitCodeError(cliutil.ExitGeneral, errors.Join(
				fmt.Errorf("%w: %w", errUpgradeVerify, err),
				fmt.Errorf("%w (backup retained at %s)", rbErr, backupPath)))
		}
		return cliutil.ExitCodeError(cliutil.ExitGeneral, fmt.Errorf(
			"%w: %w (rolled back)", errUpgradeVerify, err))
	}
	_, _ = fmt.Fprintln(w, "  verification passed")

	// ── Success ─────────────────────────────────────────────────────────
	_ = env.removeFile(backupPath)
	_, _ = fmt.Fprintf(w, "upgrade to %s completed successfully\n", version)
	return nil
}

// upgradeRunUpdate shells out to the deployed binary's update command.
func upgradeRunUpdate(ctx context.Context, env *upgradeEnv, opts upgradeOpts) (string, error) {
	args := []string{"update", "--yes"}
	if opts.version != "" {
		args = append(args, "--version", opts.version)
	}

	out, code, err := env.runCmd(ctx, env.pipelockTarget, args...)
	if err != nil {
		return "", fmt.Errorf("exec pipelock update: %w", err)
	}
	if code != 0 {
		return "", fmt.Errorf("pipelock update exited %d: %s", code, truncateForErr(out))
	}
	return upgradeExtractVersion(out), nil
}

// upgradeExtractVersion parses the version from selfupdate output.
// The matched prefixes ("Updated to ", "latest release. Nothing to do") are
// the exact strings emitted by internal/cli/selfupdate/cmd.go; keep them in
// sync and see TestUpgrade_VersionParsing for the parser contract.
func upgradeExtractVersion(out string) string {
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "Updated to ") {
			rest := strings.TrimPrefix(line, "Updated to ")
			if fields := strings.Fields(rest); len(fields) > 0 {
				return strings.TrimRight(fields[0], ".")
			}
		}
		if strings.Contains(line, "latest release. Nothing to do") {
			return "current (already up to date)"
		}
	}
	return "unknown"
}

// upgradeRepinIntegrity hashes the deployed binary and writes the pin file.
func upgradeRepinIntegrity(env *upgradeEnv) error {
	target := filepath.Clean(env.pipelockTarget)
	hash, err := env.hashFile(target)
	if err != nil {
		return fmt.Errorf("hash deployed binary %s: %w", target, err)
	}
	if err := env.mkdirAll(env.integrityDir, modeDirPrivate); err != nil {
		return fmt.Errorf("mkdir %s: %w", env.integrityDir, err)
	}
	contents := []byte(hash + "\n")
	if err := env.writeFile(env.integrityPin, contents, modePinSecret); err != nil {
		return fmt.Errorf("write pin %s: %w", env.integrityPin, err)
	}
	return upgradeRestorePinOwnership(env)
}

// upgradeRestorePinOwnership hands the freshly written pin back to the proxy
// user.
//
// The pin is written by this command running as root, so without this it would
// be left root-owned at 0600. The Pipelock service runs as the proxy user and
// reads the pin at runtime, so a root-owned pin makes the binary-integrity
// probe fail on a host that is otherwise perfectly healthy. That is precisely
// the false mismatch this whole command exists to eliminate, so leaving it
// would have reintroduced the bug through the fix for it.
//
// Mirrors ensureIntegrityOwnership in install.go, which cannot be reused
// directly because it takes *installEnv.
func upgradeRestorePinOwnership(env *upgradeEnv) error {
	u, err := env.lookupUser(env.proxyUserName)
	if err != nil {
		return fmt.Errorf("lookup %s: %w", env.proxyUserName, err)
	}
	uid, err := strconv.Atoi(u.Uid)
	if err != nil {
		return fmt.Errorf("parse uid for %s: %w", env.proxyUserName, err)
	}
	gid, err := strconv.Atoi(u.Gid)
	if err != nil {
		return fmt.Errorf("parse gid for %s: %w", env.proxyUserName, err)
	}
	if err := env.chmod(env.integrityPin, modePinSecret); err != nil {
		return fmt.Errorf("chmod %s: %w", env.integrityPin, err)
	}
	if err := env.chown(env.integrityPin, uid, gid); err != nil {
		return fmt.Errorf("chown %s: %w", env.integrityPin, err)
	}
	return nil
}

func upgradeDaemonReload(ctx context.Context, env *upgradeEnv) error {
	if _, code, err := env.runCmd(ctx, "systemctl", "daemon-reload"); err != nil {
		return fmt.Errorf("daemon-reload: %w", err)
	} else if code != 0 {
		return fmt.Errorf("daemon-reload exited %d", code)
	}
	return nil
}

// upgradeRestartAndWait does daemon-reload + restart + readiness poll.
func upgradeRestartAndWait(ctx context.Context, env *upgradeEnv) error {
	if err := upgradeDaemonReload(ctx, env); err != nil {
		return err
	}

	out, code, err := env.runCmd(ctx, "systemctl", "restart", env.serviceName)
	if err != nil {
		return fmt.Errorf("restart %s: %w", env.serviceName, err)
	}
	if code != 0 {
		return fmt.Errorf("restart %s exited %d: %s", env.serviceName, code, truncateForErr(out))
	}

	// Poll for active state with a ticker (no time.Sleep).
	deadline := time.After(env.readinessTimeout)
	ticker := time.NewTicker(readinessInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-deadline:
			return fmt.Errorf("service %s not ready after %s", env.serviceName, env.readinessTimeout)
		case <-ticker.C:
			isOut, isCode, isErr := env.runCmd(ctx, "systemctl", "is-active", env.serviceName)
			if isErr != nil {
				continue
			}
			if isCode == 0 && strings.TrimSpace(isOut) == "active" {
				return nil
			}
		}
	}
}

// upgradePostVerify runs the newly deployed binary's containment probes and
// rechecks the managed config. The latter repeats the pre-mutation condition:
// a concurrent config edit cannot make an otherwise successful binary upgrade
// bless a host whose metrics surface no longer satisfies containment policy.
func upgradePostVerify(ctx context.Context, env *upgradeEnv, proxyPort int) error {
	args := []string{"contain", "verify"}
	if proxyPort != defaultProxyPort {
		args = append(args, "--port", strconv.Itoa(proxyPort))
	}
	out, code, err := env.runCmd(ctx, env.pipelockTarget, args...)
	if err != nil {
		return fmt.Errorf("exec contain verify: %w", err)
	}
	if code != 0 {
		return fmt.Errorf("contain verify exited %d: %s", code, truncateForErr(out))
	}
	currentPort, err := preflightUpgradeManagedConfig(ctx, env)
	if err != nil {
		return err
	}
	if currentPort != proxyPort {
		return fmt.Errorf("managed proxy port changed during upgrade from %d to %d", proxyPort, currentPort)
	}
	return nil
}

// ensureContainmentMarkerInUnit adds the containment marker to a service unit
// written before the runtime guard existed.
//
// Without this the guard protects only hosts installed after the change, which is
// the failure mode where a release note is true of a fresh install and false of
// every existing one. It edits a single Environment line rather than regenerating
// the unit, so an operator's other adjustments to that file survive.
//
// A missing unit is an error rather than a skip: this command is upgrading a
// containment-managed host, and one without a unit is not in the state the rest of
// the upgrade assumes.
// unitHasActiveContainmentMarker reports whether the unit already carries the
// marker somewhere systemd will actually read it.
//
// A plain substring search is wrong in the unsafe direction. systemd applies
// Environment= only inside [Service], so the same text sitting in [Unit], in
// [Install], or in a comment means nothing at runtime. Treating it as present
// would skip the insertion and leave the host unguarded while the upgrade
// reported success, which is the exact failure this migration exists to fix.
func unitHasActiveContainmentMarker(body, marker string) bool {
	key, value, _ := strings.Cut(marker, "=")
	for _, a := range unitServiceAssignments(body) {
		if a.key == key && a.value == value {
			return true
		}
	}
	return false
}

// upgradeMigrateUnit captures the unit before either migration can write it.
// The restore closure is returned even on a migration error: an atomic writer
// can report a directory-sync failure after its rename has already taken effect.
// Units that need no migration have no restore closure and are never rewritten.
func upgradeMigrateUnit(env *upgradeEnv) (func() error, error) {
	body, info, err := readManagedUnitState(env)
	if err != nil {
		return nil, err
	}
	marker := "Environment=" + config.ContainmentManagedEnvKey + "=" + config.ContainmentManagedEnvValue
	if unitHasActiveContainmentMarker(body, marker) && unitServiceSetsDirective(body, "TimeoutStopSec", "TimeoutSec") {
		return nil, nil
	}
	uid, uidOK := fileOwnerUID(info)
	gid, gidOK := fileOwnerGID(info)
	if runtime.GOOS != "windows" && (!uidOK || !gidOK) {
		return nil, fmt.Errorf("cannot determine service unit ownership for %s; refusing migration", env.unitPath)
	}
	restore := func() error {
		if err := env.writeFile(env.unitPath, []byte(body), info.Mode()); err != nil {
			return fmt.Errorf("write %s: %w", env.unitPath, err)
		}
		var errs []error
		if uidOK && gidOK {
			if err := env.chown(env.unitPath, int(uid), int(gid)); err != nil {
				errs = append(errs, fmt.Errorf("chown %s: %w", env.unitPath, err))
			}
		}
		// chown may clear special permission bits, so restore the mode last.
		if err := env.chmod(env.unitPath, info.Mode()); err != nil {
			errs = append(errs, fmt.Errorf("chmod %s: %w", env.unitPath, err))
		}
		return errors.Join(errs...)
	}
	if err := ensureContainmentMarkerInUnit(env); err != nil {
		return restore, err
	}
	return restore, ensureStopTimeoutInUnit(env)
}

func ensureContainmentMarkerInUnit(env *upgradeEnv) error {
	marker := "Environment=" + config.ContainmentManagedEnvKey + "=" + config.ContainmentManagedEnvValue

	body, err := readManagedUnit(env)
	if err != nil {
		return err
	}
	if unitHasActiveContainmentMarker(body, marker) {
		return nil
	}
	updated, ok := insertServiceDirective(body, marker)
	if !ok {
		return fmt.Errorf("service unit %s has no [Service] section; refusing to guess where the containment marker belongs", env.unitPath)
	}
	if err := env.writeFile(env.unitPath, []byte(updated), modeUnitFile); err != nil {
		return fmt.Errorf("write service unit %s: %w", env.unitPath, err)
	}
	_, _ = fmt.Fprintf(env.out, "  containment marker added to %s\n", env.unitPath)
	return nil
}

// ensureStopTimeoutInUnit gives a unit written before the stop budget existed
// the same TimeoutStopSec a fresh install renders.
//
// Without it the longer budget reaches only new hosts, while every upgraded host
// keeps systemd's 90 s default and can kill the receipt-group close. An operator
// who already chose a stop budget keeps it: TimeoutSec= sets the stop timeout
// too, and either directive active in [Service] means the choice was made. A
// drop-in still overrides the main unit, so nothing here can undo one.
func ensureStopTimeoutInUnit(env *upgradeEnv) error {
	body, err := readManagedUnit(env)
	if err != nil {
		return err
	}
	if unitServiceSetsDirective(body, "TimeoutStopSec", "TimeoutSec") {
		return nil
	}
	directive := fmt.Sprintf("TimeoutStopSec=%d", int64(cliutil.ServiceStopTimeout/time.Second))
	updated, ok := insertServiceDirective(body, directive)
	if !ok {
		return fmt.Errorf("service unit %s has no [Service] section; refusing to guess where the stop timeout belongs", env.unitPath)
	}
	if err := env.writeFile(env.unitPath, []byte(updated), modeUnitFile); err != nil {
		return fmt.Errorf("write service unit %s: %w", env.unitPath, err)
	}
	_, _ = fmt.Fprintf(env.out, "  stop timeout added to %s\n", env.unitPath)
	return nil
}

// readManagedUnit reads the service unit an upgrade is about to edit.
//
// The later write is root-privileged to a path under /etc, so anything that is
// not a plain file is refused first. A symlink here would redirect the write to
// a target of someone else's choosing.
func readManagedUnit(env *upgradeEnv) (string, error) {
	body, _, err := readManagedUnitState(env)
	return body, err
}

func readManagedUnitState(env *upgradeEnv) (string, os.FileInfo, error) {
	info, err := env.lstat(env.unitPath)
	if err != nil {
		return "", nil, fmt.Errorf("inspect service unit %s: %w", env.unitPath, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return "", nil, fmt.Errorf("service unit %s is a symlink; refusing privileged write", env.unitPath)
	}
	if !info.Mode().IsRegular() {
		return "", nil, fmt.Errorf("service unit %s is not a regular file; refusing privileged write", env.unitPath)
	}
	current, err := env.readFile(env.unitPath)
	if err != nil {
		return "", nil, fmt.Errorf("read service unit %s: %w", env.unitPath, err)
	}
	return string(current), info, nil
}

// unitServiceSetsDirective reports whether any of keys has a non-empty
// assignment systemd would apply. systemd ignores an empty timeout assignment
// rather than resetting an earlier one (checked with systemctl show on systemd
// 261), so "TimeoutStopSec=" alone sets nothing and does not undo a prior value.
func unitServiceSetsDirective(body string, keys ...string) bool {
	for _, a := range unitServiceAssignments(body) {
		for _, want := range keys {
			if a.key == want && a.value != "" {
				return true
			}
		}
	}
	return false
}

// unitAssignment is one key=value setting from a unit's [Service] section.
type unitAssignment struct {
	key, value string
}

// unitServiceAssignments returns the [Service] assignments in the order systemd
// reads them.
func unitServiceAssignments(body string) []unitAssignment {
	assignments, _ := scanServiceSection(body)
	return assignments
}

// scanServiceSection reads a unit the way systemd.syntax(7) describes: a line
// ending in a backslash continues onto the next with the backslash replaced by a
// space, comment lines between continued lines are skipped, whitespace around the
// key and value is ignored, and only an uncontinued line can open a section. The
// section name is taken exactly as written, so "[ Service ]" is an unknown
// section, as systemd treats it. It returns the [Service] assignments and the
// index of the first physical line that opens an active [Service] section, or -1.
//
// Detection and insertion share this one scan. Reading physical lines instead
// would take the tail of a continued Environment= value for a directive, or
// insert after a "[Service]" that systemd reads as part of the previous value.
func scanServiceSection(body string) ([]unitAssignment, int) {
	var out []unitAssignment
	header := -1
	section := ""
	logical := ""
	continuing := false
	bomSeen := false
	for index, raw := range strings.Split(body, "\n") {
		// systemd's config_parse() skips the first UTF-8 BOM at a line's start,
		// even when earlier lines had no BOM:
		// https://github.com/systemd/systemd/blob/v261/src/shared/conf-parser.c
		// Keep the original bytes and physical line index for insertion.
		if !bomSeen && strings.HasPrefix(raw, "\ufeff") {
			raw = strings.TrimPrefix(raw, "\ufeff")
			bomSeen = true
		}
		line := strings.TrimSpace(raw)
		if line == "" && !continuing {
			continue
		}
		if strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if !continuing && strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = line[1 : len(line)-1]
			if section == "Service" && header < 0 {
				header = index
			}
			continue
		}
		if strings.HasSuffix(line, "\\") {
			logical += strings.TrimSuffix(line, "\\") + " "
			continuing = true
			continue
		}
		logical += line
		continuing = false
		out = appendServiceAssignment(out, section, logical)
		logical = ""
	}
	// A continuation still open at the end of the file is applied as read.
	return appendServiceAssignment(out, section, strings.TrimSpace(logical)), header
}

func appendServiceAssignment(out []unitAssignment, section, logical string) []unitAssignment {
	if section != "Service" {
		return out
	}
	key, value, found := strings.Cut(logical, "=")
	if !found {
		return out
	}
	return append(out, unitAssignment{key: strings.TrimSpace(key), value: strings.TrimSpace(value)})
}

// insertServiceDirective places line directly after the first header that
// systemd reads as opening [Service], and reports false when there is none.
func insertServiceDirective(body, line string) (string, bool) {
	_, header := scanServiceSection(body)
	if header < 0 {
		return body, false
	}
	lines := strings.Split(body, "\n")
	out := make([]string, 0, len(lines)+1)
	out = append(out, lines[:header+1]...)
	out = append(out, line)
	out = append(out, lines[header+1:]...)
	return strings.Join(out, "\n"), true
}

// preflightUpgradeManagedConfig proves that the managed config remains valid
// for both the deployed runtime binary and the containment service sandbox.
// It intentionally runs only after runUpgrade verified the deployed binary's
// integrity pin, because this invokes that binary as root.
func preflightUpgradeManagedConfig(ctx context.Context, env *upgradeEnv) (int, error) {
	configPath := filepath.Clean(env.configPath)
	data, err := env.readFile(configPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			if port, portErr := installedProxyPort(env.readFile, env.nftRulesPath); portErr == nil {
				return 0, fmt.Errorf("read managed config %s: %w; %s", configPath, err, missingConfigRemedy(port))
			}
		}
		return 0, fmt.Errorf("read managed config %s: %w", configPath, err)
	}
	port, err := installedProxyPort(env.readFile, env.nftRulesPath)
	if err != nil {
		return 0, err
	}
	if _, err := containServiceReadOnlyPaths(data, port); err != nil {
		return 0, fmt.Errorf("validate managed config %s for containment: %w", configPath, err)
	}
	// An upgrade replaces the binary, not the installed namespace or its
	// forwarder. A valid listener on a different port would strand the tools.
	var cfg struct {
		FetchProxy struct {
			Listen string `yaml:"listen"`
		} `yaml:"fetch_proxy"`
	}
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return 0, fmt.Errorf("read managed listener in %s: %w", configPath, err)
	}
	if configured := configuredProxyPort(cfg.FetchProxy.Listen, port); configured != port {
		return 0, fmt.Errorf("fetch_proxy.listen in %s uses port %d but containment uses %d. Restore the matching listener before upgrading", configPath, configured, port)
	}

	binaryHashBefore, err := env.hashFile(env.pipelockTarget)
	if err != nil {
		return 0, fmt.Errorf("hash deployed binary before config check: %w", err)
	}
	out, code, err := env.runCmd(ctx, env.pipelockTarget, "check", "--config", configPath)
	if err != nil {
		return 0, fmt.Errorf("run deployed binary config check for %s: %w", configPath, err)
	}
	if code != 0 {
		detail := strings.TrimSpace(out)
		if detail == "" {
			detail = fmt.Sprintf("pipelock check exited %d", code)
		}
		return 0, fmt.Errorf("deployed binary rejected managed config %s: %s", configPath, oneLine(detail))
	}
	binaryHashAfter, err := env.hashFile(env.pipelockTarget)
	if err != nil {
		return 0, fmt.Errorf("hash deployed binary after config check: %w", err)
	}
	if binaryHashAfter != binaryHashBefore {
		return 0, errors.New("deployed binary changed during managed config check")
	}
	// The config gets the same treatment as the binary above. Two separate
	// things inspected this file, the containment validator on bytes already in
	// memory and the deployed binary on the path, so a config that changed in
	// between would mean neither verdict describes the file the service is
	// about to load. Comparing the bytes does not make the sequence atomic, but
	// it turns a silent disagreement into a refusal.
	dataAfter, err := env.readFile(configPath)
	if err != nil {
		return 0, fmt.Errorf("re-read managed config %s after config check: %w", configPath, err)
	}
	if !bytes.Equal(dataAfter, data) {
		return 0, fmt.Errorf("managed config %s changed during its own validation; refusing to upgrade against a config neither check describes", configPath)
	}
	return port, nil
}

// upgradeCopyFile copies src to dst preserving the source permissions. It
// backs the deployed binary up before replacement and restores it on rollback.
func upgradeCopyFile(env *upgradeEnv, src, dst string) error {
	data, err := env.readFile(src)
	if err != nil {
		return fmt.Errorf("read %s: %w", src, err)
	}
	info, err := env.stat(src)
	if err != nil {
		return fmt.Errorf("stat %s: %w", src, err)
	}
	if err := env.writeFile(dst, data, info.Mode().Perm()); err != nil {
		return fmt.Errorf("write %s: %w", dst, err)
	}
	return nil
}
