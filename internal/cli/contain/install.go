// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package contain

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"

	"github.com/luckyPipewrench/pipelock/internal/cliutil"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/evidencename"
	"github.com/luckyPipewrench/pipelock/internal/serviceenv"
)

// installOpts collects the flag-derived state for runInstall. Mirrored as
// fields on installEnv so the step functions can read them without holding
// a reference to the flag layer.
type installOpts struct {
	replaceProxyUsers    []string
	stopUserProxy        bool
	takeUserProxyAddress string
	dryRun               bool
	operatorUser         string
	grantOperatorLogRead bool
	proxyPort            int
	pipelockBinary       string
	configSource         string
}

var containUsernamePattern = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)

// Test seams keep the command-level host preflight load-bearing: an
// unsupported host must fail before an install environment is constructed.
var (
	requireContainInstallPrivilege = requireContainPrivilege
	requireContainInstallHost      = requireContainHost
	newContainInstallEnv           = defaultInstallEnv
)

// containToolNameRegex is the shared regex that both plk-launch and the plk
// meta-wrapper enforce on operator-supplied tool names. Keeping a single
// source of truth prevents the two wrappers from drifting and letting a name
// through one layer that the other rejects. The regex is rendered as a bash
// =~ pattern in both scripts.
const containToolNameRegex = "^[a-z0-9][a-z0-9_-]{0,30}$"

// installCmd builds the `pipelock contain install` cobra command.
func installCmd() *cobra.Command {
	var opts installOpts

	cmd := &cobra.Command{
		Use:   "install",
		Short: "Set up the Pipelock system service and a private network for registered tools",
		Long: `Set up managed tool launches on this Linux host.

Creates the pipelock-proxy and pipelock-agent system users and installs a
system service, nftables owner-match rules, wrapper scripts, a sudoers
entry and the combined CA bundle.

With filesystem enforcement, registered tools can start only if the
operator's home and its resolved path are under /home or /root. A fresh
install enables this restriction when the mode is omitted. Check the
preview for the account you selected with --operator-user.

If the system service runs or would start under a different account, name
that account with --replace-proxy-user. This also applies when the service
is stopped. Use --dry-run to see which accounts would change.

The system service runs independently of user logins. If the operator
also runs Pipelock as a user service (systemctl --user), setup leaves it
running unless you pass --stop-user-proxy. To use its saved login address,
pass --take-user-proxy-address with the address shown in the preview.
Stopping the service and using its address need separate permissions.
Login settings stay in place. After a restart, either service can take
the address first. Clients may use the other service's policy and activity
log. To keep both services, give the system service a different listen
port and set --proxy-port to match.

If --config points the recorder into the operator's home, earlier receipts
stay there. Check /var/lib/pipelock/recorder separately for decisions
made by the system service, including during a failed setup. On first
setup, an empty system recorder keeps v3 if the original recorder uses it
and flight_recorder.receipt_format is unset.

Use --grant-operator-log-read only if the operator should see requests from
every user of the system proxy. It lets the operator list filenames in the
managed logs directory and read the current activity log. A repair without
this flag leaves existing grants for the same operator in place.

Run as root. If a step fails, install runs the undo steps in reverse order.
Check the output for files that still belong to a removed account and for
ownership changes kept so the previous service can restart.

Setup saves the installed binary's SHA-256 hash in
/etc/pipelock/integrity/binary-pin.sha256. Run pipelock contain verify as root
to check both the installed file and the running service against that hash.

Run the preview as root so it can read the firewall rules. With --dry-run,
exit 0 means the plan was printed. Check [REQUIRED] for permissions still
needed and [DEFERRED] for checks left to installation.

Exit codes:
  0  Steps applied, already in place, or preview printed.
  1  A step failed. If an undo also failed, the error names it.
     Check the reported paths before retrying the install.
  2  A prerequisite or permission is missing, or the configuration is invalid.`,
		SilenceUsage:  true,
		SilenceErrors: true,
		Args:          cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := validatePort(opts.proxyPort); err != nil {
				return cliutil.ExitCodeError(cliutil.ExitConfig, err)
			}
			if !opts.dryRun {
				if err := requireContainInstallPrivilege("install"); err != nil {
					return cliutil.ExitCodeError(cliutil.ExitConfig, err)
				}
			}
			// Linux previews can print a plan without controlling the host.
			// Elsewhere, an operator name or elevated privileges cannot help.
			if !opts.dryRun || runtime.GOOS != "linux" {
				if err := requireContainInstallHost(); err != nil {
					return cliutil.ExitCodeError(cliutil.ExitConfig, err)
				}
			}
			env := newContainInstallEnv(cmd.OutOrStdout())
			if opts.operatorUser != "" {
				env.operatorUser = opts.operatorUser
			}
			env.proxyPort = opts.proxyPort
			env.pipelockBinary = opts.pipelockBinary
			return runInstall(cmd.Context(), env, opts)
		},
	}

	cmd.Flags().BoolVar(&opts.dryRun, "dry-run", false, "print the planned steps without mutating state")
	cmd.Flags().BoolVar(&opts.grantOperatorLogRead, "grant-operator-log-read", false, "let the selected operator read the system proxy's current activity log for all users")
	cmd.Flags().StringVar(&opts.operatorUser, "operator-user", "", "operator user the pipelock-agent wrappers run from (default: $SUDO_USER)")
	cmd.Flags().IntVar(&opts.proxyPort, "proxy-port", defaultProxyPort, "proxy port for the agent namespace and wrappers (must match fetch_proxy.listen)")
	cmd.Flags().StringVar(&opts.pipelockBinary, "pipelock-binary", "", "file to install and pin (defaults to this binary). The installer you start controls service changes")
	cmd.Flags().StringVar(&opts.configSource, "config", "", "source pipelock.yaml to copy to /etc/pipelock/pipelock.yaml")
	cmd.Flags().StringArrayVar(&opts.replaceProxyUsers, "replace-proxy-user", nil, "allow replacement of this system service account (name or UID, repeat for distinct accounts)")
	cmd.Flags().BoolVar(&opts.stopUserProxy, "stop-user-proxy", false, "stop the operator's running Pipelock user service without changing login settings")
	cmd.Flags().StringVar(&opts.takeUserProxyAddress, "take-user-proxy-address", "", "let the system service use the user service's login address shown in the preview")

	return cmd
}

// systemctlActive is the literal systemd-reports-active state. Extracted
// because the install + verify code both compare against it and goconst
// flags repeated string literals.
const (
	systemctlActive   = "active"
	systemctlInactive = "inactive"
	systemctlEnabled  = "enabled"
)

// runInstall is the runtime entry point. Separated from installCmd so tests
// can drive it directly with a fake installEnv.
//
// Preconditions (operator-user resolvable, --config file readable, source
// binary readable) are checked BEFORE the step loop so they exit
// ExitConfig. The cobra RunE handler is responsible for the os.Geteuid
// root check; this function trusts its caller.
func runInstall(ctx context.Context, env *installEnv, opts installOpts) error {
	if ctx == nil {
		ctx = context.Background()
	}
	env.archivedBackups = make(map[string][]string)
	env.serviceBinaryChanged = false
	env.serviceConfigChanged = false
	env.serviceFilesChanged = false
	env.serviceUnitChanged = false
	env.serviceIdentityChanged = false
	env.plannedProxyListen = ""
	env.installServiceWasActive = false
	env.installServiceStateKnown = false
	env.previousProxyUID = ""
	env.previousServiceUID = ""
	env.previousAuditLog = ""
	env.previousRecorderDir = ""
	env.newSystemService = false
	env.sourceRecorderDir = ""
	env.receiptFormat = ""
	env.serviceAuditLog = ""
	env.recorderConfigured = false
	env.grantOperatorLogRead = opts.grantOperatorLogRead
	env.serviceReadOnlyPaths = nil
	if opts.operatorUser != "" {
		env.operatorUser = opts.operatorUser
	}

	if env.operatorUser == "" && opts.operatorUser == "" {
		return cliutil.ExitCodeError(cliutil.ExitConfig,
			errors.New("operator user not set; rerun via sudo (SUDO_USER) or pass --operator-user"))
	}
	if err := validateContainUsername("operator user", env.operatorUser); err != nil {
		return cliutil.ExitCodeError(cliutil.ExitConfig, err)
	}
	if _, err := env.lookupUser(env.operatorUser); err != nil {
		return cliutil.ExitCodeError(cliutil.ExitConfig, fmt.Errorf("lookup operator user %s: %w", env.operatorUser, err))
	}
	if opts.configSource != "" {
		// Both preview and staging resolve config-relative paths against this
		// directory before comparing them with the operator's absolute home.
		source, err := filepath.Abs(opts.configSource)
		if err != nil {
			return cliutil.ExitCodeError(cliutil.ExitConfig, fmt.Errorf("resolve --config %q: %w", opts.configSource, err))
		}
		opts.configSource = source
		if info, err := env.stat(opts.configSource); err != nil {
			return cliutil.ExitCodeError(cliutil.ExitConfig, fmt.Errorf("--config %q: %w", opts.configSource, err))
		} else if info.IsDir() {
			return cliutil.ExitCodeError(cliutil.ExitConfig, fmt.Errorf("--config %q is a directory", opts.configSource))
		}
	}

	// Resolve --pipelock-binary defaults early. If not supplied, use the
	// currently-running binary path; that's the only safe TOFU source
	// because the operator just invoked it as root.
	if env.pipelockBinary == "" {
		self, err := env.selfPath()
		if err != nil {
			return cliutil.ExitCodeError(cliutil.ExitConfig, fmt.Errorf("locate pipelock binary: %w", err))
		}
		env.pipelockBinary = filepath.Clean(self)
	} else {
		env.pipelockBinary = filepath.Clean(env.pipelockBinary)
	}
	if info, err := env.stat(env.pipelockBinary); err != nil {
		return cliutil.ExitCodeError(cliutil.ExitConfig, fmt.Errorf("--pipelock-binary %q: %w", env.pipelockBinary, err))
	} else if info.IsDir() {
		return cliutil.ExitCodeError(cliutil.ExitConfig, fmt.Errorf("--pipelock-binary %q is a directory", env.pipelockBinary))
	}

	steps := installSteps(opts)
	// The write-path check below reports unreadable data as deferred for
	// an unprivileged preview. The shared host checks cover the config path.
	if opts.dryRun {
		if _, err := inspectInstallDir(env, env.dataDir); err != nil && (installEnvIsRoot(env) || !errors.Is(err, fs.ErrPermission)) {
			return cliutil.ExitCodeError(cliutil.ExitConfig, fmt.Errorf("check managed data directory: %w", err))
		}
	}
	// Check the source before users, directories, or migration artifacts can
	// change. The staged candidate is checked again before promotion.
	target, err := pipelockConfigPreflightTargetFor(env, opts, true)
	if err != nil {
		return cliutil.ExitCodeError(cliutil.ExitConfig, err)
	}
	if target.missingManaged {
		// Reuse the existing missing-config diagnostic before creating users
		// or directories for a service that cannot start.
		return cliutil.ExitCodeError(cliutil.ExitConfig, missingManagedPipelockConfigError(target.unitPath))
	}
	if err := requireContainForwardProxy(env, target.checkPath, target.checkPath, opts, true); err != nil {
		return cliutil.ExitCodeError(cliutil.ExitConfig, err)
	}
	if err := preflightInstallNFTRules(ctx, env, target.checkPath); err != nil {
		if !opts.dryRun {
			err = errors.Join(err, revokeInstallRefusalDoorways(ctx, env, target.checkPath))
		} else if !installEnvIsRoot(env) {
			err = fmt.Errorf("%w\nPreview stopped before checking proxy changes. "+
				"If access to the firewall rules was denied, repeat the preview as root with --dry-run and the same operator and settings", err)
		}
		return cliutil.ExitCodeError(cliutil.ExitConfig, err)
	}

	if err := errors.Join(checkSystemProxyChange(ctx, env, opts, true), checkUserProxyChange(ctx, env, opts, true)); err != nil {
		return cliutil.ExitCodeError(cliutil.ExitConfig, err)
	}
	if opts.dryRun {
		if err := dryRunHostPreflight(ctx, env, opts); err != nil {
			return cliutil.ExitCodeError(cliutil.ExitConfig, err)
		}
		if err := preflightPipelockConfig(ctx, env, opts, true); err != nil {
			return cliutil.ExitCodeError(cliutil.ExitConfig, err)
		}
		printPlan(env.out, "pipelock contain install — planned steps:", steps)
		printInstallEvidence(env)
		if opts.grantOperatorLogRead {
			_, _ = fmt.Fprintf(env.out, "After startup, grant %q permission to list %q and read all users' activity in %q.\n", env.operatorUser, env.logsDir(), env.serviceAuditLog)
		} else {
			_, _ = fmt.Fprintf(env.out, "No new activity log access for %q. Existing grants for the same operator stay in place.\n", env.operatorUser)
		}
		return nil
	}

	_, _ = fmt.Fprintln(env.out, "pipelock contain install")
	err = runInstallSteps(ctx, env, steps)
	if err != nil {
		// The new service may have handled a request before rollback.
		if env.recorderConfigured && env.sourceRecorderDir != "" {
			_, _ = fmt.Fprintln(env.out, "  If the system service handled requests during setup, check both histories.")
			printRecorderLocations(env)
		}
		return cliutil.ExitCodeError(cliutil.ExitGeneral, err)
	}
	_, _ = fmt.Fprintf(env.out, "install complete — run `%s` as root to check the installation and running service.\n", verifyCommandForPort(env.proxyPort))
	printPostInstallNextActions(env)
	return nil
}

// dryRunHostPreflight runs every read-only step 1 check, so a dry run refuses
// the same missing prerequisites (certutil, an agent tool, required binaries)
// that the real install refuses before it changes the host. A dry run that is
// not root defers a check it cannot read. A command its PATH cannot find is
// deferred only when a sudo secure_path directory cannot be searched; a
// command absent from both is refused. The privileged install repeats a
// deferred check. A root dry run refuses every failure.
func dryRunHostPreflight(ctx context.Context, env *installEnv, opts installOpts) error {
	root := installEnvIsRoot(env)
	for _, check := range hostPreflightChecks(ctx, env, opts) {
		err := check()
		if err == nil {
			continue
		}
		// A root dry run sees what the install sees, so every failure refuses.
		if !root && errors.Is(err, fs.ErrPermission) {
			_, _ = fmt.Fprintf(env.out, "[DEFERRED] host preflight: %v; the privileged install checks it before changing the host\n", err)
			continue
		}
		if !root && errors.Is(err, exec.ErrNotFound) {
			found, lookErr := privilegedInstallCommand(env, err)
			if found {
				continue
			}
			if errors.Is(lookErr, fs.ErrPermission) {
				_, _ = fmt.Fprintf(env.out, "[DEFERRED] host preflight: %v; a secure_path directory could not be searched, so the privileged install looks it up again before changing the host\n", err)
				continue
			}
		}
		return fmt.Errorf("preflight: %w", err)
	}
	return nil
}

// installCommandSearchDirs is the default secure_path from sudoers(5). sudo
// resets PATH to it for the privileged install. A non-root dry run has to
// look here itself: its own PATH often omits the sbin directories, and a miss
// on that PATH is not proof the command is absent.
var installCommandSearchDirs = []string{
	"/usr/local/sbin",
	"/usr/local/bin",
	"/usr/sbin",
	"/usr/bin",
	"/sbin",
	"/bin",
}

// privilegedInstallCommand reports whether the command named by a LookPath
// failure exists and is executable somewhere on installCommandSearchDirs.
// A permission error is returned only when no candidate was usable and at
// least one directory could not be searched.
func privilegedInstallCommand(env *installEnv, lookErr error) (bool, error) {
	var execErr *exec.Error
	if !errors.As(lookErr, &execErr) || execErr.Name == "" || strings.ContainsAny(execErr.Name, `/\`) {
		return false, lookErr
	}
	stat := os.Stat
	if env != nil && env.stat != nil {
		stat = env.stat
	}
	var denied error
	for _, dir := range installCommandSearchDirs {
		info, statErr := stat(filepath.Join(dir, execErr.Name))
		if statErr != nil {
			if errors.Is(statErr, fs.ErrPermission) && denied == nil {
				denied = statErr
			}
			continue
		}
		if info.Mode().IsRegular() && info.Mode().Perm()&0o111 != 0 {
			return true, nil
		}
	}
	if denied != nil {
		return false, denied
	}
	return false, nil
}

// lookupCauseError keeps a package-specific message while carrying the
// original lookup failure, so a dry run can still resolve the command on
// sudo's secure_path. The message is unchanged from the display error.
type lookupCauseError struct {
	display error
	cause   error
}

func (e lookupCauseError) Error() string   { return e.display.Error() }
func (e lookupCauseError) Unwrap() []error { return []error{e.display, e.cause} }

func installEnvIsRoot(env *installEnv) bool {
	if env.euid != nil {
		return env.euid() == 0
	}
	return os.Geteuid() == 0
}

// runInstallSteps holds the existing reconcile lock across config promotion,
// doorway replacement, nft application and rollback. A narrower nft-only lock
// allowed a timer to restore a grant from a snapshot taken before promotion.
func runInstallSteps(ctx context.Context, env *installEnv, steps []step) error {
	run := func() error {
		env.policySnapshot = &containmentPolicySnapshot{}
		env.preservePriorBackups = true
		defer func() {
			env.policySnapshot = nil
			env.preservePriorBackups = false
		}()
		_, err := runSteps(ctx, env, env.out, steps)
		return err
	}
	if env.reconcileLockPath == "" {
		return run()
	}
	if err := ensureNFTRulesDirSafe(env); err != nil {
		return err
	}
	lock := env.lockFn
	if lock == nil {
		lock = withContainmentReconcileLock
	}
	return lock(env.reconcileLockPath, func() error {
		env.reconcileLockHeld = true
		defer func() { env.reconcileLockHeld = false }()
		return run()
	})
}

// printPostInstallNextActions emits a next-actions block after a successful
// install. The block tells the operator how to register their first agent
// tool, where to find evidence/receipts, and warns about sudo secure_path
// if /usr/local/bin is not included.
func printPostInstallNextActions(env *installEnv) {
	_, _ = fmt.Fprintln(env.out, "")
	_, _ = fmt.Fprintln(env.out, "Next steps:")

	// 1. sudo secure_path check: if /usr/local/bin is not in sudo's
	// secure_path the operator gets "command not found" when running
	// `sudo pipelock ...`. Emit guidance rather than silently editing sudoers.
	if warning := checkSudoSecurePath(env); warning != "" {
		_, _ = fmt.Fprintln(env.out, warning)
	}

	// 2. Agent tool registration guidance.
	_, _ = fmt.Fprintf(env.out, "  - Register your first agent tool:\n")
	_, _ = fmt.Fprintf(env.out, "      sudo pipelock contain add-tool <name> --target /path/to/<tool>\n")
	_, _ = fmt.Fprintf(env.out, "    Then wrap the agent with:\n")
	_, _ = fmt.Fprintf(env.out, "      plk-<name> [args...]\n")

	printInstallEvidence(env)
}

// Report settings from the checked configuration. Setup does not run an
// evidence check or change the directory in an existing user timer.
func printInstallEvidence(env *installEnv) {
	_, _ = fmt.Fprintln(env.out, "  System service configuration")
	if env.serviceAuditLog == "" {
		_, _ = fmt.Fprintln(env.out, "    logs:     no file output")
	} else {
		_, _ = fmt.Fprintf(env.out, "    logs:     %q\n", env.serviceAuditLog)
	}
	if !env.recorderConfigured {
		_, _ = fmt.Fprintln(env.out, "    receipts: off (flight recorder disabled or no directory configured)")
		return
	}
	printRecorderLocations(env)
	_, _ = fmt.Fprintln(env.out, "    Any evidence timer installed by 'pipelock init' keeps its original directory.")
	_, _ = fmt.Fprintln(env.out, "    Check the system recorder separately if the directories differ.")
}

func printRecorderLocations(env *installEnv) {
	_, _ = fmt.Fprintf(env.out, "    receipts: %s\n", env.recorderDir())
	if env.receiptFormat != "" {
		_, _ = fmt.Fprintf(env.out, "    System service receipt format: %s\n", env.receiptFormat)
	}
	if env.sourceRecorderDir == "" {
		return
	}
	_, _ = fmt.Fprintf(env.out, "    Earlier receipts stay in %q. Setup leaves the histories separate.\n", env.sourceRecorderDir)
	if !filepath.IsAbs(env.sourceRecorderDir) {
		_, _ = fmt.Fprintln(env.out, "    Resolve a relative path from the original proxy's working directory.")
	}
}

// checkSudoSecurePath runs `sudo -V` and checks whether /usr/local/bin is in
// the effective secure_path. Returns a warning string if missing, or "" if
// present or undetectable. Never errors fatally -- this is advisory guidance,
// not a gate.
func checkSudoSecurePath(env *installEnv) string {
	// Try `sudo -V 2>&1` and look for "Value to override ... secure_path"
	// or the "Default value for ... secure_path" line.
	out, code, err := env.runCmd(context.Background(), "sudo", "-V")
	if err != nil || code != 0 {
		return ""
	}
	for _, line := range strings.Split(out, "\n") {
		trimmed := strings.TrimSpace(line)
		if !strings.Contains(trimmed, "secure_path") {
			continue
		}
		// The line looks like:
		//   Value to override user supplied: secure_path = /sbin:/bin:/usr/sbin:/usr/bin
		if idx := strings.Index(trimmed, "="); idx >= 0 {
			pathVal := strings.TrimSpace(trimmed[idx+1:])
			if containsPathEntry(pathVal, "/usr/local/bin") {
				return ""
			}
			return fmt.Sprintf("  - WARNING: sudo secure_path does not include /usr/local/bin.\n"+
				"    `sudo pipelock ...` may report 'command not found'.\n"+
				"    Fix: add /usr/local/bin to secure_path in /etc/sudoers, or create\n"+
				"    /etc/sudoers.d/99-local-bin with:\n"+
				"      Defaults secure_path=\"%s:/usr/local/bin\"", pathVal)
		}
	}
	return ""
}

// containsPathEntry checks whether a colon-separated PATH string contains
// the given directory entry.
func containsPathEntry(pathList, entry string) bool {
	for _, p := range filepath.SplitList(pathList) {
		if p == entry {
			return true
		}
	}
	return false
}

func validateContainUsername(label, name string) error {
	if !containUsernamePattern.MatchString(name) {
		return fmt.Errorf("invalid %s %q (expected Linux username [a-z_][a-z0-9_-]{0,31})", label, name)
	}
	return nil
}

// installSteps returns the ordered step list for install. Order is
// load-bearing:
//
//   - Users created before anything that chown's to them.
//   - Config/data dirs before the service unit (the unit references them).
//   - Binary installed before the integrity pin (we hash what we'll run).
//   - Pipelock service running before the CA export (the export uses the
//     running instance's state).
//   - Combined CA built before nft rules (nft enforcement makes pipelock-agent's
//     first invocation fail without a CA to validate TLS).
//   - Wrappers + sudoers last (operators only exercise them once the
//     boundary is enforceable).
func installSteps(opts installOpts) []step {
	return []step{
		stepPreflight(opts),
		stepCreateUser(true),  // proxy
		stepCreateUser(false), // agent
		stepCreateViewerUser(),
		// /etc/pipelock must be traversable by pipelock-agent so the wrappers
		// can reach /etc/pipelock/{ca.pem,combined-ca.pem,contain/tools.list}.
		// /var/lib/pipelock holds capture data and stays pipelock-proxy-private.
		stepCreateConfigDir(),
		stepCreateDir("data", func(e *installEnv) string { return e.dataDir }, modeDirPrivate),
		stepStagePipelockConfig(opts),
		stepPreflightPipelockConfig(opts),
		stepPromotePipelockConfig(opts),
		stepRepairManagedConfigMode(),
		stepChownToProxy("config", func(e *installEnv) string { return e.configDir }),
		stepChownToProxy("data", func(e *installEnv) string { return e.dataDir }),
		// Prepare the log directory even when the operator won't read it.
		// The service creates the log file later during startup.
		stepGrantEvidenceACLs(),
		stepInstallPipelockBinary(),
		stepWriteIntegrityPin(),
		stepStopUserService(opts),
		stepWriteSystemUnit(opts),
		stepEnableSystemUnit(),
		stepExportPipelockCA(),
		stepWriteCombinedCABundle(),
		stepInstallNetworkNamespace(),
		// Publishes declared agent listeners to their operators. After the
		// namespace step so the relay's JoinsNamespaceOf= target exists.
		stepInstallPublishedServices(nil),
		// Browsers do not consume the CA environment exported by plk-launch.
		// Establish their per-user trust before containment can report ready.
		stepEstablishBrowserCATrust(),
		stepInstallNFTRules(),
		// Resolves env.displayEnabled/displayNumber before either launch
		// wrapper renders, so the wrappers bind the display socket that
		// private /tmp would otherwise hide.
		stepProvisionDisplay(),
		stepProvisionViewer(),
		stepWriteToolsList(),
		stepWriteCredentialGuard(),
		// undici shim must exist before the launch wrapper / profile script
		// activate NODE_OPTIONS=--require, otherwise every node invocation
		// would fail on a missing module.
		stepWriteUndiciShim(),
		stepWriteLaunchWrapper(),
		stepWriteContainedLaunchWrapper(),
		stepWriteMetaWrapper(),
		stepWriteToolWrappers(),
		stepWriteUtilityWrappers(),
		stepWriteProfileScript(),
		stepWriteAgentToolConfigs(),
		// Chromium launch default for every contained agent that drives a browser
		// through agent-browser. Its ownership record lives under configDir.
		stepWriteAgentBrowserDefaults(),
		stepWriteWrapperInventory(),
		stepInstallSudoers(),
		stepWaitPipelockReady(),
	}
}

// stepWriteContainedLaunchWrapper writes the root-owned boundary that places
// interactive plk-* launches in Pipelock's private network namespace before
// it drops to the agent identity. Keeping namespace selection outside
// plk-launch prevents an agent process from choosing the host namespace.
func stepWriteContainedLaunchWrapper() step {
	return step{
		name: "write-plk-contained-launch",
		desc: "write /usr/local/bin/plk-contained-launch (places agent tools in the private network namespace)",
		apply: func(_ context.Context, env *installEnv) (bool, error) {
			path := filepath.Join(env.wrapperDir, "plk-contained-launch")
			body := renderContainedLaunchWrapper(env)
			if existing, err := env.readFile(path); err == nil && string(existing) == body {
				_ = env.chmod(path, modeWrapperExec)
				return false, nil
			}
			if err := backupAndWrite(env, path, []byte(body), modeWrapperExec); err != nil {
				return false, err
			}
			return true, nil
		},
		undo: func(_ context.Context, env *installEnv) error {
			return restoreBackup(env, filepath.Join(env.wrapperDir, "plk-contained-launch"))
		},
	}
}

// expandEnvironmentFlag returns the --expand-environment=no flag only when the
// installed systemd understands it (254 and newer). A zero version means
// detection did not run, and the flag is omitted rather than guessed: omitting
// it costs a shell expansion the launcher does not rely on, while emitting it
// on an older systemd breaks every contained launch.
func expandEnvironmentFlag(env *installEnv) string {
	if env != nil && env.systemdVersion >= systemdExpandEnvironmentMinVersion {
		return " --expand-environment=no"
	}
	return ""
}

// systemdExpandEnvironmentMinVersion is the first systemd release that accepts
// systemd-run --expand-environment. It matches the private-temp probe's gate.
const systemdExpandEnvironmentMinVersion = 254

// Absolute helper paths and a pinned PATH for the root-executed contained
// launcher. These are the standard locations on the Linux distributions
// containment supports; the script is refused by its own root check if it is
// ever invoked somewhere these do not exist, which fails closed.
const (
	rootHelperPATH       = "/usr/sbin:/usr/bin:/sbin:/bin"
	containIDPath        = "/usr/bin/id"
	containSystemctlPath = "/usr/bin/systemctl"
)

// displayBindProperty returns the systemd-run --property=BindReadOnlyPaths
// argument that exposes the managed display's Unix socket inside an
// otherwise-private /tmp, or "" when no display is configured. This wrapper
// is a static script rendered once at install time, so unlike `contain run`
// (which resolves DISPLAY per invocation, honoring a live operator override)
// it can only bind the socket for the CONFIGURED managed display; an
// operator DISPLAY set only in their own shell is not visible here and is
// not bound.
func displayBindProperty(env *installEnv) string {
	if !env.displayEnabled {
		return ""
	}
	socket, ok := localDisplaySocket(displayName(env.displayNumber))
	if !ok {
		return ""
	}
	return " --property=BindReadOnlyPaths=" + socket
}

func renderContainedLaunchWrapper(env *installEnv) string {
	anchor := filepath.Base(env.networkNamespaceUnitPath)
	launcher := filepath.Join(env.wrapperDir, "plk-launch")
	pinned := shellQuote(env.pipelockTarget)
	agent := shellQuote(env.agentUserName)
	expand := ""
	if flag := strings.TrimSpace(expandEnvironmentFlag(env)); flag != "" {
		expand = "  " + flag + "\n"
	}
	runtimeProperties := make([]string, 0, len(runtimeSocketProperties()))
	for _, property := range runtimeSocketProperties() {
		runtimeProperties = append(runtimeProperties, "  --property="+property)
	}
	return strings.Join([]string{
		shebangBash(env),
		"# Managed by `pipelock contain install`. Edits are clobbered on next install.",
		"set -euo pipefail",
		"",
		// sudoers runs this script as ROOT, so every helper it invokes must be
		// resolved from a path the caller cannot influence. A bare `systemctl`
		// or `id` is looked up through PATH, and on a host whose sudo rule does
		// not set secure_path the caller supplies that PATH: dropping a fake
		// `systemctl` earlier in it executes arbitrary code as root, before
		// systemd-run ever drops privileges. Pin PATH and call both helpers by
		// absolute path so neither lookup is attacker-controlled.
		`PATH=` + shellQuote(rootHelperPATH),
		`export PATH`,
		`if [[ "$(` + containIDPath + ` -u)" != "0" ]]; then`,
		`    echo "plk-contained-launch: must run through the installed plk wrapper" >&2`,
		`    exit 1`,
		`fi`,
		`if ! ` + containSystemctlPath + ` is-active --quiet ` + shellQuote(anchor) + `; then`,
		`    echo "plk-contained-launch: the contained network namespace is inactive; run pipelock contain install" >&2`,
		`    exit 1`,
		`fi`,
		// Filesystem properties are computed at launch. Command substitution
		// under set -e aborts when the helper fails; a process substitution
		// would not. The pinned binary is the one install placed, never PATH.
		`launch_properties="$(` + pinned + ` contain launch-properties --agent-user ` + agent + `)" || exit 1`,
		`property_args=()`,
		`runtime_protect_home=''`,
		`if [[ -n "${launch_properties}" ]]; then`,
		`  while IFS= read -r line || [[ -n "${line}" ]]; do`,
		`    [[ -z "${line}" ]] && continue`,
		`    property_args+=("--property=${line}")`,
		`    [[ "${line}" != '` + protectHomeTmpfsProperty + `' ]] || runtime_protect_home=tmpfs`,
		`  done <<< "${launch_properties}"`,
		`fi`,
		`systemd_args=(`,
		`  --wait`,
		`  --collect`,
		`  --service-type=exec`,
		`  --setenv=` + runtimeProtectHomeEnv + `="${runtime_protect_home}"`,
		strings.TrimRight(expand, "\n"),
		`  --property=PrivateTmp=true`,
		`  --property=PrivateNetwork=true`,
		strings.Join(runtimeProperties, "\n"),
		`  --property=JoinsNamespaceOf=` + shellQuote(anchor),
		`)`,
		`if ((${#property_args[@]} > 0)); then`,
		`  systemd_args+=("${property_args[@]}")`,
		`fi`,
		`systemd_args+=(`,
		`  --uid=` + agent,
		`  --gid=` + agent,
		`  --working-directory=` + shellQuote(env.agentHome),
		`  --pipe`,
		`  --pty`,
		`  --`,
		`  ` + shellQuote(launcher),
		`)`,
		`exec /usr/bin/systemd-run "${systemd_args[@]}" "$@"`,
		"",
	}, "\n")
}

func stepWaitPipelockReady() step {
	return step{
		name: "wait-pipelock-ready",
		desc: "confirm the installed proxy is accepting connections before declaring success",
		apply: func(ctx context.Context, env *installEnv) (bool, error) {
			status, detail := probeLoopbackListen(ctx, &probeEnv{
				serviceName:      defaultServiceName,
				port:             env.proxyPort,
				readinessTimeout: installReadinessTimeout,
				runCmd:           env.runCmd,
				dialCtx:          env.dialCtx,
				wait:             env.wait,
			})
			if status != statusPass {
				return false, fmt.Errorf("installed proxy failed readiness: %s", detail)
			}
			status, detail = probeContainedProxyReachability(ctx, &probeEnv{
				agentUserName: env.agentUserName,
				port:          env.proxyPort,
				curlPath:      env.curlPath,
				runCmd:        env.runCmd,
			})
			if status != statusPass {
				return false, fmt.Errorf("installed proxy doorway failed readiness: %s", detail)
			}
			if env.grantOperatorLogRead {
				return false, finishOperatorLogGrant(ctx, env)
			}
			if err := clearPendingServiceInstall(env); err != nil {
				return false, err
			}
			confirmEvidenceACLInventory(env)
			return false, nil
		},
	}
}

func stepWriteCredentialGuard() step {
	// touched lists the guard files this attempt wrote. Undo restores only
	// those: a rerun that wrote nothing must not delete or disable a guard
	// that was already installed and current.
	var touched []string
	var modeChanges []struct {
		path string
		mode os.FileMode
	}
	// prevActive records a guard that was already running, so a rollback
	// that restores its previous files starts it again instead of leaving
	// the operator's credentials unguarded.
	prevActive := false
	prevEnabled := false
	prevEnabledRuntime := false
	enableAttempted := false
	return step{
		name: "write-credential-guard",
		desc: "write and enable contain credential guard",
		apply: func(ctx context.Context, env *installEnv) (bool, error) {
			operator, err := env.lookupUser(env.operatorUser)
			if err != nil {
				return false, fmt.Errorf("lookup operator user %s: %w", env.operatorUser, err)
			}
			home := filepath.Clean(operator.HomeDir)
			if home == "." || !filepath.IsAbs(home) {
				return false, fmt.Errorf("operator home for %s is not absolute", env.operatorUser)
			}
			writes := []struct {
				path string
				body string
				mode os.FileMode
			}{
				{env.guardScriptPath, renderCredentialGuardScript(env.agentUserName, home, env.bashPath), modeWrapperExec},
				{env.guardServiceUnit, renderCredentialGuardService(env.guardScriptPath), modeUnitFile},
				{env.guardPathUnit, renderCredentialGuardPathUnit(home, filepath.Base(env.guardServiceUnit)), modeUnitFile},
			}
			touched = nil
			modeChanges = nil
			enableAttempted = false
			rememberMode := func(path string, mode os.FileMode) {
				for _, change := range modeChanges {
					if change.path == path {
						return
					}
				}
				modeChanges = append(modeChanges, struct {
					path string
					mode os.FileMode
				}{path, mode})
			}
			activeOut, _, activeErr := env.runCmd(ctx, "systemctl", "is-active", filepath.Base(env.guardPathUnit))
			if activeErr != nil {
				return false, fmt.Errorf("systemctl is-active credential guard: %w", activeErr)
			}
			prevActive = strings.TrimSpace(activeOut) == systemctlActive
			prevEnabled = false
			prevEnabledRuntime = false
			if _, err := env.lstat(env.guardPathUnit); err == nil {
				enabledOut, enabledCode, enabledErr := env.runCmd(ctx, "systemctl", "is-enabled", filepath.Base(env.guardPathUnit))
				if enabledErr != nil {
					return false, fmt.Errorf("systemctl is-enabled credential guard: %w", enabledErr)
				}
				if enabledCode == 0 {
					state := strings.TrimSpace(enabledOut)
					prevEnabled = state == systemctlEnabled || state == "enabled-runtime"
					prevEnabledRuntime = state == "enabled-runtime"
				}
			} else if !errors.Is(err, os.ErrNotExist) {
				return false, fmt.Errorf("stat credential guard unit %s: %w", env.guardPathUnit, err)
			}
			// Every error below reports the files already written, so the
			// orchestrator runs undo and restores them.
			for _, item := range writes {
				dir := filepath.Dir(item.path)
				var priorDirMode os.FileMode
				priorDirExists := false
				if info, err := env.lstat(dir); err == nil {
					priorDirMode = info.Mode() & installModeBits
					priorDirExists = true
				} else if !errors.Is(err, os.ErrNotExist) {
					return len(touched)+len(modeChanges) > 0, fmt.Errorf("stat %s: %w", dir, err)
				}
				if err := env.mkdirAll(dir, modeDirReadable); err != nil {
					return len(touched)+len(modeChanges) > 0, fmt.Errorf("mkdir %s: %w", dir, err)
				}
				if priorDirExists && priorDirMode != modeDirReadable {
					rememberMode(dir, priorDirMode)
				}
				if err := env.chmod(dir, modeDirReadable); err != nil {
					return len(touched)+len(modeChanges) > 0, fmt.Errorf("chmod %s: %w", dir, err)
				}
				if existing, err := env.readFile(item.path); err == nil && string(existing) == item.body {
					info, statErr := env.lstat(item.path)
					if statErr != nil {
						return len(touched)+len(modeChanges) > 0, fmt.Errorf("stat %s: %w", item.path, statErr)
					}
					if prior := info.Mode() & installModeBits; prior != item.mode {
						rememberMode(item.path, prior)
					}
					if err := env.chmod(item.path, item.mode); err != nil {
						return len(touched)+len(modeChanges) > 0, fmt.Errorf("chmod %s: %w", item.path, err)
					}
					continue
				}
				if err := backupAndWrite(env, item.path, []byte(item.body), item.mode); err != nil {
					return len(touched)+len(modeChanges) > 0, fmt.Errorf("write %s: %w", item.path, err)
				}
				touched = append(touched, item.path)
			}
			if out, code, err := env.runCmd(ctx, env.guardScriptPath); err != nil {
				return true, fmt.Errorf("%s: %w", env.guardScriptPath, err)
			} else if code != 0 {
				return true, fmt.Errorf("%s exit %d: %s", env.guardScriptPath, code, oneLine(out))
			}
			if out, code, err := env.runCmd(ctx, "systemctl", "daemon-reload"); err != nil {
				return true, fmt.Errorf("systemctl daemon-reload: %w", err)
			} else if code != 0 {
				return true, fmt.Errorf("systemctl daemon-reload exit %d: %s", code, oneLine(out))
			}
			unit := filepath.Base(env.guardPathUnit)
			enableAttempted = true
			if out, code, err := env.runCmd(ctx, "systemctl", "enable", "--now", unit); err != nil {
				return true, fmt.Errorf("systemctl enable %s: %w", unit, err)
			} else if code != 0 {
				return true, fmt.Errorf("systemctl enable %s exit %d: %s", unit, code, oneLine(out))
			}
			return true, nil
		},
		undo: func(ctx context.Context, env *installEnv) error {
			if len(touched) == 0 && len(modeChanges) == 0 && !enableAttempted {
				// No files or service state were changed by this attempt.
				return nil
			}
			unit := filepath.Base(env.guardPathUnit)
			var errs []error
			if err := runSystemctlCleanupUnit(ctx, env, "disable", "--now", unit); err != nil {
				errs = append(errs, fmt.Errorf("disable credential guard %s: %w", unit, err))
			}
			for i := len(touched) - 1; i >= 0; i-- {
				if err := restoreBackup(env, touched[i]); err != nil {
					errs = append(errs, err)
				}
			}
			for i := len(modeChanges) - 1; i >= 0; i-- {
				if err := env.chmod(modeChanges[i].path, modeChanges[i].mode); err != nil {
					errs = append(errs, fmt.Errorf("restore mode %s: %w", modeChanges[i].path, err))
				}
			}
			// Restore files before reloading so either manager outcome leaves the
			// on-disk guard in its pre-install state. A failed reload is still
			// returned; systemd may retain stale unit contents until it recovers.
			if err := runOrErr(ctx, env, "systemctl", "daemon-reload"); err != nil {
				errs = append(errs, fmt.Errorf("systemctl daemon-reload after restoring credential guard: %w", err))
			}
			if prevEnabled {
				args := []string{"enable"}
				if prevEnabledRuntime {
					args = append(args, "--runtime")
				}
				args = append(args, unit)
				if err := runOrErr(ctx, env, "systemctl", args...); err != nil {
					errs = append(errs, fmt.Errorf("restore credential guard %s enabled state: %w", unit, err))
				}
			}
			if prevActive {
				if err := runOrErr(ctx, env, "systemctl", "start", unit); err != nil {
					errs = append(errs, fmt.Errorf("restart previous credential guard %s: %w", unit, err))
				}
			}
			return errors.Join(errs...)
		},
	}
}

func renderCredentialGuardScript(agentUser, operatorHome, bashPath string) string {
	if bashPath == "" {
		bashPath = "/usr/bin/env bash"
	}
	roots := credentialGuardWatchRoots(operatorHome)
	nameExpr := credentialGuardFindNameExpression()
	var b strings.Builder
	b.WriteString("#!" + bashPath + "\nset -euo pipefail\n\n")
	b.WriteString("AGENT_USER=" + shellQuote(agentUser) + "\n")
	b.WriteString("lock_matches() {\n")
	b.WriteString("  local root=\"$1\"\n")
	b.WriteString("  shift\n")
	b.WriteString("  [[ -d \"$root\" ]] || return 0\n")
	b.WriteString("  find \"$root\" \"$@\" -type f \\( " + nameExpr + " \\) -exec setfacl -x \"u:${AGENT_USER}\" {} +\n")
	b.WriteString("  find \"$root\" \"$@\" -type f \\( " + nameExpr + " \\) ! -perm 0600 -exec chmod 0600 {} +\n")
	b.WriteString("}\n\n")
	b.WriteString("lock_config_root() {\n")
	b.WriteString("  local root=\"$1\"\n")
	b.WriteString("  [[ -d \"$root\" ]] || return 0\n")
	b.WriteString("  setfacl -m \"u:${AGENT_USER}:--x\" \"$root\"\n")
	b.WriteString("  lock_matches \"$root\"\n")
	b.WriteString("}\n\n")
	b.WriteString("lock_home_root() {\n")
	b.WriteString("  lock_matches \"$1\" -maxdepth 1\n")
	b.WriteString("}\n\n")
	b.WriteString("lock_home_root " + shellQuote(operatorHome) + "\n")
	for _, root := range roots[1:] {
		b.WriteString("lock_config_root " + shellQuote(root) + "\n")
	}
	return b.String()
}

func renderCredentialGuardService(scriptPath string) string {
	// StartLimitIntervalSec=0 disables systemd's start rate limiter for this
	// unit. The guard is a path-triggered idempotent oneshot: a single editor
	// save, a token refresh, or any tool rewriting several credential files at
	// once legitimately fires it many times in a few seconds. Under the default
	// limit (5 starts / 10s) that burst is indistinguishable from a crash loop,
	// so systemd fails the SERVICE and then fails the .path unit that triggers
	// it. The credential guard then stays dead until someone notices and resets
	// it by hand, which is the worst outcome for a control whose whole job is to
	// re-lock credential files after something widens them. Observed on a real
	// host: the .path unit sat in failed/unit-start-limit-hit for over a day,
	// having previously failed the same way twice, while every individual
	// service run had completed successfully.
	return `[Unit]
Description=Pipelock containment credential guard
StartLimitIntervalSec=0

[Service]
Type=oneshot
ExecStart=` + scriptPath + `
`
}

func renderCredentialGuardPathUnit(operatorHome, serviceUnit string) string {
	var b strings.Builder
	b.WriteString(`[Unit]
Description=Watch Pipelock containment credential roots

[Path]
`)
	for _, root := range credentialGuardWatchRoots(operatorHome) {
		b.WriteString("PathChanged=" + root + "\n")
		for _, name := range credentialGuardFileNames() {
			path := filepath.Join(root, name)
			b.WriteString("PathChanged=" + path + "\n")
		}
	}
	b.WriteString(`Unit=` + serviceUnit + `

[Install]
WantedBy=multi-user.target
`)
	return b.String()
}

func credentialGuardWatchRoots(operatorHome string) []string {
	return []string{
		operatorHome,
		filepath.Join(operatorHome, ".claude"),
		filepath.Join(operatorHome, ".claude-cc2"),
		filepath.Join(operatorHome, ".codex"),
	}
}

func credentialGuardFileNames() []string {
	return []string{
		"auth.json",
		".claude.json",
		".credentials.json",
	}
}

func credentialGuardFindNameExpression() string {
	names := credentialGuardFileNames()
	parts := make([]string, 0, len(names)+1)
	for _, name := range names {
		parts = append(parts, "-name "+shellQuote(name))
	}
	parts = append(parts, "-name '*.token'")
	return strings.Join(parts, " -o ")
}

// stepWriteToolsList seeds /etc/pipelock/contain/tools.list with only the
// default tools that pipelock-agent can actually execute. add-tool appends;
// rollback removes. The file is pipelock-agent-readable; root-owned directory
// write permissions gate allow-list mutation.
func stepWriteToolsList() step {
	return step{
		name: "write-tools-list",
		desc: "write /etc/pipelock/contain/tools.list (plk-launch runtime allow-list)",
		apply: func(ctx context.Context, env *installEnv) (bool, error) {
			// /etc/pipelock/contain must be traversable by pipelock-agent so the
			// wrapper can open tools.list. The file itself is world-readable
			// (modeAllowListReadable); mutation is gated by directory write
			// perms which only root holds.
			if err := env.mkdirAll(filepath.Dir(env.toolsListPath), modeDirTraversable); err != nil {
				return false, fmt.Errorf("mkdir %s: %w", filepath.Dir(env.toolsListPath), err)
			}
			if err := env.chmod(filepath.Dir(env.toolsListPath), modeDirTraversable); err != nil {
				return false, fmt.Errorf("chmod %s: %w", filepath.Dir(env.toolsListPath), err)
			}
			plan, err := plannedToolsList(ctx, env, false)
			if err != nil {
				return false, err
			}
			if !plan.changed && toolsListModeCurrent(env) {
				return false, nil
			}
			// Content or mode differs: rewrite through the backed-up writer so
			// pipelock-agent can read the list and rollback restores the old file.
			if err := writeToolsList(env, plan.entries); err != nil {
				return false, err
			}
			return true, nil
		},
		undo: func(_ context.Context, env *installEnv) error {
			return restoreBackup(env, env.toolsListPath)
		},
	}
}

type toolsListPlan struct {
	entries []toolsListEntry
	changed bool
}

// plannedToolsList computes the allow-list stepWriteToolsList writes: the
// existing tools.list (parsed, so a malformed file fails here) merged with the
// default tools pipelock-agent can execute. It fails unless at least one entry
// is runnable. Only preflight can estimate access before account creation.
// The write step must check the actual account.
func plannedToolsList(ctx context.Context, env *installEnv, preflight bool) (toolsListPlan, error) {
	env.toolCheckDenied = false
	defaults := resolvableDefaultToolEntries(env)
	existing, err := readToolsList(env)
	existed := true
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return toolsListPlan{}, fmt.Errorf("read tools.list: %w", err)
		}
		existed = false
	}
	plan := toolsListPlan{entries: defaults, changed: true}
	if existed {
		plan.entries, plan.changed = mergeDefaultToolEntries(existing, defaults)
	}
	creating := false
	if preflight && env.toolCanExecute == nil {
		_, err := env.lookupUser(env.agentUserName)
		creating = errors.As(err, new(user.UnknownUserError))
		if err != nil && !creating {
			return toolsListPlan{}, fmt.Errorf("look up %s: %w", env.agentUserName, err)
		}
	}
	// plk-launch uses the first line whose name matches, so only the first
	// entry for each name decides whether that tool can launch.
	var checkErr error
	seen := make(map[string]bool, len(plan.entries))
	for _, e := range plan.entries {
		if seen[e.name] {
			continue
		}
		seen[e.name] = true
		ok, err := toolsListEntryRunnable(ctx, env, e, creating)
		if err != nil && checkErr == nil {
			checkErr = fmt.Errorf("check tool %q: %w", e.name, err)
		}
		if ok {
			return plan, nil
		}
	}
	if checkErr != nil {
		return toolsListPlan{}, checkErr
	}
	return toolsListPlan{}, noAgentToolsError(env)
}

// toolsListModeCurrent reports whether an existing tools.list already has the
// managed pipelock-agent-readable mode. Any stat failure reports false, so the
// write step rewrites the file rather than trusting it.
func toolsListModeCurrent(env *installEnv) bool {
	info, err := env.stat(env.toolsListPath)
	return err == nil && info.Mode().IsRegular() && info.Mode().Perm() == modeAllowListReadable
}

// agentToolsPrereq is the preflight form of plannedToolsList.
func agentToolsPrereq(ctx context.Context, env *installEnv) error {
	_, err := plannedToolsList(ctx, env, true)
	return err
}

// toolsListEntryRunnable reports whether plk-launch could start the entry as
// pipelock-agent: a pinned target, or the path an unpinned name resolves to in
// pipelock-agent PATH, must be a regular file pipelock-agent can execute and
// reach through directories it can search.
func toolsListEntryRunnable(ctx context.Context, env *installEnv, e toolsListEntry, creating bool) (bool, error) {
	target := e.target
	if target == "" {
		resolved, ok := resolveToolInAgentPath(env, e.name)
		if !ok {
			return false, nil
		}
		target = resolved
	}
	if env.toolCanExecute != nil {
		return env.toolCanExecute(target), nil
	}
	if !filepath.IsAbs(target) {
		return false, nil
	}
	if creating {
		return agentCanExecute(env, target), nil
	}
	if !installEnvIsRoot(env) {
		// A preview must never ask sudo to switch accounts. Mode bits
		// cannot prove or rule out an existing account's ACL permissions.
		if !agentCanExecute(env, target) {
			info, statErr := env.stat(target)
			noteToolCheckDenied(env, statErr)
			if statErr != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 {
				return false, nil
			}
		}
		return false, fmt.Errorf("checking execution as %s requires a privileged preview: %w", env.agentUserName, fs.ErrPermission)
	}
	out, code, err := runAgentPathTest(ctx, env.runCmd, env.agentUserName, "-fx", target)
	if err != nil {
		return false, err
	}
	switch code {
	case 0:
		return true, nil
	case agentPathDenied:
		return false, nil
	default:
		return false, errors.New(agentPathFailure(code, out))
	}
}

// agentIdentity is the uid and group set execute permission is judged against.
// known is false before install creates pipelock-agent; a new system user owns
// no existing file and belongs to no existing group, so only "other" bits apply.
type agentIdentity struct {
	known  bool
	uid    uint32
	groups map[uint32]bool
}

func lookupAgentIdentity(env *installEnv) agentIdentity {
	if env.lookupUser == nil {
		return agentIdentity{}
	}
	u, err := env.lookupUser(env.agentUserName)
	if err != nil {
		return agentIdentity{}
	}
	uid, err := strconv.ParseUint(u.Uid, 10, 32)
	if err != nil {
		return agentIdentity{}
	}
	id := agentIdentity{known: true, uid: uint32(uid), groups: map[uint32]bool{}}
	if gid, err := strconv.ParseUint(u.Gid, 10, 32); err == nil {
		id.groups[uint32(gid)] = true
	}
	if gids, err := u.GroupIds(); err == nil {
		for _, g := range gids {
			if gid, err := strconv.ParseUint(g, 10, 32); err == nil {
				id.groups[uint32(gid)] = true
			}
		}
	}
	return id
}

// permits reports whether id holds the permission bit (0o1 execute/search)
// that mode grants to owner, group or other, as the kernel picks one class.
func (id agentIdentity) permits(info os.FileInfo, bit os.FileMode) bool {
	perm := info.Mode().Perm()
	if id.known {
		if uid, ok := fileOwnerUID(info); ok && uid == id.uid {
			return perm&(bit<<6) != 0
		}
		if gid, ok := fileOwnerGID(info); ok && id.groups[gid] {
			return perm&(bit<<3) != 0
		}
	}
	return perm&bit != 0
}

// agentCanExecute reports whether pipelock-agent can execute path: every
// ancestor directory grants it search, and path is a regular file granting it
// execute. A stat failure anywhere reports false.
func agentCanExecute(env *installEnv, path string) bool {
	// The raw path is walked, not a filepath.Clean copy: Clean drops a
	// trailing "/." or "/" and folds "link/.." lexically, while the kernel
	// requires a directory there and resolves ".." after the link.
	if !filepath.IsAbs(path) {
		return false
	}
	id := lookupAgentIdentity(env)
	final, ok := agentWalkPath(env, id, path)
	if !ok {
		return false
	}
	info, err := env.stat(final)
	noteToolCheckDenied(env, err)
	return err == nil && info.Mode().IsRegular() && id.permits(info, 0o1)
}

// noteToolCheckDenied records a permission error met while checking whether
// pipelock-agent can run a tool. An unprivileged caller cannot tell a missing
// tool from one behind a directory it may not search.
func noteToolCheckDenied(env *installEnv, err error) {
	if errors.Is(err, fs.ErrPermission) {
		env.toolCheckDenied = true
	}
}

// maxSymlinkHops matches Linux's MAXSYMLINKS for one path resolution.
const maxSymlinkHops = 40

// agentWalkPath resolves an absolute path the way the kernel does, one
// component at a time, expanding every symlink where it is met (nested links
// included) and requiring search permission for id on each directory it looks
// a component up in. It returns the final resolved path.
func agentWalkPath(env *installEnv, id agentIdentity, p string) (string, bool) {
	cur := string(filepath.Separator)
	pending := strings.Split(strings.TrimPrefix(p, cur), cur)
	hops := 0
	for len(pending) > 0 {
		name := pending[0]
		pending = pending[1:]
		// Every component, including "", "." and "..", is looked up in cur, so
		// cur must be a directory id can search. An empty component comes from
		// a trailing or doubled slash; the kernel refuses "file/", "file/." and
		// "file/.." with ENOTDIR, and so must this walk.
		dirInfo, err := env.stat(cur)
		noteToolCheckDenied(env, err)
		if err != nil || !dirInfo.IsDir() || !id.permits(dirInfo, 0o1) {
			return "", false
		}
		switch name {
		case "", ".":
			continue
		case "..":
			cur = filepath.Dir(cur)
			continue
		}
		next := filepath.Join(cur, name)
		linkInfo, err := env.lstat(next)
		if err != nil {
			noteToolCheckDenied(env, err)
			// No lstat answer: accept only a path stat also finds, as a plain
			// entry. On a real filesystem both fail together.
			if _, statErr := env.stat(next); statErr != nil {
				noteToolCheckDenied(env, statErr)
				return "", false
			}
			cur = next
			continue
		}
		if linkInfo.Mode()&os.ModeSymlink == 0 {
			cur = next
			continue
		}
		hops++
		if hops > maxSymlinkHops {
			return "", false
		}
		target, err := os.Readlink(next)
		if err != nil {
			return "", false
		}
		if filepath.IsAbs(target) {
			cur = string(filepath.Separator)
		}
		pending = append(strings.Split(strings.TrimPrefix(target, string(filepath.Separator)), string(filepath.Separator)), pending...)
	}
	return cur, true
}

func noAgentToolsError(env *installEnv) error {
	err := fmt.Errorf("no agent tools found: none of %s is executable in pipelock-agent PATH (%s) and %s lists no runnable tool; install one into /usr/local/bin and rerun pipelock contain install",
		strings.Join(defaultToolNames(), ", "), agentExecPath(env.agentUserName), env.toolsListPath)
	if env.toolCheckDenied {
		// Wrapped so an unprivileged dry run defers rather than refuses.
		return fmt.Errorf("%w (some tool paths could not be read: %w)", err, fs.ErrPermission)
	}
	return err
}

// renderDefaultToolsList emits the v0.2 default allow-list. Format is
// well-known across plk-launch + add-tool + readToolsList: one line per
// entry, tab-separated NAME and absolute TARGET path (empty target means
// "use pipelock-agent PATH at runtime"). Lines beginning with '#' and blank
// lines are comments - preserved on rewrite so an operator can leave a
// note.
func renderDefaultToolsList() string {
	return renderToolsList(defaultToolEntriesWithoutTargets())
}

// defaultToolNames mirrors defaultToolWrappers minus the "plk-" prefix.
func defaultToolNames() []string {
	out := make([]string, 0, len(defaultToolWrappers))
	for _, w := range defaultToolWrappers {
		out = append(out, strings.TrimPrefix(w, "plk-"))
	}
	return out
}

func defaultToolEntriesWithoutTargets() []toolsListEntry {
	names := defaultToolNames()
	out := make([]toolsListEntry, 0, len(names))
	for _, name := range names {
		out = append(out, toolsListEntry{name: name})
	}
	return out
}

func resolvableDefaultToolEntries(env *installEnv) []toolsListEntry {
	names := defaultToolNames()
	out := make([]toolsListEntry, 0, len(names))
	for _, name := range names {
		target, ok := resolveToolInAgentPath(env, name)
		if ok {
			out = append(out, toolsListEntry{name: name, target: target})
		}
	}
	return out
}

func resolveToolInAgentPath(env *installEnv, name string) (string, bool) {
	for _, dir := range filepath.SplitList(agentExecPath(env.agentUserName)) {
		if dir == "" {
			continue
		}
		candidate := filepath.Join(dir, name)
		info, err := env.stat(candidate)
		noteToolCheckDenied(env, err)
		if err == nil && !info.IsDir() && info.Mode().Perm()&0o111 != 0 {
			return candidate, true
		}
	}
	return "", false
}

func mergeDefaultToolEntries(existing, defaults []toolsListEntry) ([]toolsListEntry, bool) {
	// A resolved default replaces an existing entry of the same name. An
	// existing default-named entry with no resolved replacement (for example a
	// pinned target outside the agent PATH) is kept rather than dropped.
	replaced := make(map[string]bool, len(defaults))
	for _, d := range defaults {
		replaced[d.name] = true
	}
	merged := make([]toolsListEntry, 0, len(existing)+len(defaults))
	merged = append(merged, defaults...)
	for _, e := range existing {
		if replaced[e.name] {
			continue
		}
		merged = append(merged, e)
	}
	return merged, !toolsListEntriesEqual(existing, merged)
}

// toolsListEntry is one row of /etc/pipelock/contain/tools.list.
type toolsListEntry struct {
	name   string
	target string // empty = resolve via pipelock-agent PATH at runtime
}

// readToolsList parses the runtime allow-list. Blank and comment lines
// are ignored, but malformed policy lines fail closed: tools.list is an
// enforcement artifact, so corruption must be visible to install/verify.
func readToolsList(env *installEnv) ([]toolsListEntry, error) {
	data, err := env.readFile(env.toolsListPath)
	if err != nil {
		return nil, err
	}
	return parseToolsList(data)
}

func parseToolsList(data []byte) ([]toolsListEntry, error) {
	var entries []toolsListEntry
	for lineNo, line := range strings.Split(string(data), "\n") {
		line = strings.TrimRight(line, "\r")
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.SplitN(line, "\t", 2)
		if len(parts) != 2 {
			return nil, fmt.Errorf("malformed tools.list line %d: missing tab separator", lineNo+1)
		}
		name := strings.TrimSpace(parts[0])
		if !addToolNamePattern.MatchString(name) {
			return nil, fmt.Errorf("malformed tools.list line %d: invalid tool name %q", lineNo+1, name)
		}
		target := strings.TrimSpace(parts[1])
		if target != "" && !filepath.IsAbs(target) {
			return nil, fmt.Errorf("malformed tools.list line %d: target %q is not absolute", lineNo+1, target)
		}
		entries = append(entries, toolsListEntry{name: name, target: target})
	}
	return entries, nil
}

// writeToolsList renders entries back to disk preserving the header
// comments produced by renderDefaultToolsList. Used by add-tool.
func writeToolsList(env *installEnv, entries []toolsListEntry) error {
	dir := filepath.Dir(env.toolsListPath)
	if err := ensureSafeDirectory(env, dir); err != nil {
		return err
	}
	if err := env.mkdirAll(dir, modeDirTraversable); err != nil {
		return fmt.Errorf("mkdir %s: %w", dir, err)
	}
	if err := env.chmod(dir, modeDirTraversable); err != nil {
		return fmt.Errorf("chmod %s: %w", dir, err)
	}
	return backupAndWrite(env, env.toolsListPath, []byte(renderToolsList(entries)), modeAllowListReadable)
}

func renderToolsList(entries []toolsListEntry) string {
	var b strings.Builder
	b.WriteString("# Managed by `pipelock contain install / add-tool`. " +
		"One tool per line, tab-separated NAME\\tTARGET.\n" +
		"# Empty TARGET means: resolve via pipelock-agent's PATH at exec time.\n")
	for _, e := range entries {
		b.WriteString(e.name)
		b.WriteByte('\t')
		b.WriteString(e.target)
		b.WriteByte('\n')
	}
	return b.String()
}

// upsertToolEntry inserts or updates a tool entry in the allow-list.
// Returns (changed, error). When changed=false the file already contained
// an identical entry; caller can short-circuit instead of rewriting.
func upsertToolEntry(env *installEnv, name, target string) (bool, error) {
	entries, err := readToolsList(env)
	if err != nil {
		// Missing file: start fresh with the defaults plus this entry.
		if errors.Is(err, os.ErrNotExist) {
			entries = resolvableDefaultToolEntries(env)
		} else {
			return false, fmt.Errorf("read tools.list: %w", err)
		}
	}
	for i := range entries {
		if entries[i].name == name {
			if entries[i].target == target {
				return false, nil
			}
			entries[i].target = target
			return true, writeToolsList(env, entries)
		}
	}
	entries = append(entries, toolsListEntry{name: name, target: target})
	return true, writeToolsList(env, entries)
}

func toolsListEntriesEqual(a, b []toolsListEntry) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// ---------------------------------------------------------------------------
// Step 1: preflight
// ---------------------------------------------------------------------------

func stepPreflight(opts installOpts) step {
	return step{
		name: "preflight",
		desc: "preflight: required binaries present (useradd / systemctl / visudo / sudo / setfacl / certutil) and an agent tool to allow-list",
		apply: func(ctx context.Context, env *installEnv) (bool, error) {
			for _, check := range hostPreflightChecks(ctx, env, opts) {
				if err := check(); err != nil {
					return false, err
				}
			}
			return true, nil
		},
		// Preflight is read-only. Nothing to undo.
		undo: nil,
	}
}

// hostPreflightChecks lists the step-1 checks in order. Each is independent,
// so a dry run can defer one it cannot resolve and still run the rest; the
// install itself stops at the first failure.
func hostPreflightChecks(ctx context.Context, env *installEnv, opts installOpts) []func() error {
	// Config promotion checks every parent, even for an existing directory.
	// Refuse the same layout before account setup and before a preview can
	// defer service validation. Only an unprivileged preview can defer EACCES.
	checks := []func() error{
		func() error {
			if err := ensureSafeDirectory(env, env.configDir); err != nil {
				return fmt.Errorf("check managed config directory: %w", err)
			}
			return nil
		},
	}
	required := []string{"useradd", "userdel", "systemctl", "visudo", "sudo", "setfacl", "find", "chmod"}
	// A repair reads the previous permissions even without a new log grant,
	// including backup-only recovery when the live inventory is missing.
	if hasEvidenceACLInventory(env) || opts.grantOperatorLogRead {
		required = append(required, "getfacl")
	}
	for _, b := range required {
		checks = append(checks, func() error {
			if err := expectExec(b); err != nil {
				if b == "setfacl" || b == "getfacl" {
					return fmt.Errorf("%s missing; install acl: %w", b, err)
				}
				return err
			}
			return nil
		})
	}
	for _, item := range []struct{ label, path string }{
		{"bash", env.bashPath},
		{"nologin", env.nologinPath},
		// The namespace doorway probe runs curl. Refusing here
		// avoids writing units and then rolling them back.
		{"curl", env.curlPath},
	} {
		checks = append(checks, func() error { return expectExecutablePath(env.stat, item.label, item.path) })
	}
	checks = append(checks,
		func() error { return expectPrivilegedExecutablePath(env.stat, "nft", env.nftPath) },
		// Later steps need these unconditionally. Checking here refuses the
		// host before any mutation instead of rolling back a partial install.
		func() error {
			if err := resolveCertutil(env.lookPath); err != nil {
				return lookupCauseError{display: missingCertutilError(env.platformFamily), cause: err}
			}
			return nil
		},
		func() error { return agentToolsPrereq(ctx, env) },
		func() error {
			configPath := managedPipelockConfigPath(env)
			if opts.configSource != "" {
				configPath = opts.configSource
			}
			if cfg, err := config.LoadForInspection(configPath); err == nil {
				display := cfg.Containment.Display
				if display.IsEnabled(xvfbInstalled(env)) && display.EffectiveBackend() == "xvnc" {
					if _, err := findXvnc(env); err != nil {
						return err
					}
				}
			}
			return nil
		},
	)
	return checks
}

// ---------------------------------------------------------------------------
// Step 2/3: create system users
// ---------------------------------------------------------------------------

// stepCreateUser builds a step that creates either pipelock-proxy or
// pipelock-agent. proxyUser=true means we're creating the proxy user (no login
// shell, /var/lib/pipelock-proxy home). Otherwise pipelock-agent (bash shell so
// tools can resolve PATH/HOME, /home/pipelock-agent home).
func stepCreateUser(proxyUser bool) step {
	pick := func(env *installEnv) (name, shell, home string) {
		if proxyUser {
			return env.proxyUserName, env.nologinPath, "/var/lib/" + env.proxyUserName
		}
		return env.agentUserName, env.bashPath, "/home/" + env.agentUserName
	}
	return step{
		name: func() string {
			if proxyUser {
				return "create-proxy-user"
			}
			return "create-agent-user"
		}(),
		desc: func() string {
			if proxyUser {
				return "create pipelock-proxy system user (no login shell)"
			}
			return "create pipelock-agent system user (bash shell, denied direct egress)"
		}(),
		apply: func(ctx context.Context, env *installEnv) (bool, error) {
			name, shell, home := pick(env)
			if existing, err := env.lookupUser(name); err == nil {
				if proxyUser {
					env.previousProxyUID = existing.Uid
				}
				return false, nil // already exists
			} else if !errors.As(err, new(user.UnknownUserError)) {
				return false, fmt.Errorf("user lookup %s: %w", name, err)
			}
			args := []string{
				"--system",
				"--shell", shell,
				"--home-dir", home,
				"--create-home",
				"--user-group",
				name,
			}
			return true, runOrErr(ctx, env, "useradd", args...)
		},
		undo: func(ctx context.Context, env *installEnv) error {
			name, _, _ := pick(env)
			account, err := env.lookupUser(name)
			if err != nil {
				if errors.As(err, new(user.UnknownUserError)) {
					return nil
				}
				return fmt.Errorf("user lookup %s: %w", name, err)
			}
			deleteErr := runOrErr(ctx, env, "userdel", "-r", name)
			if !proxyUser {
				return deleteErr
			}
			if deleteErr != nil {
				// userdel -r can remove the account but fail to remove its home.
				// Only report retained IDs when the account is known to be gone.
				_, lookupErr := env.lookupUser(name)
				if lookupErr == nil {
					return deleteErr
				}
				if !errors.As(lookupErr, new(user.UnknownUserError)) {
					return errors.Join(deleteErr, fmt.Errorf("check whether %s was removed: %w", name, lookupErr))
				}
			}
			reportRetainedOwnership(env, account)
			// A previously loaded unit can already name the account we
			// just created, even though its old process ran as someone
			// else. Restarting that unit after deletion cannot restore it.
			if env.installServiceWasActive && account.Uid != "" && env.previousServiceUID == account.Uid {
				withholdServiceRestart(env)
				return errors.Join(deleteErr, fmt.Errorf("the previous unit requires %s, removed during rollback. Restore the previous service definition and its account before starting it, or correct the installation error and retry", name))
			}
			return deleteErr
		},
	}
}

// A briefly running service can leave new logs or receipts. They have no
// prior owner to restore. Report them without deleting or reassigning them.
func reportRetainedOwnership(env *installEnv, account *user.User) {
	for _, root := range []string{env.configDir, env.dataDir} {
		count := 0
		err := filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
			if path == root && errors.Is(err, os.ErrNotExist) {
				return nil
			}
			if err != nil {
				return err
			}
			info, err := entry.Info()
			if err != nil {
				return err
			}
			uid, uidOK := fileOwnerUID(info)
			gid, gidOK := fileOwnerGID(info)
			if !uidOK || !gidOK {
				return fmt.Errorf("cannot read ownership of %s", path)
			}
			if strconv.Itoa(int(uid)) == account.Uid || strconv.Itoa(int(gid)) == account.Gid {
				count++
			}
			return nil
		})
		if err != nil {
			_, _ = fmt.Fprintf(env.out, "  [WARN] could not check all retained owners under %s: %v\n", root, err)
		}
		if count != 0 {
			_, _ = fmt.Fprintf(env.out, "  [WARN] After removing %s, check ownership under %s before reusing UID %s or GID %s (matching paths: %d).\n", env.proxyUserName, root, account.Uid, account.Gid, count)
		}
	}
}

// ---------------------------------------------------------------------------
// Create system directories
// ---------------------------------------------------------------------------

// inspectInstallDir returns the existing directory, or nil for a new one. Only a
// missing directory needs the parent checks for creation.
func inspectInstallDir(env *installEnv, path string) (os.FileInfo, error) {
	info, err := env.lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, rejectSymlinkParents(env, path)
	}
	if err != nil {
		return nil, fmt.Errorf("stat %s: %w", path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("%s is a symlink; refusing to create install directory", path)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("%s exists and is not a directory", path)
	}
	return info, nil
}

const installModeBits = os.ModePerm | os.ModeSetuid | os.ModeSetgid | os.ModeSticky

// Retain the identity and access rights of inputs that stay in place during
// installation. New files and replaced contents use the normal backup path.
type installAccessChange struct {
	original       os.FileInfo
	mode           os.FileMode
	grant          *stagingOwner
	evidencePrefix []byte
}

type stagingOwner struct {
	uid, gid int
}

func (d *installAccessChange) pending() bool {
	return d.original != nil && (d.grant != nil || d.original.Mode()&installModeBits != d.mode)
}

func prepareExistingDir(env *installEnv, path string, info os.FileInfo, mode os.FileMode) (installAccessChange, error) {
	d := installAccessChange{original: info, mode: mode}
	if d.pending() {
		if err := d.update(env, path, info.Mode()&installModeBits, mode); err != nil {
			return installAccessChange{}, fmt.Errorf("chmod %s: %w", path, err)
		}
	}
	return d, nil
}

func (d *installAccessChange) restore(env *installEnv, path string) error {
	if !d.pending() {
		return nil
	}
	if err := d.update(env, path, d.mode, d.original.Mode()&installModeBits); err != nil {
		// The previous service may need a private input under either
		// managed directory, including access to the parent directories.
		withholdServiceRestart(env)
		return fmt.Errorf("restore permissions of %s: %w", path, err)
	}
	*d = installAccessChange{}
	return nil
}

// Check and change the same object. Do not apply the earlier permissions
// to a replacement, an edited input, or an unrelated mode change.
func (d *installAccessChange) update(env *installEnv, path string, from, to os.FileMode) error {
	if !d.original.IsDir() && !d.original.Mode().IsRegular() {
		return fmt.Errorf("cannot restore access to special file %s", path)
	}
	f, err := openInstallPathNoFollow(path, d.original.IsDir())
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	current, err := f.Stat()
	if err != nil {
		return err
	}
	if !os.SameFile(d.original, current) {
		return fmt.Errorf("%s was replaced", path)
	}
	// Reapplying the evidence ACL can already have put the earlier mode back.
	// With only an ownership change to undo, leave the current mode alone.
	mode := current.Mode() & installModeBits
	if from != to && mode != from && mode != to {
		return fmt.Errorf("%s permissions changed", path)
	}
	modeDone := from == to || mode == to
	if modeDone && d.grant == nil {
		return nil
	}
	if !current.IsDir() {
		if !current.Mode().IsRegular() || !d.contentsPreserved(f, current) {
			return fmt.Errorf("%s changed since staging", path)
		}
		if (mode|to)&(os.ModeSetuid|os.ModeSetgid) != 0 {
			return fmt.Errorf("refusing to set privileged bits on %s", path)
		}
	}
	// Chown can clear permission bits. Restore the mode last.
	if d.grant != nil {
		if err := d.grant.restore(f, d.original, current); err != nil {
			return err
		}
		d.grant = nil
	}
	if modeDone {
		return nil
	}
	if current.IsDir() && env.chmodDir != nil {
		return env.chmodDir(f, to)
	}
	return f.Chmod(to)
}

// Record a grant only if it changed ownership. The service can keep writing
// files it already owned, and undo has nothing to restore on them.
func (d *installAccessChange) recordGrant(uid, gid int) {
	if d.original == nil {
		return
	}
	grant := stagingOwner{uid: uid, gid: gid}
	if before, known := grant.of(d.original); !known || before != grant {
		d.grant = &grant
	}
}

// The service can append to an existing audit log or receipt stream between
// startup and a later failure. Read only outputs whose ownership is changing,
// never a whole evidence tree on an ordinary reinstall. If the original bytes
// can't be confirmed, undo still refuses a changed file.
func (d *installAccessChange) rememberEvidence(env *installEnv, path string) {
	if !d.original.Mode().IsRegular() || d.mode&0o111 != 0 {
		return
	}
	// On a handover the old process may write a last log message and close
	// its receipts as it stops. Only recognize its own files at the old
	// configured paths. A recorder can keep its shards in epoch directories.
	uid, known := fileOwnerUID(d.original)
	previousOwned := known && strconv.FormatUint(uint64(uid), 10) == env.previousServiceUID
	if path != env.serviceAuditLog && (!previousOwned || path != env.previousAuditLog) {
		if !pathWithin(env.recorderDir(), path) &&
			(!previousOwned || env.previousRecorderDir == "" || !pathWithin(env.previousRecorderDir, path)) {
			return
		}
		name := filepath.Base(path)
		if _, _, ok := evidencename.Parse(name); !ok && !evidencename.ClaimsReceiptName(name) {
			return
		}
	}
	f, err := openInstallPathNoFollow(path, false)
	if err != nil {
		return
	}
	defer func() { _ = f.Close() }()
	if info, err := f.Stat(); err == nil && os.SameFile(d.original, info) &&
		info.Size() == d.original.Size() && info.ModTime().Equal(d.original.ModTime()) {
		d.evidencePrefix = evidencePrefix(f, d.original.Size())
	}
}

func evidencePrefix(f *os.File, size int64) []byte {
	hash := sha256.New()
	if _, err := io.CopyN(hash, f, size); err != nil {
		return nil
	}
	return hash.Sum(nil)
}

func (d *installAccessChange) contentsPreserved(f *os.File, current os.FileInfo) bool {
	unchanged := current.Size() == d.original.Size() && current.ModTime().Equal(d.original.ModTime())
	if d.evidencePrefix == nil {
		return unchanged
	}
	return current.Mode()&0o111 == 0 && (unchanged || current.Size() > d.original.Size()) &&
		bytes.Equal(d.evidencePrefix, evidencePrefix(f, d.original.Size()))
}

// of returns the IDs affected by a grant. Staging changes just the group on
// directories. The later ownership walk changes both IDs.
func (g stagingOwner) of(info os.FileInfo) (stagingOwner, bool) {
	gid, known := fileOwnerGID(info)
	ids := stagingOwner{uid: -1, gid: int(gid)}
	if known && g.uid != -1 {
		var uid uint32
		uid, known = fileOwnerUID(info)
		ids.uid = int(uid)
	}
	return ids, known
}

func (g stagingOwner) restore(f *os.File, original, current os.FileInfo) error {
	before, known := g.of(original)
	now, ok := g.of(current)
	if !known || !ok {
		return fmt.Errorf("cannot confirm the ownership of %s", f.Name())
	}
	if now == before {
		return nil
	}
	if now != g {
		return fmt.Errorf("%s ownership changed since staging", f.Name())
	}
	return f.Chown(before.uid, before.gid)
}

// Several later steps make the contain subdirectory traversable. Remember
// its mode here, but leave it alone until one of those steps needs it.
func stepCreateConfigDir() step {
	s := stepCreateDir("config", func(e *installEnv) string { return e.configDir }, modeDirTraversable)
	apply, undo := s.apply, s.undo
	containDir := func(env *installEnv) string { return filepath.Dir(env.toolsListPath) }
	var contain installAccessChange
	s.apply = func(ctx context.Context, env *installEnv) (bool, error) {
		contain = installAccessChange{}
		applied, err := apply(ctx, env)
		if err != nil {
			return applied, err
		}
		info, err := env.lstat(containDir(env))
		if errors.Is(err, os.ErrNotExist) || (err == nil && !info.IsDir()) {
			return applied, nil
		}
		if err != nil {
			return applied, fmt.Errorf("stat %s: %w", containDir(env), err)
		}
		contain = installAccessChange{original: info, mode: modeDirTraversable}
		return applied || contain.pending(), nil
	}
	s.undo = func(ctx context.Context, env *installEnv) error {
		return errors.Join(contain.restore(env, containDir(env)), undo(ctx, env))
	}
	return s
}

func stepCreateDir(label string, pathFn func(*installEnv) string, mode os.FileMode) step {
	var changed installAccessChange
	var created bool
	return step{
		name: "create-dir-" + label,
		desc: "prepare " + label + " directory",
		apply: func(_ context.Context, env *installEnv) (bool, error) {
			changed, created = installAccessChange{}, false
			path := pathFn(env)
			info, err := inspectInstallDir(env, path)
			if err != nil {
				return false, err
			}
			if info != nil {
				changed, err = prepareExistingDir(env, path, info, mode)
				return changed.pending(), err
			}
			if err := env.mkdirAll(path, mode); err != nil {
				return false, fmt.Errorf("mkdir %s: %w", path, err)
			}
			created = true
			if err := env.chmod(path, mode); err != nil {
				// The directory now exists; report it so undo removes it.
				return true, fmt.Errorf("chmod %s: %w", path, err)
			}
			return true, nil
		},
		undo: func(_ context.Context, env *installEnv) error {
			if !created {
				return changed.restore(env, pathFn(env))
			}
			// Only remove an empty directory this attempt created.
			if err := env.removeFile(pathFn(env)); err != nil && !errors.Is(err, os.ErrNotExist) {
				return nil // best-effort; dir non-empty or in use
			}
			created = false
			return nil
		},
	}
}

// ---------------------------------------------------------------------------
// Step 6: write pipelock.yaml
// ---------------------------------------------------------------------------

// stepStagePipelockConfig writes the migrated --config candidate to a staging
// path beside the managed config rather than to the managed config itself.
//
// The preflight that follows proves the selected binary can load the candidate,
// and it must run against post-migration content, because migration rewrites
// home-relative paths and is exactly the transformation capable of producing a
// config the binary rejects. Writing to the managed path first satisfied that
// requirement by making the unvalidated candidate live: rollback restores it
// afterwards, but the window between write and verdict is real, and a crash or
// a concurrent reload inside that window observes a config nothing has accepted.
// Staging keeps the candidate off the live path until it has been accepted.
func stepStagePipelockConfig(opts installOpts) step {
	var migrated []migratedConfigArtifact
	var staged bool
	return step{
		name: "stage-pipelock-config",
		desc: "stage the --config candidate (with home-path migration) for preflight",
		apply: func(_ context.Context, env *installEnv) (bool, error) {
			migrated = nil
			staged = false
			if opts.configSource == "" {
				data, err := env.readFile(managedPipelockConfigPath(env))
				if errors.Is(err, os.ErrNotExist) {
					return false, nil
				}
				if err != nil {
					return false, fmt.Errorf("read managed config for service sandbox: %w", err)
				}
				paths, err := containServiceReadOnlyPaths(data, env.proxyPort)
				if err != nil {
					return false, fmt.Errorf("validate managed config for service sandbox: %w", err)
				}
				env.serviceReadOnlyPaths = paths
				return false, nil
			}
			data, err := env.readFile(opts.configSource)
			if err != nil {
				return false, fmt.Errorf("read --config %s: %w", opts.configSource, err)
			}
			// Migration may already have written artifacts. Clean them up
			// here; if that fails, report applied so rollback retries the
			// cleanup and reports it if it still cannot.
			cleanup := func(cause error) (bool, error) {
				if cerr := cleanupMigratedConfigArtifacts(env, migrated); cerr != nil {
					return true, errors.Join(cause, cerr)
				}
				return false, cause
			}
			data, migrated, err = migratePipelockConfigForContain(env, opts.configSource, data)
			if err != nil {
				return cleanup(err)
			}
			// A brand-new managed config gets filesystem enforce. An existing
			// file, including one that never mentioned the key, stays as it is
			// so an upgrade does not start hiding the operator's filesystem.
			data, err = applyFreshFilesystemDefault(env, data)
			if err != nil {
				return cleanup(err)
			}
			paths, err := containServiceReadOnlyPaths(data, env.proxyPort)
			if err != nil {
				return cleanup(fmt.Errorf("read file_sentry paths for service sandbox: %w", err))
			}
			// The next step checks this config as the proxy account. Migrated
			// directories must let it traverse to the keys. Keep their owner in
			// control of the names used by the remaining installer steps.
			if len(migrated) > 0 {
				uid, gid, err := uidGidFor(env, env.proxyUserName)
				if err != nil {
					return cleanup(err)
				}
				for i := range migrated {
					artifact := &migrated[i]
					owner := uid
					if artifact.dir {
						owner = -1
					}
					if err := env.lchown(artifact.path, owner, gid); err != nil {
						return cleanup(fmt.Errorf("grant %s access to migrated %s: %w", env.proxyUserName, artifact.path, err))
					}
					artifact.access.recordGrant(owner, gid)
				}
			}
			if err := env.writeFile(stagedPipelockConfigPath(env), data, modeConfigSecret); err != nil {
				return cleanup(fmt.Errorf("stage config candidate: %w", err))
			}
			env.serviceReadOnlyPaths = paths
			// Only a file whose content changed needs a restart.
			env.serviceFilesChanged = slices.ContainsFunc(migrated, func(a migratedConfigArtifact) bool { return !a.dir && !a.unchanged })
			staged = true
			// Report the mutation even when nothing was migrated. Staging
			// writes a file, and a step that reports no mutation is left off
			// the rollback chain, which would strand the candidate on disk when
			// a later step fails.
			return true, nil
		},
		undo: func(ctx context.Context, env *installEnv) error {
			var stagedErr error
			if staged {
				if err := env.removeFile(stagedPipelockConfigPath(env)); err != nil && !errors.Is(err, os.ErrNotExist) {
					stagedErr = err
				}
			}
			// The ownership steps don't record files staging had already
			// granted. Keep those for the earlier service here.
			if keepProxyOwnership(env) {
				kept := 0
				for i := range migrated {
					if migrated[i].access.grant != nil {
						migrated[i].access.grant = nil
						kept++
					}
				}
				if kept != 0 {
					_, _ = fmt.Fprintf(env.out, "  [WARN] kept proxy ownership for the previously running service on paths reused during staging (count: %d)\n", kept)
				}
			}
			cleanupErr := cleanupMigratedConfigArtifacts(env, migrated)
			if !migratedFilesRestored(env, migrated) {
				// Config or binary undo may already have queued a restart.
				// Their restored versions still need the previous companion files.
				withholdServiceRestart(env)
				if cleanupErr == nil {
					cleanupErr = errors.New("could not confirm migrated config files were restored")
				}
				return errors.Join(stagedErr, cleanupErr)
			}
			var restartErr error
			if env.serviceFilesChanged {
				restartErr = restartRestoredServiceIfNeeded(ctx, env)
			}
			return errors.Join(stagedErr, cleanupErr, restartErr)
		},
	}
}

// stepRepairManagedConfigMode tightens an already-installed config that carries
// a mode the admin CLI refuses. Promotion cannot do this: it returns early when
// install runs without --config, and again when the staged bytes are identical
// to what is already there, so an upgrade over a config written by an older
// version keeps that version's mode forever. The admin CLI reads this file for
// its API token and rejects any group, world or owner-execute bit, so leaving
// the mode alone leaves every shipped admin command broken on exactly the
// installs that have been running longest.
// configModeRepairer returns the descriptor-based mode repair, letting a test
// inject a failure. One accessor for both apply and undo keeps the two halves
// using the same operation.
func configModeRepairer(env *installEnv) func(string, os.FileMode, bool) (os.FileMode, bool, error) {
	if env.repairLeafMode != nil {
		return env.repairLeafMode
	}
	return setLeafModeNoFollow
}

func stepRepairManagedConfigMode() step {
	var (
		repaired     bool
		previousMode os.FileMode
		repairedPath string
	)
	return step{
		name: "repair-config-mode",
		desc: "tighten an existing pipelock.yaml that carries a mode the admin CLI rejects",
		apply: func(_ context.Context, env *installEnv) (bool, error) {
			repaired = false
			dst := managedPipelockConfigPath(env)

			// The descriptor-based repair reads and changes the mode through one
			// O_NOFOLLOW open, so there is no path-based stat to race and no
			// separate existence probe to get wrong.
			prev, changed, err := configModeRepairer(env)(dst, modeConfigSecret, true)
			if err != nil {
				// Absence is the ordinary first-install case: promotion owns
				// creating the file. Every OTHER error, including a permission
				// or I/O failure and a symlinked leaf, must surface, or install
				// reports success while leaving a config the admin CLI refuses.
				if errors.Is(err, os.ErrNotExist) {
					return false, nil
				}
				return false, fmt.Errorf("repair %s mode: %w", dst, err)
			}
			if !changed {
				return false, nil
			}
			repaired, previousMode, repairedPath = true, prev, dst
			_, _ = fmt.Fprintf(env.out,
				"  tightened %s from %#o to %#o so the admin API commands can read it\n",
				dst, prev, modeConfigSecret)
			return true, nil
		},
		undo: func(_ context.Context, env *installEnv) error {
			if !repaired {
				return nil
			}
			// Rollback must put back the mode this step found, or a later step's
			// failure leaves the file tightened and the install half-applied.
			if _, _, err := configModeRepairer(env)(repairedPath, previousMode, false); err != nil {
				withholdServiceRestart(env)
				return fmt.Errorf("restore %s mode: %w", repairedPath, err)
			}
			repaired = false
			return nil
		},
	}
}

// stepPromotePipelockConfig moves the accepted candidate onto the managed path.
// It runs only after preflight has returned a verdict, so the managed config is
// replaced exactly once, by content the selected binary has already loaded.
func stepPromotePipelockConfig(opts installOpts) step {
	var configWritten bool
	return step{
		name: "promote-pipelock-config",
		desc: "promote the accepted config to /etc/pipelock/pipelock.yaml",
		apply: func(_ context.Context, env *installEnv) (bool, error) {
			configWritten = false
			env.serviceConfigChanged = false
			if opts.configSource == "" {
				return false, nil
			}
			stagedPath := stagedPipelockConfigPath(env)
			dst := managedPipelockConfigPath(env)
			data, err := env.readFile(stagedPath)
			if err != nil {
				return false, fmt.Errorf("read staged config %s: %w", stagedPath, err)
			}
			// Compare with the existing config (if any). Identical -> skip
			// silently. Different -> overwrite with .bak, and print a loud
			// warning so an operator running install twice with different
			// --config values is never silently misled about which one is
			// live. The previous "skip if exists" behaviour hid that case.
			if existing, readErr := env.readFile(dst); readErr == nil {
				if bytesEqual(existing, data) {
					return false, discardStagedPipelockConfig(env)
				}
				if env.previousServiceUID != "" {
					var previous struct {
						Logging        config.LoggingConfig `yaml:"logging"`
						FlightRecorder struct {
							Enabled bool   `yaml:"enabled"`
							Dir     string `yaml:"dir"`
						} `yaml:"flight_recorder"`
					}
					if yaml.Unmarshal(existing, &previous) == nil {
						env.previousAuditLog = env.auditLogPath(previous.Logging)
						// A relative directory depends on the old unit.
						if previous.FlightRecorder.Enabled && filepath.IsAbs(previous.FlightRecorder.Dir) {
							env.previousRecorderDir = filepath.Clean(previous.FlightRecorder.Dir)
						}
					}
				}
				_, _ = fmt.Fprintf(env.out,
					"  WARN: --config %s differs from existing %s; overwriting (prior content saved to %s.bak)\n",
					opts.configSource, dst, dst)
			}
			if _, err := writeServiceInstallInput(env, dst, data, modeConfigSecret); err != nil {
				return false, err
			}
			configWritten = true
			env.serviceConfigChanged = true
			return true, discardStagedPipelockConfig(env)
		},
		undo: func(ctx context.Context, env *installEnv) error {
			if !configWritten {
				return nil
			}
			err := restoreServiceInput(env, managedPipelockConfigPath(env))
			return errors.Join(err, restartRestoredServiceIfNeeded(ctx, env))
		},
	}
}

// stagedPipelockConfigPath is a sibling of the managed config so the staged
// candidate shares its directory, mode, and filesystem. Preflight runs the
// selected binary against this path.
func stagedPipelockConfigPath(env *installEnv) string {
	return managedPipelockConfigPath(env) + ".staged"
}

func discardStagedPipelockConfig(env *installEnv) error {
	if err := env.removeFile(stagedPipelockConfigPath(env)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove staged config: %w", err)
	}
	return nil
}

func stepPreflightPipelockConfig(opts installOpts) step {
	return step{
		name: "preflight-pipelock-config",
		desc: "preflight: selected pipelock binary accepts the managed config",
		apply: func(ctx context.Context, env *installEnv) (bool, error) {
			// Check a reinstall against the unit and drop-ins now on disk, which
			// are what the service will start with.
			if err := withReloadedUnits(ctx, env, func() error {
				if err := preflightPipelockConfig(ctx, env, opts, false); err != nil {
					return err
				}
				if env.previousServiceUID != "" {
					return requireProxyReplacement(env, opts, env.previousServiceUID)
				}
				return nil
			}); err != nil {
				return false, err
			}
			// The check ran and passed; report it like stepPreflight so the
			// install log does not print a completed check as [SKIP].
			return true, nil
		},
		undo: nil,
	}
}

// withReloadedUnits reloads systemd and runs a check that needs the unit files on
// disk to be the loaded ones. Package managers and network setup also change
// unit files, mostly just after boot, so a reload can be out of date by the time
// the check asks. Try again then, but never accept a stale answer.
func withReloadedUnits(ctx context.Context, env *installEnv, check func() error) error {
	const attempts = 3
	var err error
	for range attempts {
		if reloadErr := runOrErr(ctx, env, "systemctl", "daemon-reload"); reloadErr != nil {
			return reloadErr
		}
		if err = check(); !errors.Is(err, serviceenv.ErrStaleDefinitions) {
			return err
		}
	}
	return err
}

type pipelockConfigPreflightTarget struct {
	checkPath      string
	unitPath       string
	drySource      bool
	missingManaged bool
}

func preflightPipelockConfig(ctx context.Context, env *installEnv, opts installOpts, dryRun bool) error {
	target, err := pipelockConfigPreflightTargetFor(env, opts, dryRun)
	if err != nil {
		return err
	}
	if target.missingManaged {
		return missingManagedPipelockConfigError(target.unitPath)
	}
	pathCheckOpts := installOpts{
		dryRun:               dryRun,
		grantOperatorLogRead: opts.grantOperatorLogRead && !dryRun,
	}
	if target.drySource {
		pathCheckOpts.configSource = opts.configSource
		_, _ = fmt.Fprintf(env.out,
			"  [INFO] dry-run config preflight: reading --config %s for %s\n"+
				"  [INFO] The service check looks for relative files in %s. A dry run does not copy license or key files from your home. It can check an older copy or fail if the file is missing.\n",
			target.checkPath, target.unitPath, filepath.Dir(target.unitPath))
	}
	binaryHashBefore, err := env.hashFile(env.pipelockBinary)
	if err != nil {
		return fmt.Errorf("contain install config preflight failed for %s using selected binary %s: hash selected binary before check: %w. "+
			"Refusing before replacing the service binary, writing the system unit, restarting pipelock, or loading nftables rules",
			target.unitPath, env.pipelockBinary, err)
	}
	if env.checkServiceConfig == nil {
		return errors.New("contain install requires service configuration validation; refusing installer-environment fallback")
	}
	// The validator opens its executable without following a leaf symlink, but
	// install itself hashes and copies through one. Hand it the resolved regular
	// file so a symlinked --pipelock-binary is not refused with a message that
	// blames the config; the before/after hashes still bind the same content.
	validatorPath, err := filepath.Abs(env.pipelockBinary)
	if err == nil {
		validatorPath, err = filepath.EvalSymlinks(validatorPath)
	}
	if err != nil {
		return errors.New("cannot resolve selected service validator path")
	}
	candidatePath, err := filepath.Abs(target.checkPath)
	if err != nil {
		return errors.New("cannot resolve service candidate configuration path")
	}
	check := serviceenv.CheckOptions{
		Binary: validatorPath, ConfigFile: candidatePath, Service: serviceenv.Unit,
		RequireBuildCompatibility: true, AllowMissing: true, PlannedUser: env.proxyUserName,
		PlannedEnvironment: managedServiceEnvironment(env),
	}
	if dryRun {
		// Install sets this directory's mode before validating, with or without
		// --config. No staged file exists yet, so keep the operator's source
		// private and check relative companions beside the managed config.
		check.PlannedConfigDir = filepath.Dir(target.unitPath)
	} else {
		// This check sees the original unit. The later validation after
		// writing the new unit would tell us only who will run next.
		check.OnLoadedUID = func(uid uint32) {
			env.previousServiceUID = strconv.FormatUint(uint64(uid), 10)
		}
	}
	if err := env.checkServiceConfig(ctx, check); err != nil {
		if dryRun && errors.Is(err, serviceenv.ErrUnavailable) {
			_, _ = fmt.Fprintln(env.out, "  [DEFERRED] service environment validation unavailable; configuration not validated. The privileged install must set up the service account and config directory access, validate the staged configuration, then validate again before service start.")
			return requireContainForwardProxy(env, target.checkPath, target.unitPath, pathCheckOpts, false)
		}
		if dryRun && errors.Is(err, serviceenv.ErrStaleDefinitions) {
			_, _ = fmt.Fprintln(env.out, "  [DEFERRED] systemd has not loaded the current unit files, and a dry run does not reload them; configuration not validated. The install reloads them and then validates.")
			return requireContainForwardProxy(env, target.checkPath, target.unitPath, pathCheckOpts, false)
		}
		return fmt.Errorf("contain install config preflight failed for %s using selected binary %s: %w. "+
			"Refusing before replacing the service binary, writing the system unit, restarting pipelock, or loading nftables rules. Resolve the reported error and rerun install",
			target.unitPath, env.pipelockBinary, err)
	}
	binaryHashAfter, err := env.hashFile(env.pipelockBinary)
	if err != nil {
		return fmt.Errorf("contain install config preflight failed for %s using selected binary %s: hash selected binary after check: %w. "+
			"Refusing before replacing the service binary, writing the system unit, restarting pipelock, or loading nftables rules",
			target.unitPath, env.pipelockBinary, err)
	}
	if binaryHashAfter != binaryHashBefore {
		return fmt.Errorf("contain install config preflight failed for %s using selected binary %s: selected binary changed during config check. "+
			"Refusing before replacing the service binary, writing the system unit, restarting pipelock, or loading nftables rules; rerun install with a stable --pipelock-binary path",
			target.unitPath, env.pipelockBinary)
	}
	if err := requireContainForwardProxy(env, target.checkPath, target.unitPath, pathCheckOpts, false); err != nil {
		return err
	}
	if !dryRun {
		env.preflightBinaryHash = binaryHashAfter
	}
	return nil
}

func missingManagedPipelockConfigError(path string) error {
	return fmt.Errorf("contain install config preflight failed for %s: --config is required if the managed config is not already in place. "+
		"No --config was given and no config exists at the managed path, so the service would start with no configuration. "+
		"Pass --config to copy a pipelock.yaml to %s. "+
		"Refusing before replacing the service binary, writing the system unit, restarting pipelock, or loading nftables rules",
		path, path)
}

// General config validation permits fetch-only operation. Containment needs
// forwarding because its clients use CONNECT and absolute-URI requests.
func requireContainForwardProxy(env *installEnv, checkPath, displayPath string, opts installOpts, initial bool) error {
	data, err := env.readFile(checkPath)
	if err != nil {
		return fmt.Errorf("contain install config preflight failed for %s: read config: %w; refusing config promotion, binary installation, service restart, or nftables loading", displayPath, err)
	}
	if opts.configSource != "" {
		data, err = previewContainWritablePaths(env, opts.configSource, data, initial && opts.dryRun)
		if err != nil {
			return fmt.Errorf("contain install config preflight failed for %s: parse config for migration preview: %w", displayPath, err)
		}
	}
	cfg := config.Defaults()
	cfg.ForwardProxy.Enabled = false // containment requires an explicit declaration
	// The selected binary still owns full schema and build compatibility.
	// Apply runtime defaults without opening runtime files.
	if err := yaml.Unmarshal(data, cfg); err != nil {
		return fmt.Errorf("contain install config preflight failed for %s: parse config: %w; refusing config promotion, binary installation, service restart, or nftables loading", displayPath, err)
	}
	if !cfg.ForwardProxy.Enabled {
		return fmt.Errorf("contain install config preflight failed for %s: containment requires forward_proxy.enabled: true for CONNECT and absolute-URI requests; set forward_proxy.enabled: true in this config and rerun contain install; refusing config promotion, binary installation, service restart, or nftables loading", displayPath)
	}
	// The runtime owns listener validation. A known port mismatch would
	// otherwise surface only after service and network changes.
	if port := configuredProxyPort(cfg.FetchProxy.Listen, env.proxyPort); port != env.proxyPort {
		return fmt.Errorf("contain install config preflight failed for %s: fetch_proxy.listen uses port %d but setup selected %d. Use --proxy-port %d or change fetch_proxy.listen to use port %d", displayPath, port, env.proxyPort, port, env.proxyPort)
	}
	if err := requireContainWritePaths(env, cfg, displayPath, opts.dryRun); err != nil {
		return err
	}
	if initial {
		reportInstallOperatorHome(env, opts, data, cfg.Containment.Filesystem)
	}
	// An all-interface host listener can occupy another loopback address
	// even though the private network uses 127.0.0.1.
	env.plannedProxyListen = cfg.FetchProxy.Listen
	env.serviceAuditLog = env.auditLogPath(cfg.Logging)
	if opts.grantOperatorLogRead {
		if err := checkOperatorLogPath(env, opts.dryRun); err != nil {
			return fmt.Errorf("contain install config preflight failed for %s: %w", displayPath, err)
		}
	}
	env.recorderConfigured = cfg.FlightRecorder.Enabled && cfg.FlightRecorder.Dir != ""
	env.receiptFormat = cfg.FlightRecorder.ReceiptFormat
	return nil
}

// A system service can start even when the operator's tools cannot. Report
// the launch restriction before setup changes the host. The launcher still
// checks the actual home and filesystem profile on every invocation.
func reportInstallOperatorHome(env *installEnv, opts installOpts, data []byte, profile config.ContainmentFilesystem) {
	if profile.Mode == config.ContainmentFilesystemModeOff {
		return
	}
	home, err := operatorHomeDir(env)
	if err == nil && refuseUnsupportedOperatorHome(home) == nil {
		home, err = resolveOperatorHome(home)
		if errors.Is(err, fs.ErrNotExist) || (err == nil && refuseUnsupportedOperatorHome(home) == nil) {
			return
		}
	}
	// Only a source without an explicit mode can inherit enforcement. Use
	// the staging decision without printing the install message twice.
	if opts.configSource != "" && profile.Mode == "" {
		preview := *env
		preview.out = io.Discard
		candidate, modeErr := applyFreshFilesystemDefault(&preview, data)
		var planned struct {
			Containment config.ContainmentConfig `yaml:"containment"`
		}
		if modeErr != nil || yaml.Unmarshal(candidate, &planned) != nil {
			_, _ = fmt.Fprintln(env.out, "  [DEFERRED] Cannot determine whether filesystem enforcement will hide the operator's home. Check the installed settings and run a registered tool as the operator.")
			return
		}
		profile = planned.Containment.Filesystem
	}
	if profile.EffectiveMode() != config.ContainmentFilesystemModeEnforce {
		return
	}
	if err != nil {
		_, _ = fmt.Fprintf(env.out, "  [DEFERRED] Cannot resolve the home directory for %s. Check that it resolves under /home or /root before launching a registered tool.\n", env.operatorUser)
		return
	}
	_, _ = fmt.Fprintf(env.out, "  [WARN] Registered tools cannot start for %s. Filesystem enforcement cannot hide the operator home %q. "+
		"Check --operator-user. The home and its resolved path must be under /home or /root.\n", env.operatorUser, home)
}

// pipelockConfigPreflightTargetFor resolves which config path preflight checks
// and which path the operator is told about. It returns an error or a target,
// never a "no target" signal: a caller handed one of those would have to treat
// it as "nothing to check", which silently skips the whole preflight.
func pipelockConfigPreflightTargetFor(env *installEnv, opts installOpts, dryRun bool) (pipelockConfigPreflightTarget, error) {
	unitPath := managedPipelockConfigPath(env)
	if opts.configSource != "" {
		if dryRun {
			return pipelockConfigPreflightTarget{
				checkPath: filepath.Clean(opts.configSource),
				unitPath:  unitPath,
				drySource: true,
			}, nil
		}
		// Check the staged candidate, not the managed path. The managed path
		// still holds the previous config at this point, so checking it would
		// verify the config being replaced instead of the one replacing it.
		return pipelockConfigPreflightTarget{checkPath: stagedPipelockConfigPath(env), unitPath: unitPath}, nil
	}

	info, err := env.stat(unitPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return pipelockConfigPreflightTarget{unitPath: unitPath, missingManaged: true}, nil
		}
		return pipelockConfigPreflightTarget{}, fmt.Errorf("stat managed config %s for preflight: %w", unitPath, err)
	}
	if info.IsDir() {
		return pipelockConfigPreflightTarget{}, fmt.Errorf("managed config %s is a directory", unitPath)
	}
	return pipelockConfigPreflightTarget{checkPath: unitPath, unitPath: unitPath}, nil
}

func managedPipelockConfigPath(env *installEnv) string {
	return filepath.Join(env.configDir, "pipelock.yaml")
}

// declaredContainmentLoopbackServicesWithLapsed reads the already-promoted
// managed config's containment.loopback_services, the outbound-exception
// sibling of containment.metrics_exposure, so namespace-bound socket
// forwarders can be rendered. A missing managed config is treated as no
// declared exceptions; any other read/parse/validation failure fails closed.
// It also returns the expired entries it dropped. An
// expired entry is a lapsed grant: install proceeds without it, so the
// operator can re-run install to retire its doorway, while a malformed,
// duplicate, or proxy-port entry still fails install closed.
func declaredContainmentLoopbackServicesWithLapsed(env *installEnv, proxyPort int) ([]config.ContainmentLoopbackService, []config.LapsedContainmentGrant, error) {
	data, now, err := observeInstallPolicy(env)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil, nil
		}
		return nil, nil, fmt.Errorf("read managed config %s: %w", managedPipelockConfigPath(env), err)
	}
	declared, lapsed, err := parseContainmentLoopbackServicesWithLapsed(data, proxyPort, now)
	if err != nil {
		return nil, nil, fmt.Errorf("managed config %s: %w", managedPipelockConfigPath(env), err)
	}
	return declared, lapsed, nil
}

// bytesEqual compares two byte slices without dragging in the bytes
// import for one call site. Equivalent to bytes.Equal.
func bytesEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// ---------------------------------------------------------------------------
// Step 7/8: chown dirs to pipelock-proxy
// ---------------------------------------------------------------------------

// keepProxyOwnership reports whether undo leaves files with the proxy account.
// The prior service can need them to reopen its config and evidence on restart.
// Its account predates this attempt.
func keepProxyOwnership(env *installEnv) bool {
	return env.installServiceStateKnown && env.installServiceWasActive &&
		env.previousProxyUID != "" && env.previousServiceUID == env.previousProxyUID
}

// An evidence tree can hold thousands of files.
const maxOwnershipFailuresShown = 10

type installedOwnerChange struct {
	path   string
	access installAccessChange
}

func stepChownToProxy(label string, pathFn func(*installEnv) string) step {
	var changed []installedOwnerChange
	return step{
		name: "chown-" + label,
		desc: "chown " + label + " directory to pipelock-proxy:pipelock-proxy",
		apply: func(_ context.Context, env *installEnv) (bool, error) {
			changed = nil
			path := pathFn(env)
			uid, gid, err := uidGidFor(env, env.proxyUserName)
			if err != nil {
				return false, err
			}
			err = setProxyOwnership(env, path, uid, gid, &changed)
			return len(changed) != 0, err
		},
		undo: func(_ context.Context, env *installEnv) error {
			if keepProxyOwnership(env) {
				_, _ = fmt.Fprintf(env.out, "  [WARN] kept proxy ownership under %s for the previously running service\n", pathFn(env))
				return nil
			}
			// Restore children first. A failed item must not strand its
			// siblings under the account we're about to remove.
			var reported []error
			failures := 0
			for i := len(changed) - 1; i >= 0; i-- {
				item := &changed[i]
				prior := item.access.original
				if err := item.access.restore(env, item.path); err != nil {
					failures++
					if len(reported) == maxOwnershipFailuresShown {
						continue
					}
					if owner, known := (stagingOwner{}).of(prior); known {
						err = fmt.Errorf("original owner %d:%d: %w", owner.uid, owner.gid, err)
					}
					reported = append(reported, err)
				}
			}
			if failures != 0 {
				return fmt.Errorf("could not restore ownership on %d paths (showing %d): %w", failures, len(reported), errors.Join(reported...))
			}
			return nil
		},
	}
}

// walkAndChown chowns path and every descendant. Used because the runbook
// runs `chown -R` and the install needs the same recursive ownership.
func walkAndChown(env *installEnv, root string, uid, gid int) error {
	// The evidence step repeats the walk after creating any missing
	// directories. Existing entries are already covered by chown-data.
	return setProxyOwnership(env, root, uid, gid, nil)
}

func setProxyOwnership(env *installEnv, root string, uid, gid int, changed *[]installedOwnerChange) error {
	root = filepath.Clean(root)
	marker, record := browserCAMarkerPath(env), agentBrowserDefaultsRecordPath(env)
	return filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return fmt.Errorf("walk %s: %w", p, err)
		}
		p = filepath.Clean(p)
		rel, err := filepath.Rel(root, p)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
			return fmt.Errorf("refusing to chown path outside %s: %s", root, p)
		}
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		// Only the root-run browser steps read these ownership records. They
		// replace them atomically and restore the contents on failure.
		if (p == marker || p == record) && d.Type().IsRegular() {
			return nil
		}
		if changed != nil {
			info, err := d.Info()
			if err != nil {
				return fmt.Errorf("read ownership of %s: %w", p, err)
			}
			// Record only actual ownership differences. Later ACL updates
			// can change mode bits, which this step does not own.
			access := installAccessChange{original: info, mode: info.Mode() & installModeBits}
			access.recordGrant(uid, gid)
			if access.pending() {
				access.rememberEvidence(env, p)
				*changed = append(*changed, installedOwnerChange{p, access})
			}
		}
		if err := env.chown(p, uid, gid); err != nil {
			return fmt.Errorf("chown %s: %w", p, err)
		}
		return nil
	})
}

// ---------------------------------------------------------------------------
// Step 9: install pipelock binary
// ---------------------------------------------------------------------------

func stepInstallPipelockBinary() step {
	var managedUnits []managedNamespaceRuntimeUnit
	var managedStates map[string]unitRuntimeState
	// binaryWritten records that this attempt replaced the binary. Undo
	// restores it only then: after a quiesce failure the binary is untouched,
	// and restoring it would delete it or swap in an older release's backup.
	binaryWritten := false
	return step{
		name: "install-pipelock-binary",
		desc: "install pipelock binary to /usr/local/bin/pipelock (0o755)",
		apply: func(ctx context.Context, env *installEnv) (bool, error) {
			env.serviceBinaryChanged = false
			binaryWritten = false
			if env.preflightBinaryHash != "" {
				srcHash, err := env.hashFile(env.pipelockBinary)
				if err != nil {
					return false, fmt.Errorf("hash source binary before install: %w", err)
				}
				if srcHash != env.preflightBinaryHash {
					return false, fmt.Errorf("source binary %s changed after config preflight; refusing to install an unvalidated binary", env.pipelockBinary)
				}
			}
			data, err := env.readFile(env.pipelockBinary)
			if err != nil {
				return false, fmt.Errorf("read source binary: %w", err)
			}
			if env.preflightBinaryHash != "" {
				sum := sha256.Sum256(data)
				if got := hex.EncodeToString(sum[:]); got != env.preflightBinaryHash {
					return false, fmt.Errorf("source binary %s changed while reading after config preflight; refusing to install an unvalidated binary", env.pipelockBinary)
				}
			}

			// Idempotency: if /usr/local/bin/pipelock exists AND its sha256
			// matches the source, skip. This makes rerunning install over an
			// up-to-date system a no-op.
			if pathExists(env, env.pipelockTarget) {
				srcHash, err := env.hashFile(env.pipelockBinary)
				if err != nil {
					return false, err
				}
				dstHash, err := env.hashFile(env.pipelockTarget)
				if err == nil && srcHash == dstHash {
					return false, nil
				}
			}
			managedUnits, err = managedNamespaceRuntimeUnits(env)
			if err != nil {
				return false, fmt.Errorf("read managed namespace units before binary replacement: %w", err)
			}
			managedStates = captureManagedNamespaceRuntimeState(ctx, env, managedUnits)
			if err := quiesceManagedNamespaceRuntimeUnits(ctx, env, managedUnits, managedStates); err != nil {
				return true, err
			}
			if _, err := writeServiceInstallInput(env, env.pipelockTarget, data, modeWrapperExec); err != nil {
				return true, err
			}
			binaryWritten = true
			env.serviceBinaryChanged = true
			if err := restoreManagedNamespaceRuntimeUnits(ctx, env, managedUnits, managedStates); err != nil {
				return true, fmt.Errorf("restore managed namespace units after binary replacement: %w", err)
			}
			return true, nil
		},
		undo: func(ctx context.Context, env *installEnv) error {
			var errs []error
			if err := quiesceManagedNamespaceRuntimeUnits(ctx, env, managedUnits, managedStates); err != nil {
				errs = append(errs, err)
			}
			if binaryWritten {
				if err := restoreServiceInput(env, env.pipelockTarget); err != nil {
					errs = append(errs, err)
				}
			}
			if err := restartRestoredServiceIfNeeded(ctx, env); err != nil {
				errs = append(errs, err)
			}
			if err := restoreManagedNamespaceRuntimeUnits(ctx, env, managedUnits, managedStates); err != nil {
				errs = append(errs, err)
			}
			return errors.Join(errs...)
		},
	}
}

// ---------------------------------------------------------------------------
// Step 10: write integrity pin
// ---------------------------------------------------------------------------

func stepWriteIntegrityPin() step {
	var dir, pin installAccessChange
	var written bool
	return step{
		name: "write-integrity-pin",
		desc: "pin installed binary SHA-256 (TOFU) to /etc/pipelock/integrity/binary-pin.sha256",
		apply: func(_ context.Context, env *installEnv) (bool, error) {
			dir, pin, written = installAccessChange{}, installAccessChange{}, false
			if !pathExists(env, env.pipelockTarget) {
				return false, fmt.Errorf("pipelock binary not installed at %s", env.pipelockTarget)
			}
			info, err := inspectInstallDir(env, env.integrityDir)
			if err != nil {
				return false, err
			}
			dir = installAccessChange{original: info, mode: modeDirPrivate}
			if err := env.mkdirAll(env.integrityDir, modeDirSystem); err != nil {
				return false, fmt.Errorf("mkdir %s: %w", env.integrityDir, err)
			}
			hash, err := env.hashFile(env.pipelockTarget)
			if err != nil {
				return false, err
			}
			contents := []byte(hash + "\n")

			// A matching pin can still need a mode repair. Its owner was
			// handled by chown-config. Never consume a backup for chmod.
			if existing, err := env.readFile(env.integrityPin); err == nil {
				if strings.TrimSpace(string(existing)) == hash {
					info, err := env.lstat(env.integrityPin)
					if err != nil {
						return false, fmt.Errorf("stat integrity pin: %w", err)
					}
					if !info.Mode().IsRegular() {
						return false, fmt.Errorf("integrity pin %s is not a regular file", env.integrityPin)
					}
					pin = installAccessChange{original: info, mode: modePinSecret}
					return dir.pending() || pin.pending(), ensureIntegrityOwnership(env)
				}
			}
			if err := backupAndWrite(env, env.integrityPin, contents, modePinSecret); err != nil {
				return false, err
			}
			written = true
			return true, ensureIntegrityOwnership(env)
		},
		undo: func(_ context.Context, env *installEnv) error {
			var err error
			if written {
				err = restoreBackup(env, env.integrityPin)
				written = err != nil
			} else {
				err = pin.restore(env, env.integrityPin)
			}
			return errors.Join(err, dir.restore(env, env.integrityDir))
		},
	}
}

func ensureIntegrityOwnership(env *installEnv) error {
	uid, gid, err := uidGidFor(env, env.proxyUserName)
	if err != nil {
		return err
	}
	if err := env.chmod(env.integrityDir, modeDirPrivate); err != nil {
		return fmt.Errorf("chmod %s: %w", env.integrityDir, err)
	}
	if err := env.chown(env.integrityDir, uid, gid); err != nil {
		return fmt.Errorf("chown %s: %w", env.integrityDir, err)
	}
	if err := env.chmod(env.integrityPin, modePinSecret); err != nil {
		return fmt.Errorf("chmod %s: %w", env.integrityPin, err)
	}
	if err := env.chown(env.integrityPin, uid, gid); err != nil {
		return fmt.Errorf("chown %s: %w", env.integrityPin, err)
	}
	return nil
}

// ---------------------------------------------------------------------------
// Step 11: stop the user-mode pipelock service
// ---------------------------------------------------------------------------

func stepStopUserService(opts installOpts) step {
	var stopped bool
	desc := "leave the operator's Pipelock user service running"
	if opts.stopUserProxy {
		desc = "stop the operator's Pipelock user service if running, keeping login settings"
	}
	return step{
		name: "stop-user-pipelock",
		desc: desc,
		apply: func(ctx context.Context, env *installEnv) (bool, error) {
			stopped = false
			if err := checkUserProxyChange(ctx, env, opts, false); err != nil {
				return false, err
			}
			if !opts.stopUserProxy {
				return false, nil
			}
			if _, active := userProxyState(ctx, env); !active {
				return false, nil
			}
			if err := runOrErr(ctx, env, "systemctl", "--user", "-M", env.operatorUser+"@.host", "stop", "pipelock"); err != nil {
				return true, err
			}
			stopped = true
			return true, nil
		},
		// undo restarts only when this install attempt actually stopped
		// the operator service. It deliberately does not enable/disable
		// the unit, preserving the operator's previous enablement state.
		undo: func(ctx context.Context, env *installEnv) error {
			if env.operatorUser == "" || !stopped {
				return nil
			}
			return runOrErr(ctx, env, "systemctl", "--user", "-M", env.operatorUser+"@.host", "start", "pipelock")
		},
	}
}

// Even a status query via systemctl --user -M can start an idle user
// manager and its login services. Ask the system manager first. This is a
// snapshot, not a lock against a concurrent logout.
func operatorManagerActive(ctx context.Context, env *installEnv) bool {
	uid, err := operatorUIDFromEnv(env)
	if err == nil && uid >= 0 {
		unit := fmt.Sprintf("user@%d.service", uid)
		out, code, err := env.runCmd(ctx, "systemctl", "show", "--property=ActiveState", "--value", unit)
		if err == nil && code == 0 {
			if active, known := installUnitActive(out); known {
				return active
			}
		}
	}
	_, _ = fmt.Fprintf(env.out, "  [WARN] Could not confirm the user manager is active for %s. Skipped checking the user service.\n", env.operatorUser)
	return false
}

// systemd keeps a unit active during a reload or mount refresh. A start
// or stop in progress doesn't establish either state.
func installUnitActive(state string) (active, known bool) {
	switch strings.TrimSpace(state) {
	case systemctlActive, "reloading", "refreshing":
		return true, true
	case systemctlInactive, systemctlFailed:
		return false, true
	default:
		return false, false
	}
}

// ---------------------------------------------------------------------------
// Step 12: write the system pipelock.service unit
// ---------------------------------------------------------------------------

func stepWriteSystemUnit(opts installOpts) step {
	return step{
		name: "write-system-unit",
		desc: "write /etc/systemd/system/pipelock.service",
		apply: func(ctx context.Context, env *installEnv) (bool, error) {
			env.serviceUnitChanged = false
			if err := checkSystemProxyChange(ctx, env, opts, false); err != nil {
				return false, err
			}
			env.systemdVersion = detectSystemdVersion(ctx, env)
			body := renderSystemUnit(env)
			// Idempotency: only write if content differs.
			if existing, err := env.readFile(env.systemUnitPath); err == nil && string(existing) == body {
				return false, nil
			}
			if _, err := writeServiceInstallInput(env, env.systemUnitPath, []byte(body), modeUnitFile); err != nil {
				return false, err
			}
			env.serviceUnitChanged = true
			return true, nil
		},
		undo: func(ctx context.Context, env *installEnv) error {
			restoreErr := restoreServiceInput(env, env.systemUnitPath)
			if env.serviceRestoreFailed {
				return restoreErr
			}
			if err := runOrErr(ctx, env, "systemctl", "daemon-reload"); err != nil {
				// systemd still has the replacement unit loaded.
				withholdServiceRestart(env)
				return errors.Join(restoreErr, err)
			}
			return errors.Join(restoreErr, restartRestoredServiceIfNeeded(ctx, env))
		},
	}
}

// systemdNotifyReloadMinVersion is the first systemd release that understands
// Type=notify-reload (systemd.service(5): "Added in version 253"). Older
// systemd refuses to load such a unit, so the installer renders the legacy
// simple unit there instead of breaking the whole install.
const systemdNotifyReloadMinVersion = 253

// detectSystemdVersion reports the major version of the systemd that will
// actually load the unit, or 0 when it cannot be read. The caller treats 0 as
// "render the shape that loads everywhere", so an unreadable version costs the
// newer unit type and never costs the install.
//
// The ONLY authority is the running manager's own Version property, read from
// PID 1 by `systemctl show --property=Version`. There is deliberately no
// fallback to `systemctl --version`, which reports the version of the systemctl
// BINARY: on any host that upgraded the systemd package without rebooting, the
// binary is newer than PID 1, so trusting it renders Type=notify-reload for a
// manager that cannot load the unit and the proxy service stops starting. A
// fallback can only ever over-read here, because the one case it would cover is
// the one case where the two versions disagree. Failing to legacy is the
// availability-safe direction: the legacy unit loads on every systemd.
func detectSystemdVersion(ctx context.Context, env *installEnv) int {
	out, code, err := env.runCmd(ctx, "systemctl", "show", "--property=Version", "--value")
	if err != nil || code != 0 {
		return 0
	}
	field := strings.TrimPrefix(strings.TrimSpace(firstLine(out)), "Version=")
	field = strings.Trim(field, `"`)
	return leadingVersionNumber(field)
}

// firstLine returns the first line of out, which is where the version probe
// puts the value.
func firstLine(out string) string {
	if index := strings.IndexByte(out, '\n'); index >= 0 {
		return out[:index]
	}
	return out
}

// leadingVersionNumber reads the leading integer of a systemd version string
// such as "258", "252.36-1~deb12u1" or "258~rc1", and returns 0 when there is
// none. Only the leading digits are read, so a distribution's package suffix
// can never be mistaken for the version.
func leadingVersionNumber(field string) int {
	end := 0
	for end < len(field) && field[end] >= '0' && field[end] <= '9' {
		end++
	}
	if end == 0 {
		return 0
	}
	version, err := strconv.Atoi(field[:end])
	if err != nil || version <= 0 {
		return 0
	}
	return version
}

// managedServiceEnvironment is shared by the provisional observer and unit.
// XDG_STATE_HOME keeps writable runtime state under the service data directory.
func managedServiceEnvironment(env *installEnv) []string {
	return []string{config.ContainmentManagedEnvKey + "=" + config.ContainmentManagedEnvValue, "XDG_STATE_HOME=" + filepath.Join(env.dataDir, "state")}
}

func managedServiceArgv(env *installEnv) []string {
	return []string{env.pipelockTarget, "run", "--config", managedPipelockConfigPath(env), "--capture-output", filepath.Join(env.dataDir, "captures")}
}

// renderSystemUnit produces the pipelock.service body. Inline here so tests
// can call it directly without a tmpdir. The hardening directives mirror
// the runbook; the firewall is the real boundary, these are defense in
// depth.
func renderSystemUnit(env *installEnv) string {
	// On systemd 253+ the unit is Type=notify-reload: systemd sends SIGHUP
	// itself and `systemctl reload` waits for the daemon's own verdict. No
	// ExecReload there, because one that also sends SIGHUP would run every
	// reload twice. Older systemd cannot load that type, so it gets the
	// legacy simple unit whose reload only confirms signal delivery; the
	// daemon's notifier is a no-op there because no NOTIFY_SOCKET exists.
	serviceType := "Type=simple"
	reloadLines := []string{"ExecReload=/bin/kill -HUP $MAINPID"}
	if env.systemdVersion >= systemdNotifyReloadMinVersion {
		serviceType = "Type=notify-reload"
		reloadLines = []string{"NotifyAccess=main"}
	}
	lines := []string{
		"[Unit]",
		"Description=Pipelock AI Egress Proxy",
		"Documentation=https://github.com/luckyPipewrench/pipelock",
		"After=network-online.target",
		"Wants=network-online.target",
		"",
		"[Service]",
		serviceType,
		"User=" + env.proxyUserName,
		"Group=" + env.proxyUserName,
	}
	// Use the same declarations for provisional validation and rendering.
	for _, assignment := range managedServiceEnvironment(env) {
		lines = append(lines, "Environment="+assignment)
	}
	lines = append(lines, "ExecStart="+strings.Join(managedServiceArgv(env), " "))
	lines = append(lines, reloadLines...)
	lines = append(lines,
		"Restart=on-failure",
		"RestartSec=5",
		// Stated rather than inherited: under Type=notify-reload the start job
		// is bounded by this budget until READY=1 arrives, and a host that
		// overrides DefaultTimeoutStartSec to infinity would otherwise turn a
		// stuck start into a hung boot dependency. 90 s is systemd's stock
		// default, so ordinary hosts see no change.
		fmt.Sprintf("TimeoutStartSec=%d", int64(cliutil.ServiceStartTimeout/time.Second)),
		// Stated for the opposite reason: closing the receipt group at shutdown
		// can outlast systemd's 90 s stock stop budget on a small host with a
		// long history, and a SIGKILL there leaves the run unsealed.
		fmt.Sprintf("TimeoutStopSec=%d", int64(cliutil.ServiceStopTimeout/time.Second)),
		"",
		"NoNewPrivileges=true",
		"ProtectSystem=strict",
	)
	body := strings.Join(lines, "\n")
	hasProtectedHomePath := false
	for _, path := range env.serviceReadOnlyPaths {
		if isProtectedHomePath(path) {
			hasProtectedHomePath = true
			break
		}
	}
	if !hasProtectedHomePath {
		body += "\nProtectHome=true"
	} else {
		// tmpfs hides every home path; the bind allow-list below exposes only
		// configured file-sentry roots. DAC/ACL checks still apply inside them.
		body += "\nProtectHome=tmpfs"
	}
	for _, path := range env.serviceReadOnlyPaths {
		body += "\nBindReadOnlyPaths=-" + strconv.Quote(strings.ReplaceAll(path, "%", "%%"))
	}
	return body + "\n" + strings.Join([]string{
		"ReadWritePaths=" + env.dataDir,
		"PrivateTmp=true",
		"ProtectKernelTunables=true",
		"ProtectKernelModules=true",
		"ProtectControlGroups=true",
		"RestrictNamespaces=true",
		"LockPersonality=true",
		"MemoryDenyWriteExecute=true",
		"RestrictRealtime=true",
		"RestrictSUIDSGID=true",
		"",
		"[Install]",
		"WantedBy=multi-user.target",
		"",
	}, "\n")
}

// ---------------------------------------------------------------------------
// Step 13: daemon-reload + enable --now
// ---------------------------------------------------------------------------

func stepEnableSystemUnit() step {
	var preStateKnown bool
	var wasActive bool
	var wasEnabled bool
	var restarted bool
	return step{
		name: "enable-system-pipelock",
		desc: "systemctl daemon-reload + enable --now pipelock.service",
		apply: func(ctx context.Context, env *installEnv) (bool, error) {
			// This is the prospective unit after its replacement and reload.
			// Checking the previous unit's environment before writing it cannot
			// prove that an upgrade will still resolve its configuration inputs.
			if err := withReloadedUnits(ctx, env, func() error {
				return validateProspectivePipelockConfig(ctx, env)
			}); err != nil {
				return false, err
			}
			activeOut, code, err := env.runCmd(ctx, "systemctl", "show", "--property=ActiveState", "--value", "pipelock")
			if err != nil {
				return false, fmt.Errorf("read pipelock service active state: %w", err)
			}
			if code != 0 {
				return false, fmt.Errorf("read pipelock service active state: systemctl exited %d: %s", code, oneLine(activeOut))
			}
			var known bool
			wasActive, known = installUnitActive(activeOut)
			if !known {
				return false, fmt.Errorf("pipelock service active state %q is unresolved; retry install once systemd reports a stable state", oneLine(activeOut))
			}
			enabledOut, _, _ := env.runCmd(ctx, "systemctl", "is-enabled", "pipelock")
			wasEnabled = strings.TrimSpace(enabledOut) == systemctlEnabled
			preStateKnown = true
			env.installServiceWasActive = wasActive
			env.installServiceStateKnown = true
			env.pendingServiceRestarted = false
			pending, err := pendingServiceInstall(env)
			if err != nil {
				return false, err
			}
			pendingOnlyRestart := pending && !env.serviceConfigChanged && !env.serviceFilesChanged
			runtimeChanged := pending || env.serviceBinaryChanged || env.serviceConfigChanged || env.serviceFilesChanged || env.serviceUnitChanged || env.serviceIdentityChanged
			if !wasActive {
				return true, runOrErr(ctx, env, "systemctl", "enable", "--now", "pipelock")
			}
			if !wasEnabled {
				if err := runOrErr(ctx, env, "systemctl", "enable", "pipelock"); err != nil {
					return true, err
				}
			}
			if !runtimeChanged {
				return !wasEnabled, nil
			}
			// The replacement can run, or keep retrying, after a failed or
			// interrupted restart. Undo has to stop it then as well.
			restarted = true
			if err := runOrErr(ctx, env, "systemctl", "restart", "pipelock"); err != nil {
				return true, err
			}
			env.pendingServiceRestarted = pendingOnlyRestart
			return true, nil
		},
		undo: func(ctx context.Context, env *installEnv) error {
			if !preStateKnown {
				// Explicit rollback command path: no apply pre-state exists,
				// so remove the containment-managed system service.
				if err := runSystemctlCleanupUnit(ctx, env, "disable", "--now", "pipelock"); err != nil {
					return fmt.Errorf("disable pipelock for rollback: %w", err)
				}
				if err := runOrErr(ctx, env, "systemctl", "daemon-reload"); err != nil {
					return fmt.Errorf("systemctl daemon-reload after rollback: %w", err)
				}
				return nil
			}
			if !wasEnabled {
				if err := runSystemctlCleanupUnit(ctx, env, "disable", "pipelock"); err != nil {
					return fmt.Errorf("restore disabled pipelock state: %w", err)
				}
			}
			// Stop a replacement running under a different account before
			// restoring file access and removing any user we just created.
			// The original unit restarts after its files have been restored.
			if !wasActive || (restarted && (env.serviceUnitChanged || env.serviceIdentityChanged) && !keepProxyOwnership(env)) {
				if err := runSystemctlCleanupUnit(ctx, env, "stop", "pipelock"); err != nil {
					return fmt.Errorf("stop pipelock during rollback: %w", err)
				}
				env.previousServiceStopped = wasActive
			}
			if err := runOrErr(ctx, env, "systemctl", "daemon-reload"); err != nil {
				return fmt.Errorf("systemctl daemon-reload after restoring pipelock state: %w", err)
			}
			return nil
		},
	}
}

const pendingServiceInstallRecord = "Pipelock contain install: proxy runtime update pending\n"

func pendingServiceInstallPath(env *installEnv) string {
	// The system unit's directory is outside the writable trees of the proxy
	// and the contained agent.
	return env.systemUnitPath + ".install-pending"
}

func pendingServiceInstall(env *installEnv) (bool, error) {
	path := pendingServiceInstallPath(env)
	if err := ensureSafeDirectory(env, filepath.Dir(path)); err != nil {
		return false, fmt.Errorf("inspect pending proxy install %s: %w", path, err)
	}
	info, err := env.lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("inspect pending proxy install %s: %w", path, err)
	}
	if !info.Mode().IsRegular() || info.Size() != int64(len(pendingServiceInstallRecord)) {
		return false, fmt.Errorf("pending proxy install %s has an unrecognized file type or size", path)
	}
	body, err := env.readFile(path)
	if err != nil {
		return false, fmt.Errorf("read pending proxy install %s: %w", path, err)
	}
	if string(body) != pendingServiceInstallRecord {
		return false, fmt.Errorf("pending proxy install %s has unrecognized contents", path)
	}
	return true, nil
}

func writeServiceInstallInput(env *installEnv, path string, data []byte, mode os.FileMode) (bool, error) {
	// Persist the restart requirement before changing any startup input. A
	// killed installer can leave identical inputs for the next attempt.
	pending, err := pendingServiceInstall(env)
	if err != nil {
		return false, err
	}
	if !pending {
		if err := env.writeFile(pendingServiceInstallPath(env), []byte(pendingServiceInstallRecord), modeConfigSecret); err != nil {
			return false, fmt.Errorf("record pending proxy install: %w", err)
		}
	}
	return backupAndWriteTracked(env, path, data, mode)
}

func clearPendingServiceInstall(env *installEnv) error {
	pending, err := pendingServiceInstall(env)
	if err != nil || !pending {
		return err
	}
	if err := env.removeFile(pendingServiceInstallPath(env)); err != nil {
		return fmt.Errorf("clear pending proxy install: %w", err)
	}
	return nil
}

func validateProspectivePipelockConfig(ctx context.Context, env *installEnv) error {
	if env.checkServiceConfig == nil {
		return errors.New("prospective unit configuration validator is unavailable; refusing service start")
	}
	if env.preflightBinaryHash == "" {
		return errors.New("config-preflight binary identity is missing; refusing service start")
	}
	hash, err := env.hashFile(env.pipelockTarget)
	if err != nil || hash != env.preflightBinaryHash {
		return errors.New("installed binary differs from config-preflight binary; refusing service start")
	}
	if err := env.checkServiceConfig(ctx, serviceenv.CheckOptions{
		Binary: env.pipelockTarget, ConfigFile: managedPipelockConfigPath(env), Service: serviceenv.Unit,
		RequireBuildCompatibility: true, ExpectedFragmentPath: env.systemUnitPath,
		ExpectedExecStart: managedServiceArgv(env),
		ExpectedUser:      env.proxyUserName,
	}); err != nil {
		return fmt.Errorf("prospective pipelock.service configuration validation failed before service start: %w", err)
	}
	hash, err = env.hashFile(env.pipelockTarget)
	if err != nil || hash != env.preflightBinaryHash {
		return errors.New("installed binary changed during prospective config validation; refusing service start")
	}
	return nil
}

// restoreServiceInput restores a file the previous service starts from. If the
// file itself is back, a failure to move an older archived backup is reported
// but doesn't prevent the restart.
func restoreServiceInput(env *installEnv, path string) error {
	err := restoreBackup(env, path)
	if err != nil && !env.restoredBackups[filepath.Clean(path)] {
		withholdServiceRestart(env)
	}
	return err
}

// withholdServiceRestart cancels a queued restart and blocks later ones in this
// rollback. Other undo steps can succeed and ask for a restart, but the previous
// service can't run without everything it starts from.
func withholdServiceRestart(env *installEnv) {
	env.serviceRestoreFailed = true
	env.serviceRestartPending = false
}

func restartRestoredServiceIfNeeded(ctx context.Context, env *installEnv) error {
	if !env.installServiceStateKnown || !env.installServiceWasActive || env.serviceRestoreFailed {
		return nil
	}
	if env.deferServiceRestart {
		env.serviceRestartPending = true
		return nil
	}
	return runOrErr(ctx, env, "systemctl", "restart", "pipelock")
}

func restartRestoredServiceAfterRollback(ctx context.Context, env *installEnv) error {
	if !env.serviceRestartPending {
		return nil
	}
	env.serviceRestartPending = false
	return runOrErr(ctx, env, "systemctl", "restart", "pipelock")
}

// ---------------------------------------------------------------------------
// Step 14: export pipelock TLS CA
// ---------------------------------------------------------------------------

func stepExportPipelockCA() step {
	wrote := false
	return step{
		name: "export-pipelock-ca",
		desc: "export pipelock TLS-MITM CA to /etc/pipelock/ca.pem",
		apply: func(ctx context.Context, env *installEnv) (bool, error) {
			wrote = false
			current, err := currentPipelockCA(ctx, env)
			if err != nil {
				return false, err
			}
			changed, err := backupAndWriteIfChanged(env, env.caExportPath, current, modeCAReadable)
			if err != nil {
				return false, fmt.Errorf("write current Pipelock CA export: %w", err)
			}
			// Everything below runs AFTER the file has already been mutated, so
			// each failure restores the previous export itself. If that
			// restore fails, report applied so rollback retries it (the
			// restore is safe to repeat) and reports it if it still cannot.
			restore := func(cause error) (bool, error) {
				if !changed {
					return false, cause
				}
				if rerr := restoreBackup(env, env.caExportPath); rerr != nil {
					wrote = true
					return true, fmt.Errorf("%w (and restoring the previous export failed: %w)", cause, rerr)
				}
				return false, cause
			}
			exported, err := env.readFile(env.caExportPath)
			if err != nil {
				return restore(fmt.Errorf("read exported Pipelock CA %s: %w", env.caExportPath, err))
			}
			verifiedCurrent, err := currentPipelockCA(ctx, env)
			if err != nil {
				return restore(fmt.Errorf("read current Pipelock CA after export: %w", err))
			}
			if !bytes.Equal(exported, verifiedCurrent) {
				return restore(fmt.Errorf("exported Pipelock CA %s does not match the selected Pipelock CA", env.caExportPath))
			}
			wrote = changed
			return changed, nil
		},
		undo: func(_ context.Context, env *installEnv) error {
			if !wrote || env.pendingServiceRestarted {
				return nil
			}
			return restoreBackup(env, env.caExportPath)
		},
	}
}

// ---------------------------------------------------------------------------
// Step 15: write /etc/pipelock/combined-ca.pem
// ---------------------------------------------------------------------------

func stepWriteCombinedCABundle() step {
	return step{
		name: "write-combined-ca",
		desc: "build /etc/pipelock/combined-ca.pem (system bundle + pipelock CA)",
		apply: func(_ context.Context, env *installEnv) (bool, error) {
			sys, err := env.readFile(env.systemCABundlePath)
			if err != nil {
				return false, fmt.Errorf("read system CA bundle %s: %w", env.systemCABundlePath, err)
			}
			pl, err := env.readFile(env.caExportPath)
			if err != nil {
				return false, fmt.Errorf("read pipelock CA %s: %w", env.caExportPath, err)
			}
			bundle := append([]byte{}, sys...)
			if len(bundle) > 0 && bundle[len(bundle)-1] != '\n' {
				bundle = append(bundle, '\n')
			}
			bundle = append(bundle, pl...)

			if existing, err := env.readFile(env.caBundlePath); err == nil && string(existing) == string(bundle) {
				return false, nil
			}
			if err := backupAndWrite(env, env.caBundlePath, bundle, modeCAReadable); err != nil {
				return false, err
			}
			return true, nil
		},
		undo: func(_ context.Context, env *installEnv) error {
			if env.pendingServiceRestarted {
				return nil
			}
			return restoreBackup(env, env.caBundlePath)
		},
	}
}

// ---------------------------------------------------------------------------
// Step 16: nftables rules (write + validate + load + enable service)
// ---------------------------------------------------------------------------

func stepInstallNFTRules() step {
	return step{
		name:  "install-nft-rules",
		desc:  "write + load /etc/nftables.d/50-pipelock-containment.nft + persist and expiry reconciliation units",
		apply: stepInstallNFTRulesApplyLocked,
		undo:  stepInstallNFTRulesUndo,
	}
}

// stepInstallNFTRulesApplyLocked wraps stepInstallNFTRulesApply in the
// exclusive reconcile lock shared with `contain reload-nft-rules` (see
// withContainmentReconcileLock): this step snapshots the just-promoted
// managed config, applies the kernel transaction, and persists the rules file,
// and a concurrent boot-time or
// operator reload must not interleave with any of that.
func stepInstallNFTRulesApplyLocked(ctx context.Context, env *installEnv) (bool, error) {
	// The reconcile lock lives beside the nft rules file (see
	// containmentReconcileLockPathFor), so on a clean host -- or an older
	// install predating /etc/nftables.d -- that directory does not exist
	// yet the FIRST time this step ever runs. withContainmentReconcileLock's
	// O_CREAT open cannot create the lock file's PARENT directory, only the
	// file itself, so acquiring the lock before the directory exists fails
	// ENOENT and install stops before applying a single rule -- and the
	// prescribed recovery ("rerun install") would hit the identical
	// failure, since install is what just failed. Ensure the directory
	// exists and is safe to use BEFORE ever touching the lock.
	if err := ensureNFTRulesDirSafe(env); err != nil {
		return false, err
	}
	if env.reconcileLockPath == "" || env.reconcileLockHeld {
		// A test env that never set a lock path is not exercising locking;
		// production always sets defaultContainmentReconcileLockPath.
		return stepInstallNFTRulesApply(ctx, env)
	}
	lockFn := env.lockFn
	if lockFn == nil {
		lockFn = withContainmentReconcileLock
	}
	var changed bool
	err := lockFn(env.reconcileLockPath, func() error {
		var applyErr error
		changed, applyErr = stepInstallNFTRulesApply(ctx, env)
		return applyErr
	})
	return changed, err
}

// ensureNFTRulesDirSafe securely creates the nft rules directory (and, by
// extension, the directory the reconcile lock lives in -- they are the
// same directory) BEFORE the reconcile lock is ever acquired there.
// ensureSafeDirectory (osops.go, shared with every other privileged-write
// path in this package) walks and lstats each path component and refuses a
// symlink anywhere in the ancestry or at the target itself, so this cannot
// be redirected into an attacker- or accident-controlled location. The
// directory is created 0o755, root-owned (mkdirAll/chmod run as this
// process, which for `contain install` is always root) -- the identical
// mode the later rules-write step already uses, and deliberately NOT
// chowned to pipelock-proxy: only root and the proxy account's own
// membership needs read access to the rules file, and the lock file this
// directory now also holds must stay outside the proxy-writable data
// directory (see withContainmentReconcileLock's doc comment for why).
// stepInstallNFTRulesApply's own mkdir/chmod of the same directory becomes
// an idempotent no-op once this has already run.
func ensureNFTRulesDirSafe(env *installEnv) error {
	dir := filepath.Dir(env.nftRulesPath)
	if err := ensureSafeDirectory(env, dir); err != nil {
		return fmt.Errorf("nft rules directory %s: %w", dir, err)
	}
	// Create the directory only when it is absent, and set the mode only on
	// the directory this call created. A no-op reinstall must not widen a
	// directory an operator or distribution deliberately keeps stricter than
	// 0755: this helper runs before the rules-unchanged early return, so an
	// unconditional chmod here would rewrite the mode on every reinstall.
	if _, err := env.stat(dir); err == nil {
		return nil
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("stat %s: %w", dir, err)
	}
	if err := env.mkdirAll(dir, modeDirReadable); err != nil {
		return fmt.Errorf("mkdir %s: %w", dir, err)
	}
	if err := env.chmod(dir, modeDirReadable); err != nil {
		return fmt.Errorf("chmod %s: %w", dir, err)
	}
	return nil
}

// preflightInstallNFTRules observes only: it must run before even creating the
// reconcile lock's parent directory. Apply observes again under that lock, so
// this early refusal cannot authorize a later write against stale state.
func preflightInstallNFTRules(ctx context.Context, env *installEnv, configPath string) error {
	if err := expectPrivilegedExecutablePath(env.stat, "nft", nftExecutable(env)); err != nil {
		return err
	}
	snapshot := *env
	snapshot.readFile, _ = snapshotReconcileReads(env.readFile)
	env = &snapshot
	observation, err := observeInstallNFTRules(ctx, env)
	if err != nil {
		return err
	}
	data, err := env.readFile(configPath)
	if err != nil {
		return fmt.Errorf("read prospective managed config %s: %w", configPath, err)
	}
	policy, err := installNFTRulesPolicy(env, observation, configPath, data, time.Now())
	if err != nil {
		var missing user.UnknownUserError
		if errors.As(err, &missing) &&
			(string(missing) == env.agentUserName || string(missing) == env.proxyUserName) &&
			observation.live == "" {
			// useradd chooses new UIDs. No invented identity can classify an
			// existing chain; only confirmed absence permits this clean-install
			// deferral. The apply step checks the real identities before writing.
			_, _ = fmt.Fprintf(env.out, "[DEFERRED] nft reconciliation: %v; managed chain is absent; recheck after creating managed users\n", err)
			return nil
		}
		return installNFTIdentityError(env, observation, err)
	}
	return planNFTReconciliation(policy, observation).err()
}

// installNFTIdentityError keeps a present chain from being reported as a bare
// missing-user lookup. Apply uses the same wording as the early refusal.
func installNFTIdentityError(env *installEnv, observation nftReconcileObservation, err error) error {
	var missing user.UnknownUserError
	if observation.live != "" && errors.As(err, &missing) &&
		(string(missing) == env.agentUserName || string(missing) == env.proxyUserName) {
		return fmt.Errorf("nft chain inet %s %s is present and %w; restore the missing managed user before retrying nft reconciliation", env.nftTableOrDefault(), env.nftChainOrDefault(), err)
	}
	return err
}

func installNFTRulesPolicy(env *installEnv, observation nftReconcileObservation, configPath string, listenerData []byte, policyTime time.Time) (nftReconcilePolicy, error) {
	agentListener, err := agentListenerFromConfigBytes(listenerData)
	if err != nil {
		return nftReconcilePolicy{}, fmt.Errorf("managed listener config %s: %w", configPath, err)
	}
	loopbackServices, err := parseContainmentLoopbackServicesFromConfigBytes(listenerData, env.proxyPort, policyTime)
	if err != nil {
		return nftReconcilePolicy{}, fmt.Errorf("managed config %s: %w", configPath, err)
	}
	operatorUID, err := operatorUIDFromEnv(env)
	if err != nil {
		return nftReconcilePolicy{}, err
	}
	proxyUID, agentUID, err := resolveUIDs(env)
	if err != nil {
		return nftReconcilePolicy{}, err
	}
	body := renderNFTRulesWithServices(nftRuleOptions{
		OperatorUID:      operatorUID,
		ProxyUID:         proxyUID,
		AgentUID:         agentUID,
		ProxyPort:        env.proxyPort,
		Table:            env.nftTableOrDefault(),
		Chain:            env.nftChainOrDefault(),
		LoopbackServices: loopbackServices,
		AgentListener:    agentListener,
	})

	return nftReconcilePolicy{
		rules: body, table: env.nftTableOrDefault(), chain: env.nftChainOrDefault(),
		uids:  nftRulesHeaderUIDs{operatorUID: operatorUID, proxyUID: proxyUID, agentUID: agentUID, proxyPort: env.proxyPort},
		prior: priorNFTRulesHeaders(env.readFile, env.nftRulesPath, []byte(observation.persisted)),
	}, nil
}

func observeInstallNFTRules(ctx context.Context, env *installEnv) (nftReconcileObservation, error) {
	persisted, err := env.readFile(env.nftRulesPath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nftReconcileObservation{}, fmt.Errorf("read %s: %w", env.nftRulesPath, err)
	}
	live, err := observeNFTManagedChain(ctx, env.runCmd, nftExecutable(env), env.nftTableOrDefault(), env.nftChainOrDefault())
	if err != nil {
		return nftReconcileObservation{}, err
	}
	return nftReconcileObservation{persisted: string(persisted), live: live}, nil
}

func stepInstallNFTRulesApply(ctx context.Context, env *installEnv) (bool, error) {
	// The renderer requires nft check mode (0.8+) as well as skuid and counters.
	if err := checkNFTVersion(ctx, env); err != nil {
		return false, err
	}
	listenerData, policyTime, err := observeInstallPolicy(env)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return false, fmt.Errorf("read managed listener config: %w", err)
	}
	observation, err := observeInstallNFTRules(ctx, env)
	if err != nil {
		return false, err
	}
	policy, err := installNFTRulesPolicy(env, observation, managedPipelockConfigPath(env), listenerData, policyTime)
	if err != nil {
		return false, installNFTIdentityError(env, observation, err)
	}
	plan := planNFTReconciliation(policy, observation)
	if err := plan.err(); err != nil {
		return false, err
	}
	body, tableLoaded := policy.rules, plan.hadChain
	rulesMatch := !plan.fileChanged
	liveRulesDrifted := plan.kernelChanged
	// Capture every state rollback must restore before changing any rules or
	// unit. In particular, a service-unit write can succeed while the timer
	// write fails; rollback must then preserve a previously enabled timer.
	if err := captureNFTUnitFilePreState(env); err != nil {
		return false, err
	}
	captureNFTPreState(ctx, env)
	// Rollback must know the table was live before this attempt even when
	// its contents could not be captured, so it never deletes it.
	if tableLoaded && !env.nftTableMutatedByInstall {
		env.nftTableLoadedBeforeInstall = true
	}
	rulesChanged := false
	if !rulesMatch {
		// No mkdir or chmod here. ensureNFTRulesDirSafe already ran, before
		// the reconcile lock and before either path into this function, and
		// it deliberately sets the mode ONLY on a directory it created. An
		// unconditional chmod here rewrote that mode on every rules change,
		// so an operator who hardened the rules directory had it widened
		// again the next time the rules body moved.
		if err := backupAndWrite(env, env.nftRulesPath, []byte(body), modeNFTFile); err != nil {
			return false, err
		}
		rulesChanged = true
		env.nftRulesWrittenByInstall = true
	}
	// Every error return below reports each file this step already changed,
	// so the orchestrator runs this step's undo and restores them. Reporting
	// false after a write left the new rules file on disk for the next boot
	// to load while the kernel kept the old table.
	persistUnitChanged, err := ensureNFTPersistUnit(env)
	if err != nil {
		return rulesChanged || persistUnitChanged, err
	}
	expiryUnitChanged, err := ensureNFTExpiryUnits(env)
	if err != nil {
		return rulesChanged || persistUnitChanged || expiryUnitChanged, err
	}
	changed := rulesChanged || persistUnitChanged || expiryUnitChanged || !tableLoaded
	if plan.kernelChanged {
		mutated, applyErr := executeNFTPlan(ctx, nftPlanExecutor{nftExecutable(env), env.nftRulesPath, env.runCmd, env.writeFile, env.removeFile, env.readFile}, policy, plan)
		env.nftTableMutatedByInstall = env.nftTableMutatedByInstall || mutated
		if applyErr != nil {
			return changed || mutated, applyErr
		}
	}
	if plan.fileChanged && !plan.kernelChanged {
		if err := observePersistedNFTPlan(env.readFile, env.nftRulesPath, plan.rules); err != nil {
			return changed, err
		}
	}
	// A drift-only reload changed the kernel table without changing a file,
	// so these errors report the table too; otherwise rollback never runs.
	// An enable command can change unit state before reporting failure. Undo
	// must run even when no file or nft rule changed earlier in this step.
	mutated := changed || env.nftTableMutatedByInstall
	if err := runOrErr(ctx, env, "systemctl", "daemon-reload"); err != nil {
		return mutated, fmt.Errorf("systemctl daemon-reload: %w", err)
	}
	env.nftPersistEnableAttempted = true
	mutated = true
	if err := runOrErr(ctx, env, "systemctl", "enable", filepath.Base(env.nftPersistUnitPath)); err != nil {
		return mutated, fmt.Errorf("enable %s: %w", filepath.Base(env.nftPersistUnitPath), err)
	}
	env.nftTimerEnableAttempted = true
	if err := runOrErr(ctx, env, "systemctl", "enable", "--now", filepath.Base(env.nftExpiryTimerPath)); err != nil {
		return mutated, fmt.Errorf("enable %s: %w", filepath.Base(env.nftExpiryTimerPath), err)
	}
	timerReconciled := !env.prevNFTExpiryTimerStateKnown || !env.prevNFTExpiryTimerEnabled || !env.prevNFTExpiryTimerActive
	persistReconciled := !env.prevNFTPersistStateKnown || !env.prevNFTPersistEnabled
	return changed || !tableLoaded || liveRulesDrifted || timerReconciled || persistReconciled, nil
}

func stepInstallNFTRulesUndo(ctx context.Context, env *installEnv) error {
	if env.reconcileLockPath == "" || env.reconcileLockHeld {
		return stepInstallNFTRulesUndoLocked(ctx, env)
	}
	lockFn := env.lockFn
	if lockFn == nil {
		lockFn = withContainmentReconcileLock
	}
	return lockFn(env.reconcileLockPath, func() error { return stepInstallNFTRulesUndoLocked(ctx, env) })
}

func stepInstallNFTRulesUndoLocked(ctx context.Context, env *installEnv) error {
	// A previously enabled timer is the level-triggered recovery mechanism.
	// Never disable/stop it for rollback: a kill cannot run a deferred enable.
	// Serialize against its service via the same reconcile lock instead.
	if env.prevNFTExpiryTimerStateKnown && !env.prevNFTExpiryTimerEnabled && !env.prevNFTExpiryTimerActive {
		if err := runSystemctlCleanupUnit(ctx, env, "disable", "--now", filepath.Base(env.nftExpiryTimerPath)); err != nil {
			return fmt.Errorf("stop %s for rollback: %w", filepath.Base(env.nftExpiryTimerPath), err)
		}
		if err := runSystemctlCleanupUnit(ctx, env, "stop", filepath.Base(env.nftExpiryServicePath)); err != nil {
			return fmt.Errorf("stop %s for rollback: %w", filepath.Base(env.nftExpiryServicePath), err)
		}
	}
	// Restore any previous live table captured during this install
	// attempt before deleting the newly installed table. If no
	// previous table existed, drop the table created by this step.
	var incomplete error
	if env.nftPersistEnableAttempted && !env.prevNFTPersistStateKnown {
		incomplete = errors.Join(incomplete, fmt.Errorf("undo: previous enabled state of %s is unknown; rerun `pipelock contain install` as root", filepath.Base(env.nftPersistUnitPath)))
	}
	if env.nftTimerEnableAttempted && !env.prevNFTExpiryTimerStateKnown {
		incomplete = errors.Join(incomplete, fmt.Errorf("undo: previous enabled and active state of %s is unknown; rerun `pipelock contain install` as root", filepath.Base(env.nftExpiryTimerPath)))
	}
	if env.prevNFTTableStateKnown && env.nftTableMutatedByInstall && strings.TrimSpace(env.prevNFTTableDump) != "" {
		if err := restorePreviousNFTState(ctx, env); err != nil {
			incomplete = errors.Join(incomplete, err)
		}
	} else if env.nftTableMutatedByInstall && env.nftTableLoadedBeforeInstall {
		// The table was live before this attempt reloaded it, but its
		// previous contents could not be captured. Deleting it would leave the
		// agent with no containment at all, so keep the table this attempt
		// loaded, finish the file restores, and report the rollback as
		// incomplete.
		incomplete = errors.Join(incomplete, fmt.Errorf("undo: containment table inet %s was loaded before this install but its previous contents could not be captured; left the table this install loaded in place, rerun `pipelock contain install` as root", env.nftTableOrDefault()))
	} else if !env.nftTableMutatedByInstall {
		// This attempt never changed the table: an atomic nft batch that failed
		// leaves it as it was. Leave any table alone, including when its prior
		// state could not be captured, so rollback cannot remove a live table
		// this attempt did not create. A failed delete or restore here would
		// also skip the file restores below.
	} else {
		// Report a failed drop. Every other branch of this rollback returns
		// its error; discarding this one meant an install that failed on a
		// host with no prior table could report a clean rollback while the
		// table this step created was still loaded in the kernel.
		if _, code, err := env.runCmd(ctx, nftExecutable(env), "delete", "table", "inet", env.nftTableOrDefault()); err != nil {
			incomplete = errors.Join(incomplete, fmt.Errorf("undo: delete table inet %s: %w", env.nftTableOrDefault(), err))
		} else if code != 0 {
			incomplete = errors.Join(incomplete, fmt.Errorf("undo: delete table inet %s exited %d; the table this install created may still be loaded", env.nftTableOrDefault(), code))
		}
	}
	if err := restoreNFTFilesWrittenByInstall(env); err != nil {
		incomplete = errors.Join(incomplete, err)
	}
	if env.prevNFTPersistStateKnown {
		persistUnit := filepath.Base(env.nftPersistUnitPath)
		if !env.prevNFTPersistEnabled {
			if err := runSystemctlCleanupUnit(ctx, env, "disable", persistUnit); err != nil {
				incomplete = errors.Join(incomplete, fmt.Errorf("restore %s disabled state: %w", persistUnit, err))
			}
		} else if env.nftPersistEnableAttempted {
			args := []string{"enable"}
			if env.prevNFTPersistEnabledRuntime {
				// The attempted plain enable may have added persistent links.
				// Remove them before restoring the prior runtime-only state.
				if err := runSystemctlCleanupUnit(ctx, env, "disable", persistUnit); err != nil {
					incomplete = errors.Join(incomplete, fmt.Errorf("remove persistent %s enablement: %w", persistUnit, err))
				}
				args = append(args, "--runtime")
			}
			args = append(args, persistUnit)
			if err := runOrErr(ctx, env, "systemctl", args...); err != nil {
				incomplete = errors.Join(incomplete, fmt.Errorf("restore %s enabled state: %w", persistUnit, err))
			}
		}
	}
	if err := runOrErr(ctx, env, "systemctl", "daemon-reload"); err != nil {
		incomplete = errors.Join(incomplete, fmt.Errorf("systemctl daemon-reload after restoring expiry units: %w", err))
	}
	if env.prevNFTExpiryTimerStateKnown {
		timer := filepath.Base(env.nftExpiryTimerPath)
		if env.prevNFTExpiryTimerEnabled {
			args := []string{"enable"}
			if env.prevNFTExpiryTimerEnabledRuntime {
				args = append(args, "--runtime")
			}
			args = append(args, timer)
			if err := runOrErr(ctx, env, "systemctl", args...); err != nil {
				incomplete = errors.Join(incomplete, fmt.Errorf("restore %s enabled state: %w", timer, err))
			} else if env.prevNFTExpiryTimerEnabledRuntime && env.nftTimerEnableAttempted {
				// systemctl(1): --runtime writes /run instead of /etc;
				// disable without --now removes persistent enablement without
				// stopping the timer. Restore the runtime link FIRST, so an
				// interruption cannot strand the timer without either link.
				if err := runSystemctlCleanupUnit(ctx, env, "disable", timer); err != nil {
					incomplete = errors.Join(incomplete, fmt.Errorf("remove persistent %s enablement: %w", timer, err))
				}
			}
		} else if env.prevNFTExpiryTimerActive {
			// Restore disabled-but-active without stopping periodic repair.
			if err := runSystemctlCleanupUnit(ctx, env, "disable", timer); err != nil {
				incomplete = errors.Join(incomplete, fmt.Errorf("restore %s disabled state: %w", timer, err))
			}
		}
		if env.prevNFTExpiryTimerActive {
			if err := runOrErr(ctx, env, "systemctl", "start", timer); err != nil {
				incomplete = errors.Join(incomplete, fmt.Errorf("restore %s active state: %w", timer, err))
			}
		}
	}
	return incomplete
}

// restoreNFTFilesWrittenByInstall restores only the containment files this
// attempt wrote. A file the attempt left alone still matches what the kernel
// and the next boot need; restoring it would delete it or swap in an older
// release's backup.
func restoreNFTFilesWrittenByInstall(env *installEnv) error {
	var incomplete error
	if env.nftRulesWrittenByInstall {
		if err := restoreBackup(env, env.nftRulesPath); err != nil {
			incomplete = errors.Join(incomplete, err)
		}
	}
	for _, unit := range []struct {
		written bool
		path    string
		existed bool
	}{
		{env.nftPersistUnitWrittenByInstall, env.nftPersistUnitPath, env.prevNFTPersistUnitExisted},
		{env.nftExpiryTimerWrittenByInstall, env.nftExpiryTimerPath, env.prevNFTExpiryTimerExisted},
		{env.nftExpiryServiceWrittenByInstall, env.nftExpiryServicePath, env.prevNFTExpiryServiceExisted},
	} {
		if !unit.written {
			continue
		}
		if err := restoreNFTUnitBackup(env, unit.path, unit.existed); err != nil {
			incomplete = errors.Join(incomplete, err)
		}
	}
	return incomplete
}

func captureNFTPreState(ctx context.Context, env *installEnv) {
	if !env.prevNFTTableStateKnown {
		out, code, err := env.runCmd(ctx, nftExecutable(env), "list", "table", "inet", env.nftTableOrDefault())
		if err == nil {
			env.prevNFTTableStateKnown = true
			if code == 0 {
				env.prevNFTTableDump = out
			}
		}
	}
	if !env.prevNFTPersistStateKnown {
		out, code, err := env.runCmd(ctx, "systemctl", "is-enabled", filepath.Base(env.nftPersistUnitPath))
		if err == nil {
			env.prevNFTPersistEnabled = code == 0
			env.prevNFTPersistEnabledRuntime = strings.TrimSpace(out) == "enabled-runtime"
			env.prevNFTPersistStateKnown = true
		}
	}
	if !env.prevNFTExpiryTimerStateKnown {
		enabledOut, _, enabledErr := env.runCmd(ctx, "systemctl", "is-enabled", filepath.Base(env.nftExpiryTimerPath))
		activeOut, _, activeErr := env.runCmd(ctx, "systemctl", "is-active", filepath.Base(env.nftExpiryTimerPath))
		if enabledErr == nil && activeErr == nil {
			state := strings.TrimSpace(enabledOut)
			env.prevNFTExpiryTimerEnabled = state == systemctlEnabled || state == "enabled-runtime"
			env.prevNFTExpiryTimerEnabledRuntime = state == "enabled-runtime"
			env.prevNFTExpiryTimerActive = strings.TrimSpace(activeOut) == systemctlActive
			env.prevNFTExpiryTimerStateKnown = true
		}
	}
}

func captureNFTUnitFilePreState(env *installEnv) error {
	if env.prevNFTUnitFilesStateKnown {
		return nil
	}
	for _, unit := range []struct {
		path   string
		exists *bool
	}{
		{env.nftPersistUnitPath, &env.prevNFTPersistUnitExisted},
		{env.nftExpiryServicePath, &env.prevNFTExpiryServiceExisted},
		{env.nftExpiryTimerPath, &env.prevNFTExpiryTimerExisted},
	} {
		_, err := env.lstat(unit.path)
		switch {
		case err == nil:
			*unit.exists = true
		case errors.Is(err, os.ErrNotExist):
			*unit.exists = false
		default:
			return fmt.Errorf("stat %s before updating containment units: %w", unit.path, err)
		}
	}
	env.prevNFTUnitFilesStateKnown = true
	return nil
}

func restoreNFTUnitBackup(env *installEnv, path string, existed bool) error {
	if existed {
		return restoreBackupIfPresent(env, path)
	}
	return restoreBackup(env, path)
}

func restorePreviousNFTState(ctx context.Context, env *installEnv) error {
	if !env.prevNFTTableStateKnown {
		return nil
	}
	if strings.TrimSpace(env.prevNFTTableDump) == "" {
		return nil
	}
	if !nftTableDumpDeclaresExpectedTable(env.prevNFTTableDump, env.nftTableOrDefault()) {
		return fmt.Errorf("captured nft table dump is not table inet %s", env.nftTableOrDefault())
	}
	restorePath := env.nftRulesPath + ".restore"
	restoreScript := "delete table inet " + env.nftTableOrDefault() + "\n" + env.prevNFTTableDump
	if err := env.writeFile(restorePath, []byte(restoreScript), modeConfigSecret); err != nil {
		return fmt.Errorf("write nft restore file %s: %w", restorePath, err)
	}
	defer func() { _ = env.removeFile(restorePath) }()
	if err := runOrErr(ctx, env, nftExecutable(env), "-c", "-f", restorePath); err != nil {
		return fmt.Errorf("validate previous nft table restore: %w", err)
	}
	if err := runOrErr(ctx, env, nftExecutable(env), "-f", restorePath); err != nil {
		return fmt.Errorf("restore previous nft table: %w", err)
	}
	return nil
}

func nftTableDumpDeclaresExpectedTable(dump, table string) bool {
	for _, raw := range strings.Split(dump, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := nftLineFields(line)
		return len(fields) >= 4 && fields[0] == "table" && fields[1] == "inet" && fields[2] == table && fields[3] == "{"
	}
	return false
}

func nftRulesIncludeLine(path string) string {
	return fmt.Sprintf("include %q", path)
}

func ensureNFTPersistUnit(env *installEnv) (bool, error) {
	changed, err := ensureContainmentUnit(env, env.nftPersistUnitPath, renderNFTPersistUnit(env))
	if changed {
		env.nftPersistUnitWrittenByInstall = true
	}
	return changed, err
}

func ensureNFTExpiryUnits(env *installEnv) (bool, error) {
	serviceChanged, err := ensureContainmentUnit(env, env.nftExpiryServicePath, renderNFTExpiryService(env))
	if serviceChanged {
		env.nftExpiryServiceWrittenByInstall = true
	}
	if err != nil {
		return serviceChanged, err
	}
	timerChanged, err := ensureContainmentUnit(env, env.nftExpiryTimerPath, renderNFTExpiryTimer(env))
	if timerChanged {
		env.nftExpiryTimerWrittenByInstall = true
	}
	return serviceChanged || timerChanged, err
}

func ensureContainmentUnit(env *installEnv, path, body string) (bool, error) {
	if err := env.mkdirAll(filepath.Dir(path), modeDirReadable); err != nil {
		return false, fmt.Errorf("mkdir %s: %w", filepath.Dir(path), err)
	}
	if err := env.chmod(filepath.Dir(path), modeDirReadable); err != nil {
		return false, fmt.Errorf("chmod %s: %w", filepath.Dir(path), err)
	}
	if existing, err := env.readFile(path); err == nil && string(existing) == body {
		if err := env.chmod(path, modeUnitFile); err != nil {
			return false, fmt.Errorf("chmod %s: %w", path, err)
		}
		return false, nil
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return false, fmt.Errorf("read %s: %w", path, err)
	}
	if err := backupAndWrite(env, path, []byte(body), modeUnitFile); err != nil {
		return false, err
	}
	return true, nil
}

// renderNFTPersistUnit renders the boot-time reconciliation unit. Its
// ExecStart is `contain reload-nft-rules`, which now takes an exclusive
// lock (withContainmentReconcileLock) before touching the managed config,
// the kernel, or the persisted rules file. If that lock cannot be acquired
// safely -- lock path refused as a symlink/FIFO/foreign-owned file, or its
// parent directory is unwritable -- reload-nft-rules exits non-zero WITHOUT
// loading anything: this unit fails, systemd marks it failed (Type=oneshot
// means a non-zero exit is a failure, not a "ran once and forgot"), and
// because the containment nftables table is not persistent across reboots
// on its own (only this unit loads it), the previous boot's containment is
// NOT re-loaded this boot -- the host comes up with no containment rule for
// the agent at all. The recovery is the same in every such refusal: rerun
// `pipelock contain install` as root, which re-derives the rules file, the
// lock file, and this unit from scratch. Every lock-refusal error text
// (see withContainmentReconcileLock, containmentReconcileLockRecovery)
// already names that command; this comment is the operator-facing summary
// for someone reading `systemctl status pipelock-containment-nft.service`
// or this unit file directly.
func renderNFTPersistUnit(env *installEnv) string {
	return strings.Join([]string{
		"[Unit]",
		"Description=Pipelock containment nftables rules",
		"Documentation=https://github.com/luckyPipewrench/pipelock",
		"DefaultDependencies=no",
		"After=local-fs.target",
		"Before=network-pre.target",
		"Wants=network-pre.target",
		"ConditionPathExists=" + env.nftRulesPath,
		"",
		"[Service]",
		"Type=oneshot",
		"# If this fails (including a refused reconcile lock -- see",
		"# `pipelock contain reload-nft-rules` and its lock error text),",
		"# containment from the previous boot is NOT re-loaded and the agent",
		"# has no containment rule at all until an operator reruns",
		"# `pipelock contain install` as root.",
		"ExecStart=" + env.pipelockTarget + " contain reload-nft-rules",
		"RemainAfterExit=yes",
		"",
		"[Install]",
		"WantedBy=multi-user.target",
		"",
	}, "\n")
}

func renderNFTExpiryService(env *installEnv) string {
	return strings.Join([]string{
		"[Unit]",
		"Description=Pipelock containment loopback expiry reconciliation",
		"Documentation=https://github.com/luckyPipewrench/pipelock",
		"",
		"[Service]",
		"Type=oneshot",
		"TimeoutStartSec=" + containmentExpiryServiceTimeout,
		"ExecStart=" + env.pipelockTarget + " contain reload-nft-rules",
		"",
	}, "\n")
}

func renderNFTExpiryTimer(env *installEnv) string {
	return strings.Join([]string{
		"[Unit]",
		"Description=Reconcile Pipelock containment loopback expiries",
		"Documentation=https://github.com/luckyPipewrench/pipelock",
		"",
		"[Timer]",
		"OnCalendar=" + containmentExpiryTimerCalendar,
		"Persistent=true",
		"AccuracySec=" + containmentExpiryTimerAccuracy,
		"Unit=" + filepath.Base(env.nftExpiryServicePath),
		"",
		"[Install]",
		"WantedBy=timers.target",
		"",
	}, "\n")
}

func nftExecutable(env *installEnv) string {
	if env != nil && env.nftPath != "" {
		return env.nftPath
	}
	return "nft"
}

func restoreOrRemoveNFTMainInclude(env *installEnv) error {
	bak := env.nftMainPath + ".bak"
	if _, err := env.stat(bak); err == nil {
		return restoreBackupIfPresent(env, env.nftMainPath)
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("stat %s: %w", bak, err)
	}
	return removeNFTMainInclude(env)
}

func removeNFTMainInclude(env *installEnv) error {
	data, err := env.readFile(env.nftMainPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("read %s: %w", env.nftMainPath, err)
	}
	includeLine := nftRulesIncludeLine(env.nftRulesPath)
	lines := strings.Split(string(data), "\n")
	kept := lines[:0]
	changed := false
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == includeLine {
			changed = true
			if len(kept) > 0 && strings.TrimSpace(kept[len(kept)-1]) == "# Pipelock containment persistence" {
				kept = kept[:len(kept)-1]
			}
			continue
		}
		if trimmed == "# Pipelock containment persistence" && i+1 < len(lines) && strings.TrimSpace(lines[i+1]) == includeLine {
			changed = true
			continue
		}
		kept = append(kept, line)
	}
	if !changed {
		return nil
	}
	body := strings.TrimRight(strings.Join(kept, "\n"), "\n")
	if body != "" {
		body += "\n"
	}
	return env.writeFile(env.nftMainPath, []byte(body), modeNFTMainConfig)
}

// nftTableOrDefault returns the configured nft table or the package
// default. Helper makes tests easier to read.
func (e *installEnv) nftTableOrDefault() string {
	return defaultNFTTable
}

func (e *installEnv) nftChainOrDefault() string {
	return defaultNFTChain
}

// minNFTMajor and minNFTMinor define the minimum nftables version that
// supports all syntax used by the containment ruleset and its validated
// rollback/repair path: "meta skuid" (0.4+), "counter log prefix ... drop"
// inline (0.6+), "table inet" (0.2+), and nft check mode (-c/--check, 0.8+).
// We require 0.8.0 as the floor.
const (
	minNFTMajor = 0
	minNFTMinor = 8
)

// checkNFTVersion runs `nft -v` and parses the version. Returns nil when the
// version is sufficient, or a clear error naming the minimum when it is not.
// Unparseable output is treated as a warning-only pass (the subsequent
// `nft -c -f` validation will catch truly incompatible syntax at load time).
func checkNFTVersion(ctx context.Context, env *installEnv) error {
	out, code, err := env.runCmd(ctx, "nft", "-v")
	if err != nil || code != 0 {
		// nft exists (passed preflight) but -v failed -- unusual. Let the
		// later nft -c -f validation catch real issues.
		return nil
	}
	major, minor, ok := parseNFTVersion(out)
	if !ok {
		// Unparseable version string. Don't block -- the syntax-check step
		// (`nft -c -f`) will catch incompatible syntax at load time.
		return nil
	}
	if major > minNFTMajor || (major == minNFTMajor && minor >= minNFTMinor) {
		return nil
	}
	return fmt.Errorf(
		"nft version %d.%d is too old; the containment ruleset requires nftables >= %d.%d "+
			"(meta skuid + inline counter/log/drop + nft check mode). "+
			"Upgrade nftables: on RHEL/AL2 `yum install nftables`, on Debian/Ubuntu `apt install nftables`",
		major, minor, minNFTMajor, minNFTMinor)
}

// parseNFTVersion extracts the major.minor version from the output of
// `nft -v`. The output format is typically:
//
//	nftables v0.9.3 (Topsy)
//	nftables v1.0.6 (Lester Gooch #5)
//
// Returns (major, minor, true) on success.
func parseNFTVersion(output string) (major, minor int, ok bool) {
	// Look for the "v" prefix followed by digits.
	idx := strings.Index(output, "v")
	if idx < 0 || idx+1 >= len(output) {
		return 0, 0, false
	}
	rest := output[idx+1:]
	// Trim at the first space or paren.
	for i, c := range rest {
		if c == ' ' || c == '(' || c == '\n' {
			rest = rest[:i]
			break
		}
	}
	parts := strings.SplitN(rest, ".", 3)
	if len(parts) < 2 {
		return 0, 0, false
	}
	maj, err1 := strconv.Atoi(parts[0])
	mino, err2 := strconv.Atoi(parts[1])
	if err1 != nil || err2 != nil {
		return 0, 0, false
	}
	return maj, mino, true
}

// operatorUIDFromEnv returns the numeric UID for the operator-side user.
func operatorUIDFromEnv(env *installEnv) (int, error) {
	if env.operatorUser == "" {
		return 0, errors.New("operator user not set")
	}
	u, err := env.lookupUser(env.operatorUser)
	if err != nil {
		return 0, fmt.Errorf("lookup operator user %s: %w", env.operatorUser, err)
	}
	uid, err := strconv.Atoi(u.Uid)
	if err != nil {
		return 0, fmt.Errorf("parse uid for %s: %w", env.operatorUser, err)
	}
	return uid, nil
}

// nftRuleOptions carries renderNFTRules' inputs once the addition of declared
// loopback services would otherwise push the parameter count past six.
type nftRuleOptions struct {
	OperatorUID      int
	ProxyUID         int
	AgentUID         int
	ProxyPort        int
	Table            string
	Chain            string
	LoopbackServices []config.ContainmentLoopbackService
	AgentListener    string
}

// renderNFTRules emits the table definition with concrete UIDs interpolated.
// The agent's host-loopback proxy allow remains part of the independent UID
// boundary: it preserves the existing fail-closed evidence contract if a
// process ever runs outside the managed namespace. Extra declared loopback
// services never render here; namespace-bound socket forwarders own them.
func renderNFTRules(operatorUID, proxyUID, agentUID, proxyPort int, table, chain string) string {
	return renderNFTRulesWithServices(nftRuleOptions{
		OperatorUID: operatorUID,
		ProxyUID:    proxyUID,
		AgentUID:    agentUID,
		ProxyPort:   proxyPort,
		Table:       table,
		Chain:       chain,
	})
}

// renderNFTRulesWithServices retains the declared-service argument while those
// services are reconciled into namespace-bound socket units. The host ruleset
// contains only the implicit proxy-port exception, never a declared service.
func renderNFTRulesWithServices(opts nftRuleOptions) string {
	listenerRule := ""
	if opts.AgentListener != "" {
		host, port, err := net.SplitHostPort(opts.AgentListener)
		ip := net.ParseIP(host)
		if err != nil || ip == nil || !ip.IsLoopback() {
			return "invalid containment.agent_listener\n"
		}
		family := "ip"
		if ip.To4() == nil {
			family = "ip6"
		}
		listenerRule = fmt.Sprintf("\t        meta skuid != { 0, %d } %s daddr %s tcp dport %s counter log prefix \"pipelock_agent_listener_blocked \" drop comment \"pipelock:contain:v1:listener-guard\"\n", opts.ProxyUID, family, host, port)
	}
	return fmt.Sprintf(`# Pipelock containment ruleset (managed by pipelock contain install).
	# operator=%d  pipelock-proxy=%d  pipelock-agent=%d  proxy-port=%d
	table inet %s {
	    chain %s {
	        type filter hook output priority filter; policy accept;

%s	        meta skuid %d accept comment "pipelock:contain:v1:operator"
	        meta skuid %d accept comment "pipelock:contain:v1:proxy"

	        meta skuid %d ip daddr 127.0.0.1 tcp dport %d accept comment "pipelock:contain:v1:proxy-loopback"
	        meta skuid %d udp dport 53 counter log prefix "%s " drop comment "pipelock:contain:v1:dns-udp"
	        meta skuid %d tcp dport 53 counter log prefix "%s " drop comment "pipelock:contain:v1:dns-tcp"
	        meta skuid %d counter log prefix "%s " drop comment "pipelock:contain:v1:agent-drop"
	    }
}
`, opts.OperatorUID, opts.ProxyUID, opts.AgentUID, opts.ProxyPort, opts.Table, opts.Chain, listenerRule,
		opts.OperatorUID, opts.ProxyUID,
		opts.AgentUID, opts.ProxyPort,
		opts.AgentUID, nftLogPrefix(EgressClassDirectDNS),
		opts.AgentUID, nftLogPrefix(EgressClassDirectDNS),
		opts.AgentUID, nftLogPrefix(EgressClassNotRoutingThroughPipelock))
}

// RenderNFTRules returns the canonical Pipelock containment nftables ruleset for
// the given uids and proxy port, using the default table/chain names, and no
// declared loopback services. It is the single source of truth for the
// owner-match egress rule, exported so a deployment that establishes
// containment WITHOUT `pipelock contain install` (for example a per-visitor
// microVM boot entrypoint that has no systemd) loads the IDENTICAL proven rule
// instead of a drift-prone hand-copied one. The returned text is suitable for
// `nft -f -`.
func RenderNFTRules(operatorUID, proxyUID, agentUID, proxyPort int) string {
	return renderNFTRules(operatorUID, proxyUID, agentUID, proxyPort, defaultNFTTable, defaultNFTChain)
}

// RenderNFTRulesWithLoopbackServices is retained for API compatibility.
// Declared services are now namespace socket forwarders, so the returned host
// ruleset is identical to RenderNFTRules.
func RenderNFTRulesWithLoopbackServices(operatorUID, proxyUID, agentUID, proxyPort int, loopbackServices []config.ContainmentLoopbackService) string {
	return renderNFTRulesWithServices(nftRuleOptions{
		OperatorUID:      operatorUID,
		ProxyUID:         proxyUID,
		AgentUID:         agentUID,
		ProxyPort:        proxyPort,
		Table:            defaultNFTTable,
		Chain:            defaultNFTChain,
		LoopbackServices: loopbackServices,
	})
}

// ---------------------------------------------------------------------------
// Step 17: write plk-launch
// ---------------------------------------------------------------------------

func stepWriteLaunchWrapper() step {
	return step{
		name: "write-plk-launch",
		desc: "write /usr/local/bin/plk-launch (runs AS pipelock-agent with proxy env)",
		apply: func(_ context.Context, env *installEnv) (bool, error) {
			body := renderLaunchWrapper(env)
			path := filepath.Join(env.wrapperDir, "plk-launch")
			if existing, err := env.readFile(path); err == nil && string(existing) == body {
				_ = env.chmod(path, modeWrapperExec)
				return false, nil
			}
			if err := backupAndWrite(env, path, []byte(body), modeWrapperExec); err != nil {
				return false, err
			}
			return true, nil
		},
		undo: func(_ context.Context, env *installEnv) error {
			path := filepath.Join(env.wrapperDir, "plk-launch")
			return restoreBackup(env, path)
		},
	}
}

// renderLaunchWrapper emits the plk-launch script body. plk-launch reads
// the runtime allow-list at /etc/pipelock/contain/tools.list and refuses
// to exec any tool that isn't in it. The allow-list itself is root-owned
// but pipelock-agent-readable; root-owned directory permissions gate mutation,
// so plk-launch's tool argument can be operator-controlled without
// granting arbitrary command execution as pipelock-agent.
//
// Per the locked sudo-shape decision: per-tool wrappers do the outer
// sudo, plk-launch already runs AS pipelock-agent, no nested sudo here.
func renderLaunchWrapper(env *installEnv) string {
	return strings.Join([]string{
		shebangBash(env),
		"# Managed by `pipelock contain install`. Edits are clobbered on next install.",
		"# Runs AS pipelock-agent. Validates the tool name against the install-time",
		"# allow-list (root-mutated, pipelock-agent-readable at " + env.toolsListPath + ") before exec.",
		"set -euo pipefail",
		"",
		"TOOLS_LIST=" + shellQuote(env.toolsListPath),
		"",
		`if [[ $# -lt 1 ]]; then`,
		`    echo "usage: plk-launch <tool> [args...]" >&2`,
		`    exit 2`,
		`fi`,
		`TOOL="$1"; shift`,
		"",
		`# Reject tool names that violate the shared install-time regex.`,
		`# Same pattern is enforced in the plk meta-wrapper so the two`,
		`# layers never drift.`,
		`if [[ ! "$TOOL" =~ ` + containToolNameRegex + ` ]]; then`,
		`    echo "plk-launch: invalid tool name $TOOL" >&2`,
		`    exit 3`,
		`fi`,
		"",
		`if [[ ! -r "$TOOLS_LIST" ]]; then`,
		`    echo "plk-launch: missing allow-list at $TOOLS_LIST (run pipelock contain install)" >&2`,
		`    exit 4`,
		`fi`,
		"",
		`# Look up the tool in the allow-list. The file format is one entry`,
		`# per line, tab-separated NAME\tTARGET. Empty TARGET means "resolve`,
		`# at runtime via the pipelock-agent PATH".`,
		`TARGET=""`,
		`FOUND=0`,
		`while IFS= read -r line; do`,
		`    case "$line" in ''|'#'*) continue ;; esac`,
		`    if [[ "$line" != *$'\t'* ]]; then`,
		`        echo "plk-launch: malformed allow-list entry missing tab separator" >&2`,
		`        exit 9`,
		`    fi`,
		`    IFS=$'\t' read -r name target <<< "$line"`,
		`    case "$name" in *[!a-z0-9_-]*|"") echo "plk-launch: malformed allow-list entry for $name" >&2; exit 9 ;; esac`,
		`    if [[ -n "$target" && "$target" != /* ]]; then`,
		`        echo "plk-launch: malformed allow-list target $target for $name" >&2`,
		`        exit 9`,
		`    fi`,
		`    if [[ "$name" == "$TOOL" ]]; then`,
		`        TARGET="$target"`,
		`        FOUND=1`,
		`        break`,
		`    fi`,
		`done < "$TOOLS_LIST"`,
		"",
		`if (( FOUND == 0 )); then`,
		`    echo "plk-launch: tool $TOOL not in pipelock contain allow-list" >&2`,
		`    exit 5`,
		`fi`,
		"",
		`# Resolve target. If tools.list baked in an absolute path, use it.`,
		`# Otherwise look up the binary in the SAME PATH we will exec under,`,
		`# not the wrapper process's inherited PATH — sudo's secure_path or`,
		`# the caller's environment would otherwise leak through.`,
		"AGENT_PATH=" + agentExecPath(env.agentUserName),
		`if [[ -z "$TARGET" ]]; then`,
		`    TARGET="$(PATH="$AGENT_PATH" command -v "$TOOL")" || {`,
		`        echo "plk-launch: $TOOL not found in pipelock-agent PATH" >&2`,
		`        exit 6`,
		`    }`,
		`fi`,
		`if [[ "$TARGET" != /* ]]; then`,
		`    echo "plk-launch: refusing non-absolute target $TARGET for $TOOL" >&2`,
		`    exit 7`,
		`fi`,
		`if [[ ! -x "$TARGET" ]]; then`,
		`    echo "plk-launch: target $TARGET for $TOOL is not executable" >&2`,
		`    exit 8`,
		`fi`,
		"",
		// A configured JoinsNamespaceOf= relationship is not proof that
		// systemd actually placed this process in the managed namespace. The
		// final unprivileged launcher checks the kernel namespace identities
		// immediately before exec, closing both stale-unit and late-load gaps.
		shellQuote(env.pipelockTarget) + " contain assert-agent-netns --agent-user " + shellQuote(env.agentUserName) + " --proxy-port " + strconv.Itoa(env.proxyPort),
		"",
		// The runtime contract (proxy + CA across tool ecosystems, plus the
		// node undici shim) is rendered from the single source of truth in
		// runtime_contract.go so plk-launch, the profile.d script, and the
		// pipelock-* wrappers never drift.
		strings.Join(launchExecEnvLines(env), "\n"),
		"",
	}, "\n")
}

// shellQuote single-quotes a string for safe inclusion in a bash literal.
// Escapes embedded single quotes. The tools-list path comes from an
// installEnv field controlled by the operator (--config / defaults), not
// from agent input, but quoting it makes the rendered script robust to
// future refactors.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// ---------------------------------------------------------------------------
// Step 18: write per-tool wrappers for allow-listed tools.
// ---------------------------------------------------------------------------

func stepWriteMetaWrapper() step {
	return step{
		name: "write-plk-meta-wrapper",
		desc: "write /usr/local/bin/plk (dispatches to plk-launch)",
		apply: func(_ context.Context, env *installEnv) (bool, error) {
			body := renderMetaWrapper(env)
			path := filepath.Join(env.wrapperDir, "plk")
			if existing, err := env.readFile(path); err == nil && string(existing) == body {
				_ = env.chmod(path, modeWrapperExec)
				return false, nil
			}
			if err := backupAndWrite(env, path, []byte(body), modeWrapperExec); err != nil {
				return false, err
			}
			return true, nil
		},
		undo: func(_ context.Context, env *installEnv) error {
			path := filepath.Join(env.wrapperDir, "plk")
			return restoreBackup(env, path)
		},
	}
}

func renderMetaWrapper(env *installEnv) string {
	return strings.Join([]string{
		shebangBash(env),
		"# Managed by `pipelock contain install`. Edits are clobbered on next install.",
		"set -euo pipefail",
		"",
		`if [[ $# -lt 1 ]]; then`,
		`    echo "usage: plk <tool> [args...]" >&2`,
		`    exit 2`,
		`fi`,
		`if [[ ! "$1" =~ ` + containToolNameRegex + ` ]]; then`,
		`    echo "plk: invalid tool name $1" >&2`,
		`    exit 3`,
		`fi`,
		"TOOLS_LIST=" + shellQuote(env.toolsListPath),
		`if [[ ! -s "$TOOLS_LIST" ]]; then`,
		`    echo "plk: missing or empty allow-list at $TOOLS_LIST (run pipelock contain install)" >&2`,
		`    exit 4`,
		`fi`,
		"exec sudo -n " + filepath.Join(env.wrapperDir, "plk-contained-launch") + ` "$@"`,
		"",
	}, "\n")
}

func stepWriteToolWrappers() step {
	var touched []string
	return step{
		name: "write-tool-wrappers",
		desc: "write plk-* wrappers for allow-listed tools",
		apply: func(_ context.Context, env *installEnv) (bool, error) {
			touched = nil
			restoreTouched := func(cause error) (bool, error) {
				return restoreTouchedInline(env, touched, cause)
			}
			entries, err := readToolsList(env)
			if err != nil {
				return false, fmt.Errorf("read tools.list: %w", err)
			}
			desired := wrapperNamesForEntries(entries)
			desiredSet := make(map[string]bool, len(desired))
			for _, wrapper := range desired {
				desiredSet[wrapper] = true
				name := strings.TrimPrefix(wrapper, "plk-")
				path := filepath.Join(env.wrapperDir, wrapper)
				body := renderToolWrapper(env, name)
				if existing, err := env.readFile(path); err == nil && string(existing) == body {
					_ = env.chmod(path, modeWrapperExec)
					continue
				}
				if err := backupAndWrite(env, path, []byte(body), modeWrapperExec); err != nil {
					return restoreTouched(fmt.Errorf("write %s: %w", path, err))
				}
				touched = append(touched, path)
			}
			for _, wrapper := range defaultToolWrappers {
				if desiredSet[wrapper] {
					continue
				}
				path := filepath.Join(env.wrapperDir, wrapper)
				if _, err := env.stat(path); err == nil {
					if _, err := backupCurrentToBak(env, path); err != nil {
						return restoreTouched(fmt.Errorf("backup stale wrapper %s: %w", path, err))
					}
					touched = append(touched, path)
					if err := env.removeFile(path); err != nil && !errors.Is(err, os.ErrNotExist) {
						return restoreTouched(fmt.Errorf("remove stale wrapper %s: %w", path, err))
					}
				} else if !errors.Is(err, os.ErrNotExist) {
					return restoreTouched(fmt.Errorf("stat stale wrapper %s: %w", path, err))
				}
			}
			return len(touched) > 0, nil
		},
		undo: func(_ context.Context, env *installEnv) error {
			var errs []error
			for i := len(touched) - 1; i >= 0; i-- {
				path := touched[i]
				if err := restoreBackup(env, path); err != nil {
					errs = append(errs, err)
				}
			}
			return errors.Join(errs...)
		},
	}
}

func wrapperNamesForEntries(entries []toolsListEntry) []string {
	out := make([]string, 0, len(entries))
	seen := make(map[string]bool, len(entries))
	for _, entry := range entries {
		wrapper := "plk-" + entry.name
		if seen[wrapper] {
			continue
		}
		seen[wrapper] = true
		out = append(out, wrapper)
	}
	return out
}

// renderToolWrapper emits a per-tool wrapper that does the outer sudo so
// the operator just types `plk-claude foo` instead of `sudo plk-launch claude foo`.
// `-n` (non-interactive) makes the wrapper fail fast if the sudoers rule
// does not match instead of hanging on a password prompt - the rule we
// install is NOPASSWD-scoped so the legitimate case never prompts.
func renderToolWrapper(env *installEnv, tool string) string {
	return strings.Join([]string{
		shebangBash(env),
		"# Managed by `pipelock contain install`. Edits are clobbered on next install.",
		"exec sudo -n " + filepath.Join(env.wrapperDir, "plk-contained-launch") + " " + tool + ` "$@"`,
		"",
	}, "\n")
}

func shebangBash(env *installEnv) string {
	if env != nil && env.bashPath != "" {
		return "#!" + env.bashPath
	}
	return "#!/usr/bin/env bash"
}

// ---------------------------------------------------------------------------
// Step 19: write wrapper inventory (so verify probe 4 can enumerate)
// ---------------------------------------------------------------------------

type wrapperInventory struct {
	Wrappers []string `json:"wrappers"`
}

func stepWriteWrapperInventory() step {
	return step{
		name: "write-wrapper-inventory",
		desc: "record wrapper inventory in /etc/pipelock/contain/wrappers.json",
		apply: func(_ context.Context, env *installEnv) (bool, error) {
			// Parent dir must be traversable by pipelock-agent (shared with
			// tools.list). The file itself is pipelock-agent-readable so verify
			// probe 4 can enumerate wrappers under unprivileged invocation.
			if err := env.mkdirAll(filepath.Dir(env.wrapperInvPath), modeDirTraversable); err != nil {
				return false, fmt.Errorf("mkdir %s: %w", filepath.Dir(env.wrapperInvPath), err)
			}
			if err := env.chmod(filepath.Dir(env.wrapperInvPath), modeDirTraversable); err != nil {
				return false, fmt.Errorf("chmod %s: %w", filepath.Dir(env.wrapperInvPath), err)
			}
			entries, err := readToolsList(env)
			if err != nil {
				return false, fmt.Errorf("read tools.list: %w", err)
			}
			desired := wrapperNamesForEntries(entries)
			data, err := env.readFile(env.wrapperInvPath)
			if err != nil {
				if !errors.Is(err, os.ErrNotExist) {
					return false, fmt.Errorf("read wrapper inventory: %w", err)
				}
				out, err := marshalWrapperInventory(wrapperInventory{Wrappers: desired})
				if err != nil {
					return false, err
				}
				if err := backupAndWrite(env, env.wrapperInvPath, out, modeAllowListReadable); err != nil {
					return false, err
				}
				return true, nil
			}
			var inv wrapperInventory
			if err := json.Unmarshal(data, &inv); err != nil {
				return false, fmt.Errorf("parse wrapper inventory: %w", err)
			}
			if stringSlicesEqual(inv.Wrappers, desired) {
				return false, nil
			}
			out, err := marshalWrapperInventory(wrapperInventory{Wrappers: desired})
			if err != nil {
				return false, err
			}
			if err := backupAndWrite(env, env.wrapperInvPath, out, modeAllowListReadable); err != nil {
				return false, err
			}
			return true, nil
		},
		undo: func(_ context.Context, env *installEnv) error {
			return restoreBackup(env, env.wrapperInvPath)
		},
	}
}

func stringSlicesEqual(a, b []string) bool {
	return slices.Equal(a, b)
}

func marshalWrapperInventory(inv wrapperInventory) ([]byte, error) {
	data, err := json.MarshalIndent(inv, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal wrapper inventory: %w", err)
	}
	return append(data, '\n'), nil
}

// ---------------------------------------------------------------------------
// Step 20: sudoers entry
// ---------------------------------------------------------------------------

func stepInstallSudoers() step {
	return step{
		name: "install-sudoers",
		desc: "write /etc/sudoers.d/50-pipelock-agent (validated with visudo -c)",
		apply: func(ctx context.Context, env *installEnv) (bool, error) {
			body := renderSudoers(env)
			if existing, err := env.readFile(env.sudoersPath); err == nil && string(existing) == body {
				_ = env.chmod(env.sudoersPath, modeSudoers)
				return false, nil
			}
			if err := backupAndWrite(env, env.sudoersPath, []byte(body), modeSudoers); err != nil {
				return false, err
			}
			if err := runOrErr(ctx, env, "visudo", "-cf", env.sudoersPath); err != nil {
				// Roll back inside the step so a malformed sudoers never
				// stays loaded. If that restore fails, report applied so the
				// orchestrator retries it; restoreBackup is safe to repeat and
				// never removes a file an earlier attempt already put back.
				if rerr := restoreBackup(env, env.sudoersPath); rerr != nil {
					return true, errors.Join(fmt.Errorf("visudo rejected new sudoers: %w", err), fmt.Errorf("restore previous sudoers: %w", rerr))
				}
				return false, fmt.Errorf("visudo rejected new sudoers: %w", err)
			}
			return true, nil
		},
		undo: func(_ context.Context, env *installEnv) error {
			return restoreBackup(env, env.sudoersPath)
		},
	}
}

// renderSudoers names only the operator and the contained launcher. Both sudo
// and sudo-rs allow arguments when the rule ends at the executable path.
// A trailing "*" passes visudo but fails to match tool arguments on sudo-rs
// 0.2.8. The launcher checks the tool against the managed allow-list.
func renderSudoers(env *installEnv) string {
	launcher := filepath.Join(env.wrapperDir, "plk-contained-launch")
	return fmt.Sprintf(
		"# Managed by `pipelock contain install`. Do not edit by hand.\n%s ALL=(root) NOPASSWD: %s\n",
		env.operatorUser, launcher,
	)
}
