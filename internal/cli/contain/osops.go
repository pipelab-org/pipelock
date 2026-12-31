// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package contain

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/serviceenv"
)

// installEnv is the OS-facing dependency surface used by every mutating
// subcommand. Each operation is a function value so tests can inject fakes
// without touching the real filesystem, /etc/sudoers, or the running
// systemd. Real construction is via defaultInstallEnv(); tests build a
// struct literal with their own hooks.
type installEnv struct {
	controlAuditDir string
	// rfbSocketPath is an isolated test path; production uses the fixed /run path.
	rfbSocketPath       string
	displayTmpfilesPath string
	// runCmd shells out. Returns merged stdout+stderr (bounded), the
	// process exit code, and a startup error (nil if the binary ran even
	// when it exited non-zero). Same contract as verify.go's runCommand.
	runCmd runCommand
	// Config validation has its own environment/identity boundary. Never
	// replace it with runCmd, which inherits the installer's environment.
	checkServiceConfig func(context.Context, serviceenv.CheckOptions) error
	readUserProxy      func(string) (userProxy, error)
	userProxyListeners func(pid, uid int) []string
	dialCtx            dialFunc
	wait               waitFunc

	// stat / readFile / writeFile / removeFile mirror the os package. They
	// are abstracted only so tests can run on a tmpdir without sudo. Path
	// arguments are absolute by convention; the orchestration code
	// constructs them via env helpers (etcPath, wrapperPath, ...).
	stat            func(path string) (os.FileInfo, error)
	lstat           func(path string) (os.FileInfo, error)
	readFile        func(path string) ([]byte, error)
	readFileBounded func(path string, limit int64) ([]byte, error)
	// readDir lists a directory. Nil skips directory sweeps that are only a
	// second line of defence behind the install inventory.
	readDir    func(path string) ([]os.DirEntry, error)
	writeFile  func(path string, contents []byte, mode os.FileMode) error
	removeFile func(path string) error
	// runViewerACL passes a held directory/socket descriptor to ACL tools.
	// Production uses ExtraFiles so /proc/self/fd/3 names the pinned inode.
	runViewerACL func(context.Context, *os.File, string, ...string) (string, int, error)
	// viewerACLUID is an unprivileged fixture override for the expected owner.
	viewerACLUID *uint32
	mkdirAll     func(path string, mode os.FileMode) error
	chown        func(path string, uid, gid int) error
	lchown       func(path string, uid, gid int) error
	// ownLeafNoFollow applies mode and ownership through a single O_NOFOLLOW
	// descriptor. It is a seam so tests can run unprivileged; production must
	// keep the descriptor-based implementation, because a path-based chmod in
	// an agent-owned directory is redirectable by a swapped symlink.
	ownLeafNoFollow func(path string, mode os.FileMode, uid, gid int) error
	// Browser config operations stay under an opened os.Root. These optional
	// descriptor hooks let unprivileged tests inject ownership and I/O faults.
	agentBrowserFchown func(f *os.File, uid, gid int) error
	agentBrowserWrite  func(f *os.File, data []byte) (int, error)
	agentBrowserLstat  func(root *os.Root, name string) (os.FileInfo, error)
	agentBrowserRemove func(root *os.Root, name string) error
	// Test seam for synthetic user IDs in unprivileged browser fixtures.
	agentBrowserDirOwner func(f *os.File, uid int) bool

	// repairLeafMode reads and tightens a file's mode through a single
	// O_NOFOLLOW descriptor and reports the mode it found, so a replaceable
	// path cannot redirect a privileged chmod. Injectable for tests.
	repairLeafMode func(path string, mode os.FileMode, onlyWhenTooPermissive bool) (os.FileMode, bool, error)
	// chmodDir injects directory mode failures in tests. Production uses File.Chmod.
	chmodDir func(*os.File, os.FileMode) error
	rename   func(oldPath, newPath string) error
	chmod    func(path string, mode os.FileMode) error
	symlink  func(target, linkPath string) error

	// lookupUser resolves system users by name. Used to translate the
	// configured proxy/agent user names into numeric UIDs for nft rules
	// and chown calls.
	lookupUser lookupUserFunc

	// selfPath returns the absolute path of the currently-executing
	// pipelock binary. Used to default the --pipelock-binary flag and to
	// compute the integrity-pin hash.
	selfPath func() (string, error)

	// hashFile reads path and returns its SHA-256 as a hex string. Split
	// from runCmd so tests can pin without round-tripping through sha256sum.
	hashFile func(path string) (string, error)

	// Output sink for human progress lines. cmd.OutOrStdout() in production.
	out    io.Writer
	errOut io.Writer

	// now returns the current time. Abstracted so workspace-grant metadata
	// (created/expires timestamps) is deterministic in tests. Defaults to
	// time.Now.
	now func() time.Time

	// Static configuration. These mirror the constants in verify.go so the
	// two subsystems agree on filesystem layout. Made fields rather than
	// constants so the install subcommand can accept flag overrides.
	operatorUser                  string
	proxyUserName                 string
	agentUserName                 string
	configDir                     string
	dataDir                       string
	wrapperDir                    string
	systemUnitPath                string
	nftRulesPath                  string
	nftMainPath                   string // legacy distro nft service config path; new installs never write it, but rollback cleans up a legacy include here.
	nftPersistUnitPath            string
	networkNamespaceUnitPath      string
	proxyForwarderSocketPath      string
	proxyForwarderServicePath     string
	namespaceForwarderServicePath string
	// Retained only so upgrade and rollback can remove the unit written by
	// the superseded cgroup receiver design.
	ownedLoopbackAnchorUnitPath string
	nftExpiryServicePath        string
	nftExpiryTimerPath          string
	displayUnitPath             string
	displayAuthorityPath        string
	// xvfbPath is the X server binary consulted when display provisioning is
	// left unset in config. A field rather than a constant so a test host
	// that happens to have Xvfb installed does not change what the tests
	// exercise.
	xvfbPath          string
	xvncPath          string
	displayConfig     config.ContainmentDisplay
	reconcileLockPath string
	policySnapshot    *containmentPolicySnapshot
	reconcileLockHeld bool // runInstallSteps owns this environment while the lock is held
	// lockFn wraps the managed-config-snapshot -> kernel-apply -> persist
	// critical section of install (including rollback) in an exclusive lock, shared
	// with `contain reload-nft-rules` (see withContainmentReconcileLock).
	// Defaults to the real flock-based implementation; tests substitute a
	// fake to deterministically exercise the install/reload interleaving.
	lockFn                   func(lockPath string, fn func() error) error
	sudoersPath              string
	caBundlePath             string
	systemCABundlePath       string
	caExportPath             string
	integrityDir             string
	integrityPin             string
	wrapperInvPath           string
	toolsListPath            string // plk-launch's runtime allow-list (tab-separated NAME\tTARGET)
	workspaceInvPath         string
	loopbackForwarderInvPath string
	// preserveContainmentRecords is set when a doorway close or unit restore
	// failed. Rollback must not delete the config directory that holds the
	// inventory a later attempt needs.
	preserveContainmentRecords bool
	// preserveSystemUnit is set when disabling pipelock.service fails during
	// rollback, so actionRemoveSystemUnit keeps the unit file and its backup
	// for a later retry.
	preserveSystemUnit bool
	// pendingServiceRestarted is set when stepEnableSystemUnit restarts the
	// proxy from a pending install record without this attempt changing config
	// or migrated files (for example a retry of an interrupted install or a
	// binary/unit-only upgrade). Undo leaves config and CA files in place, so
	// CA trust steps stay aligned with the running proxy.
	pendingServiceRestarted bool
	evidenceACLInvPath      string // operator evidence-read ACL inventory
	previousBrowserCA       []byte // Pipelock CA this attempt replaced in the agent's browser store
	browserCAReplaced       bool   // true only after replaceManagedBrowserCA added the new CA
	viewerAccountMarkerPath string // records whether install created pipelock-viewer
	// evidenceACLPreexisting means the inventory covered the operator
	// and directories and the operator still had a named parent ACL.
	evidenceACLPreexisting bool
	// evidenceBackupSpent means this setup removed or took over all access an
	// earlier version's inventory backup recorded.
	evidenceBackupSpent bool
	logRestoreFailed    bool // retain the cleanup inventory after an incomplete grant rollback
	guardScriptPath     string
	guardServiceUnit    string
	guardPathUnit       string
	undiciShimPath      string // node undici proxy shim loaded via NODE_OPTIONS
	profileScriptPath   string // /etc/profile.d login-shell runtime contract
	agentHome           string // contained agent home (per-tool config destination)
	pipelockBinary      string // source binary path passed to --pipelock-binary
	pipelockTarget      string // destination, default /usr/local/bin/pipelock
	bashPath            string
	nologinPath         string
	nftPath             string
	curlPath            string
	proxyPort           int
	plannedProxyListen  string // configured host listener, which may cover more than the namespace address
	lookPath            func(string) (string, error)
	// toolCanExecute overrides agent-context tool eligibility in isolated tests.
	// Nil checks existing accounts as the agent during privileged setup.
	toolCanExecute func(string) bool
	// toolCheckDenied records that the agent-tool check hit a permission
	// error, so an unprivileged dry run can defer it instead of reporting
	// that no tool exists.
	toolCheckDenied bool
	// euid reports the effective user ID; nil means os.Geteuid. A dry run
	// that is not root resolves commands with the caller's PATH, which can
	// omit /usr/sbin where the privileged install finds them.
	euid           func() int
	platformFamily string

	prevNFTTableDump string
	// nftTableMutatedByInstall records that this install attempt successfully
	// loaded or rewrote the containment table. Rollback uses it
	// to tell a table this attempt created from one that never existed.
	nftTableMutatedByInstall bool
	// nftTableLoadedBeforeInstall records that the containment chain was live
	// when this attempt started. Rollback must never delete such a table,
	// even when its previous contents could not be captured.
	nftTableLoadedBeforeInstall bool
	// The *WrittenByInstall flags record which containment files this
	// attempt actually wrote, so rollback restores only those. The step can
	// report applied without writing a file, and restoring an unwritten file
	// deletes it or swaps in an older release's backup.
	nftRulesWrittenByInstall         bool
	nftPersistUnitWrittenByInstall   bool
	nftExpiryServiceWrittenByInstall bool
	nftExpiryTimerWrittenByInstall   bool
	prevNFTTableStateKnown           bool
	prevNFTPersistEnabled            bool
	prevNFTPersistEnabledRuntime     bool
	prevNFTPersistStateKnown         bool
	prevNFTPersistUnitExisted        bool
	prevNFTExpiryTimerEnabled        bool
	prevNFTExpiryTimerEnabledRuntime bool
	prevNFTExpiryTimerActive         bool
	prevNFTExpiryTimerStateKnown     bool
	prevNFTExpiryServiceExisted      bool
	prevNFTExpiryTimerExisted        bool
	prevNFTUnitFilesStateKnown       bool
	prevDisplayUnitExisted           bool
	prevDisplayEnabled               bool
	prevDisplayActive                bool
	prevDisplayStateKnown            bool
	displayEnabled                   bool
	displayNumber                    int
	preflightBinaryHash              string
	archivedBackups                  map[string][]string
	// A failed install must put back both the live file and any backup
	// that a later removal needs to restore the original.
	preservePriorBackups bool

	// A failed systemctl enable can still alter the unit's enabled state.
	nftPersistEnableAttempted bool
	nftTimerEnableAttempted   bool
	// restoredBackups records paths whose backup this attempt already moved
	// back into place. A second restoreBackup for the same path (a step's own
	// recovery followed by rollback) then only finishes the pending archive
	// restore instead of finding no .bak and deleting the restored file.
	restoredBackups map[string]bool
	// failedWriteRestores records a write whose immediate cleanup failed. A
	// failed install retries these paths after its step undos, including when
	// the step did not report itself applied.
	failedWriteRestores  map[string]bool // value says a prior file was backed up
	serviceBinaryChanged bool
	serviceConfigChanged bool
	// serviceFilesChanged covers files the config names, such as the CA. They
	// are copied to fixed paths, so replacing one leaves the config identical.
	serviceFilesChanged    bool
	serviceUnitChanged     bool
	serviceIdentityChanged bool
	// systemdVersion is the running systemd major version read from
	// `systemctl --version` before the unit is rendered. Zero means unknown,
	// which renders the legacy simple unit because that shape loads everywhere.
	systemdVersion           int
	installServiceWasActive  bool
	installServiceStateKnown bool
	previousProxyUID         string
	previousServiceUID       string
	previousAuditLog         string
	previousRecorderDir      string
	newSystemService         bool   // systemd confirmed there is no existing system unit
	sourceRecorderDir        string // original setting in --config, before rewriting a home path
	receiptFormat            string // format selected in the proposed system configuration
	serviceAuditLog          string
	recorderConfigured       bool
	grantOperatorLogRead     bool
	deferServiceRestart      bool
	serviceRestartPending    bool
	previousServiceStopped   bool // set when rollback stops a service that was running
	serviceRestoreFailed     bool // set when rollback can't put back what the previous service runs from
	serviceReadOnlyPaths     []string
}

// defaultInstallEnv wires installEnv to the real OS. Callers fill in
// pipelockBinary (from --pipelock-binary or os.Executable) before running
// steps. operatorUser defaults to $SUDO_USER and is only honored if non-empty
// - step1 (preflight) errors out cleanly if root invoked install without
// sudo (where $SUDO_USER is empty) and -- no override flag was passed.
func defaultInstallEnv(out io.Writer) *installEnv {
	platform := detectContainPlatform(os.ReadFile, os.Stat, exec.LookPath)
	return &installEnv{
		runCmd:                        realRunCommand,
		checkServiceConfig:            serviceenv.Check,
		runViewerACL:                  runViewerACLCommand,
		dialCtx:                       realDial,
		wait:                          waitForReadiness,
		stat:                          os.Stat,
		lstat:                         os.Lstat,
		readFile:                      os.ReadFile,
		readFileBounded:               readContainFileBounded,
		readUserProxy:                 readUserProxy,
		userProxyListeners:            userProxyListeners,
		readDir:                       os.ReadDir,
		writeFile:                     writeFileAtomic,
		removeFile:                    os.Remove,
		mkdirAll:                      os.MkdirAll,
		chown:                         os.Chown,
		lchown:                        os.Lchown,
		rename:                        os.Rename,
		chmod:                         os.Chmod,
		symlink:                       os.Symlink,
		lookupUser:                    user.Lookup,
		selfPath:                      os.Executable,
		hashFile:                      sha256HexOfFile,
		out:                           out,
		errOut:                        os.Stderr,
		now:                           time.Now,
		operatorUser:                  os.Getenv("SUDO_USER"),
		proxyUserName:                 defaultProxyUser,
		agentUserName:                 defaultAgentUser,
		configDir:                     defaultConfigDir,
		dataDir:                       defaultDataDir,
		wrapperDir:                    defaultWrapperDir,
		systemUnitPath:                defaultSystemUnitPath,
		nftRulesPath:                  defaultNFTRulesPath,
		nftPersistUnitPath:            defaultNFTPersistUnitPath,
		networkNamespaceUnitPath:      defaultNetworkNamespaceUnitPath,
		proxyForwarderSocketPath:      defaultProxyForwarderSocketPath,
		proxyForwarderServicePath:     defaultProxyForwarderServicePath,
		namespaceForwarderServicePath: defaultNamespaceForwarderServicePath,
		ownedLoopbackAnchorUnitPath:   defaultOwnedLoopbackAnchorUnitPath,
		nftExpiryServicePath:          defaultNFTExpiryServicePath,
		nftExpiryTimerPath:            defaultNFTExpiryTimerPath,
		displayUnitPath:               defaultDisplayUnitPath,
		displayTmpfilesPath:           defaultDisplayTmpfilesPath,
		displayAuthorityPath:          defaultDisplayAuthorityPath,
		xvfbPath:                      defaultXvfbPath,
		ownLeafNoFollow:               applyAgentOwnershipNoFollow,
		repairLeafMode:                setLeafModeNoFollow,
		// The reconcile lock lives beside the nft rules file under
		// /etc/nftables.d/, a directory only root writes, NOT under
		// dataDir: dataDir is recursively chowned to pipelock-proxy by
		// stepChownToProxy, and a lock an unprivileged (relative to root)
		// identity can unlink/replace defeats the whole point of locking.
		// See withContainmentReconcileLock's doc comment.
		reconcileLockPath: containmentReconcileLockPathFor(defaultNFTRulesPath),
		lockFn:            withContainmentReconcileLock,
		// Populated so rollback can clean up a legacy `include` line a
		// pre-portability build appended here. New installs never write it.
		nftMainPath:              defaultNFTMainConfigPath,
		sudoersPath:              defaultSudoersPath,
		caBundlePath:             defaultCABundlePath,
		systemCABundlePath:       platform.systemCABundlePath,
		caExportPath:             defaultCAExportPath,
		integrityDir:             defaultIntegrityDir,
		integrityPin:             defaultIntegrityPin,
		wrapperInvPath:           defaultWrapperInvPath,
		toolsListPath:            defaultToolsListPath,
		workspaceInvPath:         defaultWorkspaceInvPath,
		controlAuditDir:          defaultControlAuditDir,
		loopbackForwarderInvPath: defaultLoopbackForwarderInvPath,
		evidenceACLInvPath:       defaultEvidenceACLInvPath,
		viewerAccountMarkerPath:  defaultViewerAccountMarkerPath,
		guardScriptPath:          defaultGuardScriptPath,
		guardServiceUnit:         defaultGuardServiceUnit,
		guardPathUnit:            defaultGuardPathUnit,
		undiciShimPath:           defaultUndiciShimPath,
		profileScriptPath:        defaultProfileScriptPath,
		agentHome:                "/home/" + defaultAgentUser,
		pipelockTarget:           defaultPipelockTarget,
		bashPath:                 platform.bashPath,
		nologinPath:              platform.nologinPath,
		nftPath:                  platform.nftPath,
		curlPath:                 platform.curlPath,
		proxyPort:                defaultProxyPort,
		lookPath:                 exec.LookPath,
		platformFamily:           platform.family,
	}
}

// Additional layout constants. They live alongside the verify.go defaults
// so the two subsystems agree on filesystem layout. Names are picked to
// avoid collision with verify.go constants.
const (
	defaultConfigDir                     = "/etc/pipelock"
	defaultDataDir                       = "/var/lib/pipelock"
	defaultSystemUnitPath                = "/etc/systemd/system/pipelock.service"
	defaultNFTRulesPath                  = "/etc/nftables.d/50-pipelock-containment.nft"
	defaultNFTPersistUnitPath            = "/etc/systemd/system/pipelock-containment-nft.service"
	defaultNetworkNamespaceUnitPath      = "/etc/systemd/system/" + containedNetworkNamespaceUnit
	defaultProxyForwarderSocketPath      = "/etc/systemd/system/" + containedProxyForwarderUnit + ".socket"
	defaultProxyForwarderServicePath     = "/etc/systemd/system/" + containedProxyForwarderUnit + ".service"
	defaultNamespaceForwarderServicePath = "/etc/systemd/system/" + containedNamespaceForwarderUnit
	defaultOwnedLoopbackAnchorUnitPath   = "/etc/systemd/system/pipelock-contained-anchor.service"
	defaultNFTExpiryServicePath          = "/etc/systemd/system/pipelock-containment-expiry.service"
	defaultNFTExpiryTimerPath            = "/etc/systemd/system/pipelock-containment-expiry.timer"
	defaultDisplayUnitPath               = "/etc/systemd/system/pipelock-agent-display.service"
	defaultDisplayAuthorityPath          = "/var/lib/pipelock-agent/Xauthority"
	containmentExpiryTimerCalendar       = "hourly"
	containmentExpiryTimerAccuracy       = "1m"
	containmentExpiryServiceTimeout      = "90"
	// defaultNFTMainConfigPath is the distro nft service config that
	// pre-portability installs appended a managed `include` line to. New
	// installs persist via defaultNFTPersistUnitPath and never touch this
	// file, but rollback must still clean up a legacy include left by an
	// older build (otherwise the dangling include breaks the distro
	// nftables.service after the rules file is removed). See
	// restoreOrRemoveNFTMainInclude.
	defaultNFTMainConfigPath        = "/etc/sysconfig/nftables.conf"
	defaultSudoersPath              = "/etc/sudoers.d/50-pipelock-agent"
	defaultCAExportPath             = "/etc/pipelock/ca.pem"
	defaultIntegrityDir             = "/etc/pipelock/integrity"
	defaultIntegrityPin             = "/etc/pipelock/integrity/binary-pin.sha256"
	defaultWrapperInvPath           = "/etc/pipelock/contain/wrappers.json"
	defaultToolsListPath            = "/etc/pipelock/contain/tools.list"
	defaultWorkspaceInvPath         = "/etc/pipelock/contain/workspaces.json"
	defaultLoopbackForwarderInvPath = "/etc/pipelock/contain/loopback-forwarders.json"
	defaultEvidenceACLInvPath       = "/etc/pipelock/contain/evidence-acls.json"
	defaultViewerAccountMarkerPath  = "/etc/pipelock/contain/viewer-account.marker"
	defaultGuardScriptPath          = "/usr/local/bin/plk-cred-guard"                   //nolint:gosec // G101: executable filename, not a credential value.
	defaultGuardServiceUnit         = "/etc/systemd/system/pipelock-cred-guard.service" //nolint:gosec // G101: unit filename, not a credential value.
	defaultGuardPathUnit            = "/etc/systemd/system/pipelock-cred-guard.path"    //nolint:gosec // G101: unit filename, not a credential value.
	defaultPipelockTarget           = "/usr/local/bin/pipelock"
	defaultSystemCABundle           = "/etc/ssl/certs/ca-certificates.crt"

	// File modes. The model is "pipelock-agent UID must be able to read every
	// non-secret file the wrappers depend on at runtime, but cannot read
	// secrets (config, integrity pin)." The CA files contain public
	// certificates only; the runtime allow-list and wrapper inventory contain
	// tool names/paths only. Mutation remains gated by root-owned directories.
	modeCAReadable        os.FileMode = 0o644 // public CA certs, read by pipelock-agent
	modeAllowListReadable os.FileMode = 0o644 // runtime policy metadata, read by pipelock-agent
	// 0o600, not 0o640: pipelock-proxy OWNS these files, so the group bit
	// grants nothing (the installer never adds a member to that group) while
	// the admin CLI refuses any config carrying group bits, because this file
	// holds the admin API token. Installing 0o640 made every shipped admin
	// command fail against the shipped config with "restrict to 0o600".
	modeConfigSecret  os.FileMode = 0o600 // pipelock.yaml, license.token, roster.json, integrity manifest, tls/ca.pem - pipelock-proxy only
	modePinSecret     os.FileMode = 0o600 // integrity pin - pipelock-proxy only
	modeSudoers       os.FileMode = 0o440 // /etc/sudoers.d/*
	modeWrapperExec   os.FileMode = 0o755 // /usr/local/bin/plk-* wrappers, executed by operator
	modeUnitFile      os.FileMode = 0o644
	modeNFTFile       os.FileMode = 0o644
	modeNFTMainConfig os.FileMode = 0o600
	// Directory modes. modeDirTraversable is intentionally world-traversable
	// because pipelock-agent is a separate UID and must walk into
	// /etc/pipelock/contain; modeDirPrivate is for dirs containing only
	// pipelock-proxy-readable secrets (integrity pin, captures).
	modeDirTraversable os.FileMode = 0o755
	modeDirPrivate     os.FileMode = 0o750
	// modeDirSystem is retained for callers that don't yet distinguish
	// traversable from private. Prefer the explicit variants in new code.
	modeDirSystem   os.FileMode = 0o750
	modeDirReadable os.FileMode = 0o755
)

const backupArchiveTimeFormat = "2006-01-02T15:04:05.000000000Z"

var backupArchiveNow = func() time.Time {
	return time.Now().UTC()
}

// writeFileAtomic writes path by creating a sibling .tmp and renaming it
// into place. This makes installs robust to crash mid-write: either the
// previous content stays intact, or the new content is fully present.
func writeFileAtomic(path string, contents []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".pipelock-contain-*")
	if err != nil {
		return fmt.Errorf("create temp in %s: %w", dir, err)
	}
	tmpName := tmp.Name()
	cleanup := func() { _ = os.Remove(tmpName) }

	if _, err := tmp.Write(contents); err != nil {
		_ = tmp.Close()
		cleanup()
		return fmt.Errorf("write %s: %w", tmpName, err)
	}
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		cleanup()
		return fmt.Errorf("chmod %s: %w", tmpName, err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		cleanup()
		return fmt.Errorf("sync %s: %w", tmpName, err)
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return fmt.Errorf("close %s: %w", tmpName, err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		cleanup()
		return fmt.Errorf("rename %s -> %s: %w", tmpName, path, err)
	}
	if err := syncDir(dir); err != nil {
		return err
	}
	return nil
}

func syncDir(dir string) error {
	clean := filepath.Clean(dir)
	dirFile, err := os.Open(clean) //nolint:gosec // G304: parent dir is derived from the already-opened temp file target and used only for fsync.
	if err != nil {
		return fmt.Errorf("open dir %s: %w", clean, err)
	}
	syncErr := dirFile.Sync()
	closeErr := dirFile.Close()
	if syncErr != nil {
		// Some platforms/filesystems reject directory fsync. The temp file
		// itself was already fsynced; keep atomic writes portable there.
		if errors.Is(syncErr, syscall.EINVAL) || errors.Is(syncErr, syscall.ENOTSUP) {
			return nil
		}
		return fmt.Errorf("sync dir %s: %w", clean, syncErr)
	}
	if closeErr != nil {
		return fmt.Errorf("close dir %s: %w", clean, closeErr)
	}
	return nil
}

// sha256HexOfFile computes SHA-256 of the file at path and returns the
// lower-case hex digest. Used for the integrity pin write at install and
// the integrity probe at verify.
func sha256HexOfFile(path string) (string, error) {
	clean := filepath.Clean(path)
	f, err := os.Open(clean) //nolint:gosec // G304: clean path; binary pin is install-time TOFU, see contain-cli-design §3.2
	if err != nil {
		return "", fmt.Errorf("open %s: %w", clean, err)
	}
	defer func() { _ = f.Close() }()

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", fmt.Errorf("hash %s: %w", clean, err)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// backupAndWrite writes a new version of path while preserving the old
// content as path.bak. The .bak is created via atomic rename so a crash
// mid-backup either leaves the original in place or has fully moved it
// aside. If path.bak already exists, it is archived instead of overwritten;
// step undo functions look for path.bak and restore it.
//
// If path doesn't exist, no .bak is created; the new file is written as-is.
func backupAndWrite(env *installEnv, path string, contents []byte, mode os.FileMode) error {
	_, err := backupAndWriteTracked(env, path, contents, mode)
	return err
}

// backupAndWriteTracked reports whether the new file replaced a prior live file.
func backupAndWriteTracked(env *installEnv, path string, contents []byte, mode os.FileMode) (bool, error) {
	clean := filepath.Clean(path)
	backedUp, err := backupCurrentToBak(env, clean)
	if err != nil {
		return false, err
	}
	if err := env.writeFile(clean, contents, mode); err != nil {
		var restoreErr error
		if backedUp {
			restoreErr = restoreBackup(env, clean)
		} else if removeErr := env.removeFile(clean); removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
			restoreErr = fmt.Errorf("remove failed write %s: %w", clean, removeErr)
		}
		if restoreErr != nil {
			if env.failedWriteRestores == nil {
				env.failedWriteRestores = make(map[string]bool)
			}
			env.failedWriteRestores[clean] = backedUp
			return false, errors.Join(fmt.Errorf("write %s: %w", clean, err), restoreErr)
		}
		return false, fmt.Errorf("write %s: %w", clean, err)
	}
	return backedUp, nil
}

// retryFailedWriteRestores finishes only cleanup that backupAndWrite tried and
// failed to complete. A fresh file must be removed even if an older stale
// .bak exists; only a file backed up by this attempt may use restoreBackup.
func retryFailedWriteRestores(env *installEnv) error {
	paths := make([]string, 0, len(env.failedWriteRestores))
	for path := range env.failedWriteRestores {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	var errs []error
	for i := len(paths) - 1; i >= 0; i-- {
		path := paths[i]
		var err error
		if env.failedWriteRestores[path] {
			err = restoreBackup(env, path)
		} else {
			err = env.removeFile(path)
			if errors.Is(err, os.ErrNotExist) {
				err = nil
			}
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("restore failed write %s: %w", path, err))
			continue
		}
		delete(env.failedWriteRestores, path)
	}
	return errors.Join(errs...)
}

// backupCurrentToBak ensures path.bak contains path's current content.
// Install rotates an existing backup to path.bak.archived-<RFC3339 UTC
// timestamp> first. Standalone writes can reuse a matching backup if
// undo would leave the same owner and permissions.
func backupCurrentToBak(env *installEnv, path string) (bool, error) {
	clean := filepath.Clean(path)
	// A new write supersedes any restore this attempt already made.
	delete(env.restoredBackups, clean)
	if err := ensureSafeWriteTarget(env, clean); err != nil {
		return false, err
	}
	info, err := env.lstat(clean)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, fmt.Errorf("stat %s: %w", clean, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return false, fmt.Errorf("%s is a symlink; refusing privileged write", clean)
	}
	current, err := env.readFile(clean)
	if err != nil {
		return false, fmt.Errorf("read %s for backup: %w", clean, err)
	}

	bak := clean + ".bak"
	archive, err := rotateBackupIfNeeded(env, bak, current)
	if err != nil {
		return false, err
	}
	if archive == "" {
		if bakData, err := env.readFile(bak); err == nil && bytesEqual(bakData, current) {
			return true, nil
		} else if err != nil && !errors.Is(err, os.ErrNotExist) {
			return false, fmt.Errorf("read backup %s: %w", bak, err)
		}
	}

	if err := env.rename(clean, bak); err != nil {
		if archive != "" {
			if restoreErr := env.rename(archive, bak); restoreErr != nil {
				return false, errors.Join(
					fmt.Errorf("backup %s -> %s: %w", clean, bak, err),
					fmt.Errorf("restore archived backup %s -> %s: %w", archive, bak, restoreErr),
				)
			}
			forgetArchivedBackup(env, bak, archive)
		}
		return false, fmt.Errorf("backup %s -> %s: %w", clean, bak, err)
	}
	return true, nil
}

func rotateBackupIfNeeded(env *installEnv, bak string, current []byte) (string, error) {
	info, err := env.lstat(bak)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", nil
		}
		return "", fmt.Errorf("stat %s: %w", bak, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("refusing to overwrite symlink backup %s", bak)
	}
	bakData, err := env.readFile(bak)
	if err != nil {
		return "", fmt.Errorf("read backup %s: %w", bak, err)
	}
	// Undo consumes the backup. Even if both files look identical, an
	// earlier install may have saved this backup for a later removal.
	// Ownership changes during setup can also hide an earlier difference.
	live := strings.TrimSuffix(bak, ".bak")
	liveInfo, err := env.lstat(live)
	if err != nil {
		return "", fmt.Errorf("stat %s: %w", live, err)
	}
	if !env.preservePriorBackups && bytesEqual(bakData, current) &&
		sameFileAccess(liveInfo, info) && sameBackupAttributes(live, bak) {
		return "", nil
	}
	archive, err := nextBackupArchivePath(env, bak, backupArchiveNow())
	if err != nil {
		return "", err
	}
	if err := env.rename(bak, archive); err != nil {
		return "", fmt.Errorf("archive backup %s -> %s: %w", bak, archive, err)
	}
	rememberArchivedBackup(env, bak, archive)
	return archive, nil
}

func sameFileAccess(a, b os.FileInfo) bool {
	ownerA, knownA := stagingOwner{}.of(a)
	ownerB, knownB := stagingOwner{}.of(b)
	return ownerA == ownerB && knownA == knownB && a.Mode()&installModeBits == b.Mode()&installModeBits
}

func nextBackupArchivePath(env *installEnv, bak string, now time.Time) (string, error) {
	base := fmt.Sprintf("%s.archived-%s", filepath.Clean(bak), now.UTC().Format(backupArchiveTimeFormat))
	for i := 0; ; i++ {
		candidate := base
		if i > 0 {
			candidate = fmt.Sprintf("%s.%d", base, i)
		}
		if info, err := env.lstat(candidate); err == nil {
			if info.Mode()&os.ModeSymlink != 0 {
				continue
			}
			continue
		} else if errors.Is(err, os.ErrNotExist) {
			return candidate, nil
		} else {
			return "", fmt.Errorf("stat archive backup %s: %w", candidate, err)
		}
	}
}

func rememberArchivedBackup(env *installEnv, bak, archive string) {
	if env.archivedBackups == nil {
		env.archivedBackups = make(map[string][]string)
	}
	env.archivedBackups[bak] = append(env.archivedBackups[bak], archive)
}

func forgetArchivedBackup(env *installEnv, bak, archive string) {
	if len(env.archivedBackups) == 0 {
		return
	}
	archives := env.archivedBackups[bak]
	for i := len(archives) - 1; i >= 0; i-- {
		if archives[i] != archive {
			continue
		}
		archives = append(archives[:i], archives[i+1:]...)
		if len(archives) == 0 {
			delete(env.archivedBackups, bak)
			return
		}
		env.archivedBackups[bak] = archives
		return
	}
}

func ensureSafeWriteTarget(env *installEnv, path string) error {
	clean := filepath.Clean(path)
	if !filepath.IsAbs(clean) {
		return fmt.Errorf("%s is not an absolute path", clean)
	}
	if err := ensureSafeDirectory(env, filepath.Dir(clean)); err != nil {
		return err
	}
	info, err := env.lstat(clean)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("stat %s: %w", clean, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%s is a symlink; refusing privileged write", clean)
	}
	if info.IsDir() {
		return fmt.Errorf("%s is a directory", clean)
	}
	return nil
}

func ensureSafeDirectory(env *installEnv, path string) error {
	clean := filepath.Clean(path)
	if !filepath.IsAbs(clean) {
		return fmt.Errorf("%s is not an absolute path", clean)
	}
	if err := rejectSymlinkParents(env, clean); err != nil {
		return err
	}
	info, err := env.lstat(clean)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("stat %s: %w", clean, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%s is a symlink; refusing privileged write", clean)
	}
	if !info.IsDir() {
		return fmt.Errorf("%s exists and is not a directory", clean)
	}
	return nil
}

// restoreBackup is the inverse of backupAndWrite, used by undo functions.
// If path.bak exists, restore it over path. If path.bak does not exist,
// remove path (the install created it fresh). Errors that don't matter for
// rollback (target already gone) are swallowed.
//
// It is safe to call again for the same path after a partial failure: once
// the backup is back in place, a retry only completes the archived-backup
// restore and never removes the restored file.
func restoreBackup(env *installEnv, path string) error {
	clean := filepath.Clean(path)
	bak := clean + ".bak"
	if env.restoredBackups[clean] {
		return restoreLatestArchivedBackup(env, bak)
	}
	if info, err := env.lstat(bak); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("backup %s is a symlink; refusing restore", bak)
		}
		// Rename replaces the live file atomically. Removing it first would
		// leave neither file in place if the rename failed.
		if err := env.rename(bak, clean); err != nil {
			return fmt.Errorf("restore %s from %s: %w", clean, bak, err)
		}
		markBackupRestored(env, clean)
		return restoreLatestArchivedBackup(env, bak)
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("stat %s: %w", bak, err)
	}
	if err := env.removeFile(clean); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove %s: %w", clean, err)
	}
	return nil
}

// restoreBackupIfPresent restores path.bak over path when a backup exists.
// If no backup exists, it leaves path untouched. Use this for host-owned
// files such as /etc/sysconfig/nftables.conf where deleting the file on
// rollback would be worse than leaving a harmless managed include absent.
func restoreBackupIfPresent(env *installEnv, path string) error {
	clean := filepath.Clean(path)
	bak := clean + ".bak"
	if env.restoredBackups[clean] {
		return restoreLatestArchivedBackup(env, bak)
	}
	info, err := env.lstat(bak)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("stat %s: %w", bak, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("backup %s is a symlink; refusing restore", bak)
	}
	// Rename replaces the live file atomically. Removing it first would
	// leave neither file in place if the rename failed.
	if err := env.rename(bak, clean); err != nil {
		return fmt.Errorf("restore %s from %s: %w", clean, bak, err)
	}
	markBackupRestored(env, clean)
	return restoreLatestArchivedBackup(env, bak)
}

// restoreTouchedInline restores touched in reverse after a failed apply. When
// every restore succeeds the step reports not applied. When one fails it
// reports applied, so rollback retries the restore (restoreBackup is safe to
// repeat) and reports it as incomplete if it still cannot finish.
func restoreTouchedInline(env *installEnv, touched []string, cause error) (bool, error) {
	errs := []error{cause}
	for i := len(touched) - 1; i >= 0; i-- {
		if err := restoreBackup(env, touched[i]); err != nil {
			errs = append(errs, err)
		}
	}
	return len(errs) > 1, errors.Join(errs...)
}

// doorwayRestoreFinished reports whether removal already restored path.
// A later revoke must not call restoreBackup for that path: the backup was
// consumed, and a missing backup deletes the restored file.
func doorwayRestoreFinished(env *installEnv, inventoryPath, path string) (bool, error) {
	done, err := readDoorwayRestoreJournal(env, doorwayRestoreJournalPath(inventoryPath))
	if err != nil {
		return false, err
	}
	return done[filepath.Clean(path)], nil
}

func doorwayRestoreJournalPath(inventoryPath string) string {
	return filepath.Clean(inventoryPath) + ".restore-journal"
}

// restoreJournaledBackup restores one file and records that completion beside
// the inventory. A later process has an empty restoredBackups map, so without
// the journal it would treat the restored file as an install-created file and
// delete it.
func restoreJournaledBackup(env *installEnv, inventoryPath, path string) error {
	journal := doorwayRestoreJournalPath(inventoryPath)
	done, err := readDoorwayRestoreJournal(env, journal)
	if err != nil {
		return err
	}
	clean := filepath.Clean(path)
	if done[clean] {
		return nil
	}
	if err := restoreBackup(env, clean); err != nil {
		return err
	}
	done[clean] = true
	if err := writeDoorwayRestoreJournal(env, inventoryPath, done); err != nil {
		journalErr := fmt.Errorf("record restored doorway file %s: %w", clean, err)
		// A directory sync can fail after the new journal is already in place.
		recorded, readErr := readDoorwayRestoreJournal(env, journal)
		if readErr == nil && recorded[clean] {
			return nil
		}
		// restoreBackup may already have moved an older archive into .bak.
		// Keep that archive, and put the restored bytes in .bak so the next
		// attempt restores them instead of deleting the file. A failed copy
		// parks the restored file itself as that backup.
		if keepErr := preserveConsumedDoorwayBackup(env, clean); keepErr != nil {
			return errors.Join(journalErr, keepErr)
		}
		return journalErr
	}
	return nil
}

// preserveConsumedDoorwayBackup keeps the restored bytes beside the file
// after the backup was consumed. The next removal restores that backup
// instead of treating the file as one this install created and deleting it.
func preserveConsumedDoorwayBackup(env *installEnv, clean string) error {
	bak := clean + ".bak"
	body, err := env.readFile(clean)
	if err != nil {
		return fmt.Errorf("read restored %s: %w", clean, err)
	}
	if _, rotateErr := rotateBackupIfNeeded(env, bak, body); rotateErr != nil {
		return rotateErr
	}
	mode := os.FileMode(0o600)
	if info, infoErr := env.lstat(clean); infoErr == nil {
		mode = info.Mode().Perm()
	}
	writeErr := env.writeFile(bak, body, mode)
	if writeErr == nil {
		return nil
	}
	if _, statErr := env.lstat(bak); statErr == nil {
		return nil
	} else if statErr != nil && !errors.Is(statErr, os.ErrNotExist) {
		return errors.Join(fmt.Errorf("keep backup %s: %w", bak, writeErr), fmt.Errorf("stat %s: %w", bak, statErr))
	}
	if renameErr := env.rename(clean, bak); renameErr != nil {
		return errors.Join(
			fmt.Errorf("keep backup %s: %w", bak, writeErr),
			fmt.Errorf("park restored %s: copy it aside before retrying removal: %w", clean, renameErr),
		)
	}
	return nil
}

// forgetDoorwayRestore drops one path from the journal after a new backup
// of that path exists. The old completion entry would make the next removal
// skip the new backup. removed is false when the path was not listed or the
// updated journal could not be written.
func forgetDoorwayRestore(env *installEnv, inventoryPath, path string) (bool, error) {
	done, err := readDoorwayRestoreJournal(env, doorwayRestoreJournalPath(inventoryPath))
	if err != nil {
		return false, err
	}
	clean := filepath.Clean(path)
	if !done[clean] {
		return false, nil
	}
	delete(done, clean)
	if err := writeDoorwayRestoreJournal(env, inventoryPath, done); err != nil {
		return false, err
	}
	return true, nil
}

// noteForgottenDoorway records a completion entry this install removed, so
// undo can put that entry back when it restores the file.
func noteForgottenDoorway(env *installEnv, inventoryPath, path string, forgotten *[]string) error {
	done, err := readDoorwayRestoreJournal(env, doorwayRestoreJournalPath(inventoryPath))
	if err != nil {
		return err
	}
	clean := filepath.Clean(path)
	// Record the entry before the journal write. That write can rename the
	// updated journal into place and then fail, and undo still has to put
	// the entry back.
	if done[clean] {
		*forgotten = append(*forgotten, clean)
	}
	_, err = forgetDoorwayRestore(env, inventoryPath, path)
	return err
}

// restoreForgottenDoorway puts back a completion entry that undo's file
// restore would otherwise leave unprotected. A path this install did not
// remove stays out of the journal.
func restoreForgottenDoorway(env *installEnv, inventoryPath, path string, forgotten []string) error {
	clean := filepath.Clean(path)
	for _, item := range forgotten {
		if item != clean {
			continue
		}
		return rememberDoorwayRestore(env, inventoryPath, clean)
	}
	return nil
}

func rememberDoorwayRestore(env *installEnv, inventoryPath, path string) error {
	done, err := readDoorwayRestoreJournal(env, doorwayRestoreJournalPath(inventoryPath))
	if err != nil {
		return err
	}
	clean := filepath.Clean(path)
	if done[clean] {
		return nil
	}
	done[clean] = true
	return writeDoorwayRestoreJournal(env, inventoryPath, done)
}

func writeDoorwayRestoreJournal(env *installEnv, inventoryPath string, done map[string]bool) error {
	if len(done) == 0 {
		return removeDoorwayRestoreJournal(env, inventoryPath)
	}
	paths := make([]string, 0, len(done))
	for restored := range done {
		paths = append(paths, restored)
	}
	sort.Strings(paths)
	journal := doorwayRestoreJournalPath(inventoryPath)
	if err := env.writeFile(journal, []byte(strings.Join(paths, "\n")+"\n"), 0o600); err != nil {
		return fmt.Errorf("write doorway restore journal: %w", err)
	}
	return nil
}

func readDoorwayRestoreJournal(env *installEnv, journal string) (map[string]bool, error) {
	data, err := env.readFile(journal)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return map[string]bool{}, nil
		}
		return nil, fmt.Errorf("read doorway restore journal %s: %w", journal, err)
	}
	done := make(map[string]bool)
	for _, line := range strings.Split(string(data), "\n") {
		if line != "" {
			done[line] = true
		}
	}
	return done, nil
}

// finishDoorwayInventoryRestore restores the inventory after every unit
// restore has been journaled. A file that install created has nothing left
// to protect, so it is not journaled and a missing directory is not an error.
func finishDoorwayInventoryRestore(env *installEnv, inventoryPath string) error {
	done, err := readDoorwayRestoreJournal(env, doorwayRestoreJournalPath(inventoryPath))
	if err != nil {
		return err
	}
	clean := filepath.Clean(inventoryPath)
	if !done[clean] {
		if err := restoreBackup(env, inventoryPath); err != nil {
			return err
		}
		// An install-created inventory is gone. There is no restored file to
		// protect, and its directory may not exist.
		if _, err := env.lstat(inventoryPath); err == nil {
			if err := restoreJournaledBackup(env, inventoryPath, inventoryPath); err != nil {
				return err
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			// The backup is already consumed. Record the completion before
			// returning so a later finish does not delete the restored file.
			// A failed journal write parks those bytes as the next backup.
			statErr := err
			if recordErr := restoreJournaledBackup(env, inventoryPath, inventoryPath); recordErr != nil {
				return errors.Join(statErr, recordErr)
			}
			return statErr
		}
	}
	return removeDoorwayRestoreJournal(env, inventoryPath)
}

func removeDoorwayRestoreJournal(env *installEnv, inventoryPath string) error {
	err := env.removeFile(doorwayRestoreJournalPath(inventoryPath))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove doorway restore journal: %w", err)
	}
	return nil
}

func markBackupRestored(env *installEnv, clean string) {
	if env.restoredBackups == nil {
		env.restoredBackups = make(map[string]bool)
	}
	env.restoredBackups[clean] = true
}

// restoreLatestArchivedBackup moves the newest archived backup recorded for
// bak back to bak. The archive stays recorded until that rename succeeds, so
// a failed attempt can be retried.
func restoreLatestArchivedBackup(env *installEnv, bak string) error {
	clean := filepath.Clean(bak)
	archive := latestArchivedBackup(env, clean)
	if archive == "" {
		return nil
	}
	info, err := env.lstat(archive)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			forgetArchivedBackup(env, clean, archive)
			return nil
		}
		return fmt.Errorf("stat archived backup %s: %w", archive, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("archived backup %s is a symlink; refusing restore", archive)
	}
	if err := env.rename(archive, bak); err != nil {
		return fmt.Errorf("restore archived backup %s -> %s: %w", archive, bak, err)
	}
	forgetArchivedBackup(env, clean, archive)
	return nil
}

func latestArchivedBackup(env *installEnv, bak string) string {
	archives := env.archivedBackups[bak]
	if len(archives) == 0 {
		return ""
	}
	return archives[len(archives)-1]
}

func popArchivedBackup(env *installEnv, bak string) string {
	if len(env.archivedBackups) == 0 {
		return ""
	}
	archives := env.archivedBackups[bak]
	if len(archives) == 0 {
		return ""
	}
	archive := archives[len(archives)-1]
	archives = archives[:len(archives)-1]
	if len(archives) == 0 {
		delete(env.archivedBackups, bak)
	} else {
		env.archivedBackups[bak] = archives
	}
	return archive
}

// resolveUIDs returns the numeric UIDs for the configured proxy and agent
// users. Returns an error wrapping os/user.UnknownUserError when either is
// missing - callers translate that into a clear install error.
func resolveUIDs(env *installEnv) (proxyUID, agentUID int, err error) {
	proxy, err := env.lookupUser(env.proxyUserName)
	if err != nil {
		return 0, 0, fmt.Errorf("lookup %s: %w", env.proxyUserName, err)
	}
	agent, err := env.lookupUser(env.agentUserName)
	if err != nil {
		return 0, 0, fmt.Errorf("lookup %s: %w", env.agentUserName, err)
	}
	pUID, err := strconv.Atoi(proxy.Uid)
	if err != nil {
		return 0, 0, fmt.Errorf("parse proxy uid %q: %w", proxy.Uid, err)
	}
	aUID, err := strconv.Atoi(agent.Uid)
	if err != nil {
		return 0, 0, fmt.Errorf("parse agent uid %q: %w", agent.Uid, err)
	}
	return pUID, aUID, nil
}

// uidGidFor looks up a system user and returns its uid+gid as ints.
func uidGidFor(env *installEnv, name string) (uid, gid int, err error) {
	u, err := env.lookupUser(name)
	if err != nil {
		return 0, 0, fmt.Errorf("lookup %s: %w", name, err)
	}
	uid, err = strconv.Atoi(u.Uid)
	if err != nil {
		return 0, 0, fmt.Errorf("parse uid for %s: %w", name, err)
	}
	gid, err = strconv.Atoi(u.Gid)
	if err != nil {
		return 0, 0, fmt.Errorf("parse gid for %s: %w", name, err)
	}
	return uid, gid, nil
}

// runOrErr is a thin wrapper around env.runCmd that turns a non-zero exit
// into an error. Used by steps that shell out for side effects only and
// don't need to inspect the output.
func runOrErr(ctx context.Context, env *installEnv, name string, args ...string) error {
	out, code, err := env.runCmd(ctx, name, args...)
	if err != nil {
		return fmt.Errorf("exec %s: %w", name, err)
	}
	if code != 0 {
		return fmt.Errorf("%s exited %d: %s", name, code, truncateForErr(out))
	}
	return nil
}

// runSystemctlCleanupUnit runs a unit stop/disable action during rollback or
// uninstall. A unit that was never installed, or was removed before cleanup,
// is already in the desired state. Every other systemctl failure remains an
// error: treating a permissions or manager-communication failure as success
// would leave the cleanup contract unverifiable.
func runSystemctlCleanupUnit(ctx context.Context, env *installEnv, args ...string) error {
	if len(args) == 0 {
		return errors.New("systemctl cleanup requires a unit name")
	}
	out, code, err := env.runCmd(ctx, "systemctl", args...)
	if err != nil {
		return fmt.Errorf("exec systemctl %s: %w", strings.Join(args, " "), err)
	}
	if code == 0 || systemctlReportsUnitAbsent(out, args[len(args)-1]) {
		return nil
	}
	return fmt.Errorf("systemctl %s exited %d: %s", strings.Join(args, " "), code, truncateForErr(out))
}

// systemctlReportsUnitAbsent recognizes only an absence diagnostic tied to
// the requested unit. In particular, a generic "not found" from a failed
// manager connection is not an absent unit and must still abort cleanup.
func systemctlReportsUnitAbsent(out, unit string) bool {
	message := strings.ToLower(out)
	if !strings.Contains(message, strings.ToLower(unit)) {
		return false
	}
	return strings.Contains(message, "not loaded") ||
		strings.Contains(message, "not found") ||
		strings.Contains(message, "absent") ||
		strings.Contains(message, "does not exist")
}

// truncateForErr trims long subprocess output to a single readable line for
// inclusion in an error message. Real diagnostic detail still flows to the
// dry-run / verbose stream; this is just the error message that propagates
// up to the caller.
func truncateForErr(s string) string {
	const maxLen = 200
	s = collapseWS(s)
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "…"
}

// collapseWS turns any run of whitespace into a single space. Keeps error
// messages on one line regardless of how the subprocess formatted output.
// Iterates over bytes (not runes) because the only whitespace we collapse
// is ASCII and we want to preserve multi-byte UTF-8 sequences verbatim.
func collapseWS(s string) string {
	var b []byte
	prevSpace := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == ' ' || c == '\n' || c == '\t' || c == '\r' {
			if !prevSpace {
				b = append(b, ' ')
				prevSpace = true
			}
			continue
		}
		b = append(b, c)
		prevSpace = false
	}
	start, end := 0, len(b)
	for start < end && b[start] == ' ' {
		start++
	}
	for end > start && b[end-1] == ' ' {
		end--
	}
	return string(b[start:end])
}

// pathExists is a small helper used in step idempotency checks. Treats any
// non-NotExist error as existence to avoid silently re-applying a step on a
// permissions error (better to surface the real error in apply()).
func pathExists(env *installEnv, path string) bool {
	_, err := env.stat(path)
	return err == nil || !errors.Is(err, os.ErrNotExist)
}

// expectExec ensures the binary at name is executable. Used by preflight
// checks (nft, systemctl, visudo). Returns a clear error message naming the
// missing binary.
func expectExec(name string) error {
	if _, err := exec.LookPath(name); err != nil {
		return fmt.Errorf("required executable %q not found in PATH: %w", name, err)
	}
	return nil
}

func expectExecutablePath(stat func(string) (os.FileInfo, error), label, path string) error {
	if path == "" {
		return fmt.Errorf("required %s path is empty", label)
	}
	if stat == nil {
		stat = os.Stat
	}
	info, err := stat(filepath.Clean(path))
	if err != nil {
		return fmt.Errorf("required %s executable %q not found: %w", label, path, err)
	}
	if info.IsDir() || info.Mode().Perm()&0o111 == 0 {
		return fmt.Errorf("required %s executable %q is not executable", label, path)
	}
	return nil
}

func expectPrivilegedExecutablePath(stat func(string) (os.FileInfo, error), label, path string) error {
	if !filepath.IsAbs(path) {
		return fmt.Errorf("required %s executable %q must be an absolute path", label, path)
	}
	if stat == nil {
		stat = os.Stat
	}
	info, err := stat(filepath.Clean(path))
	if err != nil {
		return fmt.Errorf("required %s executable %q not found: %w", label, path, err)
	}
	if info.IsDir() || info.Mode().Perm()&0o111 == 0 {
		return fmt.Errorf("required %s executable %q is not executable", label, path)
	}
	if info.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("required %s executable %q must not be group- or world-writable", label, path)
	}
	if uid, ok := fileOwnerUID(info); ok && uid != 0 {
		return fmt.Errorf("required %s executable %q must be root-owned", label, path)
	}
	return nil
}
