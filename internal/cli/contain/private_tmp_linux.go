// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package contain

import (
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

var (
	privateTmpCanaryRoot = isRoot
	privateTmpCreateTemp = os.CreateTemp
	privateTmpVersion    = func(ctx context.Context) (string, error) {
		out, err := exec.CommandContext(ctx, systemdRunPath, "--version").Output()
		return string(out), err
	}
)

// privateTmpSystemdRunArgs returns the transient-service invocation used for
// every contained-agent launch. A systemd service, rather than a scope, is
// required because PrivateTmp creates the service's private mount namespace.
// plk-launch remains the final process so the existing allow-list and
// env-clearing contract still apply inside that namespace.
// display is the resolved DISPLAY value for this launch (operator-supplied or
// the managed Xvfb fallback), never the raw config. A headed browser reaches
// its X server through a Unix socket under /tmp/.X11-unix, which PrivateTmp
// above hides along with the rest of the host /tmp; when display names a
// local socket, that one socket is bound back in read-only so PrivateTmp
// never ships without the one path a contained browser actually needs.
func privateTmpSystemdRunArgs(uid, gid uint32, groups []uint32, homeDir, display string, launchEnv, command []string, interactive, collect bool, unit string) []string {
	args := []string{
		"--wait",
		"--service-type=oneshot",
		"--expand-environment=no",
		"--property=PrivateTmp=true",
		"--property=PrivateNetwork=true",
		"--property=JoinsNamespaceOf=" + containedNetworkNamespaceUnit,
		"--uid=" + strconv.FormatUint(uint64(uid), 10),
		"--gid=" + strconv.FormatUint(uint64(gid), 10),
		"--working-directory=" + homeDir,
	}
	for _, property := range runtimeSocketProperties() {
		args = append(args, "--property="+property)
	}
	if collect {
		args = append(args, "--collect")
	}
	if unit != "" {
		args = append(args, "--unit="+unit)
	}
	if supplementary := supplementaryGroupIDs(groups, gid); len(supplementary) > 0 {
		args = append(args, "--property=SupplementaryGroups="+strings.Join(supplementary, " "))
	}
	if socket, ok := localDisplaySocket(display); ok {
		args = append(args, "--property=BindReadOnlyPaths="+socket)
	}
	for _, entry := range launchEnv {
		args = append(args, "--setenv="+entry)
	}
	if interactive {
		args = append(args, "--pipe", "--pty")
	} else {
		args = append(args, "--pipe")
	}
	args = append(args, "--")
	return append(args, command...)
}

func supplementaryGroupIDs(groups []uint32, primary uint32) []string {
	ids := make([]string, 0, len(groups))
	seen := make(map[uint32]struct{}, len(groups))
	for _, group := range groups {
		if group == primary {
			continue
		}
		if _, ok := seen[group]; ok {
			continue
		}
		seen[group] = struct{}{}
		ids = append(ids, strconv.FormatUint(uint64(group), 10))
	}
	return ids
}

func containedAgentPrivateTmpCommand(opts containedAgentCommandOptions) (*exec.Cmd, string) {
	command := append([]string{defaultLaunchScript}, opts.args...)
	launchEnv := containLaunchEnv(opts.agentUserName, opts.homeDir, opts.proxyPort, opts.postureProofPath, opts.display)
	unit := opts.lifecycleUnit
	if unit == "" {
		// An earlier transient unit can outlive its launcher PID. Give each
		// launch a fresh name before using it for manager-side cleanup.
		unit = "pipelock-contain-" + rand.Text() + ".service"
	}
	cmd := exec.CommandContext(opts.ctx, systemdRunPath)
	display := opts.display
	var filesystemProperties []string
	if opts.filesystem.Mode == config.ContainmentFilesystemModeEnforce {
		filesystemProperties = opts.filesystem.Properties
		display = ""
	}
	args := privateTmpSystemdRunArgs(opts.uid, opts.gid, opts.groups, opts.homeDir, display, launchEnv, command, isTerminalReader(opts.stdin), false, unit)
	args = insertSystemdProperties(args, filesystemProperties)
	args = insertSystemdRuntimeSetting(args, filesystemProperties)
	if opts.lifecycleRunID != "" {
		args = append([]string{
			"--system", "--no-ask-password",
			"--description=" + lifecycleDescriptionPrefix + opts.lifecycleRunID,
			"--property=KillMode=control-group", "--property=SendSIGKILL=yes", "--property=TimeoutStopSec=5s", "--property=Restart=no",
		}, args...)
	}
	cmd.Args = append([]string{systemdRunPath}, args...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = opts.stdin, opts.stdout, opts.stderr
	relayRegularFiles(cmd)
	return cmd, unit
}

// relayRegularFiles hides regular files from exec, which then copies them
// through pipes instead of handing them to systemd-run. systemd-run --pipe
// passes its own descriptors to systemd, and SELinux doesn't let systemd use a
// file labelled as home or temporary data, so `contain run -- tool > ~/log`
// failed to launch on Fedora. Terminals, pipes and devices pass unchanged.
func relayRegularFiles(cmd *exec.Cmd) {
	inFile, outFile, errFile := regularFile(cmd.Stdin), regularFile(cmd.Stdout), regularFile(cmd.Stderr)
	if inFile == nil && outFile == nil && errFile == nil {
		return
	}
	// A descendant can hold a pipe open after the client exits. Give buffered
	// output time to drain without waiting indefinitely for that descendant.
	cmd.WaitDelay = 2 * time.Second
	if inFile != nil {
		cmd.Stdin = struct{ io.Reader }{inFile}
	}
	if outFile != nil {
		cmd.Stdout = struct{ io.Writer }{outFile}
	}
	switch {
	case errFile == nil:
	case outFile != nil && sharedOutputFile(outFile, errFile):
		cmd.Stderr = cmd.Stdout
	default:
		cmd.Stderr = struct{ io.Writer }{errFile}
	}
}

// Share a pipe for dup'd descriptors (`> log 2>&1`). Two independent opens
// can name the same inode and still have different offsets or append flags.
func sharedOutputFile(stdout, stderr *os.File) bool {
	if stdout == stderr {
		return true
	}
	if shared, known := sameDescriptionByFcntl(stdout.Fd(), stderr.Fd()); known {
		return shared
	}
	shared, known := sameDescriptionByKcmp(stdout.Fd(), stderr.Fd())
	return known && shared
}

// sameDescriptionByFcntl needs Linux 6.10, newer than many stable releases ship.
func sameDescriptionByFcntl(a, b uintptr) (shared, known bool) {
	same, err := unix.FcntlInt(a, unix.F_DUPFD_QUERY, int(b))
	return same == 1, err == nil
}

// sameDescriptionByKcmp covers older kernels built with CONFIG_KCMP. KCMP_FILE
// is 0 in linux/kcmp.h; the call returns 0 for the same open file description.
func sameDescriptionByKcmp(a, b uintptr) (shared, known bool) {
	const kcmpFile = 0
	pid := uintptr(os.Getpid())
	order, _, errno := unix.Syscall6(unix.SYS_KCMP, pid, pid, kcmpFile, a, b, 0)
	return order == 0, errno == 0
}

func regularFile(stream any) *os.File {
	file, ok := stream.(*os.File)
	if !ok || file == nil {
		return nil
	}
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil
	}
	return file
}

// systemdMainSignal decodes the trusted ExecMainCode and ExecMainStatus values
// returned by systemctl show for an explicitly named transient unit.
func systemdMainSignal(output string) (syscall.Signal, bool) {
	fields := strings.Fields(output)
	if len(fields) != 2 || (fields[0] != "killed" && fields[0] != "dumped") {
		return 0, false
	}
	value, err := strconv.Atoi(fields[1])
	if err != nil || value <= 0 || value >= 65 {
		return 0, false
	}
	return syscall.Signal(value), true
}

// probePrivateTmp proves that systemd creates a private mount namespace for a
// contained-agent-shaped transient service. The host canaries are deliberately
// in /tmp and /var/tmp, so a pass directly proves both paths are isolated. We
// create and remove the canaries within this probe; verification leaves no
// durable state.
func probePrivateTmp(ctx context.Context, env *probeEnv) (string, string) {
	if env.privateTmpProbe != nil {
		return env.privateTmpProbe(ctx, env)
	}
	if !privateTmpCanaryRoot() {
		return statusSkip, "private temporary-directory canary requires root to start a transient systemd service"
	}
	versionOutput, versionErr := privateTmpVersion(ctx)
	if versionErr != nil {
		return statusFail, fmt.Sprintf("check systemd version for private temporary directories: %v", versionErr)
	}
	fields := strings.Fields(versionOutput)
	if len(fields) < 2 {
		return statusFail, fmt.Sprintf("check systemd version for private temporary directories: unrecognized output %q", oneLine(versionOutput))
	}
	version, err := strconv.Atoi(fields[1])
	if err != nil || version < 254 {
		return statusFail, fmt.Sprintf("private temporary directories require systemd 254 or newer (found %q)", fields[1])
	}
	// Create the canary in /tmp explicitly, never os.CreateTemp's "" default:
	// the default honors $TMPDIR, which sudo can preserve, and would place the
	// canary outside /tmp. PrivateTmp isolates /tmp and /var/tmp specifically,
	// so the canary must live in the directory whose isolation this probe
	// claims to prove, matching the hardcoded /var/tmp sibling below.
	tmpCanary, err := privateTmpCreateTemp("/tmp", "pipelock-contain-private-tmp-")
	if err != nil {
		return statusFail, fmt.Sprintf("create operator /tmp canary: %v", err)
	}
	tmpCanaryPath := tmpCanary.Name()
	defer func() { _ = os.Remove(tmpCanaryPath) }()
	if err := tmpCanary.Close(); err != nil {
		return statusFail, fmt.Sprintf("close operator /tmp canary: %v", err)
	}
	varTmpCanary, err := privateTmpCreateTemp("/var/tmp", "pipelock-contain-private-tmp-")
	if err != nil {
		return statusFail, fmt.Sprintf("create operator /var/tmp canary: %v", err)
	}
	varTmpCanaryPath := varTmpCanary.Name()
	defer func() { _ = os.Remove(varTmpCanaryPath) }()
	if err := varTmpCanary.Close(); err != nil {
		return statusFail, fmt.Sprintf("close operator /var/tmp canary: %v", err)
	}

	args, err := privateTmpSystemdRunArgsForAgent(env, []string{"/usr/bin/test", "!", "-e", tmpCanaryPath, "-a", "!", "-e", varTmpCanaryPath})
	if err != nil {
		return statusFail, fmt.Sprintf("prepare private temporary-directory canary: %v", err)
	}
	out, code, err := env.runCmd(ctx, systemdRunPath, args...)
	if err != nil {
		return statusFail, fmt.Sprintf("private temporary-directory canary could not start: %v", err)
	}
	if code != 0 {
		return statusFail, fmt.Sprintf("agent transient service could see an operator temporary canary (exit=%d): %s", code, oneLine(out))
	}
	return statusPass, "agent transient service cannot see operator /tmp or /var/tmp canaries"
}

func privateTmpSystemdRunArgsForAgent(env *probeEnv, command []string) ([]string, error) {
	u, err := env.lookupUser(env.agentUserName)
	if err != nil {
		return nil, fmt.Errorf("lookup %s: %w", env.agentUserName, err)
	}
	uid, err := strconv.ParseUint(u.Uid, 10, 32)
	if err != nil {
		return nil, fmt.Errorf("parse uid for %s: %w", env.agentUserName, err)
	}
	gid, err := strconv.ParseUint(u.Gid, 10, 32)
	if err != nil {
		return nil, fmt.Errorf("parse gid for %s: %w", env.agentUserName, err)
	}
	groupIDs, err := groupIDsForEnv(env, u)
	if err != nil {
		return nil, fmt.Errorf("resolve groups for %s: %w", env.agentUserName, err)
	}
	groups, err := parseAgentGIDs(groupIDs, uint32(gid))
	if err != nil {
		return nil, fmt.Errorf("group ids for %s: %w", env.agentUserName, err)
	}
	return privateTmpSystemdRunArgs(uint32(uid), uint32(gid), groups, u.HomeDir, "", nil, command, false, true, ""), nil
}

func privateTmpSystemdRunArgsForAgentProperties(env *probeEnv, command, properties []string) ([]string, error) {
	args, err := privateTmpSystemdRunArgsForAgent(env, command)
	if err != nil {
		return nil, err
	}
	return insertSystemdRuntimeSetting(insertSystemdProperties(args, properties), properties), nil
}

func insertSystemdRuntimeSetting(args, properties []string) []string {
	for i, arg := range args {
		if arg == "--" {
			out := append([]string{}, args[:i]...)
			out = append(out, "--setenv="+runtimeProtectHomeSetting(properties))
			return append(out, args[i:]...)
		}
	}
	return append(args, "--setenv="+runtimeProtectHomeSetting(properties))
}

func insertSystemdProperties(args, properties []string) []string {
	if len(properties) == 0 {
		return args
	}
	out := make([]string, 0, len(args)+len(properties))
	inserted := false
	for _, arg := range args {
		if !inserted && arg == "--" {
			for _, prop := range properties {
				out = append(out, "--property="+prop)
			}
			inserted = true
		}
		out = append(out, arg)
	}
	if !inserted {
		for _, prop := range properties {
			out = append(out, "--property="+prop)
		}
	}
	return out
}

func isTerminalReader(reader any) bool {
	file, ok := reader.(*os.File)
	if !ok {
		return false
	}
	_, err := unix.IoctlGetTermios(int(file.Fd()), unix.TCGETS)
	return err == nil
}
