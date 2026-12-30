// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package contain

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/cliutil"
	"github.com/luckyPipewrench/pipelock/internal/config"
)

// systemdRunPath is the systemd-run binary the contained launch path uses.
// It lives in a platform-neutral file because the namespace unit renderers
// that name it compile on every release target.
const systemdRunPath = "/usr/bin/systemd-run"

type loopbackForwarderInventory struct {
	Services   []loopbackForwarderRecord `json:"services"`
	ProxyRelay bool                      `json:"proxy_relay,omitempty"`
}

type loopbackForwarderRecord struct {
	Unit      string `json:"unit"`
	Host      string `json:"host"`
	Port      int    `json:"port"`
	Owner     string `json:"owner"`
	Reason    string `json:"reason"`
	ExpiresAt string `json:"expires_at"`
}

func loopbackForwarderUnitBase(host string, port int) string {
	family := "v4"
	if host == "::1" {
		family = "v6"
	}
	return fmt.Sprintf(loopbackUnitPrefix+"%s-%d", family, port)
}

func systemdListenAddress(host string, port int) string {
	if host == "::1" {
		return fmt.Sprintf("[::1]:%d", port)
	}
	return fmt.Sprintf("127.0.0.1:%d", port)
}

const loopbackHostProbeTimeout = 250 * time.Millisecond

// warnUnavailableHostLoopbackServices catches a declaration that has nothing
// to forward on the host. The declaration is still honored: a host service may
// be intentionally stopped during install and started later. The warning is
// important because honoring it reserves the same address inside the agent's
// namespace; if the contained tool meant to own that port itself, its bind
// fails far away from the configuration mistake that caused the collision.
func warnUnavailableHostLoopbackServices(
	ctx context.Context,
	services []config.ContainmentLoopbackService,
	dial dialFunc,
	warn func(string),
) {
	if dial == nil || warn == nil {
		return
	}
	for _, service := range services {
		address := net.JoinHostPort(service.Host, strconv.Itoa(service.Port))
		conn, err := dial(ctx, "tcp", address, loopbackHostProbeTimeout)
		if err == nil {
			_ = conn.Close()
			continue
		}
		if ctx.Err() != nil {
			return
		}
		warn(fmt.Sprintf(
			"containment.loopback_services entry %s has no reachable host TCP listener (%v); Pipelock will still reserve %s inside the agent namespace. Remove this entry if the contained tool owns that port",
			address, err, address,
		))
	}
}

// declaredLoopbackDoorwayPath is the per-service host doorway. Each declared
// service gets its own directory so a forwarder can observe socket replacement
// without gaining access to another declared service's doorway.
func declaredLoopbackDoorwayPath(host string, port int) string {
	return "/run/" + loopbackForwarderUnitBase(host, port) + "/doorway.sock"
}

// renderDeclaredLoopbackSocketUnit declares one host doorway per declared
// loopback service. Like the proxy doorway it is a PATHNAME unix socket in the
// HOST namespace, because systemd.socket(5) allocates every .socket listener
// there no matter what PrivateNetwork= says. The in-namespace listener that
// the agent actually connects to comes from the forwarder service below.
func renderDeclaredLoopbackSocketUnit(agentUser string, service config.ContainmentLoopbackService) string {
	return fmt.Sprintf(`[Unit]
Description=Pipelock host doorway for one declared contained-agent loopback service

[Socket]
ListenStream=%s
SocketMode=0660
SocketUser=root
SocketGroup=%s
RemoveOnStop=true

[Install]
WantedBy=sockets.target
`, declaredLoopbackDoorwayPath(service.Host, service.Port), agentUser)
}

// renderDeclaredLoopbackNamespaceForwarderUnit creates the in-namespace
// listener for one declared service. Type=notify completes its start job only
// after netns-forward binds (systemd.service(5)). The notification socket is
// bound through the runtime mask; only the main process may notify.
// It is a service because JoinsNamespaceOf=
// places a unit's PROCESSES in the namespace, which is what is needed, and
// which a socket unit's listener never gets.
func renderDeclaredLoopbackNamespaceForwarderUnit(pipelockPath, agentUser string, service config.ContainmentLoopbackService) string {
	base := loopbackForwarderUnitBase(service.Host, service.Port)
	return fmt.Sprintf(`[Unit]
Description=Pipelock declared loopback listener inside the contained-agent network namespace
Requires=%s
After=%s
Requires=%s.socket
After=%s.socket
JoinsNamespaceOf=%s

[Service]
Type=notify
NotifyAccess=main
TimeoutStartSec=%d
User=%s
Group=%s
ExecStart=%s contain netns-forward --listen %s --target %s
%s
BindReadOnlyPaths=%s
BindReadOnlyPaths=%s
PrivateNetwork=true
NoNewPrivileges=true
PrivateTmp=true
ProtectHome=true
ProtectSystem=strict
Restart=on-failure

[Install]
WantedBy=multi-user.target
`, containedNetworkNamespaceUnit, containedNetworkNamespaceUnit,
		base, base, containedNetworkNamespaceUnit,
		int64(cliutil.ServiceStartTimeout/time.Second),
		agentUser, agentUser, pipelockPath,
		systemdListenAddress(service.Host, service.Port),
		declaredLoopbackDoorwayPath(service.Host, service.Port),
		strings.Join(runtimeSocketMountProperties(), "\n"),
		filepath.Dir(declaredLoopbackDoorwayPath(service.Host, service.Port)),
		systemdNotifySocketPath)
}

// renderDeclaredLoopbackForwarderUnit relays one declared service's host
// doorway to its real loopback address. It runs the Pipelock binary rather
// than systemd-socket-proxyd: on an SELinux system the proxyd binary
// transitions into systemd_socket_proxyd_t, and any mount-namespace sandbox
// directive here (PrivateTmp=, ProtectHome=, ProtectSystem=) makes the kernel
// refuse that transition as unbounded. The unit then starts cleanly and every
// connect returns EACCES, visible only as one "Failed to connect to remote
// host: Permission denied" line in its own journal. Our own binary takes no
// domain transition, so it keeps the full sandbox.
func renderDeclaredLoopbackForwarderUnit(pipelockPath, proxyUser string, service config.ContainmentLoopbackService) string {
	return fmt.Sprintf(`[Unit]
Description=Forward one declared contained-agent loopback service to the host

[Service]
Type=exec
User=%s
Group=%s
ExecStart=%s contain netns-forward --systemd-listener --target-tcp %s
NoNewPrivileges=true
PrivateTmp=true
ProtectHome=true
ProtectSystem=strict
`, proxyUser, proxyUser, pipelockPath, systemdListenAddress(service.Host, service.Port))
}

func desiredLoopbackForwarders(services []config.ContainmentLoopbackService) loopbackForwarderInventory {
	inv := loopbackForwarderInventory{Services: make([]loopbackForwarderRecord, 0, len(services)), ProxyRelay: true}
	for _, service := range services {
		inv.Services = append(inv.Services, loopbackForwarderRecord{
			Unit:      loopbackForwarderUnitBase(service.Host, service.Port),
			Host:      service.Host,
			Port:      service.Port,
			Owner:     service.Owner,
			Reason:    service.Reason,
			ExpiresAt: service.ExpiresAt,
		})
	}
	return inv
}

func readLoopbackForwarderInventory(env *installEnv) (loopbackForwarderInventory, error) {
	data, err := env.readFile(env.loopbackForwarderInvPath)
	if errors.Is(err, os.ErrNotExist) {
		return loopbackForwarderInventory{}, nil
	}
	if err != nil {
		return loopbackForwarderInventory{}, fmt.Errorf("read loopback forwarder inventory: %w", err)
	}
	return decodeLoopbackForwarderInventory(data)
}

func decodeLoopbackForwarderInventory(data []byte) (loopbackForwarderInventory, error) {
	var inv loopbackForwarderInventory
	if err := json.Unmarshal(data, &inv); err != nil {
		return loopbackForwarderInventory{}, fmt.Errorf("parse loopback forwarder inventory: %w", err)
	}
	for _, record := range inv.Services {
		if record.Unit != loopbackForwarderUnitBase(record.Host, record.Port) {
			return loopbackForwarderInventory{}, fmt.Errorf("loopback forwarder inventory contains non-canonical unit %q", record.Unit)
		}
	}
	return inv, nil
}

const (
	containedNetworkNamespaceUnit   = "pipelock-agent-netns.service"
	containedProxyForwarderUnit     = "pipelock-agent-proxy"
	containedNamespaceForwarderUnit = "pipelock-agent-netns-forward.service"
	containedNamespaceIdentityPath  = "/run/pipelock-contain/agent-netns.id"
	// systemd creates the doorway's dedicated parent directory. Binding that
	// directory preserves replacement visibility while RemoveOnStop clears
	// the socket itself. The agent unit does not receive this directory.
	containedDoorwaySocketPath = "/run/pipelock-agent-proxy/doorway.sock"
	// The system manager's NOTIFY_SOCKET. Namespace forwarders bind it
	// read-only through their /run mask so Type=notify readiness can reach
	// systemd; NotifyAccess=main limits who systemd accepts it from.
	systemdNotifySocketPath       = "/run/systemd/notify"
	legacyOwnedLoopbackInputChain = "pipelock_owned_loopback_input"
	legacyOwnedLoopbackMark       = "0x504c4b01"
	legacyOwnedLoopbackSlice      = "pipelock_contained.slice"
)

// The contained agent keeps the long-standing 127.0.0.1 proxy contract. That
// listener lives INSIDE this unit's private network namespace and is created
// by pipelock contain netns-forward, which joins the namespace and forwards to
// a pathname unix socket on the host. See netns_forward.go for why a systemd
// socket unit cannot supply it: systemd.socket(5) allocates every .socket
// listener in the HOST network namespace, whatever PrivateNetwork= says.
//
// We deliberately rejected a veth because it would add a routed interface plus
// packet-filter state solely to reach one socket, and rejected moving an
// additional Pipelock listener into this namespace because the proxy itself
// needs host-network egress. The unix doorway crosses only one explicitly
// declared filesystem object and creates no route at all.
// renderContainedNetworkNamespaceUnit renders the namespace holder. Contained
// launches join it with JoinsNamespaceOf=, and systemd shares a /tmp namespace
// between joined units only when BOTH enable PrivateTmp= (systemd.unit(5),
// JoinsNamespaceOf=). Without PrivateTmp here a launch that requests a private
// /tmp still sees the host /tmp.
func renderContainedNetworkNamespaceUnit() string {
	return `[Unit]
Description=Pipelock contained-agent network namespace
Before=pipelock-agent-netns-forward.service

[Service]
Type=simple
ExecStart=/usr/bin/sleep infinity
ExecStartPost=/bin/sh -c '/usr/bin/readlink /proc/self/ns/net > /run/pipelock-contain/agent-netns.id'
PrivateNetwork=true
PrivateTmp=true
NoNewPrivileges=true
RuntimeDirectory=pipelock-contain
RuntimeDirectoryMode=0755
UMask=0022
`
}

func probeAgentNetworkNamespace(ctx context.Context, env *probeEnv) (string, string) {
	decl := readVerifyLoopbackDeclaration(env, env.port)
	status, detail := probeAgentNetworkNamespaceForServices(ctx, env, decl)
	if !decl.lapsedOnly {
		return status, detail
	}
	// An expired declaration is a lapsed grant: the unexpired entries were
	// still checked above, but the probe cannot pass while the managed config
	// carries an entry Pipelock had to drop.
	lapsed := "containment.loopback_services cannot be honored: " + decl.problem
	if status != statusPass {
		return statusFail, detail + "; also " + lapsed
	}
	return statusFail, lapsed
}

func probeAgentNetworkNamespaceForServices(ctx context.Context, env *probeEnv, decl verifyLoopbackDeclaration) (string, string) {
	units := []struct {
		path string
		want string
	}{
		{env.networkNamespaceUnitPath, renderContainedNetworkNamespaceUnit()},
	}
	for _, unit := range units {
		if strings.TrimSpace(unit.path) == "" {
			return statusFail, "contained network namespace unit paths are not configured"
		}
		body, err := env.readFile(filepath.Clean(unit.path))
		if err != nil {
			return statusFail, fmt.Sprintf("read contained network namespace unit %s: %v", unit.path, err)
		}
		if string(body) != unit.want {
			return statusFail, fmt.Sprintf("contained network namespace unit %s does not match the managed definition; %s", unit.path, installRemedyForPort(env.port))
		}
	}
	services := decl.services
	if decl.unusable && !decl.lapsedOnly {
		return statusFail, "containment.loopback_services cannot be forwarded into the private namespace: " + decl.problem
	}
	wantInventory, err := json.MarshalIndent(desiredLoopbackForwarders(services), "", "  ")
	if err != nil {
		return statusFail, fmt.Sprintf("encode expected loopback forwarder inventory: %v", err)
	}
	wantInventory = append(wantInventory, '\n')
	gotInventory, err := env.readFile(env.loopbackForwarderInvPath)
	if err != nil {
		return statusFail, fmt.Sprintf("read loopback forwarder inventory %s: %v", env.loopbackForwarderInvPath, err)
	}
	// Without the managed config, desiredLoopbackForwarders(nil) cannot prove
	// inventory drift; keep checking structural doorway/namespace health and
	// report the missing config before probing the proxy socket.
	if !decl.configMissing && string(gotInventory) != string(wantInventory) {
		return statusFail, "loopback forwarder inventory does not match containment.loopback_services; run `pipelock contain reload-nft-rules`"
	}

	socketStatus, socketDetail := probeManagedDoorwaySockets(ctx, env, services)
	if socketStatus != statusPass {
		return socketStatus, socketDetail
	}
	namespaceUnit := filepath.Base(env.networkNamespaceUnitPath)
	if out, code, err := env.runCmd(ctx, "systemctl", "is-active", namespaceUnit); err != nil || code != 0 || strings.TrimSpace(out) != systemctlActive {
		return statusFail, fmt.Sprintf("contained network namespace %s is not active (%s)", namespaceUnit, oneLine(out))
	}

	pidOut, code, err := env.runCmd(ctx, "systemctl", "show", namespaceUnit, "--property=MainPID", "--value")
	if err != nil || code != 0 {
		return statusFail, fmt.Sprintf("read contained network namespace pid for %s: %v", namespaceUnit, err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(pidOut))
	if err != nil || pid <= 1 {
		return statusFail, fmt.Sprintf("contained network namespace %s has invalid MainPID %q", namespaceUnit, oneLine(pidOut))
	}
	agentNamespace, err := env.readLink(fmt.Sprintf("/proc/%d/ns/net", pid))
	if err != nil {
		return statusFail, fmt.Sprintf("read contained network namespace identity: %v", err)
	}
	hostNamespace, err := env.readLink("/proc/1/ns/net")
	if err != nil {
		return statusFail, fmt.Sprintf("read host network namespace identity: %v", err)
	}
	if agentNamespace == hostNamespace {
		return statusFail, fmt.Sprintf("contained network namespace %s resolves to the host network namespace", namespaceUnit)
	}

	// Connecting to the proxy socket can start the service. Without its
	// config those attempts can leave the socket failed during repair.
	if decl.configMissing {
		return statusFail, missingManagedConfigError(env.configPath, env.port).Error()
	}
	var boundaryStatus, boundaryDetail string
	if env.networkNamespaceProbe != nil {
		boundaryStatus, boundaryDetail = env.networkNamespaceProbe(ctx, env)
	} else {
		boundaryStatus, boundaryDetail = probeNetworkNamespaceBoundary(ctx, env)
	}
	// Only the reachability check needs the proxy. A standalone diagnostic
	// can still inspect live processes and published services during a stop.
	unmeasured := env.standaloneDiagnostic && boundaryStatus == statusUnknown
	if boundaryStatus != statusPass && !unmeasured {
		return boundaryStatus, boundaryDetail
	}
	var processStatus, processDetail string
	if env.agentProcessNetnsProbe != nil {
		processStatus, processDetail = env.agentProcessNetnsProbe(ctx, env, agentNamespace)
	} else {
		processStatus, processDetail = probeAgentProcessNamespaces(ctx, env, agentNamespace)
	}
	if processStatus != statusPass && !unmeasured {
		return processStatus, processDetail
	}
	publishedStatus, publishedDetail := probePublishedServices(ctx, env, pid, agentNamespace)
	if publishedStatus != statusPass && !unmeasured {
		return publishedStatus, publishedDetail
	}
	detail := boundaryDetail + "; " + processDetail + "; " + publishedDetail
	// A passing doorway result only adds detail for a legacy listener.
	if socketDetail != doorwaysHealthyDetail {
		detail += "; " + socketDetail
	}
	if processStatus == statusFail || publishedStatus == statusFail {
		return statusFail, detail
	}
	return boundaryStatus, detail
}

func managedDoorwaySocketNames(proxySocketPath string, services []config.ContainmentLoopbackService) []string {
	units := []string{filepath.Base(proxySocketPath)}
	for _, service := range services {
		units = append(units, loopbackForwarderUnitBase(service.Host, service.Port)+".socket")
	}
	sort.Strings(units)
	return units
}

// probeManagedDoorwaySockets makes a failed or inactive socket an explicit
// containment failure. Socket-activated forwarder services can be inactive
// between connections; the socket is the continuously active doorway.
// An inconclusive doctor observation also fails verification: without a
// confirmed doorway, the namespace boundary cannot pass this prerequisite.
func probeManagedDoorwaySockets(ctx context.Context, env *probeEnv, services []config.ContainmentLoopbackService) (string, string) {
	result := doctorDoorwayState(ctx, env, services)
	if result.status == statusPass {
		return statusPass, result.detail
	}
	detail := result.detail
	if result.remediation != "" {
		if strings.HasPrefix(result.remediation, "systemctl ") {
			detail += "; run `" + result.remediation + "`"
		} else {
			detail += "; " + result.remediation
		}
	}
	return statusFail, detail
}

// processGone reports that a process exited while /proc was being read. Opening
// its files then fails with ENOENT; reading one already open fails with ESRCH.
func processGone(err error) bool {
	return errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ESRCH)
}

// probeAgentProcessNamespaces catches services installed before the namespace
// feature, or custom services whose User= is correct but whose network
// namespace properties were never updated. Every live process under the
// managed agent UID must occupy the anchor namespace; merely finding the unit
// files healthy does not establish that runtime fact.
func probeAgentProcessNamespaces(_ context.Context, env *probeEnv, agentNamespace string) (string, string) {
	agent, err := env.lookupUser(env.agentUserName)
	if err != nil {
		return statusFail, fmt.Sprintf("lookup %s for live namespace audit: %v", env.agentUserName, err)
	}
	agentUID, err := strconv.Atoi(agent.Uid)
	if err != nil || agentUID <= 0 {
		return statusFail, fmt.Sprintf("%s has invalid uid %q for live namespace audit", env.agentUserName, agent.Uid)
	}
	procRoot := env.procRoot
	if procRoot == "" {
		procRoot = "/proc"
	}
	if env.readDir == nil {
		return statusFail, "live agent process namespace audit is unavailable"
	}
	entries, err := env.readDir(procRoot)
	if err != nil {
		return statusFail, fmt.Sprintf("list live processes for namespace audit: %v", err)
	}
	checked := 0
	var outside []string
	// The initial user namespace, read from PID 1. Unreadable means no
	// nested-sandbox exemption is granted.
	initUserNS, _ := env.readLink(filepath.Join(procRoot, "1", "ns", "user"))
	initNetNS, _ := env.readLink(filepath.Join(procRoot, "1", "ns", "net"))
	for _, entry := range entries {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil || pid <= 1 || !entry.IsDir() {
			continue
		}
		statusPath := filepath.Join(procRoot, entry.Name(), "status")
		status, err := env.readFile(statusPath)
		if processGone(err) {
			continue
		}
		if err != nil {
			return statusFail, fmt.Sprintf("read process %d identity for namespace audit: %v", pid, err)
		}
		effectiveUID, err := effectiveUIDFromProcStatus(status)
		if err != nil {
			return statusFail, fmt.Sprintf("read process %d identity for namespace audit: %v", pid, err)
		}
		if effectiveUID != agentUID {
			continue
		}
		statPath := filepath.Join(procRoot, entry.Name(), "stat")
		stat, err := env.readFile(statPath)
		if processGone(err) {
			continue
		}
		if err != nil {
			return statusFail, fmt.Sprintf("read process %d start time for namespace audit: %v", pid, err)
		}
		startTime, err := processStartTimeFromProcStat(stat)
		if err != nil {
			return statusFail, fmt.Sprintf("read process %d start time for namespace audit: %v", pid, err)
		}
		namespace, err := env.readLink(filepath.Join(procRoot, entry.Name(), "ns", "net"))
		if processGone(err) {
			continue
		}
		if err != nil {
			return statusFail, fmt.Sprintf("read process %d network namespace: %v", pid, err)
		}
		// Re-read identity and start time after the namespace. The effective
		// UID alone is insufficient because Linux may recycle a PID for a new
		// process under the same account.
		status, err = env.readFile(statusPath)
		if processGone(err) {
			continue
		}
		if err != nil {
			return statusFail, fmt.Sprintf("re-read process %d identity for namespace audit: %v", pid, err)
		}
		effectiveUID, err = effectiveUIDFromProcStatus(status)
		if err != nil {
			return statusFail, fmt.Sprintf("re-read process %d identity for namespace audit: %v", pid, err)
		}
		if effectiveUID != agentUID {
			continue
		}
		stat, err = env.readFile(statPath)
		if processGone(err) {
			continue
		}
		if err != nil {
			return statusFail, fmt.Sprintf("re-read process %d start time for namespace audit: %v", pid, err)
		}
		currentStartTime, err := processStartTimeFromProcStat(stat)
		if err != nil {
			return statusFail, fmt.Sprintf("re-read process %d start time for namespace audit: %v", pid, err)
		}
		if currentStartTime != startTime {
			continue
		}
		checked++
		if namespace == agentNamespace {
			continue
		}
		// A browser's own sandbox (Chromium's namespace sandbox, for one) moves
		// its helpers into a fresh network namespace created inside a fresh,
		// unprivileged user namespace. That namespace starts with only a
		// loopback device, and without privilege in the initial user namespace
		// it cannot be given a route: its only way out is through its parent,
		// which is inside the managed namespace. Only that shape is accepted;
		// a process outside the managed namespace that still shares the
		// initial user namespace, or whose user namespace cannot be read,
		// remains a failure.
		if initUserNS != "" && initNetNS != "" && namespace != "" && namespace != initNetNS {
			if userNS, err := env.readLink(filepath.Join(procRoot, entry.Name(), "ns", "user")); err == nil && userNS != "" && userNS != initUserNS {
				continue
			}
		}
		unit := processSystemdUnit(env.readFile, filepath.Join(procRoot, entry.Name(), "cgroup"))
		// The managed display runs in the host namespace by design: Xvfb there
		// listens only on a Unix socket (TCP and abstract transports are off),
		// so it has no network exposure to account for. It is recognized by
		// its systemd unit, which only root can place a process into, and by
		// the managed unit file, never by process name.
		if unit != "" && env.displayUnitPath != "" && unit == filepath.Base(env.displayUnitPath) &&
			isManagedDisplayUnitFile(env.readFile, env.displayUnitPath, env.agentUserName) {
			continue
		}
		outside = append(outside, describeOutsideAgentProcess(pid, unit))
	}
	if len(outside) > 0 {
		return statusFail, fmt.Sprintf("%s has live process(es) outside the managed network namespace: %s; join each service to the managed namespace or stop it (a user@ session is a lingering login session for the agent user: run `loginctl disable-linger %s` and stop it)", env.agentUserName, strings.Join(outside, ", "), env.agentUserName)
	}
	return statusPass, fmt.Sprintf("%d live %s process(es) use the managed network namespace", checked, env.agentUserName)
}

// processSystemdUnit returns the last component of a process's unified
// cgroup path after systemd cgroup-name unescaping, e.g.
// "pipelock-agent-display.service" or "session-3.scope", or "" when unreadable.
func processSystemdUnit(readFile func(string) ([]byte, error), cgroupPath string) string {
	data, err := readFile(cgroupPath)
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(data), "\n") {
		if path, ok := strings.CutPrefix(strings.TrimSpace(line), "0::"); ok {
			// systemd v257 src/basic/cgroup-util.c:1555-1592 prefixes
			// reserved cgroup names with one underscore (cg_escape), and
			// cg_unescape removes exactly that prefix. Unit-name \xNN
			// escapes remain literal; they are part of the unit identity.
			return strings.TrimPrefix(filepath.Base(path), "_")
		}
	}
	return ""
}

func describeOutsideAgentProcess(pid int, unit string) string {
	if unit == "" {
		return "pid " + strconv.Itoa(pid)
	}
	return fmt.Sprintf("pid %d (%s)", pid, unit)
}

func processStartTimeFromProcStat(stat []byte) (string, error) {
	// Field 2 (comm) is parenthesized and may contain spaces or parentheses.
	// Splitting after its final ')' leaves fields 3 onward, with starttime
	// (field 22) at zero-based index 19.
	closeParen := bytes.LastIndexByte(stat, ')')
	if closeParen < 0 {
		return "", errors.New("malformed stat: missing command terminator")
	}
	fields := strings.Fields(string(stat[closeParen+1:]))
	if len(fields) <= 19 {
		return "", errors.New("malformed stat: missing start time")
	}
	if _, err := strconv.ParseUint(fields[19], 10, 64); err != nil {
		return "", fmt.Errorf("malformed stat start time %q", fields[19])
	}
	return fields[19], nil
}

func effectiveUIDFromProcStatus(status []byte) (int, error) {
	for _, line := range strings.Split(string(status), "\n") {
		if !strings.HasPrefix(line, "Uid:") {
			continue
		}
		fields := strings.Fields(strings.TrimPrefix(line, "Uid:"))
		if len(fields) != 4 {
			return 0, fmt.Errorf("malformed Uid field %q", line)
		}
		uid, err := strconv.Atoi(fields[1])
		if err != nil || uid < 0 {
			return 0, fmt.Errorf("malformed effective uid in %q", line)
		}
		return uid, nil
	}
	return 0, errors.New("missing Uid field")
}

func probeNetworkNamespaceBoundary(ctx context.Context, env *probeEnv) (string, string) {
	listener, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		return statusFail, fmt.Sprintf("start host-loopback namespace canary: %v", err)
	}
	defer func() { _ = listener.Close() }()

	canaryArgs := namespaceProbeSystemdRunArgs(env, []string{
		env.curlPath,
		"--noproxy", "*",
		"--connect-timeout", "1",
		"--max-time", "2",
		"--silent", "--show-error", "--fail",
		"http://" + listener.Addr().String() + "/",
	})
	_, canaryCode, canaryErr := env.runCmd(ctx, systemdRunPath, canaryArgs...)
	if canaryErr != nil {
		return statusFail, fmt.Sprintf("run host-loopback namespace canary: %v", canaryErr)
	}
	if canaryCode == 0 {
		return statusFail, fmt.Sprintf("contained agent reached host loopback canary %s", listener.Addr())
	}
	status, detail := probeContainedProxyReachability(ctx, env)
	if status != statusPass {
		return status, detail
	}
	return statusPass, fmt.Sprintf("private namespace %s cannot reach host loopback and can reach its socket-activated proxy", containedNetworkNamespaceUnit)
}

// probeContainedProxyReachability checks the whole proxy doorway from the
// agent namespace, including the host relay and the proxy HTTP handler.
func probeContainedProxyReachability(ctx context.Context, env *probeEnv) (string, string) {
	if reason := env.diagnosticProxyUnavailable(ctx, "contained proxy reachability"); reason != "" {
		return statusUnknown, reason
	}
	proxyArgs := namespaceProbeSystemdRunArgs(env, []string{
		env.curlPath,
		"--noproxy", "*",
		"--connect-timeout", "2",
		"--max-time", "5",
		"--silent", "--show-error", "--fail",
		"http://127.0.0.1:" + strconv.Itoa(env.port) + "/health",
	})
	proxyOut, proxyCode, proxyErr := env.runCmd(ctx, systemdRunPath, proxyArgs...)
	if proxyErr != nil {
		return statusFail, fmt.Sprintf("run contained proxy reachability probe: %v", proxyErr)
	}
	if proxyCode != 0 {
		return statusFail, fmt.Sprintf("contained namespace cannot reach the proxy socket (exit=%d): %s", proxyCode, oneLine(proxyOut))
	}
	return statusPass, "contained namespace can reach its socket-activated proxy"
}

func namespaceProbeSystemdRunArgs(env *probeEnv, command []string) []string {
	args := []string{
		"--wait",
		"--collect",
		"--service-type=oneshot",
		"--property=PrivateNetwork=true",
		"--property=JoinsNamespaceOf=" + containedNetworkNamespaceUnit,
		"--uid=" + env.agentUserName,
		"--pipe",
		"--",
	}
	return append(args, command...)
}

// renderContainedProxySocketUnit declares the host-side doorway. It is a
// PATHNAME unix socket on purpose: network_namespaces(7) isolates only the
// abstract unix namespace, so a path-addressed socket is reachable from inside
// the agent's namespace while carrying no route and no interface. The socket
// lives in the host namespace because that is the only place systemd will put
// a .socket listener; SocketMode/SocketGroup are what actually restrict who
// may cross it.
func renderContainedProxySocketUnit(agentUser string) string {
	return fmt.Sprintf(`[Unit]
Description=Pipelock host doorway socket for the contained-agent namespace

[Socket]
ListenStream=%s
SocketMode=0660
SocketUser=root
SocketGroup=%s
RemoveOnStop=true

[Install]
WantedBy=sockets.target
`, containedDoorwaySocketPath, agentUser)
}

// renderContainedNamespaceForwarderUnit creates the in-namespace listener. It
// is a service rather than a socket because JoinsNamespaceOf= places a unit's
// PROCESSES in the namespace, which is exactly what is needed here and exactly
// what a socket unit's listener does not get.
func renderContainedNamespaceForwarderUnit(pipelockPath, agentUser string, port int) string {
	return fmt.Sprintf(`[Unit]
Description=Pipelock proxy listener inside the contained-agent network namespace
Requires=%s
After=%s
Requires=%s.socket
After=%s.socket
JoinsNamespaceOf=%s

[Service]
Type=notify
NotifyAccess=main
TimeoutStartSec=%d
User=%s
Group=%s
ExecStart=%s contain netns-forward --listen 127.0.0.1:%d --target %s
%s
BindReadOnlyPaths=%s
BindReadOnlyPaths=%s
PrivateNetwork=true
NoNewPrivileges=true
PrivateTmp=true
ProtectHome=true
ProtectSystem=strict
Restart=on-failure

[Install]
WantedBy=multi-user.target
`, containedNetworkNamespaceUnit, containedNetworkNamespaceUnit,
		containedProxyForwarderUnit, containedProxyForwarderUnit,
		containedNetworkNamespaceUnit,
		int64(cliutil.ServiceStartTimeout/time.Second),
		agentUser, agentUser, pipelockPath, port, containedDoorwaySocketPath, strings.Join(runtimeSocketMountProperties(), "\n"), filepath.Dir(containedDoorwaySocketPath), systemdNotifySocketPath)
}

// renderContainedProxyForwarderUnit relays the host doorway to Pipelock's own
// loopback listener. See the declared-loopback forwarder above for why this
// runs the Pipelock binary instead of systemd-socket-proxyd.
func renderContainedProxyForwarderUnit(pipelockPath, proxyUser string, port int) string {
	return renderContainedProxyForwarderUnitTo(pipelockPath, proxyUser, net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
}

// renderContainedProxyForwarderUnitTo renders the host-side doorway relay that
// delivers contained-agent traffic to target, the shared proxy listener or the
// agent's own containment.agent_listener.
func renderContainedProxyForwarderUnitTo(pipelockPath, proxyUser, target string) string {
	return fmt.Sprintf(`[Unit]
Description=Forward contained-agent proxy connections to the host Pipelock listener
Requires=pipelock.service
After=pipelock.service

[Service]
Type=exec
User=%s
Group=%s
ExecStart=%s contain netns-forward --systemd-listener --target-tcp %s
NoNewPrivileges=true
PrivateTmp=true
ProtectHome=true
ProtectSystem=strict
`, proxyUser, proxyUser, pipelockPath, target)
}

// isLegacyManagedProxyRelay migrates installations predating the proxy inventory
// record. v3.6.0 and v3.7.0 emitted this exact renderer with a loopback TCP target.
// Match the complete body; a name, description or command substring is not proof.
func isLegacyManagedProxyRelay(env *installEnv) bool {
	body, err := env.readFile(env.proxyForwarderServicePath)
	if err != nil {
		return false
	}
	prefix := "ExecStart=" + env.pipelockTarget + " contain netns-forward --systemd-listener --target-tcp "
	for _, line := range strings.Split(string(body), "\n") {
		target, ok := strings.CutPrefix(line, prefix)
		if !ok {
			continue
		}
		host, portText, splitErr := net.SplitHostPort(target)
		port, portErr := strconv.Atoi(portText)
		ip := net.ParseIP(host)
		if splitErr != nil || portErr != nil || port < 1 || port > 65535 || ip == nil || !ip.IsLoopback() {
			return false
		}
		return string(body) == renderContainedProxyForwarderUnitTo(env.pipelockTarget, env.proxyUserName, target)
	}
	return false
}

type unitRuntimeState struct {
	enabled bool
	active  bool
}

// singleListenStream returns the one pathname ListenStream in a rendered
// socket unit. systemd.socket(5) permits repeating the key; these units do not.
func singleListenStream(body string) (string, error) {
	var path string
	found := false
	for _, line := range strings.Split(body, "\n") {
		value, ok := strings.CutPrefix(strings.TrimSpace(line), "ListenStream=")
		if !ok {
			continue
		}
		if found {
			return "", fmt.Errorf("socket unit has more than one ListenStream")
		}
		path = strings.TrimSpace(value)
		if path == "" {
			return "", fmt.Errorf("socket unit has an empty ListenStream")
		}
		found = true
	}
	if !found {
		return "", fmt.Errorf("socket unit has no ListenStream")
	}
	return path, nil
}

// managedNamespaceRuntimeUnit describes every unit that can execute the
// installed binary while it is being replaced. Socket-activated services are
// intentionally restored by starting their socket, never directly: they need
// systemd's listener file descriptor and are normally inactive between calls.
type managedNamespaceRuntimeUnit struct {
	name            string
	socket          bool
	socketActivated bool
}

func managedNamespaceRuntimeUnits(env *installEnv) ([]managedNamespaceRuntimeUnit, error) {
	inv, err := readLoopbackForwarderInventory(env)
	if err != nil {
		return nil, err
	}
	units := []managedNamespaceRuntimeUnit{
		{name: filepath.Base(env.proxyForwarderSocketPath), socket: true},
		{name: filepath.Base(env.proxyForwarderServicePath), socketActivated: true},
		{name: filepath.Base(env.namespaceForwarderServicePath)},
	}
	for _, record := range inv.Services {
		units = append(units,
			managedNamespaceRuntimeUnit{name: record.Unit + ".socket", socket: true},
			managedNamespaceRuntimeUnit{name: record.Unit + ".service", socketActivated: true},
			managedNamespaceRuntimeUnit{name: record.Unit + "-netns.service"},
		)
	}
	sort.Slice(units, func(i, j int) bool { return units[i].name < units[j].name })
	return units, nil
}

func captureManagedNamespaceRuntimeState(ctx context.Context, env *installEnv, units []managedNamespaceRuntimeUnit) map[string]unitRuntimeState {
	states := make(map[string]unitRuntimeState, len(units))
	for _, unit := range units {
		states[unit.name] = systemdUnitRuntimeState(ctx, env, unit.name)
	}
	return states
}

// quiesceManagedNamespaceRuntimeUnits closes doorway sockets before stopping
// their services and replacing the binary. Closing listeners first prevents
// traffic from reactivating a relay after it has been stopped.
func quiesceManagedNamespaceRuntimeUnits(ctx context.Context, env *installEnv, units []managedNamespaceRuntimeUnit, states map[string]unitRuntimeState) error {
	for _, unit := range units {
		if unit.socket && states[unit.name].active {
			if err := runSystemctlCleanupUnit(ctx, env, "stop", unit.name); err != nil {
				return fmt.Errorf("stop managed doorway socket %s before binary replacement: %w", unit.name, err)
			}
		}
	}
	for _, unit := range units {
		// An idle relay can be activated after state capture and before its
		// socket closes. Stop it whenever its listener was active, too.
		socketWasActive := unit.socketActivated && states[strings.TrimSuffix(unit.name, ".service")+".socket"].active
		if !unit.socket && (states[unit.name].active || socketWasActive) {
			if err := runSystemctlCleanupUnit(ctx, env, "stop", unit.name); err != nil {
				return fmt.Errorf("stop managed forwarder %s before binary replacement: %w", unit.name, err)
			}
		}
	}
	return nil
}

// restoreManagedNamespaceRuntimeUnits clears systemd start limits before
// restoring active doorway sockets and ordinary forwarders. A failed restore is
// returned to the installer so rollback cannot claim containment recovered.
func restoreManagedNamespaceRuntimeUnits(ctx context.Context, env *installEnv, units []managedNamespaceRuntimeUnit, states map[string]unitRuntimeState) error {
	var errs []error
	for _, unit := range units {
		if err := runSystemctlCleanupUnit(ctx, env, "reset-failed", unit.name); err != nil {
			errs = append(errs, fmt.Errorf("reset failed managed unit %s: %w", unit.name, err))
		}
	}
	for _, unit := range units {
		if states[unit.name].enabled {
			if err := runOrErr(ctx, env, "systemctl", "enable", unit.name); err != nil {
				errs = append(errs, fmt.Errorf("enable managed unit %s: %w", unit.name, err))
			}
		}
		if states[unit.name].active && !unit.socketActivated {
			if err := runOrErr(ctx, env, "systemctl", "start", unit.name); err != nil {
				errs = append(errs, fmt.Errorf("start managed unit %s: %w", unit.name, err))
			}
		}
	}
	return errors.Join(errs...)
}

func systemdUnitRuntimeState(ctx context.Context, env *installEnv, unit string) unitRuntimeState {
	var state unitRuntimeState
	if out, _, err := env.runCmd(ctx, "systemctl", "is-enabled", unit); err == nil {
		state.enabled = strings.TrimSpace(out) == systemctlEnabled
	}
	if out, _, err := env.runCmd(ctx, "systemctl", "is-active", unit); err == nil {
		state.active = strings.TrimSpace(out) == systemctlActive
	}
	return state
}

// stepInstallNetworkNamespace installs the namespace anchor and the
// namespace-bound proxy socket as one transactional unit. Runtime state is
// captured before any write so a later failed install restores both files and
// enabled/active state instead of leaving a half-installed boundary behind.
func stepInstallNetworkNamespace() step {
	return stepInstallNetworkNamespaceWithServices(nil)
}

func stepInstallNetworkNamespaceWithServices(serviceOverride *[]config.ContainmentLoopbackService) step {
	return stepInstallNetworkNamespacePolicy(serviceOverride, nil)
}

func stepInstallNetworkNamespacePolicy(serviceOverride *[]config.ContainmentLoopbackService, listenerOverride *string) step {
	var previousSockets map[string]unitRuntimeState
	var desiredUnits map[string]bool
	var previousNamespace unitRuntimeState
	var previousNamespaceForwarders map[string]unitRuntimeState
	var previousLegacyAnchor unitRuntimeState
	var legacyAnchorTouched bool
	var namespaceDefinitionChanged bool
	var changedNamespaceForwarders map[string]bool
	var changedSockets map[string]string
	var reboundSockets map[string]bool
	var startedInactiveSockets map[string]bool
	var writtenRelays map[string]bool
	var ownedRelays map[string]bool
	var touched []string
	var forgotten []string
	var retired map[string][]byte
	return step{
		name: "install-agent-network-namespace",
		desc: "install the private agent network namespace and proxy socket forwarder",
		apply: func(ctx context.Context, env *installEnv) (changed bool, result error) {
			observedEnv := *env
			readObserved, observedFiles := snapshotReconcileReads(env.readFile)
			observedEnv.readFile = readObserved
			var services []config.ContainmentLoopbackService
			if serviceOverride != nil {
				services = append([]config.ContainmentLoopbackService(nil), (*serviceOverride)...)
			} else {
				var (
					err    error
					lapsed []config.LapsedContainmentGrant
				)
				services, lapsed, err = declaredContainmentLoopbackServicesWithLapsed(&observedEnv, env.proxyPort)
				if err != nil {
					return false, errors.Join(err, revokeKnownLoopbackDoorways(ctx, env))
				}
				warnLapsedContainmentGrants(func(message string) {
					_, _ = fmt.Fprintln(env.errOut, "WARNING: "+message)
				}, managedPipelockConfigPath(env), lapsed)
			}
			var agentListener string
			if listenerOverride != nil {
				agentListener = *listenerOverride
			} else {
				listenerData, _, readErr := observeInstallPolicy(&observedEnv)
				if readErr != nil && !errors.Is(readErr, os.ErrNotExist) {
					return false, errors.Join(fmt.Errorf("read managed listener config: %w", readErr), revokeKnownLoopbackDoorways(ctx, env))
				}
				var listenerErr error
				agentListener, listenerErr = agentListenerFromConfigBytes(listenerData)
				if listenerErr != nil {
					return false, errors.Join(fmt.Errorf("parse managed listener config: %w", listenerErr), revokeKnownLoopbackDoorways(ctx, env))
				}
			}
			relayTarget := agentListener
			if relayTarget == "" {
				relayTarget = systemdListenAddress("127.0.0.1", env.proxyPort)
			}
			warnUnavailableHostLoopbackServices(ctx, services, env.dialCtx, func(message string) {
				_, _ = fmt.Fprintln(env.errOut, "WARNING: "+message)
			})
			forwarderAddresses := map[string]string{containedNamespaceForwarderUnit: systemdListenAddress("127.0.0.1", env.proxyPort)}
			for _, service := range services {
				forwarderAddresses[loopbackForwarderUnitBase(service.Host, service.Port)+"-netns.service"] = systemdListenAddress(service.Host, service.Port)
			}
			oldInventory, err := readLoopbackForwarderInventory(&observedEnv)
			if err != nil {
				return false, errors.Join(err, revokeKnownLoopbackDoorways(ctx, env))
			}
			desiredBeforeWrite := map[string]bool{}
			for _, service := range services {
				desiredBeforeWrite[loopbackForwarderUnitBase(service.Host, service.Port)] = true
			}
			revokedBeforeWrite := staleLoopbackUnits(&observedEnv, filepath.Dir(env.proxyForwarderSocketPath), oldInventory, desiredBeforeWrite)
			defer func() {
				if result != nil {
					result = errors.Join(result, closeLoopbackDoorways(ctx, env, revokedBeforeWrite))
				}
			}()

			desiredInventory := desiredLoopbackForwarders(services)
			inventoryBytes, err := json.MarshalIndent(desiredInventory, "", "  ")
			if err != nil {
				return false, fmt.Errorf("encode loopback forwarder inventory: %w", err)
			}
			inventoryBytes = append(inventoryBytes, '\n')
			if err := env.mkdirAll(filepath.Dir(env.loopbackForwarderInvPath), modeDirTraversable); err != nil {
				return false, fmt.Errorf("create loopback forwarder inventory directory: %w", err)
			}

			paths := []reconcileManagedFile{
				{env.networkNamespaceUnitPath, renderContainedNetworkNamespaceUnit(), modeUnitFile},
				{env.proxyForwarderSocketPath, renderContainedProxySocketUnit(env.agentUserName), modeUnitFile},
				{env.proxyForwarderServicePath, renderContainedProxyForwarderUnitTo(env.pipelockTarget, env.proxyUserName, relayTarget), modeUnitFile},
				{env.namespaceForwarderServicePath, renderContainedNamespaceForwarderUnit(env.pipelockTarget, env.agentUserName, env.proxyPort), modeUnitFile},
				{env.loopbackForwarderInvPath, string(inventoryBytes), modeConfigSecret},
			}
			unitDir := filepath.Dir(env.proxyForwarderSocketPath)
			desiredUnits = make(map[string]bool, len(services))
			for _, service := range services {
				unit := loopbackForwarderUnitBase(service.Host, service.Port)
				desiredUnits[unit] = true
				paths = append(paths,
					reconcileManagedFile{filepath.Join(unitDir, unit+".socket"), renderDeclaredLoopbackSocketUnit(env.agentUserName, service), modeUnitFile},
					reconcileManagedFile{filepath.Join(unitDir, unit+".service"), renderDeclaredLoopbackForwarderUnit(env.pipelockTarget, env.proxyUserName, service), modeUnitFile},
					reconcileManagedFile{filepath.Join(unitDir, unit+"-netns.service"), renderDeclaredLoopbackNamespaceForwarderUnit(env.pipelockTarget, env.agentUserName, service), modeUnitFile},
				)
			}
			for _, item := range paths {
				if item.path == "" {
					return false, errors.New("contained network namespace unit path is not configured")
				}
			}
			for _, item := range paths {
				_, _ = readObserved(item.path)
			}
			filePlan := planNFTReconciliation(nftReconcilePolicy{files: paths}, nftReconcileObservation{files: observedFiles, doorways: revokedBeforeWrite})
			// Establish ownership before replacing files. A familiar service
			// name alone never authorizes stopping an operator's relay.
			ownedRelays = make(map[string]bool)
			if oldInventory.ProxyRelay || isLegacyManagedProxyRelay(&observedEnv) {
				ownedRelays[filepath.Base(env.proxyForwarderServicePath)] = true
			}
			for _, record := range oldInventory.Services {
				ownedRelays[record.Unit+".service"] = true
			}
			for _, item := range paths {
				if !strings.HasSuffix(item.path, ".service") {
					continue
				}
				if observed := observedFiles[item.path]; observed.err == nil && string(observed.data) == item.body {
					ownedRelays[filepath.Base(item.path)] = true
				}
			}

			previousSockets = make(map[string]unitRuntimeState)
			proxySocket := filepath.Base(env.proxyForwarderSocketPath)
			previousSockets[proxySocket] = systemdUnitRuntimeState(ctx, env, proxySocket)
			for _, record := range oldInventory.Services {
				unit := record.Unit + ".socket"
				previousSockets[unit] = systemdUnitRuntimeState(ctx, env, unit)
			}
			for unit := range desiredUnits {
				socket := unit + ".socket"
				if _, ok := previousSockets[socket]; !ok {
					previousSockets[socket] = systemdUnitRuntimeState(ctx, env, socket)
				}
			}
			previousNamespace = systemdUnitRuntimeState(ctx, env, filepath.Base(env.networkNamespaceUnitPath))
			previousNamespaceForwarders = make(map[string]unitRuntimeState)
			previousNamespaceForwarders[containedNamespaceForwarderUnit] = systemdUnitRuntimeState(ctx, env, containedNamespaceForwarderUnit)
			for _, record := range oldInventory.Services {
				unit := record.Unit + "-netns.service"
				previousNamespaceForwarders[unit] = systemdUnitRuntimeState(ctx, env, unit)
			}
			for unit := range desiredUnits {
				namespaceForwarder := unit + "-netns.service"
				if _, ok := previousNamespaceForwarders[namespaceForwarder]; !ok {
					previousNamespaceForwarders[namespaceForwarder] = systemdUnitRuntimeState(ctx, env, namespaceForwarder)
				}
			}
			legacyAnchorTouched = false
			namespaceDefinitionChanged = false
			changedNamespaceForwarders = make(map[string]bool)
			changedSockets = make(map[string]string)
			reboundSockets = make(map[string]bool)
			startedInactiveSockets = make(map[string]bool)
			writtenRelays = make(map[string]bool)
			retired = make(map[string][]byte)
			if env.ownedLoopbackAnchorUnitPath != "" {
				previousLegacyAnchor = systemdUnitRuntimeState(ctx, env, filepath.Base(env.ownedLoopbackAnchorUnitPath))
			}
			touched = nil
			forgotten = nil
			for _, item := range paths {
				if !filePlan.writePaths[item.path] {
					if err := env.chmod(item.path, item.mode); err != nil {
						// Earlier items may already be written; report them.
						return len(touched) > 0, fmt.Errorf("chmod %s: %w", item.path, err)
					}
					continue
				}
				if err := backupAndWrite(env, item.path, []byte(item.body), item.mode); err != nil {
					return len(touched) > 0, fmt.Errorf("write %s: %w", item.path, err)
				}
				touched = append(touched, item.path)
				// A failed rollback may already list this path as restored.
				// The backup just taken is the one a later rollback must use.
				if err := noteForgottenDoorway(env, env.loopbackForwarderInvPath, item.path, &forgotten); err != nil {
					return true, err
				}
				// The pre-write ownership check misses a file that did not
				// match, including a foreign unit this attempt replaces and
				// a unit that did not exist. The body just written is ours.
				if strings.HasSuffix(item.path, ".service") {
					writtenRelays[filepath.Base(item.path)] = true
				}
				if item.path == env.networkNamespaceUnitPath {
					namespaceDefinitionChanged = true
				}
				if strings.HasSuffix(item.path, ".socket") {
					// Rendered managed sockets carry one pathname ListenStream.
					// systemd.socket(5) allows more than one; a second line would
					// make the post-start check look at the wrong path.
					path, parseErr := singleListenStream(item.body)
					if parseErr != nil {
						return len(touched) > 0, fmt.Errorf("parse %s: %w", item.path, parseErr)
					}
					changedSockets[filepath.Base(item.path)] = path
				}
				if item.path == env.namespaceForwarderServicePath {
					changedNamespaceForwarders[containedNamespaceForwarderUnit] = true
				} else if strings.HasSuffix(item.path, "-netns.service") {
					changedNamespaceForwarders[filepath.Base(item.path)] = true
				}
			}
			staleRetired := false
			for _, unit := range filePlan.closeDoorways {
				staleRetired = true
				// Stop the in-namespace listener before its host socket: it
				// Requires= the socket, so leaving it enabled after the socket is
				// gone makes a unit that fails on every start.
				for _, running := range []string{unit + "-netns.service", unit + ".socket"} {
					if err := runRevocationSystemctl(ctx, env, "disable", "--now", running); err != nil {
						return true, fmt.Errorf("disable stale loopback forwarder %s: %w", running, err)
					}
				}
				// The host relay is socket-activated: stopping its socket does
				// not stop a relay it already started. Left running, it
				// outlives the unit file removed below and keeps systemd from
				// ever listening on the same socket again ("Socket service ...
				// already active, refusing"), so re-declaring the port fails.
				// Only a relay this install owns (named by the inventory or
				// found as a managed unit file) is stopped here; a foreign
				// active service is never touched.
				if err := runSystemctlCleanupUnit(ctx, env, "stop", unit+".service"); err != nil {
					return true, fmt.Errorf("stop stale loopback forwarder relay %s.service: %w", unit, err)
				}
				for _, suffix := range []string{".socket", ".service", "-netns.service"} {
					path := filepath.Join(unitDir, unit+suffix)
					if _, statErr := env.stat(path); errors.Is(statErr, os.ErrNotExist) {
						continue
					} else if statErr != nil {
						return true, fmt.Errorf("stat stale loopback forwarder %s: %w", path, statErr)
					}
					body, readErr := env.readFile(path)
					if readErr != nil {
						return true, fmt.Errorf("read stale loopback forwarder %s: %w", path, readErr)
					}
					// A failed removal may already have restored this file and
					// recorded that in the journal. The backup is gone, so
					// restoreBackup would delete the operator file.
					finished, err := doorwayRestoreFinished(env, env.loopbackForwarderInvPath, path)
					if err != nil {
						return true, err
					}
					if finished {
						continue
					}
					// The current file is Pipelock's managed unit. Restore its
					// pre-install backup now instead of backing up the managed
					// file again; otherwise a successful revoke strands operator
					// state behind the deterministic unit name. Undo reconstructs
					// this exact managed body if a later install action fails.
					if err := restoreBackup(env, path); err != nil {
						return true, fmt.Errorf("restore operator state behind stale loopback forwarder %s: %w", path, err)
					}
					retired[path] = body
				}
			}
			for socket := range changedSockets {
				if !previousSockets[socket].active {
					continue
				}
				relay := strings.TrimSuffix(socket, ".socket") + ".service"
				if !ownedRelays[relay] {
					return true, fmt.Errorf("cannot rebind changed socket %s: relay %s is not managed", socket, relay)
				}
				// Mark before stopping: a failed stop or start may still
				// have changed runtime state and must be undone.
				// Close the listener before the relay. The relay is
				// socket-activated, so a connection accepted while the
				// socket is still up starts it again. systemctl start of
				// the socket then fails with "Socket service ... already
				// active, refusing" (the stale-unit comment above).
				reboundSockets[socket] = true
				if err := runSystemctlCleanupUnit(ctx, env, "stop", socket); err != nil {
					return true, fmt.Errorf("stop managed doorway socket %s: %w", socket, err)
				}
				if err := runSystemctlCleanupUnit(ctx, env, "stop", relay); err != nil {
					return true, fmt.Errorf("stop managed doorway relay %s: %w", relay, err)
				}
			}
			if err := runOrErr(ctx, env, "systemctl", "daemon-reload"); err != nil {
				// Retiring a stale forwarder disabled it and restored its files
				// even when no managed file was written; report that too.
				return len(touched) > 0 || staleRetired, fmt.Errorf("reload systemd after installing contained network namespace: %w", err)
			}
			if namespaceDefinitionChanged && previousNamespace.active {
				if err := runOrErr(ctx, env, "systemctl", "restart", filepath.Base(env.networkNamespaceUnitPath)); err != nil {
					return true, fmt.Errorf("restart updated contained network namespace: %w", err)
				}
			}
			for socket := range reboundSockets {
				// The socket was stopped above, before daemon-reload, so
				// start binds the ListenStream from the unit just written.
				// enable --now does not replace an already-active listener
				// (systemctl(1)).
				if err := runOrErr(ctx, env, "systemctl", "start", socket); err != nil {
					return true, fmt.Errorf("start updated contained namespace socket %s: %w", socket, err)
				}
				path := changedSockets[socket]
				info, statErr := env.stat(path)
				if statErr != nil {
					return true, fmt.Errorf("check started doorway socket %s: %w", path, statErr)
				}
				if info.Mode()&os.ModeSocket == 0 {
					return true, fmt.Errorf("started doorway %s is not a socket", path)
				}
			}
			for unit, state := range previousNamespaceForwarders {
				if !state.active || (!namespaceDefinitionChanged && !changedNamespaceForwarders[unit]) {
					continue
				}
				if unit != containedNamespaceForwarderUnit && !desiredUnits[strings.TrimSuffix(unit, "-netns.service")] {
					continue
				}
				if err := runOrErr(ctx, env, "systemctl", "restart", unit); err != nil {
					return true, fmt.Errorf("restart updated contained namespace forwarder %s: %w", unit, namespaceForwarderStartError(unit, forwarderAddresses[unit], err))
				}
			}
			for socket := range previousSockets {
				if strings.HasPrefix(socket, "pipelock-agent-loopback-") && !desiredUnits[strings.TrimSuffix(socket, ".socket")] {
					continue
				}
				relay := strings.TrimSuffix(socket, ".socket") + ".service"
				// systemctl(1) can start the socket before enable --now reports
				// failure. Record that possibility before the call. A relay
				// already active belongs to the captured state. A relay that
				// was inactive, and whose managed body this attempt wrote or
				// already owned, is this attempt's startup.
				if !previousSockets[socket].active &&
					!systemdUnitRuntimeState(ctx, env, relay).active &&
					(ownedRelays[relay] || writtenRelays[relay]) {
					startedInactiveSockets[socket] = true
				}
				if err := runOrErr(ctx, env, "systemctl", "enable", "--now", socket); err != nil {
					// systemctl may have enabled or started the unit before reporting
					// a dependency failure. Mark the step applied so runSteps invokes
					// undo and restores both the file and runtime state.
					return true, fmt.Errorf("enable contained namespace socket %s: %w", socket, err)
				}
			}
			// The in-namespace listener is a service, not a socket, so it is not
			// in previousSockets and has to be started explicitly. --now matters:
			// enable alone writes the boot symlink and leaves the namespace with
			// no listener until the host reboots, which on a containment feature
			// means the agent silently has no proxy.
			if err := runOrErr(ctx, env, "systemctl", "enable", "--now", containedNamespaceForwarderUnit); err != nil {
				return true, fmt.Errorf("enable contained namespace forwarder %s: %w", containedNamespaceForwarderUnit, namespaceForwarderStartError(containedNamespaceForwarderUnit, forwarderAddresses[containedNamespaceForwarderUnit], err))
			}
			// Same for each declared loopback service: its in-namespace listener
			// is a service, so enabling the socket alone leaves the agent with a
			// host doorway and nothing inside the namespace to connect to.
			for unit := range desiredUnits {
				nsUnit := unit + "-netns.service"
				if err := runOrErr(ctx, env, "systemctl", "enable", "--now", nsUnit); err != nil {
					return true, fmt.Errorf("enable declared loopback namespace listener %s: %w", nsUnit, namespaceForwarderStartError(nsUnit, forwarderAddresses[nsUnit], err))
				}
			}
			// Retire the superseded cgroup anchor only after the private namespace
			// socket is live. Keeping both would leave two mechanisms that can
			// disagree; on any later install failure undo restores the old file and
			// its exact prior runtime state.
			if path := env.ownedLoopbackAnchorUnitPath; path != "" {
				if _, statErr := env.stat(path); statErr == nil {
					unit := filepath.Base(path)
					if err := runSystemctlCleanupUnit(ctx, env, "disable", "--now", unit); err != nil {
						return true, fmt.Errorf("disable legacy owned-loopback anchor %s: %w", unit, err)
					}
					if _, err := backupCurrentToBak(env, path); err != nil {
						return true, fmt.Errorf("backup legacy owned-loopback anchor %s: %w", path, err)
					}
					if err := env.removeFile(path); err != nil && !errors.Is(err, os.ErrNotExist) {
						return true, fmt.Errorf("remove legacy owned-loopback anchor %s: %w", path, err)
					}
					legacyAnchorTouched = true
					touched = append(touched, path)
					if err := runOrErr(ctx, env, "systemctl", "daemon-reload"); err != nil {
						return true, fmt.Errorf("reload systemd after retiring legacy owned-loopback anchor: %w", err)
					}
				} else if !errors.Is(statErr, os.ErrNotExist) {
					return true, fmt.Errorf("stat legacy owned-loopback anchor %s: %w", path, statErr)
				}
			}
			changed = len(touched) > 0 || len(retired) > 0 || !previousNamespace.active
			for socket, state := range previousSockets {
				if socket == proxySocket || desiredUnits[strings.TrimSuffix(socket, ".socket")] {
					changed = changed || !state.enabled || !state.active
				}
			}
			for unit, state := range previousNamespaceForwarders {
				if unit == containedNamespaceForwarderUnit || desiredUnits[strings.TrimSuffix(unit, "-netns.service")] {
					changed = changed || !state.enabled || !state.active
				}
			}
			if err := observeClosedLoopbackDoorways(ctx, env, filePlan.closeDoorways); err != nil {
				return changed, err
			}
			if err := observeManagedFilePlan(env.readFile, paths); err != nil {
				return changed, err
			}
			return changed, nil
		},
		undo: func(ctx context.Context, env *installEnv) error {
			var errs []error
			namespaceUnit := filepath.Base(env.networkNamespaceUnitPath)
			// Stop the in-namespace listener before the namespace holder, and
			// before restoring unit files, so it cannot be left running against
			// a definition that no longer exists. Cleanup tolerates an absent
			// unit: a failure earlier in apply may mean it was never written.
			if err := runSystemctlCleanupUnit(ctx, env, "disable", "--now", containedNamespaceForwarderUnit); err != nil {
				errs = append(errs, err)
			}
			for socket := range previousSockets {
				base := strings.TrimSuffix(socket, ".socket")
				if !strings.HasPrefix(base, "pipelock-agent-loopback-") {
					continue
				}
				if err := runSystemctlCleanupUnit(ctx, env, "disable", "--now", base+"-netns.service"); err != nil {
					errs = append(errs, err)
				}
			}
			for socket, state := range previousSockets {
				declared := socket == filepath.Base(env.proxyForwarderSocketPath) || desiredUnits[strings.TrimSuffix(socket, ".socket")]
				relay := strings.TrimSuffix(socket, ".socket") + ".service"
				// Close the listener before its relay. A connection accepted
				// while the socket is still up starts the socket-activated
				// relay again, and the later start is refused with
				// "Socket service ... already active, refusing."
				// enable --now also starts a socket that was inactive. That
				// hands the listener to a managed relay; stopping only the
				// socket leaves the relay holding it (systemd.socket(5)).
				if !state.active || !declared || reboundSockets[socket] {
					if err := runSystemctlCleanupUnit(ctx, env, "stop", socket); err != nil {
						errs = append(errs, err)
					}
				}
				if reboundSockets[socket] || !declared || startedInactiveSockets[socket] {
					if err := runSystemctlCleanupUnit(ctx, env, "stop", relay); err != nil {
						errs = append(errs, err)
					}
				}
				if !state.enabled || !declared {
					if err := runSystemctlCleanupUnit(ctx, env, "disable", socket); err != nil {
						errs = append(errs, err)
					}
				}
			}
			if !previousNamespace.active {
				if err := runSystemctlCleanupUnit(ctx, env, "stop", namespaceUnit); err != nil {
					errs = append(errs, err)
				}
			}
			for i := len(touched) - 1; i >= 0; i-- {
				restoreErr := restoreBackup(env, touched[i])
				if restoreErr != nil {
					errs = append(errs, restoreErr)
				}
				// Restoring an older archive can fail after the file itself
				// is already back. The journal entry still has to be recorded.
				if restoreErr != nil && !env.restoredBackups[filepath.Clean(touched[i])] {
					continue
				}
				if err := restoreForgottenDoorway(env, env.loopbackForwarderInvPath, touched[i], forgotten); err != nil {
					errs = append(errs, err)
				}
			}
			for path, body := range retired {
				if err := backupAndWrite(env, path, body, modeUnitFile); err != nil {
					errs = append(errs, fmt.Errorf("restore retired managed forwarder %s: %w", path, err))
				}
			}
			if err := runOrErr(ctx, env, "systemctl", "daemon-reload"); err != nil {
				errs = append(errs, err)
			}
			for socket, state := range previousSockets {
				if socket != filepath.Base(env.proxyForwarderSocketPath) && !desiredUnits[strings.TrimSuffix(socket, ".socket")] {
					continue
				}
				if state.enabled {
					if err := runOrErr(ctx, env, "systemctl", "enable", socket); err != nil {
						errs = append(errs, err)
					}
				}
				if state.active {
					if err := runOrErr(ctx, env, "systemctl", "start", socket); err != nil {
						errs = append(errs, err)
					}
				}
			}
			for unit, state := range previousNamespaceForwarders {
				if unit != containedNamespaceForwarderUnit && !desiredUnits[strings.TrimSuffix(unit, "-netns.service")] {
					continue
				}
				if state.enabled {
					if err := runOrErr(ctx, env, "systemctl", "enable", unit); err != nil {
						errs = append(errs, err)
					}
				}
				if state.active {
					if err := runOrErr(ctx, env, "systemctl", "start", unit); err != nil {
						errs = append(errs, err)
					}
				}
			}
			if previousNamespace.active {
				if err := runOrErr(ctx, env, "systemctl", "start", namespaceUnit); err != nil {
					errs = append(errs, err)
				}
			}
			if legacyAnchorTouched {
				unit := filepath.Base(env.ownedLoopbackAnchorUnitPath)
				if previousLegacyAnchor.enabled {
					if err := runOrErr(ctx, env, "systemctl", "enable", unit); err != nil {
						errs = append(errs, err)
					}
				}
				if previousLegacyAnchor.active {
					if err := runOrErr(ctx, env, "systemctl", "start", unit); err != nil {
						errs = append(errs, err)
					}
				}
			}
			return errors.Join(errs...)
		},
	}
}

// containedRelayTarget returns the address the doorway relay delivers to: the
// managed config's containment.agent_listener when set, otherwise the shared
// proxy listener. An unreadable or invalid config falls back to the shared
// listener, which is the pre-existing behaviour; install and reload validate
// the declaration before it is ever promoted, and verify renders the same
// target, so a drifted unit is reported rather than trusted.
func containedRelayTarget(configPath string, proxyPort int) string {
	shared := net.JoinHostPort("127.0.0.1", strconv.Itoa(proxyPort))
	if configPath == "" {
		return shared
	}
	cfg, err := config.LoadForInspection(configPath)
	if err != nil || cfg.Containment.AgentListener == "" {
		return shared
	}
	host, port, err := net.SplitHostPort(cfg.Containment.AgentListener)
	if err != nil {
		return shared
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return shared
	}
	return net.JoinHostPort(ip.String(), port)
}

// loopbackUnitPrefix begins every declared-loopback forwarder unit name.
const loopbackUnitPrefix = "pipelock-agent-loopback-"

// staleLoopbackUnits returns the base names of declared-loopback forwarders
// that are no longer desired. The install inventory is the primary record; the
// unit directory is swept as well, because a unit the inventory has already
// forgotten (for example the in-namespace listener left by an earlier
// retirement that removed only the socket and service) would otherwise stay
// enabled forever against a socket that no longer exists.
func staleLoopbackUnits(env *installEnv, unitDir string, inventory loopbackForwarderInventory, desired map[string]bool) []string {
	seen := map[string]bool{}
	var out []string
	add := func(unit string) {
		if unit == "" || desired[unit] || seen[unit] {
			return
		}
		seen[unit] = true
		out = append(out, unit)
	}
	for _, record := range inventory.Services {
		add(record.Unit)
	}
	if env.readDir != nil {
		if entries, err := env.readDir(unitDir); err == nil {
			for _, entry := range entries {
				name := entry.Name()
				if !strings.HasPrefix(name, loopbackUnitPrefix) {
					continue
				}
				for _, suffix := range []string{"-netns.service", ".socket", ".service"} {
					if base, ok := strings.CutSuffix(name, suffix); ok {
						if isManagedLoopbackUnitSet(env, unitDir, base) {
							add(base)
						}
						break
					}
				}
			}
		}
	}
	var desiredNames []string
	for unit := range desired {
		desiredNames = append(desiredNames, unit)
	}
	return planNFTReconciliation(nftReconcilePolicy{doorways: desiredNames}, nftReconcileObservation{doorways: out}).closeDoorways
}

// isManagedLoopbackUnitSet verifies directory-discovered units before cleanup.
// A familiar name alone never authorizes stopping or removing operator units.
func isManagedLoopbackUnitSet(env *installEnv, unitDir, base string) bool {
	name, ok := strings.CutPrefix(base, loopbackUnitPrefix)
	if !ok {
		return false
	}
	family, portText, ok := strings.Cut(name, "-")
	port, err := strconv.Atoi(portText)
	if !ok || err != nil || port < 1 || port > 65535 {
		return false
	}
	service := config.ContainmentLoopbackService{Port: port}
	switch family {
	case "v4":
		service.Host = "127.0.0.1"
	case "v6":
		service.Host = "::1"
	default:
		return false
	}
	if base != loopbackForwarderUnitBase(service.Host, port) {
		return false
	}
	bodies := map[string]string{
		".socket":        renderDeclaredLoopbackSocketUnit(env.agentUserName, service),
		".service":       renderDeclaredLoopbackForwarderUnit(env.pipelockTarget, env.proxyUserName, service),
		"-netns.service": renderDeclaredLoopbackNamespaceForwarderUnit(env.pipelockTarget, env.agentUserName, service),
	}
	found := false
	for suffix, want := range bodies {
		body, readErr := env.readFile(filepath.Join(unitDir, base+suffix))
		if errors.Is(readErr, os.ErrNotExist) {
			continue
		}
		if readErr != nil || string(body) != want {
			return false
		}
		found = true
	}
	return found
}

// namespaceForwarderStartError keeps startup failures on the install rollback
// path and names the namespace-local bind rather than the host doorway.
func namespaceForwarderStartError(unit, address string, err error) error {
	return fmt.Errorf("listener %s did not become ready on %s inside the agent network namespace; check for an address/port collision there and inspect `journalctl -u %s`: %w", unit, address, unit, err)
}
