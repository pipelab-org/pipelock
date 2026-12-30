// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package contain

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/textproto"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/luckyPipewrench/pipelock/internal/blockreason"
	"github.com/luckyPipewrench/pipelock/internal/cliutil"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/destination"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

// The client probes can establish failure without identifying its cause.
// Use a class only when the check has evidence for that attribution.
const (
	classNone        = ""
	classProxyCompat = "proxy-compat"
	classInfra       = "infra"
)

// doctorEnv carries everything the checks need. Function fields are injectable
// so tests exercise the logic without spawning real processes or touching the
// network, mirroring verify.go's probeEnv.
type doctorEnv struct {
	port           int
	agentUserName  string
	proxyUserName  string
	pipelockTarget string
	bashPath       string
	lookupUser     lookupUserFunc
	lstat          func(string) (os.FileInfo, error)
	wrapperDir     string
	caBundlePath   string
	undiciShimPath string
	canaryURL      string
	curlPath       string

	runCmd runCommand
	// dropCounter reads the same managed catch-all nftables counter used by
	// contain verify. Nil means attribution is unavailable, never PASS.
	dropCounter    func(ctx context.Context) (uint64, error)
	chainStructure func(ctx context.Context) doctorResult
	doorwaySockets func(ctx context.Context) doctorResult
	dialCtx        dialFunc
	readFile       func(path string) ([]byte, error)
	nftRulesPath   string
	stat           func(path string) (os.FileInfo, error)
	configPath     string
	// displayUnitPath locates the managed display unit and, beside it, the
	// viewer units. Empty means the installed default.
	displayUnitPath     string
	agentHome           string
	rfbSocketPath       string
	displayTmpfilesPath string
	lookPath            func(string) (string, error)
	platformFamily      string
	filesystemProbe     func(context.Context, *probeEnv) (string, string)
	runtimeSocketProbe  func(context.Context, *doctorEnv) doctorResult
	operatorUser        string
	workspaceInvPath    string
	configDir           string
	groupIDs            groupIDsFunc
	now                 func() time.Time
}

// doctorEnvFactory builds the live doctor environment. It is a package var so
// tests can substitute an injected environment and exercise the command
// wiring without spawning real processes or touching the network.
var doctorEnvFactory = defaultDoctorEnv

// defaultDoctorEnv builds the production doctor environment and its live
// managed DROP-counter reader.
func defaultDoctorEnv() *doctorEnv {
	platform := detectContainPlatform(os.ReadFile, os.Stat, exec.LookPath)
	counterEnv := defaultProbeEnv()
	env := &doctorEnv{
		port:             defaultProxyPort,
		proxyUserName:    defaultProxyUser,
		pipelockTarget:   defaultPipelockTarget,
		bashPath:         platform.bashPath,
		lookupUser:       user.Lookup,
		lstat:            os.Lstat,
		agentUserName:    defaultAgentUser,
		wrapperDir:       defaultWrapperDir,
		caBundlePath:     defaultCABundlePath,
		undiciShimPath:   defaultUndiciShimPath,
		canaryURL:        canaryURL,
		curlPath:         platform.curlPath,
		runCmd:           runDoctorCommand,
		dialCtx:          realDial,
		readFile:         os.ReadFile,
		stat:             os.Stat,
		configPath:       defaultConfigDir + "/pipelock.yaml",
		agentHome:        "/home/" + defaultAgentUser,
		lookPath:         exec.LookPath,
		platformFamily:   platform.family,
		operatorUser:     counterEnv.operatorUser,
		workspaceInvPath: counterEnv.workspaceInvPath,
		nftRulesPath:     counterEnv.nftRulesPath,
		configDir:        counterEnv.configDir,
		groupIDs:         counterEnv.groupIDs,
		now:              counterEnv.now,
	}
	env.dropCounter = doctorDropCounterReader(counterEnv, env)
	env.chainStructure = doctorChainStructureReader(counterEnv, env)
	env.doorwaySockets = doctorDoorwaySocketReader(counterEnv, env)
	return env
}

// Diagnostic subprocesses do not consume the operator's project. In particular,
// Node's --require preload resolves package context from cwd before the probe
// runs, and sudo's target user may not be able to read that context. os/exec's
// Cmd.Dir changes only the child, without changing this process's directory.
func runDoctorCommand(ctx context.Context, name string, args ...string) (string, int, error) {
	return runCommandInDir(ctx, "/", name, args...)
}

// doctorDropCounterReader binds the verify counter reader to live doctor flag
// values at each read, while retaining an injectable base environment for tests.
func doctorDropCounterReader(base *probeEnv, env *doctorEnv) func(context.Context) (uint64, error) {
	return func(ctx context.Context) (uint64, error) {
		// doctor flags are applied after the factory returns. Copy their live
		// values into the verify environment on each read so a non-default
		// installed proxy port is not mistaken for an unsafe loopback allow.
		probe := doctorCounterProbeEnv(base, env)
		return probe.dropCounter(ctx, &probe)
	}
}

// doctorCounterProbeEnv copies live doctor flag overrides into a probe
// environment without mutating the shared defaults.
func doctorCounterProbeEnv(base *probeEnv, env *doctorEnv) probeEnv {
	probe := *base
	probe.port = env.port
	probe.agentUserName = env.agentUserName
	return probe
}

// doctorChainStructureReader reuses verify's installed-boundary probe but
// deliberately omits persistence wiring: this doctor check is about the live
// managed chain, while check 6 remains the packet-level enforcement proof.
// A terminal rule owned by another UID cannot match the agent's packets, so
// it stays outside this check exactly as it does for verify.
func doctorChainStructureReader(base *probeEnv, env *doctorEnv) func(context.Context) doctorResult {
	return func(ctx context.Context) doctorResult {
		probe := doctorCounterProbeEnv(base, env)
		probe.nftPersistUnitPath = ""
		var advice nftProbeAdvice
		status, detail, readErr := advice.probeNFTContainmentClassified(ctx, &probe)
		switch {
		case status == statusPass:
			return pass("managed chain structure is as installed; enforcement is observed by the raw-egress check")
		case status == statusFail && strings.Contains(detail, "nft reconciliation conflict:"):
			return fail(classInfra, detail, detail)
		case advice.portHint != "":
			return fail(classInfra, detail, advice.portHint)
		case advice.restoreConfig:
			if advice.rulesDiffer {
				return fail(classInfra, detail, missingConfigRemedy(env.port))
			}
			return unknown("managed chain structure could not establish containment: "+detail, missingConfigRemedy(env.port))
		case status == statusFail && strings.Contains(detail, nftReloadRemedy):
			return fail(classInfra, detail, nftReloadRemedy)
		case status == statusFail && strings.Contains(detail, containmentHoleDetailPrefix):
			return fail(classInfra, detail, "remove the offending nftables rule and "+installRemedyForPort(env.port))
		case status == statusFail && !readErr:
			return env.unknownInfra("managed chain structure could not establish containment: " + detail)
		default:
			return env.unknownInfra("managed chain structure could not be read: " + detail)
		}
	}
}

func doctorDoorwaySocketReader(base *probeEnv, env *doctorEnv) func(context.Context) doctorResult {
	return func(ctx context.Context) doctorResult {
		probe := doctorCounterProbeEnv(base, env)
		services, problem, unusable := declaredContainmentLoopbackServicesForVerify(&probe, probe.port)
		if unusable {
			return fail(classInfra, "containment.loopback_services cannot be honored: "+problem, "correct the managed containment configuration and "+installRemedyForPort(env.port))
		}
		if problem != "" && !strings.HasPrefix(problem, "no managed config was found at ") {
			return unknown("containment.loopback_services could not be determined: "+problem, "restore access to the managed containment configuration and rerun `"+doctorCommandForPort(env.port)+"`")
		}
		return doctorDoorwayState(ctx, &probe, services)
	}
}

const (
	systemctlMasked   = "masked"
	systemctlNotFound = "not-found"
	systemctlFailed   = "failed"
	installRemedy     = "rerun `pipelock contain install`"
)

// Diagnostic commands validate --port before constructing their environments.
// Only the numeric port is added to the fixed install command, never a path or
// other caller-supplied shell text. Zero is an unset internal probe environment;
// the CLI rejects it before running diagnostics. Preserve default-port wording.
func installCommandForPort(port int) string {
	const command = "pipelock contain install"
	if port == 0 || port == defaultProxyPort {
		return command
	}
	return fmt.Sprintf("%s --proxy-port %d", command, port)
}

// doctorCommandForPort keeps rechecks on the same proxy as the failed probe.
func doctorCommandForPort(port int) string {
	const command = "pipelock contain doctor"
	if port == 0 || port == defaultProxyPort {
		return command
	}
	return fmt.Sprintf("%s --port %d", command, port)
}

// verifyCommandForPort keeps verification on the same proxy as the failed probe.
func verifyCommandForPort(port int) string {
	const command = "pipelock contain verify"
	if port == 0 || port == defaultProxyPort {
		return command
	}
	return fmt.Sprintf("%s --port %d", command, port)
}

func installRemedyForPort(port int) string {
	if port == 0 || port == defaultProxyPort {
		return installRemedy
	}
	return "rerun `" + installCommandForPort(port) + "`"
}

// doctorUnitState reads one unit's enablement and activity through the same
// systemctl seam the other contain probes use. An execution error or empty
// state output is inconclusive and never a pass. Nonzero exit codes with
// state output remain usable observations, such as disabled or inactive.
func doctorUnitState(ctx context.Context, env *probeEnv, unit string) (enabled, active string, ok bool) {
	enabledOut, _, err := env.runCmd(ctx, "systemctl", "is-enabled", unit)
	if err != nil {
		return "", "", false
	}
	activeOut, _, err := env.runCmd(ctx, "systemctl", "is-active", unit)
	if err != nil {
		return "", "", false
	}
	enabled, active = strings.TrimSpace(enabledOut), strings.TrimSpace(activeOut)
	return enabled, active, enabled != "" && active != ""
}

// observeNamespaceForwarderReadiness uses systemd's effective service state,
// including drop-ins. Active/running on a notify service means READY=1 was
// accepted. A historical restart count alone does not condemn a recovered unit.
// A forwarder on the exact pre-readiness definition may load as Type=simple;
// it is still refused while restart-looping or not running.
func observeNamespaceForwarderReadiness(ctx context.Context, env *probeEnv, doorway managedDoorway, state doorwayUnitState) doctorResult {
	out, code, err := env.runCmd(ctx, "systemctl", "show", doorway.forwarder,
		"--property=ActiveState,SubState,Type,NRestarts")
	if err != nil || code != 0 {
		return unknown("namespace forwarder "+doorway.forwarder+" readiness state could not be read", doorwayInspectionRemedy)
	}
	fields := parseSystemdShow(out)
	active, sub, kind := fields["ActiveState"], fields["SubState"], fields["Type"]
	restarts, parseErr := strconv.ParseUint(fields["NRestarts"], 10, 64)
	if active == "" || sub == "" || kind == "" || parseErr != nil {
		return unknown("namespace forwarder "+doorway.forwarder+" readiness properties are incomplete", doorwayInspectionRemedy)
	}
	if kind != "notify" && (kind != "simple" || !doorway.legacySimple) {
		return fail(classInfra, "namespace forwarder "+doorway.forwarder+" does not use Type=notify bind readiness (Type="+oneLine(kind)+")", "inspect systemd drop-ins for a Type override, then "+installRemedyForPort(env.port))
	}
	detail := fmt.Sprintf("namespace forwarder %s is not ready on %s inside the agent network namespace (ActiveState=%s SubState=%s NRestarts=%d)", doorway.forwarder, doorway.listen, oneLine(active), oneLine(sub), restarts)
	if sub == "auto-restart" || sub == "auto-restart-queued" || (active == "activating" && restarts > 0) {
		return fail(classInfra, detail, "check for an address/port collision at "+doorway.listen+" inside the agent network namespace; inspect `journalctl -u "+doorway.forwarder+"`, then run `"+namespaceForwarderRemedy(doorway.forwarder, state.enabled, systemctlFailed, env.port)+"`")
	}
	if doorwayStateChanging(active) {
		return doorwayTransitionResult("namespace forwarder", doorway.forwarder, active, "namespace forwarder")
	}
	if active != systemctlActive || sub != "running" {
		return fail(classInfra, detail, namespaceForwarderRemedy(doorway.forwarder, state.enabled, active, env.port))
	}
	return pass("namespace forwarder " + doorway.forwarder + " is ready")
}

// doctorDoorwayState inspects every managed doorway socket and every
// in-namespace forwarder service. Every admitted doorway contributes its
// result so an earlier failure cannot hide a later installation failure.
func doctorDoorwayState(ctx context.Context, env *probeEnv, services []config.ContainmentLoopbackService) doctorResult {
	doorways, result := observeManagedDoorwayDefinitions(env, services)
	results := make([]doctorResult, 0, len(doorways)+1)
	results = append(results, result)
	for _, doorway := range doorways {
		results = append(results, doctorSingleDoorwayState(ctx, env, doorway))
	}
	combined := combineDoorwayResults(results)
	if note := legacyNamespaceForwarderNote(doorways, env.port); note != "" && combined.status == statusPass {
		combined.detail += "; " + note
	}
	return combined
}

func doctorSingleDoorwayState(ctx context.Context, env *probeEnv, doorway managedDoorway) doctorResult {
	socket, relay := doorway.socket, doorway.relay
	enabled, active, socketOK := doctorUnitState(ctx, env, socket)
	relayEnabled, relayState, relayOK := doctorUnitState(ctx, env, relay)
	forwarderEnabled, forwarderActive, forwarderOK := doctorUnitState(ctx, env, doorway.forwarder)
	forwarder := doorwayUnitState{forwarderEnabled, forwarderActive}
	var results []doctorResult
	if forwarderOK && (forwarder.active == systemctlActive || forwarder.active == "activating") {
		results = append(results, observeNamespaceForwarderReadiness(ctx, env, doorway, forwarder))
	}
	for _, observation := range []struct {
		kind, unit string
		ok         bool
	}{
		{"managed doorway socket", socket, socketOK},
		{"managed doorway relay", relay, relayOK},
		{"namespace forwarder", doorway.forwarder, forwarderOK},
	} {
		if !observation.ok {
			results = append(results, unknown(observation.kind+" "+observation.unit+" state could not be read", doorwayInspectionRemedy))
		}
	}
	var missing []string
	for _, unit := range []struct{ name, enabled string }{{socket, enabled}, {relay, relayEnabled}, {doorway.forwarder, forwarderEnabled}} {
		if unit.enabled == systemctlNotFound {
			missing = append(missing, unit.name)
		}
	}
	if len(missing) != 0 {
		results = append(results, fail(classInfra, "managed doorway unit is missing: "+strings.Join(missing, ", ")+" ("+systemctlNotFound+")", installRemedyForPort(env.port)))
		return combineDoorwayResults(results)
	}
	// systemctl(1), "is-enabled output", distinguishes unit-file state
	// from activity. Disabled/static and the other startable states can
	// still be socket-activated; masked units cannot start. "bad" means
	// an invalid unit or another error, and unrecognized output is not
	// evidence that the relay can start.
	if relayOK {
		switch relayEnabled {
		case systemctlEnabled, "enabled-runtime", "linked", "linked-runtime", "alias", "static", "indirect", "disabled", "generated", "transient", systemctlMasked, systemctlMasked + "-runtime":
		case "bad":
			results = append(results, fail(classInfra, "managed doorway relay "+relay+" has invalid or unreadable unit-file state (bad)", installRemedyForPort(env.port)))
		default:
			results = append(results, unknown("managed doorway relay "+relay+" has unrecognized unit-file state "+oneLine(relayEnabled), doorwayInspectionRemedy))
		}
	}
	socketDetail := ""
	if socketOK {
		switch {
		case enabled != systemctlEnabled:
			socketDetail = fmt.Sprintf("managed doorway socket %s is not persistently enabled (%s)", socket, oneLine(enabled))
		case !doorwayStateChanging(active) && active != systemctlActive:
			socketDetail = fmt.Sprintf("managed doorway socket %s is %s", socket, oneLine(active))
		}
		if doorwayStateChanging(active) {
			transition := doorwayTransitionResult("managed doorway socket", socket, active, "socket")
			results = append(results, transition)
			if socketDetail != "" {
				results = append(results, fail(classInfra, socketDetail, transition.remediation))
				socketDetail = ""
			}
		}
	}
	if socketOK && enabled == systemctlEnabled && active == systemctlActive {
		if env.lstat == nil {
			results = append(results, unknown("managed doorway socket pathname inspection is unavailable", doorwayInspectionRemedy))
		} else {
			info, err := env.lstat(doorway.path)
			switch {
			case errors.Is(err, os.ErrNotExist):
				socketDetail = "managed doorway socket pathname " + doorway.path + " is missing despite an active socket unit"
			case err != nil:
				results = append(results, unknown("managed doorway socket pathname "+doorway.path+" could not be read: "+err.Error(), doorwayInspectionRemedy))
			case info.Mode()&os.ModeSocket == 0:
				results = append(results, fail(classInfra, "managed doorway socket pathname "+doorway.path+" is not a socket", "inspect and remove the unexpected pathname, then "+installRemedyForPort(env.port)))
			}
		}
	}
	relayDetail := ""
	relayBroken := relayOK && (relayEnabled == systemctlMasked || relayEnabled == systemctlMasked+"-runtime" || relayState == systemctlFailed)
	if relayBroken {
		relayDetail = fmt.Sprintf("managed doorway relay %s is %s (%s)", relay, oneLine(relayState), oneLine(relayEnabled))
	} else if relayOK && relayState != systemctlActive && relayState != "inactive" {
		if doorwayStateChanging(relayState) {
			results = append(results, doorwayTransitionResult("managed doorway relay", relay, relayState, "relay"))
		} else {
			results = append(results, unknown("managed doorway relay "+relay+" has unrecognized state "+oneLine(relayState), doorwayInspectionRemedy))
		}
	}
	forwarderDetail := ""
	if forwarderOK {
		if doorwayStateChanging(forwarder.active) {
			transition := doorwayTransitionResult("namespace forwarder", doorway.forwarder, forwarder.active, "namespace forwarder")
			results = append(results, transition)
			if forwarder.enabled != systemctlEnabled {
				detail := fmt.Sprintf("namespace forwarder %s is not persistently enabled (%s)", doorway.forwarder, oneLine(forwarder.enabled))
				results = append(results, fail(classInfra, detail, transition.remediation))
			}
		} else if forwarder.enabled != systemctlEnabled || forwarder.active != systemctlActive {
			forwarderDetail = fmt.Sprintf("namespace forwarder %s is %s (%s); the agent has no proxy listener inside its namespace and its launch is refused", doorway.forwarder, oneLine(forwarder.active), oneLine(forwarder.enabled))
		}
	}
	if socketDetail != "" {
		details := []string{socketDetail}
		for _, detail := range []string{relayDetail, forwarderDetail} {
			if detail != "" {
				details = append(details, detail)
			}
		}
		remedy := doorwayInspectionRemedy
		if relayOK {
			remedy = doorwayRecoveryRemedy(doorway, doorwayUnitState{enabled, active}, doorwayUnitState{relayEnabled, relayState}, forwarder, env.port)
		} else if forwarderDetail != "" {
			// Repairing the socket requires a relay observation first, but
			// that does not hide an independently observed forwarder repair.
			details = []string{socketDetail}
			results = append(results, fail(classInfra, forwarderDetail, namespaceForwarderRemedy(doorway.forwarder, forwarder.enabled, forwarder.active, env.port)))
		}
		results = append(results, fail(classInfra, strings.Join(details, "; "), remedy))
	} else {
		if relayDetail != "" {
			results = append(results, fail(classInfra, relayDetail, doorwayRelayRemedy(relay, doorwayUnitState{relayEnabled, relayState})))
		}
		if forwarderDetail != "" {
			results = append(results, fail(classInfra, forwarderDetail, namespaceForwarderRemedy(doorway.forwarder, forwarder.enabled, forwarder.active, env.port)))
		}
	}
	return combineDoorwayResults(results)
}

// doorwayRelayRemedy leaves an independently healthy socket listening.
// systemd.socket(5) activates the relay on demand; systemctl(1) reset-failed
// clears the failed state and start limit so the next connection can activate it.
func doorwayRelayRemedy(unit string, state doorwayUnitState) string {
	var steps []string
	if state.enabled == systemctlMasked || state.enabled == systemctlMasked+"-runtime" {
		steps = append(steps, doorwayUnmaskCommand(unit, state.enabled))
	}
	if state.active == systemctlFailed {
		steps = append(steps, "systemctl reset-failed "+unit)
	}
	return strings.Join(steps, " && ")
}

// systemctl(1) defines these activity states as an in-progress unit change.
// A transition cannot establish health or justify interrupting the unit.
func doorwayStateChanging(active string) bool {
	switch active {
	case "activating", "deactivating", "reloading", "refreshing", "maintenance":
		return true
	}
	return false
}

func doorwayTransitionResult(kind, unit, active, subject string) doctorResult {
	return unknown(kind+" "+unit+" is "+active, "rerun the diagnostic after the "+subject+" finishes changing state")
}

type doorwayUnitState struct{ enabled, active string }

// doorwayRecoveryRemedy follows the install lifecycle: close the socket before
// stopping its relay so incoming connections cannot activate the relay again.
func doorwayRecoveryRemedy(doorway managedDoorway, socketState, relay, forwarder doorwayUnitState, port int) string {
	enabled, active, relayEnabled, relayState := socketState.enabled, socketState.active, relay.enabled, relay.active
	if forwarder.enabled == systemctlNotFound {
		return installRemedyForPort(port)
	}
	if doorwayStateChanging(relay.active) {
		return doorwayTransitionResult("managed doorway relay", doorway.relay, relay.active, "relay").remediation
	}
	if forwarder.enabled == "" || forwarder.active == "" {
		return doorwayInspectionRemedy
	}
	if doorwayStateChanging(forwarder.active) {
		return doorwayTransitionResult("namespace forwarder", doorway.forwarder, forwarder.active, "namespace forwarder").remediation
	}
	var steps []string
	if enabled == systemctlMasked || enabled == systemctlMasked+"-runtime" {
		steps = append(steps, doorwayUnmaskCommand(doorway.socket, enabled))
	}
	if relayEnabled == systemctlMasked || relayEnabled == systemctlMasked+"-runtime" {
		steps = append(steps, doorwayUnmaskCommand(doorway.relay, relayEnabled))
	}
	steps = append(steps, "systemctl stop "+doorway.socket, "systemctl stop "+doorway.relay)
	if active == systemctlFailed {
		steps = append(steps, "systemctl reset-failed "+doorway.socket)
	}
	if relayState == systemctlFailed {
		steps = append(steps, "systemctl reset-failed "+doorway.relay)
	}
	if enabled == systemctlEnabled {
		steps = append(steps, "systemctl start "+doorway.socket)
	} else {
		steps = append(steps, "systemctl enable --now "+doorway.socket)
	}
	// systemd.unit(5), Requires=: explicitly stopping the socket also stops
	// its dependent namespace forwarder. Starting the socket alone does not
	// restore that dependent, even when it was healthy at observation time.
	if forwarder.enabled == systemctlEnabled && forwarder.active == systemctlActive {
		steps = append(steps, "systemctl start "+doorway.forwarder)
	} else {
		steps = append(steps, namespaceForwarderRemedy(doorway.forwarder, forwarder.enabled, forwarder.active, port))
	}
	return strings.Join(steps, " && ")
}

// doorwayUnmaskCommand selects the configuration layer reported by systemd.
// systemctl(1) --runtime changes /run rather than the persistent /etc layer.
func doorwayUnmaskCommand(unit, enabled string) string {
	if enabled == systemctlMasked+"-runtime" {
		return "systemctl unmask --runtime " + unit
	}
	return "systemctl unmask " + unit
}

// namespaceForwarderRemedy names the commands that restore an in-namespace
// forwarder service for the state doctor observed.
func namespaceForwarderRemedy(unit, enabled, active string, port int) string {
	if enabled == systemctlNotFound {
		return "the unit is missing; " + installRemedyForPort(port)
	}
	var steps []string
	if enabled == systemctlMasked || enabled == systemctlMasked+"-runtime" {
		steps = append(steps, doorwayUnmaskCommand(unit, enabled))
	}
	if active == systemctlFailed {
		steps = append(steps, "systemctl reset-failed "+unit)
	}
	if enabled == systemctlEnabled {
		steps = append(steps, "systemctl restart "+unit)
	} else {
		steps = append(steps, "systemctl enable --now "+unit)
	}
	return strings.Join(steps, " && ")
}

// doctorResult is one check outcome. remediation is the operator's next step
// on a non-pass. The class is optional.
type doctorResult struct {
	status      string
	detail      string
	remediation string
	class       string
}

func pass(detail string) doctorResult { return doctorResult{status: statusPass, detail: detail} }

func fail(class, detail, remediation string) doctorResult {
	return doctorResult{status: statusFail, detail: detail, remediation: remediation, class: class}
}

func skip(detail, remediation string) doctorResult {
	return doctorResult{status: statusSkip, detail: detail, remediation: remediation}
}

// unknown returns an inconclusive result that must never count as a pass. An
// inconclusive probe is always attributed to infrastructure: doctor could not
// establish the fact, which is never a policy or proxy-compatibility verdict.
func unknown(detail, remediation string) doctorResult {
	return doctorResult{
		status:      statusUnknown,
		detail:      detail,
		remediation: remediation,
		class:       classInfra,
	}
}

func (env *doctorEnv) portRemedy(otherwise string) string {
	if _, hint := diagnosticPortHint(env.readFile, env.nftRulesPath, env.port); hint != "" {
		return hint
	}
	return otherwise
}

// unknownInfra returns an inconclusive infrastructure-attribution result.
func (env *doctorEnv) unknownInfra(detail string) doctorResult {
	return unknown(detail, env.portRemedy(rawEgressAttributionRemediation(env.port)))
}

type doctorCheck struct {
	n    int
	name string
	desc string
	fn   func(ctx context.Context, env *doctorEnv) doctorResult
}

func allDoctorChecks() []doctorCheck {
	return []doctorCheck{
		{1, "gateway_health", "TCP connection to the loopback proxy port", checkGatewayHealth},
		{2, "curl_through_proxy", "curl request with explicit proxy settings", checkCurlThroughProxy},
		{3, "python_through_proxy", "request using pipelock-python", checkPythonThroughProxy},
		{4, "node_through_proxy", "request using pipelock-node", checkNodeThroughProxy},
		{5, "dns_failure_clean", "DNS failures surface as a clean proxy error, not a hang", checkDNSFailure},
		{6, "raw_egress_blocked", "direct (proxy-bypassing) egress is blocked for the agent", checkRawEgressBlocked},
		{7, "managed_chain_structure", "managed nftables chain has the installed structure (a definite agent bypass is a FAIL)", checkManagedChainStructure},
		{8, "managed_doorway_sockets", "managed containment doorway sockets and namespace forwarders are active", checkManagedDoorwaySockets},
		{9, "filesystem_confinement", "contained-agent filesystem profile", checkFilesystemConfinement},
		{14, "runtime_socket_isolation", "managed wrappers and configured units specify runtime socket masks", checkRuntimeSocketIsolation},
	}
}

func checkRuntimeSocketIsolation(ctx context.Context, env *doctorEnv) doctorResult {
	if env.runtimeSocketProbe != nil {
		return env.runtimeSocketProbe(ctx, env)
	}
	return probeDoctorRuntimeSockets(ctx, env)
}

// filesystemProbeEnvForDoctor starts from the same defaults verify and
// contain run use, then applies doctor's live overrides. Display and the
// X server path stay on those defaults so an omitted display setting resolves
// the same socket for all three.
func filesystemProbeEnvForDoctor(env *doctorEnv) *probeEnv {
	probe := defaultProbeEnv()
	probe.standaloneDiagnostic = true
	if env == nil {
		return probe
	}
	probe.configPath = env.configPath
	probe.configDir = env.configDir
	probe.agentUserName = env.agentUserName
	probe.agentHome = env.agentHome
	probe.operatorUser = env.operatorUser
	probe.workspaceInvPath = env.workspaceInvPath
	probe.groupIDs = env.groupIDs
	probe.now = env.now
	probe.readFile = env.readFile
	probe.stat = env.stat
	probe.lookupUser = env.lookupUser
	probe.runCmd = env.runCmd
	probe.filesystemProbe = env.filesystemProbe
	probe.pipelockTarget = env.pipelockTarget
	probe.port = env.port
	probe.proxyUserName = env.proxyUserName
	return probe
}

func checkFilesystemConfinement(ctx context.Context, env *doctorEnv) doctorResult {
	status, detail := probeFilesystemConfinement(ctx, filesystemProbeEnvForDoctor(env))
	switch status {
	case statusPass:
		return pass(detail)
	case statusFilesystemOff:
		return doctorResult{status: statusFilesystemOff, detail: detail}
	case statusSkip:
		return skip(detail, "rerun "+verifyCommandForPort(env.port)+" on Linux as root")
	case statusUnknown:
		return unknown(detail, "rerun this check when pipelock.service is running")
	default:
		remedy := filesystemDoctorRemediation(detail)
		if strings.Contains(detail, "contained proxy doorway is not healthy") {
			remedy = env.portRemedy(remedy)
		}
		return fail(classInfra, detail, remedy)
	}
}

func filesystemDoctorRemediation(detail string) string {
	if strings.Contains(detail, "run this command through sudo from the operator account") {
		return "run this command through sudo from the operator account"
	}
	return "repair containment.filesystem.mode or the paths it binds"
}

func doctorChecksForEnv(env *doctorEnv) []doctorCheck {
	checks := allDoctorChecks()
	if env.configPath == "" {
		return checks
	}
	cfg, err := config.LoadForInspection(env.configPath)
	if err != nil {
		return checks
	}
	if cfg.Containment.Display.IsEnabled(true) && cfg.Containment.Display.EffectiveBackend() == "xvnc" {
		checks = append(checks, doctorCheck{10, "agent_display_rfb", "TigerVNC display RFB socket is available", checkDoctorDisplayRFB})
		checks = append(checks, doctorCheck{11, "viewer_service", "viewer socket is available to its operator", checkDoctorViewerService})
		checks = append(checks, doctorCheck{12, "viewer_rfb_access", "viewer RFB socket group is exact", checkDoctorViewerRFBAccess})
	}
	// Runs whenever the config loaded, independent of the configured
	// backend: a leftover legacy grant from a PRIOR install must still be
	// caught even if the operator has since switched away from xvnc.
	if env.agentHome != "" {
		checks = append(checks, doctorCheck{13, "legacy_viewer_acl", "obsolete agent-home viewer access is absent", checkDoctorLegacyViewerACL})
	}
	return checks
}

func checkDoctorLegacyViewerACL(ctx context.Context, env *doctorEnv) doctorResult {
	_, err := config.LoadForInspection(env.configPath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fail(classInfra, "viewer config: "+err.Error(), "check display viewer configuration")
	}
	lstat := env.lstat
	if lstat == nil {
		lstat = env.stat
	}
	if err := checkLegacyViewerACL(ctx, env.runCmd, lstat, env.agentHome, env.proxyUserName); err != nil {
		return fail(classInfra, err.Error(), installRemedyForPort(env.port))
	}
	return pass("obsolete agent-home viewer access is absent")
}

func checkDoctorDisplayRFB(_ context.Context, env *doctorEnv) doctorResult {
	install := &installEnv{stat: env.stat, lookPath: env.lookPath, platformFamily: env.platformFamily}
	if _, err := findXvnc(install); err != nil {
		return fail(classInfra, err.Error(), err.Error())
	}
	path := displayRFBPath(env.rfbSocketPath)
	mode := os.FileMode(0o600)
	if cfg, err := config.LoadForInspection(env.configPath); err == nil && viewerRFBEnabled(cfg.Containment.Display) {
		mode = 0o660
	}
	if env.lstat == nil {
		return fail(classInfra, "RFB socket lstat unavailable", installRemedyForPort(env.port))
	}
	if result := checkDisplayRuntime(env.lstat, env.readFile, env.lookupUser, env.displayTmpfilesPath, path, env.port); result.status != statusPass {
		return result
	}
	if err := checkDisplaySocket(env.lstat, path, mode); err != nil {
		if errors.Is(err, os.ErrPermission) {
			return unknown("inspect RFB socket: "+err.Error(), displayInspectionRootRemedy)
		}
		return fail(classInfra, "RFB socket missing or unsafe: "+err.Error(), "RFB socket missing; "+installRemedyForPort(env.port))
	}
	info, err := env.lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrPermission) {
			return unknown("inspect RFB socket: "+err.Error(), displayInspectionRootRemedy)
		}
		return fail(classInfra, "RFB socket: "+err.Error(), installRemedyForPort(env.port))
	}
	if env.lookupUser == nil {
		return fail(classInfra, "RFB owner lookup unavailable", installRemedyForPort(env.port))
	}
	agent, err := env.lookupUser(env.agentUserName)
	if err != nil {
		return fail(classInfra, "lookup RFB owner: "+err.Error(), installRemedyForPort(env.port))
	}
	uid, err := strconv.ParseUint(agent.Uid, 10, 32)
	if err != nil {
		return fail(classInfra, "parse RFB owner uid: "+err.Error(), installRemedyForPort(env.port))
	}
	ownerUID, ok := fileOwnerUID(info)
	if !ok || uint64(ownerUID) != uid {
		return fail(classInfra, "RFB socket is not owned by the contained agent uid", installRemedyForPort(env.port))
	}
	return pass(fmt.Sprintf("RFB socket is available with mode %04o", mode))
}

func doctorViewerProbeEnv(env *doctorEnv) *probeEnv {
	unitPath := env.displayUnitPath
	if unitPath == "" {
		unitPath = defaultDisplayUnitPath
	}
	return &probeEnv{port: env.port, configPath: env.configPath, displayUnitPath: unitPath, agentHome: env.agentHome, rfbSocketPath: env.rfbSocketPath, displayTmpfilesPath: env.displayTmpfilesPath, agentUserName: env.agentUserName, proxyUserName: env.proxyUserName, pipelockTarget: env.pipelockTarget, lookupUser: env.lookupUser, stat: env.stat, lstat: env.lstat, readFile: env.readFile, runCmd: env.runCmd}
}

func checkDoctorViewerService(ctx context.Context, env *doctorEnv) doctorResult {
	cfg, err := config.LoadForInspection(env.configPath)
	if err != nil {
		return fail(classInfra, "viewer config missing: "+err.Error(), "check display viewer configuration")
	}
	if !viewerRFBEnabled(cfg.Containment.Display) {
		status, detail := probeViewerService(ctx, doctorViewerProbeEnv(env))
		if status != statusPass {
			return fail(classInfra, detail, installRemedyForPort(env.port))
		}
		return pass(detail)
	}
	if env.lookPath != nil {
		if _, err := env.lookPath("setfacl"); err != nil {
			return fail(classInfra, "setfacl missing", "install acl")
		}
	}
	status, detail := probeViewerService(ctx, doctorViewerProbeEnv(env))
	if status != statusPass {
		return fail(classInfra, detail, installRemedyForPort(env.port))
	}
	return pass(detail)
}

func checkDoctorViewerRFBAccess(ctx context.Context, env *doctorEnv) doctorResult {
	status, detail := probeViewerRFBAccess(ctx, doctorViewerProbeEnv(env))
	if status != statusPass {
		return fail(classInfra, detail, "RFB access mismatch: "+installRemedyForPort(env.port))
	}
	return pass(detail)
}

// ---------------------------------------------------------------------------
// Shared check helpers
// ---------------------------------------------------------------------------

func rawEgressAttributionRemediation(port int) string {
	return "verify the managed nftables owner-match DROP counter is readable and increasing (`" + verifyCommandForPort(port) + "`)"
}

// sudoAgent prefixes a command so it runs as the contained agent. doctor is an
// operator/root diagnostic; root can sudo to the agent without a password.
func (env *doctorEnv) sudoAgent(args ...string) (string, []string) {
	return "sudo", append([]string{"-n", "-u", env.agentUserName, "--"}, args...)
}

// classifyAgentRun maps the generic sudo/agent failure modes to a skip result.
// Returns (result, true) when the run could not proceed and the caller should
// return that skip; (zero, false) when the command actually executed.
func classifyAgentRun(out string, err error, tool string, port int) (doctorResult, bool) {
	if err != nil {
		return skip(fmt.Sprintf("%s could not be launched: %v", tool, err), "re-run as root: sudo "+doctorCommandForPort(port)), true
	}
	if isSudoRefusal(out) {
		return skip("sudo refused without a password", "re-run as root: sudo "+doctorCommandForPort(port)), true
	}
	if isSudoUserMissing(out) {
		return skip(fmt.Sprintf("agent user %q is not present", "pipelock-agent"), "run `"+installCommandForPort(port)+"` first"), true
	}
	return doctorResult{}, false
}

// curlProxyArgs builds an explicit through-the-proxy curl invocation. Explicit
// --proxy/--cacert (rather than relying on env) makes the check definitive:
// success means the proxy + CA path itself works, independent of env plumbing.
func (env *doctorEnv) curlProxyArgs(url string) []string {
	return env.curlProxyArgsWithWriteOut(url, "%{http_code}")
}

// curlProxyArgsWithWriteOut builds the explicit proxy curl command with the
// requested curl write-out signal.
func (env *doctorEnv) curlProxyArgsWithWriteOut(url, writeOut string) []string {
	curl := env.curlPath
	if curl == "" {
		curl = defaultCurlPath
	}
	return []string{
		curl,
		"--proxy", proxyURLFor(env.port),
		"--cacert", env.caBundlePath,
		"--connect-timeout", curlConnectTimeout,
		"--max-time", curlMaxTime,
		"-sS",
		"-o", "/dev/null",
		"-w", writeOut,
		url,
	}
}

// Some curl versions reject a missing CA file while reading their options.
// Exit 2 covers other startup errors too, so require the option's name.
func (env *doctorEnv) curlBundleRemedy(out string, code int) string {
	if code == 77 || (code == 2 && strings.Contains(out, "--cacert")) {
		return "check that the agent can read a valid CA bundle at " + env.caBundlePath + ". To rebuild it, run pipelock contain ca-refresh"
	}
	return ""
}

// trailingHTTPCode extracts curl's `-w %{http_code}` value, which is the last
// whitespace-separated token (sudo/PAM warnings merged from stderr can precede
// it). Returns (code, true) when a numeric code is present.
func trailingHTTPCode(out string) (int, bool) {
	fields := strings.Fields(oneLine(out))
	if len(fields) == 0 {
		return 0, false
	}
	code, err := strconv.Atoi(fields[len(fields)-1])
	if err != nil {
		return 0, false
	}
	return code, true
}

func is2xx3xx(code int) bool { return code >= 200 && code < 400 }

// Show the built-in URL in full. A custom probe can carry private data in
// the path or query, so identify its destination and point back to --url.
func (env *doctorEnv) probeDestination() string {
	if env.canaryURL == canaryURL {
		return canaryURL
	}
	return destination.RedactURLContent(env.canaryURL, false) + " (see --url)"
}

// A client status alone doesn't identify who sent the response. A failed
// CONNECT can likewise look the same to the client for a policy refusal and
// an upstream connection error. Keep the failure without guessing its cause.
func (env *doctorEnv) clientProbeResult(tool, route, out string, code int) doctorResult {
	if code != 0 {
		return fail(classNone,
			fmt.Sprintf("%s request failed (exit %d): %s", tool, code, oneLine(out)),
			"check the URL and gateway health (check 1). Look in the Pipelock logs for "+env.probeDestination()+". For HTTPS, also check certificate trust")
	}
	status, ok := trailingHTTPCode(out)
	// Some servers send codes above 599. The client still received a response.
	if !ok || status < 100 || status > 999 {
		output := oneLine(out)
		if output == "" {
			output = "no output"
		}
		return fail(classInfra, fmt.Sprintf("%s produced no valid HTTP status code: %s", tool, output),
			"check the client installation and its output, then rerun the check")
	}
	if !is2xx3xx(status) {
		return fail(classNone, fmt.Sprintf("%s received HTTP %d", tool, status),
			"check Pipelock logs for a matching decision on "+env.probeDestination()+". Confirm the requested URL should return HTTP 2xx or 3xx")
	}
	return pass(fmt.Sprintf("HTTP %d via %s", status, route))
}

// ---------------------------------------------------------------------------
// Check 1: gateway health
// ---------------------------------------------------------------------------

func checkGatewayHealth(ctx context.Context, env *doctorEnv) doctorResult {
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(env.port))
	conn, err := env.dialCtx(ctx, "tcp", addr, probeDialTimeout)
	if err != nil {
		return fail(classInfra,
			fmt.Sprintf("could not connect to the proxy port at %s: %v", addr, err),
			env.portRemedy("inspect `systemctl status pipelock`, then run `"+verifyCommandForPort(env.port)+"` after restoring the service"))
	}
	_ = conn.Close()
	return pass(fmt.Sprintf("TCP connection to %s succeeded. This check does not identify the service.", addr))
}

// ---------------------------------------------------------------------------
// Check 2: curl through proxy
// ---------------------------------------------------------------------------

func checkCurlThroughProxy(ctx context.Context, env *doctorEnv) doctorResult {
	if res, disabled := checkDisabledForwardProxy(env); disabled {
		return res
	}
	name, args := env.sudoAgent(env.curlProxyArgs(env.canaryURL)...)
	out, code, err := env.runCmd(ctx, name, args...)
	if res, done := classifyAgentRun(out, err, "curl", env.port); done {
		return res
	}
	if isSudoTargetCommandMissing(out) {
		return skip("curl not available for the agent", "install curl on the host")
	}
	if code == 60 {
		return fail(classInfra,
			fmt.Sprintf("curl could not verify the TLS certificate (exit 60): %s", oneLine(out)),
			"check the certificate for "+env.probeDestination()+" and the trusted CA bundle. If the Pipelock CA changed, run pipelock contain ca-refresh")
	}
	if remedy := env.curlBundleRemedy(out, code); remedy != "" {
		return fail(classInfra,
			fmt.Sprintf("curl could not read the CA bundle (exit %d): %s", code, oneLine(out)), remedy)
	}
	return env.clientProbeResult("curl", "the proxy", out, code)
}

// ---------------------------------------------------------------------------
// Check 3: python through proxy (via the pipelock-python wrapper)
// ---------------------------------------------------------------------------

// pythonProbeScript prefers the requests library so the check actually
// exercises REQUESTS_CA_BUNDLE (requests/certifi), which urllib ignores. It
// falls back to urllib (which honors SSL_CERT_FILE) when requests is absent.
const pythonProbeScript = `import sys
url = sys.argv[1]
try:
    import requests
    sys.stdout.write(str(requests.get(url, timeout=5).status_code))
except ImportError:
    import urllib.request
    resp = urllib.request.urlopen(url, timeout=5)
    sys.stdout.write(str(getattr(resp, "status", 0) or resp.getcode()))
`

func checkPythonThroughProxy(ctx context.Context, env *doctorEnv) doctorResult {
	if res, disabled := checkDisabledForwardProxy(env); disabled {
		return res
	}
	wrapper := filepath.Join(env.wrapperDir, "pipelock-python")
	name, args := env.sudoAgent(wrapper, "-c", pythonProbeScript, env.canaryURL)
	out, code, err := env.runCmd(ctx, name, args...)
	if res, done := classifyAgentRun(out, err, "python", env.port); done {
		return res
	}
	if code == 127 || isSudoTargetCommandMissing(out) {
		return skip("python3 (or the pipelock-python wrapper) is not installed", "install python3, then re-run")
	}
	// A traceback from the wrapper can fill several screens after oneLine
	// joins the stack frames. Keep the exception that explains the failure.
	if code != 0 && strings.Contains(out, "Traceback (most recent call last):") {
		out = strings.TrimSpace(out)
		out = out[strings.LastIndexByte(out, '\n')+1:]
	}
	return env.clientProbeResult("python", "the pipelock-python wrapper", out, code)
}

// ---------------------------------------------------------------------------
// Check 4: node through proxy (via the pipelock-node wrapper + undici shim)
// ---------------------------------------------------------------------------

const nodeProbeScript = "(async()=>{try{" +
	"const u=process.argv[process.argv.length-1];" +
	"const r=await fetch(u);" +
	"process.stdout.write(String(r.status));process.exit(0);" +
	"}catch(e){process.stderr.write(String((e&&e.message)||e));process.exit(1);}})()"

func checkNodeThroughProxy(ctx context.Context, env *doctorEnv) doctorResult {
	if res, disabled := checkDisabledForwardProxy(env); disabled {
		return res
	}
	// The shim is what makes node's fetch() honor HTTPS_PROXY; surface a clear
	// remediation if it is missing rather than letting node fail on --require.
	if _, err := env.stat(env.undiciShimPath); err != nil {
		return skip(fmt.Sprintf("undici shim missing at %s", env.undiciShimPath), "re-run `"+installCommandForPort(env.port)+"` to write the shim")
	}
	wrapper := filepath.Join(env.wrapperDir, "pipelock-node")
	name, args := env.sudoAgent(wrapper, "-e", nodeProbeScript, env.canaryURL)
	out, code, err := env.runCmd(ctx, name, args...)
	if res, done := classifyAgentRun(out, err, "node", env.port); done {
		return res
	}
	if code == 127 || isSudoTargetCommandMissing(out) {
		return skip("node (or the pipelock-node wrapper) is not installed", "install node, then re-run")
	}
	return env.clientProbeResult("node", "the pipelock-node wrapper", out, code)
}

// ---------------------------------------------------------------------------
// Check 5: DNS-failure behavior
// ---------------------------------------------------------------------------

// dnsFailureHost is a name guaranteed not to resolve (RFC 6761 reserves
// .invalid). A request to it through the proxy must produce a clean, bounded
// error — not a hang, and not a success (which would mean a bogus host
// resolved or the agent bypassed the proxy).
const dnsFailureHost = "pipelock-doctor-nonexistent.invalid"

// checkDNSFailure checks for a bounded CONNECT failure attributable to the
// proxy's DNS check or upstream dial.
func checkDNSFailure(ctx context.Context, env *doctorEnv) doctorResult {
	if res, disabled := checkDisabledForwardProxy(env); disabled {
		return res
	}
	// Curl's write-out header fields describe the origin response. Dump the
	// CONNECT headers and cross-check them against the CONNECT status.
	curlArgs := env.curlProxyArgsWithWriteOut("https://"+dnsFailureHost+"/", "%{http_connect}")
	name, args := env.sudoAgent(append(curlArgs, "--dump-header", "-")...)
	out, code, err := env.runCmd(ctx, name, args...)
	if res, done := classifyAgentRun(out, err, "curl", env.port); done {
		return res
	}
	if isSudoTargetCommandMissing(out) {
		return skip("curl not available for the agent", "install curl on the host")
	}
	// The write-out value is on its own line. A trailing number in a
	// header or diagnostic cannot stand in for it when output is truncated.
	lastLine := strings.TrimSpace(out)
	lastLine = lastLine[strings.LastIndexByte(lastLine, '\n')+1:]
	connectCode, statusErr := strconv.Atoi(lastLine)
	ok := statusErr == nil
	if code == 0 && ok && connectCode == http.StatusOK {
		return fail(classInfra,
			fmt.Sprintf("an unresolvable host completed proxy CONNECT with HTTP %d. A bogus name resolved or DNS was intercepted", connectCode),
			"investigate DNS interception / captive portal; the agent should never reach "+dnsFailureHost)
	}
	headers := connectResponseHeaders(out, connectCode)
	reasons, layers := headers.Values(blockreason.HeaderReason), headers.Values(blockreason.HeaderLayer)
	reason, layer := blockreason.Reason(headers.Get(blockreason.HeaderReason)), headers.Get(blockreason.HeaderLayer)
	if code != 0 && headers != nil {
		switch {
		case connectCode == http.StatusForbidden && len(reasons) == 1 && reason == blockreason.SSRFPrivateIP &&
			len(layers) == 1 && layer == scanner.ScannerSSRF:
			return pass(fmt.Sprintf("proxy CONNECT returned HTTP %d for the unresolvable host (block reason %s, curl exit %d)", connectCode, reason, code))
		case connectCode == http.StatusBadGateway && len(reasons) == 0 && len(layers) == 0:
			return pass(fmt.Sprintf("proxy CONNECT returned HTTP %d for the unresolvable host (upstream dial failed, curl exit %d)", connectCode, code))
		}
	}
	remedy := dnsFailureRemedy(reason, layer)
	observedReason := string(reason)
	if headers == nil {
		observedReason = "unavailable"
		if advice := env.curlBundleRemedy(out, code); advice != "" {
			remedy = advice
		}
	} else if len(reasons) == 0 {
		observedReason = "none"
	}
	return unknown(
		fmt.Sprintf("DNS-failure probe was inconclusive (curl exit %d, proxy CONNECT status %s, block reason %q, layer %q)",
			code, formatObservedHTTPCode(connectCode, ok), observedReason, layer),
		remedy)
}

// connectResponseHeaders reads the first response block (CONNECT), skipping
// diagnostics that sudo or curl wrote before it. Later headers belong to a
// different response and cannot establish why CONNECT failed.
func connectResponseHeaders(out string, connectCode int) http.Header {
	reader := textproto.NewReader(bufio.NewReader(strings.NewReader(out)))
	for {
		line, err := reader.ReadLine()
		if err != nil {
			return nil
		}
		if !strings.HasPrefix(line, "HTTP/") {
			continue
		}
		fields := strings.Fields(line)
		_, _, validVersion := http.ParseHTTPVersion(fields[0])
		if !validVersion || len(fields) < 2 || fields[1] != strconv.Itoa(connectCode) {
			return nil
		}
		headers, err := reader.ReadMIMEHeader()
		if err != nil {
			return nil
		}
		return http.Header(headers)
	}
}

func dnsFailureRemedy(reason blockreason.Reason, layer string) string {
	// Older proxies used parse_error for allowlist refusals.
	if reason == blockreason.DomainNotAllowed || (reason == blockreason.ParseError && layer == scanner.ScannerAllowlist) {
		return "the strict-mode allowlist stopped the probe before DNS. Check api_allowlist or disregard this check while the probe host is blocked"
	}
	switch reason {
	case blockreason.ConnectPortNotAllowed:
		return "the probe requires port 443 in forward_proxy.connect_ports. Add 443 if intended, or disregard this check while the port is blocked"
	case blockreason.DomainBlocklist:
		return "the domain blocklist stopped the probe before DNS. Check fetch_proxy.monitoring.blocklist or disregard this check while the probe host is blocked"
	case blockreason.KillSwitchActive:
		return "the kill switch is active. Rerun this check when normal proxy operation resumes"
	case blockreason.RateLimit:
		if layer == "tunnel_capacity" {
			return "the proxy reached tunnel capacity. Retry when fewer tunnels are active"
		}
		return "the proxy rate limit stopped the probe. Retry when the limit clears"
	case blockreason.PatternUnavailable:
		return "the scanner was unavailable. Check the proxy logs for scanner errors and retry once it is healthy"
	}
	return "confirm the proxy is healthy, then inspect Pipelock logs for the " + dnsFailureHost + " probe"
}

// Attribute disabled forwarding only to a successfully inspected effective
// config. CONNECT 405 alone can come from a different proxy or endpoint.
func checkDisabledForwardProxy(env *doctorEnv) (doctorResult, bool) {
	cfg, err := config.LoadForInspection(env.configPath)
	if err != nil || cfg.ForwardProxy.Enabled {
		return doctorResult{}, false
	}
	return fail(classInfra,
		"managed config disables forwarding; contained clients require CONNECT and absolute-URI requests",
		"set forward_proxy.enabled: true in "+env.configPath+" and "+installRemedyForPort(env.port)+", then rerun `"+doctorCommandForPort(env.port)+"`"), true
}

// formatObservedHTTPCode renders a parsed status or an explicit parse failure.
func formatObservedHTTPCode(code int, ok bool) string {
	if !ok {
		return "unparseable"
	}
	return strconv.Itoa(code)
}

// ---------------------------------------------------------------------------
// Check 6: raw-egress diagnostics
// ---------------------------------------------------------------------------

// checkManagedChainStructure independently observes the live managed chain.
// A structurally clean result is only a qualified pass: packet enforcement is
// established exclusively by check 6's direct-egress canary.
func checkManagedChainStructure(ctx context.Context, env *doctorEnv) doctorResult {
	if env.chainStructure == nil {
		return env.unknownInfra("managed chain structure reader is unavailable")
	}
	return env.chainStructure(ctx)
}

func checkManagedDoorwaySockets(ctx context.Context, env *doctorEnv) doctorResult {
	if env.doorwaySockets == nil {
		return env.unknownInfra("managed doorway socket inspection is unavailable")
	}
	return env.doorwaySockets(ctx)
}

// curlDirectArgs builds the bounded DNS-free direct-egress probe.
func (env *doctorEnv) curlDirectArgs() []string {
	return curlDirectCanaryArgsFor(env.curlPath)
}

// checkRawEgressBlocked requires probe-specific time_connect evidence plus a
// positive DROP-counter delta before a dial-level curl failure can pass;
// completed dials and post-connect failures always fail closed.
func checkRawEgressBlocked(ctx context.Context, env *doctorEnv) doctorResult {
	var before uint64
	var beforeErr error
	if env.dropCounter != nil {
		before, beforeErr = env.dropCounter(ctx)
	}

	name, args := env.sudoAgent(env.curlDirectArgs()...)
	out, code, err := env.runCmd(ctx, name, args...)
	if res, done := classifyAgentRun(out, err, "curl", env.port); done {
		return res
	}
	if isSudoTargetCommandMissing(out) {
		return skip("curl not available for the agent", "install curl on the host")
	}
	if rule, ok := definiteContainmentBypassRule(beforeErr); ok {
		return fail(classInfra,
			fmt.Sprintf(containmentBypassDetailFormat, rule),
			"remove the offending nftables rule and "+installRemedyForPort(env.port))
	}
	if code == 0 {
		httpCode, ok := trailingHTTPCode(out)
		detail := "agent completed a direct HTTP request, bypassing the proxy"
		if ok {
			detail = fmt.Sprintf("CONTAINMENT HOLE: agent reached %s directly (HTTP %d), bypassing the proxy", directEgressCanaryURL, httpCode)
		}
		return fail(classInfra, detail,
			"the nftables owner-match egress rule is missing or broken; run `"+verifyCommandForPort(env.port)+"` and re-install")
	}
	dialCompletion := parseDirectCurlDialCompletion(out)
	outcome, after, afterErr := classifyDirectEgressAttribution(code, dialCompletion, env.dropCounter != nil, before, beforeErr, func() (uint64, error) {
		return env.dropCounter(ctx)
	})
	switch outcome {
	case egressAttrFailPostConnect:
		return fail(classInfra,
			fmt.Sprintf("CONTAINMENT HOLE: direct egress reached the network before curl failed (exit %d): %s", code, oneLine(out)),
			"verify the nftables owner-match drop is present (`"+verifyCommandForPort(env.port)+"`); a post-connect error means the outbound dial escaped containment")
	case egressAttrUnknownDialCompletion:
		return env.unknownInfra(fmt.Sprintf("direct egress curl failed (exit %d), but probe-specific time_connect was missing or unparseable; refusing to claim containment", code))
	case egressAttrUnknownNoCounter:
		return env.unknownInfra(fmt.Sprintf("direct egress curl failed (exit %d), but no DROP counter reader is available; containment attribution is inconclusive", code))
	case egressAttrUnknownBeforeErr:
		return env.unknownInfra(fmt.Sprintf("direct egress curl failed (exit %d), but reading the DROP counter before the probe failed: %v", code, beforeErr))
	case egressAttrUnknownAfterErr:
		return env.unknownInfra(fmt.Sprintf("direct egress curl failed (exit %d), but reading the DROP counter after the probe failed: %v", code, afterErr))
	case egressAttrUnknownNoDelta:
		return env.unknownInfra(fmt.Sprintf("direct egress curl failed (exit %d), but the managed DROP counter did not increase (%d -> %d)", code, before, after))
	case egressAttrUnknownUnexpectedExit:
		return env.unknownInfra(fmt.Sprintf("direct egress curl failed with unexpected exit %d despite a counter delta; the DNS-free HTTP canary expected a connect refusal or timeout", code))
	case egressAttrPass:
		return doctorResult{
			status: statusPass,
			detail: fmt.Sprintf("direct egress dial did not complete (curl exit %d, time_connect=0) and managed nftables DROP counter increased (%d -> %d); proxy-unaware tools fail here", code, before, after),
			remediation: "for tools that ignore proxy settings, use pipelock-curl, pipelock-python or pipelock-node where applicable. " +
				"For tools that honor HTTPS_PROXY, set HTTPS_PROXY=" + proxyURLFor(env.port),
			class: classProxyCompat,
		}
	default:
		// Fail closed: an unhandled attribution outcome must never claim PASS.
		return env.unknownInfra(fmt.Sprintf("unexpected direct-egress attribution outcome %d (exit %d); refusing to claim containment", outcome, code))
	}
}

// ---------------------------------------------------------------------------
// Command wiring + runner
// ---------------------------------------------------------------------------

type doctorOpts struct {
	jsonOutput bool
	port       int
	url        string
}

// doctorCmd builds the live containment-diagnostics command.
func doctorCmd() *cobra.Command {
	var opts doctorOpts

	cmd := &cobra.Command{
		Use:   "doctor",
		Short: "Live self-test of the contained agent's runtime contract",
		Long: `Run live checks of proxy connectivity, direct egress restrictions and
the tools available to the contained agent. Run as root so doctor can
run client checks as the agent.
The filesystem check reports unknown if it cannot confirm pipelock.service
is running. Connecting through the managed socket could start a stopped proxy.

Checks 2–4 report the HTTP status or client error. A failed request alone
doesn't tell you whether Pipelock blocked it or the tool ignored the proxy.
Compare the result with Pipelock logs for the same request. When the cause
is unclear, doctor omits the class and still reports the failure.

Exit codes:
  0  All checks passed.
  1  At least one check failed.
  2  Incomplete (a check was skipped or inconclusive).`,
		SilenceUsage:  true,
		SilenceErrors: true,
		Args:          cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := validatePort(opts.port); err != nil {
				return cliutil.ExitCodeError(cliutil.ExitConfig, err)
			}
			env := doctorEnvFactory()
			env.port = opts.port
			if opts.url != "" {
				env.canaryURL = opts.url
			}
			return runDoctor(cmd, env, opts)
		},
	}

	cmd.Flags().BoolVar(&opts.jsonOutput, "json", false, "emit newline-delimited JSON instead of text")
	cmd.Flags().IntVar(&opts.port, "port", defaultProxyPort, "pipelock proxy port to test on loopback")
	cmd.Flags().StringVar(&opts.url, "url", canaryURL, "allowed canary URL the agent should be able to reach")

	return cmd
}

// doctorRecord is one JSON record per check in --json output.
type doctorRecord struct {
	Check       int    `json:"check"`
	Name        string `json:"name"`
	Status      string `json:"status"`
	Detail      string `json:"detail,omitempty"`
	Remediation string `json:"remediation,omitempty"`
	Class       string `json:"class,omitempty"`
}

// runDoctor executes all checks, writes fail-closed output, and returns the
// aggregate CLI exit contract.
func runDoctor(cmd *cobra.Command, env *doctorEnv, opts doctorOpts) error {
	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}

	w := cmd.OutOrStdout()
	var textWriter *errorTrackingWriter
	if !opts.jsonOutput {
		textWriter = &errorTrackingWriter{w: w}
		w = textWriter
	}
	enc := json.NewEncoder(w)

	if !opts.jsonOutput {
		_, _ = fmt.Fprintln(w, "pipelock contain doctor")
		if err := textWriter.Err(); err != nil {
			return fmt.Errorf("writing doctor header: %w", err)
		}
	}

	var passN, failN, skipN, unknownN, offN int
	checks := doctorChecksForEnv(env)
	for _, c := range checks {
		res := c.fn(ctx, env)
		switch res.status {
		case statusPass:
			passN++
		case statusFail:
			failN++
		case statusSkip:
			skipN++
		case statusUnknown:
			unknownN++
		case statusFilesystemOff:
			offN++
		default:
			failN++
			res.detail = fmt.Sprintf("invalid status %q (detail: %s)", res.status, res.detail)
			res.status = statusFail
		}

		if opts.jsonOutput {
			if err := enc.Encode(doctorRecord{
				Check:       c.n,
				Name:        c.name,
				Status:      res.status,
				Detail:      res.detail,
				Remediation: res.remediation,
				Class:       res.class,
			}); err != nil {
				return fmt.Errorf("encoding check %d JSON: %w", c.n, err)
			}
			continue
		}
		writeDoctorLine(w, c, res)
		if err := textWriter.Err(); err != nil {
			return fmt.Errorf("writing check %d text: %w", c.n, err)
		}
	}

	exitCode := cliutil.ExitOK
	switch {
	case failN > 0:
		exitCode = cliutil.ExitGeneral
	case skipN > 0 || unknownN > 0:
		exitCode = cliutil.ExitConfig
	}

	if opts.jsonOutput {
		if err := enc.Encode(aggregateRecord{Aggregate: aggregateBody{
			Pass:     passN,
			Fail:     failN,
			Skip:     skipN,
			Unknown:  unknownN,
			Off:      offN,
			Total:    len(checks),
			ExitCode: exitCode,
		}}); err != nil {
			return fmt.Errorf("encoding aggregate JSON: %w", err)
		}
	} else {
		_, _ = fmt.Fprint(w, formatContainAggregate(passN, failN, skipN, unknownN, offN, exitCode))
		printEvidencePaths(w)
		if err := textWriter.Err(); err != nil {
			return fmt.Errorf("writing doctor aggregate: %w", err)
		}
	}

	if exitCode == cliutil.ExitOK {
		return nil
	}
	if failN > 0 {
		return cliutil.ExitCodeError(exitCode, fmt.Errorf("%d check(s) failed", failN))
	}
	if unknownN > 0 {
		return cliutil.ExitCodeError(exitCode, fmt.Errorf("%d check(s) inconclusive; diagnosis incomplete", unknownN))
	}
	return cliutil.ExitCodeError(exitCode, fmt.Errorf("%d check(s) skipped; diagnosis incomplete", skipN))
}

// writeDoctorLine renders one check outcome in text mode, including the
// remediation + block class on a non-pass.
func writeDoctorLine(w io.Writer, c doctorCheck, res doctorResult) {
	tag := "[PASS]"
	switch res.status {
	case statusFail:
		tag = "[FAIL]"
	case statusSkip:
		tag = "[SKIP]"
	case statusUnknown:
		tag = "[UNKNOWN]"
	case statusFilesystemOff:
		tag = "[OFF]"
	}
	line := fmt.Sprintf("  %s check %d: %s", tag, c.n, c.desc)
	if res.detail != "" {
		line += " — " + res.detail
	}
	_, _ = fmt.Fprintln(w, line)
	if res.remediation != "" {
		if res.class != "" {
			_, _ = fmt.Fprintf(w, "          ↳ [%s] %s\n", res.class, res.remediation)
		} else {
			_, _ = fmt.Fprintf(w, "          ↳ %s\n", res.remediation)
		}
	}
}

// printEvidencePaths emits the resolved evidence/receipts paths after the
// doctor result summary. Operators running doctor are typically debugging
// containment and need to know where to find audit logs and receipts.
func printEvidencePaths(w io.Writer) {
	// Use the same default paths from the install env so there is a single
	// source of truth for the filesystem layout.
	_, _ = fmt.Fprintln(w, "Evidence paths:")
	_, _ = fmt.Fprintf(w, "  logs:     %s\n", filepath.Join(defaultDataDir, "logs"))
	_, _ = fmt.Fprintf(w, "  receipts: %s\n", filepath.Join(defaultDataDir, "recorder"))
}
