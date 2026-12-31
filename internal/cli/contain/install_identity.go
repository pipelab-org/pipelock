// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package contain

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/luckyPipewrench/pipelock/internal/serviceenv"
)

// A daemon reload changes the next start, not the credentials of the current
// process. Neither identity can be inferred from files in the data directory.
type systemProxyIdentity struct {
	configured string
	runningUID string
}

func readSystemProxyIdentity(ctx context.Context, env *installEnv, reloaded bool) (systemProxyIdentity, error) {
	var id systemProxyIdentity
	out, code, err := env.runCmd(ctx, "systemctl", "show", "--all",
		"--property=Id,LoadState,NeedDaemonReload,ActiveState,User,MainPID", defaultServiceName)
	if err != nil {
		return id, fmt.Errorf("query system service: %w", err)
	}
	fields := parseSystemdShow(out)
	// systemctl can exit nonzero for an absent unit. A failed query alone
	// does not establish that this is a new installation.
	if fields["Id"] != defaultServiceName {
		return id, errors.New("cannot identify the system pipelock.service unit")
	}
	missing := fields["LoadState"] == "not-found"
	switch fields["NeedDaemonReload"] {
	case "yes":
		// Reload before trusting an absence. As in serviceenv, a generator
		// can touch a unit directory just after reload, even for a name
		// with no definition. Never use a stale loaded account.
		if !missing || !reloaded {
			return id, serviceenv.ErrStaleDefinitions
		}
	case "no":
	default:
		return id, errors.New("cannot confirm whether systemd has loaded the current proxy unit")
	}
	active, stable := installUnitActive(fields["ActiveState"])
	if !stable {
		return id, errors.New("system pipelock.service state is unresolved. Retry when it is running or stopped")
	}
	if missing && !active && (fields["MainPID"] == "" || fields["MainPID"] == "0") {
		return id, nil
	}
	account, ok := fields["User"]
	if code != 0 || fields["LoadState"] != "loaded" || !ok || fields["NeedDaemonReload"] != "no" {
		return id, errors.New("cannot confirm the configured account for system pipelock.service")
	}
	// A system service without User= runs as root.
	if account == "" {
		account = "root"
	}
	id.configured = account
	if !active && fields["MainPID"] == "0" {
		return id, nil
	}
	pid, err := systemdMainPID(fields["MainPID"])
	if err != nil {
		return id, fmt.Errorf("cannot identify running system service: %w", err)
	}
	status, err := env.readFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return id, fmt.Errorf("read running system service identity: %w", err)
	}
	uid, err := effectiveUIDFromProcStatus(status)
	if err != nil {
		return id, fmt.Errorf("resolve running system service identity: %w", err)
	}
	id.runningUID = strconv.Itoa(uid)
	return id, nil
}

func installAccountUID(env *installEnv, name string) string {
	if name == "root" {
		return "0"
	}
	if uid, err := strconv.ParseUint(name, 10, 32); err == nil {
		return strconv.FormatUint(uid, 10)
	}
	if account, err := env.lookupUser(name); err == nil {
		return account.Uid
	}
	return ""
}

func sameInstallAccount(env *installEnv, left, right string) bool {
	if left == "" || right == "" {
		return false
	}
	if left == right {
		return true
	}
	uid := installAccountUID(env, left)
	return uid != "" && uid == installAccountUID(env, right)
}

func requireProxyReplacement(env *installEnv, opts installOpts, account string) error {
	if sameInstallAccount(env, account, env.proxyUserName) {
		return nil
	}
	for _, expected := range opts.replaceProxyUsers {
		if sameInstallAccount(env, account, expected) {
			return nil
		}
	}
	// Prefer a safe account name, or a numeric ID for other systemd names.
	if !containUsernamePattern.MatchString(account) {
		uid := installAccountUID(env, account)
		if uid == "" {
			return fmt.Errorf("cannot resolve system service account %q", account)
		}
		account = uid
	}
	return fmt.Errorf("to replace system service account %s with %s, pass --replace-proxy-user %s", account, env.proxyUserName, account)
}

func checkSystemProxyChange(ctx context.Context, env *installEnv, opts installOpts, announce bool) error {
	id, err := readSystemProxyIdentity(ctx, env, false)
	if errors.Is(err, serviceenv.ErrStaleDefinitions) && !opts.dryRun {
		err = withReloadedUnits(ctx, env, func() error {
			var readErr error
			id, readErr = readSystemProxyIdentity(ctx, env, true)
			return readErr
		})
	}
	env.newSystemService = err == nil && id.configured == ""
	if err != nil {
		if opts.dryRun {
			_, _ = fmt.Fprintf(env.out, "  [DEFERRED] %v. Setup must confirm the system service account before making changes.\n", err)
			return nil
		}
		return err
	}
	if id.configured == "" {
		return nil
	}
	configuredChange := !sameInstallAccount(env, id.configured, env.proxyUserName)
	runningChange := id.runningUID != "" && !sameInstallAccount(env, id.runningUID, env.proxyUserName)
	if !configuredChange && !runningChange {
		return nil
	}
	if announce {
		state := "stopped"
		if id.runningUID != "" {
			state = "running as UID " + id.runningUID
		}
		_, _ = fmt.Fprintf(env.out, "  System service is %s. The configured account is %q. Setup will start it as %s.\n", state, id.configured, env.proxyUserName)
	}
	var required error
	if configuredChange {
		required = requireProxyReplacement(env, opts, id.configured)
	}
	if runningChange && !sameInstallAccount(env, id.runningUID, id.configured) {
		required = errors.Join(required, requireProxyReplacement(env, opts, id.runningUID))
	}
	if required == nil && !opts.dryRun {
		env.serviceIdentityChanged = true
	}
	return proxyChangeResult(env, opts.dryRun, required)
}

// Mark each missing permission in the preview, including combined changes.
func proxyChangeResult(env *installEnv, dryRun bool, required error) error {
	if dryRun && required != nil {
		for line := range strings.SplitSeq(required.Error(), "\n") {
			_, _ = fmt.Fprintf(env.out, "  [REQUIRED] %s\n", line)
		}
		return nil
	}
	return required
}
