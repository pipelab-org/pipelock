// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package contain

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/luckyPipewrench/pipelock/internal/cliutil"
)

type userProxy struct {
	listen  string
	enabled bool
}

func userProxyState(ctx context.Context, env *installEnv) (pid int, active bool) {
	if env.operatorUser == "" || !operatorManagerActive(ctx, env) {
		return 0, false
	}
	out, code, err := env.runCmd(ctx, "systemctl", "--user", "-M", env.operatorUser+"@.host", "show", "--property=ActiveState,MainPID", "pipelock")
	fields := parseSystemdShow(out)
	active, known := installUnitActive(fields["ActiveState"])
	if err != nil || !known || (active && code != 0) {
		_, _ = fmt.Fprintf(env.out, "  [WARN] Could not confirm the user service state for %s. Leaving it alone.\n", env.operatorUser)
		return 0, false
	}
	// An unavailable PID prevents inspection but doesn't make the unit inactive.
	pid, _ = systemdMainPID(fields["MainPID"])
	return pid, active
}

// Check the login unit without starting the user's service manager. Taking
// its address and stopping its process are two independent decisions.
func checkUserProxyChange(ctx context.Context, env *installEnv, opts installOpts, announce bool) error {
	if env.operatorUser == "" {
		return nil
	}
	operator, err := env.lookupUser(env.operatorUser)
	var proxy userProxy
	if err == nil {
		proxy, err = env.readUserProxy(operator.HomeDir)
	}
	managed := env.plannedProxyListen
	if managed == "" {
		managed = systemdListenAddress("127.0.0.1", env.proxyPort)
	}
	managed = strings.TrimSpace(managed)
	address, known := cliutil.LocalListenerConflict(strings.TrimSpace(proxy.listen), managed)
	var required error
	if err != nil || (proxy.listen != "" && !known) {
		if announce {
			_, _ = fmt.Fprintf(env.out, "  [WARN] Could not compare the login address for %s with the system service address. Check the login service before installing.\n", env.operatorUser)
		}
	} else if proxy.enabled && address != "" {
		if announce {
			_, _ = fmt.Fprintf(env.out, "  The user service for %s is set to start at login on %s. The system service would take that address. Login settings stay unchanged.\n", env.operatorUser, address)
			_, _ = fmt.Fprintln(env.out, "  After a restart, either service can take the address first. Clients may use the other service's policy and activity log. Use separate ports to keep both services available.")
		}
		if opts.takeUserProxyAddress != address {
			required = fmt.Errorf("choose a different fetch_proxy.listen and matching --proxy-port or pass --take-user-proxy-address %s", address)
		}
	}
	// The running service can outlive the unit file in the operator's home
	// or come from a system-wide user unit. Check it independently.
	if !opts.stopUserProxy && operator != nil {
		required = errors.Join(required, checkRunningUserProxy(ctx, env, operator.Uid, managed, address))
	}
	return proxyChangeResult(env, opts.dryRun, required)
}

// A unit edit or daemon-reload changes the next start, not the sockets
// held by the current process. Check those even if the saved ports differ.
func checkRunningUserProxy(ctx context.Context, env *installEnv, operatorUID, managed, savedConflict string) error {
	pid, active := userProxyState(ctx, env)
	if !active {
		return nil
	}
	var listeners []string
	if uid, err := strconv.Atoi(operatorUID); err == nil && uid >= 0 && pid > 1 {
		listeners = env.userProxyListeners(pid, uid)
	}
	known := len(listeners) > 0
	for _, listen := range listeners {
		address, ok := cliutil.LocalListenerConflict(listen, managed)
		if address != "" {
			return fmt.Errorf("the user service for %s is running on %s. Choose a different port for the system service or pass --stop-user-proxy", env.operatorUser, address)
		}
		known = known && ok
	}
	if known {
		return nil
	}
	msg := fmt.Sprintf("the user service for %s is running, but setup could not confirm its current address", env.operatorUser)
	if savedConflict != "" {
		return fmt.Errorf("%s. Its saved address conflicts on %s. Check the running service, choose a different port for the system service or pass --stop-user-proxy", msg, savedConflict)
	}
	_, _ = fmt.Fprintf(env.out, "  [WARN] %s. Check the running service before installing.\n", msg)
	return nil
}
