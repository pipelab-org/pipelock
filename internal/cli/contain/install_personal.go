// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package contain

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/luckyPipewrench/pipelock/internal/cliutil"
)

type personalProxy struct {
	listen  string
	enabled bool
}

func personalProxyRunning(ctx context.Context, env *installEnv) bool {
	if env.operatorUser == "" || !operatorManagerActive(ctx, env) {
		return false
	}
	out, code, err := env.runCmd(ctx, "systemctl", "--user", "-M", env.operatorUser+"@.host", "is-active", "pipelock")
	active, known := installUnitActive(out)
	if err != nil || !known || (active && code != 0) {
		_, _ = fmt.Fprintf(env.out, "  [WARN] Could not confirm the personal proxy state for %s. Leaving it alone.\n", env.operatorUser)
		return false
	}
	return active
}

// Check the login unit without starting the user's service manager. Taking
// its address and stopping its process are two independent decisions.
func checkPersonalProxyChange(ctx context.Context, env *installEnv, opts installOpts, announce bool) error {
	if env.operatorUser == "" {
		return nil
	}
	operator, err := env.lookupUser(env.operatorUser)
	var proxy personalProxy
	if err == nil {
		proxy, err = env.readPersonalProxy(operator.HomeDir)
	}
	if err == nil && proxy.listen == "" {
		return nil
	}
	managed := env.plannedProxyListen
	if managed == "" {
		managed = systemdListenAddress("127.0.0.1", env.proxyPort)
	}
	address, known := cliutil.LocalListenerConflict(strings.TrimSpace(proxy.listen), strings.TrimSpace(managed))
	if err != nil || !known {
		if announce {
			_, _ = fmt.Fprintf(env.out, "  [WARN] Could not compare the personal pipelock.service address for %s with the managed listener. Check the login service before installing.\n", env.operatorUser)
		}
		return nil
	}
	if address == "" {
		return nil
	}
	var required error
	if proxy.enabled {
		if announce {
			_, _ = fmt.Fprintf(env.out, "  The personal proxy for %s is set to start at login on %s. The system proxy would take that address. Login settings stay unchanged.\n", env.operatorUser, address)
		}
		if opts.takeUserProxyAddress != address {
			required = fmt.Errorf("choose a different fetch_proxy.listen and matching --proxy-port or pass --take-user-proxy-address %s", address)
		}
	}
	if !opts.stopUserProxy && personalProxyRunning(ctx, env) {
		required = errors.Join(required, fmt.Errorf("the personal proxy for %s is running on %s. Choose a different managed port or pass --stop-user-proxy", env.operatorUser, address))
	}
	if required != nil && opts.dryRun {
		_, _ = fmt.Fprintf(env.out, "  [REQUIRED] %v\n", required)
		return nil
	}
	return required
}
