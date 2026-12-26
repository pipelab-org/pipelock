// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package cliutil

import (
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

// ProfileListenerConflict checks a declared profile address against the
// other declarations in an inspection config. It does not resolve hostnames,
// inspect entitlement, apply command-line overrides or contact the service.
func ProfileListenerConflict(cfg *config.Config, profile, listener string) string {
	addr := parseListener(listener)
	if fields := addr.serviceConflicts(cfg); len(fields) > 0 {
		return strings.Join(fields, ", ")
	}
	skipped := false
	for _, name := range slices.Sorted(maps.Keys(cfg.Agents)) {
		for _, candidate := range cfg.Agents[name].Listeners {
			if !skipped && name == profile && candidate == listener {
				skipped = true
				continue
			}
			if addr.overlaps(candidate) {
				return fmt.Sprintf("another listener in profile %q", name)
			}
		}
	}
	return ""
}

// ProfileServiceConflicts reports conflicting service fields once each,
// including declarations the license gate set aside. No profile names or
// addresses from the file are needed in the check report.
func ProfileServiceConflicts(cfg *config.Config) []string {
	conflicts := make(map[string]bool)
	collect := func(listeners []string) {
		for _, addr := range listeners {
			for _, service := range parseListener(addr).serviceConflicts(cfg) {
				conflicts[service] = true
			}
		}
	}
	for _, profile := range cfg.Agents {
		collect(profile.Listeners)
	}
	for _, listeners := range cfg.LicenseDisabledAgents {
		collect(listeners)
	}
	return slices.Sorted(maps.Keys(conflicts))
}

type listenerAddress struct {
	host string
	port uint16
}

func (a listenerAddress) serviceConflicts(cfg *config.Config) []string {
	var fields []string
	if a.overlaps(cfg.FetchProxy.Listen) {
		fields = append(fields, "fetch_proxy.listen")
	}
	if a.overlaps(cfg.MetricsListen) {
		fields = append(fields, "metrics_listen")
	}
	if a.overlaps(cfg.KillSwitch.APIListen) {
		fields = append(fields, "kill_switch.api_listen")
	}
	if a.overlaps(cfg.ScanAPI.Listen) {
		fields = append(fields, "scan_api.listen")
	}
	if cfg.ReverseProxy.Enabled && a.overlaps(cfg.ReverseProxy.Listen) {
		fields = append(fields, "reverse_proxy.listen")
	}
	return fields
}

func (a listenerAddress) overlaps(candidate string) bool {
	if a.port == 0 || candidate == "" {
		return false
	}
	b := parseListener(candidate)
	return a.port == b.port && (a.host == "" || b.host == "" || a.host == b.host)
}

// Wildcard addresses share the empty host. Port zero does not reserve a port.
func parseListener(addr string) listenerAddress {
	host, rawPort, err := net.SplitHostPort(addr)
	if err != nil {
		return listenerAddress{}
	}
	port, err := strconv.ParseUint(rawPort, 10, 16)
	if err != nil {
		return listenerAddress{}
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		ip = ip.Unmap()
		if ip.IsUnspecified() {
			host = ""
		} else {
			host = ip.String()
		}
	} else {
		host = strings.ToLower(host)
	}
	return listenerAddress{host: host, port: uint16(port)}
}
