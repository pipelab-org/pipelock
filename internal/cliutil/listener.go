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
	if fields := serviceConflicts(cfg, addr.overlaps); len(fields) > 0 {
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

// ProfileConflictSummary reports each kind of overlap once, including
// declarations the license gate set aside. Keep names and addresses out
// of the check report.
func ProfileConflictSummary(cfg *config.Config) []string {
	var repeated bool
	// Index exact and wildcard binds in one pass over the declarations.
	seen := make(map[listenerAddress]bool)
	ports := make(map[uint16]bool)
	overlaps := func(addr listenerAddress) bool {
		return seen[addr] || seen[listenerAddress{port: addr.port}] || (addr.host == "" && ports[addr.port])
	}
	collect := func(listeners []string) {
		for _, raw := range listeners {
			addr := parseListener(raw)
			if addr.port == 0 {
				continue
			}
			if overlaps(addr) {
				repeated = true
			}
			seen[addr], ports[addr.port] = true, true
		}
	}
	for _, profile := range cfg.Agents {
		collect(profile.Listeners)
	}
	for _, listeners := range cfg.LicenseDisabledAgents {
		collect(listeners)
	}
	conflicts := serviceConflicts(cfg, func(raw string) bool { return overlaps(parseListener(raw)) })
	if repeated {
		conflicts = append(conflicts, "another profile listener")
	}
	slices.Sort(conflicts)
	return conflicts
}

type listenerAddress struct {
	host string
	port uint16
}

func serviceConflicts(cfg *config.Config, overlaps func(string) bool) []string {
	var fields []string
	if overlaps(cfg.FetchProxy.Listen) {
		fields = append(fields, "fetch_proxy.listen")
	}
	if overlaps(cfg.MetricsListen) {
		fields = append(fields, "metrics_listen")
	}
	if overlaps(cfg.KillSwitch.APIListen) {
		fields = append(fields, "kill_switch.api_listen")
	}
	if overlaps(cfg.ScanAPI.Listen) {
		fields = append(fields, "scan_api.listen")
	}
	if cfg.ReverseProxy.Enabled && overlaps(cfg.ReverseProxy.Listen) {
		fields = append(fields, "reverse_proxy.listen")
	}
	// A loopback grant names a service expected at this host address.
	// The grant alone does not prove the service is running.
	for _, svc := range cfg.Containment.LoopbackServices {
		if overlaps(net.JoinHostPort(svc.Host, strconv.Itoa(svc.Port))) {
			fields = append(fields, config.ContainmentGrantField(config.ContainmentGrantLoopbackService))
			break
		}
	}
	// A published service runs inside the namespace. Only the optional
	// host TCP socket competes with a profile listener.
	for _, svc := range cfg.Containment.PublishedServices {
		if overlaps(svc.HostListen) {
			fields = append(fields, "containment.published_services[].host_listen")
			break
		}
	}
	return fields
}

// LocalListenerConflict returns the address two services would compete for,
// or an empty string if they are separate. Treat localhost as a possible
// IPv4 bind. Report an unknown comparison instead of looking up other names.
func LocalListenerConflict(left, right string) (address string, known bool) {
	a, b := parseListener(left), parseListener(right)
	if a.port == 0 || b.port == 0 {
		return "", false
	}
	if a.port != b.port {
		return "", true
	}
	hasLocalhost := a.host == "localhost" || b.host == "localhost"
	for _, addr := range []*listenerAddress{&a, &b} {
		switch addr.host {
		case "":
		case "localhost":
			addr.host = "127.0.0.1"
		default:
			if ip, err := netip.ParseAddr(addr.host); err != nil || ip.Zone() != "" {
				return "", false
			}
		}
	}
	if !a.overlapsAddress(b) {
		// The IPv4 comparison cannot prove separation. For example,
		// localhost can also bind the IPv6 loopback address.
		return "", !hasLocalhost
	}
	if a.host == "" {
		a.host = b.host
	}
	return net.JoinHostPort(a.host, strconv.Itoa(int(a.port))), true
}

func (a listenerAddress) overlaps(candidate string) bool {
	if a.port == 0 || candidate == "" {
		return false
	}
	return a.overlapsAddress(parseListener(candidate))
}

func (a listenerAddress) overlapsAddress(b listenerAddress) bool {
	return a.port == b.port && (a.host == "" || b.host == "" || a.host == b.host)
}

// Wildcard addresses share the empty host. Port zero does not reserve a port.
func parseListener(addr string) listenerAddress {
	host, rawPort, err := net.SplitHostPort(addr)
	if err != nil {
		return listenerAddress{}
	}
	// net.Listen accepts a leading plus on a decimal port. As with
	// hostnames, do not look up service names during file inspection.
	port, err := strconv.ParseUint(strings.TrimPrefix(rawPort, "+"), 10, 16)
	if err != nil {
		return listenerAddress{}
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		ip = ip.Unmap()
		// A zone cannot distinguish loopback or wildcard binds. Keep it
		// for scoped addresses such as link-local IPv6 on different interfaces.
		switch {
		case ip.WithZone("").IsUnspecified():
			host = ""
		case ip.IsLoopback():
			host = ip.WithZone("").String()
		default:
			host = ip.String()
		}
	} else {
		host = strings.ToLower(host)
	}
	return listenerAddress{host: host, port: uint16(port)}
}
