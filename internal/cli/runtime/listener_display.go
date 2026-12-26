// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package runtime

import (
	"net"
	"net/netip"
	"regexp"
	"strconv"

	"github.com/luckyPipewrench/pipelock/internal/edition"
)

// DisplayProfile avoids echoing arbitrary configuration text from profiles
// removed before edition-specific validation. Only use this for named entries.
func DisplayProfile(name string) string {
	if edition.ValidateAgentName(name) != nil {
		return "<invalid profile>"
	}
	return name
}

// Permit the literal addresses and plain host names used by listener configs.
// This is an output filter only. It never validates or resolves a destination.
var displayHost = regexp.MustCompile(`^[a-zA-Z0-9_.-]*$`)

// DisplayListener returns the configured listener or a fixed placeholder for
// inputs such as paths or URLs that may include private data.
func DisplayListener(raw string) string {
	if ap, err := netip.ParseAddrPort(raw); err == nil && ap.Addr().Zone() == "" {
		return raw
	}
	host, port, err := net.SplitHostPort(raw)
	if err == nil && len(host) <= 253 && displayHost.MatchString(host) {
		if _, err := strconv.ParseUint(port, 10, 16); err == nil {
			return raw
		}
	}
	return "<invalid listener>"
}
