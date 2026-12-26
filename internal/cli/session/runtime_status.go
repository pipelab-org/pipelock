// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package session

import (
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/edition"
	"github.com/luckyPipewrench/pipelock/internal/proxy"
	"github.com/luckyPipewrench/pipelock/internal/termsafe"
)

func reportedMode(mode string) bool {
	switch mode {
	case config.ModeStrict, config.ModeBalanced, config.ModeAudit:
		return true
	}
	return false
}

func validateRuntimeStatus(r *proxy.RuntimeStatus) error {
	invalid := errors.New("incomplete or contradictory runtime status")
	if r.ObservedAt.IsZero() || !reportedMode(r.Mode) || len(r.Listeners) == 0 {
		return invalid
	}
	if r.DefaultProfile != nil && !reportedMode(r.DefaultProfile.Mode) {
		return invalid
	}
	// Every row for a profile, and the fallback, must report the same policy.
	policies := make(map[string]proxy.DefaultProfileStatus)
	if r.DefaultProfile != nil {
		policies[edition.ProfileDefault] = *r.DefaultProfile
	}
	shared := 0
	for _, l := range r.Listeners {
		if l.Profile == "" {
			shared++
		}
		if (l.Mode != "") != (l.Enforce != nil) || l.Mode != "" && (l.Profile == "" || !reportedMode(l.Mode)) {
			return invalid
		}
		if l.Enforce != nil {
			policy := proxy.DefaultProfileStatus{Mode: l.Mode, Enforce: *l.Enforce}
			if known, ok := policies[l.Profile]; ok && known != policy {
				return invalid
			}
			policies[l.Profile] = policy
		}
		if l.Listen == "" || l.State == "" {
			return invalid
		}
		switch l.State {
		case "bound", "accepting", "draining", "closed", "close_unconfirmed":
			if l.BoundAddress == "" {
				return invalid
			}
		case "omitted":
			if l.Profile == "" || l.Reason == "" || l.BoundAddress != "" || l.Activity != nil || l.Mode != "" {
				return invalid
			}
		default:
			return invalid
		}
		if a := l.Activity; a != nil {
			if a.Since.IsZero() || a.Through.IsZero() || !validLastDecision(a) {
				return invalid
			}
		}
	}
	if shared != 1 {
		return invalid
	}
	for _, p := range r.UnavailableProfiles {
		if p.Profile == "" || p.Reason == "" || (p.Profile == edition.ProfileDefault && r.DefaultProfile != nil) {
			return invalid
		}
	}
	// Check structure and counts first. A clock adjustment cannot excuse
	// a missing field, a fabricated decision or inconsistent counts.
	r.OmitInconsistentActivity()
	return nil
}

// A decision needs a timestamp and a corresponding disposition in that
// transport's counter. Check clock ordering separately.
func validLastDecision(a *proxy.ActivityStatus) bool {
	last := a.LastDecision
	if last == nil {
		for _, c := range []proxy.DecisionCounts{a.Requests, a.Tunnels, a.WebSockets} {
			if c.Allowed != 0 || c.Blocked != 0 {
				return false
			}
		}
		return true
	}
	if last.At.IsZero() {
		return false
	}
	var c proxy.DecisionCounts
	switch last.Transport {
	case proxy.TransportFetch, proxy.TransportForward, "intercept":
		c = a.Requests
	case proxy.TransportConnect:
		c = a.Tunnels
	case proxy.TransportWS:
		c = a.WebSockets
	default:
		return false
	}
	return (last.Verdict == config.ActionAllow && c.Allowed != 0) || (last.Verdict == config.ActionBlock && c.Blocked != 0)
}

func printRuntimeStatus(out io.Writer, r *proxy.RuntimeStatus) error {
	if r == nil {
		_, err := fmt.Fprintln(out, "runtime observations unavailable from this daemon")
		return err
	}
	var b strings.Builder
	_, _ = fmt.Fprintf(&b, "runtime %s  base mode=%s  enforce=%t  forwarding=%t  websocket=%t  interception=%t  kill_switch=%t\n",
		r.ObservedAt.Format(time.RFC3339), termsafe.Escape(r.Mode), r.Enforce, r.ForwardProxyEnabled, r.WebSocketProxyEnabled, r.TLSInterceptionEnabled, r.KillSwitchActive)
	if p := r.DefaultProfile; p != nil {
		_, _ = fmt.Fprintf(&b, "  fallback %s  mode=%s  enforce=%t\n", edition.ProfileDefault, termsafe.Escape(p.Mode), p.Enforce)
	}
	for _, l := range r.Listeners {
		label := "shared"
		if l.Profile != "" {
			label = "profile " + termsafe.Escape(l.Profile)
		}
		_, _ = fmt.Fprintf(&b, "  %s  %s  %s", label, termsafe.Escape(l.Listen), termsafe.Escape(l.State))
		if l.BoundAddress != "" && l.Listen != l.BoundAddress {
			_, _ = fmt.Fprintf(&b, "  bound_address=%s", termsafe.Escape(l.BoundAddress))
		}
		if l.Enforce != nil {
			_, _ = fmt.Fprintf(&b, "  mode=%s  enforce=%t", termsafe.Escape(l.Mode), *l.Enforce)
		}
		if l.Reason != "" {
			_, _ = fmt.Fprintf(&b, "  reason=%s", termsafe.Escape(l.Reason))
		}
		b.WriteByte('\n')
		if a := l.Activity; a != nil {
			_, _ = fmt.Fprintf(&b, "    observed %s to %s (this socket, across reloads)\n", a.Since.Format(time.RFC3339), a.Through.Format(time.RFC3339))
			printCounts(&b, "HTTP requests", a.Requests)
			printCounts(&b, "CONNECT", a.Tunnels)
			printCounts(&b, "WebSocket opens", a.WebSockets)
			if last := a.LastDecision; last != nil {
				_, _ = fmt.Fprintf(&b, "    last decision %s  %s  %s\n", last.At.Format(time.RFC3339), termsafe.Escape(last.Transport), termsafe.Escape(last.Verdict))
			}
		} else {
			b.WriteString("    activity unavailable\n")
		}
	}
	for _, p := range r.UnavailableProfiles {
		_, _ = fmt.Fprintf(&b, "  profile %s unavailable  reason=%s\n", termsafe.Escape(p.Profile), termsafe.Escape(p.Reason))
	}
	_, err := io.WriteString(out, b.String())
	return err
}

func printCounts(b *strings.Builder, label string, c proxy.DecisionCounts) {
	_, _ = fmt.Fprintf(b, "    %s  allowed=%d  blocked=%d  pending=%d  unknown=%d\n", label, c.Allowed, c.Blocked, c.Pending, c.Unknown)
}
