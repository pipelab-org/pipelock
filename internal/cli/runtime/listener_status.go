// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package runtime

import (
	"cmp"
	"errors"
	"fmt"
	"maps"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/edition"
	"github.com/luckyPipewrench/pipelock/internal/proxy"
)

const (
	listenerBound             = "bound"
	listenerAccepting         = "accepting"
	listenerDraining          = "draining"
	listenerClosed            = "closed"
	listenerOmitted           = "omitted"
	profileBuildUnsupported   = "build_unsupported"
	profileLicenseUnavailable = "license_unavailable"
	profileUnavailable        = "profile_unavailable"
)

// The edition's port map is a binding plan. Only the listeners passed to
// Serve can tell us which sockets are actually open. Keep their lifetime
// independent of changes to the active config and registry.
type listenerInventory struct {
	mu        sync.Mutex
	sockets   []*observedListener
	crlFailed atomic.Bool
	notices   map[routeNotice]bool // guarded by Server.reloadMu
}

type observedListener struct {
	net.Listener
	inventory   *listenerInventory
	firstAccept sync.Once
	activity    proxy.ListenerActivity
	status      proxy.ListenerStatus // guarded by inventory.mu
}

func (i *listenerInventory) track(ln net.Listener, profile, listen string) *observedListener {
	l := &observedListener{Listener: ln, inventory: i, status: proxy.ListenerStatus{
		Profile: profile, Listen: listen, BoundAddress: ln.Addr().String(), State: listenerBound,
	}}
	i.mu.Lock()
	i.sockets = append(i.sockets, l)
	i.mu.Unlock()
	return l
}

func (l *observedListener) Accept() (net.Conn, error) {
	l.firstAccept.Do(func() {
		l.inventory.mu.Lock()
		defer l.inventory.mu.Unlock()
		if l.status.State == listenerBound {
			l.activity.Start()
			l.status.State = listenerAccepting
		}
	})
	return l.Listener.Accept()
}

func (l *observedListener) Close() error {
	err := l.Listener.Close()
	l.inventory.mu.Lock()
	defer l.inventory.mu.Unlock()
	if err == nil || errors.Is(err, net.ErrClosed) {
		l.activity.Stop()
		l.status.State = listenerClosed
	} else if l.status.State != listenerClosed {
		l.status.State = "close_unconfirmed"
	}
	return err
}

func (i *listenerInventory) beginDrain(reason string) {
	i.mu.Lock()
	defer i.mu.Unlock()
	for _, l := range i.sockets {
		if l.status.Profile != "" && (l.status.State == listenerBound || l.status.State == listenerAccepting) {
			l.status.State, l.status.Reason = listenerDraining, reason
		}
	}
}

func (i *listenerInventory) snapshot() []proxy.ListenerStatus {
	i.mu.Lock()
	defer i.mu.Unlock()
	rows := make([]proxy.ListenerStatus, 0, len(i.sockets))
	for _, l := range i.sockets {
		row := l.status
		row.Activity = l.activity.Snapshot()
		rows = append(rows, row)
	}
	return rows
}

// Use only declarations retained by the loader. A missing name alone
// cannot tell an unknown profile from an unavailable one.
func disabledProfileReason(cfg *config.Config, name string, known map[string]bool) string {
	if _, disabled := cfg.LicenseDisabledAgents[name]; disabled {
		return profileLicenseUnavailable
	}
	if _, declared := cfg.Agents[name]; declared && known == nil {
		return profileBuildUnsupported
	}
	return ""
}

// runtimeStatus is called under reloadMu. It never reads the working copy
// of a candidate, changes entitlement, or interprets a profile as a caller.
func (s *Server) runtimeStatus() *proxy.RuntimeStatus {
	cfg := s.liveConfig()
	if cfg == nil {
		return nil
	}
	rows := s.listeners.snapshot()
	if len(rows) == 0 {
		return nil
	}
	report := &proxy.RuntimeStatus{
		Listeners: rows, Mode: cfg.Mode, Enforce: cfg.EnforceEnabled(),
		ForwardProxyEnabled: cfg.ForwardProxy.Enabled, WebSocketProxyEnabled: cfg.WebSocketProxy.Enabled,
		TLSInterceptionEnabled: cfg.TLSInterception.Enabled,
		KillSwitchActive:       s.killswitch != nil && s.killswitch.IsActive(),
	}
	type key struct{ profile, listen string }
	seen := make(map[key]bool)
	for _, row := range rows {
		seen[key{row.Profile, row.Listen}] = true
	}

	// The license gate retains removed declarations, including profiles
	// without ports. Its raw error can include paths or input data.
	declared := make(map[string][]string, len(cfg.Agents)+len(cfg.LicenseDisabledAgents))
	maps.Copy(declared, cfg.LicenseDisabledAgents)
	for name, profile := range cfg.Agents {
		declared[name] = profile.Listeners
	}
	ed := s.proxy.Edition()
	known := ed.KnownProfiles()
	for _, name := range slices.Sorted(maps.Keys(declared)) {
		reason := disabledProfileReason(cfg, name, known)
		if reason == "" {
			resolved, ok := ed.LookupProfile(name)
			if !ok || !known[name] || resolved == nil || resolved.Config == nil {
				reason = profileUnavailable
			} else if name == edition.ProfileDefault {
				// A fallback applies even without a dedicated socket. Lookup
				// alone also succeeds for the base when no profile was loaded.
				report.DefaultProfile = &proxy.DefaultProfileStatus{
					Mode: resolved.Config.Mode, Enforce: resolved.Config.EnforceEnabled(),
				}
			}
		}
		if reason != "" {
			report.UnavailableProfiles = append(report.UnavailableProfiles, proxy.UnavailableProfile{Profile: DisplayProfile(name), Reason: reason})
		}
		for _, addr := range declared[name] {
			k := key{name, addr}
			if !seen[k] {
				report.Listeners = append(report.Listeners, proxy.ListenerStatus{
					Profile: name, Listen: addr, State: listenerOmitted, Reason: cmp.Or(reason, "not_bound"),
				})
				seen[k] = true
			}
		}
	}
	for i := range report.Listeners {
		row := &report.Listeners[i]
		if row.Profile != "" {
			if row.State == listenerBound || row.State == listenerAccepting {
				if resolved, ok := ed.LookupProfile(row.Profile); ok && resolved != nil && resolved.Config != nil && known[row.Profile] {
					enforce := resolved.Config.EnforceEnabled()
					row.Mode, row.Enforce = resolved.Config.Mode, &enforce
				}
			}
			row.Profile = DisplayProfile(row.Profile)
		} else if row.State == listenerOmitted {
			row.Profile = DisplayProfile("")
		}
		row.Listen = DisplayListener(row.Listen)
	}
	report.ObservedAt = time.Now().UTC()
	report.OmitInconsistentActivity()
	slices.SortFunc(report.Listeners, func(a, b proxy.ListenerStatus) int {
		return cmp.Or(cmp.Compare(a.Profile, b.Profile), cmp.Compare(a.Listen, b.Listen))
	})
	return report
}

func unavailableListeners(report *proxy.RuntimeStatus) int {
	n := 0
	for _, l := range report.Listeners {
		if l.State != listenerBound && l.State != listenerAccepting {
			n++
		}
	}
	return n
}

type routeNotice struct{ profile, listen, state, reason string }

// Emit one local diagnostic per changed omission or loss. Do not send route
// names, listen addresses or license data to the public health endpoint.
func (s *Server) warnUnavailableRoutesLocked(report *proxy.RuntimeStatus) {
	if report == nil || s.opts.Stderr == nil {
		return
	}
	current := make(map[routeNotice]bool)
	emit := func(n routeNotice, remedy string) {
		current[n] = true
		if s.listeners.notices[n] {
			return
		}
		_, _ = fmt.Fprintf(s.opts.Stderr, "WARNING: agent_route profile=%q listen=%q state=%s reason=%s. %s\n", n.profile, n.listen, n.state, n.reason, remedy)
	}
	reported := make(map[string]bool)
	remedy := func(reason string) string {
		switch reason {
		case profileBuildUnsupported:
			return "Check that this build supports agent profiles."
		case profileLicenseUnavailable:
			return "Check the service account's license settings and restart after correcting them."
		default:
			return "Check the effective profile and restart after correcting the cause."
		}
	}
	for _, l := range report.Listeners {
		if l.Profile == "" || l.State == listenerBound || l.State == listenerAccepting {
			continue
		}
		reported[l.Profile] = true
		emit(routeNotice{l.Profile, l.Listen, l.State, cmp.Or(l.Reason, "unavailable")}, remedy(l.Reason))
	}
	for _, p := range report.UnavailableProfiles {
		if !reported[p.Profile] {
			emit(routeNotice{profile: p.Profile, state: "unavailable", reason: p.Reason}, remedy(p.Reason))
		}
	}
	s.listeners.notices = current
}

// The timer and the revocation watcher run outside a reload transaction.
func (s *Server) notifyListenerChange() {
	s.reloadMu.Lock()
	defer s.reloadMu.Unlock()
	s.warnUnavailableRoutesLocked(s.runtimeStatus())
	s.notifyReloadStatusLocked()
}
