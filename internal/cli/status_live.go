// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/spf13/cobra"

	"github.com/luckyPipewrench/pipelock/internal/cli/runtime"
	"github.com/luckyPipewrench/pipelock/internal/cliutil"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/proxyhealth"
)

type liveStatus struct {
	Service    *serviceRun    `json:"service,omitempty"`
	ConfigFile string         `json:"config_file"`
	Listeners  []liveListener `json:"listeners"`
}

type liveListener struct {
	Listen          string `json:"listen"`
	Profile         string `json:"profile,omitempty"`
	ProfileBinding  string `json:"profile_binding"`
	ExpectedService string `json:"expected_service"`
	ServiceReason   string `json:"service_reason,omitempty"`
	listenerObservation
}

type serviceRun struct {
	Unit       string `json:"unit"`
	State      string `json:"state"`
	InstanceID string `json:"instance_id,omitempty"`
	Generation uint64 `json:"generation,omitempty"`
	pid        int
	invocation string
}

type (
	connectionHeld func(context.Context, net.Conn, int) error
	serviceCheck   struct {
		unit  string
		read  func(context.Context) serviceRun
		holds connectionHeld
	}
)

type listenerObservation struct {
	held       bool
	reason     string
	ObservedAt time.Time          `json:"observed_at"`
	Result     string             `json:"result"`
	HTTPStatus int                `json:"http_status,omitempty"`
	Health     *proxyhealth.State `json:"health,omitempty"`
}

const (
	liveHealthy           = "healthy"
	liveDenied            = "denied"
	liveUnreachable       = "unreachable"
	liveUnknown           = "unrecognized"
	liveStopped           = "kill_switch_active"
	liveSkipped           = "skipped"
	liveTimeout           = "incomplete"
	liveNotifyUnsupported = "notify_access_unsupported"

	// An anonymous reply never identifies the profile bound to an address.
	// Repeated declarations also leave the file itself inconclusive.
	bindingUnverified = "unverified"
	bindingAmbiguous  = "ambiguous"
)

func runLiveStatus(cmd *cobra.Command, supplied, resolved string, asJSON bool, check *serviceCheck) error {
	// Inspect declarations before license gating. Unlike audit lookup this
	// reads no events and needs neither detectors nor runtime signing keys.
	var cfg *config.Config
	label := resolved
	if resolved == "" {
		cfg, label = config.Defaults(), explainConfigLabelDefaults
	} else {
		var err error
		cfg, err = config.LoadForInspection(resolved)
		if err != nil {
			return cliutil.ExitCodeError(cliutil.ExitConfig, cliutil.DiscoveredConfigError(supplied, resolved, err))
		}
	}
	ctx, cancel := context.WithTimeout(cmd.Context(), 3*time.Second)
	defer cancel()
	report := collectLiveStatus(ctx, cfg, label, check)
	out := cmd.OutOrStdout()
	if asJSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		if err := enc.Encode(report); err != nil {
			return fmt.Errorf("encode live status: %w", err)
		}
	} else if err := report.print(out); err != nil {
		return fmt.Errorf("write live status: %w", err)
	}
	switch {
	case !report.checksPassed():
		return errors.New("could not confirm all requested listener and service checks")
	case report.ambiguous():
		return errors.New("more than one declaration uses the same listener address")
	}
	return nil
}

func (s liveStatus) healthy() bool { return s.checksPassed() && !s.ambiguous() }

func (s liveStatus) ambiguous() bool {
	return slices.ContainsFunc(s.Listeners, func(l liveListener) bool { return l.ProfileBinding == bindingAmbiguous })
}

// checksPassed covers address health and service matching only.
func (s liveStatus) checksPassed() bool {
	for _, l := range s.Listeners {
		if l.Result != liveHealthy || (s.Service != nil && l.ExpectedService != "matched") {
			return false
		}
	}
	return len(s.Listeners) > 0
}

func collectLiveStatus(ctx context.Context, cfg *config.Config, label string, check *serviceCheck) liveStatus {
	var before serviceRun
	var match func(net.Conn) error
	if check != nil {
		before = check.read(ctx)
		if before.State == "running" {
			match = func(conn net.Conn) error { return check.holds(ctx, conn, before.pid) }
		}
	}
	report := liveStatus{ConfigFile: label, Listeners: probeListeners(ctx, cfg, match)}
	if check == nil {
		return report
	}
	after := check.read(ctx)
	switch {
	case ctx.Err() != nil || before.State == "" || after.State == "":
		after = serviceRun{State: "unknown"}
	case before != after:
		after = serviceRun{State: "changed"}
	case after.State == "running":
		for i, l := range report.Listeners {
			if l.held {
				report.Listeners[i].ExpectedService = "matched"
			} else {
				report.Listeners[i].ServiceReason = l.reason
			}
		}
	}
	after.Unit = check.unit
	report.Service = &after
	return report
}

func probeListeners(ctx context.Context, cfg *config.Config, match func(net.Conn) error) []liveListener {
	var listeners []liveListener
	type probe struct {
		address     netip.AddrPort
		observation *listenerObservation
	}
	var probes []probe
	var observations []*listenerObservation
	seen := make(map[netip.AddrPort]*listenerObservation)
	claims := make(map[netip.AddrPort][]int) // indexes into listeners
	add := func(profile, listen string) {
		l := liveListener{Listen: runtime.DisplayListener(listen), Profile: profile, ProfileBinding: bindingUnverified, ExpectedService: "unverified"}
		// Never send an automatic request to a hostname, wildcard, interface
		// scope or non-local address from a file. Build URLs only from parsed IPs.
		addr, err := netip.ParseAddrPort(listen)
		if err != nil || addr.Port() == 0 || !addr.Addr().IsLoopback() || addr.Addr().Zone() != "" {
			observations = append(observations, &listenerObservation{ObservedAt: time.Now().UTC(), Result: liveSkipped})
		} else {
			addr = netip.AddrPortFrom(addr.Addr().Unmap(), addr.Port())
			if seen[addr] == nil {
				seen[addr] = &listenerObservation{}
				probes = append(probes, probe{addr, seen[addr]})
			}
			observations = append(observations, seen[addr])
			claims[addr] = append(claims[addr], len(listeners))
		}
		listeners = append(listeners, l)
	}
	add("", cfg.FetchProxy.Listen)
	for _, name := range slices.Sorted(maps.Keys(cfg.Agents)) {
		for _, addr := range cfg.Agents[name].Listeners {
			add(runtime.DisplayProfile(name), addr)
		}
	}
	for _, claim := range claims {
		if len(claim) > 1 {
			for _, i := range claim {
				listeners[i].ProfileBinding = bindingAmbiguous
			}
		}
	}
	// One budget for the entire check, including slow response bodies.
	client := &http.Client{
		Transport:     &http.Transport{DisableKeepAlives: match == nil, DisableCompression: true, MaxResponseHeaderBytes: 64 << 10},
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse },
	}
	defer client.CloseIdleConnections()
	work := make(chan probe, len(probes))
	for _, p := range probes {
		work <- p
	}
	close(work)
	var wg sync.WaitGroup
	for range min(len(probes), 4) {
		wg.Go(func() {
			for p := range work {
				*p.observation = observeListener(ctx, client, p.address, match)
			}
		})
	}
	wg.Wait()
	for i, obs := range observations {
		listeners[i].listenerObservation = *obs
	}
	return listeners
}

func observeListener(ctx context.Context, client *http.Client, addr netip.AddrPort, match func(net.Conn) error) (obs listenerObservation) {
	defer func() {
		obs.ObservedAt = time.Now().UTC()
	}()
	var peer atomic.Pointer[httptrace.GotConnInfo]
	if match != nil {
		ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) { peer.Store(&info) }})
	}
	resp, err := proxyhealth.Get(ctx, client, "http://"+addr.String())
	if err != nil {
		obs.Result = liveUnreachable
		if ctx.Err() != nil {
			obs.Result = liveTimeout
		}
		return obs
	}
	defer func() { _ = resp.Body.Close() }()
	// Check the connection that produced these headers while its body is
	// still open. A new dial or a listening socket could belong to someone else.
	if info := peer.Load(); info != nil && match != nil {
		matchErr := match(info.Conn)
		switch {
		case matchErr == nil:
			obs.held = true
		case errors.Is(matchErr, fs.ErrPermission):
			obs.reason = "process_not_visible"
		default:
			obs.reason = "connection_unconfirmed"
		}
	}
	obs.HTTPStatus = resp.StatusCode
	switch resp.StatusCode {
	case http.StatusUnauthorized, http.StatusForbidden:
		obs.Result = liveDenied
	case http.StatusOK, http.StatusServiceUnavailable:
		obs.Health, err = proxyhealth.ReadState(resp)
		switch {
		case err != nil && ctx.Err() != nil:
			obs.Result = liveTimeout
		case err != nil:
			obs.Result = liveUnknown
		case obs.Health.KillSwitchActive:
			obs.Result = liveStopped
		default:
			obs.Result = obs.Health.Status
		}
	default:
		obs.Result = liveUnknown
	}
	return obs
}

func (s liveStatus) print(out io.Writer) error {
	w := bufio.NewWriter(out)
	_, _ = fmt.Fprintf(w, "Live proxy checks from here (%s)\n", terminalDisplay(s.ConfigFile))
	if svc := s.Service; svc != nil {
		_, _ = fmt.Fprintf(w, "System service %s  %s", terminalDisplay(svc.Unit), svc.State)
		if svc.State == "running" {
			_, _ = fmt.Fprintf(w, "  instance=%s  generation=%d", svc.InstanceID, svc.Generation)
		}
		_, _ = fmt.Fprintln(w)
	}
	for _, l := range s.Listeners {
		label := "shared"
		if l.Profile != "" {
			label = "profile " + terminalDisplay(l.Profile)
		}
		_, _ = fmt.Fprintf(w, "%s  %s  %s  address=%s  profile_binding=%s", label, terminalDisplay(l.Listen), l.ObservedAt.Format(time.RFC3339), l.Result, l.ProfileBinding)
		if s.Service != nil {
			_, _ = fmt.Fprintf(w, "  expected_service=%s", l.ExpectedService)
		}
		if l.HTTPStatus != 0 {
			_, _ = fmt.Fprintf(w, "  HTTP %d", l.HTTPStatus)
		}
		if h := l.Health; h != nil {
			_, _ = fmt.Fprintf(w, "  forwarding=%t  interception=%t  kill_switch=%t", h.ForwardProxyEnabled, h.TLSInterceptionEnabled, h.KillSwitchActive)
		}
		_, _ = fmt.Fprintln(w)
		if l.ProfileBinding == bindingAmbiguous {
			_, _ = fmt.Fprintln(w, "  The file declares this address more than once. Give each declaration its own address.")
		}
		if l.ServiceReason == "process_not_visible" {
			_, _ = fmt.Fprintln(w, "  This account cannot inspect the service process's sockets. Use authenticated reload --status for daemon observations.")
		}
		switch l.Result {
		case liveUnreachable, liveTimeout:
			_, _ = fmt.Fprintln(w, "  No conclusive reply. Check the service, port and local access.")
		case liveUnknown:
			_, _ = fmt.Fprintln(w, "  Unrecognized health response. Check the address and version.")
		case liveSkipped:
			_, _ = fmt.Fprintln(w, "  Skipped. Automatic checks require a numeric loopback address and port.")
		case liveDenied:
			_, _ = fmt.Fprintln(w, "  Health access denied. Check the service's access settings.")
		case liveStopped, "unhealthy":
			_, _ = fmt.Fprintln(w, "  Inspect the service diagnostics and active stop reasons.")
		}
	}
	switch {
	case s.Service == nil:
		_, _ = fmt.Fprintln(w, "Expected service unverified.")
	case s.Service.State == liveNotifyUnsupported:
		_, _ = fmt.Fprintln(w, "Service matching requires NotifyAccess=main and status from the main process. Use authenticated reload --status for daemon observations.")
	case !s.checksPassed():
		_, _ = fmt.Fprintln(w, "Check the named service's state, current run and socket visibility. Retry after a restart or reload.")
	}
	_, _ = fmt.Fprintln(w, "Names and addresses come from the file. Use authenticated reload --status to see which profile each listener serves.")
	_, _ = fmt.Fprintln(w, "These replies do not establish which clients use the proxy.")
	return w.Flush()
}
