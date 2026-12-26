// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/cliutil"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/mcp/localservice"
)

func TestStatusLiveService(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.RequestURI != "/health" || r.Header.Get("Authorization") != "" {
			t.Error("expected anonymous health request")
		}
		_, _ = fmt.Fprint(w, fetchHealth)
	}))
	t.Cleanup(srv.Close)
	cfg := config.Defaults()
	cfg.FetchProxy.Listen = srv.Listener.Addr().String()
	active := serviceRun{State: "running", InstanceID: "ABCD", Generation: 1, pid: os.Getpid(), invocation: "current"}
	restarted := active
	restarted.invocation = "other"
	reloaded := active
	reloaded.Generation++
	stopped := serviceRun{State: "stopped"}
	unsupported := serviceRun{State: "notify_access_unsupported"}
	other := active
	other.pid = os.Getppid()
	for _, tc := range []struct {
		name          string
		before, after serviceRun
		state, match  string
	}{
		{"held", active, active, "running", "matched"},
		{"different process", other, other, "running", "unverified"},
		{"restarted", active, restarted, "changed", "unverified"},
		{"reloaded", active, reloaded, "changed", "unverified"},
		{"stopped while checking", active, stopped, "changed", "unverified"},
		{"stopped with healthy replacement", stopped, stopped, "stopped", "unverified"},
		{"running without notifications", unsupported, unsupported, "notify_access_unsupported", "unverified"},
		{"notification setting changed", active, unsupported, "changed", "unverified"},
		{"unavailable", serviceRun{}, serviceRun{}, "unknown", "unverified"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n := 0
			check := serviceCheck{
				unit: "proxy.service",
				read: func(context.Context) serviceRun {
					n++
					if n == 1 {
						return tc.before
					}
					return tc.after
				},
				holds: localservice.NewVerifier().CheckHolder,
			}
			report := collectLiveStatus(t.Context(), cfg, "test", &check)
			if tc.state == unsupported.State {
				var out strings.Builder
				report.print(&out)
				if !strings.Contains(out.String(), "NotifyAccess=main") || !strings.Contains(out.String(), "reload --status") || strings.Contains(out.String(), "Retry after") {
					t.Fatalf("incorrect guidance: %s", out.String())
				}
			}
			l := report.Listeners[0]
			if n != 2 || report.Service == nil || report.Service.State != tc.state || l.Result != liveHealthy || l.ExpectedService != tc.match || report.healthy() != (tc.match == "matched") {
				t.Fatalf("got %+v, %+v (%d observations)", report.Service, l, n)
			}
			b, err := json.Marshal(report)
			if err != nil || strings.Contains(string(b), "current") || strings.Contains(string(b), "pid") || (tc.state != "running" && strings.Contains(string(b), "ABCD")) {
				t.Fatalf("unexpected service details %s, %v", b, err)
			}
		})
	}
}

func TestStatusLiveServiceVisibility(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = fmt.Fprint(w, fetchHealth) }))
	t.Cleanup(srv.Close)
	cfg := config.Defaults()
	cfg.FetchProxy.Listen = srv.Listener.Addr().String()
	check := serviceCheck{unit: "proxy.service", read: func(context.Context) serviceRun {
		return serviceRun{State: "running", pid: os.Getpid(), InstanceID: "ABCD", Generation: 1, invocation: "current"}
	}, holds: func(context.Context, net.Conn, int) error { return os.ErrPermission }}
	report := collectLiveStatus(t.Context(), cfg, "test", &check)
	if report.healthy() || report.Listeners[0].ServiceReason != "process_not_visible" {
		t.Fatal("missing visibility reason")
	}
	var out strings.Builder
	report.print(&out)
	if !strings.Contains(out.String(), "cannot inspect the service process") {
		t.Errorf("missing explanation: %s", out.String())
	}
}

func TestStatusLiveServiceInput(t *testing.T) {
	check, err := newServiceCheck("proxy.service")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if run := check.read(ctx); run != (serviceRun{}) {
		t.Fatalf("manager unavailable: %+v", run)
	}
	path := writeConfig(t, "mode: balanced\n")
	for _, unit := range []string{"-option.service", "*.service", "invalid", "../x.service", "x\n.service", "", "x@.service"} {
		if _, err := runStatusCmd(t, "--config", path, "--live", "--systemd-unit="+unit); cliutil.ExitCodeOf(err) != cliutil.ExitConfig {
			t.Errorf("unit %q: %v", unit, err)
		}
	}
	if _, err := runStatusCmd(t, "--config", path, "--systemd-unit=proxy.service"); cliutil.ExitCodeOf(err) != cliutil.ExitConfig {
		t.Errorf("unit without live: %v", err)
	}
}
