//go:build enterprise

// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Elastic-2.0
// Licensed under the Elastic License 2.0. See enterprise/LICENSE.

package runtime

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/enterprise"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/edition"
	"github.com/luckyPipewrench/pipelock/internal/license"
	"github.com/luckyPipewrench/pipelock/internal/proxy"
	"github.com/luckyPipewrench/pipelock/internal/testport"
	"github.com/luckyPipewrench/pipelock/internal/testwait"
)

func installListenerEdition(t *testing.T) {
	t.Helper()
	t.Setenv(license.EnvLicenseKey, "")
	t.Setenv(license.EnvLicensePublicKey, "")
	t.Setenv(license.EnvLicenseCRLFile, "")
	before, gate, validate, merge := edition.NewEditionFunc, config.EnforceLicenseGateFunc, config.ValidateAgentsFunc, config.MergeAgentProfileFunc
	edition.NewEditionFunc, config.EnforceLicenseGateFunc = enterprise.NewEdition, enterprise.EnforceLicenseGate
	config.ValidateAgentsFunc, config.MergeAgentProfileFunc = enterprise.ValidateAgents, enterprise.MergeAgentProfile
	t.Cleanup(func() {
		edition.NewEditionFunc, config.EnforceLicenseGateFunc = before, gate
		config.ValidateAgentsFunc, config.MergeAgentProfileFunc = validate, merge
	})
}

func TestMCPProfileUnavailableByLicense(t *testing.T) {
	installListenerEdition(t)
	checkUnavailableMCPProfile(t, config.LicenseDisabledProfileRefusal)
}

func TestListenerStatusDefaultProfile(t *testing.T) {
	installListenerEdition(t)
	s, _ := startListenerTest(t, "enforce: true\nagents:\n  _default:\n    mode: audit\n    enforce: false\n")
	check := func(mode string, enforce, configured bool) {
		t.Helper()
		// Compare with the request resolver independently of the report.
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/health?identity=1", nil)
		resolved, id := s.proxy.Edition().ResolveAgent(req.Context(), req)
		if id.SelectionMethod != edition.SelectionFallback || resolved.Config.Mode != mode || resolved.Config.EnforceEnabled() != enforce {
			t.Fatalf("unexpected shared fallback: %s %s %t", id.SelectionMethod, resolved.Config.Mode, resolved.Config.EnforceEnabled())
		}
		r := runtimeReport(t, s)
		if r.Mode != "balanced" || !r.Enforce || len(r.Listeners) != 1 || r.Listeners[0].Profile != "" || len(r.UnavailableProfiles) != 0 {
			t.Fatalf("fallback changed the base or invented a listener: %+v", r)
		}
		p := r.DefaultProfile
		if (p != nil) != configured || p != nil && (p.Mode != mode || p.Enforce == nil || *p.Enforce != enforce) {
			t.Fatalf("reported fallback %+v, want configured=%t mode=%s enforce=%t", p, configured, mode, enforce)
		}
	}
	reload := func(body string) {
		t.Helper()
		cfg, err := config.Load(writeServerTestConfig(t, "mode: balanced\nenforce: true\n"+body))
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Reload(cfg); err != nil {
			t.Fatal(err)
		}
	}
	check("audit", false, true)
	reload("agents:\n  _default:\n    mode: balanced\n")
	check("balanced", true, true)
	reload("")
	check("balanced", true, false)
}

func TestListenerStatusOmittedByLicense(t *testing.T) {
	installListenerEdition(t)
	free, named := testport.Addr(t), testport.Addr(t)
	s, output := startListenerTest(t, fmt.Sprintf(`agents:
  _default:
    listeners: [%q]
  reader:
    listeners: [%q]
  source:
    source_cidrs: [192.0.2.0/24]
`, free, named))
	assertServing(t, free, true)
	assertServing(t, named, false)
	report := runtimeReport(t, s)
	if len(report.Listeners) != 3 || len(report.UnavailableProfiles) != 2 || report.Listeners[1].BoundAddress != free || report.Listeners[2].Reason != "license_unavailable" || !output.contains(named) || !output.contains("source") {
		t.Fatalf("disabled and free profiles: %+v", report)
	}
}

func TestListenerStatusAcrossReloadAndRecovery(t *testing.T) {
	installListenerEdition(t)
	licenseConfig, crl, _ := profileCRLFixture(t)
	free, named, moved := testport.Addr(t), testport.Addr(t), testport.Addr(t)
	cfg := licenseConfig + fmt.Sprintf("agents:\n  _default:\n    listeners: [%q]\n  reader:\n    listeners: [%q]\n", free, named)
	s, output := startListenerTest(t, cfg)
	testwait.For(t, 4*time.Second, func() bool {
		r := runtimeReport(t, s)
		return len(r.Listeners) == 3 && r.Listeners[1].State == "accepting" && r.Listeners[2].State == "accepting"
	}, "named and free listeners accepting")
	before := s.ReloadStatus()
	assertServing(t, named, true)
	assertServing(t, free, true)

	// A staged address or unreadable new license input cannot replace or
	// remove a live socket. Inspect separate snapshots, not a mutable file.
	candidate := func(body string) *config.Config {
		t.Helper()
		c, err := config.Load(writeServerTestConfig(t, "mode: balanced\n"+body))
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	if err := s.Reload(candidate(strings.Replace(cfg, named, moved, 1))); err != nil {
		t.Fatal(err)
	}
	out := s.ReloadStatus()
	if out.Verdict != proxy.ReloadRestartRequired || out.Runtime.Listeners[2].Listen != named {
		t.Fatalf("staged address became live: %+v", out.Runtime)
	}
	assertServing(t, moved, false)
	if err := s.Reload(candidate(strings.Replace(cfg, crl, filepath.Join(t.TempDir(), "missing.json"), 1))); err != nil {
		t.Fatal(err)
	}
	if report := runtimeReport(t, s); report.Listeners[2].State != "accepting" || len(report.UnavailableProfiles) != 0 {
		t.Fatalf("unverifiable candidate changed effective route: %+v", report)
	}
	assertServing(t, named, true)

	// Losing the active revocation list drains the registered agent servers,
	// even the free socket. Recovering selection cannot reopen either port.
	if err := os.Rename(crl, crl+".saved"); err != nil {
		t.Fatal(err)
	}
	if !s.refreshLicenseCRLOnce() {
		t.Fatal("missing active CRL did not revoke profiles")
	}
	if err := os.Rename(crl+".saved", crl); err != nil {
		t.Fatal(err)
	}
	if s.refreshLicenseCRLOnce() {
		t.Fatal("recovered list did not restore selection")
	}
	if _, ok := s.proxy.Edition().LookupProfile("reader"); !ok {
		t.Fatal("profile not available after recovery")
	}
	if _, ok := s.proxy.Ports()[named]; !ok {
		t.Fatal("registry plan did not return")
	}
	report := runtimeReport(t, s)
	for _, l := range report.Listeners[1:] {
		if l.State != "closed" || l.Reason != "license_check_failed" || !output.contains(l.BoundAddress) {
			t.Fatalf("recovery reported a closed socket as live: %+v", l)
		}
		assertServing(t, l.BoundAddress, false)
	}
	assertServing(t, report.Listeners[0].BoundAddress, true)
	if before.InstanceID != s.ReloadStatus().InstanceID {
		t.Fatal("identity changed without restart")
	}
}

func TestListenerStatusOccupiedAgentPort(t *testing.T) {
	installListenerEdition(t)
	ln := testport.Listen(t)
	defer func() { _ = ln.Close() }()
	addr := ln.Addr().String()
	path := writeServerTestConfig(t, fmt.Sprintf("agents:\n  _default:\n    listeners: [%q]\n", addr))
	s, _ := newTestServerForStart(t, func(o *ServerOpts) {
		o.ConfigFile = path
		o.Listen = serverTestEphemeralListen
		o.ListenChanged = true
	})
	ctx, cancel := context.WithTimeout(t.Context(), testwait.Deadline(4*time.Second))
	defer cancel()
	if err := s.Start(ctx); err == nil || !strings.Contains(err.Error(), addr) || s.startupNotifiedAlready() {
		t.Fatalf("occupied address should fail before ready: %v", err)
	}
}

func TestListenerStatusExpiryAndRestart(t *testing.T) {
	installListenerEdition(t)
	licenseConfig, _, _ := profileCRLFixture(t)
	named := testport.Addr(t)
	cfg := licenseConfig + fmt.Sprintf("agents:\n  reader:\n    mode: strict\n    api_allowlist: [api.vendor.example]\n    listeners: [%q]\n", named)
	var previous string
	for _, phase := range []string{"expiry", "restart"} {
		t.Run(phase, func(t *testing.T) {
			s, buf := startListenerTest(t, cfg)
			testwait.For(t, 4*time.Second, func() bool {
				r := s.ReloadStatus().Runtime
				return r != nil && len(r.Listeners) == 2 && r.Listeners[1].State == "accepting"
			}, "named socket accepting")
			out := s.ReloadStatus()
			if out.InstanceID == previous || out.Runtime.Listeners[1].Mode != "strict" {
				t.Fatalf("wrong run or profile mode: %+v", out.Runtime)
			}
			assertServing(t, named, true)
			if phase == "expiry" {
				previous = out.InstanceID
				s.expireLicensedRuntime()
				s.expireLicensedRuntime()
				l := s.ReloadStatus().Runtime.Listeners[1]
				if l.State != "closed" || l.Reason != "license_expired" || strings.Count(buf.String(), "license_expired") != 1 {
					t.Fatalf("expiry status: %+v", l)
				}
				assertServing(t, named, false)
			} else if previous == "" {
				t.Fatal("missing first run")
			}
		})
	}
}
