// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
	ev "github.com/luckyPipewrench/pipelock/internal/egressevidence"
)

// allHTTPEgressStagesConfig turns on every stage behind an HTTP egress site.
func allHTTPEgressStagesConfig() *config.Config {
	cfg := config.Defaults()
	cfg.ForwardProxy.Enabled = true
	cfg.TLSInterception.Enabled = true
	cfg.RequestBodyScanning.Enabled = true
	cfg.RequestBodyScanning.ScanHeaders = true
	cfg.RequestBodyScanning.IssuerBoundSessionCookies = true
	cfg.CrossRequestDetection.Enabled = true
	cfg.CrossRequestDetection.FragmentReassembly.Enabled = true
	cfg.A2AScanning.Enabled = true
	return cfg
}

func httpSiteID(tr ev.Transport, kind httpEgressSite) ev.SiteID {
	return kind.site(tr).ID
}

// Every registered site must resolve to a gate. A site added to the registry
// without one would read as collection-disabled forever, so a run could never
// report complete coverage.
func TestHTTPProxyEgressSiteEnabledCoversRegistry(t *testing.T) {
	reg, err := HTTPProxyEgressRegistry()
	if err != nil {
		t.Fatal(err)
	}
	cfg := allHTTPEgressStagesConfig()
	sites := reg.All()
	if len(sites) == 0 {
		t.Fatal("empty HTTP egress registry")
	}
	for _, site := range sites {
		if !HTTPProxyEgressSiteEnabled(cfg, site.ID) {
			t.Errorf("site %s is registered but no gate enables it", site.ID)
		}
	}
}

func TestHTTPProxyEgressSiteEnabledGates(t *testing.T) {
	type check struct {
		site ev.SiteID
		want bool
	}
	fetch, connect, forward, intercept := ev.TransportFetch, ev.TransportConnect, ev.TransportForward, ev.TransportIntercept
	tests := []struct {
		name   string
		mutate func(*config.Config)
		checks []check
	}{
		{
			name:   "forward_proxy_off_leaves_only_fetch",
			mutate: func(c *config.Config) { c.ForwardProxy.Enabled = false },
			checks: []check{
				{httpSiteID(fetch, httpTarget), true},
				{httpSiteID(fetch, httpRedirectURL), true},
				{httpSiteID(connect, httpTarget), false},
				{httpSiteID(forward, httpTarget), false},
				{httpSiteID(intercept, httpTarget), false},
			},
		},
		{
			name:   "tls_interception_off_disables_intercept_only",
			mutate: func(c *config.Config) { c.TLSInterception.Enabled = false },
			checks: []check{
				{httpSiteID(connect, httpTarget), true},
				{httpSiteID(forward, httpBodyOriginal), true},
				{httpSiteID(intercept, httpTarget), false},
				{httpSiteID(intercept, httpIssuer), false},
			},
		},
		{
			name:   "header_scanning_off",
			mutate: func(c *config.Config) { c.RequestBodyScanning.ScanHeaders = false },
			checks: []check{
				{httpSiteID(fetch, httpHeaders), false},
				{httpSiteID(fetch, httpRedirectHeaders), false},
				{httpSiteID(connect, httpHeaders), false},
				{httpSiteID(forward, httpHeaders), false},
				{httpSiteID(intercept, httpIssuer), false},
				{httpSiteID(forward, httpBodyOriginal), true},
			},
		},
		{
			name:   "body_scanning_off",
			mutate: func(c *config.Config) { c.RequestBodyScanning.Enabled = false },
			checks: []check{
				{httpSiteID(forward, httpBodyOriginal), false},
				{httpSiteID(forward, httpBodyNormalized), false},
				{httpSiteID(intercept, httpBodyTransformed), false},
				{httpSiteID(forward, httpHeaders), false},
				{httpSiteID(forward, httpTarget), true},
			},
		},
		{
			name:   "issuer_cookies_off",
			mutate: func(c *config.Config) { c.RequestBodyScanning.IssuerBoundSessionCookies = false },
			checks: []check{
				{httpSiteID(intercept, httpIssuer), false},
				{httpSiteID(intercept, httpHeaders), true},
			},
		},
		{
			name:   "fragment_reassembly_off",
			mutate: func(c *config.Config) { c.CrossRequestDetection.FragmentReassembly.Enabled = false },
			checks: []check{
				{httpSiteID(fetch, httpSession), false},
				{httpSiteID(forward, httpSession), false},
				{httpSiteID(intercept, httpSession), false},
			},
		},
		{
			name:   "cross_request_off",
			mutate: func(c *config.Config) { c.CrossRequestDetection.Enabled = false },
			checks: []check{
				{httpSiteID(fetch, httpSession), false},
				{httpSiteID(forward, httpTarget), true},
			},
		},
		{
			name:   "a2a_off",
			mutate: func(c *config.Config) { c.A2AScanning.Enabled = false },
			checks: []check{
				{httpSiteID(forward, httpA2AHeaders), false},
				{httpSiteID(intercept, httpA2ABody), false},
				{httpSiteID(forward, httpBodyOriginal), true},
			},
		},
		{
			name:   "unregistered_sites_stay_off",
			mutate: func(*config.Config) {},
			checks: []check{
				// CONNECT has no session, body, or A2A boundary; fetch has no body.
				{httpSiteID(connect, httpSession), false},
				{httpSiteID(connect, httpBodyOriginal), false},
				{httpSiteID(fetch, httpBodyOriginal), false},
				{SiteReverseURLTarget, false},
				{"", false},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := allHTTPEgressStagesConfig()
			tt.mutate(cfg)
			for _, c := range tt.checks {
				if got := HTTPProxyEgressSiteEnabled(cfg, c.site); got != c.want {
					t.Errorf("HTTPProxyEgressSiteEnabled(%s) = %v, want %v", c.site, got, c.want)
				}
			}
		})
	}
	if HTTPProxyEgressSiteEnabled(nil, httpSiteID(fetch, httpTarget)) {
		t.Fatal("nil config must not enable any site")
	}
}
