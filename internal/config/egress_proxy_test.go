// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"encoding/json"
	"slices"
	"testing"
)

func TestEgressProxyBracketedHosts(t *testing.T) {
	for _, host := range []string{"[proxy.example]", "[127.0.0.1]", "[::1%25lo]"} {
		t.Run(host, func(t *testing.T) {
			if _, err := LoadBytes([]byte("egress_proxy: {url: 'http://" + host + ":8080'}\n")); err == nil {
				t.Fatal("invalid bracketed egress proxy host accepted")
			}
		})
	}
	cfg, err := LoadBytes([]byte("egress_proxy: {url: 'http://[::1]:8080'}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if address, err := cfg.EgressProxy.DialAddress(); err != nil || address != "[::1]:8080" {
		t.Fatalf("IPv6 dial address = %q, %v", address, err)
	}
}

func TestEgressProxyConfig(t *testing.T) {
	direct, err := LoadBytes(nil)
	if err != nil {
		t.Fatal(err)
	}
	view, err := json.Marshal(direct.policySemanticView())
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(view, &fields); err != nil {
		t.Fatal(err)
	}
	if _, ok := fields["EgressProxy"]; ok {
		t.Fatal("a disabled parent route changed the pre-existing hash input")
	}
	for name, value := range map[string]string{
		"null": "null", "blank": "", "false": "false", "empty mapping": "{}",
	} {
		t.Run(name, func(t *testing.T) {
			cfg, err := LoadBytes([]byte("egress_proxy: " + value + "\n"))
			if err != nil {
				t.Fatal(err)
			}
			if cfg.CanonicalPolicyHash() != direct.CanonicalPolicyHash() {
				t.Fatal("disabled parent changed the policy hash")
			}
		})
	}
	for _, value := range []string{
		"true", "{unknown: false}", "{url: 80}",
		"{url: 'https://proxy.example:8080'}", "{url: 'http://proxy.example'}",
		"{url: 'http://user@proxy.example:8080'}", "{url: 'http://proxy.example:8080/'}",
		"{url: 'http://proxy.example:8080/path'}", "{url: 'http://proxy.example:8080?'}",
		"{url: 'http://proxy.example:8080#'}", "{url: 'http:proxy.example:8080'}",
		"{url: 'http://proxy.example:0'}", "{url: 'http://proxy.example:65536'}",
	} {
		t.Run(value, func(t *testing.T) {
			if _, err := LoadBytes([]byte("egress_proxy: " + value + "\n")); err == nil {
				t.Fatal("invalid egress proxy accepted")
			}
		})
	}
	enabled, err := LoadBytes([]byte("egress_proxy: {url: 'http://proxy.example:8080'}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if enabled.CanonicalPolicyHash() == direct.CanonicalPolicyHash() {
		t.Fatal("enabled parent did not change the policy hash")
	}
	hasWarning := func(w ReloadWarning) bool { return w.Field == "egress_proxy" }
	if !slices.ContainsFunc(ValidateReload(direct, enabled), hasWarning) ||
		!slices.ContainsFunc(ValidateReload(enabled, direct), hasWarning) {
		t.Fatal("changing parent routes must warn that a restart is required")
	}
	if slices.ContainsFunc(ValidateReload(enabled, enabled.Clone()), hasWarning) {
		t.Fatal("unchanged egress proxy produced a reload warning")
	}
}

// TestEgressProxyPreservedAcrossConductorBundle keeps a follower's parent
// proxy when a Conductor bundle omits or sets egress_proxy, so a bundle apply
// cannot clear the route or report a false restart-required change.
func TestEgressProxyPreservedAcrossConductorBundle(t *testing.T) {
	t.Parallel()
	for _, bundle := range []EgressProxy{{}, {URL: "http://bundle.vendor.example:3128"}} {
		old, next := Defaults(), Defaults()
		old.EgressProxy = EgressProxy{URL: "http://parent.vendor.example:8080"}
		next.EgressProxy = bundle
		if err := PreserveConductorBundleLocalRuntimeState(next, old, "version: 1\n"); err != nil {
			t.Fatal(err)
		}
		if next.EgressProxy != old.EgressProxy {
			t.Fatalf("bundle egress_proxy %+v replaced follower-local %+v", next.EgressProxy, old.EgressProxy)
		}
		if warnings := ValidateReload(old, next); len(warnings) != 0 {
			for _, w := range warnings {
				if w.Field == "egress_proxy" {
					t.Fatalf("bundle apply reported egress_proxy drift: %+v", w)
				}
			}
		}
	}
}
