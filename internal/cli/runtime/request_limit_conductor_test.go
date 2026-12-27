//go:build enterprise

// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Elastic-2.0
// Licensed under the Elastic License 2.0. See enterprise/LICENSE.

package runtime

import (
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

// A remote bundle that turns on strict mode must apply to a follower set to
// unlimited, and strict mode must not run there without a request limit.
func TestConductorStrictBundleAddsRequestLimit(t *testing.T) {
	s, signer := newConductorApplyTestServer(t)
	before := s.proxy.CurrentConfig().Clone()
	before.FetchProxy.Monitoring.MaxReqPerMinute = config.NoRequestLimit
	if err := s.Reload(before); err != nil {
		t.Fatal(err)
	}
	bundle := signedRuntimePolicyBundle(t, signer, "bundle-strict", 1, "", "mode: strict\napi_allowlist:\n  - api.example.com\n")
	if _, err := s.ApplyConductorPolicyBundle(bundle, ConductorApplyOptions{Resolver: signer.resolver()}); err != nil {
		t.Fatalf("a stricter bundle must apply: %v", err)
	}
	if live := s.proxy.CurrentConfig(); live.Mode != config.ModeStrict || live.FetchProxy.Monitoring.MaxReqPerMinute != config.DefaultRequestLimit {
		t.Fatalf("live policy: mode=%s limit=%v", live.Mode, live.FetchProxy.Monitoring.MaxReqPerMinute)
	}
}
