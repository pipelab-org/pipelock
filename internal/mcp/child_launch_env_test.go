// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"slices"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/launchcontract"
)

func TestBuildChildEnvKeepsOperatorCAWithoutBundle(t *testing.T) {
	t.Parallel()
	base := []string{"PATH=/bin"}
	extra := []string{"NODE_EXTRA_CA_CERTS=/operator/corp.pem", "NPM_CONFIG_CAFILE=/operator/npm.pem"}

	// No launch contract: unchanged from the plain merge.
	if got := buildChildEnv(base, extra, nil); !slices.Contains(got, "NODE_EXTRA_CA_CERTS=/operator/corp.pem") {
		t.Fatalf("operator CA dropped without a launch contract: %v", got)
	}

	// Child helper without interception: the operator's CA survives next to the proxy.
	plain := launchcontract.Vars(launchcontract.MCPChild, "http://127.0.0.1:1", "", "", "")
	got := buildChildEnv(base, extra, plain)
	if !slices.Contains(got, "NODE_EXTRA_CA_CERTS=/operator/corp.pem") || !slices.Contains(got, "HTTPS_PROXY=http://127.0.0.1:1") ||
		!slices.Contains(got, "NPM_CONFIG_CAFILE=/operator/npm.pem") {
		t.Fatalf("child env = %v, want operator CA and helper proxy", got)
	}

	// With an interception bundle, Pipelock's value replaces the operator's.
	bundled := launchcontract.Vars(launchcontract.MCPChild, "http://127.0.0.1:1", "", "/pipelock/bundle.pem", "")
	got = buildChildEnv(base, extra, bundled)
	if slices.Contains(got, "NODE_EXTRA_CA_CERTS=/operator/corp.pem") || !slices.Contains(got, "NODE_EXTRA_CA_CERTS=/pipelock/bundle.pem") ||
		slices.Contains(got, "NPM_CONFIG_CAFILE=/operator/npm.pem") || !slices.Contains(got, "npm_config_cafile=/pipelock/bundle.pem") {
		t.Fatalf("child env = %v, want the Pipelock bundle only", got)
	}
}
