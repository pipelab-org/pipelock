//go:build enterprise

// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Elastic-2.0
// Licensed under the Elastic License 2.0. See enterprise/LICENSE.

package runtime

import (
	"testing"

	"github.com/luckyPipewrench/pipelock/enterprise"
	"github.com/luckyPipewrench/pipelock/internal/edition"
)

func TestServerHTTPProxyEgressNamedProfile(t *testing.T) {
	oldFactory := edition.NewEditionFunc
	edition.NewEditionFunc = enterprise.NewEdition
	t.Cleanup(func() { edition.NewEditionFunc = oldFactory })
	token, pub := realValidAgentsLicense(t)
	// A rate override changes the resolved policy hash without changing DLP.
	testHTTPProxyEgressEndToEnd(t,
		"license_require_intermediate: false", "license_key: "+token, "license_public_key: "+pub,
		"agents:", "  client:", "    source_cidrs: [127.0.0.0/8]",
		"    rate_limit:", "      max_requests_per_minute: 90")
}
