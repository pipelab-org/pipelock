// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package receipt

import "testing"

// The proxy and MCP egress-evidence writers sign this kind, so it must not be
// declared fixture-only again. TestLivePayloadKindsHaveProductionProducers
// checks that the named producer reaches it.
func TestSecretEgressDecisionIsDeclaredLive(t *testing.T) {
	t.Parallel()
	entry, ok := payloadMaturity[PayloadSecretEgressDecisionV1]
	if !ok || entry.maturity != PayloadMaturityLive || entry.producer == nil {
		t.Fatal("secret-egress decisions are signed in production and must be declared live with a producer")
	}
}
