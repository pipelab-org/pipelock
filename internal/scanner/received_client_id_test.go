// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

// Direction decides. The same text enforces when it is sent, even when one
// context shares decoded text between both scans.
func TestClientIDEnforcesOnlyWhenSent(t *testing.T) {
	cfg := config.Defaults()
	cfg.Internal = nil
	sc := MustNew(cfg)
	defer sc.Close()
	text := "client_id 123456789012-" + strings.Repeat("ab3d", 8) + ".apps.googleusercontent.com"
	ctx, release := WithSharedDecodes(context.Background())
	defer release()
	for range 2 {
		if got := sc.ScanTextForDLPInbound(ctx, text); !got.Clean || !OnlyInformational(got.Findings()) {
			t.Fatalf("received: clean=%v findings=%+v, want informational only", got.Clean, got.Findings())
		}
		if got := sc.ScanTextForDLP(ctx, text); got.Clean || !HasEnforcingMatch(got.Matches) {
			t.Fatalf("sent: clean=%v findings=%+v, want enforcing", got.Clean, got.Findings())
		}
	}
}
