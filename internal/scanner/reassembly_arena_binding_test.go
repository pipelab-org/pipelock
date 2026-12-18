// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

// TestArenaResetDropsStaleWindowBinding syncs two card-sized windows that
// share a 100-byte tail. CanExtendTail accepts that overlap, and SyncTail's
// probe window does not, so the arena resets. The first window's binding must
// miss afterwards. A fresh scan of the first window's own bytes stays available
// because the lookup no longer returns the reset slab.
func TestArenaResetDropsStaleWindowBinding(t *testing.T) {
	cfg := config.Defaults()
	cfg.Internal = nil
	sc := MustNew(cfg)
	t.Cleanup(sc.Close)
	if sc.reassemblyPlan == nil {
		t.Fatal("expected reassembly plan")
	}
	ctx, _, release := WithStreamSharedDecodes(WithInboundDirection(context.Background()))
	defer release()
	shared := contextDecodes(ctx, true)
	if shared == nil {
		t.Fatal("expected stream shared decodes")
	}
	first := strings.Repeat("a", 4096) + strings.Repeat("~", 100)
	second := strings.Repeat("~", 100) + strings.Repeat("!", 4096)

	shared.arenaMu.Lock()
	shared.syncMatchingArenaHeld(sc, "__card_view__", 2, first)
	shared.arenaMu.Unlock()
	before, ok := shared.lookupArenaWindowFor(first, sc.reassemblyPlan)
	if !ok || !before.live() || string(before.arena.slab[before.rawL:before.rawR]) != first {
		t.Fatal("first window was not bound to its own bytes")
	}
	if !before.arena.CanExtendTail(second) {
		t.Fatal("expected the tilde overlap to look extendable")
	}

	shared.arenaMu.Lock()
	shared.syncMatchingArenaHeld(sc, "__card_view__", 2, second)
	shared.arenaMu.Unlock()
	if _, still := shared.lookupArenaWindowFor(first, sc.reassemblyPlan); still {
		t.Fatal("first window stayed bound after the arena reset")
	}
	got, ok := shared.lookupArenaWindowFor(second, sc.reassemblyPlan)
	if !ok || !got.live() || string(got.arena.slab[got.rawL:got.rawR]) != second {
		t.Fatal("second window binding does not hold its own bytes")
	}
}
