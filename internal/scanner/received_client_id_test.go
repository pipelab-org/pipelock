// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"encoding/base64"
	"encoding/hex"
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

// A decoded candidate's match is cached on the shared store. Direction is
// per scan, so an inbound informational result must not answer a later send
// of the same bytes, in either order.
func TestEncodedClientIDDirectionSurvivesSharedDecodes(t *testing.T) {
	cfg := config.Defaults()
	cfg.Internal = nil
	sc := MustNew(cfg)
	defer sc.Close()
	id := "123456789012-" + strings.Repeat("ab3d", 8) + ".apps.googleusercontent.com"
	encoded := base64.StdEncoding.EncodeToString([]byte(id))
	for _, order := range [][]bool{{true, false}, {false, true}} {
		ctx, release := WithSharedDecodes(context.Background())
		for _, inbound := range order {
			var got TextDLPResult
			if inbound {
				got = sc.ScanTextForDLPInbound(ctx, encoded)
			} else {
				got = sc.ScanTextForDLP(ctx, encoded)
			}
			wantInfo := inbound
			if got.Clean != wantInfo || OnlyInformational(got.Findings()) != wantInfo || HasEnforcingMatch(got.Matches) == wantInfo {
				t.Fatalf("order %v inbound=%v: clean=%v findings=%+v", order, inbound, got.Clean, got.Findings())
			}
		}
		release()
	}
}

// Only the terminal reassembly pass recovers this nested, split encoding, and it
// builds its own findings. It must apply the same direction.
func TestReassembledClientIDEnforcesOnlyWhenSent(t *testing.T) {
	cfg := config.Defaults()
	cfg.Internal = nil
	sc := MustNew(cfg)
	defer sc.Close()
	split := func(value string) string {
		var pairs []string
		for _, b := range []byte(base64.StdEncoding.EncodeToString([]byte(value))) {
			pairs = append(pairs, hex.EncodeToString([]byte{b}))
		}
		return strings.Join(pairs, ":")
	}
	// The leading word keeps the short-token normalizer from recovering it first.
	id := "note: " + split(strings.Repeat("1", 12)+"-"+strings.Repeat("jkmn", 8)+".apps.googleusercontent.com")
	awsKey := split("AKIA" + "Z7QX3M9KP2WR8TVN")
	ctx, release := WithSharedDecodes(context.Background())
	defer release()
	for range 2 {
		if got := sc.ScanTextForDLPInbound(ctx, id); !got.Clean || !OnlyInformational(got.Findings()) {
			t.Fatalf("received: clean=%v findings=%+v, want informational only", got.Clean, got.Findings())
		}
		if got := sc.ScanTextForDLP(ctx, id); got.Clean || !HasEnforcingMatch(got.Matches) {
			t.Fatalf("sent: clean=%v findings=%+v, want enforcing", got.Clean, got.Findings())
		}
	}
	for _, text := range []string{id + "\n" + awsKey, awsKey + "\n" + id, id + " 20 " + awsKey} {
		if got := sc.ScanTextForDLPInbound(ctx, text); got.Clean || !HasEnforcingMatch(got.Matches) {
			t.Fatalf("received beside a key: clean=%v findings=%+v, want enforcing", got.Clean, got.Findings())
		}
	}
}
