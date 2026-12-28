// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"slices"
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

// Retained-request rescans run on the outbound scanner. An informational
// received client ID must not erase a secret that crosses those requests, and
// a client ID the agent sends must still complete across them.
func TestFragmentRescanKeepsSentClientIDAndSecretBesideIt(t *testing.T) {
	sc := rescanScanner(t)
	owner := testCEEIdentity(testSessionA)
	stream := testCEEStream(testSessionA)
	clientID := "123456789012-" + strings.Repeat("ab3d", 8) + ".apps.googleusercontent.com"
	prefix, suffix := clientID[:20], clientID[20:]
	keyHead, keyTail := "AKIA", testAWSKeySuffix
	fb := NewFragmentBuffer(65536, 10, testWindowSecs)
	scan := func(ctx context.Context, pieces ...string) []DLPMatch {
		t.Helper()
		var matches []DLPMatch
		for _, piece := range pieces {
			_, batch := fb.AppendAndScanOwnedBatch(ctx, owner, []FragmentAppend{{
				Group: stream, Stream: stream, Payload: []byte(piece),
			}}, sc)
			if len(batch) > 0 {
				matches = append(matches, batch[0]...)
			}
		}
		return matches
	}
	names := func(matches []DLPMatch) []string {
		out := make([]string, len(matches))
		for i, match := range matches {
			out[i] = match.PatternName
		}
		return out
	}
	if got := names(scan(context.Background(), prefix, suffix)); !slices.Contains(got, patternNameGoogleOAuthClientID) {
		t.Fatalf("sent client ID split across requests: %v", got)
	}
	fb = NewFragmentBuffer(65536, 10, testWindowSecs)
	if got := names(scan(WithInboundDirection(context.Background()), clientID+" "+keyHead, keyTail)); !slices.Contains(got, patternNameAWSAccessID) {
		t.Fatalf("secret beside a received client ID: %v", got)
	}
	if got := names(scan(WithInboundDirection(context.Background()), prefix, suffix)); slices.Contains(got, patternNameGoogleOAuthClientID) {
		t.Fatalf("received client ID enforced across requests: %v", got)
	}
}

// A page that lists an encoded-looking host hasn't leaked anything. The agent
// opening that address would, and so could a client showing a streamed reply, so
// the same text still enforces on both.
func TestEncodedHostnameEnforcesOnlyWhenSent(t *testing.T) {
	cfg := config.Defaults()
	cfg.Internal = nil
	sc := MustNew(cfg)
	defer sc.Close()
	frame := "[GET] https://" + strings.Repeat("0a1b2c3d", 4) + ".frame.vendor.example/ad.html => [200] OK"
	key := "AKIA" + "Z7QX3M9KP2WR8TVN"
	ctx, release := WithSharedDecodes(context.Background())
	defer release()
	for range 2 {
		got := sc.ScanTextForDLPInbound(ctx, frame)
		if !got.Clean || !OnlyInformational(got.Findings()) || !ContainsHostnameExfilMatch(got.Findings()) {
			t.Fatalf("received: clean=%v findings=%+v, want it recorded only", got.Clean, got.Findings())
		}
		if got := sc.ScanTextForDLP(ctx, frame); got.Clean || !ContainsHostnameExfilMatch(got.Matches) || !HasEnforcingMatch(got.Matches) {
			t.Fatalf("sent: clean=%v findings=%+v, want enforcing", got.Clean, got.Findings())
		}
	}
	if got := sc.ScanTextForDLP(WithInboundDirection(ctx), frame); got.Clean || !HasEnforcingMatch(got.Matches) {
		t.Fatalf("streamed reply: clean=%v findings=%+v, want enforcing", got.Clean, got.Findings())
	}
	for name, text := range map[string]string{
		"key beside the host": frame + "\n" + key,
		"key in the host":     "https://" + key + "." + strings.Repeat("0a1b2c3d", 4) + ".vendor.example/",
		"key split by dots":   "https://" + key[:8] + "." + key[8:] + ".vendor.example/",
	} {
		if got := sc.ScanTextForDLPInbound(ctx, text); got.Clean || !HasEnforcingMatch(got.Matches) {
			t.Errorf("%s: clean=%v findings=%+v, want enforcing", name, got.Clean, got.Findings())
		}
	}
}
