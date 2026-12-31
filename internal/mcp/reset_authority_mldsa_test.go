// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"crypto/ed25519"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/mcp/tools"
	"github.com/luckyPipewrench/pipelock/internal/pqsig"
)

func resetMLDSAKey(t *testing.T) *pqsig.PrivateKey {
	t.Helper()
	path := filepath.Join(t.TempDir(), "key.json")
	if _, err := pqsig.GenerateKeyFile(path, "mcp-reset-authority"); err != nil {
		t.Fatal(err)
	}
	key, err := pqsig.LoadKeyFile(path, "mcp-reset-authority")
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func TestResetAuthorityRequiresPinnedMLDSA(t *testing.T) {
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	pinned, other := resetMLDSAKey(t), resetMLDSAKey(t)
	for _, tc := range []struct {
		name   string
		pin    *pqsig.PublicKey
		signer *pqsig.PrivateKey
		change func(*ResetDelegation)
		want   ResetAuthorityResult
	}{
		{name: "no pin, one signature", want: ResetAuthorityAccepted},
		{name: "no pin, two signatures", signer: pinned, want: ResetAuthorityAccepted},
		{name: "pinned, both", pin: pinned.PublicKey(), signer: pinned, want: ResetAuthorityAccepted},
		{name: "pinned, missing", pin: pinned.PublicKey(), want: ResetAuthorityMissingMLDSA},
		{name: "pinned, other key", pin: pinned.PublicKey(), signer: other, want: ResetAuthorityWrongMLDSA},
		{name: "pinned, from another delegation", pin: pinned.PublicKey(), signer: pinned, want: ResetAuthorityWrongMLDSA, change: func(d *ResetDelegation) {
			again, err := MintResetDelegation(private, ResetDelegationRequest{Issuer: "operator", Kind: ResetKindDrift, Target: d.Target, InstanceID: d.InstanceID, Epoch: d.Epoch + 1, IssuedAt: time.Unix(d.IssuedUnix, 0), ExpiresAt: time.Unix(d.ExpiresUnix, 0), Nonce: d.Nonce, MLDSAKey: pinned})
			if err != nil {
				t.Fatal(err)
			}
			d.SignatureMLDSA = again.SignatureMLDSA
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			authority, err := NewResetAuthority(public, "mcp://fixture")
			if err != nil {
				t.Fatal(err)
			}
			authority.RequireMLDSA(tc.pin)
			nonce, err := NewResetNonce()
			if err != nil {
				t.Fatal(err)
			}
			now := time.Now()
			d, err := MintResetDelegation(private, ResetDelegationRequest{Issuer: "operator", Kind: ResetKindDrift, Target: authority.Target(), InstanceID: authority.InstanceID(), IssuedAt: now, ExpiresAt: now.Add(time.Minute), Nonce: nonce, MLDSAKey: tc.signer})
			if err != nil {
				t.Fatal(err)
			}
			if tc.change != nil {
				tc.change(&d)
			}
			raw, err := MarshalResetDelegation(d)
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(t.TempDir(), "reset")
			if err := os.WriteFile(path, raw, 0o600); err != nil {
				t.Fatal(err)
			}
			var epoch atomic.Uint64
			got := authority.ConsumeFile(path, ResetKindDrift, newResetAtomicEpoch(&epoch))
			if got.Result != tc.want {
				t.Fatalf("result = %s, want %s", got.Result, tc.want)
			}
			if advanced := epoch.Load() == 1; advanced != (tc.want == ResetAuthorityAccepted) {
				t.Fatalf("epoch advanced = %v after %s", advanced, got.Result)
			}
		})
	}
}

// Adding, changing or removing the ML-DSA pin must replace a running authority,
// or a reload would leave the old requirement in force.
func TestListenerResetAuthorityFollowsTheMLDSAPin(t *testing.T) {
	public, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	states := newMCPListenerClientStates(nil)
	first, second := resetMLDSAKey(t).PublicKey(), resetMLDSAKey(t).PublicKey()
	var previous *ResetAuthority
	for i, pin := range []*pqsig.PublicKey{nil, first, second, nil} {
		cfg := &tools.ToolScanConfig{DetectDrift: true, ListenerDriftResetFile: "reset", ListenerDriftResetTarget: "mcp://fixture", ListenerDriftResetAuthorityPublicKey: public, ListenerDriftResetAuthorityMLDSAKey: pin}
		if previous != nil && resetAuthorityMatchesToolConfig(previous, "reset", cfg) {
			t.Fatalf("step %d: the old authority still matches", i)
		}
		authority, err := states.authorityForToolDriftReset(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if authority == previous || authority.mldsaKey != pin || !resetAuthorityMatchesToolConfig(authority, "reset", cfg) {
			t.Fatalf("step %d: the pin wasn't applied", i)
		}
		previous = authority
	}
}
