// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package signing

import (
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/contract"
	"github.com/luckyPipewrench/pipelock/internal/pqsig"
)

func makeRosterPartner(t *testing.T, purpose KeyPurpose) (*pqsig.PrivateKey, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "partner.json")
	pub, err := pqsig.GenerateKeyFile(path, string(purpose))
	if err != nil {
		t.Fatal(err)
	}
	priv, err := pqsig.LoadKeyFile(path, string(purpose))
	if err != nil {
		t.Fatal(err)
	}
	return priv, pub
}

func TestMLDSARosterRootPin(t *testing.T) {
	root, rootHex := makeRosterPartner(t, PurposeRosterRoot)
	_, signerHex := makeRosterPartner(t, PurposeReceiptSigning)
	_, otherHex := makeRosterPartner(t, PurposeReceiptSigning)
	for _, tt := range []struct {
		name   string
		pin    string
		change func(*contract.RosterEnvelope)
		want   error
	}{
		{name: "dual", pin: rootHex},
		{name: "uppercase root hex with whitespace", pin: rootHex, change: func(e *contract.RosterEnvelope) {
			e.Body.Keys[0].MLDSAPublicKeyHex = " " + strings.ToUpper(rootHex) + " "
			data, err := e.Body.SignablePreimage()
			if err != nil {
				t.Fatal(err)
			}
			seed, err := hex.DecodeString(testRosterSeedHex)
			if err != nil {
				t.Fatal(err)
			}
			e.Signature = "ed25519:" + hex.EncodeToString(ed25519.Sign(ed25519.NewKeyFromSeed(seed), data))
			e.MLDSASignature, err = DomainKeyRoster.Sign(root, data)
			if err != nil {
				t.Fatal(err)
			}
		}},
		{name: "unpaired active alias of paired key", pin: rootHex, change: func(e *contract.RosterEnvelope) {
			alias := e.Body.Keys[1]
			alias.KeyID = "receipt-alias"
			alias.MLDSAPublicKeyHex = ""
			e.Body.Keys = append(e.Body.Keys, alias)
			data, err := e.Body.SignablePreimage()
			if err != nil {
				t.Fatal(err)
			}
			seed, err := hex.DecodeString(testRosterSeedHex)
			if err != nil {
				t.Fatal(err)
			}
			e.Signature = "ed25519:" + hex.EncodeToString(ed25519.Sign(ed25519.NewKeyFromSeed(seed), data))
			e.MLDSASignature, err = DomainKeyRoster.Sign(root, data)
			if err != nil {
				t.Fatal(err)
			}
		}, want: ErrRosterInvalid},
		{name: "revoked unpaired alias allowed", pin: rootHex, change: func(e *contract.RosterEnvelope) {
			alias := e.Body.Keys[1]
			alias.KeyID = "receipt-alias-revoked"
			alias.Status = contract.KeyStatusRevoked
			alias.MLDSAPublicKeyHex = ""
			e.Body.Keys = append(e.Body.Keys, alias)
			data, err := e.Body.SignablePreimage()
			if err != nil {
				t.Fatal(err)
			}
			seed, err := hex.DecodeString(testRosterSeedHex)
			if err != nil {
				t.Fatal(err)
			}
			e.Signature = "ed25519:" + hex.EncodeToString(ed25519.Sign(ed25519.NewKeyFromSeed(seed), data))
			e.MLDSASignature, err = DomainKeyRoster.Sign(root, data)
			if err != nil {
				t.Fatal(err)
			}
		}},
		{name: "missing pin", want: ErrRosterSignatureInvalid},
		{name: "different pin", pin: otherHex, want: ErrRosterRootFingerprintMismatch},
		{name: "missing signature", pin: rootHex, change: func(e *contract.RosterEnvelope) { e.MLDSASignature = "" }, want: ErrRosterSignatureInvalid},
		{name: "partner substitution", pin: rootHex, change: func(e *contract.RosterEnvelope) {
			e.Body.Keys[1].MLDSAPublicKeyHex = otherHex
			data, err := e.Body.SignablePreimage()
			if err != nil {
				t.Fatal(err)
			}
			seed, err := hex.DecodeString(testRosterSeedHex)
			if err != nil {
				t.Fatal(err)
			}
			e.Signature = "ed25519:" + hex.EncodeToString(ed25519.Sign(ed25519.NewKeyFromSeed(seed), data))
		}, want: ErrRosterSignatureInvalid},
	} {
		t.Run(tt.name, func(t *testing.T) {
			path, fp := rosterFixture(t, preSignOpt(func(e *contract.RosterEnvelope) {
				e.Body.Keys[0].MLDSAPublicKeyHex = rootHex
				e.Body.Keys[1].MLDSAPublicKeyHex = signerHex
				data, err := e.Body.SignablePreimage()
				if err != nil {
					t.Fatal(err)
				}
				e.MLDSASignature, err = DomainKeyRoster.Sign(root, data)
				if err != nil {
					t.Fatal(err)
				}
			}), postSignOpt(func(e *contract.RosterEnvelope) {
				if tt.change != nil {
					tt.change(e)
				}
			}))
			if _, err := LoadRosterWithMLDSA(path, fp, tt.pin); !errors.Is(err, tt.want) {
				t.Fatalf("LoadRosterWithMLDSA = %v, want %v", err, tt.want)
			}
		})
	}
}

func TestMLDSARootTransition(t *testing.T) {
	oldKey, oldPin := makeRosterPartner(t, PurposeRosterRoot)
	newKey, newPin := makeRosterPartner(t, PurposeRosterRoot)
	for _, tt := range []struct {
		name   string
		pins   RootTransitionPins
		mutate func(*RootTransitionEnvelope)
		want   error
	}{
		{name: "rotate", pins: RootTransitionPins{OldMLDSAPin: oldPin, NewMLDSAPin: newPin}},
		{name: "uppercase whitespace body pin", pins: RootTransitionPins{OldMLDSAPin: oldPin, NewMLDSAPin: newPin}, mutate: func(e *RootTransitionEnvelope) {
			e.Body.NewMLDSAPublicKeyHex = " " + strings.ToUpper(newPin) + " "
			preimage, err := e.Body.SignablePreimage()
			if err != nil {
				t.Fatal(err)
			}
			oldSeed, err := hex.DecodeString(testRTOldSeedHex)
			if err != nil {
				t.Fatal(err)
			}
			newSeed, err := hex.DecodeString(testRTNewSeedHex)
			if err != nil {
				t.Fatal(err)
			}
			e.OldSignature = "ed25519:" + hex.EncodeToString(ed25519.Sign(ed25519.NewKeyFromSeed(oldSeed), preimage))
			e.NewSignature = "ed25519:" + hex.EncodeToString(ed25519.Sign(ed25519.NewKeyFromSeed(newSeed), preimage))
			e.OldMLDSASignature, err = DomainRootTransition.Sign(oldKey, preimage)
			if err != nil {
				t.Fatal(err)
			}
			e.NewMLDSASignature, err = DomainRootTransition.Sign(newKey, preimage)
			if err != nil {
				t.Fatal(err)
			}
		}},
		{name: "malformed body ML-DSA pin", pins: RootTransitionPins{OldMLDSAPin: oldPin, NewMLDSAPin: newPin}, mutate: func(e *RootTransitionEnvelope) {
			e.Body.NewMLDSAPublicKeyHex = "not-hex"
		}, want: ErrRootTransitionInvalid},
		{name: "new partner removed", pins: RootTransitionPins{OldMLDSAPin: oldPin}, want: ErrRootTransitionPinMismatch},
		{name: "old partner omitted", pins: RootTransitionPins{NewMLDSAPin: newPin}, want: ErrRootTransitionOldSignatureInvalid},
		{name: "new proof removed", pins: RootTransitionPins{OldMLDSAPin: oldPin, NewMLDSAPin: newPin}, mutate: func(e *RootTransitionEnvelope) {
			e.NewMLDSASignature = ""
		}, want: ErrRootTransitionNewSignatureInvalid},
		{name: "wrong new pin", pins: RootTransitionPins{OldMLDSAPin: oldPin, NewMLDSAPin: oldPin}, want: ErrRootTransitionIdentityRotation},
	} {
		t.Run(tt.name, func(t *testing.T) {
			path, oldPub, newPub, oldFP, _ := rootTransitionFixture(t, envelopeExtJSON, RootKindRoster,
				rtPreSignOpt(func(e *RootTransitionEnvelope) {
					e.Body.NewMLDSAPublicKeyHex = newPin
					preimage, err := e.Body.SignablePreimage()
					if err != nil {
						t.Fatal(err)
					}
					e.OldMLDSASignature, err = DomainRootTransition.Sign(oldKey, preimage)
					if err != nil {
						t.Fatal(err)
					}
					e.NewMLDSASignature, err = DomainRootTransition.Sign(newKey, preimage)
					if err != nil {
						t.Fatal(err)
					}
				}),
				rtPostSignOpt(func(e *RootTransitionEnvelope) {
					if tt.mutate != nil {
						tt.mutate(e)
					}
				}))
			tt.pins.OldFingerprint = oldFP
			if _, err := LoadRootTransitionWithPins(path, oldPub, newPub, tt.pins); !errors.Is(err, tt.want) {
				t.Fatalf("LoadRootTransitionWithPins = %v, want %v", err, tt.want)
			}
		})
	}
}

func TestMLDSARecoveryAuthorization(t *testing.T) {
	key, pin := makeRosterPartner(t, PurposeRecoveryRoot)
	_, wrong := makeRosterPartner(t, PurposeRecoveryRoot)
	now := time.Now().UTC().Truncate(time.Second)
	for _, tt := range []struct {
		name   string
		pin    string
		domain pqsig.Domain
		want   error
	}{
		{"dual", pin, DomainRecoveryAuthorization, nil},
		{"missing pin", "", DomainRecoveryAuthorization, ErrRecoverySignatureInvalid},
		{"wrong pin", wrong, DomainRecoveryAuthorization, ErrRecoverySignatureInvalid},
		{"wrong domain", pin, DomainRootTransition, ErrRecoverySignatureInvalid},
		{"missing proof", pin, "", ErrRecoverySignatureInvalid},
	} {
		t.Run(tt.name, func(t *testing.T) {
			path, pub, fp := recoveryFixture(t, now, envelopeExtJSON, recoveryPreSignOpt(func(e *RecoveryAuthorizationEnvelope) {
				if tt.domain == "" {
					return
				}
				preimage, err := e.Body.SignablePreimage()
				if err != nil {
					t.Fatal(err)
				}
				e.MLDSASignature, err = tt.domain.Sign(key, preimage)
				if err != nil {
					t.Fatal(err)
				}
			}))
			if _, err := LoadRecoveryAuthorizationWithMLDSA(path, pub, fp, testRecoveryTargetHash, now, tt.pin); !errors.Is(err, tt.want) {
				t.Fatalf("LoadRecoveryAuthorizationWithMLDSA = %v, want %v", err, tt.want)
			}
			if tt.want == nil {
				if _, err := InspectRecoveryAuthorizationOfflineWithMLDSA(path, pub, fp, now, tt.pin); err != nil {
					t.Fatal(err)
				}
				if _, err := LoadRecoveryAuthorizationWithMLDSA(path, pub, fp, "wrong-target", now, tt.pin); !errors.Is(err, ErrRecoveryTargetHashMismatch) {
					t.Fatalf("changed recovery target = %v", err)
				}
			}
		})
	}
}
