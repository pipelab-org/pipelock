// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"os"
	"strings"
	"testing"

	"filippo.io/mldsa"

	"github.com/luckyPipewrench/pipelock/internal/contract"
	"github.com/luckyPipewrench/pipelock/internal/contract/activation"
	"github.com/luckyPipewrench/pipelock/internal/pqsig"
)

func TestManifestPartnerProofs(t *testing.T) {
	st := New(t.TempDir())
	hash := putTestContract(t, st)
	alice := newTestSigner(t, "act-alice", "alice")
	partner := newManifestPartner(t)
	wrong := newManifestPartner(t)
	for _, tc := range []struct {
		name   string
		change func(*contract.ActiveManifestEnvelope)
		want   error
	}{
		{name: "both"},
		{name: "missing partner", change: func(env *contract.ActiveManifestEnvelope) {
			env.Signatures[0].MLDSASignature = ""
		}, want: ErrSignature},
		{name: "wrong key", change: func(env *contract.ActiveManifestEnvelope) {
			env.Signatures[0].MLDSASignature = signManifestPartner(t, activation.DomainActiveManifest, env.Body, wrong)
		}, want: ErrSignature},
		{name: "wrong domain", change: func(env *contract.ActiveManifestEnvelope) {
			env.Signatures[0].MLDSASignature = signManifestPartner(t, activation.DomainTombstone, env.Body, partner)
		}, want: ErrSignature},
		{name: "wrong content", change: func(env *contract.ActiveManifestEnvelope) {
			other := env.Body
			other.Generation++
			env.Signatures[0].MLDSASignature = signManifestPartner(t, activation.DomainActiveManifest, other, partner)
		}, want: ErrSignature},
		{name: "bad classical proof", change: func(env *contract.ActiveManifestEnvelope) {
			env.Signatures[0].Signature = "ed25519:" + hex.EncodeToString(make([]byte, ed25519.SignatureSize))
		}, want: ErrSignature},
		{name: "duplicate proof", change: func(env *contract.ActiveManifestEnvelope) {
			env.Signatures = append(env.Signatures, env.Signatures[0])
		}, want: ErrSignature},
		{name: "multiple proof lines", change: func(env *contract.ActiveManifestEnvelope) {
			proof := env.Signatures[0].MLDSASignature
			env.Signatures[0].MLDSASignature = proof + "\n" + proof
		}, want: ErrSignature},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := signedManifest(t, hash, 1, "sha256:genesis", testEnv(), alice)
			roster := testRoster(alice)
			roster.Body.Keys[1].MLDSAPublicKeyHex = pqsig.EncodePublicKey(partner.PublicKey())
			env.Signatures[0].MLDSASignature = signManifestPartner(t, activation.DomainActiveManifest, env.Body, partner)
			if tc.change != nil {
				tc.change(&env)
			}
			_, err := st.ValidateEnvelope(mustJSON(t, env), testOptions(roster, "", 0, 1))
			if !errors.Is(err, tc.want) {
				t.Fatalf("ValidateEnvelope = %v, want %v", err, tc.want)
			}
		})
	}

	env := signedManifest(t, hash, 1, "sha256:genesis", testEnv(), alice)
	env.Signatures[0].MLDSASignature = signManifestPartner(t, activation.DomainActiveManifest, env.Body, partner)
	if _, err := st.ValidateEnvelope(mustJSON(t, env), testOptions(testRoster(alice), "", 0, 1)); !errors.Is(err, ErrSignature) {
		t.Fatalf("unexpected proof without roster pin: got %v", err)
	}
}

func TestManifestPartnerDualControlAliases(t *testing.T) {
	st := New(t.TempDir())
	hash := putTestContract(t, st)
	alice := newTestSigner(t, "act-alice", "alice")
	bob := newTestSigner(t, "act-bob", "bob")
	alicePartner := newManifestPartner(t)
	bobPartner := newManifestPartner(t)
	for _, tc := range []struct {
		name    string
		bob     testSigner
		partner *pqsig.PrivateKey
		alias   bool
	}{
		{name: "distinct", bob: bob, partner: bobPartner},
		{name: "same ML-DSA key", bob: bob, partner: alicePartner, alias: true},
		{name: "same Ed25519 key", bob: testSigner{keyID: bob.keyID, principal: bob.principal, pub: alice.pub, priv: alice.priv}, partner: bobPartner, alias: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			roster := testRoster(alice, tc.bob)
			roster.Body.Keys[1].MLDSAPublicKeyHex = pqsig.EncodePublicKey(alicePartner.PublicKey())
			roster.Body.Keys[2].MLDSAPublicKeyHex = pqsig.EncodePublicKey(tc.partner.PublicKey())
			env := signedManifest(t, hash, 1, "sha256:genesis", testEnv(), alice, tc.bob)
			env.Signatures[0].MLDSASignature = signManifestPartner(t, activation.DomainActiveManifest, env.Body, alicePartner)
			env.Signatures[1].MLDSASignature = signManifestPartner(t, activation.DomainActiveManifest, env.Body, tc.partner)
			_, storeErr := st.ValidateEnvelope(mustJSON(t, env), testOptions(roster, "", 0, 2))
			cliErr := activation.ValidateManifestDualControl(env, roster, testNow, activation.Policy{RequiredSignatures: 2})
			if tc.alias {
				if !errors.Is(storeErr, ErrDualControl) || !errors.Is(cliErr, activation.ErrDualControl) {
					t.Fatalf("shared key counted twice, store = %v, CLI = %v", storeErr, cliErr)
				}
			} else if storeErr != nil || cliErr != nil {
				t.Fatalf("two distinct approvals refused, store = %v, CLI = %v", storeErr, cliErr)
			}
		})
	}
}

func TestManifestPartnerMigration(t *testing.T) {
	st := New(t.TempDir())
	hash := putTestContract(t, st)
	operator := newTestSigner(t, "act-alice", "alice")
	classical := testOptions(testRoster(operator), "", 0, 1)
	gen1 := signedManifest(t, hash, 1, "sha256:genesis", testEnv(), operator)
	raw1 := mustJSON(t, gen1)
	gen1Hash, err := st.WriteActive(raw1, classical)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Reload(classical); err != nil {
		t.Fatal(err)
	}
	gen2 := signedManifest(t, hash, 2, gen1Hash, testEnv(), operator)
	raw2 := mustJSON(t, gen2)
	cutover, err := st.WriteActive(raw2, classical)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Reload(classical); err != nil {
		t.Fatal(err)
	}

	partner := newManifestPartner(t)
	dual := testOptions(testRoster(operator), "", 0, 1)
	dual.Roster.Body.Keys[1].MLDSAPublicKeyHex = pqsig.EncodePublicKey(partner.PublicKey())
	journalBefore := readPartnerTestJournal(t, st)
	dual.LegacyManifestHash = cutover
	if _, err := st.ValidateEnvelope(raw2, dual); !errors.Is(err, ErrSignature) {
		t.Fatalf("pinned legacy manifest passed as a new approval: %v", err)
	}
	if got, err := st.Reload(dual); err != nil || got.ManifestHash != cutover {
		t.Fatalf("recover pinned manifest = %s, %v", got.ManifestHash, err)
	}
	if got := readPartnerTestJournal(t, st); got != journalBefore {
		t.Fatal("recovery rewrote the activation journal")
	}
	if _, err := st.Accepted(gen1Hash, dual); err != nil {
		t.Fatalf("legacy ancestor unavailable to rollback: %v", err)
	}
	gen3 := signedManifest(t, hash, 3, cutover, testEnv(), operator)
	gen3.Body.RollbackTarget = gen1Hash
	preimage, err := gen3.Body.SignablePreimage()
	if err != nil {
		t.Fatal(err)
	}
	gen3.Signatures[0].Signature = "ed25519:" + hex.EncodeToString(ed25519.Sign(operator.priv, preimage))
	if _, err := st.WriteActive(mustJSON(t, gen3), dual); !errors.Is(err, ErrSignature) {
		t.Fatalf("classical rollback = %v", err)
	}
	gen3.Signatures[0].MLDSASignature = signManifestPartner(t, activation.DomainActiveManifest, gen3.Body, partner)
	if _, err := st.WriteActive(mustJSON(t, gen3), dual); err != nil {
		t.Fatal(err)
	}
	if got, err := st.Reload(dual); err != nil || got.Envelope.Body.Generation != 3 {
		t.Fatalf("restart with dual rollback = %+v, %v", got.Envelope.Body, err)
	}
	if err := os.WriteFile(st.activePath(), raw2, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Reload(dual); !errors.Is(err, ErrGeneration) {
		t.Fatalf("superseded legacy manifest restored on restart: %v", err)
	}
}

func TestManifestPartnerMigrationRejectsStrippedActiveProofAndMissingActive(t *testing.T) {
	st := New(t.TempDir())
	hash := putTestContract(t, st)
	alice := newTestSigner(t, "act-alice", "alice")
	bob := newTestSigner(t, "act-bob", "bob")
	alicePartner := newManifestPartner(t)
	bobPartner := newManifestPartner(t)

	// Gen 1 accepted during incremental migration: Alice already signs with ML-DSA, Bob does not yet.
	partialRoster := testRoster(alice, bob)
	partialRoster.Body.Keys[1].MLDSAPublicKeyHex = pqsig.EncodePublicKey(alicePartner.PublicKey())
	partialOpts := testOptions(partialRoster, "", 0, 2)
	gen1 := signedManifest(t, hash, 1, "sha256:genesis", testEnv(), alice, bob)
	gen1.Signatures[0].MLDSASignature = signManifestPartner(t, activation.DomainActiveManifest, gen1.Body, alicePartner)
	cutover, err := st.WriteActive(mustJSON(t, gen1), partialOpts)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Reload(partialOpts); err != nil {
		t.Fatal(err)
	}

	// Bob enrolls ML-DSA and operator pins gen1 as LegacyManifestHash.
	fullRoster := testRoster(alice, bob)
	fullRoster.Body.Keys[1].MLDSAPublicKeyHex = pqsig.EncodePublicKey(alicePartner.PublicKey())
	fullRoster.Body.Keys[2].MLDSAPublicKeyHex = pqsig.EncodePublicKey(bobPartner.PublicKey())
	fullOpts := testOptions(fullRoster, "", 0, 2)
	fullOpts.LegacyManifestHash = cutover

	// Tamper active.json by stripping Alice's already-accepted ML-DSA proof while keeping Body identical.
	stripped := gen1
	stripped.Signatures = append([]contract.ManifestSignature(nil), gen1.Signatures...)
	stripped.Signatures[0].MLDSASignature = ""
	if err := os.WriteFile(st.activePath(), mustJSON(t, stripped), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Reload(fullOpts); !errors.Is(err, ErrSignature) {
		t.Fatalf("Reload accepted legacy active.json with stripped ML-DSA proof: %v", err)
	}
	if _, err := st.ValidateCurrentEnvelope(mustJSON(t, stripped), fullOpts); !errors.Is(err, ErrSignature) {
		t.Fatalf("ValidateCurrentEnvelope accepted legacy active.json with stripped ML-DSA proof: %v", err)
	}

	// Deleting active.json during migration must also prevent WriteActive from resetting to gen 1.
	if err := os.Remove(st.activePath()); err != nil {
		t.Fatal(err)
	}
	freshGen1 := signedManifest(t, hash, 1, "sha256:genesis", testEnv(), alice, bob)
	freshGen1.Signatures[0].MLDSASignature = signManifestPartner(t, activation.DomainActiveManifest, freshGen1.Body, alicePartner)
	freshGen1.Signatures[1].MLDSASignature = signManifestPartner(t, activation.DomainActiveManifest, freshGen1.Body, bobPartner)
	if _, err := st.WriteActive(mustJSON(t, freshGen1), fullOpts); !errors.Is(err, ErrContractHistory) {
		t.Fatalf("WriteActive bypassed missing active.json during migration: %v", err)
	}
}

func TestTombstonePartnerProof(t *testing.T) {
	st := New(t.TempDir())
	hash := putTestContract(t, st)
	operator := newTestSigner(t, "act-alice", "alice")
	partner := newManifestPartner(t)
	roster := testRoster(operator)
	roster.Body.Keys[1].MLDSAPublicKeyHex = pqsig.EncodePublicKey(partner.PublicKey())
	opts := testOptions(roster, "", 0, 1)
	tombstone := signTestTombstone(t, newTombstoneBody(hash, operator), operator)
	if _, err := st.PutTombstone(mustJSON(t, tombstone), opts); !errors.Is(err, ErrTombstoneSignature) {
		t.Fatalf("classical-only tombstone: %v", err)
	}
	preimage, err := tombstone.Body.SignablePreimage()
	if err != nil {
		t.Fatal(err)
	}
	tombstone.MLDSASignature, err = activation.DomainTombstone.Sign(partner, preimage)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.PutTombstone(mustJSON(t, tombstone), opts); err != nil {
		t.Fatal(err)
	}
	if _, found, err := st.LoadTombstone(hash, opts); err != nil || !found {
		t.Fatalf("dual-signed tombstone found = %v, err = %v", found, err)
	}
}

func newManifestPartner(t *testing.T) *pqsig.PrivateKey {
	t.Helper()
	key, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func signManifestPartner(t *testing.T, domain pqsig.Domain, body contract.ActiveManifest, partner *pqsig.PrivateKey) string {
	t.Helper()
	preimage, err := body.SignablePreimage()
	if err != nil {
		t.Fatal(err)
	}
	proof, err := domain.Sign(partner, preimage)
	if err != nil {
		t.Fatal(err)
	}
	return proof
}

func readPartnerTestJournal(t *testing.T, st Store) string {
	t.Helper()
	data, err := os.ReadFile(st.journalPath())
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestValidateLegacyManifestPinAndMigrationErrors(t *testing.T) {
	if err := ValidateLegacyManifestPin("", ""); err != nil {
		t.Fatalf("empty pin = %v, want nil", err)
	}
	validHash := "sha256:" + strings.Repeat("a", 64)
	if err := ValidateLegacyManifestPin(validHash, ""); !errors.Is(err, ErrContractHistory) {
		t.Fatalf("pin without root partner = %v, want ErrContractHistory", err)
	}
	if err := ValidateLegacyManifestPin("not-a-hash", "deadbeef"); err == nil {
		t.Fatal("invalid hash format accepted")
	}
	if err := ValidateLegacyManifestPin(validHash, "deadbeef"); err != nil {
		t.Fatalf("valid pin = %v, want nil", err)
	}
	s := New(t.TempDir())
	if _, err := s.withLegacyHistory(Options{LegacyManifestHash: validHash}); !errors.Is(err, ErrContractHistory) {
		t.Fatalf("missing pinned legacy history = %v, want ErrContractHistory", err)
	}
	if _, err := s.recoverLegacyCurrent([]byte("{"), Options{LegacyManifestHash: validHash}, false); !errors.Is(err, ErrDecode) {
		t.Fatalf("malformed json in recoverLegacyCurrent = %v, want ErrDecode", err)
	}
	if _, err := s.recoverLegacyCurrent([]byte(`{"body":{"generation":1}}`), Options{LegacyManifestHash: validHash}, false); !errors.Is(err, ErrSignature) {
		t.Fatalf("mismatched hash in recoverLegacyCurrent = %v, want ErrSignature", err)
	}
}

func TestValidateMigrationStartupBranches(t *testing.T) {
	empty := New(t.TempDir())
	validHash := "sha256:" + strings.Repeat("b", 64)
	if _, err := empty.validateMigrationStartup(State{}, Options{LegacyManifestHash: validHash}); err == nil {
		t.Fatal("validateMigrationStartup accepted missing history")
	}

	st := New(t.TempDir())
	hash := putTestContract(t, st)
	operator := newTestSigner(t, "act-alice", "alice")
	opts := testOptions(testRoster(operator), "", 0, 1)
	gen1 := signedManifest(t, hash, 1, "sha256:genesis", testEnv(), operator)
	gen1Hash, err := st.WriteActive(mustJSON(t, gen1), opts)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Reload(opts); err != nil {
		t.Fatal(err)
	}
	opts.LegacyManifestHash = gen1Hash

	matched, err := st.validateMigrationStartup(State{ManifestHash: gen1Hash, Envelope: gen1}, opts)
	if err != nil || matched.AcceptedPath == "" {
		t.Fatalf("matching active manifest = (%+v, %v), want AcceptedPath set", matched, err)
	}
	if _, err := st.validateMigrationStartup(State{ManifestHash: validHash, Envelope: gen1}, opts); !errors.Is(err, ErrGeneration) {
		t.Fatalf("superseded active manifest = %v, want ErrGeneration", err)
	}
	badPrior := gen1
	badPrior.Body.Generation = 2
	badPrior.Body.PriorManifestHash = validHash
	if _, err := st.validateMigrationStartup(State{ManifestHash: validHash, Envelope: badPrior}, opts); !errors.Is(err, ErrPriorManifest) {
		t.Fatalf("wrong prior manifest = %v, want ErrPriorManifest", err)
	}
}
