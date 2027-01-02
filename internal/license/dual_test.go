// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package license

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"filippo.io/mldsa"

	"github.com/luckyPipewrench/pipelock/internal/pqsig"
)

func TestDualToken(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	pq, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	claims := License{ID: "synthetic", Email: "test@example.com", Features: []string{FeatureFleet}}
	v1, err := Issue(claims, priv)
	if err != nil {
		t.Fatal(err)
	}
	v2, err := IssueDual(claims, priv, pq)
	if err != nil {
		t.Fatal(err)
	}
	if decoded, err := DecodeUnverified(v2); err != nil || decoded.ID != claims.ID {
		t.Fatalf("decode v2: %v", err)
	}
	payload, classical, pqLine, err := splitDualToken(v2)
	if err != nil {
		t.Fatal(err)
	}
	v2Body, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(v2, dualTokenPrefix))
	if err != nil {
		t.Fatal(err)
	}
	v2Damaged := append([]byte(nil), v2Body...)
	v2Damaged[len(payload)] ^= 1
	v2BadPQ := append([]byte(nil), v2Body...)
	pqBodyStart := len(payload) + ed25519.SignatureSize + strings.LastIndexByte(pqLine, ':') + 1
	if v2BadPQ[pqBodyStart] == 'A' {
		v2BadPQ[pqBodyStart] = 'B'
	} else {
		v2BadPQ[pqBodyStart] = 'A'
	}
	noClassical := append(append([]byte(nil), payload...), []byte(pqLine)...)
	legacyPayload, legacySignature, err := splitToken(v1)
	if err != nil {
		t.Fatal(err)
	}
	wrongVersion := append(append(append([]byte(nil), legacyPayload...), legacySignature...), []byte(pqLine)...)
	for _, tt := range []struct {
		name, token string
		keys        []*pqsig.PublicKey
		wantError   bool
	}{
		{"legacy", v1, nil, false},
		{"dual", v2, []*pqsig.PublicKey{pq.PublicKey()}, false},
		{"untrusted", v2, nil, true},
		{"missing classical", dualTokenPrefix + base64.RawURLEncoding.EncodeToString(noClassical), []*pqsig.PublicKey{pq.PublicKey()}, true},
		{"missing ML-DSA", dualTokenPrefix + base64.RawURLEncoding.EncodeToString(v2Body[:len(payload)+ed25519.SignatureSize]), []*pqsig.PublicKey{pq.PublicKey()}, true},
		{"classical signature for wrong version", dualTokenPrefix + base64.RawURLEncoding.EncodeToString(wrongVersion), []*pqsig.PublicKey{pq.PublicKey()}, true},
		{"bad classical", dualTokenPrefix + base64.RawURLEncoding.EncodeToString(v2Damaged), []*pqsig.PublicKey{pq.PublicKey()}, true},
		{"bad ML-DSA", dualTokenPrefix + base64.RawURLEncoding.EncodeToString(v2BadPQ), []*pqsig.PublicKey{pq.PublicKey()}, true},
		{"stripped", tokenPrefix + base64.RawURLEncoding.EncodeToString(append(payload[:len(payload):len(payload)], classical...)), nil, true},
		{"relabeled", dualTokenPrefix + strings.TrimPrefix(v1, tokenPrefix), []*pqsig.PublicKey{pq.PublicKey()}, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := VerifyTokenWithOptions(tt.token, VerifyOptions{RootPub: pub, RootMLDSA: tt.keys})
			if (err != nil) != tt.wantError || !tt.wantError && got.ID != claims.ID {
				t.Fatalf("verified ID %q, error %v", got.ID, err)
			}
		})
	}
	if err := checkLicenseVersion(1, false); !errors.Is(err, errLegacyLicenseDisabled) {
		t.Fatalf("v1 with legacy disabled: %v", err)
	}
	if err := checkLicenseVersion(2, false); err != nil {
		t.Fatalf("v2 with legacy disabled: %v", err)
	}
}

func TestDualChain(t *testing.T) {
	root, rootKey := newDualTestKeys(t)
	issuer, issuerKey := newDualTestKeys(t)
	wrong, _ := newDualTestKeys(t)
	now := time.Now().Truncate(time.Second)
	claims := License{ID: "synthetic", Email: "subject@example.com", ExpiresAt: now.Add(time.Hour).Unix(), Features: []string{FeatureFleet, FeatureAgents}}
	intClaims := IntermediatePayload{
		Purpose: PurposeLicenseSigning, Algorithm: AlgorithmEd25519, Serial: "synthetic-issuer",
		PublicKey: hex.EncodeToString(issuer.ed), IssuedAt: now.Unix(),
		NotBefore: now.Add(-time.Minute).Unix(), NotAfter: now.Add(time.Hour).Unix(),
	}
	v1Cert, err := SignIntermediate(intClaims, rootKey.ed)
	if err != nil {
		t.Fatal(err)
	}
	v2Cert, err := SignIntermediateDual(intClaims, rootKey.ed, rootKey.pq, issuer.pq)
	if err != nil {
		t.Fatal(err)
	}
	certV1, certV2 := mustMarshal(t, v1Cert), mustMarshal(t, v2Cert)
	v1Token, err := Issue(claims, issuerKey.ed)
	if err != nil {
		t.Fatal(err)
	}
	v2Token, err := IssueDual(claims, issuerKey.ed, issuerKey.pq)
	if err != nil {
		t.Fatal(err)
	}
	crlClaims := CRLPayload{Generation: 1, IssuedAt: now.Unix(), ExpiresAt: now.Add(time.Hour).Unix()}
	v1CRL, err := SignCRL(crlClaims, rootKey.ed)
	if err != nil {
		t.Fatal(err)
	}
	v2CRL, err := SignCRLDual(crlClaims, rootKey.ed, rootKey.pq)
	if err != nil {
		t.Fatal(err)
	}
	crlClaims.RevokedIntermediates = []RevokedIntermediate{{Serial: intClaims.Serial, RevokedAt: now.Unix()}}
	revoked, err := SignCRLDual(crlClaims, rootKey.ed, rootKey.pq)
	if err != nil {
		t.Fatal(err)
	}
	missing := v2Cert
	missing.MLDSASignature = ""
	// A valid ML-DSA signature in the CRL domain cannot verify a certificate.
	swapped := v2Cert
	swapped.MLDSASignature, err = crlDomain.Sign(rootKey.pq, v2Cert.payload)
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name, token  string
		cert         []byte
		keys         dualPublicTestKeys
		crl          *CRL
		at           time.Time
		want         error
		wantAnyError bool
	}{
		{name: "v1 under v1", token: v1Token, cert: certV1, keys: root, crl: &v1CRL, at: now},
		{name: "v1 under v2", token: v1Token, cert: certV2, keys: root, crl: &v2CRL, at: now},
		{name: "v2 under v2", token: v2Token, cert: certV2, keys: root, crl: &v2CRL, at: now},
		{name: "v2 under v1", token: v2Token, cert: certV1, keys: root, crl: &v2CRL, at: now, want: pqsig.ErrNoKey},
		{name: "v1 CRL for v2", token: v2Token, cert: certV2, keys: root, crl: &v1CRL, at: now, wantAnyError: true},
		{name: "missing certificate ML-DSA", token: v2Token, cert: mustMarshal(t, missing), keys: root, crl: &v2CRL, at: now, want: ErrIntermediateSignature},
		{name: "swapped domain", token: v2Token, cert: mustMarshal(t, swapped), keys: root, crl: &v2CRL, at: now, want: pqsig.ErrSignature},
		{name: "wrong classical root", token: v2Token, cert: certV2, keys: dualPublicTestKeys{wrong.ed, root.pq}, crl: &v2CRL, at: now, want: ErrIntermediateSignature},
		{name: "wrong ML-DSA root", token: v2Token, cert: certV2, keys: dualPublicTestKeys{root.ed, wrong.pq}, crl: &v2CRL, at: now, want: pqsig.ErrSignature},
		{name: "expired intermediate", token: v2Token, cert: certV2, keys: root, crl: &v2CRL, at: now.Add(2 * time.Hour), want: ErrIntermediateExpired},
		{name: "early intermediate", token: v2Token, cert: certV2, keys: root, crl: &v2CRL, at: now.Add(-2 * time.Minute), want: ErrIntermediateNotYetValid},
		{name: "revoked intermediate", token: v2Token, cert: certV2, keys: root, crl: &revoked, at: now, want: ErrIntermediateRevoked},
	} {
		t.Run(tt.name, func(t *testing.T) {
			for _, require := range []bool{false, true} {
				lic, err := VerifyTokenWithOptions(tt.token, VerifyOptions{
					RootPub: tt.keys.ed, RootMLDSA: []*pqsig.PublicKey{tt.keys.pq}, CRL: tt.crl,
					Intermediate: tt.cert, Now: tt.at, RequireIntermediate: require,
				})
				switch {
				case tt.wantAnyError && err == nil:
					t.Fatalf("require=%t: expected rejection", require)
				case tt.want != nil && !errors.Is(err, tt.want):
					t.Fatalf("require=%t: got %v, want %v", require, err, tt.want)
				case tt.want == nil && !tt.wantAnyError && (err != nil || lic.ID != claims.ID):
					t.Fatalf("require=%t: got ID %q, error %v", require, lic.ID, err)
				}
			}
		})
	}
}

func TestDualCRLHighWater(t *testing.T) {
	root, key := newDualTestKeys(t)
	now := time.Now().Truncate(time.Second)
	path := filepath.Join(t.TempDir(), "revocations.json")
	opts := VerifyOptions{RootPub: root.ed, RootMLDSA: []*pqsig.PublicKey{root.pq}, Now: now}
	for _, tt := range []struct {
		name       string
		generation uint64
		dual       bool
		dualToken  bool
		want       string
	}{
		{"wrong version before advancing", 100, false, true, "requires a v2 CRL"},
		{"initial v1", 4, false, false, ""},
		{"v2 cannot roll back v1", 3, true, true, "rollback rejected"},
		{"v2 cannot replace same generation", 4, true, true, "must advance"},
		{"v2 advances", 5, true, true, ""},
		{"later v1 cannot replace v2", 100, false, false, "downgrade rejected"},
		{"v2 cannot roll back v2", 4, true, true, "rollback rejected"},
		{"v2 current is repeatable", 5, true, true, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			claims := CRLPayload{Generation: tt.generation, IssuedAt: now.Unix(), ExpiresAt: now.Add(time.Hour).Unix()}
			var crl CRL
			var err error
			if tt.dual {
				crl, err = SignCRLDual(claims, key.ed, key.pq)
			} else {
				crl, err = SignCRL(claims, key.ed)
			}
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, mustMarshal(t, crl), 0o600); err != nil {
				t.Fatal(err)
			}
			token := tokenPrefix
			if tt.dualToken {
				token = dualTokenPrefix
			}
			result, err := LoadAndVerifyCRLForToken(path, token, opts)
			if tt.want == "" {
				if err != nil || result.Payload.Generation != tt.generation {
					t.Fatalf("generation %d, error %v", result.Payload.Generation, err)
				}
			} else if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("got %v, want %q", err, tt.want)
			}
		})
	}

	if err := os.Remove(CRLHighWaterPath(path)); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadAndVerifyCRLForToken(path, dualTokenPrefix, opts); err != nil {
		t.Fatalf("recover primary from v2 anchor: %v", err)
	}
	for _, p := range []string{CRLHighWaterPath(path), CRLHighWaterAnchorPath(path)} {
		if err := os.Remove(p); err != nil {
			t.Fatal(err)
		}
	}
	if err := ResetCRLHighWater(path, 5); err != nil {
		t.Fatal(err)
	}
	if _, err := AdvanceCRLHighWater(path, 6); err == nil {
		t.Fatal("explicit generation reset removed the persisted v2 floor")
	}
	for _, p := range []string{CRLHighWaterPath(path), CRLHighWaterAnchorPath(path)} {
		if err := writeCRLHighWaterFileForCRL(p, path, 4); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := AdvanceCRLHighWater(path, 6); err == nil || !strings.Contains(err.Error(), "persisted v2 context") {
		t.Fatalf("restored v1 sidecars escaped the v2 floor: %v", err)
	}
	if err := os.WriteFile(crlHighWaterContextPath(path), []byte("{corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := AdvanceCRLHighWater(path, 6); err == nil {
		t.Fatal("corrupt CRL high-water context was ignored alongside v1 sidecars")
	}
}

func TestDualFeatureGatesAndReload(t *testing.T) {
	root, key := newDualTestKeys(t)
	claims := License{ID: "synthetic", Email: "subject@example.com", Features: []string{FeatureFleet, FeatureAgents}}
	token, err := IssueDual(claims, key.ed, key.pq)
	if err != nil {
		t.Fatal(err)
	}
	in := FleetVerifyInputs{LicenseKey: token, PublicKeyHex: hex.EncodeToString(root.ed), RootMLDSA: []*pqsig.PublicKey{root.pq}}
	for _, gate := range []func(FleetVerifyInputs) (License, error){VerifyFleetWithOptions, VerifyAgentsWithOptions} {
		if got, err := gate(in); err != nil || got.ID != claims.ID {
			t.Fatalf("feature gate: ID %q, error %v", got.ID, err)
		}
	}
	if _, class := ClassifyReloadWithOptions(in); class != ReloadVerified {
		t.Fatalf("valid replacement classified as %v", class)
	}
	in.RootMLDSA = []*pqsig.PublicKey{}
	if _, class := ClassifyReloadWithOptions(in); class != ReloadUnverifiable {
		t.Fatalf("untrusted replacement classified as %v", class)
	}
	if _, err := VerifyFleetWithOptions(in); !errors.Is(err, ErrFleetLicenseRequired) {
		t.Fatalf("fleet accepted untrusted v2 token: %v", err)
	}
	if _, err := VerifyAgentsWithOptions(in); !errors.Is(err, ErrAgentsLicenseRequired) {
		t.Fatalf("agents accepted untrusted v2 token: %v", err)
	}
}

type dualPublicTestKeys struct {
	ed ed25519.PublicKey
	pq *pqsig.PublicKey
}

type dualPrivateTestKeys struct {
	ed ed25519.PrivateKey
	pq *pqsig.PrivateKey
}

func newDualTestKeys(t *testing.T) (dualPublicTestKeys, dualPrivateTestKeys) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	pq, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	return dualPublicTestKeys{pub, pq.PublicKey()}, dualPrivateTestKeys{priv, pq}
}

func mustMarshal(t *testing.T, value any) []byte {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestDualIssuanceExport(t *testing.T) {
	pub, keys := newDualTestKeys(t)
	wrong, _ := newDualTestKeys(t)
	claims := License{ID: "synthetic", Email: "subject@example.com"}
	token, err := IssueDual(claims, keys.ed, keys.pq)
	if err != nil {
		t.Fatal(err)
	}
	payload := BuildIssuanceExportFromToken(token, claims, "[]", time.Now())
	export, err := SignIssuanceExportDual(payload, keys.ed, keys.pq)
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name      string
		change    func(*IssuanceExport)
		pins      []*pqsig.PublicKey
		wantError bool
	}{
		{name: "both correct", pins: []*pqsig.PublicKey{pub.pq}},
		{name: "missing ML-DSA", change: func(x *IssuanceExport) { x.MLDSASignature = "" }, pins: []*pqsig.PublicKey{pub.pq}, wantError: true},
		{name: "missing Ed25519", change: func(x *IssuanceExport) { x.Signature = "" }, pins: []*pqsig.PublicKey{pub.pq}, wantError: true},
		{name: "untrusted ML-DSA", pins: []*pqsig.PublicKey{wrong.pq}, wantError: true},
		{name: "no pins", wantError: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			artifact := export
			if tt.change != nil {
				tt.change(&artifact)
			}
			got, err := ParseAndVerifyIssuanceExport(mustMarshal(t, artifact), pub.ed, tt.pins...)
			if (err != nil) != tt.wantError || err == nil && got.Payload.TokenSHA256 != TokenSHA256Hex(token) {
				t.Fatalf("verify export: %v", err)
			}
		})
	}
}

func TestResolveMLDSARoots(t *testing.T) {
	root, _ := newDualTestKeys(t)
	other, _ := newDualTestKeys(t)
	pubText := pqsig.EncodePublicKey(root.pq)
	t.Setenv(EnvLicenseMLDSAPublicKey, pqsig.EncodePublicKey(other.pq))
	t.Setenv(EnvLicenseMLDSAPublicKeyFile, "")
	path := filepath.Join(t.TempDir(), "root.pub")
	if err := os.WriteFile(path, []byte(pubText+" # fixture\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	originalEd, originalPQ := PublicKeyHex, embeddedMLDSARoots
	t.Cleanup(func() { PublicKeyHex, embeddedMLDSARoots = originalEd, originalPQ })
	PublicKeyHex = ""
	if got := ResolveMLDSARoots(path); !SameMLDSARoots(got, []*pqsig.PublicKey{root.pq}) {
		t.Fatal("config path did not win over environment")
	}
	if got := ResolveMLDSARoots(""); !SameMLDSARoots(got, []*pqsig.PublicKey{other.pq}) {
		t.Fatal("inline environment override was not read")
	}
	t.Setenv(EnvLicenseMLDSAPublicKeyFile, path)
	if got := ResolveMLDSARoots(""); !SameMLDSARoots(got, []*pqsig.PublicKey{root.pq}) {
		t.Fatal("environment file did not win over inline key")
	}
	PublicKeyHex = hex.EncodeToString(root.ed)
	for _, tt := range []struct {
		name, embedded string
		want           []*pqsig.PublicKey
	}{
		{"empty official roots", "", nil},
		{"malformed official roots", "invalid", []*pqsig.PublicKey{nil}},
		{"duplicate official roots", pubText + "\n" + pubText, []*pqsig.PublicKey{nil}},
		{"official roots", pqsig.EncodePublicKey(other.pq), []*pqsig.PublicKey{other.pq}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			embeddedMLDSARoots = tt.embedded
			if got := ResolveMLDSARoots(path); !SameMLDSARoots(got, tt.want) {
				t.Fatal("embedded source did not take precedence")
			}
		})
	}
}

func TestDualLicenseInputErrors(t *testing.T) {
	pub, keys := newDualTestKeys(t)
	claims := License{ID: "synthetic", Email: "subject@example.com"}
	tooLarge := claims
	tooLarge.Org = strings.Repeat("x", maxTokenBytes)
	for _, tt := range []struct {
		name   string
		claims License
		ed     ed25519.PrivateKey
		pq     *pqsig.PrivateKey
	}{
		{"oversized payload", tooLarge, keys.ed, keys.pq},
		{"missing Ed25519 key", claims, nil, keys.pq},
		{"missing ML-DSA key", claims, keys.ed, nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := IssueDual(tt.claims, tt.ed, tt.pq); err == nil {
				t.Fatal("issuer accepted invalid inputs")
			}
		})
	}
	token, err := IssueDual(claims, keys.ed, keys.pq)
	if err != nil {
		t.Fatal(err)
	}
	payload, classical, pqLine, err := splitDualToken(token)
	if err != nil {
		t.Fatal(err)
	}
	invalidLine := append(append(append([]byte(nil), payload...), classical...), []byte(" "+pqLine[1:])...)
	for _, tt := range []struct {
		name, token string
	}{
		{"oversized envelope", dualTokenPrefix + strings.Repeat("A", maxTokenBytes+1)},
		{"invalid base64", dualTokenPrefix + "!" + strings.TrimPrefix(token, dualTokenPrefix)},
		{"too short", dualTokenPrefix + "e30"},
		{"noncanonical line break", token + "\n"},
		{"malformed ML-DSA signature line", dualTokenPrefix + base64.RawURLEncoding.EncodeToString(invalidLine)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := DecodeUnverified(tt.token); err == nil {
				t.Fatal("inspection accepted an invalid envelope")
			}
			if _, err := VerifyTokenWithOptions(tt.token, VerifyOptions{RootPub: pub.ed, RootMLDSA: []*pqsig.PublicKey{pub.pq}}); err == nil {
				t.Fatal("verification accepted an invalid envelope")
			}
		})
	}

	now := time.Now()
	crl := CRLPayload{Version: dualVersion, IssuedAt: now.Unix(), ExpiresAt: now.Add(time.Hour).Unix()}
	if _, err := SignCRL(crl, keys.ed); err == nil {
		t.Fatal("legacy issuance accepted a v2 CRL payload")
	}
	if _, err := SignCRLDual(crl, keys.ed, nil); err == nil {
		t.Fatal("dual CRL issuance accepted a missing partner")
	}
	crl.Revoked = []RevokedLicense{{ID: strings.Repeat("x", MaxCRLFileBytes), RevokedAt: now.Unix()}}
	if _, err := SignCRLDual(crl, keys.ed, keys.pq); err == nil {
		t.Fatal("dual CRL issuance accepted an oversized envelope")
	}
	if _, err := SignIssuanceExportDual(IssuanceExportPayload{}, keys.ed, nil); err == nil {
		t.Fatal("dual export issuance accepted a missing partner")
	}
	if _, err := SignIntermediateDual(IntermediatePayload{}, keys.ed, nil, pub.pq); err == nil {
		t.Fatal("dual intermediate issuance accepted a missing partner")
	}
}

func TestMLDSAPublicKeyFileErrors(t *testing.T) {
	dir := t.TempDir()
	_, key := newDualTestKeys(t)
	text := pqsig.EncodePublicKey(key.pq.PublicKey())
	for _, tt := range []struct {
		name, contents string
		present        bool
	}{
		{"missing", "", false},
		{"empty", "# no keys\n", true},
		{"malformed", "not a key", true},
		{"oversized", strings.Repeat(text, 10), true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(dir, tt.name)
			if tt.present {
				if err := os.WriteFile(path, []byte(tt.contents), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := LoadMLDSAPublicKeys(path); err == nil {
				t.Fatal("loaded unusable trust source")
			}
		})
	}
}

func TestV1TokenRejectsEmbeddedLineBreaks(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := Issue(License{
		ID:        "lic_crlf_test",
		Email:     "test@example.com",
		Org:       "example-org",
		IssuedAt:  time.Now().Add(-time.Hour).Unix(),
		ExpiresAt: time.Now().Add(24 * time.Hour).Unix(),
	}, priv)
	if err != nil {
		t.Fatal(err)
	}
	mid := len(tok) / 2
	for _, sep := range []string{"\n", "\r", "\r\n"} {
		wrapped := tok[:mid] + sep + tok[mid:]
		if _, err := Verify(wrapped, pub); err == nil {
			t.Fatalf("v1 ParseAndVerify accepted embedded %q", sep)
		}
	}
}

func TestLoadLicenseArtifactSurvivesAtomicReplacement(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "license.crl.json")
	payloadA := []byte(`{"version":2,"generation":1}`)
	payloadB := []byte(`{"version":2,"generation":2}`)
	if err := os.WriteFile(target, payloadA, 0o600); err != nil {
		t.Fatal(err)
	}

	stop := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		defer close(done)
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			tmp := filepath.Join(dir, "license.crl.json.tmp")
			body := payloadA
			if i%2 == 1 {
				body = payloadB
			}
			if err := os.WriteFile(tmp, body, 0o600); err != nil {
				done <- err
				return
			}
			if err := os.Rename(tmp, target); err != nil {
				done <- err
				return
			}
		}
	}()

	for i := 0; i < 200; i++ {
		data, err := loadLicenseArtifact(target, MaxCRLFileBytes)
		if err != nil {
			close(stop)
			if werr := <-done; werr != nil {
				t.Logf("writer goroutine error: %v", werr)
			}
			t.Fatalf("loadLicenseArtifact failed during atomic replacement on iter %d: %v", i, err)
		}
		if string(data) != string(payloadA) && string(data) != string(payloadB) {
			close(stop)
			if werr := <-done; werr != nil {
				t.Logf("writer goroutine error: %v", werr)
			}
			t.Fatalf("loadLicenseArtifact returned unexpected payload %q", string(data))
		}
	}
	close(stop)
	if err := <-done; err != nil {
		t.Fatalf("writer goroutine error: %v", err)
	}
}

func TestLoadLicenseArtifactSurvivesSymlinkSwap(t *testing.T) {
	dir := t.TempDir()
	dirA := filepath.Join(dir, "v1")
	dirB := filepath.Join(dir, "v2")
	if err := os.MkdirAll(dirA, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dirB, 0o750); err != nil {
		t.Fatal(err)
	}
	payloadA := []byte(`{"version":2,"generation":1}`)
	payloadB := []byte(`{"version":2,"generation":2}`)
	if err := os.WriteFile(filepath.Join(dirA, "license.crl.json"), payloadA, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dirB, "license.crl.json"), payloadB, 0o600); err != nil {
		t.Fatal(err)
	}
	dataLink := filepath.Join(dir, "..data")
	if err := os.Symlink(dirA, dataLink); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(dir, "license.crl.json")
	if err := os.Symlink(filepath.Join("..data", "license.crl.json"), target); err != nil {
		t.Fatal(err)
	}

	stop := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		defer close(done)
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			nextDir := dirA
			if i%2 == 1 {
				nextDir = dirB
			}
			tmpLink := filepath.Join(dir, "..data_tmp")
			_ = os.Remove(tmpLink)
			if err := os.Symlink(nextDir, tmpLink); err != nil {
				done <- err
				return
			}
			if err := os.Rename(tmpLink, dataLink); err != nil {
				done <- err
				return
			}
		}
	}()

	for i := 0; i < 200; i++ {
		data, err := loadLicenseArtifact(target, MaxCRLFileBytes)
		if err != nil {
			close(stop)
			if werr := <-done; werr != nil {
				t.Logf("writer goroutine error: %v", werr)
			}
			t.Fatalf("loadLicenseArtifact failed during symlink swap on iter %d: %v", i, err)
		}
		if string(data) != string(payloadA) && string(data) != string(payloadB) {
			close(stop)
			if werr := <-done; werr != nil {
				t.Logf("writer goroutine error: %v", werr)
			}
			t.Fatalf("loadLicenseArtifact returned unexpected payload %q", string(data))
		}
	}
	close(stop)
	if err := <-done; err != nil {
		t.Fatalf("writer goroutine error: %v", err)
	}
}
