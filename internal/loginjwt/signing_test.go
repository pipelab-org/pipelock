// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package loginjwt

import (
	"encoding/base64"
	"encoding/json"
	"slices"
	"testing"

	"filippo.io/mldsa"
	jose "github.com/go-jose/go-jose/v4"
)

func TestSigningAlgorithmPolicy(t *testing.T) {
	for _, tc := range []struct {
		name  string
		input []string
		want  []jose.SignatureAlgorithm
	}{
		{"default", nil, []jose.SignatureAlgorithm{jose.RS256}},
		{"mixed", []string{"ML-DSA-65", "RS256"}, []jose.SignatureAlgorithm{jose.MLDSA65, jose.RS256}},
		{"ML only", []string{"ML-DSA-87"}, []jose.SignatureAlgorithm{jose.MLDSA87}},
		{"empty", []string{}, nil},
		{"duplicate", []string{"ML-DSA-87", "ML-DSA-87"}, nil},
		{"unsupported", []string{"ML-DSA-44"}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := Algorithms(tc.input)
			if (err != nil) != (tc.want == nil) || !slices.Equal(got, tc.want) {
				t.Fatalf("Algorithms() = %v, %v; want %v", got, err, tc.want)
			}
		})
	}
}

func TestMLDSAJWK(t *testing.T) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	pub := base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes())
	input := []byte("protected.payload")
	signature, err := key.Sign(nil, input, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name     string
		alg      jose.SignatureAlgorithm
		header   jose.SignatureAlgorithm
		pub      string
		priv     json.RawMessage
		parseOK  bool
		verifyOK bool
	}{
		{"valid", jose.MLDSA65, jose.MLDSA65, pub, nil, true, true},
		{"bad header", jose.MLDSA65, jose.MLDSA87, pub, nil, true, false},
		{"private", jose.MLDSA65, jose.MLDSA65, pub, json.RawMessage("null"), false, false},
		{"wrong key length", jose.MLDSA87, jose.MLDSA87, pub, nil, false, false},
		{"bad alphabet", jose.MLDSA65, jose.MLDSA65, "!" + pub[1:], nil, false, false},
		{"unsupported", jose.MLDSA44, jose.MLDSA44, pub, nil, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseMLDSAKey(tc.alg, tc.pub, tc.priv)
			if (err == nil) != tc.parseOK {
				t.Fatalf("ParseMLDSAKey() error %v, want success %v", err, tc.parseOK)
			}
			if tc.parseOK {
				if err := got.VerifyPayload(input, signature, tc.header); (err == nil) != tc.verifyOK {
					t.Fatalf("VerifyPayload() error %v, want success %v", err, tc.verifyOK)
				}
			}
		})
	}
}

func TestPrivateKeyFields(t *testing.T) {
	for _, tc := range []struct {
		name string
		raw  string
		want bool
	}{
		{"public only", `{"kty":"RSA","n":"abc","e":"AQAB"}`, false},
		{"akp priv", `{"priv":"abc"}`, true},
		{"akp priv null", `{"priv":null}`, true},
		{"rsa d", `{"d":"abc"}`, true},
		{"rsa p", `{"p":"abc"}`, true},
		{"rsa q", `{"q":"abc"}`, true},
		{"rsa dp", `{"dp":"abc"}`, true},
		{"rsa dq", `{"dq":"abc"}`, true},
		{"rsa qi", `{"qi":"abc"}`, true},
		{"rsa oth", `{"oth":[]}`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var f PrivateKeyFields
			if err := json.Unmarshal([]byte(tc.raw), &f); err != nil {
				t.Fatal(err)
			}
			if got := f.HasPrivateMaterial(); got != tc.want {
				t.Fatalf("HasPrivateMaterial(%s) = %v, want %v", tc.raw, got, tc.want)
			}
		})
	}
}
