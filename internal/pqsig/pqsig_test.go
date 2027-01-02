// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package pqsig

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"filippo.io/mldsa"
	"filippo.io/mldsa/mldsacrypto"
)

const testDomain = Domain("pipelock test v1")

func newKey(t *testing.T) *PrivateKey {
	t.Helper()
	key, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func line(t *testing.T, key *PrivateKey, data []byte) string {
	t.Helper()
	out, err := testDomain.Sign(key, data)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestVerify(t *testing.T) {
	a, b := newKey(t), newKey(t)
	data := []byte("content")
	la, lb := line(t, a, data), line(t, b, data)
	idA, idB := KeyID(a.PublicKey()), KeyID(b.PublicKey())
	one, both := []*PublicKey{a.PublicKey()}, []*PublicKey{a.PublicKey(), b.PublicKey()}
	revoke := func(ids ...string) func(string) bool {
		return func(id string) bool { return slices.Contains(ids, id) }
	}
	wrongUnderA := idA + strings.TrimPrefix(lb, idB)
	future := "ml-dsa-99:" + strings.Repeat("a", 64) + ":AAAA"
	for _, tc := range []struct {
		name    string
		domain  Domain
		keys    []*PublicKey
		data    []byte
		file    string
		revoked func(string) bool
		wantID  string
		want    error
	}{
		{"valid", testDomain, one, data, la, nil, idA, nil},
		{"others ignored", testDomain, one, data, future + "\n" + lb + "\n" + la + "\r\n", nil, idA, nil},
		{"any pinned key", testDomain, both, data, lb, nil, idB, nil},
		{"withdrawn key skipped", testDomain, both, data, la + "\n" + lb, revoke(idA), idB, nil},
		{"no keys", testDomain, nil, data, la, nil, "", ErrNoKey},
		{"nil key", testDomain, []*PublicKey{nil}, data, la, nil, "", ErrNoKey},
		{"no file", testDomain, one, data, "", nil, "", ErrSignature},
		{"unpinned signer", testDomain, one, data, lb, nil, "", ErrSignature},
		{"future algorithm only", testDomain, one, data, future, nil, "", ErrSignature},
		{"other data", testDomain, one, []byte("Content"), la, nil, "", ErrSignature},
		{"other domain", "pipelock test v2", one, data, la, nil, "", ErrSignature},
		{"one wrong pinned line fails all", testDomain, both, data, wrongUnderA + "\n" + lb, nil, "", ErrSignature},
		{"only withdrawn", testDomain, one, data, la, revoke(idA), "", ErrRevoked},
		{"repeated signer", testDomain, one, data, la + "\n" + la, nil, "", ErrSignature},
		{"blank line inside", testDomain, one, data, la + "\n\n" + lb, nil, "", ErrSignature},
		{"empty signature", testDomain, one, data, future[:len(future)-4], nil, "", ErrSignature},
		{"short signature", testDomain, one, data, idA + ":AAAA", nil, "", ErrSignature},
		{"not base64", testDomain, one, data, idA + ":!", nil, "", ErrSignature},
		{"no separator", testDomain, one, data, "x", nil, "", ErrSignature},
		{"too many", testDomain, one, data, strings.Repeat(la+"\n", 5), nil, "", ErrSignature},
		{"too large", testDomain, one, data, la + strings.Repeat(" ", MaxFileBytes), nil, "", ErrSignature},
		{"no domain", "", one, data, la, nil, "", ErrKey},
		{"long domain", Domain(strings.Repeat("d", 256)), one, data, la, nil, "", ErrKey},
	} {
		t.Run(tc.name, func(t *testing.T) {
			id, err := tc.domain.Verify(tc.keys, tc.data, []byte(tc.file), tc.revoked)
			if id != tc.wantID || !errors.Is(err, tc.want) {
				t.Fatalf("got %q, %v; want %q, %v", id, err, tc.wantID, tc.want)
			}
		})
	}
}

func TestSignRefusals(t *testing.T) {
	small, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []*PrivateKey{nil, small} {
		if _, err := testDomain.Sign(key, nil); !errors.Is(err, ErrKey) {
			t.Fatalf("err = %v", err)
		}
	}
	if _, err := Domain("").Sign(newKey(t), nil); !errors.Is(err, ErrKey) {
		t.Fatalf("no domain: %v", err)
	}
	if _, err := testDomain.Encode(nil, nil, nil); !errors.Is(err, ErrNoKey) {
		t.Fatalf("nil key: %v", err)
	}
	if _, err := testDomain.Encode(newKey(t).PublicKey(), nil, []byte("x")); !errors.Is(err, ErrSignature) {
		t.Fatalf("bad signature: %v", err)
	}
	// Non-ML-DSA-87 public keys must be rejected across Encode, Mu and Verify
	// so a weaker parameter set can never be labeled as ml-dsa-87.
	smallSig, err := small.Sign(nil, []byte("content"), &mldsa.Options{Context: string(testDomain)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := testDomain.Encode(small.PublicKey(), []byte("content"), smallSig); !errors.Is(err, ErrKey) {
		t.Fatalf("Encode ML-DSA-65: %v", err)
	}
	if _, err := testDomain.Mu(small.PublicKey(), []byte("content")); !errors.Is(err, ErrKey) {
		t.Fatalf("Mu ML-DSA-65: %v", err)
	}
	if _, err := testDomain.Verify([]*PublicKey{small.PublicKey()}, []byte("content"), []byte(line(t, newKey(t), []byte("content"))), nil); !errors.Is(err, ErrKey) {
		t.Fatalf("Verify ML-DSA-65: %v", err)
	}
}

// A hardware signer sees only the representative and still makes a signature
// that the ordinary check accepts.
func TestMuSignsLikeTheWholeMessage(t *testing.T) {
	key, data := newKey(t), []byte("content")
	mu, err := testDomain.Mu(key.PublicKey(), data)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := key.Sign(nil, mu, mldsacrypto.MLDSAMu)
	if err != nil {
		t.Fatal(err)
	}
	out, err := testDomain.Encode(key.PublicKey(), data, raw)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := testDomain.Verify([]*PublicKey{key.PublicKey()}, data, []byte(out), nil); err != nil {
		t.Fatal(err)
	}
	if _, err := testDomain.Mu(nil, data); !errors.Is(err, ErrNoKey) {
		t.Fatalf("nil key: %v", err)
	}
	if _, err := Domain("").Mu(key.PublicKey(), data); !errors.Is(err, ErrKey) {
		t.Fatalf("no domain: %v", err)
	}
}

func TestAppend(t *testing.T) {
	data := []byte("content")
	keys := []*PrivateKey{newKey(t), newKey(t), newKey(t), newKey(t), newKey(t)}
	var file []byte
	var err error
	for _, i := range []int{0, 1, 0, 2, 3} {
		if file, err = Append(file, line(t, keys[i], data)); err != nil {
			t.Fatal(err)
		}
	}
	for _, key := range keys[:4] {
		if _, err := testDomain.Verify([]*PublicKey{key.PublicKey()}, data, file, nil); err != nil {
			t.Fatal(err)
		}
	}
	// Leading/trailing blank lines are accepted by Verify, so Append must accept them too.
	padded := []byte("\n" + string(file[:len(file)-len(line(t, keys[3], data))-1]) + "\n\n")
	if _, err := Append(padded, line(t, keys[3], data)); err != nil {
		t.Fatalf("Append with outer blank lines: %v", err)
	}
	for name, in := range map[string][2]string{
		"a fifth key": {string(file), line(t, keys[4], data)}, "bad line": {"", "x"},
		"bad existing": {"x", line(t, keys[0], data)}, "two at once": {"", string(file)},
	} {
		if _, err := Append([]byte(in[0]), in[1]); !errors.Is(err, ErrSignature) {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

func TestPublicKeys(t *testing.T) {
	a, b := EncodePublicKey(newKey(t).PublicKey()), EncodePublicKey(newKey(t).PublicKey())
	if keys, err := ParseKeys([]string{a, " " + strings.ToUpper(b) + "\n"}); err != nil || len(keys) != 2 {
		t.Fatalf("%d keys, %v", len(keys), err)
	}
	if keys, err := ParseKeys(nil); err != nil || len(keys) != 0 {
		t.Fatalf("%d keys, %v", len(keys), err)
	}
	for name, list := range map[string][]string{
		"repeated": {a, strings.ToUpper(a)}, "blank": {""}, "not hex": {"zz"}, "short": {a[2:]}, "one bad": {a, "zz"},
	} {
		if _, err := ParseKeys(list); !errors.Is(err, ErrKey) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if key, err := ParseOptionalPublicKey(""); err != nil || key != nil {
		t.Fatalf("no pin: %v, %v", key, err)
	}
	if key, err := ParseOptionalPublicKey(a); err != nil || EncodePublicKey(key) != a {
		t.Fatalf("pin: %v", err)
	}
	if _, err := ParseOptionalPublicKey(" "); !errors.Is(err, ErrKey) {
		t.Fatalf("a blank pin counts as no pin: %v", err)
	}
	for id, ok := range map[string]bool{
		KeyID(newKey(t).PublicKey()): true, "x-1:" + strings.Repeat("0", 64): true, "X:" + strings.Repeat("0", 64): false, "x:0": false, "": false,
	} {
		if ValidKeyID(id) != ok {
			t.Fatalf("%q", id)
		}
	}
}

func TestKeyFiles(t *testing.T) {
	const purpose = "test-signing"
	path := filepath.Join(t.TempDir(), "key")
	public, err := GenerateKeyFile(path, purpose)
	if err != nil {
		t.Fatal(err)
	}
	key, err := LoadKeyFile(path, purpose)
	if err != nil || EncodePublicKey(key.PublicKey()) != public {
		t.Fatalf("load: %v", err)
	}
	if key, err := LoadOptionalKeyFile("", purpose); err != nil || key != nil {
		t.Fatalf("no key file: %v", err)
	}
	if key, err := LoadOptionalKeyFile(path, purpose); err != nil || key == nil {
		t.Fatalf("named key file: %v", err)
	}
	if _, err := LoadOptionalKeyFile(path+"-missing", purpose); err == nil {
		t.Fatal("a missing key file counts as none")
	}
	publicPath := path + ".pub"
	if _, err := LoadPublicKeyFile(publicPath); err == nil {
		t.Fatal("loaded a missing public key")
	}
	if err := os.WriteFile(publicPath, []byte(public+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if loaded, err := LoadPublicKeyFile(publicPath); err != nil || EncodePublicKey(loaded) != public {
		t.Fatalf("public key: %v", err)
	}
	if _, err := GenerateKeyFile(path, purpose); err == nil {
		t.Fatal("replaced a key")
	}
	if _, err := GenerateKeyFile(path+"2", "Bad Purpose"); !errors.Is(err, ErrKey) {
		t.Fatalf("purpose: %v", err)
	}
	if _, err := LoadKeyFile(path, "another-job"); !errors.Is(err, ErrKey) || !strings.Contains(err.Error(), purpose) {
		t.Fatalf("wrong purpose: %v", err)
	}
	good, err := os.ReadFile(path) // #nosec G304 -- test-owned file
	if err != nil {
		t.Fatal(err)
	}
	seed := good[strings.Index(string(good), `"seed":"`)+8:][:64]
	for name, body := range map[string]string{
		"empty": "", "not JSON": string(seed), "unknown field": strings.Replace(string(good), "{", `{"x":1,`, 1),
		"version":   strings.Replace(string(good), `"version":1`, `"version":2`, 1),
		"algorithm": strings.Replace(string(good), Algorithm, "ml-dsa-65", 1),
		"short":     strings.Replace(string(good), string(seed), string(seed[:62]), 1),
		"not hex":   strings.Replace(string(good), string(seed), strings.Repeat("z", 64), 1),
	} {
		bad := filepath.Join(t.TempDir(), "bad")
		if err := os.WriteFile(bad, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := LoadKeyFile(bad, purpose)
		if err == nil || strings.Contains(err.Error(), string(seed)) {
			t.Fatalf("%s: err = %v", name, err)
		}
	}
	if _, err := LoadKeyFile(filepath.Join(t.TempDir(), "missing"), purpose); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing: %v", err)
	}
}

func TestValidateLine(t *testing.T) {
	line, err := Domain("test/v1").Sign(newKey(t), []byte("data"))
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateLine(line); err != nil {
		t.Fatal(err)
	}
	// Unicode whitespace must not be trimmed into an accepted envelope line.
	for _, padding := range []rune{'\u0085', '\u00a0', '\u1680', '\u2000', '\u2001', '\u2002', '\u2003', '\u2004', '\u2005', '\u2006', '\u2007', '\u2008', '\u2009', '\u200a', '\u2028', '\u2029', '\u202f', '\u205f', '\u3000'} {
		for _, bad := range []string{string(padding) + line, line + string(padding)} {
			if err := ValidateLine(bad); !errors.Is(err, ErrSignature) {
				t.Errorf("Unicode padding %U: %v", padding, err)
			}
		}
	}
	for name, bad := range map[string]string{
		"empty": "", "two lines": line + "\n" + line, "space": line + " ", "another type": "x" + line, "short": line[:len(line)-4],
		"vertical tab prefix": "\v" + line, "vertical tab suffix": line + "\v",
		"form feed prefix": "\f" + line, "form feed suffix": line + "\f",
	} {
		if err := ValidateLine(bad); !errors.Is(err, ErrSignature) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
