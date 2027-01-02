// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

// Package pqsig is the one implementation of Pipelock's detached ML-DSA-87
// signatures. A classical signature keeps its format and its file. The
// post-quantum one sits beside it, and a verifier that pins a post-quantum key
// requires both.
//
// The requirement always comes from the verifier's own pinned keys. Callers must
// never decide it from the signed data or from whether a signature file exists,
// or removing the file would remove the check.
package pqsig

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha3"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"filippo.io/mldsa"
)

const (
	// Algorithm names the only signature algorithm this package makes or accepts.
	Algorithm = "ml-dsa-87"
	// Extension is appended to a file name for its detached signature file.
	Extension = ".mldsa"
	// SignatureLineSize is the fixed byte count of one ML-DSA-87 line
	// without its newline, for envelopes that carry a single signature.
	SignatureLineSize = len(Algorithm) + 1 + sha256.Size*2 + 1 + (mldsa.MLDSA87SignatureSize+2)/3*4

	// maxSignatures leaves room for an old, a new and a recovery key to sign the
	// same content while a rotation is under way.
	maxSignatures = 4
	// MaxFileBytes bounds a signature file. Four signatures need about 26 KiB.
	MaxFileBytes = 32 << 10
	maxContext   = 255
)

// PublicKey and PrivateKey are ML-DSA-87 keys. Use the parsers in this package,
// which reject other parameter sets.
type (
	PublicKey  = mldsa.PublicKey
	PrivateKey = mldsa.PrivateKey
)

var (
	// ErrSignature means no acceptable signature from a pinned key was found.
	ErrSignature = errors.New("ML-DSA signature verification failed")
	// ErrNoKey means a signature was required and no key could verify one.
	ErrNoKey = errors.New("no ML-DSA key is trusted")
	// ErrKey means a public or private key can't be used.
	ErrKey = errors.New("invalid ML-DSA-87 key")
	// ErrRevoked means the only matching signatures came from withdrawn keys.
	ErrRevoked = errors.New("signing key is revoked")

	keyIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}:[0-9a-f]{64}$`)
)

// Domain separates one use of a key from every other. It is the FIPS 204 context
// string, so a signature for one domain never verifies in another.
type Domain string

func (d Domain) options() (*mldsa.Options, error) {
	if d == "" || len(d) > maxContext {
		return nil, fmt.Errorf("%w: a signing domain must be 1 to %d bytes", ErrKey, maxContext)
	}
	return &mldsa.Options{Context: string(d)}, nil
}

// Sign returns one signature line over exactly these bytes.
func (d Domain) Sign(key *PrivateKey, data []byte) (string, error) {
	opts, err := d.options()
	if err != nil {
		return "", err
	}
	if key == nil || key.PublicKey().Parameters() != mldsa.MLDSA87() {
		return "", fmt.Errorf("%w: expected an ML-DSA-87 signing key", ErrKey)
	}
	sig, err := key.Sign(nil, data, opts)
	if err != nil {
		return "", fmt.Errorf("ML-DSA sign: %w", err)
	}
	return d.Encode(key.PublicKey(), data, sig)
}

// Encode checks a raw signature, including one made by a hardware module or key
// service, and returns its signature line.
func (d Domain) Encode(key *PublicKey, data, raw []byte) (string, error) {
	opts, err := d.options()
	if err != nil {
		return "", err
	}
	if key == nil {
		return "", ErrNoKey
	}
	if key.Parameters() != mldsa.MLDSA87() {
		return "", fmt.Errorf("%w: expected an ML-DSA-87 public key", ErrKey)
	}
	if err := mldsa.Verify(key, data, raw, opts); err != nil {
		return "", fmt.Errorf("%w: key %s: %w", ErrSignature, KeyID(key), err)
	}
	return KeyID(key) + ":" + base64.StdEncoding.EncodeToString(raw), nil
}

// Mu returns the 64-byte FIPS 204 message representative for a signer that holds
// the key elsewhere. It already covers the key, the domain and the data, so a
// signer without context support still makes a standard signature.
func (d Domain) Mu(key *PublicKey, data []byte) ([]byte, error) {
	if _, err := d.options(); err != nil {
		return nil, err
	}
	if key == nil {
		return nil, ErrNoKey
	}
	if key.Parameters() != mldsa.MLDSA87() {
		return nil, fmt.Errorf("%w: expected an ML-DSA-87 public key", ErrKey)
	}
	// FIPS 204, algorithm 2 with the empty prehash marker, then line 6 of algorithm 7.
	tr := sha3.SumSHAKE256(key.Bytes(), 64)
	prefix := []byte{0, byte(len(d))} // #nosec G115 -- options limits the domain to 255 bytes
	return sha3.SumSHAKE256(slices.Concat(tr, prefix, []byte(d), data), 64), nil
}

// Verify requires a valid line from at least one of keys and returns that key's
// ID. Lines from other keys and other algorithms are ignored, so they can never
// satisfy the requirement. A line that names one of keys and is wrong fails the
// whole check, whatever the other lines say. revoked may be nil.
func (d Domain) Verify(keys []*PublicKey, data, file []byte, revoked func(id string) bool) (string, error) {
	opts, err := d.options()
	if err != nil {
		return "", err
	}
	if len(keys) == 0 {
		return "", ErrNoKey
	}
	sigs, err := parseFile(file)
	if err != nil {
		return "", err
	}
	verified, withdrawn := "", ""
	for _, key := range keys {
		if key == nil {
			return "", ErrNoKey
		}
		if key.Parameters() != mldsa.MLDSA87() {
			return "", fmt.Errorf("%w: expected an ML-DSA-87 public key", ErrKey)
		}
		id := KeyID(key)
		sig, ok := sigs[id]
		if !ok {
			continue
		}
		if revoked != nil && revoked(id) {
			withdrawn = id
			continue
		}
		if err := mldsa.Verify(key, data, sig, opts); err != nil {
			return "", fmt.Errorf("%w: key %s: %w", ErrSignature, id, err)
		}
		if verified == "" {
			verified = id
		}
	}
	switch {
	case verified != "":
		return verified, nil
	case withdrawn != "":
		return "", fmt.Errorf("%w: %s", ErrRevoked, withdrawn)
	default:
		return "", fmt.Errorf("%w: no signature from a trusted key", ErrSignature)
	}
}

// Append adds a line to an existing signature file. A line from the same key is
// replaced, so signing again is safe.
func Append(existing []byte, line string) ([]byte, error) {
	added, err := parseFile([]byte(line))
	if err != nil {
		return nil, err
	}
	if len(added) != 1 {
		return nil, fmt.Errorf("%w: expected one signature line", ErrSignature)
	}
	var out []string
	if len(bytes.TrimSpace(existing)) != 0 {
		if _, err := parseFile(existing); err != nil {
			return nil, fmt.Errorf("existing signature file: %w", err)
		}
		for old := range strings.Lines(string(existing)) {
			old = strings.TrimSpace(old)
			if old == "" {
				continue
			}
			if _, same := added[lineKeyID(old)]; !same {
				out = append(out, old)
			}
		}
	}
	joined := []byte(strings.Join(append(out, strings.TrimSpace(line)), "\n") + "\n")
	if _, err := parseFile(joined); err != nil {
		return nil, err
	}
	return joined, nil
}

// KeyID returns "ml-dsa-87:" and the SHA-256 of the raw public key.
func KeyID(key *PublicKey) string { return FormatKeyID(Algorithm, key.Bytes()) }

// FormatKeyID builds the ID of a raw public key of any algorithm.
func FormatKeyID(alg string, public []byte) string {
	sum := sha256.Sum256(public)
	return alg + ":" + hex.EncodeToString(sum[:])
}

// ValidKeyID accepts any algorithm name, so a list can name a key type
// introduced after this build.
func ValidKeyID(id string) bool { return keyIDPattern.MatchString(id) }

// ParseOptionalPublicKey parses a pin, treating only the empty string as absent.
func ParseOptionalPublicKey(text string) (*PublicKey, error) {
	if text == "" {
		return nil, nil
	}
	return ParsePublicKey(text)
}

// ParsePublicKey decodes one raw ML-DSA-87 public key in hex.
func ParsePublicKey(text string) (*PublicKey, error) {
	raw, err := hex.DecodeString(strings.TrimSpace(text))
	if err != nil {
		return nil, fmt.Errorf("%w: public key is not hex", ErrKey)
	}
	key, err := mldsa.NewPublicKey(mldsa.MLDSA87(), raw)
	if err != nil {
		return nil, fmt.Errorf("%w: public key: %w", ErrKey, err)
	}
	return key, nil
}

// EncodePublicKey is the inverse of [ParsePublicKey].
func EncodePublicKey(key *PublicKey) string { return hex.EncodeToString(key.Bytes()) }

// ParseKeys decodes several keys and refuses a repeated one. An empty list is
// valid and returns no keys: only the caller knows whether that is allowed.
func ParseKeys(texts []string) ([]*PublicKey, error) {
	keys := make([]*PublicKey, 0, len(texts))
	for _, text := range texts {
		key, err := ParsePublicKey(text)
		if err != nil {
			return nil, err
		}
		if slices.ContainsFunc(keys, func(k *PublicKey) bool { return k.Equal(key) }) {
			return nil, fmt.Errorf("%w: repeated public key", ErrKey)
		}
		keys = append(keys, key)
	}
	return keys, nil
}

// lineKeyID returns the "alg:keyhash" part of a signature line.
func lineKeyID(line string) string {
	if i := strings.LastIndexByte(line, ':'); i >= 0 {
		return line[:i]
	}
	return ""
}

// parseFile reads one "alg:keyhash:base64" line per signature.
func parseFile(file []byte) (map[string][]byte, error) {
	if len(file) > MaxFileBytes {
		return nil, fmt.Errorf("%w: signature file exceeds %d bytes", ErrSignature, MaxFileBytes)
	}
	text := strings.TrimSpace(string(file))
	if text == "" {
		return nil, fmt.Errorf("%w: signature file is empty", ErrSignature)
	}
	lines := strings.Split(text, "\n")
	if len(lines) > maxSignatures {
		return nil, fmt.Errorf("%w: more than %d signatures", ErrSignature, maxSignatures)
	}
	sigs := make(map[string][]byte, len(lines))
	for _, line := range lines {
		line = strings.TrimSpace(line)
		id := lineKeyID(line)
		if !ValidKeyID(id) {
			return nil, fmt.Errorf("%w: malformed signature line", ErrSignature)
		}
		if _, dup := sigs[id]; dup {
			return nil, fmt.Errorf("%w: two signatures from %s", ErrSignature, id)
		}
		sig, err := base64.StdEncoding.Strict().DecodeString(line[len(id)+1:])
		if err != nil || len(sig) == 0 || strings.HasPrefix(id, Algorithm+":") && len(sig) != mldsa.MLDSA87SignatureSize {
			return nil, fmt.Errorf("%w: malformed signature from %s", ErrSignature, id)
		}
		sigs[id] = sig
	}
	return sigs, nil
}

// ValidateFile checks the syntax and bounds of a detached signature file.
// It does not authenticate its contents or establish signer trust.
func ValidateFile(file []byte) error {
	_, err := parseFile(file)
	return err
}

// ValidateLine checks the syntax of one ML-DSA signature line without verifying
// it. It is for readers that inspect an envelope without trusting its claims.
// The line must already be canonical: parseFile trims Unicode spaces, vertical
// tabs and form feeds, and an envelope that relied on that would accept padding.
func ValidateLine(line string) error {
	if strings.TrimSpace(line) != line || strings.ContainsAny(line, " \t\r\n\v\f") || !strings.HasPrefix(line, Algorithm+":") {
		return fmt.Errorf("%w: malformed ML-DSA signature line", ErrSignature)
	}
	_, err := parseFile([]byte(line))
	return err
}
