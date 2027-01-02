// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package activation

import (
	"fmt"
	"strings"

	"github.com/luckyPipewrench/pipelock/internal/contract"
	"github.com/luckyPipewrench/pipelock/internal/pqsig"
	"github.com/luckyPipewrench/pipelock/internal/signing"
)

// Domains distinguish activation approvals from withdrawals and other uses
// of the same operator key.
const (
	DomainActiveManifest pqsig.Domain = "pipelock-contract-active-manifest-v1"
	DomainTombstone      pqsig.Domain = "pipelock-contract-tombstone-v1"
)

// VerifyPartner requires a proof exactly when the roster entry pins a partner.
func VerifyPartner(domain pqsig.Domain, key contract.KeyInfo, preimage []byte, proof string) error {
	if key.MLDSAPublicKeyHex == "" {
		if proof != "" {
			return fmt.Errorf("%w: signer %q has no pinned ML-DSA partner", pqsig.ErrSignature, key.KeyID)
		}
		return nil
	}
	pub, err := pqsig.ParsePublicKey(key.MLDSAPublicKeyHex)
	if err != nil {
		return fmt.Errorf("signer %q: %w", key.KeyID, err)
	}
	if err := pqsig.ValidateLine(proof); err != nil {
		return fmt.Errorf("signer %q requires one ML-DSA partner proof: %w", key.KeyID, err)
	}
	if _, err := domain.Verify([]*pqsig.PublicKey{pub}, preimage, []byte(proof), nil); err != nil {
		return fmt.Errorf("signer %q: %w", key.KeyID, err)
	}
	return nil
}

// DistinctAuthorities counts groups of approvals that share a principal or
// public key. Joining all aliases makes the count independent of input order.
func DistinctAuthorities(keys []contract.KeyInfo) int {
	groups := make([]int, len(keys))
	owners := make(map[string]int, len(keys))
	root := func(i int) int {
		for groups[i] != i {
			groups[i] = groups[groups[i]]
			i = groups[i]
		}
		return i
	}
	count := len(keys)
	for i, key := range keys {
		groups[i] = i
		identities := []string{"principal:" + key.Principal, "ed25519:" + strings.ToLower(key.PublicKeyHex)}
		if key.MLDSAPublicKeyHex != "" {
			identities = append(identities, "mldsa:"+strings.ToLower(strings.TrimSpace(key.MLDSAPublicKeyHex)))
		}
		for _, identity := range identities {
			prior, seen := owners[identity]
			if !seen {
				owners[identity] = i
				continue
			}
			a, b := root(i), root(prior)
			if a != b {
				groups[a] = b
				count--
			}
		}
	}
	return count
}

// validateRosterPartnerAliases rejects entries that could use an unpaired
// alias of a paired Ed25519 key to approve with Ed25519 alone.
func validateRosterPartnerAliases(roster contract.KeyRoster) error {
	return signing.ValidateRosterPartnerAliases(roster)
}

// LoadRoster loads the independently pinned roster and checks that its
// activation entries agree on whether a shared key requires a partner.
func LoadRoster(path, fingerprint, rootPartner string) (*signing.LoadedRoster, error) {
	roster, err := signing.LoadRosterWithMLDSA(path, fingerprint, rootPartner)
	if err != nil {
		return nil, err
	}
	if err := validateRosterPartnerAliases(roster.Body); err != nil {
		return nil, err
	}
	return roster, nil
}
