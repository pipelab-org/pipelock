// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package signing

import (
	"fmt"

	"github.com/luckyPipewrench/pipelock/internal/pqsig"
)

// Each root operation has its own context even when the same root key signs it.
const (
	DomainKeyRoster             pqsig.Domain = "pipelock-key-roster-v1"
	DomainRootTransition        pqsig.Domain = "pipelock-root-transition-v1"
	DomainRecoveryAuthorization pqsig.Domain = "pipelock-recovery-authorization-v1"
)

func verifyRootPartner(domain pqsig.Domain, pin *pqsig.PublicKey, preimage []byte, signature string) error {
	if pin == nil {
		if signature != "" {
			return fmt.Errorf("%w: document has an ML-DSA signature; supply an independent root pin", pqsig.ErrNoKey)
		}
		return nil
	}
	if err := pqsig.ValidateLine(signature); err != nil {
		return err
	}
	_, err := domain.Verify([]*pqsig.PublicKey{pin}, preimage, []byte(signature), nil)
	return err
}
