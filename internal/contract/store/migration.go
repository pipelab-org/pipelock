// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"errors"
	"fmt"
	"slices"

	"github.com/luckyPipewrench/pipelock/internal/contract"
)

// ValidateLegacyManifestPin checks the scope and format of the migration pin.
func ValidateLegacyManifestPin(hash, rootPartner string) error {
	if hash == "" {
		return nil
	}
	if rootPartner == "" {
		return fmt.Errorf("%w: legacy manifest hash requires an ML-DSA roster root pin", ErrContractHistory)
	}
	return validateHash(hash)
}

// withLegacyHistory limits the missing-proof exception to the operator-pinned
// manifest and its hash-linked ancestors. Filenames and journal entries alone
// cannot extend this exception to a different manifest body.
func (s Store) withLegacyHistory(opts Options) (Options, error) {
	if opts.LegacyManifestHash == "" {
		return opts, nil
	}
	opts.legacyHistory = make(map[string]struct{})
	hash := opts.LegacyManifestHash
	var childGeneration uint64
	for {
		if _, seen := opts.legacyHistory[hash]; seen {
			return Options{}, fmt.Errorf("%w: cycle in pinned legacy history at %s", ErrContractHistory, hash)
		}
		opts.legacyHistory[hash] = struct{}{}
		manifest, err := s.loadAcceptedManifestByHash(hash, opts)
		if err != nil {
			return Options{}, fmt.Errorf("%w: load pinned legacy history at %s: %w", ErrContractHistory, hash, err)
		}
		generation := manifest.env.Body.Generation
		if generation == 0 || (childGeneration != 0 && generation >= childGeneration) {
			return Options{}, fmt.Errorf("%w: invalid generation %d in pinned legacy history at %s", ErrContractHistory, generation, hash)
		}
		if generation == 1 {
			return opts, nil
		}
		hash = manifest.env.Body.PriorManifestHash
		childGeneration = generation
	}
}

func canRecoverLegacy(opts Options, err error) bool {
	return opts.LegacyManifestHash != "" && opts.PreviousGeneration == 0 &&
		opts.PreviousHash == "" && errors.Is(err, ErrSignature)
}

// ValidateCurrentEnvelope reads the existing active envelope. It allows
// recovery of an explicitly pinned, still-current legacy manifest. Call
// ValidateEnvelope for any candidate that could advance the active state.
func (s Store) ValidateCurrentEnvelope(raw []byte, opts Options) (State, error) {
	return s.validateCurrentEnvelope(raw, opts, true)
}

func (s Store) validateCurrentEnvelope(raw []byte, opts Options, checkTombstones bool) (State, error) {
	state, err := s.validateEnvelope(raw, opts, checkTombstones, false)
	if canRecoverLegacy(opts, err) {
		return s.recoverLegacyCurrent(raw, opts, checkTombstones)
	}
	return state, err
}

func (s Store) recoverLegacyCurrent(raw []byte, opts Options, checkTombstones bool) (State, error) {
	var envelope contract.ActiveManifestEnvelope
	if err := contract.DecodeStrictJSON(raw, &envelope); err != nil {
		return State{}, fmt.Errorf("%w: %w", ErrDecode, err)
	}
	hash, err := ActiveManifestHash(envelope.Body)
	if err != nil {
		return State{}, err
	}
	if hash != opts.LegacyManifestHash {
		return State{}, fmt.Errorf("%w: active manifest %s is not the pinned legacy manifest %s", ErrSignature, hash, opts.LegacyManifestHash)
	}
	current, err := s.latestAccepted(opts, checkTombstones)
	if err != nil {
		return State{}, fmt.Errorf("recover pinned legacy manifest: %w", err)
	}
	if current.ManifestHash != hash {
		return State{}, fmt.Errorf("%w: pinned legacy manifest %s was superseded by %s", ErrGeneration, hash, current.ManifestHash)
	}
	if !slices.Equal(envelope.Signatures, current.Envelope.Signatures) {
		return State{}, fmt.Errorf("%w: active manifest signatures do not match accepted legacy manifest %s", ErrSignature, hash)
	}
	state, err := s.validateEnvelope(raw, opts, checkTombstones, true)
	if err != nil {
		return State{}, err
	}
	state.AcceptedPath = current.AcceptedPath
	return state, nil
}

// validateMigrationStartup also enforces the history baseline for an active
// envelope that already passed strict verification (for example, an old
// manifest signed by an operator who still has no partner).
func (s Store) validateMigrationStartup(active State, opts Options) (State, error) {
	latest, err := s.LatestAcceptedHistory(opts)
	if err != nil {
		return State{}, err
	}
	switch {
	case active.ManifestHash == latest.ManifestHash:
		active.AcceptedPath = latest.AcceptedPath
	case active.Envelope.Body.Generation <= latest.Envelope.Body.Generation:
		return State{}, fmt.Errorf("%w: active manifest %s was superseded by %s", ErrGeneration, active.ManifestHash, latest.ManifestHash)
	case active.Envelope.Body.PriorManifestHash != latest.ManifestHash:
		return State{}, fmt.Errorf("%w: active manifest does not extend %s", ErrPriorManifest, latest.ManifestHash)
	}
	return active, nil
}
