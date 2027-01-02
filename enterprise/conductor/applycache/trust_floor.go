//go:build enterprise

// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Elastic-2.0
// Licensed under the Elastic License 2.0. See enterprise/LICENSE.

package applycache

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/luckyPipewrench/pipelock/internal/atomicfile"
	"github.com/luckyPipewrench/pipelock/internal/contract"
	"github.com/luckyPipewrench/pipelock/internal/securefile"
)

const (
	conductorTrustFloorFile     = "roster-trust-floor.json"
	conductorTrustFloorMaxBytes = 4 << 20
)

var conductorTrustFloorMu sync.Mutex

type conductorTrustFloor struct {
	RootRequired  bool            `json:"root_required"`
	SignerIDs     map[string]bool `json:"signer_ids"`
	ClassicalKeys map[string]bool `json:"classical_keys"`
}

func trustFloorClassicalKey(purpose, publicKeyHex string) string {
	return purpose + ":" + strings.ToLower(publicKeyHex)
}

// RememberRosterPartners preserves the dual-signature requirement
// across restarts and signed roster replacements. Revoked or retired signers
// leave a floor behind so an older roster cannot bring them back as classical
// signers. A new authenticated roster can still rotate either key.
func RememberRosterPartners(cacheDir string, rootPinned bool, roster contract.KeyRoster) error {
	if cacheDir == "" {
		if rootPinned {
			return errors.New("ML-DSA roster requires a conductor bundle cache directory")
		}
		return nil
	}
	path := filepath.Join(cacheDir, pipelockStateDirName, conductorTrustFloorFile)
	conductorTrustFloorMu.Lock()
	defer conductorTrustFloorMu.Unlock()

	if err := rejectSymlinkAncestors(path); err != nil {
		return err
	}

	var floor conductorTrustFloor
	data, err := securefile.Read(path, securefile.Options{
		MaxBytes: conductorTrustFloorMaxBytes, OwnedState: true, RejectSymlink: true,
	})
	switch {
	case err == nil:
		if err := contract.DecodeStrictJSON(data, &floor); err != nil {
			return fmt.Errorf("decode conductor roster trust floor: %w", err)
		}
		if !floor.RootRequired || floor.SignerIDs == nil || floor.ClassicalKeys == nil {
			return errors.New("invalid conductor roster trust floor")
		}
	case errors.Is(err, os.ErrNotExist):
		floor.SignerIDs = make(map[string]bool)
		floor.ClassicalKeys = make(map[string]bool)
	default:
		return fmt.Errorf("read conductor roster trust floor: %w", err)
	}

	if !rootPinned {
		if floor.RootRequired {
			return errors.New("conductor roster trust downgrade: removal of the ML-DSA root pin")
		}
		return nil
	}
	changed := !floor.RootRequired
	floor.RootRequired = true
	for _, key := range roster.Keys {
		if key.Status == contract.KeyStatusRoot {
			continue
		}
		classicalKey := trustFloorClassicalKey(key.KeyPurpose, key.PublicKeyHex)
		if key.MLDSAPublicKeyHex == "" {
			if key.Status != contract.KeyStatusRevoked && (floor.SignerIDs[key.KeyID] || floor.ClassicalKeys[classicalKey]) {
				return fmt.Errorf("conductor roster trust downgrade: signer %q lost its ML-DSA partner", key.KeyID)
			}
			continue
		}
		if !floor.SignerIDs[key.KeyID] || !floor.ClassicalKeys[classicalKey] {
			floor.SignerIDs[key.KeyID] = true
			floor.ClassicalKeys[classicalKey] = true
			changed = true
		}
	}
	// Check aliases introduced in this same roster after recording all pairs.
	for _, key := range roster.Keys {
		if key.Status == contract.KeyStatusActive && key.MLDSAPublicKeyHex == "" && floor.ClassicalKeys[trustFloorClassicalKey(key.KeyPurpose, key.PublicKeyHex)] {
			return fmt.Errorf("conductor roster trust downgrade: active signer %q aliases a dual-signed key", key.KeyID)
		}
	}
	if !changed {
		return nil
	}
	data, err = json.Marshal(floor)
	if err != nil {
		return fmt.Errorf("encode conductor roster trust floor: %w", err)
	}
	if len(data) > conductorTrustFloorMaxBytes {
		return fmt.Errorf("conductor roster trust floor exceeds %d bytes", conductorTrustFloorMaxBytes)
	}
	if _, err := ensurePrivateDir(filepath.Dir(path)); err != nil {
		return fmt.Errorf("create conductor roster trust state directory: %w", err)
	}
	if err := atomicfile.Write(path, data, fileMode); err != nil {
		return fmt.Errorf("write conductor roster trust floor: %w", err)
	}
	return nil
}
