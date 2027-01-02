//go:build enterprise

// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Elastic-2.0
// Licensed under the Elastic License 2.0. See enterprise/LICENSE.

package controlplane

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/luckyPipewrench/pipelock/enterprise/conductor"
	"github.com/luckyPipewrench/pipelock/internal/jsonscan"
)

const (
	emergencyStateFileName = "emergency-controls.json"
	// Every kill and rollback stays in this file. A dual-signed one is about 15
	// KiB, so this holds roughly 2,000.
	maxEmergencyStateJSONSize = 32 << 20
)

var (
	ErrEmergencyStoreRequired    = errors.New("conductor emergency control store required")
	ErrEmergencyStoreClosed      = errors.New("conductor emergency control store closed")
	ErrEmergencyNotFound         = errors.New("conductor emergency control message not found")
	ErrEmergencyConflict         = errors.New("conductor emergency control message conflicts with stored message")
	ErrEmergencyStaleCounter     = errors.New("conductor emergency control counter is stale")
	ErrInvalidEmergencyRecord    = errors.New("conductor emergency control store record invalid")
	ErrEmergencyClearUnsupported = errors.New("conductor emergency control store does not support clearing rollback authorizations")
)

type StoredRemoteKill struct {
	Message     conductor.RemoteKillMessage `json:"message"`
	MessageHash string                      `json:"message_hash"`
	PublishedAt time.Time                   `json:"published_at"`
}

type RollbackLookup struct {
	CurrentBundleID string
	CurrentVersion  uint64
	TargetBundleID  string
	TargetVersion   uint64
}

type StoredRollbackAuthorization struct {
	Authorization     conductor.RollbackAuthorization `json:"authorization"`
	AuthorizationHash string                          `json:"authorization_hash"`
	PublishedAt       time.Time                       `json:"published_at"`
}

type EmergencyStore interface {
	PublishRemoteKill(ctx context.Context, msg conductor.RemoteKillMessage, now time.Time) (StoredRemoteKill, bool, error)
	LatestRemoteKill(ctx context.Context, follower FollowerIdentity, now time.Time) (StoredRemoteKill, error)
	PublishRollbackAuthorization(ctx context.Context, auth conductor.RollbackAuthorization, now time.Time) (StoredRollbackAuthorization, bool, error)
	LatestRollbackAuthorization(ctx context.Context, follower FollowerIdentity, lookup RollbackLookup, now time.Time) (StoredRollbackAuthorization, error)
	ActiveRollbackForFollower(ctx context.Context, follower FollowerIdentity, now time.Time) (StoredRollbackAuthorization, bool, error)
}

type FileEmergencyStore struct {
	dir               string
	statePath         string
	lockFile          *os.File
	mu                sync.RWMutex
	remoteKills       []StoredRemoteKill
	remoteKillHashes  map[string]StoredRemoteKill
	remoteKillIDs     map[string]string
	rollbacks         []StoredRollbackAuthorization
	rollbackHashes    map[string]StoredRollbackAuthorization
	rollbackAuthIDMap map[string]string
	rollbackCounters  []rollbackCounterFloor
}

type rollbackCounterFloor struct {
	OrgID   string `json:"org_id"`
	FleetID string `json:"fleet_id"`
	Counter uint64 `json:"counter"`
}

type emergencyStateRecord struct {
	RemoteKills      []StoredRemoteKill            `json:"remote_kills,omitempty"`
	Rollbacks        []StoredRollbackAuthorization `json:"rollback_authorizations,omitempty"`
	RollbackCounters []rollbackCounterFloor        `json:"rollback_counter_floors,omitempty"`
}

func OpenFileEmergencyStore(dir string) (*FileEmergencyStore, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, errors.New("conductor emergency control store dir required")
	}
	root, err := secureDir(dir)
	if err != nil {
		return nil, err
	}
	lockFile, err := lockEmergencyDirectory(root)
	if err != nil {
		return nil, fmt.Errorf("conductor emergency control store directory %s is already in use: %w", root, err)
	}
	store := &FileEmergencyStore{
		lockFile:          lockFile,
		dir:               root,
		statePath:         filepath.Join(root, emergencyStateFileName),
		remoteKillHashes:  make(map[string]StoredRemoteKill),
		remoteKillIDs:     make(map[string]string),
		rollbackHashes:    make(map[string]StoredRollbackAuthorization),
		rollbackAuthIDMap: make(map[string]string),
	}
	if err := store.load(); err != nil {
		_ = store.Close()
		return nil, err
	}
	return store, nil
}

func (s *FileEmergencyStore) Close() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lockFile == nil {
		return nil
	}
	file := s.lockFile
	s.lockFile = nil
	return file.Close()
}

// checkOpenLocked requires the caller to hold s.mu for reading or writing.
func (s *FileEmergencyStore) checkOpenLocked() error {
	if s.lockFile == nil {
		return ErrEmergencyStoreClosed
	}
	return nil
}

func (s *FileEmergencyStore) PublishRemoteKill(_ context.Context, msg conductor.RemoteKillMessage, now time.Time) (StoredRemoteKill, bool, error) {
	if s == nil {
		return StoredRemoteKill{}, false, ErrEmergencyStoreRequired
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	if err := msg.ValidateAtTime(now); err != nil {
		return StoredRemoteKill{}, false, err
	}
	hash, err := msg.CanonicalHash()
	if err != nil {
		return StoredRemoteKill{}, false, err
	}
	record := StoredRemoteKill{
		Message:     msg,
		MessageHash: hash,
		PublishedAt: now,
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkOpenLocked(); err != nil {
		return StoredRemoteKill{}, false, err
	}
	existing, idempotent, err := s.remoteKillDecisionLocked(msg, hash)
	if err != nil {
		return StoredRemoteKill{}, false, err
	}
	if idempotent {
		return existing, false, nil
	}
	s.remoteKills = append(s.remoteKills, record)
	s.remoteKillHashes[hash] = record
	s.remoteKillIDs[msg.MessageID] = hash
	if err := s.writeLocked(); err != nil {
		s.remoteKills = s.remoteKills[:len(s.remoteKills)-1]
		delete(s.remoteKillHashes, hash)
		delete(s.remoteKillIDs, msg.MessageID)
		return StoredRemoteKill{}, false, err
	}
	return record, true, nil
}

func (s *FileEmergencyStore) LatestRemoteKill(_ context.Context, follower FollowerIdentity, now time.Time) (StoredRemoteKill, error) {
	if s == nil {
		return StoredRemoteKill{}, ErrEmergencyStoreRequired
	}
	if err := follower.Validate(); err != nil {
		return StoredRemoteKill{}, err
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if err := s.checkOpenLocked(); err != nil {
		return StoredRemoteKill{}, err
	}
	var best StoredRemoteKill
	for _, record := range s.remoteKills {
		if err := record.Message.ValidateAtTime(now); err != nil {
			continue
		}
		if err := record.Message.ValidateForFollower(follower.OrgID, follower.FleetID, follower.InstanceID, follower.Labels); err != nil {
			continue
		}
		if best.MessageHash == "" || newerRemoteKill(record, best) {
			best = record
		}
	}
	if best.MessageHash == "" {
		return StoredRemoteKill{}, ErrEmergencyNotFound
	}
	return best, nil
}

func (s *FileEmergencyStore) PublishRollbackAuthorization(_ context.Context, auth conductor.RollbackAuthorization, now time.Time) (StoredRollbackAuthorization, bool, error) {
	if s == nil {
		return StoredRollbackAuthorization{}, false, ErrEmergencyStoreRequired
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	if err := auth.ValidateAtTime(now); err != nil {
		return StoredRollbackAuthorization{}, false, err
	}
	hash, err := auth.CanonicalHash()
	if err != nil {
		return StoredRollbackAuthorization{}, false, err
	}
	record := StoredRollbackAuthorization{
		Authorization:     auth,
		AuthorizationHash: hash,
		PublishedAt:       now,
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkOpenLocked(); err != nil {
		return StoredRollbackAuthorization{}, false, err
	}
	existing, idempotent, err := s.rollbackAuthDecisionLocked(auth, hash)
	if err != nil {
		return StoredRollbackAuthorization{}, false, err
	}
	if idempotent {
		return existing, false, nil
	}
	s.rollbacks = append(s.rollbacks, record)
	s.rollbackHashes[hash] = record
	s.rollbackAuthIDMap[auth.AuthorizationID] = hash
	if err := s.writeLocked(); err != nil {
		s.rollbacks = s.rollbacks[:len(s.rollbacks)-1]
		delete(s.rollbackHashes, hash)
		delete(s.rollbackAuthIDMap, auth.AuthorizationID)
		return StoredRollbackAuthorization{}, false, err
	}
	return record, true, nil
}

func (s *FileEmergencyStore) LatestRollbackAuthorization(_ context.Context, follower FollowerIdentity, lookup RollbackLookup, now time.Time) (StoredRollbackAuthorization, error) {
	if s == nil {
		return StoredRollbackAuthorization{}, ErrEmergencyStoreRequired
	}
	if err := follower.Validate(); err != nil {
		return StoredRollbackAuthorization{}, err
	}
	if err := lookup.Validate(); err != nil {
		return StoredRollbackAuthorization{}, err
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if err := s.checkOpenLocked(); err != nil {
		return StoredRollbackAuthorization{}, err
	}
	var best StoredRollbackAuthorization
	for _, record := range s.rollbacks {
		auth := record.Authorization
		if auth.CurrentBundleID != lookup.CurrentBundleID ||
			auth.CurrentVersion != lookup.CurrentVersion ||
			auth.TargetBundleID != lookup.TargetBundleID ||
			auth.TargetVersion != lookup.TargetVersion {
			continue
		}
		if err := auth.ValidateAtTime(now); err != nil {
			continue
		}
		if auth.OrgID != follower.OrgID || auth.FleetID != follower.FleetID {
			continue
		}
		if best.AuthorizationHash == "" || newerRollback(record, best) {
			best = record
		}
	}
	if best.AuthorizationHash == "" {
		return StoredRollbackAuthorization{}, ErrEmergencyNotFound
	}
	return best, nil
}

func (s *FileEmergencyStore) ActiveRollbackForFollower(_ context.Context, follower FollowerIdentity, now time.Time) (StoredRollbackAuthorization, bool, error) {
	if s == nil {
		return StoredRollbackAuthorization{}, false, ErrEmergencyStoreRequired
	}
	if err := follower.Validate(); err != nil {
		return StoredRollbackAuthorization{}, false, err
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if err := s.checkOpenLocked(); err != nil {
		return StoredRollbackAuthorization{}, false, err
	}
	var best StoredRollbackAuthorization
	for _, record := range s.rollbacks {
		auth := record.Authorization
		if err := auth.ValidateAtTime(now); err != nil {
			continue
		}
		if auth.OrgID != follower.OrgID || auth.FleetID != follower.FleetID {
			continue
		}
		if best.AuthorizationHash == "" || newerRollback(record, best) {
			best = record
		}
	}
	if best.AuthorizationHash == "" {
		return StoredRollbackAuthorization{}, false, nil
	}
	return best, true, nil
}

func (l RollbackLookup) Validate() error {
	if err := conductor.ValidateIdentifier("current_bundle_id", l.CurrentBundleID); err != nil {
		return err
	}
	if err := conductor.ValidateIdentifier("target_bundle_id", l.TargetBundleID); err != nil {
		return err
	}
	if l.CurrentVersion == 0 || l.TargetVersion == 0 {
		return fmt.Errorf("%w: rollback lookup versions", conductor.ErrMissingField)
	}
	if l.TargetVersion >= l.CurrentVersion {
		return fmt.Errorf("%w: lookup target_version must be lower than current_version", conductor.ErrInvalidRollback)
	}
	return nil
}

func (s *FileEmergencyStore) load() error {
	record, err := readEmergencyState(s.statePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	for _, rk := range record.RemoteKills {
		if err := validateStoredRemoteKill(rk); err != nil {
			return err
		}
		if _, dup := s.remoteKillHashes[rk.MessageHash]; dup {
			return fmt.Errorf("%w: duplicate remote kill hash %q", ErrInvalidEmergencyRecord, rk.MessageHash)
		}
		if existingHash, dup := s.remoteKillIDs[rk.Message.MessageID]; dup && existingHash != rk.MessageHash {
			return fmt.Errorf("%w: duplicate remote kill message_id %q", ErrInvalidEmergencyRecord, rk.Message.MessageID)
		}
		s.remoteKills = append(s.remoteKills, rk)
		s.remoteKillHashes[rk.MessageHash] = rk
		s.remoteKillIDs[rk.Message.MessageID] = rk.MessageHash
	}
	for _, rb := range record.Rollbacks {
		if err := validateStoredRollback(rb); err != nil {
			return err
		}
		if _, dup := s.rollbackHashes[rb.AuthorizationHash]; dup {
			return fmt.Errorf("%w: duplicate rollback authorization hash %q", ErrInvalidEmergencyRecord, rb.AuthorizationHash)
		}
		if existingHash, dup := s.rollbackAuthIDMap[rb.Authorization.AuthorizationID]; dup && existingHash != rb.AuthorizationHash {
			return fmt.Errorf("%w: duplicate rollback authorization_id %q", ErrInvalidEmergencyRecord, rb.Authorization.AuthorizationID)
		}
		s.rollbacks = append(s.rollbacks, rb)
		s.rollbackHashes[rb.AuthorizationHash] = rb
		s.rollbackAuthIDMap[rb.Authorization.AuthorizationID] = rb.AuthorizationHash
	}
	for _, floor := range record.RollbackCounters {
		if err := validateRollbackCounterFloor(floor); err != nil {
			return err
		}
		for _, prior := range s.rollbackCounters {
			if prior.OrgID == floor.OrgID && prior.FleetID == floor.FleetID {
				return fmt.Errorf("%w: duplicate rollback counter scope", ErrInvalidEmergencyRecord)
			}
		}
		s.rollbackCounters = append(s.rollbackCounters, floor)
	}
	return nil
}

// rollbackAuthorizations returns a snapshot of every stored rollback
// authorization. It is UNEXPORTED on purpose: the only legitimate consumer is
// the in-package [verifiedEmergencyStore], which signature-verifies and
// quarantines before returning records to the Handler. Keeping it unexported
// means no caller outside this package can obtain the unfiltered (structurally-
// valid-only) records and accidentally serve a forged one. The returned slice is
// a clone so the caller cannot mutate the store's backing array.
func (s *FileEmergencyStore) enumerateRollbacks(_ context.Context) ([]StoredRollbackAuthorization, error) {
	if s == nil {
		return nil, ErrEmergencyStoreRequired
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if err := s.checkOpenLocked(); err != nil {
		return nil, err
	}
	return slices.Clone(s.rollbacks), nil
}

// remoteKills returns a snapshot of every stored remote-kill record. It is the
// enumeration counterpart of rollbackAuthorizations and is UNEXPORTED for the
// same reason: only the in-package verified view may read the unfiltered
// records. The returned slice is a clone so the caller cannot mutate the store's
// backing array.
func (s *FileEmergencyStore) enumerateRemoteKills(_ context.Context) ([]StoredRemoteKill, error) {
	if s == nil {
		return nil, ErrEmergencyStoreRequired
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if err := s.checkOpenLocked(); err != nil {
		return nil, err
	}
	return slices.Clone(s.remoteKills), nil
}

func (s *FileEmergencyStore) remoteKillByHash(_ context.Context, hash string) (StoredRemoteKill, bool, error) {
	if s == nil {
		return StoredRemoteKill{}, false, ErrEmergencyStoreRequired
	}
	if err := validateDecisionReplayArtifactHash(hash); err != nil {
		return StoredRemoteKill{}, false, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if err := s.checkOpenLocked(); err != nil {
		return StoredRemoteKill{}, false, err
	}
	record, ok := s.remoteKillHashes[hash]
	return record, ok, nil
}

func (s *FileEmergencyStore) rollbackAuthorizationByHash(_ context.Context, hash string) (StoredRollbackAuthorization, bool, error) {
	if s == nil {
		return StoredRollbackAuthorization{}, false, ErrEmergencyStoreRequired
	}
	if err := validateDecisionReplayArtifactHash(hash); err != nil {
		return StoredRollbackAuthorization{}, false, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if err := s.checkOpenLocked(); err != nil {
		return StoredRollbackAuthorization{}, false, err
	}
	record, ok := s.rollbackHashes[hash]
	return record, ok, nil
}

func (s *FileEmergencyStore) writeLocked() error {
	if err := s.checkOpenLocked(); err != nil {
		return err
	}
	return writeEmergencyState(s.statePath, emergencyStateRecord{
		RemoteKills:      s.remoteKills,
		Rollbacks:        s.rollbacks,
		RollbackCounters: s.rollbackCounters,
	})
}

func readEmergencyState(path string) (emergencyStateRecord, error) {
	clean := filepath.Clean(path)
	info, err := os.Lstat(clean)
	if err != nil {
		return emergencyStateRecord{}, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return emergencyStateRecord{}, fmt.Errorf("%w: non-regular emergency state %s", ErrInvalidEmergencyRecord, path)
	}
	if info.Size() > maxEmergencyStateJSONSize {
		return emergencyStateRecord{}, fmt.Errorf("%w: emergency state too large", conductor.ErrPayloadTooLarge)
	}
	file, err := os.Open(clean)
	if err != nil {
		return emergencyStateRecord{}, fmt.Errorf("conductor emergency store open state: %w", err)
	}
	defer func() { _ = file.Close() }()
	data, err := io.ReadAll(io.LimitReader(file, maxEmergencyStateJSONSize+1))
	if err != nil {
		return emergencyStateRecord{}, fmt.Errorf("conductor emergency store read state: %w", err)
	}
	if len(data) > maxEmergencyStateJSONSize {
		return emergencyStateRecord{}, fmt.Errorf("%w: emergency state too large", conductor.ErrPayloadTooLarge)
	}
	if err := jsonscan.RejectNonCanonicalFields(data, new(emergencyStateRecord)); err != nil {
		return emergencyStateRecord{}, fmt.Errorf("%w: decode emergency state: %w", ErrInvalidEmergencyRecord, err)
	}
	var record emergencyStateRecord
	decoder := json.NewDecoder(strings.NewReader(string(data)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&record); err != nil {
		return emergencyStateRecord{}, fmt.Errorf("%w: decode emergency state: %w", ErrInvalidEmergencyRecord, err)
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return emergencyStateRecord{}, fmt.Errorf("%w: trailing JSON document", ErrInvalidEmergencyRecord)
	}
	return record, nil
}

func writeEmergencyState(path string, record emergencyStateRecord) error {
	for _, rk := range record.RemoteKills {
		if err := validateStoredRemoteKill(rk); err != nil {
			return err
		}
	}
	for _, rb := range record.Rollbacks {
		if err := validateStoredRollback(rb); err != nil {
			return err
		}
	}
	for _, floor := range record.RollbackCounters {
		if err := validateRollbackCounterFloor(floor); err != nil {
			return err
		}
	}
	data, err := json.MarshalIndent(record, "", "  ")
	if err != nil {
		return fmt.Errorf("conductor emergency store marshal state: %w", err)
	}
	data = append(data, '\n')
	if len(data) > maxEmergencyStateJSONSize {
		// Never replace a readable file with one the next start would refuse.
		return fmt.Errorf("%w: conductor emergency state (%d bytes > cap %d)", conductor.ErrPayloadTooLarge, len(data), maxEmergencyStateJSONSize)
	}
	return durableWrite(path, data)
}

func validateRollbackCounterFloor(floor rollbackCounterFloor) error {
	if err := conductor.ValidateIdentifier("org_id", floor.OrgID); err != nil {
		return err
	}
	if err := conductor.ValidateIdentifier("fleet_id", floor.FleetID); err != nil {
		return err
	}
	if floor.Counter == 0 {
		return fmt.Errorf("%w: rollback counter floor is zero", ErrInvalidEmergencyRecord)
	}
	return nil
}

func validateStoredRemoteKill(record StoredRemoteKill) error {
	if record.PublishedAt.IsZero() {
		return fmt.Errorf("%w: remote_kill published_at", ErrInvalidEmergencyRecord)
	}
	hash, err := record.Message.CanonicalHash()
	if err != nil {
		return err
	}
	if !strings.EqualFold(record.MessageHash, hash) {
		return fmt.Errorf("%w: remote_kill message_hash mismatch", ErrInvalidEmergencyRecord)
	}
	return record.Message.Validate()
}

func validateStoredRollback(record StoredRollbackAuthorization) error {
	if record.PublishedAt.IsZero() {
		return fmt.Errorf("%w: rollback published_at", ErrInvalidEmergencyRecord)
	}
	hash, err := record.Authorization.CanonicalHash()
	if err != nil {
		return err
	}
	if !strings.EqualFold(record.AuthorizationHash, hash) {
		return fmt.Errorf("%w: rollback authorization_hash mismatch", ErrInvalidEmergencyRecord)
	}
	return record.Authorization.Validate()
}

func newerRemoteKill(candidate, current StoredRemoteKill) bool {
	if candidate.Message.Counter != current.Message.Counter {
		return candidate.Message.Counter > current.Message.Counter
	}
	if !candidate.Message.CreatedAt.Equal(current.Message.CreatedAt) {
		return candidate.Message.CreatedAt.After(current.Message.CreatedAt)
	}
	return candidate.MessageHash > current.MessageHash
}

func newerRollback(candidate, current StoredRollbackAuthorization) bool {
	if candidate.Authorization.Counter != current.Authorization.Counter {
		return candidate.Authorization.Counter > current.Authorization.Counter
	}
	if !candidate.Authorization.CreatedAt.Equal(current.Authorization.CreatedAt) {
		return candidate.Authorization.CreatedAt.After(current.Authorization.CreatedAt)
	}
	return candidate.AuthorizationHash > current.AuthorizationHash
}

// ClearRollbackAuthorization removes a rollback authorization by its
// authorization_id. It is an admin-only state mutation: the operator uses it to
// clear an active rollback authorization that is no longer needed (e.g. after a
// forward publish succeeds) without waiting for the TTL to expire. Returns
// true when a record was found and removed.
func (s *FileEmergencyStore) ClearRollbackAuthorization(ctx context.Context, authorizationID string) (bool, error) {
	return s.ClearRollbackAuthorizationMatching(ctx, authorizationID, "")
}

// ClearRollbackAuthorizationMatching removes a rollback authorization only when
// the id still resolves to expectedHash.
//
// The caller checks tenant scope against a record it read earlier, and that
// read and this write cannot share a lock across an interface boundary. Without
// the binding, an id remapped to another organisation's record between the two
// calls would be cleared by an administrator the scope check had already
// approved for a different record. Passing an empty expectedHash keeps the
// unconditional behaviour for callers that never read a record first.
func (s *FileEmergencyStore) ClearRollbackAuthorizationMatching(_ context.Context, authorizationID string, expectedHash string) (bool, error) {
	if s == nil {
		return false, ErrEmergencyStoreRequired
	}
	if strings.TrimSpace(authorizationID) == "" {
		return false, fmt.Errorf("%w: authorization_id required", conductor.ErrMissingField)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkOpenLocked(); err != nil {
		return false, err
	}
	hash, ok := s.rollbackAuthIDMap[authorizationID]
	if !ok {
		return false, nil
	}
	if expectedHash != "" && hash != expectedHash {
		// The id now names a different record than the one authorised. Report
		// it the same way as absent so the outcome cannot distinguish a
		// replaced record from a missing one.
		return false, nil
	}
	// Capture what we are about to remove so we can restore the in-memory
	// state verbatim if the durable write fails (mirrors the rollback in
	// PublishRollbackAuthorization). Diverging memory from disk on a failed
	// write would let a cleared-in-memory-only authorization stop capping the
	// stream head while disk still has it.
	removed, hadRecord := s.rollbackHashes[hash]
	if !hadRecord {
		return false, fmt.Errorf("%w: rollback authorization missing", ErrInvalidEmergencyRecord)
	}
	originalRollbacks := s.rollbacks
	originalCounters := slices.Clone(s.rollbackCounters)
	foundFloor := false
	for i := range s.rollbackCounters {
		floor := &s.rollbackCounters[i]
		if floor.OrgID == removed.Authorization.OrgID && floor.FleetID == removed.Authorization.FleetID {
			if removed.Authorization.Counter > floor.Counter {
				floor.Counter = removed.Authorization.Counter
			}
			foundFloor = true
			break
		}
	}
	if !foundFloor {
		s.rollbackCounters = append(s.rollbackCounters, rollbackCounterFloor{OrgID: removed.Authorization.OrgID, FleetID: removed.Authorization.FleetID, Counter: removed.Authorization.Counter})
	}
	// Remove from the ID→hash map and the hash→record map.
	delete(s.rollbackAuthIDMap, authorizationID)
	delete(s.rollbackHashes, hash)
	// Remove from the ordered slice (new backing array; originalRollbacks
	// still references the pre-clear contents for restore-on-error).
	filtered := make([]StoredRollbackAuthorization, 0, len(s.rollbacks))
	for _, record := range s.rollbacks {
		if record.Authorization.AuthorizationID != authorizationID {
			filtered = append(filtered, record)
		}
	}
	s.rollbacks = filtered
	if err := s.writeLocked(); err != nil {
		// Restore the exact pre-clear in-memory state: disk is the source of
		// truth and the write did not land.
		s.rollbackAuthIDMap[authorizationID] = hash
		if hadRecord {
			s.rollbackHashes[hash] = removed
		}
		s.rollbacks = originalRollbacks
		s.rollbackCounters = originalCounters
		return false, fmt.Errorf("conductor emergency store write after clear: %w", err)
	}
	return true, nil
}

// RollbackAuthorizationByID returns the stored record whose signed org/fleet
// scope controls whether an administrator may clear it.
func (s *FileEmergencyStore) RollbackAuthorizationByID(_ context.Context, authorizationID string) (StoredRollbackAuthorization, bool, error) {
	if s == nil {
		return StoredRollbackAuthorization{}, false, ErrEmergencyStoreRequired
	}
	if strings.TrimSpace(authorizationID) == "" {
		return StoredRollbackAuthorization{}, false, fmt.Errorf("%w: authorization_id required", conductor.ErrMissingField)
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if err := s.checkOpenLocked(); err != nil {
		return StoredRollbackAuthorization{}, false, err
	}
	hash, ok := s.rollbackAuthIDMap[authorizationID]
	if !ok {
		return StoredRollbackAuthorization{}, false, nil
	}
	record, ok := s.rollbackHashes[hash]
	return record, ok, nil
}

// remoteKillDecisionLocked runs the read-only remote-kill conflict decision under
// the caller's lock and performs NO writes. It returns (existing, true, nil) for
// an idempotent re-publish of an identical stored message, (zero, false, err) for
// an id conflict (ErrEmergencyConflict) or a stale counter (ErrEmergencyStaleCounter),
// or (zero, false, nil) when the message would be newly stored. PublishRemoteKill
// (write lock) and PreviewRemoteKill (read lock) share it so a dry-run's conflict
// verdict matches the real apply exactly.
func (s *FileEmergencyStore) remoteKillDecisionLocked(msg conductor.RemoteKillMessage, hash string) (StoredRemoteKill, bool, error) {
	if existing, ok := s.remoteKillHashes[hash]; ok {
		return existing, true, nil
	}
	if existingHash, ok := s.remoteKillIDs[msg.MessageID]; ok && existingHash != hash {
		return StoredRemoteKill{}, false, ErrEmergencyConflict
	}
	if maxCounter, ok := s.maxRemoteKillCounterForOrgFleetLocked(msg.OrgID, msg.FleetID); ok && msg.Counter <= maxCounter {
		return StoredRemoteKill{}, false, fmt.Errorf("%w: counter=%d max=%d", ErrEmergencyStaleCounter, msg.Counter, maxCounter)
	}
	return StoredRemoteKill{}, false, nil
}

// rollbackAuthDecisionLocked is the read-only conflict decision counterpart for
// rollback authorizations. Same contract as remoteKillDecisionLocked; shared by
// PublishRollbackAuthorization and PreviewRollbackAuthorization.
func (s *FileEmergencyStore) rollbackAuthDecisionLocked(auth conductor.RollbackAuthorization, hash string) (StoredRollbackAuthorization, bool, error) {
	if existing, ok := s.rollbackHashes[hash]; ok {
		return existing, true, nil
	}
	if existingHash, ok := s.rollbackAuthIDMap[auth.AuthorizationID]; ok && existingHash != hash {
		return StoredRollbackAuthorization{}, false, ErrEmergencyConflict
	}
	if maxCounter, ok := s.maxRollbackCounterForOrgFleetLocked(auth.OrgID, auth.FleetID); ok && auth.Counter <= maxCounter {
		return StoredRollbackAuthorization{}, false, fmt.Errorf("%w: counter=%d max=%d", ErrEmergencyStaleCounter, auth.Counter, maxCounter)
	}
	return StoredRollbackAuthorization{}, false, nil
}

func (s *FileEmergencyStore) maxRemoteKillCounterForOrgFleetLocked(orgID, fleetID string) (uint64, bool) {
	var maxCounter uint64
	found := false
	for _, record := range s.remoteKills {
		msg := record.Message
		if msg.OrgID != orgID || msg.FleetID != fleetID {
			continue
		}
		if !found || msg.Counter > maxCounter {
			maxCounter = msg.Counter
			found = true
		}
	}
	return maxCounter, found
}

func (s *FileEmergencyStore) maxRollbackCounterForOrgFleetLocked(orgID, fleetID string) (uint64, bool) {
	var maxCounter uint64
	found := false
	for _, floor := range s.rollbackCounters {
		if floor.OrgID == orgID && floor.FleetID == fleetID {
			maxCounter, found = floor.Counter, true
			break
		}
	}
	for _, record := range s.rollbacks {
		auth := record.Authorization
		if auth.OrgID != orgID || auth.FleetID != fleetID {
			continue
		}
		if !found || auth.Counter > maxCounter {
			maxCounter = auth.Counter
			found = true
		}
	}
	return maxCounter, found
}
