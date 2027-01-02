//go:build enterprise

// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Elastic-2.0
// Licensed under the Elastic License 2.0. See enterprise/LICENSE.

package controlplane

import (
	"container/heap"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/luckyPipewrench/pipelock/enterprise/conductor"
	"github.com/luckyPipewrench/pipelock/internal/contract"
	"github.com/luckyPipewrench/pipelock/internal/pqsig"
	"github.com/luckyPipewrench/pipelock/internal/securefile"
	"github.com/luckyPipewrench/pipelock/internal/signing"
)

const (
	enrollmentTokenBytes  = 32
	enrollmentTokenPrefix = "pl_enroll_"

	// defaultFollowerListLimit / maxFollowerListLimit bound the roster read so
	// a large or malicious enrollment store cannot force an unbounded response.
	defaultFollowerListLimit = 100
	maxFollowerListLimit     = 1000
	maxEnrollmentStoreBytes  = 64 << 20
)

var (
	ErrEnrollmentStoreRequired  = errors.New("conductor enrollment store required")
	ErrEnrollmentTokenInvalid   = errors.New("conductor enrollment token invalid")
	ErrEnrollmentTokenConflict  = errors.New("conductor enrollment token conflicts with existing token")
	ErrEnrollmentTokenConsumed  = errors.New("conductor enrollment token consumed")
	ErrEnrollmentTokenExpired   = errors.New("conductor enrollment token expired")
	ErrEnrollmentActiveInstance = errors.New("conductor follower instance already enrolled")
	ErrEnrollmentTokenNotFound  = errors.New("conductor enrollment token not found")
	ErrFollowerNotFound         = errors.New("conductor follower not found")
	// ErrEnrollmentTokenNotPending is returned when a revoke targets a token
	// that is no longer pending (already consumed or already revoked). Revoke is
	// only meaningful for an outstanding, unused token; a consumed token has
	// already done its one job and re-revoking it must fail loud rather than
	// pretend to undo an enrollment.
	ErrEnrollmentTokenNotPending = errors.New("conductor enrollment token is not pending")

	// errFollowerDecommissioned is returned by ResolveEnrolledAuditKey when
	// the identity was enrolled and then removed. CompositeAuditKeyResolver
	// must not fall back to a static audit key for that identity: removal is
	// a revocation of audit ingest, not a miss that bootstrap keys can fill.
	errFollowerDecommissioned = errors.New("conductor follower decommissioned")
)

type EnrollmentStore interface {
	CreateEnrollmentToken(context.Context, EnrollmentTokenSpec) (IssuedEnrollmentToken, error)
	ConsumeEnrollmentToken(context.Context, ConsumeEnrollmentTokenRequest) (EnrolledFollower, error)
	ResolveEnrolledAuditKey(FollowerIdentity, string) (conductor.SignatureKey, error)
	ListEnrolledFollowers(context.Context, FollowerListQuery) ([]FollowerSummary, error)
	RemoveEnrolledFollower(context.Context, RemoveEnrolledFollowerRequest) (FollowerSummary, error)
	// ListEnrollmentTokens returns the metadata-only roster of enrollment
	// tokens. It MUST NOT return token bytes or the token hash: the secret is
	// write-once at mint time and never readable again.
	ListEnrollmentTokens(context.Context, EnrollmentTokenListQuery) ([]EnrollmentTokenSummary, error)
	// RevokeEnrollmentToken invalidates a single pending token by its stable
	// token_id so a leaked-but-unused token can be killed before it enrolls a
	// follower. It fails closed: a consumed or already-revoked token is not
	// re-revoked (ErrEnrollmentTokenNotPending), and an unknown id is
	// ErrEnrollmentTokenNotFound.
	RevokeEnrollmentToken(context.Context, RevokeEnrollmentTokenRequest) (EnrollmentTokenSummary, error)
}

// EnrollmentTokenState is the lifecycle state reported for an enrollment token.
// It is derived (not persisted) from the record's consumed/revoked/expiry
// fields at read time so a single source of truth (the record) drives it.
type EnrollmentTokenState string

const (
	EnrollmentTokenStatePending  EnrollmentTokenState = "pending"
	EnrollmentTokenStateConsumed EnrollmentTokenState = "consumed"
	EnrollmentTokenStateRevoked  EnrollmentTokenState = "revoked"
	EnrollmentTokenStateExpired  EnrollmentTokenState = "expired"
)

// EnrollmentTokenListQuery scopes an enrollment-token metadata read. All filter
// fields are optional exact-match filters; an empty query lists every token
// (bounded by Limit). TokenID is the lookup key for the single-token status
// read. Now is the reference time used to DERIVE each token's lifecycle state
// (pending vs expired); zero falls back to the wall clock so a direct store
// caller still works, but the handler passes its injected clock so state is
// computed against the same clock the rest of the control plane uses.
type EnrollmentTokenListQuery struct {
	TokenID     string
	OrgID       string
	FleetID     string
	InstanceID  string
	Environment string
	Limit       int
	Now         time.Time
}

// RevokeEnrollmentTokenRequest names the token to revoke and the time to stamp
// the revocation. TokenID is the stable mint-time id, never the secret.
type RevokeEnrollmentTokenRequest struct {
	TokenID string
	Now     time.Time
}

// EnrollmentTokenSummary is the metadata-only view of one enrollment token. It
// deliberately omits the token bytes AND the token hash: the secret is only ever
// returned once, at mint, so an operator listing or inspecting tokens sees
// lifecycle metadata, never anything that could re-derive or replay the
// credential.
type EnrollmentTokenSummary struct {
	TokenID     string               `json:"token_id"`
	OrgID       string               `json:"org_id"`
	FleetID     string               `json:"fleet_id"`
	InstanceID  string               `json:"instance_id"`
	Environment string               `json:"environment"`
	State       EnrollmentTokenState `json:"state"`
	CreatedAt   time.Time            `json:"created_at"`
	ExpiresAt   time.Time            `json:"expires_at"`
	ConsumedAt  *time.Time           `json:"consumed_at,omitempty"`
	RevokedAt   *time.Time           `json:"revoked_at,omitempty"`
}

// FollowerListQuery scopes a follower-roster read. OrgID is mandatory at the
// handler layer; the store applies whichever of OrgID/FleetID/InstanceID are
// non-empty as exact-match filters. Limit caps the returned roster size to
// bound memory and response size for a malicious or pathological store.
type FollowerListQuery struct {
	OrgID      string
	FleetID    string
	InstanceID string
	Limit      int
}

// RemoveEnrolledFollowerRequest names the exact active follower enrollment to
// retire. Environment is required because the follower identity and audit-key
// trust are scoped to the full org/fleet/instance/environment tuple.
type RemoveEnrolledFollowerRequest struct {
	Identity FollowerIdentity
	Now      time.Time
}

// FollowerSummary is the metadata-only view of one enrolled follower returned
// by [EnrollmentStore.ListEnrolledFollowers]. It deliberately omits the audit
// PUBLIC key bytes: an operator listing the roster has no need for the raw key
// material, and excluding it keeps the response surface minimal. The store
// tracks enrollment state only; applied bundle version and last-contact time
// are NOT recorded by the enrollment store today, so this summary does not
// claim them.
type FollowerSummary struct {
	OrgID       string    `json:"org_id"`
	FleetID     string    `json:"fleet_id"`
	InstanceID  string    `json:"instance_id"`
	Environment string    `json:"environment"`
	AuditKeyID  string    `json:"audit_key_id"`
	EnrolledAt  time.Time `json:"enrolled_at"`
	Active      bool      `json:"active"`
}

type EnrollmentTokenSpec struct {
	TokenID  string
	Identity FollowerIdentity
	Expires  time.Time
	Now      time.Time
}

type IssuedEnrollmentToken struct {
	TokenID   string
	Token     string
	ExpiresAt time.Time
}

type ConsumeEnrollmentTokenRequest struct {
	Token      string
	AuditKeyID string
	AuditKey   conductor.SignatureKey
	Now        time.Time
}

type EnrolledFollower struct {
	Identity   FollowerIdentity
	AuditKeyID string
	AuditKey   conductor.SignatureKey
	EnrolledAt time.Time
}

type FileEnrollmentStore struct {
	path string
	mu   sync.Mutex
	data enrollmentDiskState
}

type enrollmentDiskState struct {
	Tokens        map[string]enrollmentTokenRecord  `json:"tokens"`
	Followers     map[string]enrolledFollowerRecord `json:"followers"`
	RuntimeStatus map[string]FollowerRuntimeStatus  `json:"runtime_status,omitempty"`
}

type enrollmentTokenRecord struct {
	TokenID      string           `json:"token_id"`
	TokenHash    string           `json:"token_hash"`
	Identity     FollowerIdentity `json:"identity"`
	CreatedAt    time.Time        `json:"created_at"`
	ExpiresAt    time.Time        `json:"expires_at"`
	ConsumedAt   *time.Time       `json:"consumed_at,omitempty"`
	ConsumedByID string           `json:"consumed_by_instance_id,omitempty"`
	RevokedAt    *time.Time       `json:"revoked_at,omitempty"`
}

// tokenState derives the lifecycle state of a token record relative to now.
// Order matters: a consumed token stays "consumed" even past expiry (it did its
// job); a revoked-but-unconsumed token is "revoked"; otherwise expiry wins over
// pending. This is the single place the four states are decided.
func (r enrollmentTokenRecord) tokenState(now time.Time) EnrollmentTokenState {
	switch {
	case r.ConsumedAt != nil:
		return EnrollmentTokenStateConsumed
	case r.RevokedAt != nil:
		return EnrollmentTokenStateRevoked
	case !now.Before(r.ExpiresAt):
		return EnrollmentTokenStateExpired
	default:
		return EnrollmentTokenStatePending
	}
}

func (r enrollmentTokenRecord) summary(now time.Time) EnrollmentTokenSummary {
	return EnrollmentTokenSummary{
		TokenID:     r.TokenID,
		OrgID:       r.Identity.OrgID,
		FleetID:     r.Identity.FleetID,
		InstanceID:  r.Identity.InstanceID,
		Environment: r.Identity.Environment,
		State:       r.tokenState(now),
		CreatedAt:   r.CreatedAt,
		ExpiresAt:   r.ExpiresAt,
		ConsumedAt:  r.ConsumedAt,
		RevokedAt:   r.RevokedAt,
	}
}

type enrolledFollowerRecord struct {
	Identity            FollowerIdentity       `json:"identity"`
	AuditKeyID          string                 `json:"audit_key_id"`
	AuditKey            conductor.SignatureKey `json:"audit_key"`
	AuditMLDSAPublicKey string                 `json:"audit_mldsa_public_key,omitempty"`
	EnrolledAt          time.Time              `json:"enrolled_at"`
	Active              bool                   `json:"active"`
}

func OpenFileEnrollmentStore(path string) (*FileEnrollmentStore, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("conductor enrollment store path required")
	}
	clean := filepath.Clean(path)
	dir, err := secureDir(filepath.Dir(clean))
	if err != nil {
		return nil, err
	}
	store := &FileEnrollmentStore{
		path: filepath.Join(dir, filepath.Base(clean)),
		data: enrollmentDiskState{
			Tokens:        make(map[string]enrollmentTokenRecord),
			Followers:     make(map[string]enrolledFollowerRecord),
			RuntimeStatus: make(map[string]FollowerRuntimeStatus),
		},
	}
	if err := store.load(); err != nil {
		return nil, err
	}
	return store, nil
}

func (s *FileEnrollmentStore) CreateEnrollmentToken(_ context.Context, spec EnrollmentTokenSpec) (IssuedEnrollmentToken, error) {
	if s == nil {
		return IssuedEnrollmentToken{}, ErrEnrollmentStoreRequired
	}
	spec.TokenID = strings.TrimSpace(spec.TokenID)
	if err := conductor.ValidateIdentifier("token_id", spec.TokenID); err != nil {
		return IssuedEnrollmentToken{}, err
	}
	if err := spec.Identity.Validate(); err != nil {
		return IssuedEnrollmentToken{}, err
	}
	now := spec.Now
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	expires := spec.Expires.UTC()
	if expires.IsZero() || !expires.After(now) {
		return IssuedEnrollmentToken{}, conductor.ErrInvalidValidityWindow
	}
	token, err := newEnrollmentToken()
	if err != nil {
		return IssuedEnrollmentToken{}, err
	}
	record := enrollmentTokenRecord{
		TokenID:   spec.TokenID,
		TokenHash: hashEnrollmentToken(token),
		Identity:  spec.Identity,
		CreatedAt: now,
		ExpiresAt: expires,
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.data.Tokens[spec.TokenID]; exists {
		return IssuedEnrollmentToken{}, ErrEnrollmentTokenConflict
	}
	s.data.Tokens[spec.TokenID] = record
	if err := s.saveLocked(); err != nil {
		if !errors.Is(err, errDurableWritePostRename) {
			delete(s.data.Tokens, spec.TokenID)
		}
		return IssuedEnrollmentToken{}, err
	}
	return IssuedEnrollmentToken{TokenID: spec.TokenID, Token: token, ExpiresAt: expires}, nil
}

func (s *FileEnrollmentStore) ConsumeEnrollmentToken(_ context.Context, req ConsumeEnrollmentTokenRequest) (EnrolledFollower, error) {
	if s == nil {
		return EnrolledFollower{}, ErrEnrollmentStoreRequired
	}
	req.Token = strings.TrimSpace(req.Token)
	req.AuditKeyID = strings.TrimSpace(req.AuditKeyID)
	if req.Token == "" {
		return EnrolledFollower{}, ErrEnrollmentTokenInvalid
	}
	if err := conductor.ValidateIdentifier("audit_key_id", req.AuditKeyID); err != nil {
		return EnrolledFollower{}, err
	}
	if len(req.AuditKey.PublicKey) != ed25519.PublicKeySize || req.AuditKey.KeyPurpose != signing.PurposeAuditBatchSigning {
		return EnrolledFollower{}, ErrAuditKeyRequired
	}
	now := req.Now
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	tokenHash := hashEnrollmentToken(req.Token)

	s.mu.Lock()
	defer s.mu.Unlock()
	tokenID, token, ok := s.findTokenByHashLocked(tokenHash)
	if !ok {
		return EnrolledFollower{}, ErrEnrollmentTokenInvalid
	}
	if token.ConsumedAt != nil {
		return EnrolledFollower{}, ErrEnrollmentTokenConsumed
	}
	if token.RevokedAt != nil {
		// A revoked token must never enroll a follower. Treat it as invalid so a
		// leaked-then-revoked token fails closed at consume time.
		return EnrolledFollower{}, ErrEnrollmentTokenInvalid
	}
	if !now.Before(token.ExpiresAt) {
		return EnrolledFollower{}, ErrEnrollmentTokenExpired
	}
	followerKey := followerEnrollmentKey(token.Identity)
	if follower, ok := s.data.Followers[followerKey]; ok && follower.Active {
		return EnrolledFollower{}, ErrEnrollmentActiveInstance
	}
	previousFollower, hadPreviousFollower := s.data.Followers[followerKey]
	if previousFollower.AuditMLDSAPublicKey != "" && req.AuditKey.MLDSAPublicKey == nil {
		return EnrolledFollower{}, fmt.Errorf("%w: re-enrollment cannot remove the follower's ML-DSA audit partner", ErrAuditKeyRequired)
	}
	enrolled := enrolledFollowerRecord{
		Identity:   token.Identity,
		AuditKeyID: req.AuditKeyID,
		AuditKey:   req.AuditKey,
		EnrolledAt: now,
		Active:     true,
	}
	if req.AuditKey.MLDSAPublicKey != nil {
		enrolled.AuditMLDSAPublicKey = pqsig.EncodePublicKey(req.AuditKey.MLDSAPublicKey)
	}
	token.ConsumedAt = &now
	token.ConsumedByID = token.Identity.InstanceID
	s.data.Tokens[tokenID] = token
	s.data.Followers[followerKey] = enrolled
	if s.data.RuntimeStatus == nil {
		s.data.RuntimeStatus = make(map[string]FollowerRuntimeStatus)
	}
	if err := s.saveLocked(); err != nil {
		if !errors.Is(err, errDurableWritePostRename) {
			token.ConsumedAt = nil
			token.ConsumedByID = ""
			s.data.Tokens[tokenID] = token
			if hadPreviousFollower {
				s.data.Followers[followerKey] = previousFollower
			} else {
				delete(s.data.Followers, followerKey)
			}
		}
		return EnrolledFollower{}, err
	}
	return EnrolledFollower{
		Identity:   enrolled.Identity,
		AuditKeyID: enrolled.AuditKeyID,
		AuditKey:   enrolled.AuditKey,
		EnrolledAt: enrolled.EnrolledAt,
	}, nil
}

func (s *FileEnrollmentStore) ResolveEnrolledAuditKey(identity FollowerIdentity, signerKeyID string) (conductor.SignatureKey, error) {
	if s == nil {
		return conductor.SignatureKey{}, conductor.ErrSignatureVerification
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	follower, ok := s.data.Followers[followerEnrollmentKey(identity)]
	if !ok {
		// The static resolver is a bootstrap path only for an identity that
		// has never been enrolled. Preserve that distinction for the composite
		// resolver without exposing it at the HTTP boundary, which still maps
		// every verification failure to the same denial.
		return conductor.SignatureKey{}, fmt.Errorf("%w: %w", conductor.ErrSignatureVerification, ErrFollowerNotFound)
	}
	if !follower.Active {
		return conductor.SignatureKey{}, fmt.Errorf("%w: %w", conductor.ErrSignatureVerification, errFollowerDecommissioned)
	}
	if follower.AuditKeyID != signerKeyID {
		return conductor.SignatureKey{}, conductor.ErrSignatureVerification
	}
	return follower.AuditKey, nil
}

// ListEnrolledFollowers returns the metadata-only roster of enrolled
// followers matching q. The org/fleet/instance filters are applied as exact
// matches over the persisted records; the handler is responsible for forcing a
// non-empty OrgID and binding it to the caller's authorized scope so this
// method is never reachable as an unscoped "list everything" read. Results are
// sorted deterministically (org, fleet, instance, environment) and capped at
// FollowerListQuery.Limit (clamped to [1, maxFollowerListLimit]).
func (s *FileEnrollmentStore) ListEnrolledFollowers(_ context.Context, q FollowerListQuery) ([]FollowerSummary, error) {
	if s == nil {
		return nil, ErrEnrollmentStoreRequired
	}
	limit := normalizeFollowerListLimit(q.Limit)

	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(followerSummaryMaxHeap, 0, limit)
	for _, follower := range s.data.Followers {
		if !follower.Active {
			continue
		}
		if q.OrgID != "" && follower.Identity.OrgID != q.OrgID {
			continue
		}
		if q.FleetID != "" && follower.Identity.FleetID != q.FleetID {
			continue
		}
		if q.InstanceID != "" && follower.Identity.InstanceID != q.InstanceID {
			continue
		}
		summary := FollowerSummary{
			OrgID:       follower.Identity.OrgID,
			FleetID:     follower.Identity.FleetID,
			InstanceID:  follower.Identity.InstanceID,
			Environment: follower.Identity.Environment,
			AuditKeyID:  follower.AuditKeyID,
			EnrolledAt:  follower.EnrolledAt,
			Active:      follower.Active,
		}
		if len(out) < limit {
			heap.Push(&out, summary)
			continue
		}
		if followerSummaryLess(summary, out[0]) {
			out[0] = summary
			heap.Fix(&out, 0)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return followerSummaryLess(out[i], out[j])
	})
	return []FollowerSummary(out), nil
}

// RemoveEnrolledFollower decommissions one active follower enrollment. The
// identity is retained as an inactive tombstone so later audit ingest cannot
// be re-authorized by a static trusted key that still matches.
// ResolveEnrolledAuditKey fails closed, and CompositeAuditKeyResolver must
// not fall back. Unknown or already-removed followers return
// ErrFollowerNotFound; the command is idempotent in side effect but never
// silently treats a missing follower as success.
func (s *FileEnrollmentStore) RemoveEnrolledFollower(_ context.Context, req RemoveEnrolledFollowerRequest) (FollowerSummary, error) {
	if s == nil {
		return FollowerSummary{}, ErrEnrollmentStoreRequired
	}
	if err := req.Identity.Validate(); err != nil {
		return FollowerSummary{}, err
	}
	key := followerEnrollmentKey(req.Identity)

	s.mu.Lock()
	defer s.mu.Unlock()
	follower, ok := s.data.Followers[key]
	if !ok || !follower.Active {
		return FollowerSummary{}, ErrFollowerNotFound
	}
	decommissioned := follower
	decommissioned.Active = false
	decommissioned.AuditKey = conductor.SignatureKey{}
	previousStatus, hadStatus := s.data.RuntimeStatus[key]
	delete(s.data.RuntimeStatus, key)
	s.data.Followers[key] = decommissioned
	if err := s.saveLocked(); err != nil {
		// Once rename has completed, the on-disk record may already be the
		// tombstone even when the directory fsync reports an error. Keep the
		// in-memory state decommissioned in that uncertain state; restoring the
		// active key would make this process accept traffic the next restart may
		// reject.
		if !errors.Is(err, errDurableWritePostRename) {
			s.data.Followers[key] = follower
			if hadStatus {
				s.data.RuntimeStatus[key] = previousStatus
			}
		}
		return FollowerSummary{}, err
	}
	return FollowerSummary{
		OrgID:       follower.Identity.OrgID,
		FleetID:     follower.Identity.FleetID,
		InstanceID:  follower.Identity.InstanceID,
		Environment: follower.Identity.Environment,
		AuditKeyID:  follower.AuditKeyID,
		EnrolledAt:  follower.EnrolledAt,
		Active:      false,
	}, nil
}

// ListEnrollmentTokens returns the metadata-only roster of enrollment tokens
// matching q, newest-first by creation time (ties broken by token_id). It NEVER
// returns the token bytes or token hash; only lifecycle metadata. The result is
// capped at q.Limit (clamped to [1, maxFollowerListLimit]) to bound the response
// for a large or pathological store.
func (s *FileEnrollmentStore) ListEnrollmentTokens(_ context.Context, q EnrollmentTokenListQuery) ([]EnrollmentTokenSummary, error) {
	if s == nil {
		return nil, ErrEnrollmentStoreRequired
	}
	limit := normalizeFollowerListLimit(q.Limit)
	now := q.Now
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]EnrollmentTokenSummary, 0, len(s.data.Tokens))
	for _, token := range s.data.Tokens {
		if q.TokenID != "" && token.TokenID != q.TokenID {
			continue
		}
		if q.OrgID != "" && token.Identity.OrgID != q.OrgID {
			continue
		}
		if q.FleetID != "" && token.Identity.FleetID != q.FleetID {
			continue
		}
		if q.InstanceID != "" && token.Identity.InstanceID != q.InstanceID {
			continue
		}
		if q.Environment != "" && token.Identity.Environment != q.Environment {
			continue
		}
		out = append(out, token.summary(now))
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.After(out[j].CreatedAt)
		}
		return out[i].TokenID < out[j].TokenID
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (s *FileEnrollmentStore) UpsertFollowerRuntimeStatus(_ context.Context, status FollowerRuntimeStatus) (FollowerRuntimeStatus, error) {
	if s == nil {
		return FollowerRuntimeStatus{}, ErrRuntimeStatusStoreRequired
	}
	normalized, err := normalizeRuntimeStatus(status, status.LastSeenAt)
	if err != nil {
		return FollowerRuntimeStatus{}, err
	}
	key := followerEnrollmentKey(normalized.Identity())

	s.mu.Lock()
	defer s.mu.Unlock()
	follower, ok := s.data.Followers[key]
	if !ok || !follower.Active {
		return FollowerRuntimeStatus{}, ErrFollowerNotFound
	}
	if s.data.RuntimeStatus == nil {
		s.data.RuntimeStatus = make(map[string]FollowerRuntimeStatus)
	}
	if _, exists := s.data.RuntimeStatus[key]; !exists && len(s.data.RuntimeStatus) >= maxFollowerRuntimeStatusRecords {
		return FollowerRuntimeStatus{}, ErrRuntimeStatusLimitExceeded
	}
	previous, hadPrevious := s.data.RuntimeStatus[key]
	if normalized.LastSuccessfulApplyAt.IsZero() && hadPrevious {
		normalized.LastSuccessfulApplyAt = previous.LastSuccessfulApplyAt
	}
	s.data.RuntimeStatus[key] = normalized
	if err := s.saveLocked(); err != nil {
		if !errors.Is(err, errDurableWritePostRename) {
			if hadPrevious {
				s.data.RuntimeStatus[key] = previous
			} else {
				delete(s.data.RuntimeStatus, key)
			}
		}
		return FollowerRuntimeStatus{}, err
	}
	return normalized, nil
}

func (s *FileEnrollmentStore) ListFollowerRuntimeStatus(_ context.Context, q RuntimeStatusQuery) ([]FollowerRuntimeStatus, error) {
	if s == nil {
		return nil, ErrRuntimeStatusStoreRequired
	}
	limit := normalizeRuntimeStatusLimit(q.Limit)
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]FollowerRuntimeStatus, 0)
	for key, status := range s.data.RuntimeStatus {
		follower, ok := s.data.Followers[key]
		if !ok || !follower.Active {
			continue
		}
		if q.OrgID != "" && status.OrgID != q.OrgID {
			continue
		}
		if q.FleetID != "" && status.FleetID != q.FleetID {
			continue
		}
		if q.InstanceID != "" && status.InstanceID != q.InstanceID {
			continue
		}
		out = append(out, status)
	}
	sort.Slice(out, func(i, j int) bool {
		return followerSummaryLess(FollowerSummary{
			OrgID: out[i].OrgID, FleetID: out[i].FleetID, InstanceID: out[i].InstanceID, Environment: out[i].Environment,
		}, FollowerSummary{
			OrgID: out[j].OrgID, FleetID: out[j].FleetID, InstanceID: out[j].InstanceID, Environment: out[j].Environment,
		})
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (s *FileEnrollmentStore) ListEnrolledFollowersForPreflight(_ context.Context, q FollowerListQuery) ([]FollowerSummary, bool, error) {
	if s == nil {
		return nil, false, ErrEnrollmentStoreRequired
	}
	limit := normalizeRuntimeStatusLimit(q.Limit)
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]FollowerSummary, 0)
	for _, follower := range s.data.Followers {
		if !follower.Active {
			continue
		}
		if q.OrgID != "" && follower.Identity.OrgID != q.OrgID {
			continue
		}
		if q.FleetID != "" && follower.Identity.FleetID != q.FleetID {
			continue
		}
		if q.InstanceID != "" && follower.Identity.InstanceID != q.InstanceID {
			continue
		}
		out = append(out, FollowerSummary{
			OrgID:       follower.Identity.OrgID,
			FleetID:     follower.Identity.FleetID,
			InstanceID:  follower.Identity.InstanceID,
			Environment: follower.Identity.Environment,
			AuditKeyID:  follower.AuditKeyID,
			EnrolledAt:  follower.EnrolledAt,
			Active:      follower.Active,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		return followerSummaryLess(out[i], out[j])
	})
	truncated := len(out) > limit
	if truncated {
		out = out[:limit]
	}
	return out, truncated, nil
}

// RevokeEnrollmentToken marks a single pending token revoked so it can no longer
// be consumed. It fails closed: an unknown token_id is ErrEnrollmentTokenNotFound
// and a token that is not pending (already consumed, already revoked, or
// expired) is ErrEnrollmentTokenNotPending. The persisted RevokedAt stamp is
// durable across restart, and ConsumeEnrollmentToken rejects a revoked token, so
// a revoked token stays dead.
func (s *FileEnrollmentStore) RevokeEnrollmentToken(_ context.Context, req RevokeEnrollmentTokenRequest) (EnrollmentTokenSummary, error) {
	if s == nil {
		return EnrollmentTokenSummary{}, ErrEnrollmentStoreRequired
	}
	tokenID := strings.TrimSpace(req.TokenID)
	if err := conductor.ValidateIdentifier("token_id", tokenID); err != nil {
		return EnrollmentTokenSummary{}, err
	}
	now := req.Now
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	token, ok := s.data.Tokens[tokenID]
	if !ok {
		return EnrollmentTokenSummary{}, ErrEnrollmentTokenNotFound
	}
	// Only a still-pending token may be revoked. Deriving the gate from
	// tokenState keeps the "what is pending" decision in one place.
	if token.tokenState(now) != EnrollmentTokenStatePending {
		return EnrollmentTokenSummary{}, ErrEnrollmentTokenNotPending
	}
	revokedAt := now
	token.RevokedAt = &revokedAt
	s.data.Tokens[tokenID] = token
	if err := s.saveLocked(); err != nil {
		if !errors.Is(err, errDurableWritePostRename) {
			// Roll back the in-memory mutation so a failed durable write does not
			// leave a token that looks revoked in memory but is not on disk.
			token.RevokedAt = nil
			s.data.Tokens[tokenID] = token
		}
		return EnrollmentTokenSummary{}, err
	}
	return token.summary(now), nil
}

type followerSummaryMaxHeap []FollowerSummary

func (h followerSummaryMaxHeap) Len() int {
	return len(h)
}

func (h followerSummaryMaxHeap) Less(i, j int) bool {
	return followerSummaryLess(h[j], h[i])
}

func (h followerSummaryMaxHeap) Swap(i, j int) {
	h[i], h[j] = h[j], h[i]
}

func (h *followerSummaryMaxHeap) Push(x any) {
	*h = append(*h, x.(FollowerSummary))
}

func (h *followerSummaryMaxHeap) Pop() any {
	old := *h
	n := len(old)
	x := old[n-1]
	*h = old[:n-1]
	return x
}

func followerSummaryLess(a, b FollowerSummary) bool {
	if a.OrgID != b.OrgID {
		return a.OrgID < b.OrgID
	}
	if a.FleetID != b.FleetID {
		return a.FleetID < b.FleetID
	}
	if a.InstanceID != b.InstanceID {
		return a.InstanceID < b.InstanceID
	}
	return a.Environment < b.Environment
}

func normalizeFollowerListLimit(limit int) int {
	if limit <= 0 {
		return defaultFollowerListLimit
	}
	if limit > maxFollowerListLimit {
		return maxFollowerListLimit
	}
	return limit
}

func normalizeRuntimeStatusLimit(limit int) int {
	if limit <= 0 {
		return defaultFollowerListLimit
	}
	if limit > maxFollowerRuntimeStatusRecords {
		return maxFollowerRuntimeStatusRecords
	}
	return limit
}

func (s *FileEnrollmentStore) load() error {
	state, err := loadEnrollmentState(s.path, maxEnrollmentStoreBytes)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if state.Tokens == nil {
		state.Tokens = make(map[string]enrollmentTokenRecord)
	}
	if state.Followers == nil {
		state.Followers = make(map[string]enrolledFollowerRecord)
	}
	if state.RuntimeStatus == nil {
		state.RuntimeStatus = make(map[string]FollowerRuntimeStatus)
	}
	s.data = state
	return nil
}

func loadEnrollmentState(path string, maxBytes int64) (enrollmentDiskState, error) {
	// OwnedState: this is Pipelock own enrollment state, written by saveLocked
	// at 0600. Kubernetes fsGroup re-widens it to 0660 on every mount, so a strict
	// group-write refusal here stopped the leader from starting at all on any
	// non-root deployment using a persistent volume.
	//
	// Sensitivity, recorded so the tradeoff is not rediscovered: this holds
	// enrollment token hashes, the follower roster with their public audit keys,
	// and per-follower runtime status. Hashes and public keys are not secrets, but
	// the roster is operational detail worth keeping inside the boundary. As with
	// the audit queue, refusing the read would not withhold any of it from a
	// process sharing the fsGroup, since the platform has already widened the
	// file; it would only stop the leader from starting.
	data, err := securefile.Read(path, securefile.Options{MaxBytes: maxBytes, OwnedState: true})
	if err != nil {
		return enrollmentDiskState{}, fmt.Errorf("read enrollment store: %w", err)
	}
	var state enrollmentDiskState
	if err := contract.DecodeStrictJSON(data, &state); err != nil {
		return enrollmentDiskState{}, fmt.Errorf("decode enrollment store: %w", err)
	}
	for id, follower := range state.Followers {
		key, err := pqsig.ParseOptionalPublicKey(follower.AuditMLDSAPublicKey)
		if err != nil {
			return enrollmentDiskState{}, fmt.Errorf("load enrolled ML-DSA audit key %q: %w", follower.AuditKeyID, err)
		}
		follower.AuditKey.MLDSAPublicKey = key
		state.Followers[id] = follower
	}

	return state, nil
}

func (s *FileEnrollmentStore) saveLocked() error {
	data, err := json.MarshalIndent(s.data, "", "  ")
	if err != nil {
		return fmt.Errorf("encode enrollment store: %w", err)
	}
	data = append(data, '\n')
	if len(data) > maxEnrollmentStoreBytes {
		return fmt.Errorf("enrollment store exceeds %d bytes", maxEnrollmentStoreBytes)
	}
	if err := durableWrite(s.path, data); err != nil {
		return fmt.Errorf("write enrollment store: %w", err)
	}
	return nil
}

func (s *FileEnrollmentStore) findTokenByHashLocked(tokenHash string) (string, enrollmentTokenRecord, bool) {
	for id, token := range s.data.Tokens {
		if subtle.ConstantTimeCompare([]byte(token.TokenHash), []byte(tokenHash)) == 1 {
			return id, token, true
		}
	}
	return "", enrollmentTokenRecord{}, false
}

func CompositeAuditKeyResolver(primary EnrollmentStore, fallback AuditKeyResolver) AuditKeyResolver {
	return func(identity FollowerIdentity, signerKeyID string) (conductor.SignatureKey, error) {
		if primary != nil {
			key, err := primary.ResolveEnrolledAuditKey(identity, signerKeyID)
			if err == nil {
				return key, nil
			}
			// Do not turn a known identity's revoked, mismatched, or unreadable
			// enrollment state into authorization by a static key. Static keys are
			// bootstrap-only and may fill an explicit never-enrolled miss.
			if !errors.Is(err, ErrFollowerNotFound) {
				return conductor.SignatureKey{}, conductor.ErrSignatureVerification
			}
		}
		if fallback != nil {
			return fallback(identity, signerKeyID)
		}
		return conductor.SignatureKey{}, conductor.ErrSignatureVerification
	}
}

func (h *Handler) handleEnrollmentTokens(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodPost:
		h.handleCreateEnrollmentToken(w, r)
	case http.MethodGet:
		h.handleListEnrollmentTokens(w, r)
	case http.MethodDelete:
		h.handleRevokeEnrollmentToken(w, r)
	default:
		writeMethodNotAllowed(w, http.MethodPost, http.MethodGet, http.MethodDelete)
	}
}

func (h *Handler) handleCreateEnrollmentToken(w http.ResponseWriter, r *http.Request) {
	if h.enrollments == nil {
		writeError(w, http.StatusNotImplemented, ErrEnrollmentStoreRequired)
		return
	}
	admin, err := h.authenticateAdmin(r)
	if err != nil {
		writeError(w, http.StatusForbidden, ErrPublisherForbidden)
		return
	}
	var req createEnrollmentTokenRequest
	if err := decodeStrictJSON(w, r, h.maxRequestBody, &req); err != nil {
		var maxBytesErr *http.MaxBytesError
		if errors.As(err, &maxBytesErr) {
			writeError(w, http.StatusRequestEntityTooLarge, conductor.ErrPayloadTooLarge)
			return
		}
		writeError(w, http.StatusBadRequest, err)
		return
	}
	if !admin.Allows(req.OrgID, req.FleetID) {
		writeError(w, http.StatusForbidden, ErrPublisherForbidden)
		return
	}
	now := h.now()
	// Enforce the server-side maximum validity window BEFORE the store mints a
	// token. An operator cannot widen their leaked-credential exposure past the
	// configured ceiling regardless of the --ttl they pass. A zero-width or
	// already-expired window and an over-long window both surface here as
	// ErrInvalidValidityWindow; route through writeEnrollmentError so the
	// enrollment endpoint maps validity-window faults to 400 consistently with
	// the store's own create-path validation.
	if err := validateMaxValidity(now, req.ExpiresAt, h.enrollmentTokenMaxTTL); err != nil {
		writeEnrollmentError(w, err)
		return
	}
	issued, err := h.enrollments.CreateEnrollmentToken(r.Context(), EnrollmentTokenSpec{
		TokenID: req.TokenID,
		Identity: FollowerIdentity{
			OrgID:       req.OrgID,
			FleetID:     req.FleetID,
			InstanceID:  req.InstanceID,
			Environment: req.Environment,
		},
		Expires: req.ExpiresAt,
		Now:     now,
	})
	if err != nil {
		writeEnrollmentError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, createEnrollmentTokenResponse(issued))
}

type listEnrollmentTokensResponse struct {
	Tokens []EnrollmentTokenSummary `json:"tokens"`
	Count  int                      `json:"count"`
}

// handleListEnrollmentTokens serves the admin enrollment-token metadata read
// (GET). The same endpoint serves single-token "status" via the token_id query
// filter. It returns lifecycle metadata only; the store never exposes the token
// bytes or hash.
func (h *Handler) handleListEnrollmentTokens(w http.ResponseWriter, r *http.Request) {
	if h.enrollments == nil {
		writeError(w, http.StatusNotImplemented, ErrEnrollmentStoreRequired)
		return
	}
	admin, err := h.authenticateAdmin(r)
	if err != nil {
		writeError(w, http.StatusForbidden, ErrPublisherForbidden)
		return
	}
	query, err := parseEnrollmentTokenListQuery(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	if query.OrgID == "" {
		query.OrgID = admin.OrgID
	}
	if query.FleetID == "" && admin.FleetID != "" {
		query.FleetID = admin.FleetID
	}
	if !admin.Allows(query.OrgID, query.FleetID) {
		writeError(w, http.StatusForbidden, ErrPublisherForbidden)
		return
	}
	query.Now = h.now()
	tokens, err := h.enrollments.ListEnrollmentTokens(r.Context(), query)
	if err != nil {
		if h.logger != nil {
			h.logger.ErrorContext(r.Context(), "conductor_enrollment_tokens_list_failed",
				slog.String("event", "conductor_enrollment_tokens_list_failed"),
				slog.String("error", err.Error()),
			)
		}
		writeError(w, http.StatusInternalServerError, errors.New("internal server error"))
		return
	}
	if tokens == nil {
		tokens = []EnrollmentTokenSummary{}
	}
	writeJSON(w, http.StatusOK, listEnrollmentTokensResponse{Tokens: tokens, Count: len(tokens)})
}

// handleRevokeEnrollmentToken serves the admin enrollment-token revoke (DELETE).
// It invalidates a single pending token by token_id and returns the resulting
// metadata-only summary.
func (h *Handler) handleRevokeEnrollmentToken(w http.ResponseWriter, r *http.Request) {
	if h.enrollments == nil {
		writeError(w, http.StatusNotImplemented, ErrEnrollmentStoreRequired)
		return
	}
	admin, err := h.authenticateAdmin(r)
	if err != nil {
		writeError(w, http.StatusForbidden, ErrPublisherForbidden)
		return
	}
	var req revokeEnrollmentTokenRequest
	if err := decodeStrictJSON(w, r, h.maxRequestBody, &req); err != nil {
		var maxBytesErr *http.MaxBytesError
		if errors.As(err, &maxBytesErr) {
			writeError(w, http.StatusRequestEntityTooLarge, conductor.ErrPayloadTooLarge)
			return
		}
		writeError(w, http.StatusBadRequest, err)
		return
	}
	// Normalize once and use the same value for the scope lookup and the
	// revoke. RevokeEnrollmentToken trims and validates its own input, so
	// looking up the raw value here meant a padded id failed the lookup and
	// returned not-found for a request the revoke would have accepted, and the
	// two calls could disagree about which token the caller named.
	tokenID := strings.TrimSpace(req.TokenID)
	if err := conductor.ValidateIdentifier("token_id", tokenID); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	matches, err := h.enrollments.ListEnrollmentTokens(r.Context(), EnrollmentTokenListQuery{
		TokenID: tokenID,
		Limit:   1,
		Now:     h.now(),
	})
	if err != nil {
		writeEnrollmentError(w, err)
		return
	}
	if len(matches) != 1 || !admin.Allows(matches[0].OrgID, matches[0].FleetID) {
		writeEnrollmentError(w, ErrEnrollmentTokenNotFound)
		return
	}
	summary, err := h.enrollments.RevokeEnrollmentToken(r.Context(), RevokeEnrollmentTokenRequest{
		TokenID: tokenID,
		Now:     h.now(),
	})
	if err != nil {
		writeEnrollmentError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, summary)
}

type revokeEnrollmentTokenRequest struct {
	TokenID string `json:"token_id"`
}

func parseEnrollmentTokenListQuery(r *http.Request) (EnrollmentTokenListQuery, error) {
	values := r.URL.Query()
	if err := validateFollowerListValues(values, "token_id", "org_id", "fleet_id", "instance_id", "environment", "limit"); err != nil {
		return EnrollmentTokenListQuery{}, err
	}
	q := EnrollmentTokenListQuery{
		TokenID:     values.Get("token_id"),
		OrgID:       values.Get("org_id"),
		FleetID:     values.Get("fleet_id"),
		InstanceID:  values.Get("instance_id"),
		Environment: values.Get("environment"),
	}
	for _, c := range []struct{ field, value string }{
		{"token_id", q.TokenID},
		{"org_id", q.OrgID},
		{"fleet_id", q.FleetID},
		{"instance_id", q.InstanceID},
		{"environment", q.Environment},
	} {
		if c.value == "" {
			continue
		}
		if err := conductor.ValidateIdentifier(c.field, c.value); err != nil {
			return EnrollmentTokenListQuery{}, err
		}
	}
	if rawLimit := values.Get("limit"); rawLimit != "" {
		limit, err := strconv.Atoi(rawLimit)
		if err != nil || limit <= 0 || limit > maxFollowerListLimit {
			return EnrollmentTokenListQuery{}, fmt.Errorf("invalid limit query parameter: %q (must be 1..%d)", rawLimit, maxFollowerListLimit)
		}
		q.Limit = limit
	}
	return q, nil
}

func (h *Handler) handleEnroll(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeMethodNotAllowed(w, http.MethodPost)
		return
	}
	if h.enrollments == nil {
		writeError(w, http.StatusNotImplemented, ErrEnrollmentStoreRequired)
		return
	}
	var req enrollRequest
	if err := decodeStrictJSON(w, r, h.maxRequestBody, &req); err != nil {
		var maxBytesErr *http.MaxBytesError
		if errors.As(err, &maxBytesErr) {
			writeError(w, http.StatusRequestEntityTooLarge, conductor.ErrPayloadTooLarge)
			return
		}
		writeError(w, http.StatusBadRequest, err)
		return
	}
	pub, err := signing.ParsePublicKey(req.AuditPublicKey)
	if err != nil {
		writeError(w, http.StatusBadRequest, ErrAuditKeyRequired)
		return
	}
	partner, err := pqsig.ParseOptionalPublicKey(req.AuditMLDSAPublicKey)
	if err != nil {
		writeError(w, http.StatusBadRequest, ErrAuditKeyRequired)
		return
	}
	enrolled, err := h.enrollments.ConsumeEnrollmentToken(r.Context(), ConsumeEnrollmentTokenRequest{
		Token:      req.Token,
		AuditKeyID: req.AuditKeyID,
		AuditKey: conductor.SignatureKey{
			PublicKey:      pub,
			MLDSAPublicKey: partner,
			KeyPurpose:     signing.PurposeAuditBatchSigning,
		},
		Now: h.now(),
	})
	if err != nil {
		writeEnrollmentError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, enrollResponse{
		OrgID:       enrolled.Identity.OrgID,
		FleetID:     enrolled.Identity.FleetID,
		InstanceID:  enrolled.Identity.InstanceID,
		Environment: enrolled.Identity.Environment,
		AuditKeyID:  enrolled.AuditKeyID,
		EnrolledAt:  enrolled.EnrolledAt,
	})
}

func writeEnrollmentError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrEnrollmentTokenInvalid), errors.Is(err, ErrEnrollmentTokenConsumed), errors.Is(err, ErrEnrollmentTokenExpired):
		writeError(w, http.StatusUnauthorized, ErrEnrollmentTokenInvalid)
	case errors.Is(err, ErrEnrollmentTokenNotFound), errors.Is(err, ErrFollowerNotFound):
		writeError(w, http.StatusNotFound, err)
	case errors.Is(err, ErrEnrollmentActiveInstance), errors.Is(err, ErrEnrollmentTokenConflict), errors.Is(err, ErrEnrollmentTokenNotPending):
		writeError(w, http.StatusConflict, err)
	case errors.Is(err, conductor.ErrInvalidValidityWindow),
		errors.Is(err, conductor.ErrInvalidIdentifier),
		errors.Is(err, ErrFollowerRequired),
		errors.Is(err, ErrAuditKeyRequired):
		writeError(w, http.StatusBadRequest, err)
	default:
		writeError(w, http.StatusInternalServerError, errors.New("internal server error"))
	}
}

func newEnrollmentToken() (string, error) {
	var raw [enrollmentTokenBytes]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("generate enrollment token: %w", err)
	}
	return enrollmentTokenPrefix + base64.RawURLEncoding.EncodeToString(raw[:]), nil
}

func hashEnrollmentToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func followerEnrollmentKey(identity FollowerIdentity) string {
	return identity.OrgID + "\x00" + identity.FleetID + "\x00" + identity.InstanceID + "\x00" + identity.Environment
}
