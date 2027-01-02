//go:build enterprise

// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Elastic-2.0
// Licensed under the Elastic License 2.0. See enterprise/LICENSE.

package runtime

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/luckyPipewrench/pipelock/enterprise/conductor"
	"github.com/luckyPipewrench/pipelock/enterprise/conductor/applycache"
	"github.com/luckyPipewrench/pipelock/enterprise/conductor/auditbatcher"
	"github.com/luckyPipewrench/pipelock/enterprise/conductor/controlplane"
	"github.com/luckyPipewrench/pipelock/enterprise/conductor/policysync"
	"github.com/luckyPipewrench/pipelock/internal/cliutil"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/pqsig"
)

const conductorStatusResponseBytes = 64 * 1024

type conductorPolicyStatusReporter struct {
	client            policysync.HTTPDoer
	endpoint          string
	heartbeatEndpoint string
	cfg               config.Conductor
	cache             *applycache.Cache
	activeSnapshot    func() (applycache.VerifiedBundle, error)
	// markerPath is the follower's local enrollment marker, and identity is
	// resolved from it lazily rather than once at construction.
	//
	// The poller that owns this reporter is built early in server startup, while
	// auto-enrolment writes the marker much later in the same startup. Resolving
	// at construction therefore found no marker on the one run that enrols, and
	// the reporter stayed nil for that whole process: a freshly enrolled follower
	// reported no runtime status until someone restarted it, which left fleet
	// status blind and made every publish need the admin-only skew override.
	// Measured before this change: zero posts across 35 poll cycles and a
	// successful bundle apply, then one post immediately after a restart.
	//
	// Resolution stays fail-closed. No marker means no report, exactly as before,
	// so the follower can never publish status while it is not enrolled.
	markerPath string
	identity   atomic.Pointer[conductorEnrollmentMarker]
	// latest holds the most recent StatusEvent so the audit producer's
	// applied-state provider (invoked asynchronously off recorder-entry
	// observation) can read the same poll/apply outcome the unsigned status POST
	// reports, without coupling the producer to the poller.
	latest atomic.Pointer[policysync.StatusEvent]
	// heartbeatConfig is installed only after capability negotiation confirms
	// the conductor understands recorder-independent signed state. Atomic
	// publication keeps policy polling and startup wiring race-free.
	heartbeatConfig atomic.Pointer[conductorHeartbeatConfig]
	heartbeatSeq    atomic.Uint64
	heartbeatMu     sync.Mutex
	// afterHeartbeatSnapshot is a deterministic concurrency-test seam. It is
	// nil in production and runs while heartbeatMu is held.
	afterHeartbeatSnapshot func()
}

type conductorHeartbeatConfig struct {
	signerKeyID string
	privateKey  ed25519.PrivateKey
	partner     *pqsig.PrivateKey
}

func newConductorPolicyStatusReporter(cfg *config.Config, client policysync.HTTPDoer, cache *applycache.Cache, activeSnapshot ...func() (applycache.VerifiedBundle, error)) (*conductorPolicyStatusReporter, error) {
	if cfg == nil || !cfg.Conductor.Enabled {
		return nil, nil
	}
	if client == nil {
		return nil, errors.New("conductor runtime status reporter HTTP client required")
	}
	markerPath := filepath.Join(cfg.Conductor.BundleCacheDir, conductorEnrolledStateFileName)
	endpoint, err := conductorStatusEndpoint(cfg.Conductor.ConductorURL)
	if err != nil {
		return nil, err
	}
	heartbeatEndpoint, err := conductorEndpoint(cfg.Conductor.ConductorURL, controlplane.AppliedStateHeartbeatPath)
	if err != nil {
		return nil, err
	}
	r := &conductorPolicyStatusReporter{
		client:            client,
		endpoint:          endpoint,
		heartbeatEndpoint: heartbeatEndpoint,
		cfg:               cfg.Conductor,
		cache:             cache,
		markerPath:        markerPath,
	}
	if len(activeSnapshot) > 0 {
		r.activeSnapshot = activeSnapshot[0]
	}
	// Resolve now when the marker already exists, so an already-enrolled follower
	// behaves exactly as before and never pays a lookup on its first report.
	r.resolveIdentity()
	return r, nil
}

// resolveIdentity returns the enrollment identity, reading the marker on first
// use and caching it. A missing or unreadable marker returns false, which keeps
// the reporter silent rather than reporting under an identity it cannot prove.
// Runtime status is best-effort telemetry, so a bad marker must never fail the
// poll it rides along with.
func (r *conductorPolicyStatusReporter) resolveIdentity() (conductorEnrollmentMarker, bool) {
	if r == nil {
		return conductorEnrollmentMarker{}, false
	}
	if cached := r.identity.Load(); cached != nil {
		return *cached, true
	}
	marker, ok, err := readConductorEnrollmentMarker(r.markerPath, r.cfg)
	if err != nil || !ok {
		return conductorEnrollmentMarker{}, false
	}
	r.identity.Store(&marker)
	return marker, true
}

func conductorStatusEndpoint(rawBaseURL string) (string, error) {
	return conductorEndpoint(rawBaseURL, controlplane.FollowerRuntimeStatusPath)
}

func conductorEndpoint(rawBaseURL, path string) (string, error) {
	u, err := url.Parse(rawBaseURL)
	if err != nil {
		return "", fmt.Errorf("parse conductor status base URL: %w", err)
	}
	if u.Scheme != "https" || u.Host == "" {
		return "", fmt.Errorf("conductor status base URL must be https with a host")
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("conductor status base URL must not include userinfo, query, or fragment")
	}
	if u.Path != "" && u.Path != "/" {
		return "", fmt.Errorf("conductor status base URL must not include a path component")
	}
	u.Path = path
	u.RawPath = ""
	return u.String(), nil
}

func (r *conductorPolicyStatusReporter) ReportPolicyStatus(ctx context.Context, ev policysync.StatusEvent) error {
	if r == nil {
		return nil
	}
	// Publish the latest poll outcome for the signed applied-state provider
	// before doing the (potentially slow) unsigned POST, so the two views track
	// the same event.
	evCopy := ev
	r.latest.Store(&evCopy)
	// The applied-state provider above works without an identity, so latest is
	// stored first and unconditionally. The POST below cannot be: without a
	// resolved enrollment identity there is nothing to report under, so stay
	// silent until the marker appears rather than posting an unattributed status.
	identity, ok := r.resolveIdentity()
	if !ok {
		return nil
	}
	status := r.status(ev, identity)
	body, err := json.Marshal(struct {
		Status controlplane.FollowerRuntimeStatus `json:"status"`
	}{Status: status})
	if err != nil {
		return fmt.Errorf("marshal conductor runtime status: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.endpoint, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("build conductor runtime status request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	resp, err := r.client.Do(req)
	if err != nil {
		return fmt.Errorf("post conductor runtime status: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, conductorStatusResponseBytes))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("conductor runtime status rejected HTTP %d: %s", resp.StatusCode, statusSnippet(respBody))
	}
	_ = r.reportAppliedStateHeartbeat(ctx, ev)
	return nil
}

func (r *conductorPolicyStatusReporter) configureAppliedStateHeartbeat(enabled bool, signerKeyID string, privateKey ed25519.PrivateKey, partners ...*pqsig.PrivateKey) {
	if r == nil {
		return
	}
	if !enabled || len(privateKey) != ed25519.PrivateKeySize || strings.TrimSpace(signerKeyID) == "" {
		r.heartbeatConfig.Store(nil)
		return
	}
	var partner *pqsig.PrivateKey
	if len(partners) > 0 {
		partner = partners[0]
	}
	r.heartbeatConfig.Store(&conductorHeartbeatConfig{
		signerKeyID: signerKeyID,
		privateKey:  append(ed25519.PrivateKey(nil), privateKey...),
		partner:     partner,
	})
}

func (r *conductorPolicyStatusReporter) reportAppliedStateHeartbeat(ctx context.Context, ev policysync.StatusEvent) error {
	r.heartbeatMu.Lock()
	defer r.heartbeatMu.Unlock()
	return r.reportAppliedStateHeartbeatLocked(ctx, ev)
}

func (r *conductorPolicyStatusReporter) reportAppliedStateHeartbeatLocked(ctx context.Context, ev policysync.StatusEvent) error {
	cfg := r.heartbeatConfig.Load()
	if cfg == nil {
		return nil
	}
	now := time.Now().UTC()
	state := r.buildAppliedState(ev)
	// The signed heartbeat is evidence produced now. ObservedAt and
	// ProvenanceAt therefore advance together even when the underlying bundle
	// has not changed; the bundle/apply timestamps remain unchanged.
	state.ObservedAt = now
	state.ProvenanceAt = now
	heartbeat := conductor.AppliedStateHeartbeat{
		SchemaVersion: conductor.SchemaVersion,
		HeartbeatID:   fmt.Sprintf("state-%020d-%06d", now.UnixNano(), r.heartbeatSeq.Add(1)),
		OrgID:         r.cfg.OrgID,
		FleetID:       r.cfg.FleetID,
		InstanceID:    r.cfg.InstanceID,
		EmittedAt:     now,
		AppliedState:  state,
	}
	signed, err := auditbatcher.SignAppliedStateHeartbeatWithPartner(heartbeat, cfg.signerKeyID, cfg.privateKey, cfg.partner)
	if err != nil {
		return fmt.Errorf("sign conductor applied-state heartbeat: %w", err)
	}
	body, err := json.Marshal(signed)
	if err != nil {
		return fmt.Errorf("marshal conductor applied-state heartbeat: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.heartbeatEndpoint, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("build conductor applied-state heartbeat request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	resp, err := r.client.Do(req)
	if err != nil {
		return fmt.Errorf("post conductor applied-state heartbeat: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, conductorStatusResponseBytes))
	if resp.StatusCode != http.StatusAccepted {
		return fmt.Errorf("conductor applied-state heartbeat rejected HTTP %d: %s", resp.StatusCode, statusSnippet(respBody))
	}
	return nil
}

func (r *conductorPolicyStatusReporter) reportCurrentAppliedStateHeartbeat(ctx context.Context) error {
	r.heartbeatMu.Lock()
	defer r.heartbeatMu.Unlock()
	latest := r.latest.Load()
	if r.afterHeartbeatSnapshot != nil {
		r.afterHeartbeatSnapshot()
	}
	if latest == nil {
		return nil
	}
	return r.reportAppliedStateHeartbeatLocked(ctx, *latest)
}

func (r *conductorPolicyStatusReporter) status(ev policysync.StatusEvent, identity conductorEnrollmentMarker) controlplane.FollowerRuntimeStatus {
	applied := r.buildAppliedState(ev)
	return controlplane.FollowerRuntimeStatus{
		OrgID:                          r.cfg.OrgID,
		FleetID:                        r.cfg.FleetID,
		InstanceID:                     r.cfg.InstanceID,
		Environment:                    identity.Environment,
		PipelockVersion:                applied.PipelockVersion,
		GitCommit:                      applied.GitCommit,
		BuildDate:                      applied.BuildDate,
		SchemaVersion:                  conductor.SchemaVersion,
		ActiveBundleID:                 applied.ActiveBundleID,
		ActiveBundleVersion:            applied.ActiveBundleVersion,
		ActiveBundleHash:               applied.ActiveBundleHash,
		ActiveBundleMinPipelockVersion: applied.ActiveBundleMinPipelockVersion,
		LastPolicyPollAt:               applied.LastPolicyPollAt,
		LastSuccessfulApplyAt:          applied.LastSuccessfulApplyAt,
		LastApplyErrorCode:             applied.LastApplyErrorCode,
		LastApplyErrorMessage:          applied.LastApplyErrorMessage,
		LastSeenAt:                     applied.ObservedAt,
	}
}

// buildAppliedState derives both unsigned and signed policy state.
// The runtime snapshot checks live consistency; the poll event supplies
// the last observed apply outcome. A busy snapshot omits the active claim
// without inventing an apply failure. Strings are sanitized and bounded so
// the resulting value satisfies FollowerAppliedState.Validate before signing
// or reporting it to the control plane.
func (r *conductorPolicyStatusReporter) buildAppliedState(ev policysync.StatusEvent) conductor.FollowerAppliedState {
	pollAt := ev.PollAt
	if pollAt.IsZero() {
		pollAt = time.Now().UTC()
	}
	applied := conductor.FollowerAppliedState{
		PipelockVersion:  boundAppliedStateString(cliutil.Version),
		GitCommit:        boundAppliedStateString(cliutil.GitCommit),
		BuildDate:        boundAppliedStateString(cliutil.BuildDate),
		LastPolicyPollAt: pollAt.UTC(),
		ObservedAt:       pollAt.UTC(),
		ProvenanceAt:     time.Now().UTC(),
	}
	if ev.ApplyError != nil {
		applied.LastApplyErrorCode = boundAppliedStateString(applyErrorCode(ev.ApplyError))
		applied.LastApplyErrorMessage = sanitizeAppliedStateMessage(ev.ApplyError.Error())
	}
	if ev.AppliedBundle != nil {
		applied.LastSuccessfulApplyAt = pollAt.UTC()
	}
	var active applycache.VerifiedBundle
	var activeErr error
	if r.activeSnapshot != nil {
		active, activeErr = r.activeSnapshot()
	} else if r.cache != nil {
		active, activeErr = r.cache.Active()
	} else {
		return applied
	}
	if activeErr != nil {
		if errors.Is(activeErr, applycache.ErrLivePolicyUncertain) {
			applied.LastApplyErrorCode = "apply_failed"
			applied.LastApplyErrorMessage = sanitizeAppliedStateMessage(activeErr.Error())
		}
		return applied
	}
	applied.ActiveBundleID = boundAppliedStateString(active.Bundle.BundleID)
	applied.ActiveBundleVersion = active.Bundle.Version
	applied.ActiveBundleHash = strings.ToLower(active.BundleHash)
	applied.ActiveBundleMinPipelockVersion = boundAppliedStateString(active.Bundle.MinPipelockVersion)
	return applied
}

// appliedStateProvider returns the callback the audit producer calls to attach
// applied-state to a signed batch. It reads the latest observed poll outcome
// (or a zero event, before the first poll) and derives applied-state from the
// runtime snapshot. It always reports ok=true: even with no active bundle yet the
// version/timestamps are worth signing, and ObservedAt is always set.
func (r *conductorPolicyStatusReporter) appliedStateProvider() func() (conductor.FollowerAppliedState, bool) {
	if r == nil {
		return nil
	}
	return func() (conductor.FollowerAppliedState, bool) {
		var ev policysync.StatusEvent
		if latest := r.latest.Load(); latest != nil {
			ev = *latest
		}
		return r.buildAppliedState(ev), true
	}
}

// boundAppliedStateString truncates a short applied-state field to the shared
// byte cap so a pathological build string can never fail the whole batch. It is
// the producer-side complement to conductor.validateAppliedStateString (the
// ingest-side backstop). Truncation is byte-safe: it trims back to a rune
// boundary so it never emits invalid UTF-8.
func boundAppliedStateString(s string) string {
	if len(s) <= conductor.MaxRuntimeStringBytes {
		return s
	}
	cut := conductor.MaxRuntimeStringBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

// sanitizeAppliedStateMessage strips control characters and bounds the free-form
// apply error message to the shared rune cap, so it always satisfies
// conductor.FollowerAppliedState.Validate without dropping the batch over a
// cosmetic error string.
func sanitizeAppliedStateMessage(s string) string {
	s = strings.Map(func(r rune) rune {
		if r == utf8.RuneError || unicode.IsControl(r) {
			return ' '
		}
		return r
	}, s)
	s = strings.TrimSpace(s)
	if utf8.RuneCountInString(s) <= conductor.MaxApplyErrorMessageRunes {
		return s
	}
	runes := []rune(s)
	return strings.TrimSpace(string(runes[:conductor.MaxApplyErrorMessageRunes]))
}

func applyErrorCode(err error) string {
	switch {
	case errors.Is(err, applycache.ErrUnsupportedMinVersion):
		return "unsupported_min_version"
	case errors.Is(err, conductor.ErrAudienceMismatch):
		return "audience_mismatch"
	case errors.Is(err, conductor.ErrSignatureVerification):
		return "signature_verification"
	case errors.Is(err, applycache.ErrRollbackRequired):
		return "rollback_required"
	case errors.Is(err, applycache.ErrEntitlementLost):
		return "entitlement_lost"
	default:
		return "apply_failed"
	}
}

func statusSnippet(b []byte) string {
	s := strings.TrimSpace(string(b))
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
	const maxLen = 256
	if len(s) > maxLen {
		return s[:maxLen]
	}
	return s
}
