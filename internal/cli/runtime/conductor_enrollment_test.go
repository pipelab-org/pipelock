//go:build enterprise

// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Elastic-2.0
// Licensed under the Elastic License 2.0. See enterprise/LICENSE.

package runtime

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/enterprise/conductor/emergency"
	"github.com/luckyPipewrench/pipelock/enterprise/conductor/enrollmentclient"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/signing"
)

// stubKillSwitch satisfies emergency.KillSwitchSetter for restore tests.
type stubKillSwitch struct {
	active  bool
	message string
}

func (s *stubKillSwitch) SetConductorRemote(active bool, message string) {
	s.active = active
	s.message = message
}

type conductorEnrollmentStubClient struct {
	mu     sync.Mutex
	status int
	body   string
	paths  []string
	bodies []string
}

func (c *conductorEnrollmentStubClient) Do(req *http.Request) (*http.Response, error) {
	body, err := io.ReadAll(req.Body)
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	c.paths = append(c.paths, req.URL.Path)
	c.bodies = append(c.bodies, string(body))
	status := c.status
	respBody := c.body
	c.mu.Unlock()
	if status == 0 {
		status = http.StatusCreated
	}
	if respBody == "" {
		respBody = `{"org_id":"org-main","fleet_id":"prod","instance_id":"pl-prod-1","environment":"prod","audit_key_id":"audit-key-1","enrolled_at":"2026-06-11T12:00:00Z"}`
	}
	return &http.Response{
		StatusCode: status,
		Body:       io.NopCloser(strings.NewReader(respBody)),
		Header:     make(http.Header),
		Request:    req,
	}, nil
}

func (c *conductorEnrollmentStubClient) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.paths)
}

func TestRunConductorAutoEnrollHappyPathPersistsMarkerAndSkipsSecondStart(t *testing.T) {
	pub, priv, err := signing.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	cfg := conductorEnrollmentTestConfig(t)
	client := &conductorEnrollmentStubClient{}
	enrolled, err := runConductorAutoEnroll(t.Context(), cfg, priv, client)
	if err != nil {
		t.Fatalf("runConductorAutoEnroll(first) error = %v", err)
	}
	if !enrolled {
		t.Fatal("runConductorAutoEnroll(first) enrolled=false, want true")
	}
	if client.count() != 1 {
		t.Fatalf("request count after first start = %d, want 1", client.count())
	}
	var req enrollmentclient.Request
	if err := json.Unmarshal([]byte(client.bodies[0]), &req); err != nil {
		t.Fatalf("decode enroll request: %v", err)
	}
	if req.Token != "pl_enroll_test" || req.AuditKeyID != "audit-key-1" || req.AuditPublicKey == "" {
		t.Fatalf("enroll request = %+v", req)
	}
	if _, err := signing.ParsePublicKey(req.AuditPublicKey); err != nil {
		t.Fatalf("enroll request audit_public_key does not parse: %v", err)
	}
	// The enrolled public key must be the recorder/audit-signer key's public
	// half: the leader verifies the follower's audit batches against exactly
	// this key, so a mismatch would silently break audit ingest.
	if got, want := req.AuditPublicKey, signing.EncodePublicKey(pub); got != want {
		t.Fatalf("enroll request audit_public_key = %q, want recorder public key %q", got, want)
	}
	markerPath := filepath.Join(cfg.Conductor.BundleCacheDir, conductorEnrolledStateFileName)
	info, err := os.Stat(markerPath)
	if err != nil {
		t.Fatalf("stat enrollment marker: %v", err)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Fatalf("marker mode = %v, want 0600", got)
	}

	enrolled, err = runConductorAutoEnroll(t.Context(), cfg, priv, client)
	if err != nil {
		t.Fatalf("runConductorAutoEnroll(second) error = %v", err)
	}
	if enrolled {
		t.Fatal("runConductorAutoEnroll(second) enrolled=true, want false")
	}
	if client.count() != 1 {
		t.Fatalf("request count after second start = %d, want still 1", client.count())
	}
}

func TestRunConductorAutoEnrollNoTokenConfiguredDoesNotPost(t *testing.T) {
	_, priv, err := signing.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	cfg := conductorEnrollmentTestConfig(t)
	cfg.Conductor.EnrollmentTokenPath = ""
	client := &conductorEnrollmentStubClient{}
	enrolled, err := runConductorAutoEnroll(t.Context(), cfg, priv, client)
	if err != nil {
		t.Fatalf("runConductorAutoEnroll(no token) error = %v", err)
	}
	if enrolled {
		t.Fatal("runConductorAutoEnroll(no token) enrolled=true, want false")
	}
	if client.count() != 0 {
		t.Fatalf("request count = %d, want 0", client.count())
	}
}

func TestRunConductorAutoEnrollExistingMarkerSkipsPost(t *testing.T) {
	_, priv, err := signing.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	cfg := conductorEnrollmentTestConfig(t)
	if err := writeConductorEnrollmentMarker(filepath.Join(cfg.Conductor.BundleCacheDir, conductorEnrolledStateFileName), enrollmentclient.Response{
		OrgID:       cfg.Conductor.OrgID,
		FleetID:     cfg.Conductor.FleetID,
		InstanceID:  cfg.Conductor.InstanceID,
		Environment: "prod",
		AuditKeyID:  cfg.Conductor.AuditSigningKeyID,
		EnrolledAt:  time.Now().UTC(),
	}); err != nil {
		t.Fatalf("write marker: %v", err)
	}
	client := &conductorEnrollmentStubClient{}
	enrolled, err := runConductorAutoEnroll(t.Context(), cfg, priv, client)
	if err != nil {
		t.Fatalf("runConductorAutoEnroll(existing marker) error = %v", err)
	}
	if enrolled {
		t.Fatal("runConductorAutoEnroll(existing marker) enrolled=true, want false")
	}
	if client.count() != 0 {
		t.Fatalf("request count = %d, want 0", client.count())
	}
	baselinePath := filepath.Join(cfg.Conductor.BundleCacheDir, emergency.RemoteKillStateFileName)
	ks := &stubKillSwitch{}
	applier := &emergency.RemoteKillApplier{KillSwitch: ks, StatePath: baselinePath}
	if err := applier.RestorePersistedState(); err != nil {
		t.Fatalf("RestorePersistedState() after marked baseline retry error = %v, want nil", err)
	}
	if ks.active {
		t.Fatal("kill switch active after marked baseline retry, want inactive")
	}
}

func TestRunConductorAutoEnrollStaleMarkerDoesNotSkipPost(t *testing.T) {
	_, priv, err := signing.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	cfg := conductorEnrollmentTestConfig(t)
	if err := writeConductorEnrollmentMarker(filepath.Join(cfg.Conductor.BundleCacheDir, conductorEnrolledStateFileName), enrollmentclient.Response{
		OrgID:       cfg.Conductor.OrgID,
		FleetID:     "old-fleet",
		InstanceID:  cfg.Conductor.InstanceID,
		Environment: "prod",
		AuditKeyID:  cfg.Conductor.AuditSigningKeyID,
		EnrolledAt:  time.Now().UTC(),
	}); err != nil {
		t.Fatalf("write stale marker: %v", err)
	}
	client := &conductorEnrollmentStubClient{}
	enrolled, err := runConductorAutoEnroll(t.Context(), cfg, priv, client)
	if err != nil {
		t.Fatalf("runConductorAutoEnroll(stale marker) error = %v", err)
	}
	if !enrolled {
		t.Fatal("runConductorAutoEnroll(stale marker) enrolled=false, want true")
	}
	if client.count() != 1 {
		t.Fatalf("request count = %d, want 1", client.count())
	}
}

func TestInitConductorEnrollmentFailureBlocksConfiguredFollowerStartup(t *testing.T) {
	_, priv, err := signing.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	cfg := conductorEnrollmentTestConfig(t)
	client := &conductorEnrollmentStubClient{status: http.StatusUnauthorized, body: `{"error":"bad token"}`}
	old := newConductorEnrollmentHTTPClient
	newConductorEnrollmentHTTPClient = func(config.Conductor) (enrollmentclient.HTTPDoer, error) {
		return client, nil
	}
	t.Cleanup(func() { newConductorEnrollmentHTTPClient = old })

	var stderr bytes.Buffer
	err = (&Server{}).initConductorEnrollment(cfg, priv, &stderr)
	if err == nil || !strings.Contains(err.Error(), "conductor enrollment failed") {
		t.Fatalf("initConductorEnrollment() error = %v, want fatal enrollment error", err)
	}
	if stderr.String() != "" {
		t.Fatalf("stderr = %q, want no continuing warning", stderr.String())
	}
	if client.count() != 1 {
		t.Fatalf("request count = %d, want 1", client.count())
	}
	if _, err := os.Stat(filepath.Join(cfg.Conductor.BundleCacheDir, conductorEnrolledStateFileName)); !os.IsNotExist(err) {
		t.Fatalf("marker stat err = %v, want not exist", err)
	}
}

func TestConductorEnrollmentCorruptMarkerConsumedTokenCanRecoverWithNewToken(t *testing.T) {
	_, priv, err := signing.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	cfg := conductorEnrollmentTestConfig(t)
	markerPath := filepath.Join(cfg.Conductor.BundleCacheDir, conductorEnrolledStateFileName)
	if err := os.MkdirAll(filepath.Dir(markerPath), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(markerPath, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	client := &conductorEnrollmentStubClient{status: http.StatusUnauthorized, body: `{"error":"token already consumed"}`}
	if _, err := runConductorAutoEnroll(t.Context(), cfg, priv, client); err == nil ||
		!strings.Contains(err.Error(), "parse conductor enrollment marker") {
		t.Fatalf("corrupt marker err = %v, want marker parse failure before consumed token retry", err)
	}
	if client.count() != 0 {
		t.Fatalf("request count with corrupt marker = %d, want 0", client.count())
	}

	if err := os.Remove(markerPath); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg.Conductor.EnrollmentTokenPath, []byte("pl_enroll_reissued\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// A new token alone cannot replace an active server-side enrollment.
	client = &conductorEnrollmentStubClient{status: http.StatusConflict, body: `{"error":"already enrolled"}`}
	if ok, err := runConductorAutoEnroll(t.Context(), cfg, priv, client); ok || err == nil ||
		!strings.Contains(err.Error(), "status=409") || client.count() != 1 {
		t.Fatalf("conflicting enrollment succeeded or lost its error: %v", err)
	}
	if _, err := os.Stat(markerPath); !os.IsNotExist(err) {
		t.Fatalf("conflict should not create a marker: %v", err)
	}

	// Model the successful response after an operator has reconciled the
	// enrollment and provided a fresh token for the replacement.
	if err := os.WriteFile(cfg.Conductor.EnrollmentTokenPath, []byte("pl_enroll_replacement\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	client = &conductorEnrollmentStubClient{}
	enrolled, err := runConductorAutoEnroll(t.Context(), cfg, priv, client)
	if err != nil {
		t.Fatalf("runConductorAutoEnroll(reissued token) error = %v", err)
	}
	if !enrolled || client.count() != 1 {
		t.Fatalf("reissued token enrolled=%v requests=%d, want true/1", enrolled, client.count())
	}
	if _, err := os.Stat(markerPath); err != nil {
		t.Fatalf("reissued enrollment did not write marker: %v", err)
	}
}

func TestRunConductorAutoEnrollNilRecorderKeyErrors(t *testing.T) {
	cfg := conductorEnrollmentTestConfig(t)
	client := &conductorEnrollmentStubClient{}
	// A nil recorder/flight-recorder key fails closed before any enroll POST:
	// the follower has no audit public key to register.
	_, err := runConductorAutoEnroll(t.Context(), cfg, nil, client)
	if err == nil || !strings.Contains(err.Error(), "flight recorder signing key") {
		t.Fatalf("runConductorAutoEnroll(nil key) error = %v, want recorder key required", err)
	}
	if client.count() != 0 {
		t.Fatalf("request count = %d, want 0 (no POST before key check)", client.count())
	}
}

func TestRunConductorAutoEnrollTokenReadError(t *testing.T) {
	_, priv, err := signing.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	cfg := conductorEnrollmentTestConfig(t)
	// Point at a token path that does not exist so the read fails.
	cfg.Conductor.EnrollmentTokenPath = filepath.Join(t.TempDir(), "absent-token")
	client := &conductorEnrollmentStubClient{}
	_, err = runConductorAutoEnroll(t.Context(), cfg, priv, client)
	if err == nil || !strings.Contains(err.Error(), "read conductor enrollment token") {
		t.Fatalf("runConductorAutoEnroll(token read error) error = %v, want read error", err)
	}
	if client.count() != 0 {
		t.Fatalf("request count = %d, want 0", client.count())
	}
}

func TestRunConductorAutoEnrollBuildsClientWhenNil(t *testing.T) {
	_, priv, err := signing.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	cfg := conductorEnrollmentTestConfig(t)
	client := &conductorEnrollmentStubClient{}
	// When the caller passes a nil HTTPDoer, runConductorAutoEnroll builds one
	// via newConductorEnrollmentHTTPClient. Stub that constructor.
	old := newConductorEnrollmentHTTPClient
	newConductorEnrollmentHTTPClient = func(config.Conductor) (enrollmentclient.HTTPDoer, error) {
		return client, nil
	}
	t.Cleanup(func() { newConductorEnrollmentHTTPClient = old })

	enrolled, err := runConductorAutoEnroll(t.Context(), cfg, priv, nil)
	if err != nil {
		t.Fatalf("runConductorAutoEnroll(nil client) error = %v", err)
	}
	if !enrolled {
		t.Fatal("runConductorAutoEnroll(nil client) enrolled=false, want true")
	}
	if client.count() != 1 {
		t.Fatalf("request count = %d, want 1", client.count())
	}
}

func TestReadConductorEnrollmentToken(t *testing.T) {
	t.Run("unreadable path", func(t *testing.T) {
		missing := filepath.Join(t.TempDir(), "no-such-token")
		if _, err := readConductorEnrollmentToken(missing); err == nil ||
			!strings.Contains(err.Error(), "read conductor enrollment token") {
			t.Fatalf("readConductorEnrollmentToken(missing) error = %v, want read error", err)
		}
	})

	t.Run("empty contents", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "blank-token")
		if err := os.WriteFile(path, []byte("  \n"), 0o600); err != nil {
			t.Fatalf("write blank token: %v", err)
		}
		if _, err := readConductorEnrollmentToken(path); err == nil ||
			!strings.Contains(err.Error(), "token file is empty") {
			t.Fatalf("readConductorEnrollmentToken(blank) error = %v, want empty", err)
		}
	})

	t.Run("trims and returns", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "token")
		token := "pl_" + "enroll_runtime"
		if err := os.WriteFile(path, []byte("  "+token+"\n"), 0o600); err != nil {
			t.Fatalf("write token: %v", err)
		}
		got, err := readConductorEnrollmentToken(path)
		if err != nil {
			t.Fatalf("readConductorEnrollmentToken() error = %v", err)
		}
		if got != token {
			t.Fatalf("readConductorEnrollmentToken() = %q, want %q", got, token)
		}
	})

	t.Run("group writable token rejected", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "token")
		token := "pl_" + "enroll_runtime"
		if err := os.WriteFile(path, []byte(token+"\n"), 0o600); err != nil {
			t.Fatalf("write token: %v", err)
		}
		if runtime.GOOS == "windows" {
			// The permission refusal asserted below is a deliberate no-op on
			// Windows, so there would be nothing to reject and this would fail
			// rather than prove anything.
			t.Skip("POSIX mode refusal is not meaningful on Windows")
		}
		groupWritableMode := os.FileMode(0o660)
		if err := os.Chmod(path, groupWritableMode); err != nil {
			t.Fatalf("Chmod() error = %v", err)
		}
		if _, err := readConductorEnrollmentToken(path); err == nil ||
			!strings.Contains(err.Error(), "permissions") {
			t.Fatalf("readConductorEnrollmentToken(group-writable) error = %v, want permission rejection", err)
		}
	})
}

func TestReadConductorEnrollmentMarkerAcceptsOwnedGroupWritableMarker(t *testing.T) {
	cfg := conductorEnrollmentTestConfig(t)
	markerPath := filepath.Join(cfg.Conductor.BundleCacheDir, conductorEnrolledStateFileName)
	if err := writeConductorEnrollmentMarker(markerPath, enrollmentclient.Response{
		OrgID:       cfg.Conductor.OrgID,
		FleetID:     cfg.Conductor.FleetID,
		InstanceID:  cfg.Conductor.InstanceID,
		Environment: "prod",
		AuditKeyID:  cfg.Conductor.AuditSigningKeyID,
		EnrolledAt:  time.Now().UTC(),
	}); err != nil {
		t.Fatalf("writeConductorEnrollmentMarker() error = %v", err)
	}
	groupWritableMode := os.FileMode(0o660)
	if err := os.Chmod(markerPath, groupWritableMode); err != nil {
		t.Fatalf("Chmod() error = %v", err)
	}

	_, marked, err := readConductorEnrollmentMarker(markerPath, cfg.Conductor)
	if err != nil {
		t.Fatalf("readConductorEnrollmentMarker(owned group-writable marker) error = %v", err)
	}
	if !marked {
		t.Fatal("readConductorEnrollmentMarker(owned group-writable marker) marked=false, want true")
	}
}

func TestReadConductorEnrollmentMarkerRejectsDuplicateKeys(t *testing.T) {
	path := filepath.Join(t.TempDir(), conductorEnrolledStateFileName)
	raw := `{"version":1,"version":1,"org_id":"org","fleet_id":"fleet","instance_id":"instance","audit_key_id":"key"}`
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatalf("write marker: %v", err)
	}
	_, _, err := readConductorEnrollmentMarker(path, config.Conductor{
		OrgID: "org", FleetID: "fleet", InstanceID: "instance", AuditSigningKeyID: "key",
	})
	if err == nil {
		t.Fatal("readConductorEnrollmentMarker accepted duplicate keys")
	}
}

func conductorEnrollmentTestConfig(t *testing.T) *config.Config {
	t.Helper()
	dir := t.TempDir()
	tokenPath := filepath.Join(dir, "enrollment-token")
	if err := os.WriteFile(tokenPath, []byte("pl_enroll_test\n"), 0o600); err != nil {
		t.Fatalf("write token: %v", err)
	}
	return &config.Config{Conductor: config.Conductor{
		Enabled:             true,
		ConductorURL:        "https://conductor.example",
		OrgID:               "org-main",
		FleetID:             "prod",
		InstanceID:          "pl-prod-1",
		BundleCacheDir:      dir,
		EnrollmentTokenPath: tokenPath,
		AuditSigningKeyID:   "audit-key-1",
		PollInterval:        time.Second.String(),
	}}
}

// TestRunConductorAutoEnrollWritesReplayBaseline proves the restart-wedge fix
// end to end at the runtime layer: a successful auto-enroll writes the initial
// remote-kill replay baseline next to the enrollment marker, so an enrolled
// follower that has never received a kill restores cleanly on restart instead
// of failing closed.
func TestRunConductorAutoEnrollWritesReplayBaseline(t *testing.T) {
	_, priv, err := signing.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	cfg := conductorEnrollmentTestConfig(t)
	client := &conductorEnrollmentStubClient{}
	enrolled, err := runConductorAutoEnroll(t.Context(), cfg, priv, client)
	if err != nil {
		t.Fatalf("runConductorAutoEnroll error = %v", err)
	}
	if !enrolled {
		t.Fatal("runConductorAutoEnroll enrolled=false, want true")
	}

	baselinePath := filepath.Join(cfg.Conductor.BundleCacheDir, emergency.RemoteKillStateFileName)
	info, err := os.Stat(baselinePath)
	if err != nil {
		t.Fatalf("stat replay baseline: %v", err)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Fatalf("replay baseline mode = %v, want 0600", got)
	}

	// Simulate the next pod start: an enrolled follower with the baseline must
	// restore cleanly (no wedge) and must NOT spuriously activate the kill
	// switch (the baseline is a no-decision counter-0 state).
	ks := &stubKillSwitch{}
	applier := &emergency.RemoteKillApplier{KillSwitch: ks, StatePath: baselinePath}
	if err := applier.RestorePersistedState(); err != nil {
		t.Fatalf("RestorePersistedState() after enroll baseline error = %v, want nil", err)
	}
	if ks.active {
		t.Fatal("kill switch active after baseline restore, want inactive")
	}
}
