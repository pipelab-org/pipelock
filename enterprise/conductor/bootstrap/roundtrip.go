//go:build enterprise

// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Elastic-2.0
// Licensed under the Elastic License 2.0. See enterprise/LICENSE.

package bootstrap

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	conductorcore "github.com/luckyPipewrench/pipelock/enterprise/conductor"
	"github.com/luckyPipewrench/pipelock/enterprise/conductor/auditbatcher"
	"github.com/luckyPipewrench/pipelock/enterprise/conductor/controlplane"
	"github.com/luckyPipewrench/pipelock/enterprise/conductor/enrollmentclient"
	"github.com/luckyPipewrench/pipelock/internal/contract"
	"github.com/luckyPipewrench/pipelock/internal/metrics"
	"github.com/luckyPipewrench/pipelock/internal/pqsig"
	"github.com/luckyPipewrench/pipelock/internal/recorder"
	"github.com/luckyPipewrench/pipelock/internal/signing"
	"github.com/luckyPipewrench/pipelock/internal/tlsfile"
)

const (
	proofSessionID    = "bootstrap-proof"
	proofEntryType    = "bootstrap_demo"
	proofTransport    = "bootstrap"
	enrollTokenID     = "bootstrap-enroll-1"
	enrollTokenTTL    = 5 * time.Minute
	proofHTTPTimeout  = 20 * time.Second
	proofReadyTries   = 50
	proofReadyDelay   = 20 * time.Millisecond
	proofJSONMaxBytes = 1 << 20
)

// ProofResult records what the live round-trip proved. Every field is evidence
// the operator (or a test) can assert against: a real Conductor accepted a
// real follower's signed audit batch over mTLS, and that batch verified offline
// with the existing verifier.
type ProofResult struct {
	ConductorAddr      string
	EnrolledAuditKeyID string
	BatchID            string
	EnvelopeHash       string
	SeqStart           uint64
	SeqEnd             uint64
	EventCount         uint64
	IngestStatus       int
	QueriedBack        bool
	OfflineVerified    bool
	BatchPath          string
}

// runProof stands up one Conductor and one follower in-process and proves a
// signed audit-batch round-trip end to end over mTLS, then verifies the batch
// offline with the existing verifier. It tears everything down before
// returning; the persisted material is what the operator runs for real.
func runProof(ctx context.Context, layout Layout, opts Options, identity controlplane.FollowerIdentity, material *materialSet) (*ProofResult, error) {
	// The proof runs against an ephemeral scratch root, never the persisted
	// operator dirs. This keeps Run idempotent and — critically — keeps the
	// proof's one-shot enrollment and audit state out of the Conductor storage
	// and follower queue the operator will run for real (a persisted proof
	// enrollment would mark the instance active and block the operator's own
	// follower from enrolling).
	scratch, err := os.MkdirTemp(layout.Dir, ".proof-")
	if err != nil {
		return nil, fmt.Errorf("create proof scratch dir: %w", err)
	}
	defer func() { _ = os.RemoveAll(scratch) }()

	srv, err := startConductor(ctx, layout, filepath.Join(scratch, "conductor"), opts, material)
	if err != nil {
		return nil, err
	}
	defer srv.shutdown()

	client := newFollowerHTTPClient(material, opts.ListenHost)
	caller := &proofCaller{client: client, baseURL: "https://" + srv.addr}

	if err := caller.awaitCapabilities(ctx); err != nil {
		return nil, fmt.Errorf("capability handshake: %w", err)
	}

	auditPub, ok := material.auditKey.Public().(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("follower audit key has no ed25519 public key")
	}
	if err := caller.enroll(ctx, opts, identity, material.adminToken, auditPub, material.auditPartner); err != nil {
		return nil, fmt.Errorf("follower enrollment: %w", err)
	}
	if err := proveRemoteKillLifecycle(ctx, layout, opts, identity, material, caller); err != nil {
		return nil, fmt.Errorf("remote-kill lifecycle: %w", err)
	}

	batch, err := produceSignedBatch(ctx, filepath.Join(scratch, "queue"), filepath.Join(scratch, "recorder"), opts, identity, material.auditKey, auditPub, material.auditPartner)
	if err != nil {
		return nil, fmt.Errorf("produce signed audit batch: %w", err)
	}

	status, envelopeHash, err := caller.ingestBatch(ctx, batch)
	if err != nil {
		return nil, fmt.Errorf("audit batch ingest: %w", err)
	}
	if status != http.StatusAccepted {
		return nil, fmt.Errorf("audit batch ingest returned status %d, want 202", status)
	}

	queried, err := caller.queryBatch(ctx, identity, material.auditorToken, batch.Envelope.BatchID, envelopeHash)
	if err != nil {
		return nil, fmt.Errorf("audit batch query-back: %w", err)
	}

	if err := verifyBatchOffline(batch.Envelope, auditPub, material.auditPartner); err != nil {
		return nil, fmt.Errorf("offline audit-batch verification: %w", err)
	}

	if err := persistBatch(layout.AuditBatchPath, batch); err != nil {
		return nil, err
	}

	return &ProofResult{
		ConductorAddr:      srv.addr,
		EnrolledAuditKeyID: auditKeyID,
		BatchID:            batch.Envelope.BatchID,
		EnvelopeHash:       envelopeHash,
		SeqStart:           batch.Envelope.SeqStart,
		SeqEnd:             batch.Envelope.SeqEnd,
		EventCount:         batch.Envelope.EventCount,
		IngestStatus:       status,
		QueriedBack:        queried,
		OfflineVerified:    true,
		BatchPath:          layout.AuditBatchPath,
	}, nil
}

// verifyBatchOffline is done-state #2: the signed batch verifies with the
// existing verifier (AuditBatchEnvelope.VerifySignaturesAt) against the
// follower audit public key, with no running Conductor in the loop.
func verifyBatchOffline(envelope conductorcore.AuditBatchEnvelope, auditPub ed25519.PublicKey, partner *pqsig.PrivateKey) error {
	resolve := func(signerKeyID string) (conductorcore.SignatureKey, error) {
		if signerKeyID != auditKeyID {
			return conductorcore.SignatureKey{}, conductorcore.ErrSignatureVerification
		}
		key := conductorcore.SignatureKey{PublicKey: auditPub, KeyPurpose: signing.PurposeAuditBatchSigning}
		if partner != nil {
			key.MLDSAPublicKey = partner.PublicKey()
		}
		return key, nil
	}
	return envelope.VerifySignaturesAt(time.Now().UTC(), resolve)
}

// --- in-process Conductor -----------------------------------------------

type conductorServer struct {
	httpServer *http.Server
	listener   net.Listener
	addr       string
	auditStore *controlplane.SQLiteAuditStore
	closers    []func() error
}

func (s *conductorServer) shutdown() {
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = s.httpServer.Shutdown(shutdownCtx)
	for _, c := range s.closers {
		_ = c()
	}
}

func startConductor(ctx context.Context, layout Layout, storageDir string, opts Options, material *materialSet) (*conductorServer, error) {
	if err := os.MkdirAll(storageDir, dirPerm); err != nil {
		return nil, fmt.Errorf("create proof storage dir: %w", err)
	}
	store, err := controlplane.OpenFileBundleStore(filepath.Join(storageDir, "policy-bundles"))
	if err != nil {
		return nil, fmt.Errorf("open bundle store: %w", err)
	}
	auditStore, err := controlplane.OpenSQLiteAuditStore(ctx, filepath.Join(storageDir, "audit.db"))
	if err != nil {
		return nil, fmt.Errorf("open audit store: %w", err)
	}
	enrollments, err := controlplane.OpenFileEnrollmentStore(filepath.Join(storageDir, "enrollments.json"))
	if err != nil {
		_ = auditStore.Close()
		return nil, fmt.Errorf("open enrollment store: %w", err)
	}
	identityResolver, err := controlplane.MTLSFollowerIdentityResolver(opts.TrustDomain)
	if err != nil {
		_ = auditStore.Close()
		return nil, err
	}
	emergencyControls, err := controlplane.OpenFileEmergencyStore(filepath.Join(storageDir, "emergency-controls"))
	if err != nil {
		_ = auditStore.Close()
		return nil, err
	}
	keepEmergencyStore := false
	defer func() {
		if !keepEmergencyStore {
			_ = emergencyControls.Close()
		}
	}()
	emergencyKeys, err := bootstrapRemoteKillKeyResolver(layout, material.controlMLDSAPins)
	if err != nil {
		_ = auditStore.Close()
		return nil, err
	}
	publisherAuth, err := controlplane.BearerPublisherAuthorizer(material.publisherToken)
	if err != nil {
		_ = auditStore.Close()
		return nil, err
	}
	bundleAuth, err := controlplane.ScopedBearerBundleAuthorizer([]controlplane.ScopedBearerCredential{
		{Token: material.publisherToken, Role: controlplane.RolePublisher, OrgID: opts.OrgID},
	})
	if err != nil {
		_ = auditStore.Close()
		return nil, err
	}
	auditQueryAuth, err := controlplane.ScopedBearerAuditQueryAuthorizer([]controlplane.ScopedBearerCredential{
		{Token: material.auditorToken, Role: controlplane.RoleAuditor, OrgID: opts.OrgID},
		{Token: material.adminToken, Role: controlplane.RoleAdmin, OrgID: opts.OrgID},
	})
	if err != nil {
		_ = auditStore.Close()
		return nil, err
	}
	adminAuth, err := controlplane.ScopedBearerAdminAuthenticator([]controlplane.ScopedBearerCredential{
		{Token: material.adminToken, Role: controlplane.RoleAdmin, OrgID: opts.OrgID},
	})
	if err != nil {
		_ = auditStore.Close()
		return nil, err
	}

	handler, err := controlplane.NewHandler(controlplane.HandlerOptions{
		Store:               store,
		Capabilities:        controlplane.DefaultCapabilities(opts.ConductorID),
		Now:                 opts.Now,
		FollowerIdentity:    identityResolver,
		AuthorizePublisher:  publisherAuth,
		AuthorizeBundle:     bundleAuth,
		AuthorizeAuditQuery: auditQueryAuth,
		AuthenticateAdmin:   adminAuth,
		AuditSink:           auditStore,
		AuditKeys:           controlplane.CompositeAuditKeyResolver(enrollments, nil),
		Enrollments:         enrollments,
		EmergencyControls:   emergencyControls,
		EmergencyKeys:       emergencyKeys,
		Metrics:             metrics.New(),
	})
	if err != nil {
		_ = auditStore.Close()
		return nil, fmt.Errorf("build conductor handler: %w", err)
	}

	pool := x509.NewCertPool()
	tlsfile.AddPeerCA(pool, material.caCert)
	tlsConfig := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{material.serverCert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    pool,
	}
	listener, err := (&net.ListenConfig{}).Listen(ctx, "tcp", net.JoinHostPort(opts.ListenHost, "0"))
	if err != nil {
		_ = auditStore.Close()
		return nil, fmt.Errorf("bind conductor listener: %w", err)
	}
	httpServer := &http.Server{
		Handler:           handler,
		TLSConfig:         tlsConfig,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    64 * 1024,
	}
	go func() { _ = httpServer.ServeTLS(listener, "", "") }()

	keepEmergencyStore = true
	return &conductorServer{
		httpServer: httpServer,
		listener:   listener,
		addr:       listener.Addr().String(),
		auditStore: auditStore,
		closers:    []func() error{auditStore.Close, emergencyControls.Close},
	}, nil
}

func newFollowerHTTPClient(material *materialSet, serverName string) *http.Client {
	pool := x509.NewCertPool()
	tlsfile.AddPeerCA(pool, material.caCert)
	return &http.Client{
		Timeout: proofHTTPTimeout,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion:   tls.VersionTLS13,
				Certificates: []tls.Certificate{material.clientCert},
				RootCAs:      pool,
				ServerName:   serverName,
			},
		},
	}
}

func bootstrapRemoteKillKeyResolver(layout Layout, pins map[string]string) (conductorcore.SignatureKeyResolver, error) {
	keys := make(map[string]conductorcore.SignatureKey, conductorcore.RequiredCatastrophicSigners)
	for _, key := range []struct {
		id   string
		path string
	}{
		{id: remoteKillKeyID, path: layout.RemoteKillPubPath},
		{id: remoteKillSecondKeyID, path: layout.RemoteKillSecondPubPath},
	} {
		pub, err := signing.LoadPublicKeyFile(key.path)
		if err != nil {
			return nil, fmt.Errorf("load remote-kill public key %q: %w", key.id, err)
		}
		partner, err := pqsig.ParseOptionalPublicKey(pins[key.id])
		if err != nil {
			return nil, err
		}
		keys[key.id] = conductorcore.SignatureKey{
			PublicKey:      pub,
			MLDSAPublicKey: partner,
			KeyPurpose:     signing.PurposeRemoteKillSigning,
		}
	}
	return func(keyID string) (conductorcore.SignatureKey, error) {
		key, ok := keys[keyID]
		if !ok {
			return conductorcore.SignatureKey{}, conductorcore.ErrSignatureVerification
		}
		return key, nil
	}, nil
}

func proveRemoteKillLifecycle(ctx context.Context, layout Layout, opts Options, identity controlplane.FollowerIdentity, material *materialSet, caller *proofCaller) error {
	keys, err := loadBootstrapRemoteKillKeys(layout, material.controlMLDSAPins)
	if err != nil {
		return err
	}
	defer func() {
		for _, key := range keys {
			zeroPrivateKey(key.private)
		}
	}()

	now := opts.Now().UTC()
	rosterResolver, err := bootstrapRosterKeyResolver(layout, material.rootFingerprint, material.rootMLDSAPin, now)
	if err != nil {
		return err
	}
	oneSigner, err := bootstrapRemoteKillMessage(identity, conductorcore.KillSwitchActive, 1, "bootstrap-remote-kill-one-signer", "bootstrap threshold rejection", now, keys[:1])
	if err != nil {
		return fmt.Errorf("build one-signer remote kill: %w", err)
	}
	if err := oneSigner.Validate(); !errors.Is(err, conductorcore.ErrThresholdRequired) {
		return fmt.Errorf("one-signer remote kill error = %w, want threshold rejection", err)
	}
	if err := caller.publishRemoteKill(ctx, material.adminToken, oneSigner); err == nil {
		return errors.New("one-signer remote kill was accepted by Conductor")
	}

	kill, err := bootstrapRemoteKillMessage(identity, conductorcore.KillSwitchActive, 1, "bootstrap-remote-kill-active", "bootstrap emergency exercise", now, keys)
	if err != nil {
		return fmt.Errorf("build remote kill: %w", err)
	}
	if err := caller.publishRemoteKill(ctx, material.adminToken, kill); err != nil {
		return fmt.Errorf("publish remote kill: %w", err)
	}
	if err := verifyBootstrapRemoteKillForFollower(kill, identity, now, rosterResolver); err != nil {
		return fmt.Errorf("verify remote kill for follower: %w", err)
	}
	resume, err := bootstrapRemoteKillMessage(identity, conductorcore.KillSwitchInactive, 2, "bootstrap-remote-kill-resume", "bootstrap emergency exercise complete", now, keys)
	if err != nil {
		return fmt.Errorf("build remote-kill resume: %w", err)
	}
	if err := caller.publishRemoteKill(ctx, material.adminToken, resume); err != nil {
		return fmt.Errorf("publish remote-kill resume: %w", err)
	}
	if err := verifyBootstrapRemoteKillForFollower(resume, identity, now, rosterResolver); err != nil {
		return fmt.Errorf("verify remote-kill resume for follower: %w", err)
	}
	return nil
}

func bootstrapRosterKeyResolver(layout Layout, rootFingerprint, mldsaRootPin string, now time.Time) (conductorcore.SignatureKeyResolver, error) {
	roster, err := signing.LoadRosterWithMLDSA(layout.TrustRosterPath, rootFingerprint, mldsaRootPin)
	if err != nil {
		return nil, fmt.Errorf("load bootstrap trust roster: %w", err)
	}
	return func(keyID string) (conductorcore.SignatureKey, error) {
		key, err := roster.ResolveKey(keyID, now)
		if err != nil {
			return conductorcore.SignatureKey{}, err
		}
		pub, err := signing.ParsePublicKey(key.PublicKeyHex)
		if err != nil {
			return conductorcore.SignatureKey{}, err
		}
		partner, err := pqsig.ParseOptionalPublicKey(key.MLDSAPublicKeyHex)
		if err != nil {
			return conductorcore.SignatureKey{}, err
		}
		return conductorcore.SignatureKey{PublicKey: pub, MLDSAPublicKey: partner, KeyPurpose: signing.KeyPurpose(key.KeyPurpose)}, nil
	}, nil
}

func verifyBootstrapRemoteKillForFollower(message conductorcore.RemoteKillMessage, identity controlplane.FollowerIdentity, now time.Time, resolver conductorcore.SignatureKeyResolver) error {
	if err := message.ValidateForFollower(identity.OrgID, identity.FleetID, identity.InstanceID, nil); err != nil {
		return err
	}
	return message.VerifySignaturesAt(now, resolver)
}

type bootstrapRemoteKillKey struct {
	id      string
	private ed25519.PrivateKey
	partner *pqsig.PrivateKey
}

func loadBootstrapRemoteKillKeys(layout Layout, pins map[string]string) ([]bootstrapRemoteKillKey, error) {
	keys := make([]bootstrapRemoteKillKey, 0, conductorcore.RequiredCatastrophicSigners)
	for _, key := range []struct {
		id   string
		path string
	}{
		{id: remoteKillKeyID, path: layout.RemoteKillKeyPath},
		{id: remoteKillSecondKeyID, path: layout.RemoteKillSecondKeyPath},
	} {
		private, err := loadDeploymentSigningKey(key.path, key.id)
		if err != nil {
			for _, loaded := range keys {
				zeroPrivateKey(loaded.private)
			}
			return nil, err
		}
		var partner *pqsig.PrivateKey
		if pin := pins[key.id]; pin != "" {
			var expectedPartner *pqsig.PublicKey
			expectedPartner, err = pqsig.ParsePublicKey(pin)
			if err == nil {
				partner, err = pqsig.LoadKeyFile(partnerPath(key.path), string(signing.PurposeRemoteKillSigning))
			}
			if err == nil && !partner.PublicKey().Equal(expectedPartner) {
				err = fmt.Errorf("bootstrap ML-DSA signing key %q does not match its roster pin", key.id)
			}
			if err != nil {
				zeroPrivateKey(private)
				for _, loaded := range keys {
					zeroPrivateKey(loaded.private)
				}
				return nil, err
			}
		}
		keys = append(keys, bootstrapRemoteKillKey{id: key.id, private: private, partner: partner})
	}
	return keys, nil
}

func bootstrapRemoteKillMessage(identity controlplane.FollowerIdentity, state conductorcore.KillSwitchState, counter uint64, messageID, reason string, now time.Time, keys []bootstrapRemoteKillKey) (conductorcore.RemoteKillMessage, error) {
	message := conductorcore.RemoteKillMessage{
		SchemaVersion: conductorcore.SchemaVersion,
		MessageID:     messageID,
		OrgID:         identity.OrgID,
		FleetID:       identity.FleetID,
		Audience:      conductorcore.Audience{InstanceIDs: []string{identity.InstanceID}},
		State:         state,
		Counter:       counter,
		Reason:        reason,
		CreatedAt:     now,
		NotBefore:     now.Add(-time.Minute),
		ExpiresAt:     now.Add(time.Hour),
	}
	preimage, err := message.SignablePreimage()
	if err != nil {
		return conductorcore.RemoteKillMessage{}, err
	}
	message.Signatures = make([]conductorcore.SignatureProof, 0, len(keys))
	for _, key := range keys {
		proofs, err := conductorcore.SignProofs(conductorcore.DomainRemoteKill, signing.PurposeRemoteKillSigning, key.id, preimage, key.private, key.partner)
		if err != nil {
			return conductorcore.RemoteKillMessage{}, err
		}
		message.Signatures = append(message.Signatures, proofs...)
	}
	return message, nil
}

// --- producing a real signed audit batch --------------------------------

func produceSignedBatch(ctx context.Context, queueDir, recorderDir string, opts Options, identity controlplane.FollowerIdentity, auditKey ed25519.PrivateKey, auditPub ed25519.PublicKey, partner *pqsig.PrivateKey) (auditbatcher.Batch, error) {
	// Fail closed on a cancelled bootstrap: do not produce or persist audit
	// material once the operator has aborted. The recorder/producer are not
	// context-aware, so this entry check is the cancellation gate.
	if err := ctx.Err(); err != nil {
		return auditbatcher.Batch{}, err
	}
	queueKeyringPath := filepath.Join(filepath.Dir(queueDir), "queue-secrets", "keyring.json")
	keyring, err := auditbatcher.LoadOrCreateKeyring(queueKeyringPath)
	if err != nil {
		return auditbatcher.Batch{}, fmt.Errorf("load or initialize proof audit queue keyring: %w", err)
	}
	queue, err := auditbatcher.Open(auditbatcher.Config{
		Dir:             queueDir,
		MaxPayloadBytes: conductorcore.MaxAuditPayloadBytes,
		Keyring:         keyring,
	})
	if err != nil {
		return auditbatcher.Batch{}, fmt.Errorf("open audit queue: %w", err)
	}
	// Release the queue's single-writer lock when the bootstrap proof completes,
	// so a repeated bootstrap (same process, same queue dir) does not fail with
	// ErrQueueLocked.
	defer func() { _ = queue.Close() }()
	producer, err := auditbatcher.NewProducer(auditbatcher.ProducerConfig{
		Queue:             queue,
		OrgID:             identity.OrgID,
		FleetID:           identity.FleetID,
		InstanceID:        identity.InstanceID,
		AuditSignerKeyID:  auditKeyID,
		RecorderKeyID:     recorderKeyID,
		AuditSigner:       auditKey,
		AuditPartner:      partner,
		RecorderPublicKey: auditPub,
		Now:               opts.Now,
	})
	if err != nil {
		return auditbatcher.Batch{}, fmt.Errorf("create audit producer: %w", err)
	}

	rec, err := recorder.New(recorder.Config{
		Enabled:         true,
		Dir:             recorderDir,
		SignCheckpoints: true,
		Redact:          false,
		FileMode:        filePerm,
	}, nil, auditKey)
	if err != nil {
		_ = producer.Close()
		return auditbatcher.Batch{}, fmt.Errorf("create flight recorder: %w", err)
	}
	rec.SetObserver(producer)

	// Two real, hash-chained evidence entries; Close() emits the signed
	// checkpoint that the producer turns into a signed audit batch.
	for i := range 2 {
		if err := rec.Record(recorder.Entry{
			SessionID: proofSessionID,
			Type:      proofEntryType,
			Transport: proofTransport,
			Summary:   fmt.Sprintf("dev fleet bootstrap proof entry %d", i+1),
			Detail:    map[string]string{"note": "bootstrap round-trip proof", "fleet": identity.FleetID},
		}); err != nil {
			_ = rec.Close()
			_ = producer.Close()
			return auditbatcher.Batch{}, fmt.Errorf("record proof entry: %w", err)
		}
	}
	if err := rec.Close(); err != nil {
		_ = producer.Close()
		return auditbatcher.Batch{}, fmt.Errorf("close flight recorder: %w", err)
	}
	// Close drains the observer channel and processes the checkpoint segment.
	if err := producer.Close(); err != nil {
		return auditbatcher.Batch{}, fmt.Errorf("close audit producer: %w", err)
	}

	lease, err := queue.Claim()
	if err != nil {
		return auditbatcher.Batch{}, fmt.Errorf("claim signed batch from queue (%w): the recorder checkpoint did not produce a batch", err)
	}
	batch := lease.Batch
	// Ack so the durable queue does not retain the proof batch as pending; the
	// canonical copy is persisted to AuditBatchPath for the operator.
	if err := queue.Ack(lease.ID); err != nil {
		return auditbatcher.Batch{}, fmt.Errorf("ack proof batch: %w", err)
	}
	return batch, nil
}

func persistBatch(path string, batch auditbatcher.Batch) error {
	data, err := json.MarshalIndent(batch, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal proof batch: %w", err)
	}
	data = append(data, '\n')
	return writeFile(path, data)
}

// --- follower HTTP caller ------------------------------------------------

type proofCaller struct {
	client  *http.Client
	baseURL string
}

func (c *proofCaller) awaitCapabilities(ctx context.Context) error {
	var lastErr error
	for range proofReadyTries {
		resp, err := c.do(ctx, http.MethodGet, conductorcore.CapabilitiesPath, "", nil)
		if err != nil {
			lastErr = err
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(proofReadyDelay):
			}
			continue
		}
		body, readErr := readProofResponse(resp.Body, 1<<16)
		_ = resp.Body.Close()
		if readErr != nil {
			return fmt.Errorf("read capabilities: %w", readErr)
		}
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("capabilities status %d: %s", resp.StatusCode, snippet(body))
		}
		var caps conductorcore.CapabilitiesResponse
		if err := contract.DecodeStrictJSON(body, &caps); err != nil {
			return fmt.Errorf("decode capabilities: %w", err)
		}
		if err := caps.Validate(); err != nil {
			return fmt.Errorf("conductor advertised invalid capabilities: %w", err)
		}
		return nil
	}
	return fmt.Errorf("conductor never became ready: %w", lastErr)
}

func (c *proofCaller) enroll(ctx context.Context, opts Options, identity controlplane.FollowerIdentity, adminToken string, auditPub ed25519.PublicKey, partner *pqsig.PrivateKey) error {
	tokenReq := map[string]any{
		"token_id":    enrollTokenID,
		"org_id":      identity.OrgID,
		"fleet_id":    identity.FleetID,
		"instance_id": identity.InstanceID,
		"environment": identity.Environment,
		"expires_at":  opts.Now().UTC().Add(enrollTokenTTL),
	}
	resp, err := c.do(ctx, http.MethodPost, controlplane.EnrollmentTokensPath, adminToken, tokenReq)
	if err != nil {
		return err
	}
	tokenBody, readErr := readProofResponse(resp.Body, 1<<16)
	_ = resp.Body.Close()
	if readErr != nil {
		return fmt.Errorf("read enrollment token: %w", readErr)
	}
	if resp.StatusCode != http.StatusCreated {
		return fmt.Errorf("create enrollment token status %d: %s", resp.StatusCode, snippet(tokenBody))
	}
	var issued issuedEnrollmentTokenResponse
	if err := contract.DecodeStrictJSON(tokenBody, &issued); err != nil {
		return fmt.Errorf("decode enrollment token: %w", err)
	}
	if issued.Token == "" {
		return errors.New("conductor returned an empty enrollment token")
	}
	if issued.TokenID != enrollTokenID || issued.ExpiresAt.IsZero() {
		return errors.New("conductor enrollment token response does not match the requested token")
	}

	enrollReq := map[string]any{
		"token":            issued.Token,
		"audit_key_id":     auditKeyID,
		"audit_public_key": signing.EncodePublicKey(auditPub),
	}
	if partner != nil {
		enrollReq["audit_mldsa_public_key"] = pqsig.EncodePublicKey(partner.PublicKey())
	}
	enrollResp, err := c.do(ctx, http.MethodPost, controlplane.EnrollPath, "", enrollReq)
	if err != nil {
		return err
	}
	enrollBody, readErr := readProofResponse(enrollResp.Body, 1<<16)
	_ = enrollResp.Body.Close()
	if readErr != nil {
		return fmt.Errorf("read enrollment response: %w", readErr)
	}
	if enrollResp.StatusCode != http.StatusCreated {
		return fmt.Errorf("enroll status %d: %s", enrollResp.StatusCode, snippet(enrollBody))
	}
	var enrolled enrollmentclient.Response
	if err := contract.DecodeStrictJSON(enrollBody, &enrolled); err != nil {
		return fmt.Errorf("decode enrollment response: %w", err)
	}
	if enrolled.OrgID != identity.OrgID || enrolled.FleetID != identity.FleetID ||
		enrolled.InstanceID != identity.InstanceID || enrolled.Environment != identity.Environment ||
		enrolled.AuditKeyID != auditKeyID || enrolled.EnrolledAt.IsZero() {
		return errors.New("conductor enrollment response does not match requested follower identity")
	}
	return nil
}

func (c *proofCaller) ingestBatch(ctx context.Context, batch auditbatcher.Batch) (int, string, error) {
	body := map[string]any{
		"envelope": batch.Envelope,
		"payload":  batch.Payload,
	}
	resp, err := c.do(ctx, http.MethodPost, conductorcore.AuditBatchesPath, "", body)
	if err != nil {
		return 0, "", err
	}
	raw, readErr := readProofResponse(resp.Body, 1<<16)
	_ = resp.Body.Close()
	if readErr != nil {
		return 0, "", fmt.Errorf("read ingest response: %w", readErr)
	}
	if resp.StatusCode != http.StatusAccepted {
		return resp.StatusCode, "", fmt.Errorf("ingest rejected with HTTP %d %s", resp.StatusCode, http.StatusText(resp.StatusCode))
	}
	hash, err := batch.ConfirmConductorIngest(raw)
	if err != nil {
		return resp.StatusCode, "", fmt.Errorf("confirm audit ingest: %w", err)
	}
	return resp.StatusCode, hash, nil
}

func (c *proofCaller) queryBatch(ctx context.Context, identity controlplane.FollowerIdentity, auditorToken, batchID, hash string) (bool, error) {
	if batchID == "" || hash == "" {
		return false, errors.New("proof batch identity is incomplete")
	}
	query := url.Values{
		"org_id": {identity.OrgID}, "fleet_id": {identity.FleetID},
		"instance_id": {identity.InstanceID}, "batch_id": {batchID},
	}
	path := conductorcore.AuditBatchesPath + "?" + query.Encode()
	resp, err := c.do(ctx, http.MethodGet, path, auditorToken, nil)
	if err != nil {
		return false, err
	}
	raw, readErr := readProofResponse(resp.Body, proofJSONMaxBytes)
	_ = resp.Body.Close()
	if readErr != nil {
		return false, fmt.Errorf("read audit query: %w", readErr)
	}
	if resp.StatusCode != http.StatusOK {
		return false, fmt.Errorf("audit query returned HTTP %d %s", resp.StatusCode, http.StatusText(resp.StatusCode))
	}
	var listed struct {
		Batches []controlplane.AuditBatchSummary `json:"batches"`
		Count   int                              `json:"count"`
	}
	if err := contract.DecodeStrictJSON(raw, &listed); err != nil {
		return false, fmt.Errorf("decode audit query: %w", err)
	}
	if listed.Count != len(listed.Batches) {
		return false, fmt.Errorf("audit query count %d does not match %d batches", listed.Count, len(listed.Batches))
	}
	if listed.Count != 1 {
		return false, errors.New("expected one retained proof batch")
	}
	batch := listed.Batches[0]
	if batch.OrgID != identity.OrgID || batch.FleetID != identity.FleetID || batch.InstanceID != identity.InstanceID ||
		batch.BatchID != batchID || batch.EnvelopeHash != hash {
		return false, errors.New("retained audit batch does not match the proof upload")
	}
	return true, nil
}

func (c *proofCaller) publishRemoteKill(ctx context.Context, adminToken string, message conductorcore.RemoteKillMessage) error {
	resp, err := c.do(ctx, http.MethodPost, controlplane.RemoteKillPath, adminToken, map[string]any{"message": message})
	if err != nil {
		return err
	}
	body, readErr := readProofResponse(resp.Body, 1<<16)
	_ = resp.Body.Close()
	if readErr != nil {
		return fmt.Errorf("read remote-kill response: %w", readErr)
	}
	if resp.StatusCode != http.StatusCreated {
		return fmt.Errorf("remote-kill status %d: %s", resp.StatusCode, snippet(body))
	}
	return nil
}

func readProofResponse(body io.Reader, maxBytes int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(body, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("response exceeds %d bytes", maxBytes)
	}
	return data, nil
}

func (c *proofCaller) do(ctx context.Context, method, path, bearer string, body any) (*http.Response, error) {
	var reader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return nil, fmt.Errorf("marshal request body: %w", err)
		}
		reader = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, reader)
	if err != nil {
		return nil, fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	return c.client.Do(req)
}

type issuedEnrollmentTokenResponse struct {
	TokenID   string    `json:"token_id"`
	Token     string    `json:"token"`
	ExpiresAt time.Time `json:"expires_at"`
}

func snippet(b []byte) string {
	s := strings.TrimSpace(string(b))
	const maxLen = 256
	if len(s) > maxLen {
		return s[:maxLen] + "…"
	}
	return s
}
