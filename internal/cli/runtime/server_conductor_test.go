//go:build enterprise

// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Elastic-2.0
// Licensed under the Elastic License 2.0. See enterprise/LICENSE.

package runtime

import (
	"context"
	"crypto/ed25519"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/enterprise/conductor"
	"github.com/luckyPipewrench/pipelock/enterprise/conductor/auditbatcher"
	"github.com/luckyPipewrench/pipelock/enterprise/conductor/emergency"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/receipt"
	"github.com/luckyPipewrench/pipelock/internal/recorder"
	"github.com/luckyPipewrench/pipelock/internal/signing"
	"github.com/luckyPipewrench/pipelock/internal/testwait"
)

func newServerWithAuditProducer(t *testing.T, interval int) (*Server, *syncBuffer, ed25519.PublicKey) {
	t.Helper()
	return newServerWithAuditChains(t, interval, 1)
}

func newServerWithAuditChains(t *testing.T, interval, chains int) (*Server, *syncBuffer, ed25519.PublicKey) {
	t.Helper()
	setTestFleetLicense(t)
	tmp, err := os.MkdirTemp(".", ".runtime-conductor-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(tmp) })
	tmp, err = filepath.Abs(tmp)
	if err != nil {
		t.Fatalf("Abs: %v", err)
	}
	pub, priv, err := signing.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	keyPath := filepath.Join(tmp, "recorder.key")
	if err := signing.SavePrivateKey(priv, keyPath); err != nil {
		t.Fatalf("SavePrivateKey: %v", err)
	}
	clientPEM, clientKeyPEM := testTLSClientCert(t)
	trustPath := filepath.Join(tmp, "trust-roster.json")
	caPath := filepath.Join(tmp, "boss-ca.pem")
	clientCertPath := filepath.Join(tmp, "client.crt")
	clientKeyPath := filepath.Join(tmp, "client.key")
	queueKeyringPath := filepath.Join(tmp, "secrets", "audit-queue-keyring.json")
	// conductor.enabled requires a real signed roster + pinned fingerprint even
	// with honor_remote_kill_switch:false - the policy-bundle poller verifies
	// signed bundles against the pinned trust root.
	bundleSigner := newRuntimePolicySigner(t)
	rootFingerprint := writeRuntimeTrustRoster(t, trustPath, bundleSigner.pub, bundleSigner.id, signing.PurposePolicyBundleSigning)
	writePrivateTestFile(t, caPath, clientPEM)
	writePrivateTestFile(t, clientCertPath, clientPEM)
	writePrivateTestFile(t, clientKeyPath, clientKeyPEM)
	writeTestQueueKeyring(t, queueKeyringPath)

	cfgPath := writeServerTestConfig(t, strings.Join([]string{
		"mode: balanced",
		"flight_recorder:",
		"  enabled: true",
		"  dir: " + strconv.Quote(filepath.Join(tmp, "recorder")),
		"  checkpoint_interval: " + strconv.Itoa(interval),
		"  receipt_chains: " + strconv.Itoa(chains),
		"  sign_checkpoints: true",
		"  signing_key_path: " + strconv.Quote(keyPath),
		"conductor:",
		"  enabled: true",
		"  conductor_url: https://conductor.example",
		"  org_id: org-main",
		"  fleet_id: prod",
		"  instance_id: pl-prod-1",
		"  trust_roster_path: " + strconv.Quote(trustPath),
		"  trust_roster_root_fingerprint: " + strconv.Quote(rootFingerprint),
		"  server_ca_file: " + strconv.Quote(caPath),
		"  client_cert_path: " + strconv.Quote(clientCertPath),
		"  client_key_path: " + strconv.Quote(clientKeyPath),
		"  bundle_cache_dir: " + strconv.Quote(filepath.Join(tmp, "bundles")),
		"  durable_audit_queue_dir: " + strconv.Quote(filepath.Join(tmp, "audit-queue")),
		"  durable_audit_queue_keyring: " + strconv.Quote(queueKeyringPath),
		"  audit_signing_key_id: audit-key-1",
		"  recorder_key_id: recorder-key-1",
		"  honor_remote_kill_switch: false",
		"",
	}, "\n"))

	buf := &syncBuffer{}
	s, err := NewServer(ServerOpts{ConfigFile: cfgPath, Stdout: buf, Stderr: buf})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	t.Cleanup(func() { s.cleanup() })
	return s, buf, pub
}

func TestNewServer_ConductorAuditProducerFromConfig(t *testing.T) {
	s, buf, _ := newServerWithAuditProducer(t, 1)

	if s.conductorAudit == nil {
		t.Fatal("conductor audit transport should be initialized")
	}
	if s.conductorProducer == nil {
		t.Fatal("conductor audit producer should be initialized")
	}
	for _, want := range []string{"Recorder:", "Conductor: audit producer enabled"} {
		if !buf.contains(want) {
			t.Fatalf("stderr missing %q:\n%s", want, buf.String())
		}
	}
}

// A follower can switch to a fresh run on reload after an unconfirmed
// sync. The old receipts stay local. The new checkpoint must account for
// the buffered receipts without exporting any of the abandoned run.
func TestServerConductorCountsUnexportedReceiptsOnRecovery(t *testing.T) {
	s, _, pub := newServerWithAuditProducer(t, 100)
	old := s.proxy.ReceiptEmitterPtr().Load()
	if old == nil {
		t.Fatal("no initial emitter")
	}
	emit := func() receipt.EmitOpts {
		return receipt.EmitOpts{
			ActionID: receipt.NewActionID(), Verdict: config.ActionAllow, Transport: "fetch",
			Method: http.MethodGet, Target: "https://api.vendor.example/",
		}
	}
	for range 4 {
		if err := old.Emit(emit()); err != nil {
			t.Fatal(err)
		}
	}
	s.recorder.SetSyncForTest(func(*os.File) error { return errors.New("fixture storage unavailable") })
	err := old.EmitDurable(emit())
	s.recorder.SetSyncForTest(nil)
	if !errors.Is(err, recorder.ErrDurability) {
		t.Fatalf("expected an unconfirmed append: %v", err)
	}
	next := s.liveConfig().Clone()
	next.FetchProxy.TimeoutSeconds++
	if err := s.Reload(next); err != nil {
		t.Fatal(err)
	}
	fresh := s.proxy.ReceiptEmitterPtr().Load()
	if fresh == nil || fresh.SessionID() == old.SessionID() || old.HealthError() == nil {
		t.Fatal("reload failed to retire the damaged run")
	}
	if err := fresh.EmitDurable(emit()); err != nil {
		t.Fatal(err)
	}
	if s.conductorProducer == nil {
		t.Fatal("reload detached the audit producer")
	}
	if err := errors.Join(s.recorder.Close(), s.conductorProducer.Close()); err != nil {
		t.Fatal(err)
	}
	q, ok := s.conductorAuditQueue.(*auditbatcher.Queue)
	if !ok || q == nil {
		t.Fatal("reload lost the audit queue")
	}
	stats, err := q.Stats()
	if err != nil || stats != (auditbatcher.Stats{Pending: 1}) {
		t.Fatalf("expected one signed batch, got %+v, %v", stats, err)
	}
	lease, err := q.Claim()
	if err != nil {
		t.Fatal(err)
	}
	env := lease.Batch.Envelope
	if err := env.VerifySignatures(func(string) (conductor.SignatureKey, error) {
		return conductor.SignatureKey{PublicKey: pub, KeyPurpose: signing.PurposeAuditBatchSigning}, nil
	}); err != nil {
		t.Fatal(err)
	}
	ns, err := env.PayloadNamespace(t.Context(), lease.Batch.Payload)
	if err != nil || ns.SessionID != fresh.SessionID() || env.SeqStart != 0 || env.Chain.PreviousSegmentTail != "" {
		t.Fatalf("checkpoint did not start an independent run: %v", err)
	}
	if env.Dropped.Count != 4 {
		t.Fatalf("first recovered batch reports %d dropped actions, want 4", env.Dropped.Count)
	}
}

// One failed shard cannot finish its open span. The next healthy shard
// must report the observed actions once, without including the failed write.
func TestServerConductorAccountsForFailedReceiptShard(t *testing.T) {
	s, _, pub := newServerWithAuditChains(t, 10, 2)
	set := s.receiptShardSet
	if set == nil || s.conductorProducer == nil {
		t.Fatal("missing receipt group or audit producer")
	}
	emit := func(shard int) receipt.EmitOpts {
		return receipt.EmitOpts{
			ShardSelected: true, ShardIndex: shard, ActionID: receipt.NewActionID(),
			Verdict: config.ActionAllow, Transport: "fetch", Method: http.MethodGet,
			Target: "https://api.vendor.example/",
		}
	}
	for range 3 {
		for shard := range 2 {
			if err := set.Emit(emit(shard)); err != nil {
				t.Fatal(err)
			}
		}
	}
	s.recorder.SetSyncForTest(func(*os.File) error { return errors.New("fixture sync failure") })
	err := set.EmitDurable(emit(0))
	s.recorder.SetSyncForTest(nil)
	if !errors.Is(err, recorder.ErrDurability) {
		t.Fatalf("failed shard returned %v", err)
	}
	// Two checkpoints while the follower is still running. Closing the
	// producer drains its observer channel without finalizing the recorder.
	for range 20 {
		if err := set.Emit(emit(1)); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.conductorProducer.Close(); err != nil {
		t.Fatal(err)
	}
	open, _ := set.Opening()
	q, ok := s.conductorAuditQueue.(*auditbatcher.Queue)
	if !ok || q == nil {
		t.Fatal("missing audit queue")
	}
	for i, want := range []uint64{3, 0} {
		lease, err := q.Claim()
		if err != nil {
			t.Fatal(err)
		}
		env := lease.Batch.Envelope
		if err := env.VerifySignatures(func(string) (conductor.SignatureKey, error) {
			return conductor.SignatureKey{PublicKey: pub, KeyPurpose: signing.PurposeAuditBatchSigning}, nil
		}); err != nil {
			t.Fatal(err)
		}
		ns, err := env.PayloadNamespace(t.Context(), lease.Batch.Payload)
		if err != nil || ns.SessionID != open.Shards[1].SessionID {
			t.Fatalf("expected only healthy shard records: %v", err)
		}
		if env.Dropped.Count != want {
			t.Fatalf("healthy batch %d reports %d dropped actions, want %d", i, env.Dropped.Count, want)
		}
		if err := q.Ack(lease.ID); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := q.Claim(); !errors.Is(err, auditbatcher.ErrQueueEmpty) {
		t.Fatalf("unexpected extra batch: %v", err)
	}
}

func TestConductorRecorderPublicKey(t *testing.T) {
	if _, err := conductorRecorderPublicKey(nil); err == nil || !strings.Contains(err.Error(), "flight recorder signing key") {
		t.Fatalf("nil key error = %v, want signing key error", err)
	}
	if _, err := conductorRecorderPublicKey(ed25519.PrivateKey("short")); err == nil || !strings.Contains(err.Error(), "flight recorder signing key") {
		t.Fatalf("short key error = %v, want signing key error", err)
	}
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	got, err := conductorRecorderPublicKey(priv)
	if err != nil {
		t.Fatalf("conductorRecorderPublicKey(valid): %v", err)
	}
	if string(got) != string(pub) {
		t.Fatal("public key mismatch")
	}
}

type serverRemoteKillNoopClient struct{}

func (serverRemoteKillNoopClient) Do(req *http.Request) (*http.Response, error) {
	return &http.Response{
		StatusCode: http.StatusNoContent,
		Body:       io.NopCloser(strings.NewReader("")),
		Header:     make(http.Header),
		Request:    req,
	}, nil
}

type serverConductorBlockingRunner struct{}

func (serverConductorBlockingRunner) Run(ctx context.Context) error {
	<-ctx.Done()
	return ctx.Err()
}

func TestServer_StartRunsConductorRemoteKillPoller(t *testing.T) {
	s, buf := newTestServerForStart(t, func(o *ServerOpts) {
		o.Listen = serverTestEphemeralListen
		o.ListenChanged = true
	})
	poller, err := emergency.NewRemoteKillPoller(emergency.RemoteKillPollerConfig{
		BaseURL:      "https://conductor.example",
		Client:       serverRemoteKillNoopClient{},
		Applier:      &emergency.RemoteKillApplier{},
		PollInterval: time.Second,
	})
	if err != nil {
		t.Fatalf("NewRemoteKillPoller: %v", err)
	}
	s.conductorRemoteKill = poller
	s.cfg.Conductor.ConductorURL = "https://conductor.example"

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	errCh := runJoined(t, ctx, s.Start, nil)

	waitForServerCancel(t, s)
	waitForServerOutput(t, buf, "Conductor: remote kill polling enabled -> https://conductor.example")

	if err := s.Shutdown(context.Background()); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("Start returned error after Shutdown: %v", err)
		}
	case <-time.After(testwait.Deadline(5 * time.Second)):
		t.Fatal("Start did not return within 5s of Shutdown")
	}
}

func TestServer_StartRunsConductorBundlePoller(t *testing.T) {
	s, buf := newTestServerForStart(t, func(o *ServerOpts) {
		o.Listen = serverTestEphemeralListen
		o.ListenChanged = true
	})
	s.conductorBundle = serverConductorBlockingRunner{}
	s.cfg.Conductor.ConductorURL = "https://conductor.example"

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	errCh := runJoined(t, ctx, s.Start, nil)

	waitForServerCancel(t, s)
	waitForServerOutput(t, buf, "Conductor: policy bundle polling enabled -> https://conductor.example")

	if err := s.Shutdown(context.Background()); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("Start returned error after Shutdown: %v", err)
		}
	case <-time.After(testwait.Deadline(5 * time.Second)):
		t.Fatal("Start did not return within 5s of Shutdown")
	}
}
