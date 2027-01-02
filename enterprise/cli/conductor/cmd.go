//go:build enterprise

// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Elastic-2.0
// Licensed under the Elastic License 2.0. See enterprise/LICENSE.

package conductor

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	conductorcore "github.com/luckyPipewrench/pipelock/enterprise/conductor"
	"github.com/luckyPipewrench/pipelock/enterprise/conductor/controlplane"
	"github.com/luckyPipewrench/pipelock/internal/cliutil"
	"github.com/luckyPipewrench/pipelock/internal/license"
	"github.com/luckyPipewrench/pipelock/internal/metrics"
	"github.com/luckyPipewrench/pipelock/internal/pqsig"
	"github.com/luckyPipewrench/pipelock/internal/signing"
	"github.com/luckyPipewrench/pipelock/internal/tlsfile"
)

const (
	defaultListen       = "127.0.0.1:8895"
	defaultProbeListen  = "127.0.0.1:9092"
	defaultTrustDomain  = "pipelock.local"
	serveShutdownPeriod = 10 * time.Second
)

type serveOptions struct {
	listen                string
	probeListen           string
	storageDir            string
	conductorID           string
	followerTrustDomain   string
	publisherTokenFile    string
	publisherOrgID        string
	publisherFleetID      string
	auditorTokenFile      string
	adminTokenFile        string
	auditorOrgID          string
	auditorFleetID        string
	adminOrgID            string
	adminFleetID          string
	trustedAuditKeys      []string
	trustedControlKeys    []string
	remoteKillMaxTTL      time.Duration
	rollbackMaxTTL        time.Duration
	enrollmentTokenMaxTTL time.Duration
	auditRetention        time.Duration
	licenseCRLFile        string
	tlsCert               string
	tlsKey                string
	clientCA              string
	logWriter             io.Writer
}

type auditKeySpec struct {
	mldsa      string
	id         string
	inline     string
	file       string
	orgID      string
	fleetID    string
	instanceID string
}

type controlKeySpec struct {
	mldsa   string
	id      string
	inline  string
	file    string
	purpose signing.KeyPurpose
}

type serveHandler struct {
	*controlplane.Handler
	auditStore     *controlplane.SQLiteAuditStore
	emergencyStore *controlplane.FileEmergencyStore
}

func (h *serveHandler) Close() error {
	if h == nil || h.auditStore == nil {
		return nil
	}
	err := h.emergencyStore.Close()
	return errors.Join(err, h.auditStore.Close())
}

func Cmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "conductor",
		Short: "Run Conductor control-plane services",
	}
	cmd.AddCommand(serveCmd())
	cmd.AddCommand(bootstrapCmd())
	cmd.AddCommand(publishCmd())
	cmd.AddCommand(replayCmd())
	cmd.AddCommand(auditCmd())
	cmd.AddCommand(fleetCmd())
	cmd.AddCommand(streamCmd())
	cmd.AddCommand(followersCmd())
	kCmd := killCmd()
	kCmd.AddCommand(killStatusCmd())
	cmd.AddCommand(kCmd)
	cmd.AddCommand(resumeCmd())
	rbCmd := rollbackCmd()
	rbCmd.AddCommand(rollbackClearCmd())
	cmd.AddCommand(rbCmd)
	cmd.AddCommand(enrollCmd())
	cmd.AddCommand(enrollmentTokenCmd())
	cmd.AddCommand(storeCmd())
	cmd.AddCommand(followerCmd())
	cmd.AddCommand(auditQueueKeyCmd())
	return cmd
}

func serveCmd() *cobra.Command {
	opts := serveOptions{
		listen:                defaultListen,
		probeListen:           defaultProbeListen,
		conductorID:           "conductor",
		followerTrustDomain:   defaultTrustDomain,
		remoteKillMaxTTL:      controlplane.DefaultRemoteKillMaxValidity,
		rollbackMaxTTL:        controlplane.DefaultRollbackMaxValidity,
		enrollmentTokenMaxTTL: controlplane.DefaultEnrollmentTokenMaxValidity,
	}
	cmd := &cobra.Command{
		Use:   "serve",
		Short: "Serve Conductor policy and audit ingest endpoints",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			// License gate: Conductor is the Enterprise fleet control plane.
			// Fail-closed before any listener bind or file IO so an unlicensed
			// invocation produces a clear entitlement error instead of a
			// half-started server with leaked sockets.
			if _, err := license.VerifyFleetWithOptions(license.FleetVerifyInputs{CRLFile: opts.licenseCRLFile}); err != nil {
				return err
			}
			return runServe(cmd, opts)
		},
	}
	cmd.Flags().StringVar(&opts.listen, "listen", opts.listen, "address for the Conductor HTTPS listener")
	cmd.Flags().StringVar(&opts.probeListen, "probe-listen", opts.probeListen, "plain HTTP address for Conductor health, readiness, and metrics probes; empty disables the probe listener")
	cmd.Flags().StringVar(&opts.storageDir, "storage-dir", "", "directory for Conductor policy bundles and audit store")
	cmd.Flags().StringVar(&opts.conductorID, "conductor-id", opts.conductorID, "Conductor ID advertised in capabilities")
	cmd.Flags().StringVar(&opts.followerTrustDomain, "follower-trust-domain", opts.followerTrustDomain, "SPIFFE trust domain for follower mTLS identities")
	cmd.Flags().StringVar(&opts.publisherTokenFile, "publisher-token-file", "", "file containing bearer token required for policy publish requests")
	cmd.Flags().StringVar(&opts.publisherOrgID, "publisher-org", "", "org scope for the publisher bearer token on policy publish requests (required)")
	cmd.Flags().StringVar(&opts.publisherFleetID, "publisher-fleet", "", "optional fleet scope for the publisher bearer token on policy publish requests")
	cmd.Flags().StringVar(&opts.auditorTokenFile, "auditor-token-file", "", "file containing bearer token required for audit metadata query requests")
	cmd.Flags().StringVar(&opts.adminTokenFile, "admin-token-file", "", "file containing bearer token required for Conductor admin requests")
	cmd.Flags().StringVar(&opts.auditorOrgID, "auditor-org", "", "org scope for the auditor bearer token on audit/follower read requests (required)")
	cmd.Flags().StringVar(&opts.auditorFleetID, "auditor-fleet", "", "optional fleet scope for the auditor bearer token on audit/follower read requests")
	cmd.Flags().StringVar(&opts.adminOrgID, "admin-org", "", "org scope for every admin bearer request (required)")
	cmd.Flags().StringVar(&opts.adminFleetID, "admin-fleet", "", "optional fleet scope for every admin bearer request")
	cmd.Flags().DurationVar(&opts.auditRetention, "audit-retention", 0, "duration to keep SQLite audit evidence; older batches are pruned at startup (0 = keep forever)")
	cmd.Flags().StringArrayVar(&opts.trustedAuditKeys, "trusted-audit-key", nil,
		"trusted audit signing key as comma-separated kv pairs: 'id=ID,(inline=HEX_OR_VERSIONED_PUBLIC_KEY|file=/path),org=ORG[,fleet=FLEET][,instance=INSTANCE][,mldsa=HEX]'; "+
			"org= is required so a key cannot authenticate batches across orgs; repeatable")
	cmd.Flags().StringArrayVar(&opts.trustedControlKeys, "trusted-control-key", nil,
		"trusted emergency control key as comma-separated kv pairs: 'id=ID,purpose=(remote-kill-signing|policy-bundle-rollback),(inline=HEX_OR_VERSIONED_PUBLIC_KEY|file=/path)[,mldsa=HEX]'; repeatable")
	cmd.Flags().DurationVar(&opts.remoteKillMaxTTL, "remote-kill-max-validity", opts.remoteKillMaxTTL, "maximum validity window for published Conductor remote-kill messages")
	cmd.Flags().DurationVar(&opts.rollbackMaxTTL, "rollback-max-validity", opts.rollbackMaxTTL, "maximum validity window for published Conductor rollback authorizations")
	cmd.Flags().DurationVar(&opts.enrollmentTokenMaxTTL, "enrollment-token-max-validity", opts.enrollmentTokenMaxTTL, "maximum validity window for minted Conductor follower enrollment tokens")
	cmd.Flags().StringVar(&opts.licenseCRLFile, "license-crl-file", "", "signed license revocation list file; falls back to PIPELOCK_LICENSE_CRL_FILE")
	cmd.Flags().StringVar(&opts.tlsCert, "tls-cert", "", "TLS server certificate file")
	cmd.Flags().StringVar(&opts.tlsKey, "tls-key", "", "TLS server private key file")
	cmd.Flags().StringVar(&opts.clientCA, "client-ca", "", "client CA PEM bundle for follower mTLS")
	return cmd
}

func runServe(cmd *cobra.Command, opts serveOptions) error {
	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	if opts.logWriter == nil {
		opts.logWriter = cmd.ErrOrStderr()
	}
	handler, probeHandler, tlsConfig, err := buildServeHandler(ctx, opts)
	if err != nil {
		return err
	}
	defer func() { _ = handler.Close() }()
	serverCert, err := tlsfile.LoadX509KeyPair(opts.tlsCert, opts.tlsKey)
	if err != nil {
		return fmt.Errorf("load Conductor server TLS identity: %w", err)
	}
	tlsConfig.Certificates = []tls.Certificate{serverCert}
	server := &http.Server{
		Addr:              opts.listen,
		Handler:           handler,
		TLSConfig:         tlsConfig,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    64 * 1024,
	}
	baseCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	runCtx, stop := signal.NotifyContext(baseCtx, os.Interrupt, syscall.SIGTERM)
	defer stop()
	ln, err := (&net.ListenConfig{}).Listen(runCtx, "tcp", opts.listen)
	if err != nil {
		return err
	}
	defer func() { _ = ln.Close() }()
	var probeLn net.Listener
	if strings.TrimSpace(opts.probeListen) != "" {
		probeLn, err = (&net.ListenConfig{}).Listen(runCtx, "tcp", opts.probeListen)
		if err != nil {
			return fmt.Errorf("probe bind %s: %w", opts.probeListen, err)
		}
		defer func() { _ = probeLn.Close() }()
	}
	var probeServer *http.Server
	if probeLn != nil {
		probeServer = &http.Server{
			Addr:              opts.probeListen,
			Handler:           probeHandler,
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       15 * time.Second,
			WriteTimeout:      15 * time.Second,
			IdleTimeout:       60 * time.Second,
			MaxHeaderBytes:    64 * 1024,
		}
	}
	shutdownDone := make(chan struct{})
	go func() {
		defer close(shutdownDone)
		<-runCtx.Done()
		shutdownCtx, cancelShutdown := context.WithTimeout(context.Background(), serveShutdownPeriod)
		defer cancelShutdown()
		_ = server.Shutdown(shutdownCtx)
		if probeServer != nil {
			_ = probeServer.Shutdown(shutdownCtx)
		}
	}()
	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "pipelock: conductor listening on %s\n", opts.listen)
	serverCount := 1
	errCh := make(chan error, 2)
	go func() {
		if err := server.ServeTLS(ln, "", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
			return
		}
		errCh <- nil
	}()
	if probeServer != nil {
		serverCount++
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "pipelock: conductor probes listening on %s\n", opts.probeListen)
		go func() {
			if err := probeServer.Serve(probeLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errCh <- err
				return
			}
			errCh <- nil
		}()
	}
	var firstErr error
	for range serverCount {
		if err := <-errCh; err != nil && firstErr == nil {
			firstErr = err
			cancel()
		}
	}
	waitForServeShutdown(cancel, shutdownDone)
	return firstErr
}

func waitForServeShutdown(cancel context.CancelFunc, done <-chan struct{}) {
	cancel()
	<-done
}

func buildServeHandler(ctx context.Context, opts serveOptions) (*serveHandler, http.Handler, *tls.Config, error) {
	if strings.TrimSpace(opts.storageDir) == "" {
		return nil, nil, nil, errors.New("--storage-dir is required")
	}
	if err := validateServeTLSFlags(opts); err != nil {
		return nil, nil, nil, err
	}
	if opts.auditRetention < 0 {
		return nil, nil, nil, errors.New("--audit-retention must be non-negative")
	}
	if opts.enrollmentTokenMaxTTL < 0 {
		return nil, nil, nil, errors.New("--enrollment-token-max-validity must be non-negative")
	}
	publisherToken, err := loadTokenFile("--publisher-token-file", opts.publisherTokenFile)
	if err != nil {
		return nil, nil, nil, err
	}
	publisherAuthorizer, err := controlplane.BearerPublisherAuthorizer(publisherToken)
	if err != nil {
		return nil, nil, nil, err
	}
	auditorToken, err := loadTokenFile("--auditor-token-file", opts.auditorTokenFile)
	if err != nil {
		return nil, nil, nil, err
	}
	adminToken, err := loadTokenFile("--admin-token-file", opts.adminTokenFile)
	if err != nil {
		return nil, nil, nil, err
	}
	if strings.TrimSpace(opts.auditorOrgID) == "" {
		return nil, nil, nil, errors.New("--auditor-org is required")
	}
	if strings.TrimSpace(opts.publisherOrgID) == "" {
		return nil, nil, nil, errors.New("--publisher-org is required")
	}
	if strings.TrimSpace(opts.adminOrgID) == "" {
		return nil, nil, nil, errors.New("--admin-org is required")
	}
	auditQueryAuthorizer, err := controlplane.ScopedBearerAuditQueryAuthorizer([]controlplane.ScopedBearerCredential{
		{Token: auditorToken, Role: controlplane.RoleAuditor, OrgID: opts.auditorOrgID, FleetID: opts.auditorFleetID},
		{Token: adminToken, Role: controlplane.RoleAdmin, OrgID: opts.adminOrgID, FleetID: opts.adminFleetID},
	})
	if err != nil {
		return nil, nil, nil, err
	}
	followerListAuthorizer, err := controlplane.ScopedBearerFollowerListAuthorizer([]controlplane.ScopedBearerCredential{
		{Token: auditorToken, Role: controlplane.RoleAuditor, OrgID: opts.auditorOrgID, FleetID: opts.auditorFleetID},
		{Token: adminToken, Role: controlplane.RoleAdmin, OrgID: opts.adminOrgID, FleetID: opts.adminFleetID},
	})
	if err != nil {
		return nil, nil, nil, err
	}
	streamStatusAuthorizer, err := controlplane.ScopedBearerStreamStatusAuthorizer([]controlplane.ScopedBearerCredential{
		{Token: auditorToken, Role: controlplane.RoleAuditor, OrgID: opts.auditorOrgID, FleetID: opts.auditorFleetID},
		{Token: adminToken, Role: controlplane.RoleAdmin, OrgID: opts.adminOrgID, FleetID: opts.adminFleetID},
	})
	if err != nil {
		return nil, nil, nil, err
	}
	adminAuthenticator, err := controlplane.ScopedBearerAdminAuthenticator([]controlplane.ScopedBearerCredential{{
		Token:   adminToken,
		Role:    controlplane.RoleAdmin,
		OrgID:   opts.adminOrgID,
		FleetID: opts.adminFleetID,
	}})
	if err != nil {
		return nil, nil, nil, err
	}
	publishAuthorizer, err := controlplane.ScopedBearerBundleAuthorizer([]controlplane.ScopedBearerCredential{
		{Token: publisherToken, Role: controlplane.RolePublisher, OrgID: opts.publisherOrgID, FleetID: opts.publisherFleetID},
		{Token: adminToken, Role: controlplane.RolePublisher, OrgID: opts.adminOrgID, FleetID: opts.adminFleetID},
	})
	if err != nil {
		return nil, nil, nil, err
	}
	publishRequestAuthorizer := func(r *http.Request) error {
		if err := publisherAuthorizer(r); err == nil {
			return nil
		}
		_, err := adminAuthenticator(r)
		return err
	}
	identity, err := controlplane.MTLSFollowerIdentityResolver(opts.followerTrustDomain)
	if err != nil {
		return nil, nil, nil, err
	}
	var auditKeys controlplane.AuditKeyResolver
	if len(opts.trustedAuditKeys) > 0 {
		auditKeys, err = buildAuditKeyResolver(opts.trustedAuditKeys)
		if err != nil {
			return nil, nil, nil, err
		}
	}
	store, err := controlplane.OpenFileBundleStore(filepath.Join(opts.storageDir, "policy-bundles"))
	if err != nil {
		return nil, nil, nil, err
	}
	auditStore, err := controlplane.OpenSQLiteAuditStore(ctx, filepath.Join(opts.storageDir, "audit.db"))
	if err != nil {
		return nil, nil, nil, err
	}
	keepAuditStore := false
	defer func() {
		if !keepAuditStore {
			_ = auditStore.Close()
		}
	}()
	if opts.auditRetention > 0 {
		result, err := auditStore.PruneAuditBatchesBefore(ctx, time.Now().UTC().Add(-opts.auditRetention))
		if err != nil {
			_ = auditStore.Close()
			return nil, nil, nil, err
		}
		logAuditPruneResult(opts.logWriter, result)
	}
	enrollments, err := controlplane.OpenFileEnrollmentStore(filepath.Join(opts.storageDir, "enrollments.json"))
	if err != nil {
		return nil, nil, nil, err
	}
	emergencyControls, err := controlplane.OpenFileEmergencyStore(filepath.Join(opts.storageDir, "emergency-controls"))
	if err != nil {
		return nil, nil, nil, err
	}
	keepEmergencyStore := false
	defer func() {
		if !keepEmergencyStore {
			_ = emergencyControls.Close()
		}
	}()
	emergencyKeys, err := buildControlKeyResolver(opts.trustedControlKeys)
	if err != nil {
		return nil, nil, nil, err
	}
	m := metrics.New()
	m.RegisterInfo(cliutil.Version)
	m.RecordConductorPolicyHashStatusCounts(store.PolicyHashStatusCounts())
	handler, err := controlplane.NewHandler(controlplane.HandlerOptions{
		Store:              store,
		Capabilities:       controlplane.DefaultCapabilities(opts.conductorID),
		FollowerIdentity:   identity,
		AuthorizePublisher: publishRequestAuthorizer,
		AuthorizeBundle:    publishAuthorizer,
		AuthorizeFleetSkewOverride: func(r *http.Request, bundle conductorcore.PolicyBundle, _ string) error {
			admin, authErr := adminAuthenticator(r)
			if authErr != nil || !admin.Allows(bundle.OrgID, bundle.FleetID) {
				return controlplane.ErrPublisherForbidden
			}
			return nil
		},
		AuthorizeAuditQuery:   auditQueryAuthorizer,
		AuthorizeFollowers:    followerListAuthorizer,
		AuthorizeStream:       streamStatusAuthorizer,
		AuthenticateAdmin:     adminAuthenticator,
		AuditSink:             auditStore,
		AuditKeys:             controlplane.CompositeAuditKeyResolver(enrollments, auditKeys),
		Enrollments:           enrollments,
		EmergencyControls:     emergencyControls,
		EmergencyKeys:         emergencyKeys,
		RemoteKillMaxTTL:      opts.remoteKillMaxTTL,
		RollbackMaxTTL:        opts.rollbackMaxTTL,
		EnrollmentTokenMaxTTL: opts.enrollmentTokenMaxTTL,
		Metrics:               m,
		Logger:                conductorRequestLogger(opts.logWriter),
	})
	if err != nil {
		return nil, nil, nil, err
	}
	tlsConfig, err := serveTLSConfig(opts.clientCA)
	if err != nil {
		return nil, nil, nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, nil, err
	}
	keepAuditStore = true
	keepEmergencyStore = true
	return &serveHandler{Handler: handler, auditStore: auditStore, emergencyStore: emergencyControls}, handler.ProbeHandler(), tlsConfig, nil
}

func conductorRequestLogger(w io.Writer) *slog.Logger {
	if w == nil {
		return nil
	}
	return slog.New(slog.NewJSONHandler(w, nil))
}

func logAuditPruneResult(w io.Writer, result controlplane.AuditPruneResult) {
	if w == nil || result.Deleted == 0 {
		return
	}
	_, _ = fmt.Fprintf(w, "pipelock: conductor pruned %d audit batches received before %s\n",
		result.Deleted, result.Before.Format(time.RFC3339))
}

func validateServeTLSFlags(opts serveOptions) error {
	switch {
	case strings.TrimSpace(opts.tlsCert) == "":
		return errors.New("--tls-cert is required")
	case strings.TrimSpace(opts.tlsKey) == "":
		return errors.New("--tls-key is required")
	case strings.TrimSpace(opts.clientCA) == "":
		return errors.New("--client-ca is required")
	default:
		return nil
	}
}

func serveTLSConfig(clientCAPath string) (*tls.Config, error) {
	pemBytes, err := os.ReadFile(filepath.Clean(clientCAPath))
	if err != nil {
		return nil, fmt.Errorf("read client CA bundle: %w", err)
	}
	pool, err := tlsfile.PeerCAPool(pemBytes)
	if err != nil {
		return nil, errors.New("client CA bundle contains no PEM certificates")
	}
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		ClientAuth: tls.RequireAndVerifyClientCert,
		ClientCAs:  pool,
	}, nil
}

func loadTokenFile(flag, path string) (string, error) {
	return readSecureTokenFile(flag, path)
}

func buildAuditKeyResolver(values []string) (controlplane.AuditKeyResolver, error) {
	if len(values) == 0 {
		return nil, controlplane.ErrAuditKeyRequired
	}
	keys := make([]controlplane.StaticAuditKey, 0, len(values))
	for _, value := range values {
		spec, err := parseAuditKeySpec(value)
		if err != nil {
			return nil, err
		}
		pub, err := loadAuditPublicKey(spec)
		if err != nil {
			return nil, fmt.Errorf("load trusted audit key %q: %w", spec.id, err)
		}
		partner, err := pqsig.ParseOptionalPublicKey(spec.mldsa)
		if err != nil {
			return nil, fmt.Errorf("load ML-DSA pin for key %q: %w", spec.id, err)
		}
		keys = append(keys, controlplane.StaticAuditKey{
			KeyID: spec.id,
			Key: conductorcore.SignatureKey{
				PublicKey:      pub,
				MLDSAPublicKey: partner,
				KeyPurpose:     signing.PurposeAuditBatchSigning,
			},
			OrgID:      spec.orgID,
			FleetID:    spec.fleetID,
			InstanceID: spec.instanceID,
		})
	}
	return controlplane.StaticAuditKeyResolver(keys)
}

func buildControlKeyResolver(values []string) (conductorcore.SignatureKeyResolver, error) {
	if len(values) == 0 {
		return nil, controlplane.ErrEmergencyKeyRequired
	}
	keys := make(map[string]conductorcore.SignatureKey, len(values))
	for _, value := range values {
		spec, err := parseControlKeySpec(value)
		if err != nil {
			return nil, err
		}
		pub, err := loadControlPublicKey(spec)
		if err != nil {
			return nil, fmt.Errorf("load trusted control key %q: %w", spec.id, err)
		}
		partner, err := pqsig.ParseOptionalPublicKey(spec.mldsa)
		if err != nil {
			return nil, fmt.Errorf("load ML-DSA pin for key %q: %w", spec.id, err)
		}
		if _, dup := keys[spec.id]; dup {
			return nil, fmt.Errorf("duplicate --trusted-control-key id %q", spec.id)
		}
		keys[spec.id] = conductorcore.SignatureKey{
			PublicKey:      pub,
			MLDSAPublicKey: partner,
			KeyPurpose:     spec.purpose,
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

func parseAuditKeySpec(raw string) (auditKeySpec, error) {
	if strings.TrimSpace(raw) == "" {
		return auditKeySpec{}, errors.New("invalid --trusted-audit-key: empty")
	}
	spec := auditKeySpec{}
	seen := make(map[string]struct{})
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		k, v, ok := strings.Cut(part, "=")
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		if !ok || k == "" {
			return auditKeySpec{}, fmt.Errorf("invalid --trusted-audit-key %q: expected k=v pairs", raw)
		}
		if _, dup := seen[k]; dup {
			return auditKeySpec{}, fmt.Errorf("invalid --trusted-audit-key %q: duplicate key %q", raw, k)
		}
		seen[k] = struct{}{}
		switch k {
		case "id":
			spec.id = v
		case "inline":
			spec.inline = v
		case "mldsa":
			if v == "" {
				return auditKeySpec{}, errors.New("mldsa= requires a public key in hex")
			}
			spec.mldsa = v
		case "file":
			spec.file = v
		case "org":
			spec.orgID = v
		case "fleet":
			spec.fleetID = v
		case "instance":
			spec.instanceID = v
		default:
			return auditKeySpec{}, fmt.Errorf("invalid --trusted-audit-key %q: unknown field %q", raw, k)
		}
	}
	if spec.id == "" {
		return auditKeySpec{}, fmt.Errorf("invalid --trusted-audit-key %q: id= required", raw)
	}
	if (spec.inline == "" && spec.file == "") || (spec.inline != "" && spec.file != "") {
		return auditKeySpec{}, fmt.Errorf("invalid --trusted-audit-key %q: exactly one of inline= or file= required", raw)
	}
	if spec.orgID == "" {
		return auditKeySpec{}, fmt.Errorf("invalid --trusted-audit-key %q: org= required so an audit key cannot authenticate batches across orgs", raw)
	}
	return spec, nil
}

func parseControlKeySpec(raw string) (controlKeySpec, error) {
	if strings.TrimSpace(raw) == "" {
		return controlKeySpec{}, errors.New("invalid --trusted-control-key: empty")
	}
	spec := controlKeySpec{}
	seen := make(map[string]struct{})
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		k, v, ok := strings.Cut(part, "=")
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		if !ok || k == "" {
			return controlKeySpec{}, fmt.Errorf("invalid --trusted-control-key %q: expected k=v pairs", raw)
		}
		if _, dup := seen[k]; dup {
			return controlKeySpec{}, fmt.Errorf("invalid --trusted-control-key %q: duplicate key %q", raw, k)
		}
		seen[k] = struct{}{}
		switch k {
		case "id":
			spec.id = v
		case "inline":
			spec.inline = v
		case "mldsa":
			if v == "" {
				return controlKeySpec{}, errors.New("mldsa= requires a public key in hex")
			}
			spec.mldsa = v
		case "file":
			spec.file = v
		case "purpose":
			spec.purpose = signing.KeyPurpose(v)
		default:
			return controlKeySpec{}, fmt.Errorf("invalid --trusted-control-key %q: unknown field %q", raw, k)
		}
	}
	if spec.id == "" {
		return controlKeySpec{}, fmt.Errorf("invalid --trusted-control-key %q: id= required", raw)
	}
	if (spec.inline == "" && spec.file == "") || (spec.inline != "" && spec.file != "") {
		return controlKeySpec{}, fmt.Errorf("invalid --trusted-control-key %q: exactly one of inline= or file= required", raw)
	}
	switch spec.purpose {
	case signing.PurposeRemoteKillSigning, signing.PurposePolicyBundleRollback:
		return spec, nil
	default:
		return controlKeySpec{}, fmt.Errorf("invalid --trusted-control-key %q: purpose= must be %q or %q", raw,
			signing.PurposeRemoteKillSigning, signing.PurposePolicyBundleRollback)
	}
}

func loadAuditPublicKey(spec auditKeySpec) ([]byte, error) {
	if spec.inline != "" {
		return signing.ParsePublicKey(spec.inline)
	}
	return signing.LoadPublicKeyFile(filepath.Clean(spec.file))
}

func loadControlPublicKey(spec controlKeySpec) ([]byte, error) {
	if spec.inline != "" {
		return signing.ParsePublicKey(spec.inline)
	}
	return signing.LoadPublicKeyFile(filepath.Clean(spec.file))
}
