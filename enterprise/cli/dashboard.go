//go:build enterprise

// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Elastic-2.0
// Licensed under the Elastic License 2.0. See enterprise/LICENSE.

package entcli

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/luckyPipewrench/pipelock/enterprise/dashboard"
	"github.com/luckyPipewrench/pipelock/internal/cli/runtime"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/emit"
	"github.com/luckyPipewrench/pipelock/internal/evidence/receiptinput"
	"github.com/luckyPipewrench/pipelock/internal/license"
	"github.com/luckyPipewrench/pipelock/internal/securefile"
	"github.com/luckyPipewrench/pipelock/internal/signing"
	"github.com/luckyPipewrench/pipelock/internal/signingflag"
	"github.com/luckyPipewrench/pipelock/internal/tlsfile"
)

const (
	// dashboardDefaultListen is loopback-only by design: the dashboard is an
	// authenticated admin surface on its own dedicated listener, never the
	// agent-reachable proxy port (same port-isolation principle as
	// kill_switch.api_listen).
	dashboardDefaultListen  = "127.0.0.1:8896"
	dashboardShutdownPeriod = 5 * time.Second
	dashboardTokenMaxBytes  = 64 * 1024
)

// DashboardCmd returns the `pipelock dashboard` command tree (Pro/Enterprise).
func DashboardCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "dashboard",
		Short: "Web dashboard over Pipelock evidence (Pro/Enterprise)",
	}
	cmd.AddCommand(dashboardServeCmd())
	cmd.AddCommand(dashboardBackupCmd())
	cmd.AddCommand(dashboardRestoreCmd())
	cmd.AddCommand(dashboardRebuildReadModelCmd())
	cmd.AddCommand(coverageCertCmd())
	cmd.AddCommand(exemptionCmd())
	cmd.AddCommand(legalHoldCmd())
	return cmd
}

type dashboardServeOptions struct {
	listen              string
	receiptDir          string
	configFile          string
	authTokenFile       string
	rawTokenFile        string
	runtimeSnapshotFile string
	trustedSigners      []string
	licenseCRLFile      string
	anchorExpected      bool
	anchorLocalLog      string
	rekorLogKeys        []string
	tlsCert             string
	tlsKey              string
	clientCAFile        string
	clientCertRoleMap   string
	requireClientCert   bool
	exemptionStore      string
	deliveryInbox       string
	readModelIndex      string
	legalHoldStore      string
	oidcIssuer          string
	oidcAudience        string
	oidcClientID        string
	oidcRoleClaim       string
	oidcRoleMap         string
	conductorURL        string
	conductorTokenFile  string
	conductorTLSCert    string
	conductorTLSKey     string
	conductorServerCA   string
	conductorOrg        string
	conductorFleet      string

	oidcSigningAlgorithms []string
}

func dashboardServeCmd() *cobra.Command {
	opts := dashboardServeOptions{listen: dashboardDefaultListen}
	cmd := &cobra.Command{
		Use:   "serve",
		Short: "Serve the read-only Evidence dashboard on a dedicated listener",
		Long: `Serve the read-only Evidence dashboard over a flight-recorder evidence
directory. Every request must authenticate through a configured local operator
token, OIDC bearer token, or, when --require-client-cert is enabled, a verified
client certificate mapped to a dashboard role. The license feature check is
entitlement, not identity; the selected authenticator is the identity boundary.

By default the view is redacted: receipt destinations and signed payloads are
hidden, because a destination URL can carry a capability token and the payload
is the largest exfil surface. Supply --raw-token-file to issue a second,
higher-privilege token whose holders see the full raw detail, or grant
dashboard:raw:read to an OIDC role. Every authenticated request is written to
the access log on stderr.

Without --tls-cert/--tls-key the listener refuses non-loopback addresses,
because credentials would transit in cleartext.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			// License gate: the dashboard is a paid surface. Fail closed before
			// any listener bind or file IO so an unlicensed invocation produces
			// a clear entitlement error instead of a half-started server.
			lic, err := verifyDashboardLicenseWithOptions(license.FleetVerifyInputs{CRLFile: opts.licenseCRLFile})
			if err != nil {
				return err
			}
			return runDashboardServe(cmd, opts, lic)
		},
	}
	cmd.Flags().StringVar(&opts.listen, "listen", opts.listen,
		"address for the dashboard listener; non-loopback addresses require --tls-cert/--tls-key")
	cmd.Flags().StringVar(&opts.receiptDir, "receipt-dir", "",
		"flight-recorder evidence directory holding action receipts (flight_recorder.dir)")
	cmd.Flags().StringVar(&opts.configFile, "config", "",
		"optional Pipelock config file for the read-only exemptions inventory")
	cmd.Flags().StringVar(&opts.exemptionStore, "exemption-store", "",
		"optional exemption lifecycle store file; overlays owner/reason/expiry/status onto the read-only exemptions inventory")
	cmd.Flags().StringVar(&opts.deliveryInbox, "delivery-inbox", "",
		"optional alert delivery inbox file for read-only delivery health")
	cmd.Flags().StringVar(&opts.readModelIndex, "read-model-index", "",
		"optional rebuilt index metadata file for read-only freshness status")
	cmd.Flags().StringVar(&opts.legalHoldStore, "legal-hold-store", "",
		"optional legal-hold metadata store file for read-only governance display")
	cmd.Flags().StringVar(&opts.authTokenFile, "auth-token-file", "",
		"optional file containing a dashboard operator token (redacted metadata view); required unless OIDC or --require-client-cert is configured")
	cmd.Flags().StringVar(&opts.rawTokenFile, "raw-token-file", "",
		"optional file containing a higher-privilege token that unlocks raw destinations and signed payloads; must differ from --auth-token-file")
	cmd.Flags().StringVar(&opts.runtimeSnapshotFile, "runtime-snapshot-file", "",
		"read-only proxy runtime snapshot file for live dashboard budget data; defaults under --receipt-dir/dashboard/runtime-snapshot.json")
	cmd.Flags().StringArrayVar(&opts.trustedSigners, "trusted-signer", nil,
		"trusted receipt signing key as comma-separated kv pairs: "+
			"'(inline=HEX_OR_VERSIONED_PUBLIC_KEY|file=/path)[,source=LABEL]'; repeatable")
	cmd.Flags().StringVar(&opts.licenseCRLFile, "license-crl-file", "",
		"signed license revocation list file; falls back to PIPELOCK_LICENSE_CRL_FILE")
	cmd.Flags().BoolVar(&opts.anchorExpected, "anchor-expected", false,
		"fail the Trust & Keys audit when a receipt session has no anchor-state marker")
	cmd.Flags().StringVar(&opts.anchorLocalLog, "anchor-local-log", "",
		"local anchor log used to verify local-backend anchor bundles")
	cmd.Flags().StringArrayVar(&opts.rekorLogKeys, "rekor-log-key", nil,
		"pinned Rekor log public key used to verify SET, checkpoint, and inclusion proof; repeat for rotations")
	cmd.Flags().StringVar(&opts.tlsCert, "tls-cert", "", "TLS server certificate file")
	cmd.Flags().StringVar(&opts.tlsKey, "tls-key", "", "TLS server private key file")
	cmd.Flags().StringVar(&opts.clientCAFile, "client-ca-file", "", "PEM trust anchor bundle for dashboard client certificates")
	cmd.Flags().BoolVar(&opts.requireClientCert, "require-client-cert", false, "require and verify a mapped dashboard client certificate")
	cmd.Flags().StringVar(&opts.clientCertRoleMap, "client-cert-role-map", "", "YAML file mapping client certificate SPKI SHA-256 fingerprints to permission roles")
	cmd.Flags().StringSliceVar(&opts.oidcSigningAlgorithms, "oidc-signing-algorithms", nil,
		"allowed OIDC token signature algorithms: RS256, ML-DSA-65, ML-DSA-87 (default: RS256)")
	cmd.Flags().StringVar(&opts.oidcIssuer, "oidc-issuer", "",
		"OIDC issuer URL used for discovery and exact iss validation")
	cmd.Flags().StringVar(&opts.oidcAudience, "oidc-audience", "",
		"expected OIDC aud value for dashboard bearer tokens")
	cmd.Flags().StringVar(&opts.oidcClientID, "oidc-client-id", "",
		"alias for --oidc-audience; both values must match if both are set")
	cmd.Flags().StringVar(&opts.oidcRoleClaim, "oidc-role-claim", "",
		"verified token claim containing role or group values")
	cmd.Flags().StringVar(&opts.oidcRoleMap, "oidc-role-map", "",
		`JSON object: {"claim_values":{"GROUP":"ROLE"},"roles":{"ROLE":["dashboard:evidence:read"]}}`)
	cmd.Flags().StringVar(&opts.conductorURL, "conductor-url", "",
		"optional Conductor HTTPS base URL for read-only fleet status")
	cmd.Flags().StringVar(&opts.conductorTokenFile, "conductor-token-file", "",
		"file containing the Conductor read bearer token; required with --conductor-url")
	cmd.Flags().StringVar(&opts.conductorTLSCert, "conductor-tls-cert", "",
		"client certificate for Conductor mTLS; required with --conductor-url")
	cmd.Flags().StringVar(&opts.conductorTLSKey, "conductor-tls-key", "",
		"client private key for Conductor mTLS; required with --conductor-url")
	cmd.Flags().StringVar(&opts.conductorServerCA, "conductor-server-ca", "",
		"PEM CA bundle that signed the Conductor server certificate; required with --conductor-url")
	cmd.Flags().StringVar(&opts.conductorOrg, "conductor-org", "",
		"org id the dashboard is allowed to read from the Conductor; required with --conductor-url")
	cmd.Flags().StringVar(&opts.conductorFleet, "conductor-fleet", "",
		"fleet id the dashboard is allowed to read from the Conductor; required with --conductor-url")
	_ = cmd.MarkFlagRequired("receipt-dir")
	return cmd
}

func verifyDashboardLicenseWithOptions(in license.FleetVerifyInputs) (license.License, error) {
	lic, agentsErr := license.VerifyAgentsWithOptions(in)
	if agentsErr == nil {
		return lic, nil
	}
	lic, fleetErr := license.VerifyFleetWithOptions(in)
	if fleetErr == nil {
		return lic, nil
	}
	return license.License{}, fmt.Errorf(
		"dashboard requires a license that grants either the %q or %q feature: %w",
		license.FeatureAgents,
		license.FeatureFleet,
		errors.Join(agentsErr, fleetErr),
	)
}

// dashboardPreparedRuntime owns resources acquired before listener binding.
// Stores and source adapters retain no open files; the emitter needs closing
// even when a later optional source fails to initialize.
type dashboardPreparedRuntime struct {
	server  *http.Server
	emitter *emit.Emitter
}

func (prepared *dashboardPreparedRuntime) close() {
	if prepared.emitter != nil {
		_ = prepared.emitter.Close()
		prepared.emitter = nil
	}
}

func runDashboardServe(cmd *cobra.Command, opts dashboardServeOptions, lic license.License) error {
	prepared := &dashboardPreparedRuntime{}
	defer prepared.close()
	if err := prepared.prepare(cmd, opts, lic); err != nil {
		return err
	}
	return prepared.serve(cmd, opts)
}

func (prepared *dashboardPreparedRuntime) prepare(cmd *cobra.Command, opts dashboardServeOptions, lic license.License) error {
	if err := validateDashboardAuthenticatorConfig(opts); err != nil {
		return err
	}
	var token string
	var err error
	if strings.TrimSpace(opts.authTokenFile) != "" {
		token, err = loadDashboardTokenFile("--auth-token-file", opts.authTokenFile)
		if err != nil {
			return err
		}
	}
	// Optional raw-access token: elevates a request from the redacted metadata
	// view to full destinations + signed payloads. Must differ from the
	// metadata token so the two roles are actually distinguishable.
	var rawToken string
	if strings.TrimSpace(opts.rawTokenFile) != "" {
		rawToken, err = loadDashboardTokenFile("--raw-token-file", opts.rawTokenFile)
		if err != nil {
			return err
		}
		if subtle.ConstantTimeCompare([]byte(rawToken), []byte(token)) == 1 {
			return errors.New("--raw-token-file must differ from --auth-token-file")
		}
	}
	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	trusted, err := signingflag.ParseTrustedSigners(opts.trustedSigners)
	if err != nil {
		return err
	}
	if err := validateDashboardListen(opts); err != nil {
		return err
	}
	var clientCertAuth *dashboardClientCertAuthorizer
	if opts.requireClientCert {
		clientCertAuth, err = loadDashboardClientCertRoleMap(opts.clientCertRoleMap)
		if err != nil {
			return err
		}
	}
	info, err := os.Stat(filepath.Clean(opts.receiptDir))
	if err != nil {
		return fmt.Errorf("--receipt-dir: %w", err)
	}
	if !info.IsDir() {
		return fmt.Errorf("--receipt-dir %q is not a directory", opts.receiptDir)
	}
	if err := receiptinput.RefuseLocation(filepath.Clean(opts.receiptDir), "dashboard serve", "the dashboard"); err != nil {
		return err
	}
	anchorResolver, err := dashboard.NewFileAnchorResolver(
		opts.receiptDir, opts.anchorLocalLog, opts.rekorLogKeys, opts.anchorExpected,
	)
	if err != nil {
		return fmt.Errorf("anchor verifier: %w", err)
	}
	trustCRLSource, err := dashboardTrustCRLSource(opts.licenseCRLFile)
	if err != nil {
		return err
	}
	tlsConfig, err := dashboardTLSConfig(opts)
	if err != nil {
		return err
	}
	runtimeSnapshotFile := strings.TrimSpace(opts.runtimeSnapshotFile)
	if runtimeSnapshotFile == "" {
		runtimeSnapshotFile = filepath.Join(opts.receiptDir, "dashboard", "runtime-snapshot.json")
	}
	if len(trusted) == 0 {
		_, _ = fmt.Fprintln(cmd.ErrOrStderr(),
			"pipelock: warning: no --trusted-signer configured; the Authentic line will render every signer as Unverified")
	}
	var loadedConfig *config.Config
	if strings.TrimSpace(opts.configFile) != "" {
		loadedConfig, err = config.LoadForInspection(opts.configFile)
		if err != nil {
			return fmt.Errorf("--config: %w", err)
		}
	}
	instanceID := emit.DefaultInstanceID()
	var dashboardEventSinks []emit.Sink
	if loadedConfig != nil {
		sinks, buildErr := runtime.BuildEmitSinks(loadedConfig)
		if buildErr != nil {
			return fmt.Errorf("--config emit sinks: %w", buildErr)
		}
		dashboardEventSinks = sinks
		instanceID = loadedConfig.Emit.InstanceID
		if instanceID == "" {
			instanceID = emit.DefaultInstanceID()
		}
	}
	dashboardEventEmitter := emit.NewEmitter(instanceID, dashboardEventSinks...)
	prepared.emitter = dashboardEventEmitter
	runtimeSnapshotMaxAge := 3 * config.DefaultDashboardSnapshotInterval
	if loadedConfig != nil {
		runtimeSnapshotMaxAge = 3 * loadedConfig.DashboardSnapshot.IntervalDuration()
	}
	var exemptionStore *dashboard.ExemptionStore
	if strings.TrimSpace(opts.exemptionStore) != "" {
		exemptionStore, err = dashboard.OpenExemptionStore(opts.exemptionStore)
		if err != nil {
			return fmt.Errorf("--exemption-store: %w", err)
		}
	}
	var legalHoldStore *dashboard.LegalHoldStore
	if strings.TrimSpace(opts.legalHoldStore) != "" {
		legalHoldStore, err = dashboard.OpenLegalHoldStore(opts.legalHoldStore)
		if err != nil {
			return fmt.Errorf("--legal-hold-store: %w", err)
		}
	}

	var oidcAuthenticator *dashboardOIDCAuthenticator
	if strings.TrimSpace(opts.oidcIssuer) != "" {
		oidcAuthenticator, err = newDashboardOIDCAuthenticator(ctx, dashboardOIDCOptions{
			SigningAlgorithms: opts.oidcSigningAlgorithms,
			Issuer:            opts.oidcIssuer,
			Audience:          dashboardOIDCAudience(opts),
			RoleClaim:         opts.oidcRoleClaim,
			RoleMapJSON:       opts.oidcRoleMap,
		})
		if err != nil {
			return err
		}
	}
	conductorSource, err := newDashboardConductorSource(opts)
	if err != nil {
		return err
	}
	authorizers := newDashboardAuthorizerRegistry()
	authorizers.registerStaticTokens(token, rawToken)
	authorizers.registerClientCertificate(clientCertAuth)
	authorizers.registerOIDC(oidcAuthenticator)
	composedAuthorizers := authorizers.compose()
	authenticated := composedAuthorizers.metaAuthorized

	auditWriter := cmd.ErrOrStderr()
	var authorizeFleetScope func(*http.Request, dashboard.DecisionScope, bool) error
	var fleetSource dashboard.FleetDataSource
	if conductorSource != nil {
		fleetSource = conductorSource
		authorizeFleetScope = dashboardConductorFleetScopeAuthorizer(opts.conductorOrg, opts.conductorFleet)
	}
	inner := dashboard.New(dashboard.Options{
		ReceiptDir:          opts.receiptDir,
		TrustedKeys:         trusted,
		TrustCRLSource:      trustCRLSource,
		AnchorResolver:      anchorResolver,
		Config:              loadedConfig,
		ExemptionStore:      exemptionStore,
		DeliveryInboxPath:   opts.deliveryInbox,
		ReadModelIndexPath:  opts.readModelIndex,
		LegalHoldStore:      legalHoldStore,
		HasFeature:          dashboardRuntimeHasFeature(lic),
		Authorize:           dashboardAuthorizeFunc(authenticated),
		AuthorizePermission: composedAuthorizers.authorizePermission,
		AuthorizeRaw:        dashboardAuthorizeFunc(composedAuthorizers.rawAuthorized),
		// Viewing evidence is itself audited; the access log goes to stderr.
		AuditWriter:         auditWriter,
		AuthorizeFleetScope: authorizeFleetScope,
		FleetSource:         fleetSource,
		// A plain "Fleet" nav click carries no org_id/fleet_id. Default it to the
		// operator-configured conductor org/fleet the dashboard reads, so the
		// view resolves instead of returning "invalid fleet scope". Empty when no
		// conductor source is configured (the view then renders its honest
		// unconfigured empty state, unchanged).
		DefaultFleetScope: dashboard.DecisionScope{OrgID: opts.conductorOrg, FleetID: opts.conductorFleet},
		ConductorSource:   dashboardConductorDecisionSource(conductorSource),
		BudgetSource:      dashboard.NewSnapshotBudgetSource(runtimeSnapshotFile, runtimeSnapshotMaxAge),
	})
	handler := dashboardAuthHandler(
		authenticated,
		composedAuthorizers.authAuditInfo,
		auditWriter,
		dashboardEventEmitter,
		composedAuthorizers.failedAuthMode,
		inner,
	)
	handler = composedAuthorizers.wrap(handler)
	prepared.server = &http.Server{
		Addr:              opts.listen,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    64 * 1024,
		TLSConfig:         tlsConfig,
	}
	return nil
}

func (prepared *dashboardPreparedRuntime) serve(cmd *cobra.Command, opts dashboardServeOptions) error {
	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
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

	go func() {
		<-runCtx.Done()
		shutdownCtx, cancelShutdown := context.WithTimeout(context.Background(), dashboardShutdownPeriod)
		defer cancelShutdown()
		_ = prepared.server.Shutdown(shutdownCtx)
	}()

	useTLS := opts.tlsCert != ""
	scheme := "http"
	if useTLS {
		scheme = "https"
	}
	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "pipelock: dashboard listening on %s://%s\n", scheme, ln.Addr())

	if useTLS {
		err = prepared.server.ServeTLS(ln, "", "")
	} else {
		err = prepared.server.Serve(ln)
	}
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func dashboardTLSConfig(opts dashboardServeOptions) (*tls.Config, error) {
	if opts.tlsCert == "" {
		return nil, nil
	}
	cert, err := tlsfile.LoadX509KeyPair(opts.tlsCert, opts.tlsKey)
	if err != nil {
		return nil, fmt.Errorf("load dashboard TLS certificate: %w", err)
	}
	config := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
	}
	if opts.requireClientCert {
		clientCAs, err := loadDashboardClientCAs(opts.clientCAFile)
		if err != nil {
			return nil, err
		}
		config.ClientAuth = tls.RequireAndVerifyClientCert
		config.ClientCAs = clientCAs
		config.VerifyConnection = verifyDashboardClientCertificateKeySizes
	}
	return config, nil
}

// validateDashboardListen refuses configurations that would put the operator
// token on the wire in cleartext: without TLS, only loopback addresses are
// allowed. TLS flags must come as a pair.
func validateDashboardListen(opts dashboardServeOptions) error {
	if (opts.tlsCert == "") != (opts.tlsKey == "") {
		return errors.New("--tls-cert and --tls-key must be set together")
	}
	if opts.requireClientCert {
		if opts.tlsCert == "" {
			return errors.New("--require-client-cert requires --tls-cert/--tls-key")
		}
		if strings.TrimSpace(opts.clientCAFile) == "" {
			return errors.New("--require-client-cert requires --client-ca-file")
		}
		if strings.TrimSpace(opts.clientCertRoleMap) == "" {
			return errors.New("--require-client-cert requires --client-cert-role-map")
		}
	} else if strings.TrimSpace(opts.clientCAFile) != "" || strings.TrimSpace(opts.clientCertRoleMap) != "" {
		return errors.New("--client-ca-file and --client-cert-role-map require --require-client-cert")
	}
	if opts.tlsCert != "" {
		return nil
	}
	host, _, err := net.SplitHostPort(opts.listen)
	if err != nil {
		return fmt.Errorf("--listen %q: %w", opts.listen, err)
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return nil
	}
	return fmt.Errorf("refusing to serve the dashboard over cleartext HTTP on non-loopback address %q; "+
		"every request carries the operator token, so add --tls-cert/--tls-key or keep --listen on 127.0.0.1", opts.listen)
}

// dashboardAuthorizeFunc adapts a boolean request predicate to the
// Options.Authorize / Options.AuthorizeRaw seam: defense in depth behind the
// outer dashboardAuthHandler boundary, so the dashboard handler itself fails
// closed (403) if it is ever mounted without that boundary.
func dashboardAuthorizeFunc(authorized func(*http.Request) bool) func(*http.Request) error {
	return func(r *http.Request) error {
		if !authorized(r) {
			return errors.New("dashboard request not authenticated")
		}
		return nil
	}
}

func dashboardAuthorizePermissionFunc(
	metaAuthorized func(*http.Request) bool,
	rawAuthorized func(*http.Request) bool,
) func(*http.Request, dashboard.Permission) error {
	return func(r *http.Request, permission dashboard.Permission) error {
		switch permission {
		case dashboard.PermissionEvidenceRead,
			dashboard.PermissionExemptionsRead,
			dashboard.PermissionAgentsRead,
			dashboard.PermissionBudgetsRead,
			dashboard.PermissionFleetRead,
			dashboard.PermissionSignedActionRead,
			dashboard.PermissionIncidentRead:
			if metaAuthorized(r) {
				return nil
			}
		case dashboard.PermissionRawRead,
			dashboard.PermissionTrustKeysRead:
			if rawAuthorized(r) {
				return nil
			}
		}
		return fmt.Errorf("dashboard permission %q denied", permission)
	}
}

func dashboardTrustCRLSource(configuredPath string) (func() (*license.CRL, error), error) {
	path := strings.TrimSpace(configuredPath)
	if path == "" {
		path = strings.TrimSpace(os.Getenv(license.EnvLicenseCRLFile))
	}
	if path == "" {
		return nil, nil
	}
	root := license.EmbeddedPublicKey()
	if root == nil {
		publicKey := strings.TrimSpace(os.Getenv(license.EnvLicensePublicKey))
		if publicKey == "" {
			return nil, errors.New("license CRL configured but no license root public key is available")
		}
		parsed, err := signing.ParsePublicKey(publicKey)
		if err != nil {
			return nil, fmt.Errorf("parse license root public key for CRL audit: %w", err)
		}
		root = parsed
	}
	pinnedRoot := append([]byte(nil), root...)
	return func() (*license.CRL, error) {
		crl, err := license.LoadAndVerifyCRLMonotonic(path, pinnedRoot, time.Now())
		if err != nil {
			return nil, fmt.Errorf("verify license CRL for trust view: %w", err)
		}
		return &crl, nil
	}, nil
}

// dashboardAuthHandler is the outer authentication boundary. It answers 401
// with a WWW-Authenticate challenge so browsers prompt for credentials; the
// inner dashboard handler re-checks the same predicate via Options.Authorize as
// defense in depth.
func dashboardAuthHandler(
	authorized func(*http.Request) bool,
	authInfo func(*http.Request) dashboard.AuthAuditInfo,
	auditWriter io.Writer,
	eventEmitter *emit.Emitter,
	authFailureMode func(*http.Request) string,
	next http.Handler,
) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !authorized(r) {
			recordDashboardAuthDenied(auditWriter, r, authInfo)
			recordDashboardAuthFailure(eventEmitter, r, authFailureMode)
			w.Header().Set("WWW-Authenticate", `Basic realm="pipelock dashboard", charset="UTF-8"`)
			http.Error(w, "authentication required", http.StatusUnauthorized)
			return
		}
		if authInfo != nil {
			r = r.WithContext(dashboard.WithAuthAuditInfo(r.Context(), authInfo(r)))
		}
		next.ServeHTTP(w, r)
	})
}

// recordDashboardAuthFailure sends the structured event outside the
// request path. Authentication remains available if a sink is slow or fails.
func recordDashboardAuthFailure(emitter *emit.Emitter, r *http.Request, authFailureMode func(*http.Request) string) {
	if emitter == nil || authFailureMode == nil {
		return
	}
	authMode := authFailureMode(r)
	if authMode == "" {
		return
	}
	fields := map[string]any{
		"remote_addr":    r.RemoteAddr,
		"path":           r.URL.Path,
		"failure_reason": dashboardAuthFailureReason(r),
		"auth_mode":      authMode,
	}
	// Bounded: an unauthenticated client can generate failures faster than a
	// slow sink drains them. When every slot is busy the event is dropped
	// rather than queued, so a flood cannot grow goroutines without limit.
	select {
	case dashboardAuthEventSlots <- struct{}{}:
	default:
		return
	}
	go func() {
		defer func() { <-dashboardAuthEventSlots }()
		emitter.Emit(context.Background(), emit.EventDashboardAuthFailed, fields)
	}()
}

// dashboardAuthEventSlots caps in-flight asynchronous auth-failure emits.
// Delivery already fails open for the HTTP response; this caps its cost.
var dashboardAuthEventSlots = make(chan struct{}, dashboardAuthEventMaxInflight)

// dashboardAuthEventMaxInflight bounds concurrent failure emits. Sixty-four
// covers a burst of retries from a misconfigured client while keeping a
// credential-guessing flood from holding more than a handful of goroutines.
const dashboardAuthEventMaxInflight = 64

func dashboardAuthFailureReason(r *http.Request) string {
	if r == nil {
		return "missing"
	}
	authorization, ok := dashboardAuthorizationHeader(r)
	if !ok {
		if dashboardAuthorizationHeaderCount(r) == 0 {
			return "missing"
		}
		return "malformed"
	}
	authorization = strings.TrimSpace(authorization)
	if authorization == "" {
		return "missing"
	}
	parts := strings.Fields(authorization)
	if len(parts) != 2 || parts[1] == "" {
		return "malformed"
	}
	if strings.EqualFold(parts[0], "Bearer") {
		return "mismatch"
	}
	if strings.EqualFold(parts[0], "Basic") {
		if _, _, ok := r.BasicAuth(); ok {
			return "mismatch"
		}
	}
	return "malformed"
}

func dashboardClientCertAuthAuditInfo(auth *dashboardClientCertAuthorizer, r *http.Request) dashboard.AuthAuditInfo {
	info := dashboard.AuthAuditInfo{
		Method:        "mtls",
		FailureReason: "missing_client_certificate",
	}
	if r == nil || r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return info
	}
	info.MTLSSPKISHA256 = dashboardClientCertSPKIFingerprint(r.TLS.PeerCertificates[0])
	if len(r.TLS.VerifiedChains) == 0 || len(r.TLS.VerifiedChains[0]) == 0 {
		info.FailureReason = "unverified_client_certificate"
		return info
	}
	principal, ok := auth.principal(r)
	if !ok {
		info.FailureReason = "unmapped_client_certificate"
		return info
	}
	info.Roles = []string{principal.role}
	info.FailureReason = ""
	return info
}

func recordDashboardAuthDenied(auditWriter io.Writer, r *http.Request, authInfo func(*http.Request) dashboard.AuthAuditInfo) {
	if auditWriter == nil {
		return
	}
	info := dashboard.AuthAuditInfo{Method: "none", FailureReason: "missing_token"}
	if authInfo != nil {
		info = authInfo(r)
	}
	if info.FailureReason == "" {
		info.FailureReason = "unauthorized"
	}
	_, _ = fmt.Fprintf(auditWriter, "%s pipelock-dashboard denied permission=%q method=%s path=%q auth_method=%s auth_subject_sha256=%q mtls_spki_sha256=%q auth_roles=%q reason=%s remote=%s\n",
		time.Now().UTC().Format(time.RFC3339), "-", r.Method, r.URL.Path,
		dashboard.AuditLogValue(info.Method), dashboard.AuditLogValue(info.SubjectSHA256),
		dashboard.AuditLogValue(info.MTLSSPKISHA256),
		strings.Join(dashboardAuditLogValues(info.Roles), ","), dashboard.AuditLogValue(info.FailureReason), r.RemoteAddr)
}

func dashboardAuditLogValues(values []string) []string {
	if len(values) == 0 {
		return []string{"-"}
	}
	out := make([]string, len(values))
	for i, value := range values {
		out[i] = dashboard.AuditLogValue(value)
	}
	return out
}

// dashboardTokenMatches accepts the operator token as either a Bearer token
// (automation) or the password of an HTTP Basic credential (browsers; the
// username is ignored). Comparisons are constant-time.
func dashboardTokenMatches(r *http.Request, token string) bool {
	if token == "" {
		return false // fail closed: no configured token means no access
	}
	const bearerPrefix = "bearer "
	auth, ok := dashboardAuthorizationHeader(r)
	if !ok {
		return false
	}
	if len(auth) > len(bearerPrefix) && strings.EqualFold(auth[:len(bearerPrefix)], bearerPrefix) {
		got := strings.TrimSpace(auth[len(bearerPrefix):])
		return subtle.ConstantTimeCompare([]byte(got), []byte(token)) == 1
	}
	if _, pass, ok := r.BasicAuth(); ok {
		return subtle.ConstantTimeCompare([]byte(pass), []byte(token)) == 1
	}
	return false
}

// dashboardAuthorizationHeader returns the only Authorization field value.
// Authentication rejects duplicate values rather than selecting one because a
// proxy and the dashboard could otherwise authenticate different credentials.
func dashboardAuthorizationHeader(r *http.Request) (string, bool) {
	if r == nil || dashboardAuthorizationHeaderCount(r) != 1 {
		return "", false
	}
	return r.Header.Values("Authorization")[0], true
}

func dashboardAuthorizationHeaderCount(r *http.Request) int {
	if r == nil {
		return 0
	}
	return len(r.Header.Values("Authorization"))
}

// dashboardRuntimeHasFeature wraps the boot-time-verified license's feature
// check with a runtime expiry re-check so a license that expires while the
// server is running stops serving. Mirrors the AgentRegistry.Lookup expiry
// rule; the startup Verify only proves validity at boot.
func dashboardRuntimeHasFeature(lic license.License) func(string) bool {
	return func(feature string) bool {
		if lic.ExpiresAt > 0 && time.Now().Unix() > lic.ExpiresAt {
			return false
		}
		return lic.HasFeature(feature)
	}
}

// loadDashboardTokenFile reads and validates a required operator token file.
// Mirrors the conductor loadTokenFile semantics: trimmed and non-empty.
func loadDashboardTokenFile(flag, path string) (string, error) {
	if strings.TrimSpace(path) == "" {
		return "", fmt.Errorf("%s is required", flag)
	}
	data, err := securefile.Read(path, securefile.Options{MaxBytes: dashboardTokenMaxBytes, DisallowedPerms: 0o027})
	if err != nil {
		return "", fmt.Errorf("read %s: %w", flag, err)
	}
	token := strings.TrimSpace(string(data))
	if token == "" {
		return "", fmt.Errorf("%s is empty", flag)
	}
	return token, nil
}
