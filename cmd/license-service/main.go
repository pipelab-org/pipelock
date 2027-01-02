//go:build enterprise

// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Elastic-2.0
// Licensed under the Elastic License 2.0. See enterprise/LICENSE.

// Package main is the entry point for the Pipelock license service.
// It loads configuration from environment variables, initializes all
// subsystems (SQLite, signing key, Polar client, Resend client, audit
// ledger), and starts the HTTP server with graceful shutdown.
package main

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/luckyPipewrench/pipelock/enterprise/licenseservice"
	"github.com/luckyPipewrench/pipelock/internal/license"
	"github.com/luckyPipewrench/pipelock/internal/pqsig"
	"github.com/luckyPipewrench/pipelock/internal/signing"
	"github.com/rs/zerolog"
)

// shutdownTimeout is the maximum time allowed for graceful shutdown.
// 10 seconds lets in-flight webhook processing complete.
const shutdownTimeout = 10 * time.Second

func main() {
	// Structured logging to stdout (matches pipelock convention).
	log := zerolog.New(zerolog.NewConsoleWriter(func(w *zerolog.ConsoleWriter) {
		w.Out = os.Stderr
		w.TimeFormat = time.RFC3339
	})).With().Timestamp().Str("service", "license-service").Logger()

	// Offline admin subcommands (revoke-intermediate, recover-crl-generation)
	// run one-shot against the live DB instead of serving.
	if handled, err := dispatchAdmin(log); handled {
		if err != nil {
			log.Fatal().Err(err).Msg("license service admin command failed")
		}
		return
	}

	if err := run(log); err != nil {
		log.Fatal().Err(err).Msg("license service failed")
	}
}

// loadSigningKey loads the Ed25519 intermediate signing key.
func loadSigningKey(cfg *licenseservice.Config) (ed25519.PrivateKey, error) {
	privateKey, err := signing.LoadPrivateKeyFile(cfg.PrivateKeyPath)
	if err != nil {
		return nil, fmt.Errorf("load signing key: %w", err)
	}
	intermediateCert, err := license.LoadIntermediateCertFile(cfg.IntermediateCertPath)
	if err != nil {
		return nil, fmt.Errorf("load intermediate certificate: %w", err)
	}
	cfg.IntermediateCert = intermediateCert
	if cfg.IssuerMLDSAKeyPath != "" {
		key, err := pqsig.LoadKeyFile(cfg.IssuerMLDSAKeyPath, license.PurposeIssuerMLDSA)
		if err != nil {
			return nil, fmt.Errorf("load ML-DSA license signing key: %w", err)
		}
		cfg.IssuerMLDSAKey = key
	}
	return privateKey, nil
}

// loadCRLSigningKey loads the CRL signing key into cfg when configured.
func loadCRLSigningKey(cfg *licenseservice.Config) error {
	if cfg.CRLSigningKeyPath == "" {
		return nil
	}
	crlKey, err := signing.LoadPrivateKeyFile(cfg.CRLSigningKeyPath)
	if err != nil {
		return fmt.Errorf("load CRL signing key: %w", err)
	}
	cfg.CRLPrivateKey = crlKey
	if cfg.CRLMLDSAKeyPath != "" {
		key, err := pqsig.LoadKeyFile(cfg.CRLMLDSAKeyPath, license.PurposeRootMLDSA)
		if err != nil {
			return fmt.Errorf("load ML-DSA CRL signing key: %w", err)
		}
		cfg.CRLMLDSAKey = key
	}
	return nil
}

func run(log zerolog.Logger) error {
	// Load configuration from environment.
	cfg, err := licenseservice.LoadConfig()
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}

	privateKey, err := loadSigningKey(cfg)
	if err != nil {
		return err
	}
	if err := loadCRLSigningKey(cfg); err != nil {
		return err
	}

	// Open SQLite entitlement database (runs migrations).
	db, err := licenseservice.OpenEntitlementDB(context.Background(), cfg.DBPath)
	if err != nil {
		return fmt.Errorf("open database: %w", err)
	}
	defer func() { _ = db.Close() }()
	log.Info().Str("db_path", cfg.DBPath).Msg("entitlement database ready")
	db.ReportJournalMode(log)

	// Name any customers the migration could not bring under the one-trial
	// limit, so preserving their live trials is visible rather than quiet.
	db.ReportDuplicateActiveTrials(context.Background(), log)

	reportTrialSlotExpiryDrift(context.Background(), db, log)

	// Open the append-only audit ledger.
	ledger, err := licenseservice.OpenAuditLedger(cfg.LedgerPath)
	if err != nil {
		return fmt.Errorf("open audit ledger: %w", err)
	}
	defer func() { _ = ledger.Close() }()
	log.Info().Str("ledger_path", cfg.LedgerPath).Msg("audit ledger ready")

	// Create subsystem clients.
	polar := licenseservice.NewPolarClient(cfg.PolarAPIToken, cfg.PolarAPIBase, cfg.PolarAPIVersion)
	email := licenseservice.NewEmailSender(cfg.ResendAPIKey, cfg.FromEmail)

	// Create the webhook handler (loads founding count from DB).
	handler, err := licenseservice.NewWebhookHandler(cfg, db, polar, email, ledger, privateKey, log)
	if err != nil {
		return fmt.Errorf("create webhook handler: %w", err)
	}

	// Create the HTTP server.
	srv := licenseservice.NewServer(cfg, handler, ledger, log)

	// Start the refresh cron in the background.
	cronCtx, cronCancel := context.WithCancel(context.Background())
	defer cronCancel()

	cron := licenseservice.NewRefreshCron(handler, db, ledger, log)
	go cron.Run(cronCtx)

	// Graceful shutdown on SIGTERM/SIGINT.
	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.ListenAndServe()
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)

	select {
	case sig := <-sigCh:
		log.Info().Str("signal", sig.String()).Msg("shutdown signal received")
	case err := <-errCh:
		if !errors.Is(err, http.ErrServerClosed) {
			return fmt.Errorf("server error: %w", err)
		}
	}

	// Stop the refresh cron.
	cronCancel()

	// Graceful HTTP shutdown.
	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer shutdownCancel()

	if err := srv.Shutdown(shutdownCtx); err != nil {
		return fmt.Errorf("shutdown: %w", err)
	}

	log.Info().Msg("license service stopped")
	return nil
}

// reportTrialSlotExpiryDrift makes every startup-discovered trial-slot state
// visible without modifying a live slot. Drifted and orphaned slots are logged
// by the database reporter; unverifiable legacy owners are reported together.
func reportTrialSlotExpiryDrift(ctx context.Context, db *licenseservice.EntitlementDB, log zerolog.Logger) {
	unverifiableTrialSlots := db.ReportDriftedTrialSlots(ctx, log)
	if len(unverifiableTrialSlots) == 0 {
		return
	}
	log.Warn().
		Int("unverifiable_count", len(unverifiableTrialSlots)).
		Strs("subscription_ids", unverifiableTrialSlots).
		Msg("trial slot expiry drift report has unverifiable legacy rows; not auto-repaired, reconcile manually")
}
