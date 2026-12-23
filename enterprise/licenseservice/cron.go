//go:build enterprise

// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Elastic-2.0
// Licensed under the Elastic License 2.0. See enterprise/LICENSE.

package licenseservice

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/rs/zerolog"
)

// cronCheckInterval is how often the refresh loop checks for due renewals.
// 5 minutes balances responsiveness with database load.
const cronCheckInterval = 5 * time.Minute

// RefreshCron runs a periodic loop that checks for active subscriptions
// due for token refresh and issues fresh 45-day tokens. This ensures
// customers always have a valid token without needing to re-download
// after every billing cycle.
type RefreshCron struct {
	handler *WebhookHandler
	db      *EntitlementDB
	ledger  *AuditLedger
	log     zerolog.Logger
}

// NewRefreshCron creates a refresh cron with access to the handler's
// license-issuing machinery.
func NewRefreshCron(handler *WebhookHandler, db *EntitlementDB, ledger *AuditLedger, log zerolog.Logger) *RefreshCron {
	return &RefreshCron{
		handler: handler,
		db:      db,
		ledger:  ledger,
		log:     log,
	}
}

// Run starts the refresh loop. It blocks until the context is canceled.
// Errors on individual subscriptions are logged but do not stop the loop.
func (c *RefreshCron) Run(ctx context.Context) {
	c.log.Info().
		Dur("interval", cronCheckInterval).
		Msg("refresh cron started")

	ticker := time.NewTicker(cronCheckInterval)
	defer ticker.Stop()

	// Run once immediately at startup.
	c.tick(ctx)

	for {
		select {
		case <-ctx.Done():
			c.log.Info().Msg("refresh cron stopped")
			return
		case <-ticker.C:
			c.tick(ctx)
		}
	}
}

// tick performs a single refresh cycle: finds all due subscriptions and
// issues fresh tokens for each.
func (c *RefreshCron) tick(ctx context.Context) {
	c.tickWithClock(ctx, time.Now)
}

func (c *RefreshCron) tickWithClock(ctx context.Context, clock func() time.Time) {
	now := clock()
	due, err := c.db.listRefreshWork(ctx, now, true)
	if err != nil {
		c.log.Error().Err(err).Msg("list due for refresh")
		// Discard any partial results, but still check provider access below.
		due = nil
	}

	if len(due) > 0 {
		c.log.Info().
			Int("count", len(due)).
			Msg("processing due refreshes")
	}

	// Active work sorts first. Once the next tick is due, leave remaining
	// polls on their original schedule so newly due renewals go first.
	// Always allow one poll for progress even after a slow renewal batch.
	polled := false
	for _, ent := range due {
		if ent.Status != statusActive {
			if clock().Sub(now) >= cronCheckInterval && polled {
				break
			}
			polled = true
		}
		if err := c.refreshOne(ctx, ent); err != nil {
			c.log.Error().Err(err).
				Str("subscription_id", ent.SubscriptionID).
				Msg("refresh failed")
			_ = c.ledger.LogError(ent.SubscriptionID, "cron refresh failed", err)
		}
	}

	// An instance removed from its Service cannot rely on incoming webhooks to
	// restore readiness. A renewal that keeps failing must not block recovery
	// either, so probe whenever this pass produced no successful read.
	if c.handler.cfg.ProbePolarWhenIdle && c.handler.polar.LastProviderSuccess().Before(now) {
		c.probeProvider(ctx)
	}
}

const (
	cronPending = "cron_pending"
	cronFailed  = "cron_failed"
)

func (ent *Entitlement) needsCronDelivery() bool {
	return ent.Status == statusActive && ent.hasScheduledRetry()
}

func (ent *Entitlement) hasScheduledRetry() bool {
	return ent.LastDeliveryStatus == cronPending || ent.LastDeliveryStatus == cronFailed
}

func recoverableStatus(status string) bool {
	switch status {
	case "past_due", "trialing", "incomplete":
		return true
	}
	return false
}

// probeProvider checks subscription read access. It logs the HTTP status, which
// separates a missing scope from a retired API version, but never the response
// body or subscription data.
func (c *RefreshCron) probeProvider(ctx context.Context) {
	err := c.handler.polar.probe(ctx)
	if err == nil {
		return
	}
	event := c.log.Warn()
	var statusErr *polarStatusError
	switch {
	case errors.As(err, &statusErr):
		event = event.Int("http_status", statusErr.code)
	case errors.Is(err, errInvalidProbeResponse):
		event = event.Str("reason", "invalid_response")
	case errors.Is(err, context.DeadlineExceeded):
		event = event.Str("reason", "timeout")
	case errors.Is(err, context.Canceled):
		event = event.Str("reason", "canceled")
	default:
		event = event.Str("reason", "transport")
	}
	event.Msg("idle Polar readiness read failed")
}

// Leave time for renewals between polls. Bound the delay for subscriptions
// that may recover or need revocation, including after a failed provider read.
func nextIntermediatePoll(ent *Entitlement, now time.Time) time.Time {
	delay := max(cronCheckInterval, now.Sub(ent.CreatedAt))
	if ent.Status != "incomplete" || ent.LastLicenseID != "" {
		delay = min(delay, 30*time.Minute)
	}
	return now.Add(delay)
}

// refreshOne issues a fresh token for a single subscription. It re-fetches
// the subscription from Polar to ensure the status is still active before
// issuing.
func (c *RefreshCron) refreshOne(ctx context.Context, ent *Entitlement) error {
	// Re-fetch from Polar to verify the subscription is still active.
	// This prevents issuing tokens for subscriptions that were canceled
	// between the last webhook and this refresh cycle.
	sub, err := c.handler.polar.GetSubscription(ctx, ent.SubscriptionID)
	if err != nil {
		// The due list excludes terminal rows but can include a previously
		// licensed subscription in an unfamiliar intermediate state. Yield to
		// waiting renewals without moving a newer webhook's schedule.
		if ent.Status != statusActive && ent.NextRefreshAt != nil {
			requeueErr := c.handler.withSubscriptionLock(ctx, func() error {
				current, loadErr := c.db.GetBySubscriptionID(ctx, ent.SubscriptionID)
				if loadErr != nil || !sameSubscriptionSnapshot(current, ent) {
					return loadErr
				}
				return c.db.UpdateNextRefresh(ctx, ent.SubscriptionID, nextIntermediatePoll(current, time.Now().UTC()))
			})
			return errors.Join(err, requeueErr)
		}
		return err
	}

	// Keep the provider request outside the locks, then compare the due
	// snapshot and apply the result without letting a webhook interleave.
	return c.handler.withSubscriptionLock(ctx, func() error {
		current, err := c.db.GetBySubscriptionID(ctx, ent.SubscriptionID)
		if err != nil {
			return fmt.Errorf("load subscription for refresh: %w", err)
		}
		if current == nil {
			return fmt.Errorf("missing subscription %s during refresh", ent.SubscriptionID)
		}
		if isTerminalEntitlementStatus(current.Status) {
			return nil
		}
		// A terminal response must revoke even a newly issued license.
		if isTerminalSubscriptionStatus(sub.Status) {
			current.Status = sub.Status
			return c.handler.persistEnded(ctx, current, "", "")
		}
		if !sameSubscriptionSnapshot(current, ent) || (ent.needsCronDelivery() && !current.needsCronDelivery()) {
			return nil
		}
		if sub.Status != statusActive {
			current.Status = sub.Status
			// Requeue behind work already due.
			now := time.Now().UTC()
			switch {
			case sub.Status == statusIncompleteExpired || (current.LastLicenseID == "" && !recoverableStatus(sub.Status)):
				current.NextRefreshAt = nil
			case current.NextRefreshAt != nil:
				next := nextIntermediatePoll(current, now)
				current.NextRefreshAt = &next
			}
			return c.db.Upsert(ctx, current)
		}

		// A delivery retry must pass the same provider and local checks as
		// renewal. A changed grant goes through the normal issuance path.
		if handled, err := c.reuseScheduledLicense(ctx, current, sub); handled || err != nil {
			return err
		}

		_ = c.ledger.Log(AuditEntry{
			Event:          AuditRefreshIssued,
			SubscriptionID: ent.SubscriptionID,
			CustomerEmail:  ent.CustomerEmail,
			Tier:           ent.Tier,
			Detail:         "cron refresh",
		})
		return c.handler.processSubscriptionDeliveryLocked(ctx, sub, "", "", true)
	})
}

// Called under the subscription lock after an active Polar read. An
// intermediate expiring inside the renewal window can make a license due
// immediately. Do not keep minting identical grants with the same expiry.
func (c *RefreshCron) reuseScheduledLicense(ctx context.Context, current *Entitlement, sub *PolarSubscription) (bool, error) {
	now := time.Now()
	if current.LastLicenseID == "" || current.LastLicenseExpiresAt == nil || !now.Before(*current.LastLicenseExpiresAt) {
		return false, nil
	}
	grant, err := c.handler.subscriptionToEntitlement(sub)
	if err != nil {
		return false, err
	}
	if !c.handler.isIdempotent(grant, current) || grant.CustomerEmail != current.CustomerEmail || grant.Org != current.Org {
		return false, nil
	}
	im, err := c.handler.verifiedIntermediateAt(now)
	if err != nil {
		return false, fmt.Errorf("verify intermediate before scheduled delivery: %w", err)
	}
	limit := time.Unix(im.Payload.NotAfter, 0)
	clamped := current.LastLicenseExpiresAt.Equal(limit)
	retryScheduled := current.hasScheduledRetry() && !current.LastLicenseExpiresAt.After(limit)
	if !clamped && !retryScheduled {
		return false, nil
	}
	// Restore only a verified, unchanged grant. Resend reloads this row.
	// Intermediate polling replaced the renewal date with its own schedule.
	// Without the original date, the next pass issues a duplicate license.
	if current.Status != statusActive {
		// An intermediate webhook can change the subscription fields without
		// replacing the signed license. Restore the confirmed grant in place.
		current.Status = statusActive
		current.ProductID = grant.ProductID
		current.Tier = grant.Tier
		current.BillingInterval = grant.BillingInterval
		current.CurrentPeriodEnd = grant.CurrentPeriodEnd
		current.Founding = grant.Founding
		current.Features = grant.Features
		next := renewalDue(*current.LastLicenseExpiresAt)
		current.NextRefreshAt = &next
		if err := c.db.Upsert(ctx, current); err != nil {
			return false, fmt.Errorf("restore active subscription: %w", err)
		}
	}
	// The first webhook send records the issuance instant as its attempt
	// time, even on failure. A subsequent send records its own time, so
	// a failed retry stays exhausted across restarts and later ticks.
	firstAttempt := current.LastDeliveryAttemptAt == nil ||
		(current.LastLicenseIssuedAt != nil && current.LastDeliveryAttemptAt.Equal(*current.LastLicenseIssuedAt))
	retryWebhook := clamped && firstAttempt && (current.LastDeliveryStatus == "pending" || current.LastDeliveryStatus == "failed")
	if retryWebhook || retryScheduled {
		return true, c.handler.resendSubscriptionIfNeeded(ctx, current.SubscriptionID, "")
	}
	return true, nil
}

// SQLite timestamps alone cannot distinguish renewals within the same second.
func sameSubscriptionSnapshot(current, due *Entitlement) bool {
	if current == nil || due == nil {
		return current == due
	}
	if current.Status != due.Status || current.LastLicenseID != due.LastLicenseID ||
		current.CustomerEmail != due.CustomerEmail || current.Tier != due.Tier ||
		current.ProductID != due.ProductID || current.BillingInterval != due.BillingInterval ||
		current.Org != due.Org || !current.CurrentPeriodEnd.Equal(due.CurrentPeriodEnd) {
		return false
	}
	if current.NextRefreshAt == nil || due.NextRefreshAt == nil {
		return current.NextRefreshAt == due.NextRefreshAt
	}
	return current.NextRefreshAt.Equal(*due.NextRefreshAt)
}
