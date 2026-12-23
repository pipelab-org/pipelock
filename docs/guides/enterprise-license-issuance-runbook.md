<!--
Copyright 2026 Josh Waldrep
SPDX-License-Identifier: Apache-2.0
-->

# Enterprise License Issuance Runbook

This runbook covers the technical path for issuing and installing an Enterprise
license that grants the `fleet` feature.

## License service probes

The license service keeps `GET /health` as unconditional liveness, while `GET /ready` reports whether a Polar provider read has succeeded within `PROVIDER_SUCCESS_WINDOW` (default `15m`). Before the first attempt, readiness returns 200. Only a read that passes response validation advances the last success time. A failed first read or a stale last success returns 503. Keep liveness on `/health`.

Do not put the only route to `/crl.json` behind Polar readiness. The first failed idle check ends startup grace, including after a restart. A later outage can also remove every replica from traffic even though each can still serve the signed revocation list. Before enabling idle checks on a readiness-gated service or switching routing to `/ready`, verify that clients can fetch a current signed list through an independent route during a simulated Polar outage. Keep existing routing and probe settings if that route is unavailable.

On a quiet service, the last success can expire even when Polar is healthy. A pod removed from service cannot rely on the next webhook to make it ready again. Before routing readiness to `/ready`, check that a read can succeed independently of incoming traffic.

Set `PROBE_POLAR_WHEN_IDLE=true` to let the refresh job make an authenticated `GET /v1/subscriptions/?limit=1` when a pass makes no successful Polar read. Passes run at startup and every five minutes. If the database query fails, the job logs `list due for refresh`, skips renewals and still checks Polar. A successful probe confirms provider access only. It does not establish database health. This requires permission to list subscriptions. The service checks the page shape and discards the response. A failed check does not advance the success timestamp, and logs `idle Polar readiness read failed` with the `http_status` when Polar answered with an error. A 401 or 403 points to the token or its scope. A 404 can indicate a retired `POLAR_API_VERSION`. For other failures, check `reason` for `timeout`, `canceled`, `transport` or `invalid_response`. The subscription check cannot confirm order permissions or webhook delivery.

The idle check defaults to off. When enabled, `PROVIDER_SUCCESS_WINDOW` must be at least the default `15m`. This leaves a third five-minute interval for scheduling, renewals and response time after a missed check. It is a floor, not a recovery guarantee. Renewals run serially before the idle read, and each provider request can take up to 15 seconds. A successful renewal read refreshes readiness and skips the idle check for that pass. If no renewal read succeeds, a long backlog can delay the idle check past the window. Measure the gap between successful reads under load and allow extra time for that work. Verify that `last_provider_success` advances during a quiet period before enabling the readiness probe.

## Terminal subscriptions

The service treats `canceled`, `revoked` and `unpaid` as terminal for a subscription ID. When a terminal subscription has no local record and its product cannot be mapped (for example, a missing or unknown tier or a product outside the allowlist), the service records its ID and status with the storage-only tier `unmapped`. Empty customer and product fields indicate missing information. On workers that check terminal state before reserving a founding slot, this record prevents a delayed active delivery from issuing a license. Correcting metadata alone does not reopen the subscription. If Polar shows an active subscription for that same ID, reconcile the subscription history and the audit ledger before taking any action. Do not delete the terminal record to force a grant.

The refresh job keeps checking scheduled subscriptions in intermediate states such as `past_due` without issuing licenses. A terminal read records revocations and clears the schedule. Cancellation emails remain on the webhook path. Active renewals and delivery retries run first. Intermediate checks, including failed reads, wait at least five minutes and at most 30 minutes before becoming eligible again. Incomplete checkouts without a license keep doubling their polling interval as they age. It stops checking an expired checkout (`incomplete_expired`) without revoking a license. When the next five-minute tick is due, the worker finishes the current check and leaves remaining intermediate rows scheduled for the next pass. Even after a long renewal batch, it allows one intermediate check per pass so those rows can still progress. Active work and an in-flight check can still delay the next pass. Check the oldest due timestamp as well as provider readiness.

Do not roll back to a worker that reserves founding slots before checking terminal state while terminal subscriptions can receive active deliveries. This includes `unmapped` records. On older workers a delayed active delivery that now maps to Founding Pro can overwrite the terminal status and issue a license. Use a rollback build that checks terminal state before reservation.

Use a rollback build that compares refresh timestamps as instants, even if every scheduled subscription is active. This version writes UTC timestamps. An older worker comparing stored timestamps as text against its local clock can renew too early or delay a revocation check when the offsets differ. Verify due times against the stored offsets before switching workers.

For `cron_pending` and `cron_failed`, the refresh job reads Polar again before sending email. A failed read leaves the retry pending. A terminal response revokes the license. If Polar still reports the same active grant and the current signing certificate covers the unexpired license, the job retries that license even when renewal is already due. A changed grant or an expired license goes through normal issuance checks. A second email failure leaves `failed`. Check the delivery log before requesting a resend. An interrupted send may have reached the recipient before the service recorded the result.

When the signing certificate expires within the 15-day renewal window, a new license can already be due for renewal. The job keeps checking Polar but skips a duplicate grant with the same expiration. For a webhook license due at that same certificate limit, the job also retries a pending or failed first email once after confirming the active grant. The first attempt shares the issuance timestamp. A later attempt timestamp means the job has no further automatic email retry for that license. Verify that renewal extends the expiration after switching to a longer-lived signing certificate.

A redelivered subscription webhook can retry an unsent email only for the unexpired license that the same message issued while the subscription remains locally active. The service records that link in `webhook_issuances` in the issuance transaction. Older receipts have no link. The service logs `skipped unbound webhook resend` with the subscription ID when a receipt does not match the current unsent license. This can also happen when an earlier event issued no license. Check issuance and delivery records before reconciling older unsent deliveries manually. Keep a worker that enforces the link during rollback.

Before switching workers, test the replacement against representative active and terminal Polar responses, including numeric and boolean metadata outside the licensing fields. Verify both renewal and revocation in isolation. A worker that rejects those responses can miss a termination even when the handoff query is empty.

Run this read-only query on the entitlement database at handoff. If it returns rows, do not switch to a worker that cannot process them. Reconcile the rows or retain a compatible worker. Repeat the check after the last write from the outgoing worker.

```sql
SELECT subscription_id, status, last_delivery_status, last_delivery_attempt_at,
       last_license_issued_at, last_license_expires_at,
       COUNT(*) OVER (PARTITION BY status, last_delivery_status) AS outstanding
FROM entitlements
WHERE (next_refresh_at IS NOT NULL AND status <> 'active')
   OR (status = 'active' AND last_delivery_status IN ('cron_pending', 'cron_failed'))
   OR (status = 'active' AND next_refresh_at IS NOT NULL
       AND last_delivery_status IN ('pending', 'failed'))
ORDER BY status, last_delivery_status, subscription_id;
```

For `pending` and `failed` rows, compare the last attempt with issuance and check the certificate expiration before deciding whether a retry is outstanding. Before rollback, check for `cron_pending` and `cron_failed` even on active rows with future refresh times. Keep a worker that handles these markers until each delivery is confirmed or reconciled. A worker that selects only overdue renewals can leave customers waiting until the next renewal.

Check for scheduled rows with an intermediate status before switching to a worker that refreshes only active subscriptions. The older worker skips those rows even though it can open the database. Keep a worker that supports intermediate rechecks until those rows are reconciled. If rollback is unavoidable, monitor terminal webhooks and reconcile outstanding subscriptions against Polar during the gap. Confirm that ended licenses appear on the signed revocation list. Restoring the newer worker resumes pending checks but cannot undo earlier use.

The advisory Founding Pro count includes subscriptions with a recorded slot reservation. A mapped founding subscription reserves a slot on an active or terminal delivery, including a first delivery marked canceled, revoked or unpaid. An intermediate first delivery such as `past_due` does not count until a reservation is recorded. A slot stays reserved for that subscription ID. The count does not establish payment or license issuance. Look for `terminal founding reservation` in the `subscription_ended` audit entry and `founding_cap_hit` if the reservation exceeded the cap. An unmapped terminal record alone reserves no slot.

## Polar API version

**Upgrade from 2026-04.** Upgrading the binary keeps the `2026-04` default. Select `2026-10` explicitly with `POLAR_API_VERSION=2026-10` after verification and before the old version retires. Before upgrading, set `POLAR_API_VERSION` explicitly to the supported version you have verified. Keep that setting through rollback. Before switching to `2026-10`, use authorized read-only requests with that header to check subscription IDs, statuses, prices, currency, billing intervals and product metadata against the allowlist. Check order IDs, refund amounts and tier metadata, then confirm the subscription list returns `items`, `pagination.total_count` and `pagination.max_page`. Test fixtures alone cannot confirm live account access.

Every Polar read is pinned via the `Polar-Version` header, default `2026-04`, overridable with `POLAR_API_VERSION` (must be a `YYYY-MM` date). Polar retires versions on a schedule; once the pinned version is retired, every subscription and order read fails with `404`. Re-pin `POLAR_API_VERSION` to a supported version before that happens. Check the webhook endpoint’s separate `api_version` in Polar as well. Changing the request header leaves webhook deliveries unchanged.

## License recovery

A customer who lost their license email can ask the service to send it again. The endpoint is off by default; set `SELF_SERVE_RESEND_ENABLED=true` to expose `POST /v1/license/resend`.

```bash
curl -sS -X POST https://licenses.vendor.example/v1/license/resend \
  -H 'Content-Type: application/json' \
  -d '{"email":"buyer@vendor.example"}'
```

What this does: queues a lookup and returns `202 Accepted` with the same body whether or not the address has a license. For every active, unexpired, unrevoked license whose persisted issuance is on record for that address, the service re-sends the existing token to the address on record. It never mints a new token, never moves an expiry, and never sends anything to an address other than the one stored for the license. An HTML form posting an `email` field works too. When `SELF_SERVE_RESEND_RETURN_URL` is set to an absolute `https` URL, a form submission is redirected there instead of receiving the plain-text reply.

Admitted requests are limited per address (one per 15 minutes, three per 24 hours). One admitted request re-sends up to 10 qualifying licenses for that address, and every email it sends counts against a service-wide budget of 60 per hour. The limits live in the service database, so a restart does not reset them. Each license is recorded as `license_resend_requested` in the audit ledger before it is sent, and is not sent if that entry cannot be written; completion is recorded as `license_resent` and a limiter refusal as `license_resend_throttled`. The caller cannot see any of these.

When the pending-request queue is full, or the service is shutting down, the endpoint answers `503 Service Unavailable` with `Retry-After`. That depends only on load, not on the address. On shutdown the service drains accepted requests while the shutdown deadline permits. Requests still queued or running when the deadline expires may be abandoned.

Each caller may make five requests per 15 minutes before anything is queued or looked up; more get `429 Too Many Requests` with `Retry-After`, which depends only on the caller. The caller is the connection's remote address. When the service is reachable only through an ingress that records the client address in a header, set `SELF_SERVE_RESEND_CLIENT_IP_HEADER` to that header; the last comma-separated value is used, because the ingress appends it and the caller cannot. Do not set it when callers can reach the service directly, or they can choose their own identity. A per-client limit at the ingress is still a sensible second layer.

## Trial support operations

The license-service admin binary has three commands for handling a no-card trial support case, keyed by Polar's trial order ID (`--subscription-id`):

```bash
license-service inspect-trial --subscription-id <id>
license-service resend-trial --subscription-id <id> --reason "<support reason>"
license-service revoke-trial --subscription-id <id> --reason "<revocation reason>"
```

`inspect-trial` prints the trial's subscription ID, customer email, tier, status, license ID, expiry, delivery status, and whether it has been revoked. `resend-trial` re-sends the existing trial access without minting a new token or extending its expiry. `revoke-trial` is a durable revocation; a cached CRL response can still validate the license for up to one minute after the revocation is recorded.

## Startup diagnostics

At startup the service logs the entitlement database journal mode, and warns when a file database is not in write-ahead logging mode because another process held it at startup; restart the service once nothing else has the database open. It also warns, naming the subscription IDs, when one customer still holds more than one active trial from before the one-trial rule: only the longest-running trial holds the trial slot, and the others keep running until they expire.

## Feature Mapping

The license service maps commercial tiers to runtime feature flags in
`enterprise/licenseservice`. The Enterprise, Enterprise Eval, and Enterprise Trial tiers must grant:

```text
agents
fleet
```

The runtime gate checks the feature string, not the tier label. Conductor,
fleet-sink, bootstrap, enrollment-token operations, and follower-side conductor
runtime all call the `fleet` gate and fail closed without it.

## Issuance Proof

Run:

```bash
go test -tags enterprise -count=1 ./enterprise/licenseservice ./enterprise/cli ./internal/license ./internal/cli/runtime
```

What this proves:

- Enterprise/Eval/Enterprise Trial tier mapping includes `fleet`.
- Pro/agents-only and Assess-only licenses do not unlock fleet features.
- Missing, malformed, expired, and revoked fleet licenses fail closed.
- Follower-side Conductor runtime tears down on fleet-license loss while the
  free detection path keeps running.

## Customer Install

```bash
pipelock license install "$PIPELOCK_LICENSE_KEY" \
  --path /etc/pipelock/license/license.token
```

What this does: writes the signed license token to the path mounted by the
Conductor or follower deployment.

```bash
pipelock license status
```

What this does: prints the verified tier, features, and expiry. The feature list
must include `fleet` before starting Conductor.

## Negative Checks

No license:

```bash
PIPELOCK_LICENSE_KEY= pipelock conductor serve \
  --storage-dir /var/lib/pipelock/conductor \
  --tls-cert /etc/pipelock/conductor/tls.crt \
  --tls-key /etc/pipelock/conductor/tls.key \
  --client-ca /etc/pipelock/conductor/client-ca.crt \
  --publisher-token-file /etc/pipelock/tokens/publisher \
  --publisher-org org-acme \
  --auditor-token-file /etc/pipelock/tokens/auditor \
  --admin-token-file /etc/pipelock/tokens/admin \
  --auditor-org org-acme \
  --admin-org org-acme
```

Expected result: command exits before binding a listener with a fleet-license
error.

Wrong tier:

```bash
pipelock license status
```

Expected result: features omit `fleet`; Conductor and fleet commands refuse to
start.
