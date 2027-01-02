<!--
Copyright 2026 Josh Waldrep
SPDX-License-Identifier: Apache-2.0
-->

# Conductor: the Pipelock fleet control plane

Conductor is Pipelock's Enterprise control plane for a fleet of Pipelock
instances. It distributes signed policy bundles to follower instances, ingests
and stores their signed evidence for audit, and coordinates fleet-wide
operations — enrollment, remote kill, and policy rollback. It is **General
Availability as of v2.7**, with a shipped operator command surface (publish,
publish dry-run, decision replay, kill/resume, rollback, enroll,
enrollment-token, fleet status, audit query) documented in the
[production runbook](conductor-production-runbook.md).

Conductor preserves Pipelock's capability separation. Followers enforce policy
locally and stay fail-closed on their own; Conductor coordinates distribution,
evidence, and visibility but **holds no agent secrets and does not scan traffic
on behalf of followers**. If a follower loses contact with Conductor it keeps
enforcing the policy it already has — Conductor is not inline for enforcement.

Conductor is Enterprise-tier and only exists in an enterprise build
(`-tags enterprise`). Every Conductor command verifies an Enterprise license
that grants the `fleet` feature and **fails closed before binding a listener or
writing a file** if the entitlement is missing.

> **Scope.** This guide covers what Conductor is, how the planes fit together,
> and how to run each component. For a hands-on local walkthrough (one
> Conductor, one follower, one signed batch, verified offline) see the
> [Conductor dev runbook](conductor-operator-runbook.md); for the full
> production lifecycle (key generation, BYO-PKI, publish, kill/rollback,
> rotation) see the
> [Conductor production runbook](conductor-production-runbook.md). For the full
> protocol and storage design see the
> [Conductor & audit sink design](../specs/pipelock-conductor-audit-sink.md).

## When to use Conductor

Reach for Conductor when you run **more than one** Pipelock instance and need to:

- push one signed policy across the fleet instead of editing each host;
- collect every instance's signed decision evidence into one audit store you can
  query and verify offline;
- hit a fleet-wide kill switch or roll a bad policy bundle back, with a signed,
  time-bounded authorization rather than an ad-hoc SSH loop.

A single Pipelock instance needs none of this — all detection, enforcement, the
kill switch, and the flight recorder are free and work standalone. Conductor
sells **coordination across instances**, not detection.

## Architecture: three planes

Conductor runs three logical planes over one mutually-authenticated (mTLS)
follower API:

| Plane | What it does |
|-------|--------------|
| **Control** | Distributes signed policy bundles to followers; followers verify the signature and pin against a trust roster before applying. |
| **Audit sink** | Ingests signed evidence batches from followers, DLP-scans them before storage, detects sequence forks, and stores them append-only in a per-follower namespace. |
| **Coordination** | Manages follower enrollment, fleet-wide remote-kill state, and policy-bundle rollback authorization. |

A **follower** is an ordinary Pipelock deployment configured with a `conductor:`
block (see [Follower configuration](#follower-configuration)). It authenticates
to Conductor with a client certificate; its identity is derived from the
certificate's SPIFFE URI SAN, **not** from any request field, so a follower
cannot claim to be another.

Every fleet object is namespaced by the tuple **org / fleet / instance**. An
audit signing key is bound to its `org` so a key from one org cannot
authenticate batches for another.

## Licensing and gating

Conductor and the fleet control plane are gated by the `fleet` feature, which
the **Enterprise** tier grants (the time-boxed **Enterprise Eval** and
**Enterprise Trial** tiers grant the same `fleet` feature for 60 days). The gate is binary-enforced and
fail-closed: `pipelock conductor serve`, `pipelock conductor bootstrap`,
`pipelock fleet-sink`, and `pipelock run` with `conductor.enabled: true` all call
the fleet license check at startup and refuse to proceed without a valid
Enterprise license.

Provide the license through the standard sources:

- `PIPELOCK_LICENSE_KEY` — the signed license token (or install it with
  [`pipelock license install`](../cli/license.md));
- `PIPELOCK_LICENSE_PUBLIC_KEY` — required on unofficial/local enterprise builds
  that do not embed the public key;
- `PIPELOCK_LICENSE_CRL_FILE` (or `--license-crl-file`) — an optional signed
  revocation list. Server commands check it at startup. Follower runtimes also
  watch configured license revocation/expiry state: a proven loss tears down the
  Conductor fan-out while free detection keeps running, and config reload cannot
  re-activate Conductor once it is down (restart-only).

See the [tier-gating audit matrix](../security/tier-gating-audit-matrix.md) for
the full entitlement map and the negative (deny) cases.

## Running Conductor (`pipelock conductor serve`)

`conductor serve` binds the follower-facing HTTPS API (TLS 1.3, mandatory client
certificates) plus an optional plain-HTTP probe listener for health, readiness,
and Prometheus metrics.

```bash
pipelock conductor serve \
  --storage-dir /var/lib/pipelock/conductor \
  --tls-cert conductor.crt --tls-key conductor.key \
  --client-ca followers-ca.pem \
  --publisher-token-file publisher.token \
  --publisher-org org-acme \
  --auditor-token-file auditor.token \
  --auditor-org org-acme \
  --admin-token-file admin.token \
  --admin-org org-acme \
  --trusted-audit-key 'id=follower-1,org=org-acme,file=/keys/follower-1.pub'
```

| Flag | Default | Description |
|------|---------|-------------|
| `--listen` | `127.0.0.1:8895` | Address for the Conductor HTTPS follower API. |
| `--probe-listen` | `127.0.0.1:9092` | Plain-HTTP address for health/readiness/metrics probes; empty disables it. |
| `--storage-dir` | (required) | Directory for policy bundles and the audit store. |
| `--conductor-id` | `conductor` | Conductor ID advertised in capabilities. |
| `--follower-trust-domain` | `pipelock.local` | SPIFFE trust domain for follower mTLS identities. |
| `--publisher-token-file` | (required) | File holding the bearer token required to publish policy bundles. Sufficient for a normal publish to a healthy fleet, and **not** sufficient to override a fleet-skew preflight block: `--allow-fleet-skew` is admin-only, so a publish that needs it must present the admin token instead. `pipelock conductor publish` has no separate admin-token flag, so point its own `--publisher-token-file` at the admin token file for that one publish. |
| `--publisher-org` | (required) | Organization scope for the publisher bearer token. |
| `--publisher-fleet` | (optional) | Fleet scope for the publisher bearer token; omit to authorize that publisher across every fleet in `--publisher-org`. |
| `--auditor-token-file` | (required) | File holding the bearer token required to query audit metadata. |
| `--auditor-org` | (required) | Organization scope for the auditor bearer token. |
| `--auditor-fleet` | (optional) | Fleet scope for the auditor bearer token. |
| `--admin-token-file` | (required) | File holding the bearer token required for Conductor admin requests. |
| `--admin-org` | (required) | Organization scope for the admin bearer token. |
| `--admin-fleet` | (optional) | Fleet scope for the admin bearer token. |
| `--audit-retention` | `0` (keep forever) | Duration to keep audit evidence; older batches are pruned at startup. |
| `--trusted-audit-key` | (repeatable) | Trusted follower audit signing key: `id=ID,(inline=HEX_OR_VERSIONED_PUBLIC_KEY\|file=/path),org=ORG[,fleet=FLEET][,instance=INSTANCE][,mldsa=HEX]`. `inline=` accepts a raw 64-hex Ed25519 public key or the versioned `pipelock-ed25519-public-v1` format. Add `mldsa=HEX` to pin the signer's ML-DSA-87 partner public key in hex. `org=` is required for `pipelock conductor serve`. |
| `--trusted-control-key` | (repeatable) | Trusted emergency control key: `id=ID,purpose=(remote-kill-signing\|policy-bundle-rollback),(inline=HEX_OR_VERSIONED_PUBLIC_KEY\|file=/path)[,mldsa=HEX]`. `inline=` accepts a raw 64-hex Ed25519 public key or the versioned `pipelock-ed25519-public-v1` format. Add `mldsa=HEX` to pin the signer's ML-DSA-87 partner public key in hex. |
| `--remote-kill-max-validity` | `72h` | Maximum validity window for published remote-kill messages. |
| `--rollback-max-validity` | `24h` | Maximum validity window for published rollback authorizations. |
| `--license-crl-file` | (optional) | Signed license revocation list; falls back to `PIPELOCK_LICENSE_CRL_FILE`. |
| `--tls-cert` | (required) | TLS server certificate. |
| `--tls-key` | (required) | TLS server private key. |
| `--client-ca` | (required) | Client CA bundle for follower mTLS. |

Operator bearer tokens are read **from files**, never passed as command-line
arguments, so they do not leak into process listings or shell history.

The `--storage-dir` holds the policy-bundle store, the SQLite audit database,
the enrollment roster, and the emergency-controls store. Keep it on durable
storage with restrictive permissions.

## The audit sink (`pipelock fleet-sink`)

The audit sink ingests and stores signed evidence batches. It is the audit-sink
plane of Conductor and can also run as a standalone sink for operators who want
to collect evidence separately from the control plane.

```bash
pipelock fleet-sink \
  --storage-dir /var/lib/pipelock/fleet-sink \
  --trusted-audit-key 'id=follower-1,org=org-acme,file=/keys/follower-1.pub' \
  --tls-cert sink.crt --tls-key sink.key --client-ca followers-ca.pem
```

| Flag | Default | Description |
|------|---------|-------------|
| `--listen` | `127.0.0.1:8894` | Address for the fleet-sink HTTP listener. |
| `--probe-listen` | (empty = disabled) | Plain-HTTP address for health probes; empty disables it. |
| `--storage-dir` | (required) | Directory for the fleet-sink SQLite store. |
| `--trusted-audit-key` | (repeatable) | Trusted follower audit signing key: `id=ID,(inline=HEX_OR_VERSIONED_PUBLIC_KEY\|file=/path)[,org=ORG][,fleet=FLEET][,instance=INSTANCE][,mldsa=HEX]`. `inline=` accepts a raw 64-hex Ed25519 public key or the versioned `pipelock-ed25519-public-v1` format. Add `mldsa=HEX` to pin the signer's ML-DSA-87 partner public key in hex. Omitting `org=` is allowed for `pipelock fleet-sink` and makes the key unrestricted across orgs. |
| `--max-skew` | `60s` | Maximum allowed clock skew on an audit batch. |
| `--tls-cert` | (optional) | TLS server certificate. |
| `--tls-key` | (optional) | TLS server private key. |
| `--client-ca` | (optional) | Client CA bundle for mTLS. |
| `--reader-token-file` | (optional) | Bearer token required for GET requests; required for a non-loopback bind without `--client-ca`. |
| `--license-crl-file` | (optional) | Signed license revocation list; falls back to `PIPELOCK_LICENSE_CRL_FILE`. |

On ingest, the sink validates the batch schema, the follower signature against a
trusted audit key, and the clock skew; **DLP-scans the batch before it touches
disk**; detects sequence forks (a replay or a forked chain for the same
follower); and stores accepted batches append-only, isolated per
org/fleet/instance. Ingest is idempotent per `batch_id`, so a retried delivery
is recorded once.

Audit reads require the full `org`/`fleet`/`instance` namespace tuple and an
auditor (reader) token. The query API, including the per-batch endpoint, returns
metadata-only summaries and deliberately does **not** export raw stored payload
bytes. The local SQLite store is the raw-evidence escrow boundary; treat
`--storage-dir` as sensitive operator-controlled evidence storage.

### Confirming delivery

The follower removes a queued batch after the receiver returns HTTP 202
with a matching batch ID and envelope digest. Both receivers can report
`accepted` or `duplicate`. Conductor returns `envelope_hash`, the sequence
range and the original acceptance time. The standalone sink returns the
same digest as `canonical_hash`. Conductor 2.6 sent no status, so the
follower accepts that older response when every other field matches.

Keep the receiver's JSON response intact. A different success code, a body
over 1 KiB, or a missing, malformed or mismatched acknowledgment leaves
delivery uncertain. The follower retries the original signed batch under
the existing attempt and freshness limits. Check
`pipelock_conductor_audit_deliveries_total{outcome="retry",reason="ack_unconfirmed"}`.
A batch that ends up in the dead-letter directory may already be present
at the receiver. For Conductor, use `pipelock conductor audit query`
with `--org-id`, `--fleet-id`, `--instance-id` and `--batch-id`.
Compare the returned `envelope_hash` with the expected envelope digest
if you have it. An ID alone cannot confirm an exact match. The hash of
an encrypted queue file is not the envelope digest. A missing result
can also mean the receiver no longer retains that batch.

To check which recorded actions and decisions a signed report covers,
[compare a stopped recorder copy with the report](receipt-verification.md#comparing-one-recorder-run-with-a-fleet-report).
Keep the original queue intact, including any unconfirmed batches.

If the connection fails or the follower receives HTTP 502, 503 or 504,
the running follower retries once after one second. It spreads the
remaining attempts across the time left in the default 60-second
freshness window. The scheduled wait between retries is at most
7.5 seconds. The limit stays at ten attempts per batch. Slow uploads,
restarts and clock differences can still leave gaps. If only one
batch gets these errors, later batches can wait behind it for about
a minute with fast failures or more than five minutes if each attempt
times out. Once the worker saves the last failed attempt, it tries the
next batch immediately. The receiver can still refuse late batches.
Other retryable responses and unconfirmed acknowledgments keep their
existing retry timing. The receiver checks freshness on every upload.

If local storage fails after an upload, the running worker retries the
unfinished file operation. It counts a delivery outcome only after the
local operation succeeds. A file can remain in `inflight/` during recovery.
Restore access to the original queue directory and its keys. Leave the
files in place.

Later batches wait until that operation succeeds, except when saving a
retry or refusal fails before replacement with out-of-space (`ENOSPC` or
`EDQUOT`) and no other retained settlement has a non-space error, a
post-rename or post-install directory-sync error, or an unfinished
acknowledgment. In that pre-install out-of-space state, the worker leaves
the batch file in `inflight/` and holds the unsaved retry or drop decision
in memory while claiming later pending batches so a confirmed upload can
delete its file and free space. Restarting before those decisions are saved
drops the unsaved in-memory retry or drop accounting and returns those
`inflight/` files to `pending/` for another upload attempt. A read-only
volume, a non-space queue error, a post-rename or post-install sync error,
an unfinished acknowledgment, or a full volume whose remaining batches can't
be confirmed still stops uploads. These storage errors alone leave the
unresolved gauge at zero. It can stay at one if the worker already set
aside a different record. Make the volume writable or add space.

If the worker gets an I/O error while reading a record, it retries that
record. Later batches can wait indefinitely if the error persists.
Check `pipelock_conductor_audit_queue_errors_total` even if the worker is
running and the directory counts are current. An I/O error reading a
pending or in-flight record prevents the queue from opening on restart and
stops the follower proxy from starting until storage recovers or you
preserve and remove the unreadable file. A read-unavailable I/O error after
`lstat` on a file already in `dead/` doesn't stop startup, though metadata
(`lstat`), directory, missing-key, or authentication failures on `dead/`
files still do.

If the worker cannot read an unfinished record because it is damaged,
fails authentication or is missing, it can set that record aside and
continue with later batches. Check the
[`pipelock_conductor_audit_queue_unresolved` gauge](../metrics.md).
Leave any remaining file in place. During shutdown the worker continues
with later batches until the deadline or another delivery error and reports
the queue as incomplete. The next start checks the remaining files.
It moves a damaged record to `dead/`, but refuses to open the
queue if a record fails authentication or its key is unavailable.

On restart, the follower moves records already marked for terminal refusal
to `dead/`. It returns other interrupted uploads to `pending/` with their
saved retry counts. A crash before the follower saves the outcome can
cause another attempt, even if the receiver already accepted the batch.

After a long outage, the follower still submits batches in queue order.
If the receiver returns HTTP 400 or 422, the worker preserves the batch
in the dead-letter directory. Once that write succeeds, the default
worker moves to the next batch without a retry delay. The receiver
still checks every batch. The status alone cannot establish why it
refused one. Keep the clocks synchronized. A large clock difference
can cause even new batches to fall outside the freshness window.
Network errors and retryable responses still back off.

## ML-DSA certificates for private TLS

Use a Pipelock binary built with Go 1.27 or later on both sides of the connection. Issue the CA and both peer certificates with ML-DSA-87. For example, on the machine that holds the private CA key, run:

```bash
pipelock tls init --key-type ml-dsa-87 --out ./fleet-ca
pipelock tls issue --key-type ml-dsa-87 --ca ./fleet-ca/ca.pem --ca-key ./fleet-ca/ca-key.pem \
  --out ./conductor --dns conductor.vendor.example --validity 24h
pipelock tls issue --key-type ml-dsa-87 --ca ./fleet-ca/ca.pem --ca-key ./fleet-ca/ca-key.pem \
  --out ./follower --client-uri spiffe://pipelock.local/orgs/example/fleets/fleet-a/instances/node-a/environments/prod --validity 24h
```

The trust domain in `--client-uri` has to match `conductor serve --follower-trust-domain`, which defaults to `pipelock.local`. `--ca` has to be a self-signed root.

Install each peer's `cert.pem` and `key.pem` on that peer. Pin only the dedicated ML-DSA CA certificate in the Conductor and fleet sink client trust bundles and in the Conductor server trust bundles on clients. Pipelock refuses classical keys in a chain verified against an ML-DSA anchor on these connections. A bundle that still contains a classical trust anchor can accept a classical chain. Keep the CA private key on the issuing machine.

Go 1.26 builds refuse ML-DSA certificate issuance before writing files. TLS key exchange and certificate authentication are separate. The hybrid TLS key exchange doesn't turn ECDSA certificates into ML-DSA identities.

TLS interception uses ECDSA P-256. Chrome documents ML-DSA support for private hierarchies starting in Chrome 150, and Firefox documents private-PKI support. Interception has to work with the actual browsers and agent runtimes connecting to it. [Go TLS release notes](https://go.dev/doc/go1.27#crypto/tls) · [Chrome private PKI testing](https://googlechrome.github.io/chromerootprogram/cqrp/testing/) · [Firefox deployment update](https://blog.mozilla.org/en/mozilla/post-quantum-transition/)

## Trying it locally (`pipelock conductor bootstrap`)

`conductor bootstrap` stands up a complete local dev fleet end to end: it
generates a CA, server and client certificates (with SPIFFE URI SANs), audit
keys, a trust roster, a license, and operator tokens; runs one Conductor and one
follower in-process; enrolls the follower over mTLS; has it sign one audit
batch and checks the returned ID and envelope digest against that upload.
It also exercises the signed kill and resume controls. It queries the stored digest for the same follower and batch, then verifies the local signature offline.

```bash
pipelock conductor bootstrap --dir /var/lib/pipelock/dev-fleet
```

| Flag | Default | Description |
|------|---------|-------------|
| `--dir` | (required) | Directory to write the dev-fleet material into. |
| `--trust-domain` | `pipelock.local` | SPIFFE trust domain for fleet identities. |
| `--org` | `org-local` | Fleet org ID. |
| `--fleet` | `dev` | Fleet ID. |
| `--instance` | `follower-1` | Follower instance ID. |
| `--env` | `dev` | Follower environment. |
| `--conductor-id` | `conductor-local` | Conductor ID. |
| `--listen-host` | `127.0.0.1` | Loopback host for the listener and certificate SAN. |
| `--conductor-port` | `8895` | Conductor port baked into the follower config. |
| `--validity` | `90 days` | Validity window for the generated CA, certificates, and license. |
| `--tls-key-type` | `ecdsa-p256` | Key type for the bootstrap CA and both peers. Choose `ml-dsa-87` on a Go 1.27 or later build. |
| `--force` | `false` | Regenerate material with the same TLS key type if a complete prior bootstrap is present. |
| `--skip-proof` | `false` | Generate material without running the live round-trip proof. |
| `--license-crl-file` | (optional) | Signed license revocation list; falls back to `PIPELOCK_LICENSE_CRL_FILE`. |

To exercise the proof with ML-DSA mTLS, run `pipelock conductor bootstrap --dir /var/lib/pipelock/dev-fleet-mldsa --tls-key-type ml-dsa-87`. Go 1.26 builds refuse that option before writing material. Use the same type on subsequent invocations, including with `--force`. Choose a new directory to change the TLS key type. Earlier bootstrap manifests without a type describe ECDSA P-256 material.

Bootstrap is for evaluation and local validation, not production. Use a private
directory under a non-world-writable parent — follower config validation rejects
world-writable ancestors, so avoid a shared `/tmp` path. The
[operator runbook](conductor-operator-runbook.md) walks the full sequence.

## Follower configuration

A follower is a standard Pipelock instance with a `conductor:` block. Pipelock
parses the block in any build but **refuses to run with `conductor.enabled: true`
unless it is an enterprise build with the `fleet` entitlement**.

```yaml
# pipelock-enterprise-skip-id: conductor-follower-guide
conductor:
  enabled: true
  conductor_url: https://conductor.example.internal:8895
  org_id: org-vendor
  fleet_id: prod
  instance_id: edge-01
  labels:
    ring: canary
    region: us-east
  trust_roster_path: /etc/pipelock/trust-roster.json
  # EXAMPLE ONLY: replace this with the deployed trust-root hash; do not deploy this value.
  trust_roster_root_fingerprint: sha256:e7064a5e10402f71d33b8629c63ae81e2fdf528594577a8ffa5febf0fa48c9ee
  server_ca_file: /etc/pipelock/conductor-ca.pem
  client_cert_path: /etc/pipelock/follower.crt
  client_key_path: /etc/pipelock/follower.key
  bundle_cache_dir: /var/lib/pipelock/bundles
  durable_audit_queue_dir: /var/lib/pipelock/audit-queue
  # Optional. Set it to encrypt the durable audit queue at rest (AES-GCM). When
  # unset, the queue runs unencrypted and the proxy warns at startup.
  durable_audit_queue_keyring: /etc/pipelock/secrets/audit-queue-keyring.json
  audit_signing_key_id: edge-01-audit
  recorder_key_id: edge-01-recorder
  poll_interval: 30s
  honor_remote_kill_switch: true

flight_recorder:
  enabled: true
  dir: /var/lib/pipelock/recorder/evidence
  sign_checkpoints: true
  signing_key_path: /etc/pipelock/recorder.key
```

Startup also needs a writable `flight_recorder.dir`. Give each follower
its own recorder directory and queue. To retain local evidence across
restarts and pod replacement, put both on persistent storage. Enroll the
recorder's public key under the configured `audit_signing_key_id` (here
`edge-01-audit`). Keep the private key on the follower.

When `conductor.enabled: true`, validation requires:

- the **flight recorder enabled and signing checkpoints** with a configured
  `signing_key_path` — a follower must produce signed evidence to participate;
- a non-empty `trust_roster_root_fingerprint`;
- all identity fields (`org_id`, `fleet_id`, `instance_id`, `audit_signing_key_id`,
  `recorder_key_id`) matching the canonical identifier pattern;
- all file paths absolute.

`labels` (optional) are the follower's self-declared audience labels. The leader
targets policy bundles, rollback authorizations, and remote-kill messages at a
subset of followers by label selector — for example `audience: {labels: {ring:
canary}}` reaches only followers whose `conductor.labels` contains `ring:
canary`. A follower accepts a label-scoped message only when **every** audience
label key matches its own labels; a follower with no labels (or a different
value) is not in the audience and the message is withheld (audience mismatch,
fail closed). Labels are restart-only like the rest of the conductor block —
changing them takes effect on restart, not via hot reload. Each key and value
must be a non-empty identifier (letters, digits, `_`, `-`, `.`, not leading
punctuation); keys are `<= 128` bytes and values are `<= 256` bytes. Empty keys
or values are rejected at startup so an ambiguous label can never broaden which
followers accept a message.

`honor_remote_kill_switch` (default `true`) opts the follower into the
fleet-wide kill signal. `stale_policy.strict_deny_all` is the **enforced**
fail-closed stale-bundle behavior: a follower re-evaluates its active bundle each
poll interval and, once that bundle is missing, unreadable, or past its grace
window, engages an independent `conductor_stale` kill switch source that **denies
all traffic across every transport** (forward, CONNECT, WebSocket, MCP) until a
fresh in-grace bundle applies. The `conductor_stale` source is OR-composed and
independent of the remote-kill source — clearing one does not clear the other.
Under `continue_last_known_good` the follower instead keeps serving its last
applied bundle (an expired bundle still never applies, because a bundle's
validity window is checked at apply time). A few other fields
(`created_skew_seconds`, `max_min_version_*_skew`, `max_capability_threshold`,
`emergency_stream`) are validated but reserved. See the
[configuration reference](../configuration.md#conductor-follower-v27-enterprise)
for the full field list.

### Audit batches and recorder sessions

The follower builds batches from the signed checkpoints it observes.
Each recorder session has its own checkpoint sequence. Keep all the
chains and the signed group manifests together for offline verification.

With Conductor audit delivery attached, the recorder can checkpoint before
`flight_recorder.checkpoint_interval`. It targets 768 KiB of JSONL per
batch, including the checkpoint. This leaves room for base64 encoding and
the signed envelope under the standalone sink's 1,152 KiB request limit.

The recorder never splits an entry. Each entry and its checkpoint must
fit Conductor's 1 MiB raw payload limit. The standalone sink can
reject that same batch with HTTP 413 if the encoded request is too large.
Above the raw limit the span stays in the local recorder. The follower
counts that failed export in
`pipelock_conductor_audit_deliveries_total{outcome="drop",reason="payload_too_large"}`.
The next queued batch reports dropped action receipts only. Check the local
chain for other records, including decisions. An empty queue alone can't tell
you which records the receiver has.

With multiple receipt chains, two sessions can use the same sequence numbers.
The receiver reads the session from the validated entries in each v2 batch.
Run Conductor or the standalone sink at 3.8 or later before you set
`flight_recorder.receipt_chains` above `1`. Earlier receivers treat the
overlapping sequence numbers as a fork and reject the batch.

The producer tracks up to 1,024 recorder namespaces at once. Each v2
session uses one slot. After single-chain recovery switches to a fresh
run, the producer releases the old slot before processing the next entry.
A failed sync alone keeps the slot. At the limit, the producer keeps exporting
known sessions and drops entries from new sessions. Check
`pipelock_conductor_audit_deliveries_total{outcome="drop",reason="namespace_capacity"}`
and inspect the local files for records missing from the export.

A batch covers only the entries the follower observed. It can't prove a
complete group or account for earlier records.

### What the drop count covers

The `drop` outcome of `pipelock_conductor_audit_deliveries_total` counts
events. A full producer channel can drop a single entry. An oversized
payload can prevent a whole span from entering the queue. Each counts
as one event, even if the entry or span contains no action receipts.

The producer counts action receipts it drops before enqueue across all
sessions on the follower. It signs the count with the next batch and
subtracts that count once the batch enters the queue. If the receiver
never gets that batch, it misses the count too.

The worker records a `drop` event after it moves a batch to `dead/` for a
terminal refusal or exhausted retries. A stop between those steps can
leave no event. Restarting doesn't reconstruct earlier events. Later
batches don't count those actions as lost. Moving a truncated queue file
to `dead/` changes neither the event count nor the signed count. Check
the files and the last sample of `pipelock_conductor_audit_queue_dead`.

If an encrypted record fails authentication when the worker claims it,
it stays in `inflight/` without a `drop` event. A missing decryption key
or failed authentication blocks startup even for a record already
in `dead/`. Preserve `pending/`, `inflight/` and `dead/`. Check the
[queue keyring](conductor-production-runbook.md#5-enroll-followers).
Even with the correct key, a damaged file can fail authentication.

When a storage sync fails or a reload retires a damaged run, the recorder
tells the producer which session lost its open span. The next batch that
follows that notice includes the buffered actions the producer saw in
that span. It excludes the unconfirmed write. With multiple chains, a
healthy chain can carry the count while the failed chain waits for restart.

A queued batch doesn't prove the local files survived a machine failure.
The recorder can flush buffered entries to a file before the operating
system syncs them to storage. Pending counts can disappear on restart
or when the producer stops. Compare the local records with the retained
batches before attributing a gap to a particular session.

## PKI and trust model

Conductor's trust is rooted in deployment-provided PKI, not in the binary:

- **Follower mTLS.** Followers present a client certificate signed by the
  `--client-ca` bundle; their fleet identity is the certificate's SPIFFE URI SAN
  under the `--follower-trust-domain`. Conductor requires TLS 1.3 and verifies
  the client certificate on every request.
- **Audit signing keys** (`--trusted-audit-key`) verify the signature on each
  evidence batch. `pipelock conductor serve` requires an `org=` binding so a
  key from one org cannot authenticate batches for another; `pipelock
  fleet-sink` allows omitting `org=`, which intentionally makes that key
  unrestricted across orgs.
- **Emergency control keys** (`--trusted-control-key`) are purpose-scoped
  (`remote-kill-signing` or `policy-bundle-rollback`); a key signed for one
  purpose is rejected for the other.
- **Operator tokens** (publisher/auditor/admin/reader) authorize the
  human-driven HTTP roles and are read from files.

Pipelock enforces the verification and the fail-closed gates; **you** supply and
protect the certificates, keys, and tokens. Treat the CA keys, audit/control
signing keys, and operator tokens as deployment secrets.

### Dual signatures with ML-DSA-87

A Conductor signer can have a pinned ML-DSA-87 partner. The signer sends two proofs in the existing `signatures` array under the same signer ID. One proof uses Ed25519 and the other uses `ml-dsa-87`. Both cover the same canonical message with a separate ML-DSA context for each message type. A verifier with a partner pin requires both proofs. Each pair counts as one signer, and a shared key can't satisfy two places in a threshold. An unpinned partner proof adds no trust.

This applies to policy bundles, remote kill and resume, rollback, stream switches, follower applied-state heartbeats, and audit batches. Enrollment uses a one-shot bearer token and registers the follower's audit public keys. Recorder checkpoint signatures and fleet-report receipt signatures have their own formats and key settings.

Upgrade every verifier before emitting dual proofs. Older verifiers that support Ed25519 alone reject the new algorithm in `signatures`. Once the upgraded fleet accepts dual-signed artifacts, refresh any active cached policy and persisted emergency decision that must survive restart. Then roll out the pins. New dev bootstrap material includes partners by default. Existing fleets use their current signatures until the operator provisions and pins partners. Follow the [production rollout and key inventory](conductor-production-runbook.md#roll-out-ml-dsa-87-partners).

## Emergency controls

Conductor can publish two kinds of signed, time-bounded authorization to the
fleet:

- **Remote kill** — a fleet-wide stop signal. Followers that set
  `honor_remote_kill_switch: true` act on it. Conductor rejects a remote-kill
  message whose validity window exceeds `--remote-kill-max-validity`
  (default `72h`).
- **Policy-bundle rollback** — authorization to revert to a prior signed bundle.
  Conductor rejects a rollback whose window exceeds `--rollback-max-validity`
  (default `24h`).

Both are signed with a purpose-scoped control key, so an operator cannot reuse a
rollback key to issue a kill (or vice versa).

The publish, remote-kill, and rollback CLIs also expose `--dry-run`. Dry-runs
send the signed action to read-only evaluation endpoints, not the mutating
publish endpoints, so an older Conductor that lacks evaluation support fails
closed instead of applying the action. Decision replay can use an exact signed
bundle artifact with `--bundle-artifact`; rebuilding from publish inputs is a
hypothetical replay because new timestamps and signatures create a different
artifact.

## Evidence and verification

The [flight recorder](flight-recorder.md) writes signed evidence locally.
Keep the original recorder files and independently trusted public keys.
Use [`pipelock verify-receipt`](receipt-verification.md) to check the local
recording, including group openings and closes. The receiver database is
not a recorder directory. The audit query returns metadata for retained
batches. With a positive `conductor serve --audit-retention`, Conductor
prunes older batches at startup. The default of zero disables that pruning.

## Deployment notes

- **Binary-enforced vs deployment-provided.** Pipelock enforces the license
  gate, mTLS client-cert verification, signature and skew checks, fork
  detection, fail-closed validation, and the validity-window caps. The PKI
  (CAs, certificates, SPIFFE identities), the network reachability between
  followers and Conductor, and the protection of keys and tokens are yours to
  provide and operate.
- **Followers enforce locally, and fail closed when policy goes stale.** Conductor
  distributes and collects; it is not in the data path. A bundle's validity window
  is checked when the bundle is verified and applied, so an expired bundle never
  applies. Under `stale_policy.strict_deny_all` (the default), a follower that
  loses contact with Conductor past the grace window engages an independent
  `conductor_stale` kill switch source and **denies all traffic** until a fresh
  in-grace bundle applies; on proven license revocation or expiry, teardown under
  a strict policy engages that same fail-closed source before the enforcer stops,
  closing the teardown window. Under `continue_last_known_good` the follower keeps
  serving its last applied bundle instead (see
  [Follower configuration](#follower-configuration)).
- **Policy-hash-moving upgrades stay inspectable.** A stored bundle may carry a
  signed policy hash that this newer binary cannot recompute because the config
  schema changed. Startup, offline inspect, and repair tolerate that only after
  signature verification and report it as `unknown_unverified` rather than
  describing the hash as reproduced. The Prometheus gauge
  `pipelock_conductor_policy_bundle_policy_hash_status_count` reports
  `current`, `known_legacy`, and `unknown_unverified` counts from the store load;
  alert on nonzero `unknown_unverified` and inspect the bundle history before
  publishing new policy.
- **Kubernetes-owned state files may be group-readable or group-writable.**
  Pipelock-owned Conductor state accepts group bits when the group belongs to
  the process, which matches Kubernetes `fsGroup` volume behavior across
  restarts. Operator-supplied credentials and private keys keep the stricter
  permission policy.
- **Capability separation holds.** Conductor never receives agent secrets and
  never scans traffic for a follower.

## See also

- [Conductor operator runbook](conductor-operator-runbook.md) — hands-on local
  fleet walkthrough and verification.
- [Conductor & audit sink design](../specs/pipelock-conductor-audit-sink.md) —
  protocol, storage, and threat model.
- [`pipelock license`](../cli/license.md) — install and check the Enterprise
  license that unlocks the fleet feature.
- [Tier-gating audit matrix](../security/tier-gating-audit-matrix.md) — the full
  entitlement map and deny cases.
- [Receipt verification](receipt-verification.md) — verify follower evidence
  offline.
- [Compare a recorder run with a signed fleet report](receipt-verification.md#comparing-one-recorder-run-with-a-fleet-report)
  after an outage. Current delivery status can't account for earlier records.
