<!--
Copyright 2026 Josh Waldrep
SPDX-License-Identifier: Apache-2.0
-->

# Conductor Production Operator Runbook

This runbook walks the **full production lifecycle** of a [Conductor](conductor.md)
fleet with shipped Pipelock CLIs and a documented bring-your-own-PKI recipe — no
custom Go and no hand-rolled OpenSSL beyond the PKI choice you make. It is the
operational counterpart to the [local dev walkthrough](conductor-operator-runbook.md)
(which proves the round trip in-process with `conductor bootstrap`) and the
[Kubernetes deployment guide](kubernetes-enterprise-deployment.md) (which covers
the Helm topology). Read those first for context; this guide is the operator
*workflow* around a real fleet.

Everything here is Enterprise-tier. Every server command verifies a license
granting the `fleet` feature and **fails closed** before binding a listener or
writing a file. A follower running `pipelock run` with `conductor.enabled: true`
also requires a license granting the `fleet` feature and fails closed before
binding a listener. See [`pipelock license`](../cli/license.md).

> **Build note.** Conductor exists only in an enterprise build (`-tags
> enterprise`). The commands below assume a `pipelock` binary built with that
> tag. On an unofficial/local enterprise build, also set
> `PIPELOCK_LICENSE_PUBLIC_KEY` so license verification can run.

## Lifecycle at a glance

| Stage | Command(s) | Status |
|-------|-----------|--------|
| 1. Generate fleet keys | `pipelock signing key generate --purpose …` | **Shipped** |
| 2. Build the trust roster | `pipelock signing roster build` | **Shipped** |
| 3. Provision PKI (BYO) | cert-manager recipe (below) | **Shipped (recipe)** |
| 4. Deploy Conductor + sink | `pipelock conductor serve` / `pipelock fleet-sink` + Helm | **Shipped** |
| 5. Enroll followers | `enrollment_token_path` auto-enroll or `pipelock conductor enroll` | **Shipped** |
| 6. Publish a policy | `pipelock conductor publish` | **Shipped** |
| 7. Retarget a follower stream | `pipelock conductor publish --stream-switch-*` | **Shipped** |
| 8. Kill / resume the fleet | `pipelock conductor kill` / `resume` | **Shipped** |
| 9. Roll back a bad bundle | `pipelock conductor rollback` | **Shipped** |
| 10. Recover follower bundle state | `pipelock conductor follower reset-bundle-state` | **Shipped** |
| 10b. Recover follower replay state | `pipelock conductor follower reset-replay-state` | **Shipped** |
| 11. Mint enrollment tokens | `pipelock conductor enrollment-token mint` | **Shipped** |
| 12. Fleet status / followers | `pipelock conductor fleet status` / `followers` | **Shipped** |
| 13. Check receipt delivery | `pipelock conductor fleet convergence` | **Shipped** |
| 14. Remove / decommission followers | `pipelock conductor follower remove` | **Shipped** |
| 15. Back up / restore Conductor state | `pipelock conductor store backup` / `restore` | **Shipped** |
| 16. Query the audit sink | `pipelock conductor audit query` | **Shipped** |
| 17. Rotate certs and keys | cert-manager + process restarts and signer enrollment | **Operator procedure** |

Every stage uses a shipped CLI; the full lifecycle runs without hand-rolled Go or
OpenSSL beyond the documented bring-your-own-PKI choice. For the on-wire request
shapes behind each command, see the
[audit-sink design](../specs/pipelock-conductor-audit-sink.md).

## 0. License gate

Provision the Enterprise license first; every later command needs it.

```bash
# Install the signed Enterprise license token where pipelock reads it at startup.
# The token is the positional argument; --path is where it is written.
pipelock license install "$PIPELOCK_LICENSE_KEY" --path /etc/pipelock/license/license.token

# Confirm it verifies and grants the fleet feature.
pipelock license status
```

`pipelock license status` prints the tier, the granted features (look for
`fleet`), and the expiry. If the fleet feature is absent, the server commands
below refuse to start.

## 1. Generate the fleet keys

Use `pipelock signing key generate` for deployment signing keys. It writes a
`0600` JSON keypair and prints the fingerprint. Generate each approver's key
on that approver's machine. The follower recorder uses a separate keystore.

```bash
mkdir -p /etc/pipelock/fleet-keys && chmod 700 /etc/pipelock/fleet-keys

# Deployment-local trust root — signs the roster that followers pin.
pipelock signing key generate --purpose roster-root \
  --out /etc/pipelock/fleet-keys/fleet-root.json --id fleet-root

# Policy-bundle signing — signs every published policy bundle.
pipelock signing key generate --purpose policy-bundle-signing \
  --out /etc/pipelock/fleet-keys/policy-signing.json --id policy-primary

# Remote-kill signing — each approver holds one distinct threshold key.
pipelock signing key generate --purpose remote-kill-signing \
  --out /etc/pipelock/fleet-keys/kill-approver-1.json --id kill-approver-1

pipelock signing key generate --purpose remote-kill-signing \
  --out /etc/pipelock/fleet-keys/kill-approver-2.json --id kill-approver-2

# Policy-bundle rollback — signs rollback authorizations. THRESHOLD key.
pipelock signing key generate --purpose policy-bundle-rollback \
  --out /etc/pipelock/fleet-keys/rollback-approver-1.json --id rollback-approver-1
```

**Threshold keys.** Rollback, remote-kill, and trust-root-rotation are
*threshold* roles: an authorization should require M independent approvers, not
one. Generate one key file **per approver** on **separate operator machines** and
configure the Conductor control plane to require the fleet threshold. Never
deploy a single rollback or kill key as a one-signer authority. (The keygen
command prints a `threshold: required` advisory line for these purposes on a
build that carries the conductor-keygen help update.)

> **Reserved purposes.** `trust-root-rotation` and `enrollment-token-signing`
> are wire-stable purpose bindings, but no shipped operator workflow consumes
> them yet. You can generate them, but nothing reads them until the trust-root
> rotation and enrollment-token signing workflows ship.

On each follower, generate its recorder key once.

```bash
pipelock keygen edge-01-recorder
```

Mount the private key only on the follower at `flight_recorder.signing_key_path`.
Copy the public file printed by `keygen` to the trusted audit key location on
each receiver after checking its origin. The example uses
`/etc/pipelock/keys/edge-01-recorder.pub`. Keep an independently trusted copy
for offline verification.

The follower uses the same private key for its checkpoints, audit batches
and signed applied state. `recorder_key_id` and `audit_signing_key_id` are
labels. Both default to `instance_id`, in this example `edge-01`. If you
set an audit key ID explicitly, use it consistently for enrollment, static
trust and fleet reports. Choose distinct audit IDs for different signing
keys. The static resolver rejects repeated IDs even across followers.

### Roll out ML-DSA-87 partners

1. Upgrade the Conductor, followers, standalone audit sinks, and offline batch-verification tools. Older verifiers that support Ed25519 alone reject the new proof algorithm. Keep the classical artifacts and pins in place during this step.
2. Generate one partner per signer with `pipelock signing key generate-mldsa --purpose PURPOSE --out PATH`. Use the same purpose as the Ed25519 key. Keep each private pair with its owner and record its public keys together. The command prints the ML-DSA public key in hex.
3. Enable dual proofs on the upgraded signers. Use `--mldsa-signing-key PATH` for policy publish, `--mldsa-signing-key KEY_ID=PATH` once per participating kill, resume, or rollback signer, and `--stream-switch-mldsa-signing-key KEY_ID=PATH` for stream-switch approvers. Set `conductor.audit_mldsa_signing_key_path` on the follower. Drain old audit batches before pinning the audit partner. Publish a dual-signed current policy and confirm every follower has applied it. For one-step rollback, publish a second and confirm it the same way; otherwise rollback to the classical-only bundle is refused once pinned. Refresh persisted kill or resume records with fresh counters before requiring the corresponding partner on a follower. A cached classical-only record for a newly pinned signer fails signature verification on restart or rollback.
4. Build and verify the dual-signed roster. Pass `--mldsa-root-key PATH` to `signing roster build`, and add `mldsa=HEX` to each participating `--include`. Verify with both `--root-fingerprint` and `--mldsa-root-public-key HEX`. Distribute the roster and the independently confirmed root pins to each follower. Set `conductor.trust_roster_root_mldsa_public_key` alongside the existing fingerprint. Add `mldsa=HEX` to the corresponding `--trusted-control-key` on the leader and to static `--trusted-audit-key` specs on the leader, audit sink, or offline fleet-report command. For manual enrollment use `conductor enroll --audit-mldsa-key-file PATH` alongside the audit key. Auto-enrollment registers the partner from the follower config. For an already enrolled follower, use the [audit key rotation procedure](#17-rotate-certs-and-keys) and enroll the pair under a new audit signer ID.
5. Restart each changed component. Check fresh policy, kill/resume, and audit delivery using the pins. Conductor settings are restart-only and an attempted pin or signer-path removal on reload is logged. Once a follower authenticates a dual roster, it records the ML-DSA requirement in `bundle_cache_dir/.pipelock-state/roster-trust-floor.json`. Preserve that file across bundle resets, restarts, and recovery. It rejects a roster that reintroduces a previously paired signer ID or classical key for the same purpose without a partner.

If contract lock reads the same roster, set its own root pin before you distribute the dual-signed roster. See [activate with Ed25519 and ML-DSA-87](learn-and-lock.md#activate-with-ed25519-and-ml-dsa-87).

| Key purpose | Private partner lives with | Verifier trust |
|---|---|---|
| `roster-root` | Offline roster root | Follower config pin and `signing roster verify --mldsa-root-public-key` |
| `recovery-root` | Offline recovery root | `signing recovery verify --mldsa-root-public-key` |
| `policy-bundle-signing` | Policy publisher | Signed roster |
| `remote-kill-signing` | Each kill or resume approver | Signed roster and leader control-key flag |
| `policy-bundle-rollback` | Each rollback or stream-switch approver | Signed roster and leader control-key flag for rollback |
| `audit-batch-signing` | Follower | Enrollment, static audit-key flags, and `mldsa_public_key` in retained batch approvals |

For a root rotation, prepare a JSON transition body with `schema_version`, `root_kind`, `old_fingerprint`, `new_fingerprint`, `effective_at`, and `reason`. Use `signing transition sign --body PATH --out PATH` with the old and new `--old-signing-key` and `--new-signing-key` files and their `--old-mldsa-signing-key` and `--new-mldsa-signing-key` partners. Verify with the current Ed25519 pin and both ML-DSA pins (`--old-mldsa-public-key` and `--new-mldsa-public-key`) before updating trust. The old root signs the replacement partner's public key as part of the transition body.

For recovery, prepare a JSON authorization body with `schema_version`, `target_roster_hash`, `issued_at`, `expires_at`, `operator_identity`, and `reason`. Use `signing recovery sign --body PATH --out PATH --signing-key PATH --mldsa-signing-key PATH`. Verify with the independently recorded recovery pins and `--expected-target-roster-hash` before installing the replacement roster and its pins. A recovery authorization is valid for at most one hour.

If an active `policy-bundle-signing` or `remote-kill-signing` key pair is lost or compromised and immediately revoked (`status=revoked`) before followers receive replacement artifacts, cached local state signed by the revoked key fails verification on restart. Publish a fresh policy bundle (or a fresh remote-kill/resume decision) signed by the active replacement key(s) on Conductor, then run dry-run followed by `--confirm` on each affected follower:

- `pipelock conductor follower reset-bundle-state --state-dir <conductor.bundle_cache_dir> --confirm` to clear cached policy-bundle state (preserves `roster-trust-floor.json`).
- `pipelock conductor follower reset-replay-state --state-dir <conductor.bundle_cache_dir> --confirm` to reset persisted remote-kill replay state.

Restart the follower afterward so it re-fetches and verifies the authoritative state from Conductor.

## 2. Build the signed trust roster

Followers pin a **trust roster** — a signed list of which public keys are
trusted for which purpose — by its root fingerprint. Build it from the root key
and the public halves of the signing keys:

```bash
pipelock signing roster build \
  --root /etc/pipelock/fleet-keys/fleet-root.json \
  --include id=policy-primary,key=/etc/pipelock/fleet-keys/policy-signing.json,purpose=policy-bundle-signing,role=publisher \
  --include id=kill-approver-1,key=/etc/pipelock/fleet-keys/kill-approver-1.json,purpose=remote-kill-signing,role=kill-approver \
  --include id=kill-approver-2,key=/etc/pipelock/fleet-keys/kill-approver-2.json,purpose=remote-kill-signing,role=kill-approver \
  --include id=rollback-approver-1,key=/etc/pipelock/fleet-keys/rollback-approver-1.json,purpose=policy-bundle-rollback,role=rollback-approver \
  --data-class internal \
  --out /etc/pipelock/fleet-keys/trust-roster.json

# Confirm the roster signature and capture the root fingerprint to pin.
pipelock signing roster verify \
  --path /etc/pipelock/fleet-keys/trust-roster.json \
  --root-fingerprint sha256:<root-fingerprint-from-step-1>
```

`roster build` validates each local JSON keypair, including its purpose and
the match between the public and private halves. For a key held elsewhere,
use the verified versioned public file for `--include` and confirm its
purpose with the owner. Keep private keys with their owners. A raw hex
export cannot serve as a roster include. Distribute `trust-roster.json` plus
the **root fingerprint** to every follower (`conductor.trust_roster_path` and
`conductor.trust_roster_root_fingerprint`). The fingerprint pin is what makes a
swapped roster fail closed.

## 3. Provision PKI (bring-your-own, cert-manager recipe)

Conductor's mTLS is rooted in **deployment-provided PKI**, not the binary. The
fleet CA signs two kinds of certificate:

- the **Conductor server cert** (DNS + IP SANs the followers reach it on);
- a **per-follower client cert** whose **SPIFFE URI SAN is the follower's fleet
  identity** — Conductor derives org/fleet/instance/environment from that URI,
  never from a request field, so a follower cannot impersonate another.

For Pipelock peers built with Go 1.27 or later, see [ML-DSA certificates for private TLS](conductor.md#ml-dsa-certificates-for-private-tls).

The proven recipe uses cert-manager with a CA `ClusterIssuer`. Generate the CA
keypair once with your PKI tooling, store it in a Secret in the cert-manager
namespace, and reference it:

```yaml
# Fleet CA issuer. Signs BOTH the server cert and every follower client cert.
apiVersion: cert-manager.io/v1
kind: ClusterIssuer
metadata:
  name: conductor-fleet-ca
spec:
  ca:
    secretName: conductor-fleet-ca   # CA keypair Secret (cert-manager namespace)
```

```yaml
# Conductor server cert, auto-renewed. SANs cover the in-cluster Service DNS and
# every node IP a follower might reach the leader on (e.g. via NodePort).
apiVersion: cert-manager.io/v1
kind: Certificate
metadata:
  name: conductor-server
  namespace: pipelock-control
spec:
  secretName: conductor-server-tls   # tls.crt / tls.key
  duration: 2160h                     # 90d
  renewBefore: 360h                   # 15d — renews well before expiry
  privateKey:
    algorithm: ECDSA
    size: 256
  usages:
    - server auth
  dnsNames:
    - conductor.pipelock-control.svc.cluster.local
    - conductor.pipelock-control.svc
  ipAddresses:
    - 127.0.0.1
    # - <node IPs here if followers reach the leader off-cluster via NodePort>
  issuerRef:
    name: conductor-fleet-ca
    kind: ClusterIssuer
    group: cert-manager.io
```

```yaml
# Per-follower client cert. The SPIFFE URI SAN IS the follower's fleet identity.
apiVersion: cert-manager.io/v1
kind: Certificate
metadata:
  name: follower-edge-01-client
  namespace: pipelock
spec:
  secretName: follower-edge-01-client   # tls.crt / tls.key
  duration: 2160h
  renewBefore: 360h
  privateKey:
    algorithm: ECDSA
    size: 256
  usages:
    - client auth
  uris:
    - spiffe://pipelock.local/orgs/org-acme/fleets/prod/instances/edge-01/environments/prod
  issuerRef:
    name: conductor-fleet-ca
    kind: ClusterIssuer
    group: cert-manager.io
```

Issue one client `Certificate` per follower with a distinct SPIFFE URI. The
`--follower-trust-domain` on `conductor serve` (default `pipelock.local`) must
match the trust domain in these URIs. With `renewBefore`, cert-manager can
renew a certificate before expiry. The running processes still use the
certificate and trust roots loaded at startup. Plan time for the
[restart and verification procedure](#17-rotate-certs-and-keys).

> **Off-cluster followers.** A follower running outside Kubernetes (a bare-metal
> host) reaches the leader via a NodePort Service with
> `externalTrafficPolicy: Local`; add the node IPs it dials to the server cert
> `ipAddresses`. Its client cert is issued the same way — a `Certificate` with
> its own SPIFFE URI — and mounted on the host.

Don't want cert-manager? Any PKI that produces a CA, a server cert with the
right SANs, and per-follower client certs with SPIFFE URI SANs works. The binary
verifies the chain and the SPIFFE identity; **you** own the CA keys and renewal.

## 4. Deploy Conductor and the audit sink

Keep deployment keypairs with their owners. Each approver can export the public
half for the control plane. Use absolute paths and repeat for each key.

```bash
pipelock signing key export-public \
  --key /etc/pipelock/fleet-keys/kill-approver-1.json \
  --out /etc/pipelock/fleet-keys/kill-approver-1.hex
```

Install only the verified public exports on the server. The command below
reads operator tokens from files. It uses the recorder public file for
audit trust and each approver's exported public hex for control trust.

```bash
pipelock conductor serve \
  --listen 0.0.0.0:8895 \
  --probe-listen 0.0.0.0:9092 \
  --storage-dir /var/lib/pipelock/conductor \
  --conductor-id conductor-prod \
  --follower-trust-domain pipelock.local \
  --tls-cert /etc/pipelock/conductor/tls/server/tls.crt \
  --tls-key /etc/pipelock/conductor/tls/server/tls.key \
  --client-ca /etc/pipelock/conductor/tls/client-ca/ca.crt \
  --publisher-token-file /etc/pipelock/conductor/tokens/publisher/token \
  --publisher-org org-acme \
  --auditor-token-file /etc/pipelock/conductor/tokens/auditor/token \
  --auditor-org org-acme \
  --admin-token-file /etc/pipelock/conductor/tokens/admin/token \
  --admin-org org-acme \
  --trusted-audit-key 'id=edge-01,org=org-acme,fleet=prod,instance=edge-01,file=/etc/pipelock/keys/edge-01-recorder.pub' \
  --trusted-control-key "id=kill-approver-1,purpose=remote-kill-signing,inline=$(cat /etc/pipelock/fleet-keys/kill-approver-1.hex)" \
  --trusted-control-key "id=kill-approver-2,purpose=remote-kill-signing,inline=$(cat /etc/pipelock/fleet-keys/kill-approver-2.hex)" \
  --trusted-control-key "id=rollback-approver-1,purpose=policy-bundle-rollback,inline=$(cat /etc/pipelock/fleet-keys/rollback-approver-1.hex)" \
  --remote-kill-max-validity 72h \
  --rollback-max-validity 24h
```

For both trust flags, `inline=` accepts raw 64-character hex or a versioned
public key. `file=` requires a `pipelock-ed25519-public-v1` file, as produced
by `keygen`. The chart mounts trusted keys for `file=`. A raw hex export
will fail there even if you rename it to `.pub`. For a chart approver key,
decode the 64 hex characters from `signing key export-public` into 32 bytes.
Put `pipelock-ed25519-public-v1` on the first line of the public file and
the standard base64 encoding of those bytes on the second. Verify the
mounted public key against the original export before rollout.

For a Kubernetes example with its own key IDs and paths, see
[`values-enterprise-conductor.yaml`](../../charts/pipelock/examples/values-enterprise-conductor.yaml):

```bash
helm install pipelock-conductor ./charts/pipelock \
  -f charts/pipelock/examples/values-enterprise-conductor.yaml
```

Optionally run the standalone audit sink (or co-locate it with the control
plane):

```bash
pipelock fleet-sink \
  --listen 0.0.0.0:8894 \
  --storage-dir /var/lib/pipelock/fleet-sink \
  --trusted-audit-key 'id=edge-01,org=org-acme,fleet=prod,instance=edge-01,file=/etc/pipelock/keys/edge-01-recorder.pub' \
  --tls-cert /etc/pipelock/fleet-sink/tls/tls.crt \
  --tls-key /etc/pipelock/fleet-sink/tls/tls.key \
  --client-ca /etc/pipelock/fleet-sink/tls/client-ca/ca.crt
```

Health, readiness, and Prometheus metrics live on the separate plain-HTTP probe
listener (`--probe-listen`), never on the mTLS follower API.

## 5. Enroll followers

A follower is an ordinary Pipelock proxy with a `conductor:` block. It
authenticates with its client cert, whose SPIFFE URI SAN is its fleet identity
(`org`/`fleet`/`instance`/`environment`). The enrollment service records
the audit public key under the identity in the single-use token. Before
issuing the token, match all four identity fields to the follower's
certificate. Check the returned identity against your provisioning record.
An enrollment response alone does not establish that the certificate and
signer can deliver evidence together.

Mint the token ([step 11](#11-mint-enrollment-tokens)) and choose one
enrollment method.

- **Auto-enroll on startup (recommended).** Point `conductor.enrollment_token_path`
  at a file containing the token. On startup the follower reads the token and
  POSTs it with its audit key id and audit public key over mTLS; the Conductor
  records the follower and trusts its audit key. If auto-enrollment is
  configured, a failed enrollment **stops follower startup**. After success
  a marker under `bundle_cache_dir` skips the POST on matching restarts. If
  the server accepted the token but local persistence failed, check the
  enrolled identity before retrying. The single-use token may be spent. See
  [re-enrollment troubleshooting](#troubleshooting-re-enrolling-after-an-aborted-attempt).
- **One-shot operator command.** Run `pipelock conductor enroll` (see
  [step 11](#11-mint-enrollment-tokens)) on the follower with its token,
  recorder key and mTLS material. Omit `enrollment_token_path` for this
  provisioning method. The command registers the follower at Conductor
  without writing a local enrollment marker. A follower without a matching
  marker skips the runtime status POST. Signed applied state can still
  travel in audit batches when negotiated with the receiver.

Without auto-enrollment the follower makes no enrollment request. Fleet
status lists enrolled followers. Conductor can accept a never-enrolled
identity's batches with a matching static audit key. A removed identity,
a signer mismatch on an existing enrollment or an enrollment lookup error
cannot use this fallback. The standalone sink uses its own trusted keys.

For a direct follower deployment, mount each path exactly as configured:

```yaml
# pipelock-enterprise-skip-id: conductor-production-follower
conductor:
  enabled: true
  conductor_url: https://conductor.pipelock-control.svc.cluster.local:8895
  org_id: org-acme
  fleet_id: prod
  instance_id: edge-01
  trust_roster_path: /etc/pipelock/trust-roster.json
  # EXAMPLE ONLY: replace this with the fingerprint from step 1; do not deploy this value.
  trust_roster_root_fingerprint: sha256:e7064a5e10402f71d33b8629c63ae81e2fdf528594577a8ffa5febf0fa48c9ee
  server_ca_file: /etc/pipelock/conductor-ca.pem
  client_cert_path: /etc/pipelock/follower.crt
  client_key_path: /etc/pipelock/follower.key
  bundle_cache_dir: /var/lib/pipelock/bundles
  durable_audit_queue_dir: /var/lib/pipelock/audit-queue
  # Optional: omit to keep the existing plaintext-compatible durable queue.
  # Set only after provisioning the keyring outside the queue directory.
  durable_audit_queue_keyring: /etc/pipelock/secrets/audit-queue-keyring.json
  # audit_signing_key_id and recorder_key_id default to instance_id when omitted.
  # Give each new audit signing key its own ID (see "Rotate certs and keys").
  # audit_signing_key_id: edge-01-audit
  # recorder_key_id: edge-01-recorder
  enrollment_token_path: /etc/pipelock/conductor/enrollment-token  # single-use; auto-enroll on startup
  poll_interval: 30s
  honor_remote_kill_switch: true

flight_recorder:
  enabled: true
  # Required for a follower: startup fails without a recorder directory.
  dir: /var/lib/pipelock/recorder/evidence
  sign_checkpoints: true
  signing_key_path: /etc/pipelock/recorder.key
```

On ordinary server shutdown, the follower closes its recorder and audit
producer, then gives the pending batches up to five seconds for a final delivery
attempt before it closes the durable audit queue. A batch the Conductor refuses
moves to the queue's dead-letter directory and the drain continues with the next
batch. The drain first finishes any interrupted local work. If that returns
a batch to `pending/`, the drain can try it again. A new retryable upload
failure or a storage error stops the drain. A file can remain in `inflight/`.
When the worker sets a record aside, it can try later batches within the
remaining time. On shutdown, look for the message
`final conductor audit delivery incomplete`. A
terminal refusal or a record set aside also produces that message.

Check `pipelock_conductor_audit_queue_unresolved` before restarting. A value
of 1 means the worker set aside an unfinished record. Save the observation,
preserve the original queue and check its storage and key availability.
The gauge can stay at 1 until the queue reopens, even after a later
upload succeeds. Check `pipelock_conductor_audit_queue_dead` separately.
The next start checks any remaining files again. A missing record can
leave no file for that check.

If `pipelock_conductor_audit_queue_errors_total` keeps rising, check
storage even if the file counts are current. An I/O failure can leave a
record unreadable. The worker keeps retrying that record in order, so a
permanent read failure can block later uploads. The unresolved gauge can
stay at zero. Startup requires readable active records, so an unreadable
`pending/` or `inflight/` file stops the follower proxy from starting
until storage recovers or you preserve and remove that file. A
read-unavailable I/O error after `lstat` on a file already in `dead/`
doesn't stop startup, though metadata (`lstat`), directory, missing-key,
or authentication failures on `dead/` files still do. Preserve the queue
and its keys and restore storage access before restarting. An I/O error
alone doesn't establish that a file is damaged.

A retry or refusal that can't be saved holds later uploads the same way,
unless the write failed before replacement with out-of-space (`ENOSPC` or
`EDQUOT`) and no other retained settlement has a non-space error, a
post-rename or post-install directory-sync error, or an unfinished
acknowledgment. Only in that pre-install out-of-space state does the worker
try later pending batches so confirmed uploads can remove files and free
space. Check that the queue volume is writable and has free space.

Fleet entitlement revocation cancels delivery immediately. Conductor still
refuses an audit envelope outside its 60-second freshness window during
the drain. A batch queued before a long outage can land in dead letters.
Preserve `pending/`, `inflight/`, `dead/` and the recorder files.
A batch can already be on the receiver if its acknowledgment was lost.
Neither dead-letter counts nor an empty queue establish how many actions
are missing. See [receipt-delivery health](#13-receipt-delivery-health).

A follower **must produce signed evidence** to participate: config validation
rejects `conductor.enabled: true` unless the flight recorder is enabled with
signing checkpoints and a `signing_key_path`. Startup also requires
`flight_recorder.dir`, which config validation does not check. The YAML above
is a manual-mount example; do not copy its paths into Helm-generated
configuration. On Kubernetes, use
[`values-enterprise-follower.yaml`](../../charts/pipelock/examples/values-enterprise-follower.yaml).

Existing followers can upgrade with no queue-keyring change: when
`durable_audit_queue_keyring` is unset, the follower keeps using the
plaintext-compatible durable audit queue and emits a warning that queued records
are unencrypted at rest.

**Before stopping or replacing a pod**, check where its recorder writes.
The example gives the bundle cache and audit queue persistent volumes but
mounts `recorder-evidence` as `emptyDir`. Pod replacement discards that
directory. If local history matters, use a dedicated persistent volume per
writer from the start. For an existing pod, preserve the evidence before
scale-down. A copy made while the recorder is running may lack the final
checkpoint and closing records. Keep it as a partial copy.

### Enable queue encryption

Keep the operator's writable source keyring and protected backups on storage
separate from the queue. Only initialize a new keyring for a queue that has
never used one. If a keyring is missing, locate the matching backup first.

```bash
install -d -m 700 "$PWD/operator-secrets"
export KEYRING="$PWD/operator-secrets/audit-queue-keyring.json"
pipelock conductor audit-queue-key init --keyring "$KEYRING"
```

For an existing follower, stop it and confirm the old writer has exited.
Create the Secret once. Mount it read-only outside the queue volume and set
`durable_audit_queue_keyring` to the mounted file before starting the follower.
The chart uses `auditQueueKeyringSecretRef` for this mount.

```bash
kubectl -n pipelock create secret generic follower-audit-queue-keyring \
  --from-file=audit-queue-keyring.json="$KEYRING"
```

On startup the queue migrates readable plaintext and old-key records to the
active key. An unavailable decryption key blocks startup. Corrupt pending or
in-flight records can move to `dead/`, and corrupt dead letters can remain
unreadable even when startup succeeds. Queue encryption covers queue records
only. Protect recorder files, the receiver store and their backups separately.

### Inspect or rotate a queue key

Stop the follower and mount its initialized queue in the maintenance
environment. Use the actual queue directory. The path below is the chart
example. Even `inspect` takes the exclusive lock and checks directory
permissions. The keyring can be read-only for inspection, but the queue
needs writable maintenance access. Use the operator's writable source
keyring for changes. Never maintain keys against an empty substitute queue.

```bash
export KEYRING="$PWD/operator-secrets/audit-queue-keyring.json"
export QUEUE_DIR=/var/lib/pipelock/conductor/audit-queue
pipelock conductor audit-queue-key inspect --keyring "$KEYRING" --queue-dir "$QUEUE_DIR"
```

Read the counts even on exit zero. If `unreadable-record` appears, preserve
the queue and reconcile the keyring and backups before making changes. A
normal rotation saves the prior keyring to `KEYRING.bak.previous`, writes
both decryptors to the source keyring and `KEYRING.bak`, then migrates
records. Keep the backups as private as the source keyring.

```bash
pipelock conductor audit-queue-key rotate --keyring "$KEYRING" --queue-dir "$QUEUE_DIR"
pipelock conductor audit-queue-key inspect --keyring "$KEYRING" --queue-dir "$QUEUE_DIR"
```

If migration stops partway through, confirm the source and backup contain
both keys, then resume with `audit-queue-key migrate` using the same paths.
Revoke an old key only after inspection finds no references across pending,
in-flight and dead records and you have accounted for retained backups.
Use the inactive ID from inspection with `audit-queue-key revoke KEY_ID`.

**Recovery is a separate decision.** The command requires a readable current
keyring and a backup that can read the queue. It saves the current keyring
as `KEYRING.pre-recover` and restores the backup verbatim. This can reinstate
revoked keys. Review the backup's trust state before restoring and inspect
again before resuming delivery. Do not run recovery as part of rotation.

```bash
pipelock conductor audit-queue-key recover \
  --backup "$KEYRING.bak" --keyring "$KEYRING" --queue-dir "$QUEUE_DIR"
```

After a successful change, update the mounted Secret from the verified source,
confirm the new mount and start one writer. Check delivery and the retained
record counts separately.

```bash
kubectl -n pipelock create secret generic follower-audit-queue-keyring \
  --from-file=audit-queue-keyring.json="$KEYRING" \
  --dry-run=client -o yaml | kubectl apply -f -
```

For a new Helm deployment, review storage, key references and the
expected follower identity in the example values before installing. The
example sets `replicaCount: 2`, which would share one identity and one queue
volume. Override it to run a single writer. Give each additional follower a
separate release, identity, signing key and storage. Preserve local evidence
and stop the old writer before starting its replacement. The local queue
lock can prevent startup if the pods overlap on one host. It cannot protect
a shared volume across hosts.

```bash
helm install pipelock-follower ./charts/pipelock \
  -f charts/pipelock/examples/values-enterprise-follower.yaml \
  --set replicaCount=1
```

Once running, the follower polls Conductor on `poll_interval` for the latest
policy bundle and for remote-kill state, and ships signed audit batches to the
sink. These three loops are what Conductor coordinates — the follower still
enforces locally and stays fail-closed if Conductor is unreachable.

## 6. Publish a policy bundle

`pipelock conductor publish` builds, signs, and POSTs a policy bundle from a
follower config. The bundle is signed with a policy-bundle-signing key and
authorized by the publisher token; followers verify the signature against the
pinned roster and apply only bundles addressed to their org/fleet/environment/
audience.

```bash
pipelock conductor publish \
  --conductor-url https://conductor.pipelock-control.svc.cluster.local:8895 \
  --config /etc/pipelock/fleet-policy.yaml \
  --bundle-id prod-2026-06-11 \
  --org org-acme --fleet prod --env prod \
  --validity 720h \
  --min-pipelock-version 2.7.0 \
  --signing-key /etc/pipelock/fleet-keys/policy-signing.json \
  --publisher-token-file /etc/pipelock/conductor/tokens/publisher/token \
  --tls-cert /etc/pipelock/operator.crt \
  --tls-key /etc/pipelock/operator.key \
  --server-ca /etc/pipelock/conductor-ca.pem
```

The command computes the canonical `policy_hash` / `payload_sha256`, stamps the
validity window from `--validity`, and carries the operator-supplied monotonic
`--version`.

A follower that cannot prove its own released version (a dev or source build)
always refuses a bundle carrying `--min-pipelock-version` and keeps its
currently active policy. This refusal ignores `rules.allow_unversioned_bundle_load`,
which governs only standalone rule-bundle loading (`pipelock rules install`)
and defaults to warn-and-load there; Conductor's minimum-version check is
stricter and has no equivalent setting.
Add `--rule-bundle <path>` (repeatable) to ship signed rule bundles alongside the
config, `--audience` to narrow the addressed followers, and
`--previous-bundle-hash <hex>` to pin continuity against the prior bundle (the
publish is rejected if the server's current bundle does not match). For a
loopback dev conductor without TLS, `--allow-plaintext-loopback` permits an
`http://127.0.0.1` URL.

Add `--dry-run` to send the same signed bundle to Conductor's read-only publish
evaluation endpoint. Conductor returns the publish evaluation, including whether
the bundle would be created, the resulting hash/version, fleet preflight
summary, and any conflict code, without mutating the bundle store. Older
Conductors that do not expose the evaluation endpoint fail closed instead of
silently treating a dry-run as a publish.

**Prove on apply:** after publishing, confirm followers picked up the new version
(watch the follower logs for the bundle-apply line, or `pipelock conductor fleet
status`) before treating the rollout as complete.

## 7. Retarget a follower stream

A follower can match more than one policy stream, such as the fleet wildcard
audience (`*`) and its own instance audience. When moving a running follower to a
more-specific stream, publish the target bundle with a stream-switch
authorization. The authorization is signed by the `policy-bundle-rollback`
threshold keys and binds the source bundle hash to the target bundle before the
target bundle is policy-signed.

```bash
pipelock conductor publish \
  --conductor-url https://conductor.pipelock-control.svc.cluster.local:8895 \
  --config /etc/pipelock/edge-01-policy.yaml \
  --bundle-id edge-01-canary-v11 \
  --org org-acme --fleet prod --env prod \
  --audience edge-01 \
  --version 11 \
  --validity 720h \
  --min-pipelock-version 2.9.0 \
  --signing-key /etc/pipelock/fleet-keys/policy-signing.json \
  --stream-switch-from-audience '*' \
  --stream-switch-from-bundle-id prod-wildcard-v10 \
  --stream-switch-from-version 10 \
  --stream-switch-from-hash 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef \
  --stream-switch-reason "move edge-01 to canary policy" \
  --stream-switch-signing-key /etc/pipelock/fleet-keys/rollback-approver-1.json \
  --stream-switch-signing-key /etc/pipelock/fleet-keys/rollback-approver-2.json \
  --publisher-token-file /etc/pipelock/conductor/tokens/publisher/token \
  --tls-cert /etc/pipelock/operator.crt \
  --tls-key /etc/pipelock/operator.key \
  --server-ca /etc/pipelock/conductor-ca.pem
```

Use `pipelock conductor stream status` to inspect the source stream head hash
before publishing. A follower rejects a cross-stream target without the signed
authorization, with an expired authorization, or when the authorization names a
different source hash, target bundle, or audience.

## 8. Kill and resume the fleet

`pipelock conductor kill` pushes a signed, time-bounded fleet-wide kill;
`pipelock conductor resume` clears it. Followers with
`honor_remote_kill_switch: true` fail closed within one poll and recover on
resume.

```bash
# Push a signed, time-bounded fleet-wide kill (threshold-signed).
pipelock conductor kill \
  --conductor-url https://conductor.pipelock-control.svc.cluster.local:8895 \
  --org org-acme --fleet prod --instance '*' \
  --signing-key /etc/pipelock/fleet-keys/kill-approver-1.json \
  --signing-key /etc/pipelock/fleet-keys/kill-approver-2.json \
  --ttl 1h \
  --admin-token-file /etc/pipelock/conductor/tokens/admin/token \
  --tls-cert /etc/pipelock/operator.crt \
  --tls-key /etc/pipelock/operator.key \
  --server-ca /etc/pipelock/conductor-ca.pem

# Clear it once the incident is resolved.
pipelock conductor resume \
  --conductor-url https://conductor.pipelock-control.svc.cluster.local:8895 \
  --org org-acme --fleet prod --instance '*' \
  --signing-key /etc/pipelock/fleet-keys/kill-approver-1.json \
  --signing-key /etc/pipelock/fleet-keys/kill-approver-2.json \
  --admin-token-file /etc/pipelock/conductor/tokens/admin/token \
  --tls-cert /etc/pipelock/operator.crt \
  --tls-key /etc/pipelock/operator.key \
  --server-ca /etc/pipelock/conductor-ca.pem
```

Conductor rejects a kill whose validity window exceeds
`--remote-kill-max-validity` (default `72h`). Followers honoring the kill switch
fail closed within one `poll_interval`; clearing it lets them recover on the
next poll.

Add `--dry-run` to `kill` or `resume` to sign the same remote-kill message and
ask Conductor's read-only evaluation endpoint for the verdict. The response
reports the would-be counter/hash decision and conflict code without publishing
the kill/resume state.

## 9. Roll back a bad bundle

`pipelock conductor rollback` authorizes a signed revert to a prior bundle
version for the policy stream selected by the current and target bundle pair.
Other policy streams in the same organization and fleet remain unchanged.
Per-instance and per-label rollback within that stream are not supported.

```bash
pipelock conductor rollback \
  --conductor-url https://conductor.pipelock-control.svc.cluster.local:8895 \
  --org org-acme --fleet prod \
  --current-bundle-id bundle-v2 --current-version 2 \
  --target-bundle-id bundle-v1 --target-version 1 \
  --signing-key /etc/pipelock/fleet-keys/rollback-approver-1.json \
  --signing-key /etc/pipelock/fleet-keys/rollback-approver-2.json \
  --ttl 1h \
  --admin-token-file /etc/pipelock/conductor/tokens/admin/token \
  --tls-cert /etc/pipelock/operator.crt \
  --tls-key /etc/pipelock/operator.key \
  --server-ca /etc/pipelock/conductor-ca.pem
```

Signed with the policy-bundle-rollback (threshold) key. Conductor rejects a
rollback whose window exceeds `--rollback-max-validity` (default `24h`). Because
kill and rollback keys are purpose-scoped, a rollback key cannot issue a kill or
vice versa.

Add `--dry-run` to sign the same rollback authorization and ask Conductor's
read-only evaluation endpoint for the verdict. The response reports whether the
authorization would be created and which bundle/version/hash the stream head
would roll to, without writing either the authorization or stream-head mutation.

## 9a. Replay a publish decision

`pipelock conductor replay --bundle-artifact <bundle.json>` POSTs an exact
previously saved signed policy-bundle artifact to Conductor's decision-replay
endpoint. Replay re-derives the publish verdict under current store/fleet state
and reports whether that diverges from any recorded accepted decision.

```bash
pipelock conductor replay \
  --conductor-url https://conductor.pipelock-control.svc.cluster.local:8895 \
  --bundle-artifact /var/lib/pipelock/conductor/exported/prod-2026-06-11.json \
  --publisher-token-file /etc/pipelock/conductor/tokens/publisher/token \
  --tls-cert /etc/pipelock/operator.crt \
  --tls-key /etc/pipelock/operator.key \
  --server-ca /etc/pipelock/conductor-ca.pem
```

Without `--bundle-artifact`, replay rebuilds and signs a new hypothetical bundle
from the same inputs as `conductor publish`. Use that mode for "what would this
input do now?" checks, not for exact audit replay, because the rebuilt artifact
has fresh timestamps and signatures.

Pass `--state-snapshot snapshot.json` to replay the publish preflight against a
captured follower/runtime-status snapshot. The snapshot applies only to bundle
replay preflight; the policy-bundle store chain is still evaluated against
current Conductor state.

## 9b. Follower startup and consistency

On restart, a follower does not trust its cached last-known-good bundle blindly: it re-verifies the signature, audience, `not_before`, and local-version gates against that cached bundle before reloading it into the running proxy, the same checks a fresh apply runs. Admission is marked uncertain for the duration of that reload; if the reload fails, the follower denies admission and reports live policy as uncertain rather than serving traffic under an unconfirmed config. A failed activation during a normal (non-startup) apply reverts to the prior live policy when a restore path is available, rather than leaving the runtime and the durable "active" pointer disagreeing about which policy is live. See [§10](#10-recover-follower-bundle-state) if a follower gets stuck in this state and needs its local bundle cache reset.

## 10. Recover follower bundle state

If a follower's local policy-bundle apply cache is wedged, reset only that local
bundle state on the follower host. This does not touch remote-kill replay state.

```bash
# Dry run first.
pipelock conductor follower reset-bundle-state \
  --state-dir /var/lib/pipelock/bundles

# Apply after confirming the state dir is conductor.bundle_cache_dir.
pipelock conductor follower reset-bundle-state \
  --state-dir /var/lib/pipelock/bundles \
  --confirm
```

Restart the follower after a confirmed reset if it is wedged. On the next poll it
re-fetches and verifies the authoritative bundle for its audience.

### 10b. Recover follower replay state

If a follower is wedged with "conductor remote kill replay state missing while
follower context is present," reset only the remote-kill replay state on the
follower host. This does not touch policy-bundle apply state.

```bash
# Dry run first.
pipelock conductor follower reset-replay-state \
  --state-dir /var/lib/pipelock/bundles

# Apply after confirming the state dir is conductor.bundle_cache_dir.
pipelock conductor follower reset-replay-state \
  --state-dir /var/lib/pipelock/bundles \
  --confirm
```

Restart the follower after a confirmed reset. On the next poll it re-syncs the
authoritative kill state from the Conductor.

## 11. Mint enrollment tokens

Enrollment is token-gated (see [step 5](#5-enroll-followers)).
`pipelock conductor enrollment-token mint` issues a single-use token scoped to
one follower identity (`--org`/`--fleet`/`--instance`/`--env`), authorized by an
admin token over mTLS. `--token-id` is a stable id used for audit and
de-duplication; `--ttl` (default `1h`) bounds how long the token stays valid
before it is used.

```bash
pipelock conductor enrollment-token mint \
  --conductor-url https://conductor.pipelock-control.svc.cluster.local:8895 \
  --org org-acme --fleet prod --instance edge-02 --env prod \
  --token-id edge-02-enroll-2026-06-11 --ttl 1h \
  --admin-token-file /etc/pipelock/conductor/tokens/admin/token \
  --tls-cert /etc/pipelock/operator.crt \
  --tls-key /etc/pipelock/operator.key \
  --server-ca /etc/pipelock/conductor-ca.pem
```

The command prints the token to stdout. For startup auto-enroll, write it to the
follower's `enrollment_token_path` with restrictive permissions from the start
(a `umask` in the same subshell so the file is never briefly world-readable):

```bash
( umask 077; pipelock conductor enrollment-token mint ... > /etc/pipelock/conductor/enrollment-token )
```

Alternatively, run `pipelock conductor enroll` on the new follower, here
`edge-02`, with its own certificate and key files. It sends the token, audit
key ID and public key over mTLS. Point `--audit-key-file` at the private key
the follower loads from `flight_recorder.signing_key_path`. Match
`--audit-key-id` to `conductor.audit_signing_key_id`, which defaults to
`instance_id`. A raw private key requires an explicit ID.

```bash
pipelock conductor enroll \
  --conductor-url https://conductor.pipelock-control.svc.cluster.local:8895 \
  --enrollment-token-file /etc/pipelock/conductor/enrollment-token \
  --audit-key-file /etc/pipelock/recorder.key \
  --audit-key-id edge-02 \
  --tls-cert /etc/pipelock/follower.crt \
  --tls-key /etc/pipelock/follower.key \
  --server-ca /etc/pipelock/conductor-ca.pem
```

### Troubleshooting: re-enrolling after an aborted attempt

A 401 (`conductor enrollment token invalid`) can mean the token is spent,
expired, revoked or unknown. A 409 can mean an earlier request succeeded.
If the server enrolled the instance but the follower could not persist its
marker, the spent token gets 401. A fresh token for the same active
identity gets 409. Neither response justifies removing an enrollment.

Check the full identity and key ID with [`fleet status --json`](#12-fleet-status-and-followers).
Compare with independent enrollment records. The ID alone cannot identify
the key bytes. Check token state with `enrollment-token status` and account
for unused grants. Preserve the marker, replay state and queue. Restore
write access to the correct bundle cache if local persistence failed.

Restoring write access does not recreate a missing marker. With the token
path set and no marker, startup tries to enroll again. Stop if you cannot
account for the failure or verify the existing enrollment.

If **only the marker is missing**, verify the active enrollment, full
certificate identity, signer ID and public key against your independent
records. If your deployment allows the one-shot method in [step 5](#5-enroll-followers)
and you do not require runtime status, you can keep that enrollment. Use
the already enrolled follower configuration without `enrollment_token_path`.
Preserve the replay state. After restart, confirm that Conductor stores
a newly signed batch from this follower under the expected signer.
The follower still skips the runtime status POST without the marker.

If you need to change the signer or restore automatic enrollment and
runtime status, plan an **authorized replacement**. Check pending work
first. Conductor refuses the removed signer during the gap in trust.

1. Remove the existing enrollment on the server side:

```bash
pipelock conductor follower remove \
  --server https://conductor.pipelock-control.svc.cluster.local:8895 \
  --org-id <org> --fleet-id <fleet> --instance-id <instance> --environment <env> \
  --token-file /etc/pipelock/conductor/tokens/admin/token \
  --client-cert /etc/pipelock/operator.crt \
  --client-key /etc/pipelock/operator.key \
  --ca-file /etc/pipelock/conductor-ca.pem
```

   Removal ends trust in the follower's current audit key. If the follower has
   already recorded traffic, [send its pending batches first](#17-rotate-certs-and-keys).

2. Mint a new enrollment token (`enrollment-token mint`).
3. Re-enroll the follower using the new token. With no marker or a new
   `audit_signing_key_id`, configured auto-enrollment attempts the new token
   on restart. A matching marker skips the token without an error. For that
   case, use `pipelock conductor enroll` with the intended key and ID.
   Confirm the enrollment in `fleet status --json` and check for a fresh
   accepted batch from this follower.

## 12. Fleet status and followers

`pipelock conductor fleet status` shows each enrolled instance and its
runtime status. Use `--json` for the full identity, `audit_key_id` and
`enrolled_at`. The command reads the scoped follower roster over mTLS with
an admin or auditor token.

```bash
pipelock conductor fleet status \
  --server https://conductor.pipelock-control.svc.cluster.local:8895 \
  --org-id org-acme --fleet-id prod --json \
  --token-file /etc/pipelock/conductor/tokens/auditor/token \
  --client-cert /etc/pipelock/operator.crt \
  --client-key /etc/pipelock/operator.key \
  --ca-file /etc/pipelock/conductor-ca.pem
```

## 13. Receipt-delivery health

`pipelock conductor fleet convergence` checks every expected receipt producer
against the enrolled-follower roster and its latest accepted signed audit batch.
It emits the existing convergence report with `delivery_health`, plus the last
batch ID, signer, schema version, sequence range, dropped count, runtime build,
and delivery lag for every expected producer with a batch.

Keep the expected-producer inventory in Git with the deployment declaration.
Start from [`examples/conductor/receipt-producer-inventory.json`](../../examples/conductor/receipt-producer-inventory.json).
Every producer entry needs `instance_id` and `desired_replicas`. A local-only
producer uses `excluded: true`, must name both `excluded_owner` and
`excluded_reason`, and must have a positive `desired_replicas` value. A
producer with `desired_replicas: 0` is intentionally scaled down. Both states
stay in the report and do not count as delivery failures.

```bash
pipelock conductor fleet convergence \
  --inventory /etc/pipelock/conductor/receipt-producers.json \
  --server https://conductor.api.vendor.example:8895 \
  --token-file /etc/pipelock/conductor/tokens/auditor/token \
  --client-cert /etc/pipelock/operator.crt \
  --client-key /etc/pipelock/operator.key \
  --ca-file /etc/pipelock/conductor-ca.pem
```

The command exits nonzero after writing the JSON report when an expected
producer has no recent accepted batch. Use that exit status for a receipt
delivery alert. Enrollment, runtime health, and bundle drift remain separate
fields. They do not change the delivery exit status while a recent batch is
still arriving. `--require-current=false` is for collecting a
diagnostic snapshot while an operator works the alert.

Conductor timestamps a batch when it accepts it. The command treats that
batch as current for six times `--stale-after`. The default of five minutes
gives a 30-minute window. Setting `--stale-after=4m` gives 24 minutes.
This setting leaves the receiver's admission checks and the server's
runtime health assessment unchanged.

A current batch can declare drops. Even `fully_converged` says nothing
about gaps before that batch. Check the latest dropped count, inspect
[follower delivery metrics](../metrics.md) and preserve
the local recorder and receiver evidence for the affected interval.

Inventory validation rejects duplicate producer IDs, missing replica counts
and unexplained local exclusions. A missing, stale, implausibly future-dated
or incomplete latest batch also raises an alert.

A new accepted batch can clear the alert while older records remain local.
Compare the same follower, signing key, recorder run and checkpoint ranges
against retained evidence. A signed dropped-action count of zero does not
account for missing batches. Keep action receipts and proxy decisions separate.
If local files or receiver history are gone, record that interval as unknown.

## 14. Remove a follower

`pipelock conductor follower remove` decommissions one exact follower identity.
It replaces the active enrollment with an inactive tombstone. The follower
disappears from `fleet status`, and the removed identity can't submit evidence
with its enrolled or matching static audit key. The command is admin-only and
requires the full org/fleet/instance/environment tuple; a wrong or
already-removed follower fails loud instead of being treated as success.

```bash
pipelock conductor follower remove \
  --server https://conductor.pipelock-control.svc.cluster.local:8895 \
  --org-id org-acme \
  --fleet-id prod \
  --instance-id edge-01 \
  --environment prod \
  --token-file /etc/pipelock/conductor/tokens/admin/token \
  --client-cert /etc/pipelock/operator.crt \
  --client-key /etc/pipelock/operator.key \
  --ca-file /etc/pipelock/conductor-ca.pem
```

Confirm removal:

```bash
pipelock conductor fleet status \
  --server https://conductor.pipelock-control.svc.cluster.local:8895 \
  --org-id org-acme --fleet-id prod --instance-id edge-01 \
  --token-file /etc/pipelock/conductor/tokens/admin/token \
  --client-cert /etc/pipelock/operator.crt \
  --client-key /etc/pipelock/operator.key \
  --ca-file /etc/pipelock/conductor-ca.pem
```

Expected result: no matching enrolled follower. If the old follower keeps
running, it can still enforce local policy, but its later audit batches no
longer verify through the Conductor enrollment resolver.

## 15. Back up and restore Conductor state

Back up the Conductor storage directory as one unit while Conductor is stopped
or from a crash-consistent read-only volume snapshot:

```bash
pipelock conductor store backup \
  --storage-dir /var/lib/pipelock/conductor \
  --backup-dir /secure-backups/pipelock/conductor-20260622T120000Z
```

Restore is dry-run by default:

```bash
pipelock conductor store restore \
  --storage-dir /var/lib/pipelock/conductor \
  --backup-dir /secure-backups/pipelock/conductor-20260622T120000Z
```

Apply the restore only while Conductor is stopped:

```bash
pipelock conductor store restore \
  --storage-dir /var/lib/pipelock/conductor \
  --backup-dir /secure-backups/pipelock/conductor-20260622T120000Z \
  --confirm
```

The backup copies regular files under `--storage-dir`, including policy
bundles, stream heads, enrollments, emergency controls and the audit
database. Keep secrets outside this tree and restore them separately with
your deployment's secret manager. Protect backups as raw evidence.

After restore:

```bash
pipelock conductor store inspect-offline \
  --storage-dir /var/lib/pipelock/conductor
```

Expected result: the restored policy-bundle store reports the expected stream
heads and no startup-bricking orphan records.

An older backup can restore a removed enrollment and its audit key, or
omit batches accepted since the snapshot. Keep the restored service
isolated from followers until you reconcile trust and the restored data
against independent records. Preserve the previous storage directory.
Follow the [post-restore checks](conductor-backup-restore.md#post-restore-checks)
before reconnecting followers.

## 16. Query the audit sink

`pipelock conductor audit query` queries the audit sink's stored evidence
metadata for one org/fleet/instance, read over mTLS with an auditor token:

```bash
pipelock conductor audit query \
  --server https://conductor.pipelock-control.svc.cluster.local:8895 \
  --org-id org-acme --fleet-id prod --instance-id edge-01 \
  --token-file /etc/pipelock/conductor/tokens/auditor/token \
  --client-cert /etc/pipelock/operator.crt \
  --client-key /etc/pipelock/operator.key \
  --ca-file /etc/pipelock/conductor-ca.pem
```

The audit query API returns **metadata only** — it never exports raw stored
payload bytes. The sink's `--storage-dir` is the raw-evidence escrow boundary;
treat it as sensitive operator-controlled storage.

## Verify follower evidence offline

Use the follower's intact recorder directory and an independently trusted
public key. The audit query returns metadata. The receiver database is not
a recorder directory. For a signed summary of retained batches, see
[fleet receipt reports](receipt-verification.md).

```bash
# Verify a follower's receipt chain against the pinned recorder public key.
# --chain takes the evidence DIRECTORY; --key is a hex key or a key-file path
# (repeat --key across a signing-key rotation, one per trusted segment key).
pipelock verify-receipt --chain /var/lib/pipelock/recorder/evidence \
  --key /etc/pipelock/keys/edge-01-recorder.pub
```

Without `--key`, verification is **structural-only** and exits non-zero unless
you pass `--allow-unpinned` — pin the trusted signer key to get a meaningful
`CHAIN VALID`. A cleanly stopped single-chain run that recorded EvidenceReceipt
v2 receipts reports `VALID PREFIX, END UNPROVEN` and exits 3 in this mode; add
`--whole-recorder` to prove each run's end from its transcript root. A closed
multi-chain receipt group is checked as a group and exits 0 with `GROUP_VALID`. See
[receipt verification](receipt-verification.md).

## 17. Rotate certs and keys

The operator-lifecycle rule for every piece of fleet state: prove you can
**rotate, revoke, and recover** it, not just create it.

- **TLS certificates.** Wait for the replacement certificate and matching
  key to reach each mount. Restart the consuming Conductor, standalone sink
  or follower before the old certificate expires. Maintain a single writer
  per store and queue. On a new connection verify the expected certificate
  serial, chain and peer identity, then confirm a fresh batch arrived.
  Replacing a Secret alone leaves running processes on the old certificate.
- **Fleet CA.** Distribute both roots in the applicable `server_ca_file`
  and `--client-ca` bundles. Restart consumers and verify both chains before
  moving peers to the new certificates. After every peer has switched and
  passed a new handshake, retire the old root, restart and verify again.
- **Policy-bundle signing key.** Generate a new `policy-bundle-signing` key,
  rebuild the roster (`signing roster build`) including the new key (mark the old
  one `status=revoked` to retire it), re-sign and redistribute the roster, then
  publish future bundles with the new key. Followers pin the roster by root
  fingerprint, so the **roster root** is the long-lived anchor — keep it offline.
  If you immediately revoke the active signer (for example after key loss or
  compromise) while followers still hold a cached bundle signed by it, publish a
  fresh bundle with the replacement key, run
  `pipelock conductor follower reset-bundle-state --state-dir <conductor.bundle_cache_dir>`
  (dry-run first, then `--confirm`) on affected followers, and restart them.
- **Threshold keys (kill / rollback).** Rotate per approver: generate a fresh
  approver key, update the roster and the Conductor `--trusted-control-key`
  flags, revoke the old one. The threshold means losing one approver key does not
  compromise the authority. If an immediate revocation invalidates a follower's
  persisted remote-kill decision, publish a fresh kill or resume decision with
  the active threshold keys, run
  `pipelock conductor follower reset-replay-state --state-dir <conductor.bundle_cache_dir>`
  (dry-run first, then `--confirm`) on affected followers, and restart them.
- **Recorder and audit signing keys.** This is the key at
  `flight_recorder.signing_key_path`: it signs both the local receipt chain and
  the follower's Conductor audit batches. A local key transition does not
  authorize the new signer at the receiver. If a reload warns that the
  receipt signer differs from the recorder's startup key, the recorder
  and batch uploader still use the startup key. Preserve both public keys
  and drain the follower before retiring the old one. Conductor refuses a fresh batch
  signed with a retired key with HTTP 401 (batches already older than the
  60-second freshness window fail freshness first with HTTP 422), and the
  follower moves terminally refused batches to `dead/`. Send pending uploads
  signed under the old key before switching:

  1. Pick a new `audit_signing_key_id`. It defaults to `instance_id`, so a new
     key otherwise reuses the old ID; `conductor fleet report` cannot cover both
     keys in one report if they share an ID.
  2. Save the old public key, its ID, and the dates it was in use for
     [offline verification across rotations](receipt-verification.md#chains-that-rotated-the-signing-key).
  3. Stop new agent traffic and shut the follower down normally while Conductor
     is reachable. Don't overwrite `flight_recorder.signing_key_path` before
     stopping the follower. Confirm that `pending/` and `inflight/` are empty,
     check `dead/` for refused old-key batches, and check that the log has no
     `final conductor audit delivery incomplete` entry. Before retiring the
     old signer at the receiver, reconcile the old signer's closing interval
     between retained batches at the receiver (`pipelock conductor fleet report`)
     and the follower's local recorder files. Check `pipelock_conductor_audit_deliveries_total{outcome="drop"}`
     from scrapes taken before shutdown, since closing-checkpoint enqueue
     failures happen after metrics listeners stop and don't appear in
     `pipelock_conductor_audit_queue_errors_total`. An empty queue and a clean
     drain show only that queued files drained; they don't prove every
     closing checkpoint entered the queue. For a run with action receipts,
     [compare the report with the stopped recorder](receipt-verification.md).
     A fleet report alone cannot reconcile an interval containing only
     checkpoints or confirm delivery to a standalone sink. Check retained
     batches at the relevant receiver for those intervals.
  4. With the follower stopped, install the new private key at
     `flight_recorder.signing_key_path` and set the new `audit_signing_key_id`
     in the follower config, then coordinate the key change with each receiver.
     For an enrolled follower, [remove the enrollment and enroll again](#troubleshooting-re-enrolling-after-an-aborted-attempt)
     with the new key and ID: Conductor keeps one audit key per enrolled
     follower, and `--trusted-audit-key` does not add a second one. A matching
     local enrollment marker checks the org, fleet, instance and audit key ID
     (not the public key), so replacing the private key under the old ID can
     skip enrollment on restart, and a second enrollment for an active identity
     can return 409. For a follower that never enrolled and is trusted only
     through `--trusted-audit-key`, list both keys and restart the receiver to
     load the updated flags during the change, then remove the old key and
     restart it again afterwards.
  5. Start the follower, send a test request, and confirm a fresh signed batch
     arrives under the new ID.

  Preserve closing records, original recorder files, and any batch left in
  `dead/` for [offline comparison](receipt-verification.md#checking-a-retained-batch-after-an-outage).
  A normal shutdown cannot deliver a batch that
  is already older than the freshness window.
- **ML-DSA partners.** Rotate each approver or follower as a pair. Distribute a new signed roster or update the receiver's trust before retiring the old pair. Revoke the roster entry to revoke both keys and retain their public halves for historical checks. If an active policy-bundle or remote-kill pair is lost or immediately revoked while followers still hold cached state signed by it, publish replacement state under the active pair(s) and run `pipelock conductor follower reset-bundle-state` and/or `pipelock conductor follower reset-replay-state` (`--state-dir <conductor.bundle_cache_dir> --confirm` after a dry run) before restarting affected followers. `reset-bundle-state` keeps `roster-trust-floor.json` intact. Drain and reconcile audit batches with the old pin before replacing an enrolled pair.
- **Operator tokens.** Tokens are file-mounted. Rotate by writing a new token to
  the Secret and restarting the consuming server; there is no in-flight token
  refresh.

## Stale-policy fail-closed enforcement

Under `stale_policy.strict_deny_all` (the default), a follower re-evaluates its
active bundle each poll interval and, once that bundle is missing, unreadable, or
past its grace window, engages the independent `conductor_stale` kill switch
source — denying **all traffic across every transport** (forward, CONNECT,
WebSocket, MCP) until a fresh in-grace bundle applies. The `conductor_stale`
source is OR-composed and independent of the remote-kill source: clearing
remote-kill does not clear stale denial, and clearing stale does not clear
remote-kill.

On proven license revocation or expiry the follower tears down its Conductor
pollers and keeps only free local detection running (re-activatable by restart).
Under a strict stale policy, teardown engages the `conductor_stale` source
**before** the enforcer's ticker stops, so the deny is in place even though no
later tick will re-evaluate the bundle — this closes the teardown fail-open
window. Under `continue_last_known_good` the flag is not set and the follower
keeps serving its last applied bundle.

## Known limitations (be honest about these)

- **Several follower `conductor:` fields are reserved.**
  `created_skew_seconds`, `max_min_version_*_skew`, `max_capability_threshold`,
  and `emergency_stream` validate but are not enforced by the follower runtime
  yet.
- **`trust-root-rotation` and `enrollment-token-signing` keys** are wire-stable
  purpose bindings with no consuming workflow yet.

## See also

- [Conductor guide](conductor.md) — architecture, planes, licensing, flags
- [Conductor dev runbook](conductor-operator-runbook.md) — local round-trip walkthrough
- [Kubernetes enterprise deployment](kubernetes-enterprise-deployment.md) — Helm topology
- [Conductor & audit sink design](../specs/pipelock-conductor-audit-sink.md) — protocol + storage
- [Helm chart README](../../charts/pipelock/README.md) — full values reference
- [Configuration reference: Conductor follower](../configuration.md#conductor-follower-v27-enterprise)
- [Receipt verification](receipt-verification.md) — verify follower evidence offline
- [`pipelock license`](../cli/license.md) — install and check the fleet license
- [Conductor backup and restore](conductor-backup-restore.md) — DR commands and checks
