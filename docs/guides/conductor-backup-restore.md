<!--
Copyright 2026 Josh Waldrep
SPDX-License-Identifier: Apache-2.0
-->

# Conductor Backup And Restore

Conductor control-plane state lives under the `--storage-dir` passed to
`pipelock conductor serve`. Back up that directory as one unit while Conductor
is stopped, or from a crash-consistent volume snapshot mounted read-only.

The backup copies the storage directory as a tree. It includes the following
state when present.

- `policy-bundles/` records, stream heads, and rollback head markers
- `enrollments.json` follower enrollment and audit-key trust
- `emergency-controls/` remote-kill and rollback authorizations
- `audit.db` and any SQLite sidecar files for the built-in audit sink

Keep TLS private keys, operator signing keys, license tokens and other
secrets outside this directory. Back them up through your secret manager.
The command copies regular files regardless of their names and refuses
symlinks and special files. Protect the copy as raw audit evidence.

Back up any separate fleet-sink store, follower recorder directories,
queues and queue keyrings through their own recovery procedures. Preserve
the independent key and enrollment records needed to interpret older data.

Preserve both keys for each dual signer. Keep ML-DSA private key files with the corresponding Ed25519 keys in the secret backup. Keep independently recorded roster-root and recovery-root pins with the recovery inventory. Back up the follower's roster and `bundle_cache_dir/.pipelock-state/roster-trust-floor.json` with its cached policy and emergency state. On restore, confirm that the enrollment store and static receiver configuration still require every partner activated since the backup. Reconcile older enrollment records before allowing follower traffic.

## Create A Backup

```bash
pipelock conductor store backup \
  --storage-dir /var/lib/pipelock/conductor \
  --backup-dir /secure-backups/pipelock/conductor-20260622T120000Z
```

What this does: creates a manifest-wrapped copy at `--backup-dir` and refuses a
backup destination inside `--storage-dir`, so the backup cannot recursively copy
itself.

## Dry-Run A Restore

```bash
pipelock conductor store restore \
  --storage-dir /var/lib/pipelock/conductor \
  --backup-dir /secure-backups/pipelock/conductor-20260622T120000Z
```

The dry run checks the manifest schema and the presence of a storage
directory. It leaves the target untouched. Verify the source and integrity
of the backup separately. A successful dry run says nothing about the
contents or currency of the database, enrollments or policy bundles.

## Restore

Stop Conductor first, restore the secret/KMS material for TLS and signing keys,
then restore the storage directory:

```bash
pipelock conductor store restore \
  --storage-dir /var/lib/pipelock/conductor \
  --backup-dir /secure-backups/pipelock/conductor-20260622T120000Z \
  --confirm
```

If `--storage-dir` already exists as a directory, even an empty directory from a
freshly re-provisioned PVC, the restore command moves it aside to a sibling
`.pre-restore-<timestamp>` directory before installing the restored copy. A file
or symlink at `--storage-dir` is rejected.

## Post-Restore Checks

```bash
pipelock conductor store inspect-offline \
  --storage-dir /var/lib/pipelock/conductor
```

This checks the policy-bundle store and reports stream heads and orphan
records. It does not verify the audit database or enrollment state.
Preserve the moved-aside directory, if present. An older snapshot can bring
back a removed follower's enrollment and signer or show a consumed or
revoked enrollment token as pending.

Before starting Conductor, isolate the restored service from followers and
allow only authorized recovery access. Compare the snapshot with independent
records of changes since the backup. Then start Conductor inside that
isolation and check the restored stream heads and emergency controls from an
authorized operator client.

```bash
pipelock conductor stream status \
  --org-id org-acme \
  --fleet-id prod \
  --server https://conductor.example.com:8895 \
  --ca-file /etc/pipelock/conductor/ca.crt \
  --client-cert /etc/pipelock/operator/tls.crt \
  --client-key /etc/pipelock/operator/tls.key \
  --token-file /etc/pipelock/operator/admin.token
```

Use `fleet status --json` for enrollment metadata and `enrollment-token list`
for token state. Check the operator-managed static trust configuration
separately. Reconcile removals, key changes, pending tokens, policies and
emergency controls through the authorized administration process. Keep the
service isolated until you can verify the intended state.

Compare retained receiver records with independent copies and follower
evidence. A batch accepted after the backup may be absent from the restored
database even when the follower already received acknowledgment. Record
unresolved intervals as unknown. A fresh delivery after reconnection cannot
establish historical coverage.
