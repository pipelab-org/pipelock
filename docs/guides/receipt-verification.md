<!--
Copyright 2026 Josh Waldrep
SPDX-License-Identifier: Apache-2.0
-->

# Receipt verification

Pipelock's flight recorder generates Ed25519-signed action receipts for
mediated actions. Each writer process links its receipts to the previous
receipt it wrote via a SHA-256 hash chain. That makes the records in one writer
stream tamper-evident, but it is not a guarantee that several pipelock
processes sharing one recorder directory produced a single deployment-wide
sequence. This guide covers how to verify receipts, check chain integrity, and
use the cross-implementation conformance suite.

## When to verify

- **After an incident:** Verify the evidence log to confirm it has not been
  tampered with. A broken hash chain or invalid signature means evidence was
  modified after the fact.
- **During audit:** Provide the verified chain to auditors as signed proof of
  what pipelock enforced during a session.
- **In CI/CD:** Run `pipelock verify-receipt` against evidence files produced
  by integration tests to confirm the flight recorder is functioning.
- **Cross-implementation:** Use the conformance suite's golden files to verify
  that a third-party receipt verifier (e.g. Python, TypeScript) agrees with
  the reference Go implementation.

## Verifying a single receipt

`pipelock verify-receipt` accepts a standalone ActionReceipt v1 or EvidenceReceipt v2
JSON object. Pin the signer with `--key` to check the signature against a trusted
public key. The value is a hex key or a path to a public-key file.

Both Go commands accept regular standalone receipt files up to 8 MiB. Save input from a pipe or process substitution to a regular file before verifying it. The verifiers refuse ambiguous format fields and JSON numbers outside the interoperable exact range.

```bash
pipelock verify-receipt receipt.json --key 70b991eb77816fc4ef0ae6a54d8a4119ddc5a16c9711c332c39e743079f6c63e
```

A pinned ActionReceipt v1 prints:

```text
OK: receipt.json
  Action ID:   019...
  Action Type: fetch
  Verdict:     allowed
  Target:      https://docs.python.org
  Transport:   fetch
  Timestamp:   2026-04-10T14:30:00Z
  Signer:      70b991eb...
  Chain seq:   42
  Chain prev:  sha256:a1b2c3d4...
```

A pinned EvidenceReceipt v2 also starts with `OK:` and shows the event ID, payload
kind, timestamp, signer, chain sequence and predecessor hash. A standalone check
verifies only the supplied receipt and reports containment as not assessed,
because a single v2 receipt does not bind a posture capsule. Use `--chain DIR` to check chain continuity
and evaluate the proof of the chain's end.

### Unpinned (structural-only) verification

Without `--key`, the verifier checks the signature against the key declared in
the receipt. An unpinned run reports `UNPINNED` and **exits nonzero** by default:

```text
UNPINNED: receipt.json
UNPINNED — signature is self-consistent but the signer was NOT checked against a trusted key
  Action ID:   019...
  ...
```

Pass `--allow-unpinned` to acknowledge the reduced guarantee and exit 0 for a
structural-only check (for example, a quick local sanity check when you do not
have the key on hand):

```bash
pipelock verify-receipt receipt.json --allow-unpinned
```

Exit code 0 means the signature check passed with a pinned key or you explicitly
accepted an unpinned result, and the report was written. Exit code 1 means
invalid, malformed, unpinned without `--allow-unpinned`, or the report could not
be written.

## Verifying a Fleet Receipt Report

Fleet Receipt Reports are DSSE envelopes wrapping an in-toto Statement v1
payload with a versioned fleet-receipt predicate. New reports use `fleet-receipt/v2`;
the verifier also accepts archived `fleet-receipt/v1` reports. They summarize a fleet's
included signed audit batches and carry the mediated-fraction completeness
metric. They do not claim non-bypass; they prove the signed report's source set
and arithmetic for mediated actions inside that source set.

Generate a dedicated fleet-report signing key once (the `fleet-report-signing`
purpose is what `conductor fleet report --signing-key` requires):

```bash
pipelock signing key generate \
  --purpose fleet-report-signing \
  --out /etc/pipelock/keys/fleet-report.key \
  --id fleet-report-key
```

The key file embeds the public key; distribute its hex to verifiers. Generating
the key is free; minting a report is Enterprise-gated, verifying is free.

Enterprise operators mint a report from the local Conductor audit store:

```bash
pipelock conductor fleet report \
  --storage-dir /var/lib/pipelock/conductor \
  --org-id example-org \
  --fleet-id prod \
  --trusted-audit-key 'id=audit-key-1,org=example-org,fleet=prod,instance=follower-1,file=/etc/pipelock/keys/follower-1.pub' \
  --from 2026-06-13T00:00:00Z \
  --to 2026-06-14T00:00:00Z \
  --signing-key /etc/pipelock/keys/fleet-report.key \
  --out fleet-receipt.dsse.json
```

The mint command reads stored audit-batch envelopes and payloads locally. The
remote `conductor audit query` API stays metadata-only.

Both report versions need the trusted audit keys for the selected batches.
Repeat `--trusted-audit-key` for each signer. Use `file=` for a versioned
`pipelock-ed25519-public-v1` file, such as the public file saved by
`pipelock keygen`. Use `inline=` for the raw public hex from
`pipelock signing key export-public`. Use independently trusted records
to confirm which key belonged to each follower during the report window.
A current enrollment alone cannot establish who held an earlier key.

If the command reports `no enrolled audit key`, supply the missing audit keys.
For `conductor signature verification failed`, check the pin for the
`key_id` in the error. Its `id=` must match that value, its org, fleet and
instance scope must cover the follower that sent the batch, and its public
key must be that signer's key.

Use distinct audit key IDs across followers and rotations. The command
rejects duplicate IDs even with different instance scopes. If two keys
share an ID, a window that needs both cannot be signed with those inputs.
Preserve the original batches and pins. Do not widen a key's scope or
rename a signer in historical evidence.

Choose whole-second RFC3339 bounds for both report versions. The window
includes arrivals at `--from` and excludes arrivals at `--to`. To cover a
full minute, use the start of the next minute as the end. Time zone offsets
and zero fractions such as `.000Z` are accepted. Nonzero fractions stop
report creation because the signed bounds have whole-second precision.
Earlier producers could query fractional bounds and omit the fractions
when signing. Keep the original query alongside those reports. Verification
of an archived report cannot recover the omitted fractions.

Pin the report signer's Ed25519 public key with `--key`. Supply its 64 hex
characters or a public key file. For a signer label such as
`fleet-report-key`, pass exactly one trusted report key. With multiple
keys the verifier can only look up a signer by public-key hex. For a report
from before a rotation, use the trusted key for that period.

```bash
pipelock verify-receipt fleet-receipt.dsse.json --fleet-report --key fleet-report.pub
```

### Piping a report out of a distroless pod

The distroless Conductor image has no shell, `cat` or `tar`. Pass `--out -`
to write the DSSE envelope to stdout and the summary to stderr. Save stdout
to a new file in a private directory. Verify the file after the export
succeeds. Passing a pipe as `/dev/stdin` can fail during path resolution.
The shell refuses to overwrite an existing file. A failed export can leave
an empty or partial file. Use a new filename in both commands for a retry.

```bash
(
  umask 077
  set -C
  kubectl exec deploy/conductor -- pipelock conductor fleet report \
  --storage-dir /var/lib/pipelock/conductor \
  --org-id example-org --fleet-id prod \
  --trusted-audit-key 'id=audit-key-1,org=example-org,fleet=prod,instance=follower-1,file=/etc/pipelock/keys/follower-1.pub' \
  --from 2026-06-13T00:00:00Z --to 2026-06-14T00:00:00Z \
  --signing-key /etc/pipelock/keys/fleet-report.key \
  --out - > fleet-receipt.dsse.json
) && pipelock verify-receipt fleet-receipt.dsse.json --fleet-report --key fleet-report.pub
```

Output when the signature and arithmetic verify:

```text
FLEET RECEIPT VALID PREFIX, END UNPROVEN: fleet-receipt.dsse.json
  End proof:        VALID PREFIX, END UNPROVEN
  Signer:           fleet-report-key
  Payload SHA-256:  9c46a3...
  Org/Fleet:        example-org/prod
  Report ID:        019...
  Level:            L1
  Source batches:   12
  Total actions:    481
  Mediated fraction of included observed actions: 1
  Continuity:       cross_session_continuity_unproven (receiver observations unavailable)
```

The command exits 3 here. Neither fleet report format binds a final endpoint or proves that no batch is missing from either end of the window, so a verified report is a valid prefix rather than a complete record. Add `--allow-prefix` to return exit 0 while keeping the `VALID PREFIX, END UNPROVEN` label; the flag does not prove report completeness. A report that fails its signature, structure, or arithmetic checks still exits 1. The mediated fraction covers only the observed actions in the included batches. A `Reported dropped actions` line appears when followers reported dropping actions, and that total must equal the sum of the source batches' signed dropped counts.

Without `--key`, the verifier can check structure and self-consistency only,
and only when the report's signer key ID is the public key in hex. A report
signed with a label such as `fleet-report-key` needs `--key`. Without it, the
command exits 1 even with `--allow-unpinned`. For a report with a hex key ID, it
prints `FLEET RECEIPT UNPINNED` and exits non-zero unless `--allow-unpinned` is
passed. That acknowledgement still leaves the end unproven and exits 3 unless
`--allow-prefix` is also passed. Fleet reports do not accept `--expect-head`,
`--expect-seq`, or `--json`.

Fleet reports use v2 by default so independent recorder runs and v3 writers can
reuse sequence numbers within one window. Use `--report-version 1` when a v1
consumer is required; its original overlap checks still apply, and it refuses
a window in which a follower has batches from more than one recorder run,
because v1 can't record which run each batch came from. Update older
verifiers before producing v2. The report signer attests to payload-derived run
grouping; offline L1 does not replay those payloads or prove an honest restart.
See [the v2 contract](../specs/fleet-receipt-v2.md) and
[v2 verification](../specs/fleet-receipt-v2-verification.md) for the v2 wire
format, and [Fleet Receipt Report v1](../specs/fleet-receipt-v1.md) for v1.

### Comparing one recorder run with a fleet report

After an outage, a follower can resume delivery while earlier records are
still missing from a report. Enterprise operators can compare a stopped copy
of one recorder run with an existing signed v2 report. Use the exact session
ID from the recorder and public keys you trust independently for this fleet,
follower and time period. Check enrollment and key history separately if a
name was reused or a key changed.

```bash
pipelock conductor fleet compare \
  --report fleet-receipt.dsse.json --report-key fleet-report.pub \
  --recorder-dir ./offline-recorder --recorder-key follower-1.pub \
  --org-id example-org --fleet-id prod --instance-id follower-1 \
  --session proxy.run.0123456789abcdef0123456789abcdef
```

If the report was saved with an ML-DSA signature, add
`--mldsa-public-key HEX` to require it. The `.mldsa` file must be beside the
report.

The command reads local files and prints JSON counts. It never opens the
follower queue or the receiver database. Keep the original files unchanged.
Point `--recorder-dir` at one stopped recorder root. Set `--session` to the
exact session ID, without a path. Include the entire run from sequence zero,
even an empty file left by rotation. That file contributes no records and
cannot prove a clean stop.

If a crash left complete lines without a final checkpoint, the comparison
can count those entries as `uncheckpointed`. If a record lacks its final
newline, the command refuses the comparison and prints no counts. Keep
the original bytes. Adding a newline or trimming a partial entry would
change the evidence.

The command reads the selected run twice and checks that both reads saw
the same bytes. It accepts up to 1 MiB per record and 8 MiB for the signed
report. Supply the report and both public keys as regular files. Use paths
without symlinks for those files and the recorder directory. Each key file
can contain up to 1 MiB.

When you create a report, `--limit` caps the number of batches. The signed
history can include sessions outside the selected window, so even a
one-batch report can exceed 8 MiB. Keep the report intact. You can still
[verify the report](#verifying-a-fleet-receipt-report) separately.
That check cannot tell you which local records match.

If the 30-second comparison deadline expires, the command gives no verdict.
Keep the complete copy and try again on a faster or less busy machine.
Verification is mostly CPU work, so faster storage alone may not help.
Removing files can hide gaps.

The comparison supports recorder entry version 2 and a single trusted
recorder key. Use the existing verifiers for archived v1 reports and
receipt v3 streams.

For a session in a receipt group, copy the entire evidence directory,
including the other members, signed manifests and native Agent Evidence
Levels (AEL) files. The group must verify as `GROUP_VALID`. An incomplete group
cannot establish the selected session's end. Keep the original evidence
and use [group verification](#receipt-groups-with-multiple-chains) to inspect it.

A missing newline can be in any member. For a group check, find the
opening manifest (`receipt-group-<id>-open.json`) that lists the selected
session. Use that group ID and pass the trusted `--recorder-key` file
to `verify-receipt` as `--key`. If the directory spans multiple epochs,
use the epoch's relative path for `--location`. Keep the verifier
output private. It can name files and sessions.

Each count in `recorded` splits into five groups.

| Group | What the comparison established |
|---|---|
| `matched` | The report lists the same run, range, entry count, byte length, SHA-256 of the exact JSONL bytes and checkpoint hash. |
| `local_only` | A local checkpoint range has no overlap in this report. Check the report window and retention before concluding anything about loss. |
| `conflicting` | An overlapping batch disagrees with the local segment. A shorter range can end at the same checkpoint and still omit records. |
| `uncheckpointed` | No signed checkpoint range includes these entries. They follow the last checkpoint, or a crash left them before the session resumed. |
| `opening_outside_batch` | A signed session opening preceded its batch and the rest of that segment matches exactly. |

When entries follow the last checkpoint, `uncheckpointed_tail` gives
their inclusive `first_seq` and `last_seq` and their counts. If the run
has no checkpoint, the tail covers the whole run. These counts are
already in `uncheckpointed`. Subtract them to find uncovered entries
earlier in the run. Every completed batch can match while the last
decision is still missing from the report.

The recorder writes the group opening and its checkpoint before the
follower attaches its audit observer. They can appear under `local_only`
even when every fetch receipt matches. Look for `group_openings` and
`checkpoints` alongside the action and decision counts. The comparison
returns nonzero for that difference. It does not count either entry as a
missing request.

Even with one chain, setting `flight_recorder.checkpoint_interval` to `1`
puts the session opening in its own checkpoint range. Both entries can
precede the observer. Look for one `session_actions` entry and one
checkpoint under `local_only`. The comparison returns `differences` even
when all fetch actions and decisions match.

For recordings made with `receipt_chains` above `1`, check `local_only`
and `conflicting` for gaps beyond the opening. On followers that shared
one batch buffer across v2 sessions, interleaved entries could prevent
the follower from sending some or all batches.
`declared_drops` covers actions the follower reports losing before enqueue.
It can stay at zero when no later batch arrives. A receiver refusal or
exhausted retries after enqueue won't appear in that count, even if a
later batch arrives. If you kept follower metrics, also check
`pipelock_conductor_audit_deliveries_total{outcome="drop"}` for that period.

Where the report includes a range for this run, `local_only_position`
breaks down unmatched local records before, between and after its ranges.
Check `fetch_actions` and `fetch_decisions` separately. Session controls
also count as actions. A `report_only_batches` count means there was no
corresponding checkpoint range in this copy. `declared_drops` counts dropped
action receipts reported by the selected batches. These drops can overlap
local counts or come from another chain on the same follower. Keep them
separate when reconciling a run.

Exit 0 means `matched_selection`. The local end verified, all selected
batches matched, and the comparison found no uncheckpointed entries,
declared drops, unknown or pruned history, or arrivals outside the signed
window. Differences and partial results return nonzero with counts. Invalid
inputs return nonzero without a verdict. The signed window describes receipt
time. Older reports can omit fractional seconds from the original query.

The result relies on the report signer for the batch identities and envelope
digests. It cannot identify which delivery attempt was accepted, verify what
a caller received, prove the end of a fleet report or establish continuity
between runs. Repeat the comparison separately for each run.

#### Checking a retained batch after an outage

An expired batch can survive on the sender even when the receiver refused
it. To check a detached encrypted copy, add `--history-approval approval.json`
and `--history-keyring /secure/offline/queue-keys.json` to the comparison
above. Use a stopped archive. Keep the private keyring outside the archive.
Do not point the command at live queue files or submit old batches again.
If the follower wrote the batch without `conductor.durable_audit_queue_keyring`,
the copy is plaintext. Omit both history flags and compare the recorder
with the report directly. The history check accepts only encrypted copies.

Prepare the approval yourself in a directory you control. Never accept an
approval from the sender. Use your enrollment records to pin the audit
signer and its validity interval. Check current revocation records before
each use. The command has no live roster connection. It trusts your
disposition and custody time. If either is unknown, omit both flags.

The approval is one JSON object. Include all of these fields.

| Fields | Value |
|---|---|
| `org_id`, `fleet_id`, `instance_id`, `session` | The exact scope of this comparison. |
| `signer_id`, `public_key` | The enrolled audit signing key ID and public key string. This check supports one signer using the same key as the recorder. |
| `valid_from`, `valid_until` | RFC 3339 times for the start and exclusive end of that key's authorization. |
| `status` | `active` during the interval or `retired` after it ends. Never use a revoked key. |
| `observed_at` | RFC 3339 time when you independently held all the listed ciphertexts. It must fall inside the interval and at or after each signed emission. A sender timestamp alone cannot establish custody. |
| `records` | Nonempty array of lowercase SHA-256 hex digests of the encrypted files. Place each copy beside the approval as `<digest>.json`. |

Use regular files without symlinks. The approval can contain up to 1 MiB.
The encrypted copies together can contain up to 8 MiB, including repeats.
The comparison checks the encrypted records, batch signatures, run identity
and exact checkpoint bytes. A conflict, missing checkpoint or invalid copy
prevents a verdict for the entire selection.

`verified_history.additional_local_only` counts a subset of `local_only`.
Each span keeps its signed emission time and declared drops. An exact batch
already in this report has `already_in_report` set and adds nothing.
Repeated copies increment `duplicate_copies`. The command checks the files
again each time. It never writes a receipt time or changes the signed report.
The original comparison status and exit code still describe the report.
An unsigned tail stays uncheckpointed.

## Verifying a receipt chain

Pass a flight recorder JSONL file (or `--chain DIR` for a multi-file chain that
spans restarts or rotations for one recorder session/writer stream) and pin the
trusted key:

The `evidence-proxy-0.jsonl` filenames in the historical examples below are legacy samples. A current process writes `evidence-proxy.run.<id>-0.jsonl`. A file argument checks only that shard; use `--chain DIR --session proxy.run.<id>` to check every shard of one run, or omit `--session` to check every run and link in the directory.

```bash
pipelock verify-receipt evidence-proxy-0.jsonl --key 70b991eb...
```

Output when a terminal signed session close proves the selected action-chain endpoint:

```text
CHAIN VALID: evidence-proxy-0.jsonl
  Receipts:  142
  Final seq: 141
  Root hash:  sha256:e5f6a7b8...
  Start:     2026-04-10T14:00:00Z
  End:       2026-04-10T15:30:00Z
  Signer:    70b991eb...
```

Chain verification checks:

- Every receipt's Ed25519 signature is valid against its signer key.
- `chain_seq` increments by exactly 1 from 0 to N-1 (per segment; see rotation below).
- The first receipt either has the legacy `chain_prev_hash: "genesis"` or a
  v3.1 bound-genesis `g1:<sha256>` value derived from the signed
  `session_open` record.
- Each subsequent receipt's `chain_prev_hash` equals the SHA-256 hash of
  the previous receipt's canonical JSON. When the previous receipt carries a
  top-level `ext` member, that JSON ends with `"ext":` followed by the ext
  value's source bytes, compacted and HTML-escaped the way Go's
  `encoding/json` re-encodes raw JSON, with key order, number spelling, and
  escape spelling kept as written. An explicit `"ext": null` is included; an
  absent `ext` adds nothing. Editing `ext` after the next receipt links it
  breaks the chain. Adding or removing whitespace between JSON tokens does
  not, but whitespace inside a string value is part of the value.
- Signed v1 objects reject unknown fields. Only the unsigned top-level `ext`
  object may carry advisory forward-compatible metadata. The signature never
  covers it and its value never contributes to a verified claim; only its
  bytes join the chain link hash.
- In a flight-recorder file, the chain is the `action_receipt` subsequence.
  `evidence_receipt` entries form a separate signed chain. Every verifier checks both chains when both are present. A file with only `evidence_receipt` entries is verified as an EvidenceReceipt v2 chain.

Receipt mode verifies both signed receipt subsequences and checks the recorder hash chain when recorder metadata is present. Historical receipt-only wrappers have no outer chain to check; mixed receipt-only and recorder entries are refused. Add `--whole-recorder` to authenticate the outer boundary with a `transcript_root` and its trailing signed checkpoint.

A valid receipt prefix prints `VALID PREFIX, END UNPROVEN` and exits 3. Exit 0 requires proof of the endpoint for the declared scope: a terminal signed `session_close` binding the final head, sequence, and count; a whole-recorder transcript root covered by its trailing signed checkpoint (both only in a per-run session); a complete receipt-group close; or an independently known final receipt hash or sequence supplied with `--expect-head` or `--expect-seq`. A signer key establishes trust in the signer, not the endpoint. Restart links and recovery seals don't prove an end.

A run's EvidenceReceipt v2 chain has no terminal record, so in receipt-chain mode a single-chain recorder run that recorded v2 receipts reports `VALID PREFIX, END UNPROVEN` and exits 3 even after a clean shutdown. A directory written with `flight_recorder.receipt_chains` above 1 is checked as a receipt group instead, and a closed group that verifies exits 0 with `GROUP_VALID`. Verify a recorder directory with `pipelock verify-receipt --chain <dir> --whole-recorder`, which proves the end from the run's transcript root. The standalone `pipelock-verifier`, the TypeScript and Rust verifiers, and the in-repository Python reference verifier have no whole-recorder mode; with them, pin the end with `--expect-head` or `--expect-seq` from an independently retained head, or accept the prefix explicitly with `--allow-prefix`. The published PyPI package `pipelock-verify` 0.5.0 lacks these options on its v1/v2 chain reader. That reader checks the ActionReceipt v1 and EvidenceReceipt v2 chains in a recorder file, has no v1/v2 chain end proof, and exits 0 when those chains verify, so its result doesn't replace `--whole-recorder` (its separate `pipelock-verify v3` reader accepts `--expect-head` and `--expect-seq` pins on v3 streams).

Pipelock has recorded each run under its own per-run session (`<base>.run.<id>`) since v3.6.0. Older releases recorded every run under one shared session such as `proxy` and resumed that chain after each restart, so a close or seal there doesn't show that nothing came after it. Those chains exit 3. In receipt-chain mode, pin the endpoint with `--expect-head` or `--expect-seq`. Under `--whole-recorder` a receipt pin can't authenticate the recorder entries, so it never proves the end there; use `--allow-prefix` to accept the prefix.

`--allow-prefix` accepts a valid prefix with exit 0 while keeping the same prefix label in text and JSON. It never accepts invalid evidence or a mismatching endpoint pin. In mixed v1/v2 input, both chains need end proof; an endpoint pin applies to the v2 chain. Directory verification requires proof for every selected run. It doesn't prove that no run is missing: deleting a whole run together with its restart link file isn't detected. Select one run with `--session` before supplying a pin when several runs are present.

With `--whole-recorder`, unsealed runs are listed under `INCOMPLETE RUNS` and return exit 3 unless `--allow-prefix` is set. Add `--require-seal` to make a missing seal invalid evidence (exit 1), even with `--allow-prefix`. Receipt-only pins don't authenticate unsigned recorder entries, so whole-recorder success still requires its signed outer boundary.

`--json` exposes `integrity`, `end_proof` (`proven` and the evidence checked), `scope`, and `status`. Signer trust remains separate in the chain reports. The scope is `receipt_chain`, `whole_recorder`, `receipt_group`, or `chain_set`.

Full chain verification with `--chain DIR` or `--whole-recorder` is for a recorder that isn't being written while it's verified. Stop the writer first, or verify an atomic filesystem snapshot of the recorder directory. A plain copy taken while the writer is still running can capture shards at different moments, so a clean result on it proves the integrity of what was copied, not that the recorder's full evidence was checked. Concurrent modification is detected on a best-effort basis: a shard or `chain-link-*.json` file that is added, removed, replaced, or resized, or a link file whose bytes change, fails the result with `RECORDER CHANGED DURING VERIFICATION` instead of a verdict on the evidence. A same-size in-place rewrite of a shard by a process with write access to the evidence directory is outside what an offline verifier can rule out. To check a live recorder, run `pipelock evidence doctor DIR`, which checks link files and chain structure and tolerates a recorder that is still being written.

After signing-key rotation, the root covers the final signing segment while verification checks every trusted segment and rotation continuity.

The seal doesn't cover the trailing checkpoint written after it. Any other entry after the seal is reported as `INCOMPLETE` because the seal didn't commit to it.

Signed checkpoints authenticate entries that aren't receipts, such as decisions and captures. Each checkpoint signs the chain hash of all earlier entries; `--whole-recorder` verifies these signatures against the pinned keys and reports the anchor state.

The seal must be covered by the signed checkpoint written after the root. By default, verification refuses when no signed checkpoint follows the seal, since an older checkpoint doesn't prove the seal was included.

If `flight_recorder.sign_checkpoints` is `false`, or the last entry filled a shard so no trailing checkpoint was written, pass `--allow-unanchored-seal` to inspect the recorder. Its endpoint remains unproven, and it exits 3 unless `--allow-prefix` is also set. The output identifies entries that are hash-linked but not authenticated.

As with a single receipt, an unpinned chain run (no `--key`) prints
`CHAIN UNPINNED` and exits non-zero unless you pass `--allow-unpinned`; pinning
the key is what proves the chain came from a signer you trust.

If any check fails, the output reports which sequence number broke the chain.
Current writers use separate per-run sessions, even in a shared directory.
In older evidence from writers sharing one session, a `chain_prev_hash`
mismatch can be caused by a recorder fork rather than by after-the-fact
tampering. Run `pipelock evidence doctor DIR` to surface the structural damage
for investigation. The doctor reports symptoms such as duplicate sequence
numbers, conflicting predecessor hashes, and entries whose contents no longer
match their recorded hash. Those symptoms narrow the cause but do not by
themselves establish it: a fork and a crafted edit can present the same
structure.

### Verifying a recovery seal

When a run starts after recovering a torn predecessor shard, its signed `recovery_seal` claim uses the same `chain-link-<predecessor>.json` slot as a continuous `ChainLink` v1. Run `pipelock verify-receipt --chain DIR --key KEY` to verify the directory. The verifier checks the seal against the retained damaged bytes, the complete recorder prefix, and the successor's signed `session_open`. It reports `attested_discontinuity` separately from a continuous link and still exits nonzero because the evidence contains damage.

`pipelock evidence doctor DIR` checks the seal's signature and placement but doesn't decide whether its signing key is trusted. A missing seal leaves the successor unlinked. A tampered seal, changed shard, or seal placed against a different run fails binding checks. Older strict verifiers reject the new claim format rather than treating it as a continuous link. See the [recovery seal v1 specification](../specs/evidence-recovery-seal-v1.md) for the wire format and limits of this attestation.

### Falsify a captured record

The runnable [receipt verification example](../../examples/receipt-verify/README.md)
captures a blocked request, verifies it with a pinned key, then in step 5 changes
the blocked receipt's `detail.action_record.verdict` from `block` to `allow`.
The verifier refuses the modified capture (exit 1) with a recorder hash mismatch. The next step changes the standalone receipt and requires a signature failure. The captured-file check produces this output excerpt:

```text
CHAIN BROKEN: /tmp/.../tampered/evidence-proxy.run.<id>-0.jsonl
  Error:    recorder entry hash chain: entry seq 0: hash mismatch: ...
```

Receipt-chain verification authenticates the signed `action_record`, including the action, policy hash, verdict, target, and chain linkage. It also checks the outer recorder hash chain when present, but unsigned outer fields don't gain signer authentication from hash linkage alone. An entry's `type` selects which receipt chain is extracted; unknown types fail closed. Changing a signed receipt field demonstrates a signature failure even if an editor recomputes the outer hashes.

### Compacting an over-cap recorder directory

The display readers have limits. Query and the dashboard consider at most 256 directory entries when finding a session’s shards. `evidence view` and `evidence serve` list the full directory, read up to 5,000 recorder entries of the chosen session, and show up to 500 timeline rows. These readers have an 8 MiB read budget per shard and can return a partial result when a read reaches that budget. `verify-receipt`, including `--whole-recorder` and `--group`, reads a session's complete history without those display limits, and so do receipt group close, successor creation and automatic anchoring. Their native AEL verification still has the [256 MiB run-stream limit](#receipt-groups-with-multiple-chains) described below. Compaction only keeps the display surfaces usable. Stop the recorder and isolate the selected session as described below before running the offline compaction ceremony. The compactor has its own bounded reader for legacy oversized shards, so a normal `pipelock evidence doctor` run isn't a prerequisite.

```bash
sudo systemctl stop pipelock.service
sudo pipelock evidence compact \
  --receipt-dir /var/lib/pipelock/recorder \
  --session proxy \
  --key /etc/pipelock/keys/flight-recorder-signing.key.pub
```

`proxy` is the session older binaries wrote. Current binaries record one chain per process run, so pass the over-cap run session instead, for example `--session proxy.run.<id>`. The compactor requires its input directory to contain only that run's shards: `--session` does not filter a mixed directory. While the recorder is stopped, make a backup of the entire directory, then move every other run's shards and all link files to a separate, protected sibling directory. Check that only the selected run's shards remain before running compaction. After compaction, move the isolated files back into the active directory without replacing any compacted shard, verify the restored run directory and restart continuity, then start the recorder with `sudo systemctl start pipelock.service`. Retain both the full backup and the compactor's archive until verification succeeds. If the isolated files include raw-escrow sidecars, preserve them in the backup and restore them with the same names; the compactor cannot process sidecars in its input directory.

The command refuses to run while a recorder holds the directory lock. It accepts oversized legacy input and uses bounded record memory. It verifies the trusted recorder hash chain, checkpoint signatures, and signed v1 or v2 receipts before and after compaction. It copies each JSONL record line without changing its bytes and keeps every replacement shard at or below the 8 MiB read limit. Linux installs the new active directory with one atomic exchange. The original directory then becomes a timestamped sibling archive with SHA-256 digests and byte mappings.

Recorder histories created with checkpoint signing disabled contain unsigned checkpoints. The compactor preserves them only when a later checkpoint has a valid signature that seals the earlier records through the recorder hash chain. It reports the exact count and exits non-zero. Inspect the source, then rerun with `--allow-unsigned-checkpoints=N` to acknowledge that count. The compactor refuses an unsigned checkpoint at the end of the chain because no later signature covers it, and refuses histories with more than 10,000 unsigned checkpoints so manifest generation remains bounded. The archive manifest lists each acknowledged checkpoint and the later-signature coverage result. Signed checkpoints still require a valid signature.

Early version 1 recorders could append another `seq=0` genesis after a restart. Those entries form independent histories, so `evidence compact` refuses to put them back into a live recorder directory. Use `pipelock evidence inspect-epochs --receipt-dir /path/to/recorder --session proxy --key /path/to/public-key --out /safe/path/proxy-boundaries.json` while the recorder is stopped. The command verifies each history separately, writes the exact boundary hashes and source-file digests to a new `0600` file outside the evidence directory, and prints that file's SHA-256. Keep the file and digest together. A later retirement ceremony can use them to prove that it handled the inspected bytes instead of trusting an epoch count.

Earlier recorder output may contain an entire signed v1 receipt replaced by a redaction tombstone. That receipt and its chain position can't be recovered. The compactor accepts known middle-of-chain tombstones and reports `receipt proof: DEGRADED`; a tombstone at the first or last v1 receipt is refused because the published directory would not be safe to resume. The command exits non-zero and reports the observed middle-gap count; after inspection, rerun with `--allow-degraded-receipts=N` to acknowledge exactly that count. After each gap, it verifies the remaining signed receipts as a contiguous suffix; the first predecessor remains untrusted, while deletion, reordering, or splicing later in that suffix still fails. The version 2 archive manifest records every tombstone, whether a later signed recorder checkpoint covers it, and each verified suffix boundary. It doesn't publish a complete v1 chain head for a degraded chain. Any other malformed receipt still stops compaction.

This version accepts exactly one session, up to 4,096 input shards, and no raw-escrow sidecars in the active directory. It refuses mixed directories, unknown record types, duplicate shard starts, symlinks, and sources that change during the ceremony. A failed check leaves the original directory active. Restart the recorder after either success or failure. Retain the archive until bounded reads and fresh emission succeed; general receipt verification correctly remains non-green for a degraded historical chain.

### Completeness analysis

`pipelock-verifier completeness` analyzes the signed session lifecycle evidence
in a receipt chain. The best possible result is LIMITED, never COMPLETE, PASS,
or OK: Pipelock can bound mediated egress it observed, but cannot prove the
agent had no path outside that boundary.

```bash
pipelock-verifier completeness /var/lib/pipelock/evidence \
  --session agent-a \
  --key /etc/pipelock/keys/flight-recorder-signing.key.pub
```

The report covers one chain. A recorder writes one chain per run, named
`proxy.run.<id>`, so without `--session` the command analyzes the directory's
only `proxy` chain. When the directory holds several, it lists them and exits
2 instead of picking one; pass `--session proxy.run.<id>` to choose. A
directory upgraded from an older release that still holds the shared `proxy`
chain keeps analyzing that chain and names the run chains on stderr. An
explicit `--session` is used exactly as given. Completeness analysis does not
read receipt-group shards (`flight_recorder.receipt_chains` above 1); for a
directory that holds them it exits 2 and names `pipelock-verifier chain
RUNDIR --dir --key KEY`, which verifies the group against the trusted signer
key.

Exit code 0 means a LIMITED result. Exit code 1 means BROKEN or UNVERIFIED
completeness evidence (UNVERIFIED includes a directory with no matching
chain), an unpinned non-empty chain without `--allow-unpinned`, or another
verifier failure. Exit code 2 means a tool, IO, extraction or key-resolution
error, including a directory with several chains and no `--session`.

### Receipt groups with multiple chains

Set `flight_recorder.receipt_chains` to 2–32 to enable signed receipt groups. The Go, TypeScript, Rust, and in-repository Python verifiers check the complete group with pinned signer keys. The published PyPI package `pipelock-verify` 0.5.0 verifies ActionReceipt v1 and EvidenceReceipt v2 chains in a standalone file starting at sequence zero, not the group or later rotated shard files that begin after sequence zero; use `pipelock verify-receipt`, `pipelock-verifier`, `@pipelock/verifier-ts` 0.6.23 or `pipelock-verifier-rs` 0.6.23 for group evidence. The default of one chain keeps the existing single-chain format.

With `flight_recorder.receipt_chains > 1`, one process writes several independent run sessions. A signed group opening lists their exact session IDs and signer. Each shard has its own signed `session_open`, action and evidence receipts, `session_close`, transcript root, and final checkpoint. The signed group close names every final shard head. A restarted process writes a new group and a signed transition to its predecessor.

Before a restarted proxy listens, it verifies a closed terminal group's shards against their signed opening and close, including the recorder hash chain, checkpoint signatures, ActionReceipt v1 and EvidenceReceipt v2 chains, transcript roots and native AEL heads. Required transitions also verify their predecessor heads. An unclosed terminal group or transition predecessor requires a verified complete prefix and proof that its writer is gone, with a recovery seal for a torn tail. Other sessions in the directory retain whole-v1-chain verification against the pinned keys. Native AEL inventory verifies signed run ownership and each run's present complete records, requiring a signed native close when the recorder run is complete. Historical inventory-only sessions don't gain checkpoint-signature or v2-chain verification from this startup check.

If startup reports a missing transition, stop the recorder and repair the
terminal group with the private key that signed its opening.

```bash
pipelock evidence repair-group-transition --dir <evidence-dir> --group <group-id> --key-file <opening-key>
```

Add `--prior-signer <hex-key>` for each earlier signer after a rotation. Repair
verifies the predecessor and the successor's signed shard openings before
publishing the missing transition. It requires all successor shard openings and
their native AEL files. If the interruption left one missing or unreadable,
preserve the directory for investigation. The repaired group still reports
`GROUP_INCOMPLETE` if it lacks a signed close.

Startup shares proofs within that restart and verifies independent shards in parallel, bounded by the shard membership and Go's `GOMAXPROCS`. Restart time still grows with the amount of recorded history, including history before an empty successor. While verification reads bytes or authenticates records, `pipelock run` reports progress to systemd through `EXTEND_TIMEOUT_USEC`, using the 90-second startup budget that `contain install` writes as `TimeoutStartSec`. The first extension is sent as soon as work is observed. Further extensions are spaced at least 45 seconds (half the budget) apart and sent only while progress was observed. A failure to send an extension is logged once and disables further extensions, after which systemd enforces its own start timeout. A verifier that stops progressing for 90 seconds permanently loses extension eligibility. Pipelock sends `READY=1` only after verification and listener binding. Without a systemd notification socket, startup performs the same verification without sending progress notifications.

The group ID is the 32-character hex value in `receipt-group-<group-id>-open.json`. Verify that ID against the evidence directory and pin every trusted signer key involved in a rotation:

```bash
pipelock verify-receipt --chain /var/lib/pipelock/evidence --group <group-id> --key old.pub --key new.pub
pipelock-verifier chain /var/lib/pipelock/evidence --dir --group <group-id> --key old.pub --key new.pub
```

`GROUP_VALID` means the listed shards, signed close, and any required predecessor transition verified. Each shard's ActionReceipt v1 chain and EvidenceReceipt v2 chain both verify against the group signer, and every other session in the directory (a neighbor group, the predecessor, or a legacy run) is checked as a whole v1 chain against the pinned keys, not only its `session_open`. An unclosed predecessor is checked over its complete prefix, including every checkpoint signature and both receipt chains, with or without a recovery seal, and only once its writer is provably gone: the run's `writer-<session>.lock` file must exist and no live writer may hold it, so a missing lock file or a live writer is `GROUP_INVALID`. The Go, TypeScript, Rust, and in-repository Python verifiers return the same verdict on these checks, with one limitation: Node has no `flock`, so the TypeScript verifier reads `/proc/locks` and trusts it only in the initial PID namespace (the kernel filters that file by PID namespace). Inside a container it returns `GROUP_INVALID` for an unclosed predecessor; verify such a group with the Go, Rust or in-repository Python verifier. `GROUP_INCOMPLETE` means the opening has no signed close; it is not a complete evidence verdict. `GROUP_INCOMPLETE` makes no group authenticity claim; only `GROUP_VALID` does. `GROUP_INVALID` means a required file or binding failed verification. The group check exits nonzero for both incomplete and invalid results. A single shard can verify while another is missing, so a shard result must not be used as a group verdict. An independent copy of the opening digest is needed to detect an entire first or final group withheld from the directory.

Every native AEL run claimed by a pinned signed `session_open` has its present newline-terminated records authenticated against that signer, including when the recorder tail is open or truncated. A final fragment without a newline is ignored as a torn live write, even when it is valid JSON or the file has no complete line yet. The same rule applies to receipt entries in group verification. A torn tail alone leaves an open group incomplete; a bad newline-terminated record makes the group invalid. An open neighbor is reported explicitly. A signed recovery seal separately checks damaged final bytes before it can attach; those bytes do not become group entries. A completed recorder run also requires the signed native AEL close. Every native AEL line is limited to 1 MiB including its newline, blank lines included, in all four verifiers. The Python verifier holds each other session it checks in memory, so it refuses a session larger than 1 GiB as `GROUP_INVALID` and names the Go verifier, which streams those sessions. Evidence filenames use the last dash to separate session from sequence; nonnumeric or overflowing sequence suffixes map to zero, and two names for one session and sequence are invalid.

Each native AEL run stream is limited to 256 MiB in the Go, TypeScript, Rust, and in-repository Python verifiers. The writer reserves room for admitted evidence and the signed native close. If any shard cannot reserve the next unit, all shards stop admitting work. Pipelock lets admitted work settle, closes open streams with signed terminal evidence, seals the run and exits 1 for a supervised restart. With multiple chains, it verifies each shard head before publishing the signed group close. The first 16 DLP advisory warnings per unit are signed individually, and an additional signed warning carries the overflow count per pattern. The audit log records every warning. Before forwarding a request that matches credential-audience or issuer-cookie allows, Pipelock reserves one receipt slot per allow. If the reservation fails, Pipelock refuses the request before forwarding it. Go verification reports `native AEL stream exceeds 256 MiB` for an oversized stream, including older streams already on disk. Startup verifies the preceding native evidence before opening a successor. If startup refuses an oversized predecessor, preserve the original evidence directory and set `flight_recorder.dir` to a new empty directory for the restart. The new directory begins a separate evidence history.

Group verification compares directory entry names and file metadata before and after reading the evidence, including native AEL files. It also checks the signatures and hashes of evidence it reads. The directory comparison does not hash every file twice: a concurrent rewrite that preserves both size and modification time may escape that change check. Verify a stable snapshot of the evidence directory when another process could modify it.

The native AEL manifest names the recorder and public key that verification reads. Extra files inside an AEL run directory are outside that manifest and aren't verified evidence; a valid group verdict says nothing about their contents.

Changing the key file while a multi-chain proxy runs closes the old group under its existing key and stops the process for a supervisor restart. If the close fails, the old group remains incomplete. The restarted process opens its successor under the new key. A restarted Guard or MCP process that no longer holds the old private key cannot create a late close for the predecessor.

`pipelock evidence doctor` checks individual recorder chains but does not verify group completeness; it exits nonzero when group artifacts are present and directs you to `verify-receipt --chain` with trusted keys. `pipelock evidence compact` refuses a group directory because rewriting one shard would invalidate the signed group. Epoch inspection and pin verification also refuse grouped evidence. Keep the complete directory intact for group verification. Automatic receipt anchoring is available only with one chain; a multi-chain configuration that enables it is rejected. Manual single-chain receipt anchoring refuses a grouped directory as well.

The dashboard's session evidence and trust views refuse directories containing receipt groups. Use `verify-receipt --chain` with trusted keys for a group verdict; a dashboard view of one shard cannot establish that the whole group is complete.

### Chains that rotated the signing key

A chain whose signing key was rotated mid-life splits into **segments**. The
verifier understands this: a segment boundary is a sequence-0 receipt carrying a
`KeyTransition` marker that links to the prior segment's tail hash, so the
cross-segment hash chain still proves nothing was inserted or dropped at the
rotation. Pass `--key` once per trusted segment key:

```bash
pipelock verify-receipt --chain /var/lib/pipelock/evidence --key old.pub --key new.pub
```

A rotated chain reports each segment and its signer for you to confirm:

```text
CHAIN VALID: /var/lib/pipelock/evidence (session proxy)
  ...
  Segments:  2 (signing key rotated)
  CONFIRM every signer key below is one of yours:
    segment 0: seq 0-140  signer 70b991eb...
    segment 1: seq 0-87   signer a1b2c3d4...  (key rotation)
```

If a segment is signed by a key you did not pass, the chain reports
`CHAIN BROKEN` and names the untrusted signer key — re-run with a `--key` for
each key you trust. The verifier proves the segments are cryptographically
linked; only the operator knows whether every key is one of theirs.

## Computing a transcript root

The transcript root is the hash of the final receipt in the verified writer
chain, serving as a tamper-evident summary of the records in that chain:

```bash
pipelock transcript-root evidence-proxy-0.jsonl --key 70b991eb...
```

```
Transcript Root: evidence-proxy-0.jsonl
  Session:       proxy
  Root hash:     sha256:e5f6a7b8...
  Receipt count: 142
  Final seq:     141
  Start:         2026-04-10T14:00:00Z
  End:           2026-04-10T15:30:00Z
```

The `--key` flag is required for transcript roots: the root is only
meaningful if every receipt in the selected writer chain was verified against a
trusted key.

For a directory with one run chain, `transcript-root --chain DIR` selects that
run. If the directory has several run chains, pass `--session` with the exact
run ID. A transcript root summarizes one chain, not the whole directory.

When verifying a file-based evidence capture, `transcript-root` derives the
`SessionID` from the first entry in the file rather than the `--session`
flag (which still controls the session ID for directory-based chain scans).
An empty evidence file — zero receipts — fails with a non-zero exit code
rather than silently printing a valid-looking root, so scripts can trust an
exit-0 status to mean receipts were present and the selected writer chain
verified.

`verify-receipt --chain DIR --whole-recorder` checks every run chain. A clean
report describes one chain: `--clean-report` selects a lone run, and requires
`--session` when several runs are present. An empty report is an error.

New clean reports use `schema_version: pipelock.clean_report.v2`. The
[v2 schema](../evidence/clean-report-v2.schema.json) requires `integrity`,
`end_proof`, `scope`, and `status`, along with `verification_mode`, `chain`, and
`actions`. `pinned_provenance` means the signer matched an operator-supplied key;
`unpinned_structural` means `--allow-unpinned` accepted a self-consistent chain
without signer provenance. `CHAIN UNPINNED` requires valid integrity and a proven
end. An open prefix keeps `VALID PREFIX, END UNPROVEN` and returns 3 after writing
the report. `--allow-prefix` changes that exit to 0 while preserving the status.

Readers must dispatch by `schema_version` and reject unknown versions. Historical
`pipelock.clean_report.v1` reports still use the unchanged
[v1 schema](../evidence/clean-report-v1.schema.json), which has no top-level
integrity or endpoint fields and rejects extended reports. Do not infer end proof
from v1 reports. For older reports with no verification mode, treat signer trust
as unknown and require re-verification before accepting provenance.

## Anchoring receipts

`pipelock anchor receipts` verifies a receipt chain with pinned signer keys,
writes the verified chain head to an anchor backend, and emits an anchor bundle
for later offline verification.

The `--out` path must name a file inside the receipt directory. Relative paths are resolved from that directory; absolute paths outside it are rejected.

With `--dir`, anchoring selects a lone run chain automatically. If the
directory holds several runs, pass `--session` with the exact run ID; each
anchor bundle covers one chain.

Before it submits anything, `anchor receipts` checks the checkpoint against the
anchor state already recorded in the directory. A checkpoint that is already
anchored, or that conflicts with a recorded one at the same coverage, is refused
before the backend is contacted. A remote log entry can't be withdrawn, so the
refusal comes first.

The local backend is deterministic test/development plumbing, not an
operator-independent witness:

Local anchor appends require file sync before returning a proof. If the log has a torn final write, the next submission preserves that file and continues the verified complete prefix in a numbered `.segment-` file beside it. Keep those files together for local proof verification. Reading the damaged file directly still reports a torn tail; an invalid complete entry or hash link stops submissions.

```bash
pipelock anchor receipts /var/lib/pipelock/evidence \
  --dir \
  --session agent-a \
  --key /etc/pipelock/keys/flight-recorder-signing.key.pub \
  --backend local \
  --local-log /var/lib/pipelock/anchors/local-log.jsonl \
  --out /var/lib/pipelock/evidence/agent-a.anchor.json
```

The Rekor backend submits checkpoint material to a remote transparency log. It
has no public default URL: name the log explicitly and acknowledge the remote
submission. The hashedrekord data hash is `sha512`, which Ed25519 Rekor v1
requires; the `--rekor-hash-algorithm` flag accepts only `sha512` and rejects
anything else.

```bash
pipelock anchor receipts /var/lib/pipelock/evidence \
  --dir \
  --session agent-a \
  --key /etc/pipelock/keys/flight-recorder-signing.key.pub \
  --backend rekor \
  --rekor-url https://rekor.vendor.example \
  --rekor-key /etc/pipelock/keys/rekor-checkpoint.key \
  --yes-send-to-remote-log \
  --out /var/lib/pipelock/evidence/agent-a.rekor-anchor.json
```

Offline independent verification requires the receipt signer key and a pinned
Rekor log public key. Without `--rekor-log-key`, Rekor inclusion material is not
trusted.

```bash
pipelock-verifier independent /var/lib/pipelock/evidence \
  --dir \
  --session agent-a \
  --bundle /var/lib/pipelock/evidence/agent-a.rekor-anchor.json \
  --key /etc/pipelock/keys/flight-recorder-signing.key.pub \
  --rekor-log-key /etc/pipelock/keys/rekor-log.pub
```

With `--dir` and no `--session`, `pipelock-verifier independent` reads the session
the bundle anchored, which is the run ID for a per-run chain. Pass `--session` to
read a different one.

An anchor bundle covers the receipts that existed when it was made. The live
chain keeps growing, so `pipelock-verifier independent` recomputes the checkpoint
over the first `receipt_count` receipts. A chain shorter than the bundle claims
fails.

Receipts after the anchored prefix are not ignored. The verifier checks them as
a chain (hash linkage and signatures under the `--key` values you supplied) and
exits non-zero if the tail is broken, for example a tampered or re-signed
receipt. When the tail verifies, the verdict stays valid, the OK line names the
split (`receipts 0..2 of 5 anchored, 3..4 chain-verified`), and stderr carries a
note that the later receipts are chain-verified but not anchored.

With `--json` the verdict adds three fields next to the existing ones:

| Field | Meaning |
|-------|---------|
| `covered_receipts` | Leading receipts the anchor commits to. |
| `chain_length` | Receipts supplied to the verifier. |
| `tail_chain_verified` | `true` when receipts after the anchored prefix exist and verified as a chain. |

The tail is only chain-verified: a holder of the signing key can forge it, and
no anchor vouches for it. By default that still counts as valid. To treat it as
a failure, the way the dashboard treats a stale anchor, add
`--require-full-coverage`: verification then exits non-zero with `valid: false`
whenever `covered_receipts` is less than `chain_length`. A fully anchored chain
is unaffected.

```bash
pipelock-verifier independent /var/lib/pipelock/evidence \
  --dir --session agent-a \
  --bundle /var/lib/pipelock/evidence/agent-a.rekor-anchor.json \
  --key /etc/pipelock/keys/flight-recorder-signing.key.pub \
  --rekor-log-key /etc/pipelock/keys/rekor-log.pub \
  --require-full-coverage
```

Honest limit: anchoring narrows post-anchor omission and tampering windows, but
it does not prove real-time truth by whoever held the receipt signing key and
does not prove traffic outside the mediated boundary did not happen.

### Automatic runtime anchoring

`pipelock run` can anchor the live `proxy` receipt chain without a separate
scheduled CLI job. Configuring exactly one anchor point is the opt-in; there is
no enable flag and no public Rekor URL default. With no `rekor_url` or
`local_log`, runtime anchoring is completely inert and receipts remain locally
tamper-evident only.

```yaml
flight_recorder:
  dir: /var/lib/pipelock/evidence
  signing_key_path: /etc/pipelock/keys/flight-recorder-signing.key
  anchor:
    rekor_url: https://rekor.internal.example
    rekor_key_path: /etc/pipelock/keys/rekor-entry.key
    interval: 1h
    receipt_threshold: 1000
```

The first pass that finds at least one receipt anchors immediately. After that,
the time and receipt-count triggers are ORed: a new checkpoint is submitted when
either `interval` has elapsed or `receipt_threshold` new receipts have arrived.
Set either trigger to `0` to disable it; at least one must remain active. Trigger
changes and anchor-point additions/removals take effect on config reload. The
loop never submits an unchanged or empty receipt head.

Rekor submission uses the v1 `hashedrekord` API. Only the checkpoint's SHA-512
digest and signature leave the box; receipt content is never submitted. The
configured `rekor_key_path` Ed25519 key signs the log entry and is reloaded for
each attempt so replacing the key file does not require restarting Pipelock.
Pipelock does not currently verify that this key differs from the receipt
signing key.

Anchoring is fail-degraded, not a traffic gate. An unavailable log, unreadable
entry key, invalid chain, write failure, or a non-Rekor backend proof that
fails its own verification right after submission (never persisted) increments
`pipelock_evidence_auto_anchor_failures_total`, records the last error in the
`/stats` evidence-health JSON, and prints a `CRITICAL` line to stderr. Rekor
proofs are the one exception: the runtime holds no Rekor log public key, so
they are recorded unverified and checked only offline, with
`pipelock-verifier independent --rekor-log-key`. Proxy traffic and receipt
emission continue without waiting for the retry, which runs on a later pass. Successful markers feed the `anchoring_fresh` evidence-health
diagnostic and anchor-lag metrics. They do not award an AEL grade. The deprecated
`current_ael` surface is unavailable because a live process cannot independently
grade its own evidence.

The log operator determines the ceiling of the proof. A self-hosted Rekor log
adds tamper evidence and durability, but it is not independent from its
operator. A public log can provide an independent witness, but it publishes
checkpoint metadata and may impose rate limits. Pipelock deliberately chooses
neither for you. Re-submitting an already-logged checkpoint reuses the
existing Rekor entry recovered from the `409` conflict response's `Location`
header, rather than failing the retry.

For hermetic development, configure the deterministic local backend instead:

```yaml
flight_recorder:
  anchor:
    local_log: /var/lib/pipelock/anchor-log.jsonl
    log_id: local-fake-log
    interval: 1h
    receipt_threshold: 1000
```

`rekor_url` and `local_log` are mutually exclusive. The local backend exercises
the same checkpoint, bundle, and marker flow but is not an independent witness.

External systems can parse the emitted JSON using the experimental [Anchor
Bundle v1 specification](../specs/anchor-bundle-v1.md). The published shape is
not an anchor-backend plugin API and does not make an external proof verifiable
by `pipelock-verifier`.

## How the per-writer chain works

Each receipt contains:

- **action_record**: The security decision (action ID, verdict, target,
  transport, policy hash, chain sequence, chain previous hash). When present, a
  `run_nonce` — generated once per process run and folded into the signed
  preimage — binds the receipt to a single run so it cannot be replayed as
  evidence of a different one. Receipts emitted before the nonce was added omit
  the field and still verify.
- **signature**: `ed25519:` prefix + hex-encoded Ed25519 signature over
  `SHA-256(canonical JSON of action_record)`.
- **signer_key**: Hex-encoded Ed25519 public key of the signer.

Within one writer stream, the chain links receipts via `chain_prev_hash`:

```
Receipt 0:  chain_seq=0, chain_prev_hash="genesis" (legacy) or "g1:<sha256>"
Receipt 1:  chain_seq=1, chain_prev_hash=sha256(receipt_0)
Receipt 2:  chain_seq=2, chain_prev_hash=sha256(receipt_1)
...
```

Inserting, removing, or modifying a receipt breaks the affected writer chain. Current writers use separate process-run sessions, with restart links between runs; parallel chains within one process use signed group lifecycle records. Historical shared-session forks remain damaged evidence and are not repaired by upgrading. `pipelock evidence doctor DIR` reports duplicate sequence values,
conflicting `prev_hash` values, receipt-chain collisions, missing genesis, and
gaps without modifying the directory.

## Receipt URL retention

New v1 action receipts and v2 proxy-decision receipts retain only the scheme, host and port of a URL target. Userinfo, path, query and fragment are removed before signing, regardless of DLP matches or the `flight_recorder.redact` setting. The same policy applies to v1 taint-source URLs. A blocked request's reason text names the triggering query parameter by its position in the query string. It does not repeat the parameter name. CONNECT authorities and opaque MCP tool identifiers retain their existing form, subject to DLP redaction when enabled.

The `target` field keeps its name and string type. Verification authenticates the value that was signed, so existing receipts with full URLs still verify and existing verifiers accept destination-only values. Use the request ID, method, host, port and verdict to correlate new receipts with audit logs. The receipt-load harness reports aggregate receipt attribution for destination-only targets. It still checks each sink request, but v2 receipts and best-effort allowed receipts no longer identify individual workload requests.

## Receipt content boundary

With `flight_recorder.redact: true`, Pipelock scans what a receipt says, not
the cryptography that proves it. Each receipt kind (v1 action receipts, v2
evidence receipts, session controls, transcript roots, receipt group gates and
signed decision records) classifies every field. Chain hashes, signatures,
signer keys, nonces, timestamps and IDs that Pipelock generated are never
scanned, so a signature or chain head that happens to resemble a rule-bundle
pattern cannot refuse receipts. The same holds for the random suffix of a run
session (`<base>.run.<suffix>`) and for a policy hash Pipelock computed from its
configuration. A request ID the proxy minted (`req-` followed by a UUID that
carries this process's proof) is generated too. An ID, hash or session suffix a
caller supplied is scanned like any other content, even when it has the same
shape as a generated one.

Content is scanned alone, as a joined value list, as reassembled fragments,
and as structured JSON.

Reassembly joins client-influenced parts: content values and member names
Pipelock did not declare, with a repeated value counted once per occurrence.
Exact producer constants and retained operator values stay scanned alone, in
the joined value list and as structured JSON. In reassembly they carry no
client fragment, so they never combine with each other and do not widen the
client search, but each may stand as one piece between client fragments, in
any position, because a credential can contain a fixed word (a host name
holding the principal "local", for example). A fixed value repeated in a
receipt counts once. For v1 action receipts the fixed values are the emitter's
configured principal and default actor, the `anonymous` actor Pipelock
records when a request names no usable agent, the recorder session base in a session opener,
the fixed session-control targets, recognized transport labels and recognized
decision layer names. An agent override that differs from the configured
actor, or an unrecognized transport or layer label, is a client part. For v2
receipts, recognized payload-kind, action-type, transport, verdict and
decision-source labels are fixed, and so are the principal and actor when they
are the values the emitter was configured with; arbitrary payload values are
client parts. Unknown fields and caller-chosen member names are always client
parts.

Standard HTTP methods can participate as one fixed piece in v1 and v3 action
receipt reconstruction. A custom method remains client text. Typed taint
levels, timestamps, and Browser Shield counters stay in the direct views
without increasing the reconstruction width. Taint source URLs, receipt
references, and match reasons still participate as client content.

The decision text Pipelock formats for a receipt (the v1 `pattern` and the v2
`payload.rule_id`, such as `status=200 bytes=2 reason=complete`) is scanned
alone, in the joined value list and as structured JSON, but is not a
reassembly piece. It interpolates values, so it has no fixed vocabulary, and as
a piece it would multiply the search on every receipt.

The recorder's derived mirror fields take the same role: they repeat detail
content with fixed formatting, so each may stand as one piece but is not a
client fragment. Unattested mirror fields are client parts. A split that
needs two or more fixed values as separate pieces is outside the bound, as is
a split that needs a constant the receipt does not carry as text (an enum
value that is dropped from the scanned content, such as a reversibility label).
So is a split between the decision text and a field it does not sit next to
in field order. Field order is the receipt's member names sorted at each level,
with nested objects in place and dropped values skipped. On a v1 outcome
receipt the decision text sits between `layer` and `principal`.

Reassembly follows field order, skipping unrelated parts. It tries every order
of 2 or 3 parts and the reverse order of 4. A receipt of at most 20 client
parts runs that full search when the combinations would build at most 4 MiB of
text, and is refused whole when they would build more. A receipt with more
client parts is ordinary evidence, so width alone doesn't refuse it. Pipelock
then runs every pair, in both orders, when that work and the number of
combinations stay inside those same limits, and every order of 3 when those fit
too. Pipelock checks the cost of the corresponding search with one fixed
piece before building any fragments. Receipts of at most 20 client parts try
the 4-part fixed-piece search and fall back to the complete 3-part fixed-piece
search when the 4-part bridged term exceeds the budget, so admission stays
monotonic across the 20-part boundary; even when the client-only search covers
pairs, the fixed-piece search always requires the complete 3-part search (pairs
of client values joined with one fixed piece). When the complete 3-part
fixed-piece search exceeds its budget, Pipelock refuses
the receipt. Contract, session, and task fields count as client atoms alongside
taint-source URLs and match reasons: with typical fixed values (~7), the
16,910-combination budget admits roughly 27 client atoms, leaving only about
2 atoms of headroom at the default `taint.recent_sources: 10`. Receipts that
combine 10 taint sources with contract and session metadata can therefore be
refused; lower `taint.recent_sources` if your deployment records wide contract
or session metadata on the same receipts. Required mode refuses the operation
if it cannot record the required receipt. A secret split into five or more pieces, into four pieces in
any order other than forward or reverse, or into three pieces on a receipt too
wide for the 3-part search, is outside that bound and isn't reassembled. Joins
of 4 run only on a receipt of at most 20 client parts.

Before signing:

- A matching content field (target, pattern, agent label and similar) is
  redacted, and the receipt is signed and recorded as usual.
- A matching identity field, a match that spans fields, or content beyond the
  scan bounds refuses that one receipt with `receipt content rejected`. The
  error names the field and pattern, never the value. The chain does not
  advance, and the next clean receipt succeeds.
- For an action receipt, Pipelock still scans each full address alone and
  redacts or refuses what it finds as above. The checks that combine fields
  (the joined value list, the structured JSON and reassembly) read only the
  values the receipt keeps, so the dropped part of an address can't refuse a
  receipt by combining with another field. When a loaded pattern uses nearby
  keywords, those checks read the full addresses too.
- Transcript roots, session controls, group gates and signed decision records
  are never redacted. A match refuses them, and no seal or success is reported.

The recorder entry's `type`, `event_kind`, `transport` and `summary` are
derived from the signed receipt and checked at write time. Its `session_id`
must be a session the recorder acquired. The session's operator base is
scanned once, when the recorder acquires it, and a match refuses the
acquisition with `receipt content rejected`.

Content that every receipt carries (principal, actor, a policy hash Pipelock did
not compute, and the session base) is checked at startup, at reload and when a
receipt group or a Guard run activates. A match refuses the configuration with
`configuration content trips the receipt detector`. Guard refuses the run even
when `require_receipts` is off. A refused reload keeps the previous
configuration.

Each recorder keeps the detector it was started with for its whole life. A
reload replaces the request scanner but not the receipt detector, so retained
content is always checked against the detector that will scan the receipts.

## Resume and rotation integrity

When one pipelock writer process restarts or rotates the evidence file, the
receipt emitter resumes its chain from the last persisted receipt. v2.2.0 hardens the
resume path in three ways:

- **Tail signature verification:** the resume code verifies the Ed25519
  signature of the tail receipt before trusting its `chain_seq` and
  chain hash. A tampered or partially-corrupted evidence file fails
  fast rather than letting the next emitted receipt silently continue
  from attacker-controlled state.
- **Atomic resume:** the recorder computes the resumed sequence number,
  previous hash, and first-sequence-in-span into local temporaries and
  only mutates its internal state after all filesystem reads succeed.
  A transient read error no longer leaves a half-initialised writer chain
  that restarts from genesis.
- **uint64 sequence parsing:** file ordering during resume uses
  `strconv.ParseUint` so evidence filenames with sequence numbers
  greater than `math.MaxInt` (or 32-bit builds) order correctly.

These restart hardenings are transparent to verifiers — the wire format is
unchanged. They protect the emitter side from bugs and tampering that
would have produced broken or forgeable per-writer chains at restart.

**Signing-key rotation no longer bricks a writer chain.** Earlier builds
resumed by hard-verifying the persisted tail against the *current* signing key,
so any legitimate operator key rotation orphaned that writer chain and failed
every subsequent emit. When a configuration reload replaces the signing key,
the new emitter opens a new chain segment for that writer: its first receipt
links to the prior tail hash and carries a `KeyTransition` marker, so the
boundary is provable and that writer chain stays offline-verifiable across the
switch (see
[Chains that rotated the signing key](#chains-that-rotated-the-signing-key)).
The rotation is accepted only from a key this process itself loaded to sign
receipts earlier in the run. A tail signed by any other key, even one whose signature is valid
under the key embedded in it, is refused rather than vouched for, and the
emitter fails closed with an error naming that key; since every run begins a new
recorder session, such a tail means the evidence directory was altered. A tail
whose own signature is invalid still fails closed as before.

## Standalone `pipelock-verifier` CLI

As of v2.5.0, Pipelock ships a standalone `pipelock-verifier` binary under
`cmd/pipelock-verifier/`. It verifies legacy ActionReceipt v1 receipts and
chains, EvidenceReceipt v2 envelopes and chains, and Audit Packets without
running the proxy — auditors and SIEMs can drop it next to the agent platform
without inheriting any of Pipelock's runtime surface.

```bash
# Verify an individual receipt
pipelock-verifier receipt receipt.json

# Verify a full chain
pipelock-verifier chain evidence-proxy-0.jsonl

# Verify an EvidenceReceipt v2 shadow chain with provenance
pipelock-verifier chain evidence-proxy-0.jsonl \
  --key receipt-signing.pub \
  --expect-payload-kind shadow_delta \
  --expect-contract sha256:...

# Verify an EvidenceReceipt v2 chain against a known head, which is the only
# check that detects entries dropped from the end
pipelock-verifier chain evidence-proxy-0.jsonl \
  --key receipt-signing.pub \
  --expect-head 8f84164e084b32e25d3cd4ca0421599ab6fbbda52d839457acf0894ee6f467ee

# Verify an Audit Packet with a signer key obtained outside the packet
pipelock-verifier audit-packet ./audit-packet --key ./trusted-signing-key.pub
```

An Audit Packet report separates chain integrity from run lifecycle evidence.
After chain re-verification, its `lifecycle` line reports the lifecycle status
and reason, such as `LIMITED (abnormal_end)` when a valid in-flight chain has
no signed `session_close`. The packet's `end proof` line is true only when the
chain ends with a signed `session_close` from a per-run session. Otherwise the
verdict is `VALID PREFIX, END UNPROVEN`, `trusted` and `valid` are false, and
the command exits 3 with no prefix opt-in. Summary counts in the report come
from the verified receipts; run and posture fields are packet claims that the
receipt signatures don't cover. With `--offline`, the report says lifecycle was not assessed because
it did not re-read the receipt chain. The Go, Rust, and TypeScript
verifiers emit `verdict: schema_checked_trust_unverified`, `trusted: false`,
and `valid: false` in this mode, and their CLIs exit nonzero. This means only
the packet schema was checked; the packet-authored verdict was not verified.
Upgrade JSON consumers and CI jobs to treat this status as untrusted and
require full chain verification for an authenticated verdict.

For EvidenceReceipt v2, `--key` pins the trusted Ed25519 receipt-signing public
key. Without `--key`, the verifier can check structure, hash linkage, sequence
monotonicity, and signer-id consistency, but it reports signatures as not
checked because v2 receipts do not embed public keys.

**A valid chain is not a complete chain.** Structure, linkage, sequence, and
signatures are all satisfied by any prefix of a chain, so a file with its
trailing entries removed still passes the integrity check. The CLI reports `VALID PREFIX, END UNPROVEN`, exits 3 by default, and returns `end_proof.proven: false` and `head_verified: false` in `--json`
output. Pass `--expect-head` with the receipt hash of the entry the chain should
end on to close it: a truncated or forked chain is then rejected, and the report
reads `completeness: head verified`. Source that hash from trusted context
outside the chain, such as a signed checkpoint or an anchored root. A head read
from the same directory proves nothing on its own, because anyone able to remove
entries can rewrite an unsigned value stored beside them.

The standalone binary reads the same Audit Packet v0 schema and receipt signing
conventions as the in-tree `pipelock verify-receipt` subcommand, plus the
EvidenceReceipt v2 schema used by learn-and-lock. For chain verification it returns exit 0 only with a proven end, exit 3 for a valid prefix with an unproven end, and exit 1 for invalid evidence. `--allow-prefix` accepts exit 3 as exit 0 while retaining the prefix status. `aarp --chain` follows the same contract with `--expect-head`, `--expect-seq`, and `--allow-prefix`. `audit-packet` exits 3 for a packet whose chain lacks that final close and has no prefix opt-in. Other commands retain their contracts. It returns exit 2 for runtime errors, and exit 64
for CLI usage errors. Use this binary in post-incident review and nightly audit
jobs.

## Language-portable verifier packages

Pipelock provides four independent cross-language verifier implementations
(Go, TypeScript, Rust, and Python) that run against the shared conformance
corpus. A browser wasm surface reuses the Go verifier implementation. Pick the
surface that fits your downstream audit pipeline:

| Runtime | Path | Use case |
|---|---|---|
| Go (in-tree reference) | `sdk/audit-packet/` and `cmd/pipelock-verifier/` | Server-side audit pipelines, CI workflows, EvidenceReceipt v2 receipt/chain verification |
| TypeScript | [`sdk/verifiers/ts/`](../../sdk/verifiers/ts/) | Node-based audit / SIEM, browser-side evidence inspection |
| Rust | [`sdk/verifiers/rust/`](../../sdk/verifiers/rust/) | Embedded use, audit-platform sidecars, no-runtime environments |
| Python (companion) | [`pipelock-verify-python`](https://github.com/pipelab-org/pipelock-verify-python) | Python-based audit pipelines and Jupyter analysis. Verifies ActionReceipt v1 and EvidenceReceipt v2 chains, individual v1 and v2 receipts, and v3-core evidence (`pipelock-verify v3` in 0.5.0 and later); install from PyPI as `pipelock-verify`. It doesn't verify receipt groups or v1/v2 chain end proof; its `v3` reader accepts `--expect-head` and `--expect-seq` stream pins. |
| Browser wasm (Go implementation) | `cmd/pipelock-verifier-wasm/` | In-browser receipt and chain verification without treating wasm as an independent fifth implementation |

The browser group verifier accepts ZIP bundles up to 8 MiB compressed and 32 MiB uncompressed, with a 32 MiB limit per entry. Larger bundles report `GROUP_INCOMPLETE` with an unsupported-size message. Use a host verifier for those bundles; host native AEL streams have a 256 MiB file limit.

The TypeScript and Rust verifiers ship with their own test suites that
exercise the canonical vectors from the Go schema package, so a schema
change that breaks any verifier fails the release before the tag. The
verifier-CI workflow runs these tests on every PR.

For TypeScript and Rust CLI directory verification, `--dir` defaults to the legacy `proxy` session. Pass `--session-id proxy.run.<id>` for a full run chain, using the full ID from its evidence filename. A direct JSONL file argument checks only that shard.

### Receipt v3 readers

This table describes Pipelock 3.9.0 and later. Older Pipelock release binaries and `pipelock-verify` releases before 0.5.0 do not read v3. Check the provenance of your verifier build before using it to appraise v3 evidence.

| Reader (3.9.0) | V3-only evidence | Directory with both legacy and v3 evidence |
|---|---|---|
| `pipelock verify-receipt --chain <dir>` | Verifies | Verifies the v3 streams and checks legacy evidence against the cutover inventory |
| Standalone Go `pipelock-verifier chain --dir <dir>` | Verifies | Verifies the v3 streams and checks legacy evidence against the cutover inventory |
| Browser wasm verifier built from this source | Verifies within browser limits | Verifies within browser limits |
| TypeScript (`@pipelock/verifier-ts`), Rust (`pipelock-verifier-rs`), and Python (`pipelock-verify` 0.5.0 and later) v3 readers | Verify v3-core | Return `USE_HOST_VERIFIER` as an unsupported finding (exit 3 unless an invalid finding forces exit 1). Use `pipelock verify-receipt --chain <dir>`. |

The TypeScript, Rust, and Python implementations also return `USE_HOST_VERIFIER` when a stream pins a non-empty cutover inventory, even if you pass only v3 stream files. They have separate commands or APIs for legacy evidence. The browser v3 verifier returns `USE_HOST_VERIFIER` when its input exceeds its archive limits. See the [v3 result and exit codes](../cli/verify-receipt.md#receipt-v3).

Legacy evidence readers such as `pipelock logs`, `pipelock report`, dashboard evidence views, and fleet reports refuse v3. `pipelock doctor` checks writer prerequisites and directs you to the verifier for v3 evidence. The [reader inventory](../security/receipt-readers.json) lists each reader's role. Plan which workflows need legacy evidence before switching a recorder directory.

### Verify detached witnesses

Supply one independently obtained Ed25519 receipt pin and at least one
independently obtained ML-DSA-87 witness pin. Use the witness report's
`exit_code` and `witness` fields. Exit 0 with `witness` set to `verified`
confirms the detached signature and the receipt evidence it covers.

The TypeScript and Rust verifiers and the Python SDK in this repository
take `v3 --key HEX --witness FILE --witness-key PIN RECEIPT_FILE...`.
Repeat `--witness-key` when you have more than one pin. For version 1,
give the complete closed history in the original signing order. Version 2
with format `v3` covers a verified stream position. A prefix can verify
after the stream grows. Closed and unsealed statements require the matching
verified stream end.

The browser export `pipelockVerifyReceiptWitness(files, receiptKey, packet, witnessPins)`
takes receipt names mapped to `Uint8Array` values in file order, the receipt
pin in lowercase hex, the witness packet as bytes, and a list of lowercase
hex witness pins. It returns a JSON report.

Use a native verifier for legacy chains, version 3 group witnesses, or
whole-directory witness checks. The SDK and browser witness modes return
exit 3 for unsupported profiles and scope. See the [detached witness
specification](../specs/receipt-v3-witness.md) for the native commands and
the checks for each version.

### Count caller assertions

For a v3 reader that lists `--caller-summary` in its help, run either command.

```bash
pipelock verify-receipt --key "$signer" --caller-summary "$stream"
pipelock-verifier v3 --key "$signer" --caller-summary "$stream"
```

The Go commands keep the verification JSON on standard output. A separate
line on standard error counts v3 action records for a pinned `VALID` result.
`none` means the record makes no caller authentication assertion.
`mcp_door_verified` means the mediator recorded a caller verified by the MCP
HTTP listener. The verifier checks the signed statement. It does not repeat
the original authentication or print the caller's identifiers in the summary.

Several phases of one decision can each carry an assertion. The counts cannot
tell you how many clients connected or how the proxy selected a policy.
Unpinned results, accepted gaps and incomplete histories leave the summary
unavailable. Legacy receipts lack this field. Treat a v1 actor as a recorded
label even when its signature and chain verify.

## Audit Packet v0 schema

The canonical packet schema lives at [`sdk/audit-packet/`](../../sdk/audit-packet/).
It defines the evidence bundle around a receipt chain: run identity, observed
policy hashes, verdict totals, verifier trust state, posture claims, and
artifact paths. Downstream verifiers in any language read the same schema, so
a verifier you write against the schema today keeps working as long as the
schema major version (`v0`) stays stable.

The schema covers:

- **Run identity.** Provider, repository, workflow, ref, SHA, agent identity,
  and run timestamps.
- **Policy evidence.** Sorted policy hashes observed in receipts plus optional
  config snapshot digest.
- **Receipt summary.** Eight verdict buckets (`allow`, `block`, `warn`, `ask`,
  `strip`, `forward`, `redirect`, `other`), transport counts, blocked-layer
  counts, domains touched, and optional inline receipt summaries.
- **Verifier trust.** `valid` evidence must be tied to a pinned signer key;
  `self_consistent_only` proves hash-chain consistency but not signer
  provenance.
- **Posture claims.** Runtime status for raw sockets, Docker socket exposure,
  DNS/UDP, browser proxying, WebSocket frame scanning, and explicit
  unsupported paths.
- **Artifact containment.** Packet artifact paths are relative, non-empty, and
  cannot escape the packet directory.

The Go bindings under `sdk/audit-packet/` are the language reference;
they ship the canonical conformance vectors that every other verifier
implementation tests against.

## Cross-implementation conformance suite

The `sdk/conformance/` directory contains golden test vectors for any
receipt verifier implementation:

| File | Purpose |
|------|---------|
| `testdata/test-key.json` | Test keypair seed and public key hex |
| `testdata/valid-single.json` | Single valid receipt, seq 0, genesis prev |
| `testdata/valid-chain.jsonl` | Five-receipt chain (one JSON per line) |
| `testdata/invalid-signature.json` | Valid structure with tampered signature |
| `testdata/broken-chain.jsonl` | Five receipts with a prev_hash break at seq 3 |

The signing key is deterministic (seeded from a known phrase) so the golden
files can be regenerated bit-identical:

```bash
go test ./sdk/conformance/ -run TestGenerateGoldenFiles -update
```

### Writing a verifier in another language

1. Parse `test-key.json` to get the test public key.
2. Verify `valid-single.json`: signature must pass, action record must
   parse correctly.
3. Verify `valid-chain.jsonl`: all 5 signatures must pass, chain must be
   unbroken (seq 0-4, genesis first, prev_hash links valid).
4. Reject `invalid-signature.json`: signature verification must fail.
5. Reject `broken-chain.jsonl`: chain verification must fail at seq 3.

A reference Python verifier is available at
[pipelock-verify-python](https://github.com/pipelab-org/pipelock-verify-python).
First-party TypeScript and Rust verifiers ship in-tree under
`sdk/verifiers/ts/` and `sdk/verifiers/rust/`; the standalone
`pipelock-verifier` Go CLI ships under `cmd/pipelock-verifier/`. The Go,
TypeScript, and Rust implementations validate the same canonical conformance
vectors; the Python companion covers the ActionReceipt v1, EvidenceReceipt v2,
and Receipt v3-core surfaces noted above. Its v3 reader accepts `--expect-head` and `--expect-seq` pins to prove each pinned stream's endpoint; receipt groups and v1/v2 chain end proof remain unsupported.

## Exporting the signer key

On a Pipelock host, export the verifier key from the configured
flight-recorder signing key:

```bash
pipelock signing pubkey --config /etc/pipelock/pipelock.yaml --out /etc/pipelock/keys/flight-recorder-signing.key.pub
pipelock verify-receipt receipt.json --key /etc/pipelock/keys/flight-recorder-signing.key.pub
```

The exported file is public key material only. Do not hand verifiers the private
file named by `flight_recorder.signing_key_path`.

## See also

- [Flight recorder guide](flight-recorder.md) for configuring evidence logging
- [Mediation envelope guide](mediation-envelope.md) for receipt ID correlation
- [Receipt transport coverage](receipt-transports.md) for the per-transport emission matrix and error-path receipt coverage
- [Configuration reference](../configuration.md#flight-recorder-v21) for all recorder fields

## Enable v3 receipts

These steps require Pipelock 3.9.0 or later. For verification commands and compatibility, see [receipt v3 readers](#receipt-v3-readers).

Set `flight_recorder.receipt_format: v3` in the configuration for
`pipelock run` or `pipelock mcp proxy`. Enable the flight recorder, set
`flight_recorder.dir` and `flight_recorder.signing_key_path`, and use a
single receipt chain. Restart after changing the format or v3 coverage
settings. V3 does not support MCP tool policy redirect rules,
`dashboard_snapshot`, `flight_recorder.evidence_health`, or
`flight_recorder.anchor`. Remove redirect rules before switching.

Held calls on MCP stdio and the stdio-to-HTTP bridge use the v3 stream for
approval and restart recovery. A child call needs its own approval and waits
until every ancestor has confirmed its send intent and cleared its last release
check. It may reach the upstream before a committed ancestor does. If an
inventory or policy reload permits a child before its parent commits to send,
the proxy discards that approval. The child stays held for an operator
decision, which waits for the parent to commit before allowing the call, a
later inventory or reload result, or its timeout. On shutdown,
the HTTP bridge waits for held-call callbacks to settle their receipts. Outputs
with write deadlines are interrupted after the shutdown grace period. For
outputs without write deadlines, shutdown waits for an ongoing write to return.

Receipt v3 confirms an intent before forwarding each complete WebSocket message or ping/pong. Concurrent intents can share a disk sync. The writer appends the observed outcome after delivery and can flush it with the next intent or at its idle deadline. If a crash loses that outcome before confirmation, verification reports `outcome_unknown` for the intent. HTTP, MCP and WebSocket receipts share the same writer.

To cut over an existing evidence directory, stop the legacy writer and
restart with v3 enabled and the same directory. V3 preserves and inventories
the existing legacy chains. Keep that inventory with the receipts and all
trusted signer keys. After a clean shutdown, verify the directory with
`pipelock verify-receipt --chain EVIDENCE_DIR --key SIGNER_PUBLIC_KEY`.
Use a fresh directory if you switch back to legacy.
