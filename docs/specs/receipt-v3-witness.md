# Detached receipt witnesses

A detached witness commits to either exact receipt file bytes or verified receipt positions, depending on the packet version. It provides no trusted time, gives no guarantee that every event was recorded, and can't repair doubtful history. Keep the witness key separate from the receipt and release keys.

The witness is a separate file. The [Receipt v3 specification](receipt-v3.md) still governs record signatures, critical features, and receipt verdicts. The native `pipelock` and `pipelock-verifier` commands can check witnesses on request. The Python, TypeScript, Rust, and browser WASM verifiers accept version 1 witnesses and version 2 witnesses with format `v3`, using an explicit receipt file set. Use a native command for legacy chains, version 3 group witnesses, and whole-directory witness checks.

## Version 1 closed-history workflow

Generate a private seed file and capture its public pin. Transfer the public pin to verifiers through a channel you trust independently of the receipt signer. An Ed25519-signed key list doesn't establish this trust.

```bash
umask 077
pipelock signing key generate-witness --out witness-key.json > witness.pub

pipelock evidence witness sign --key "$receipt_public_hex" \
  --signing-key witness-key.json --out witness.json "${receipt_files[@]}"

pipelock evidence witness verify --key "$receipt_public_hex" \
  --witness-key witness.pub --witness witness.json --json "${receipt_files[@]}"
```

Auditors can substitute `pipelock-verifier witness verify` for the last command. Pass the independently pinned Ed25519 receipt public key as lowercase hexadecimal. The witness pin file contains the lowercase hexadecimal encoding of the raw 2,592-byte ML-DSA-87 public key. Surrounding whitespace is allowed. Repeat `--witness-key` during rotation. Every supplied pin must parse and one must verify the signature.

Supply the complete file list in the same order at signing and verification. A single file can use an arbitrary name unless its name claims a receipt profile. Multiple files must use valid v3 shard names. The command supports rotated shards and clean continuations in one lineage, with one pinned Ed25519 key for every stream. Directory inputs, mixed legacy histories, signer changes, open streams, and histories with accepted gaps are outside this profile. The native commands stream copies into a private temporary directory so the v3 verifier and the witness digest observe the same bytes. Allow disk space for a copy of the supplied files as well as the v3 verifier's working data.

The command checks the files it is given. If a history continues after it was witnessed, the old witness still verifies the old files. To know you have the latest history, compare its last record with one you got from somewhere else.

Signing and key generation refuse to overwrite output. The key file holds a private 32-byte ML-DSA seed and is created with mode `0600` on platforms that enforce Unix permissions. Its JSON fields are `version` (1), `algorithm` (`ml-dsa-87`), `purpose` (`receipt-witness-signing`), and `seed` (hexadecimal).

With `--json`, the result reports `receipt` (the v3 verdict or `not_verified`), `witness` (`signed`, `verified`, `failed`, `unsupported`, or `not_checked`), `exit_code`, and an `error` message on failure. A `VALID` receipt is only the receipt verdict. A successful witness verification has exit code 0 and `witness` set to `verified`.

| Exit | Meaning |
| --- | --- |
| 0 | Signed or verified, according to the command |
| 1 | Invalid receipt, malformed witness packet, or signature mismatch |
| 2 | Input, pin, key, or file I/O error |
| 3 | Unsupported or incomplete receipt history, or unsupported witness version or algorithm |

## Packet

The file is a UTF-8 JSON object no larger than 16,384 bytes. It has exactly three members.

| Member | Value |
| --- | --- |
| `version` | Integer `1` |
| `algorithm` | String `ml-dsa-87` |
| `signature` | Standard RFC 4648 base64 encoding of a raw 4,627-byte ML-DSA-87 signature, with no embedded whitespace |

Member order and surrounding JSON whitespace are allowed to vary. Reject duplicate, unknown, and case-folded member names, absent or invalid values, noncanonical base64, and trailing non-whitespace data. The native writer emits compact JSON in the order above, followed by LF.

## Signed message

Verify the supplied v3 history using the external receipt pin. Require one rooted, complete lineage, full-history verification, no findings or accepted exceptions, and a verified close at the tip of every stream. Every stream begins at sequence zero and each successor must pin its predecessor. Reject a receipt signer other than the supplied pin.

The message starts with the ASCII bytes `pipelock/receipt-v3/witness/v1` followed by one zero byte. Append a compact JSON object with the following members in this exact order, encoded as ASCII without whitespace, escapes, or a trailing newline. Receipt and file digest strings are `sha256:` followed by 64 lowercase hexadecimal characters.

| Member | Value |
| --- | --- |
| `algorithm` | `ml-dsa-87` |
| `files` | Array of SHA-256 digests over the exact file bytes, in caller-supplied path order. Include all bytes, including line separators. Paths themselves do not appear in the message. |
| `lineage` | Lineage ID from the verified v3 history |
| `signer` | SHA-256 digest of the raw pinned Ed25519 public key |
| `streams` | Array of stream objects in v3 history order, root first |
| `witness` | `ml-dsa-87:` followed by the 64 lowercase SHA-256 hexadecimal characters of the raw pinned ML-DSA-87 public key |

Each stream object has these members in order.

| Member | Value |
| --- | --- |
| `first` | Decimal integer `0` |
| `head` | Verified v3 close record ID, the digest of its DSSE pre-authentication encoding |
| `last` | Sequence number of the close record, in decimal with no leading zeros |
| `stream` | Verified v3 stream ID |

Pass the complete message directly to pure ML-DSA-87 with an empty context. The message prefix separates the signing domain. Reconstruct the message for each operator-supplied witness pin. The packet supplies only the detached signature and identifies this fixed format. The receipt file supplies the history only after pinned v3 verification.

## Conformance

See the [version 1 vectors](../../sdk/conformance/testdata/witness-v1/README.md) and [version 2 vectors](../../sdk/conformance/testdata/witness-v2/README.md) for synthetic receipt evidence, public pins, and expected verification outcomes.


## Version 2 automatic head statements

Set `flight_recorder.witness_key_path` to the owner-only seed file generated
above and restart Pipelock. The key must have the `receipt-witness-signing`
purpose. Keep the independently distributed public pin outside the evidence
directory.

```bash
pipelock evidence witness verify --directory --key "$receipt_public_hex" \
  --witness-key witness.pub --json /var/lib/pipelock/evidence

pipelock evidence doctor --receipt-key "$receipt_public_hex" \
  --witness-key witness.pub /var/lib/pipelock/evidence
```

Both native verification CLIs support `--directory`. Repeat `--prior-key`
when the directory contains receipt streams from additional pinned Ed25519 keys.
For one head statement, pass `--witness FILE` with its v3 file set or the
legacy session's evidence directory. Doctor's pinned witness mode reports
coverage instead of running its ordinary structural audit.

The packet is a UTF-8 object up to 16,384 bytes with exactly four members.
`kind` is `receipt-head-witness`, `version` is 2, and `head` is the object
described below. The fourth member, `signature`, holds one detached signing
line without a line break. The line is the key ID `ml-dsa-87:<digest>`, a
colon, and the canonical padded base64 encoding of the 4,627-byte ML-DSA-87
signature. Apply the same JSON member and duplicate-field rules as version 1.

Sign the compact UTF-8 JSON encoding of the head in the order below with pure
ML-DSA-87 and context `pipelock/receipt-head-witness/v2`. Use Go
`encoding/json.Marshal` string escaping (including its default escaping of
`<`, `>`, `&`, U+2028 and U+2029). Sign the object alone without an LF. Digest
fields are `sha256:` followed by 64 lowercase hexadecimal characters.

| Member | Meaning |
| --- | --- |
| `format` | `v3` for a receipt v3 stream, or `legacy` for a v1/v2 recorder chain |
| `chain` | The v3 stream ID or legacy session ID |
| `sequence` | The last covered position, inclusive. The range starts at sequence zero. |
| `record` | The v3 record ID or legacy checkpoint entry hash |
| `signer` | Digest of the raw Ed25519 receipt or checkpoint public key |
| `state` | `prefix`, `closed`, or `unsealed` |

A v3 `prefix` binds the verified chain through the named record. It remains
valid when the published history grows. A v3 `closed` statement must match
the stream's verified close. A v3 `unsealed` statement binds the re-flushed
predecessor tip named by a verified successor at restart and records that
the predecessor lacks a clean close. Verify each named record in the staged,
pinned v3 history. A successor's receipt chain retains its normal verification
requirements and receives its own witness.

A legacy `prefix` binds one standalone recorder chain through the named
checkpoint. Verify the consecutive outer hash chain from genesis and verify
the checkpoint against its Ed25519 pin. Legacy entries receive their existing
checkpoint protection. The witness neither changes the legacy write barriers
nor adds an fsync requirement for legacy logs. Chains without signed
checkpoints and independent epochs reusing a legacy session's ID in the
same location are unsupported by this profile.

Pipelock publishes one sidecar per chain as
`receipt-witness-<format>-<sha256-of-chain-id-utf8>.json`. On v3 it samples
confirmed positions at most once per minute and publishes a final statement
on close or rollover. Legacy writes are sampled when a signed checkpoint is
written. A legacy crash with a published recovery seal can also witness a
previous complete checkpoint if it matches the current receipt signer. The
torn suffix stays outside coverage. The background worker coalesces pending positions and retries key
or publication failures. If failures fill the 128-chain backlog, the worker
reports the overflow and directory verification reports any missing witness.
Failures are reported separately from receipt
durability and never gate traffic, including with `require_receipts` enabled.

Directory verification reports the signed range and the presented end for each
chain. Later presented records can be outside the signed range. A missing
sidecar, missing signed position or mismatch fails a requested witness check.
Removing an entire chain and its witness cannot be detected using the remaining
directory alone. Keep an independent record of expected heads when you need
that check.

A key on the proxy host protects an already witnessed head against forgery by
someone who later lacks that key. A principal who controls the host while it
holds the key can sign different evidence. Keep a separate offline version 1
witness for stronger claims about exact closed evidence. Neither type proves
trusted time or that every event was recorded.

### Replacing an earlier sidecar

Before a writer replaces a sidecar, it compares the old one with the chain it
has now. It keeps the old sidecar and reports a failure if the chain is shorter
than the witnessed position, has a different record there, or is no longer
closed. That happens when evidence was lost or changed. Find out why before you
move the old sidecar aside, because the next update then starts a new one.

The writer compares positions, and doesn't walk the history again. Someone who
can change the evidence directory can also remove a sidecar. Keep copies
somewhere else if that matters to you. An offline transition repair doesn't
publish a witness.

## Version 3 automatic group statements

A clean multi-chain legacy group gets one witness after publication of its
signed close manifest. The close names the exact signed opening and commits
to every member's final receipt, checkpoint, transcript root and native AEL
head. At restart after an interrupted run, the successor's signed transition
can witness the predecessor's verified receipt positions and any required
torn-tail recovery seals. Such a predecessor remains unsealed. Open groups
without a signed close or a verified successor transition have no group
witness. Enabling the feature does not backfill closed historical groups.

The packet uses the version 2 object shape and encoding rules, with
`version` set to 3, `format` set to `group`, and signing context
`pipelock/receipt-head-witness/v3`. The remaining fields are:

| Member | Meaning |
| --- | --- |
| `chain` | The 32-character lowercase hexadecimal group ID |
| `sequence` | Integer `0`, denoting the manifest position for the whole group |
| `record` | SHA-256 digest of the exact published close manifest or successor transition bytes |
| `signer` | SHA-256 digest of the pinned Ed25519 key that signed that artifact |
| `state` | `closed` for a close manifest or `unsealed` for a recovered predecessor |

The sidecar is `receipt-witness-group-<sha256-of-group-id-utf8>.json`.
Verify it with `--directory` and independently pinned receipt and witness
keys. A recovered predecessor can require an additional receipt key pin
for its successor. The verifier checks exact signed membership, each
member's presented head, and any required recovery seals. Missing or
substituted members and changes beyond the witnessed positions fail.
Each presented successor needs its own witness. The JSON coverage row
reports the member count and uses position zero for the matched manifest,
with `witness_state` distinguishing closed and unsealed evidence.
Removing an entire independent group and its sidecar requires an external
inventory to detect. Compaction refuses signed groups. Preserve the complete
directory, including its sidecars and recovery artifacts.
