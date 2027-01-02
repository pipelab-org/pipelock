# Receipt schema versioning policy

This document states the versioning rules for Pipelock's receipt and assurance formats and the
forward-compatibility guarantee verifiers must honor.

## Current schema versions

| Format | Version field | Current value | Verifier entry point |
|--------|---------------|---------------|----------------------|
| ActionReceipt | `receipt.ReceiptVersion` (`internal/receipt/receipt.go:17`) | `1` | `receipt.VerifyWithKey` (`internal/receipt/receipt.go:66`) |
| EvidenceReceipt | `receipt_version` (`internal/contract/receipt`) | `2` | `VerifyWithKey`; `VerifyV2BytesWithKey` for exact emitted bytes |
| Receipt v3 (opt-in) | `v` in the signed payload | `3` | `pipelock verify-receipt --chain <dir>` |
| Evidence recovery seal | `version` with `kind: "recovery_seal"` | `1` | Go, TypeScript, and Rust directory verifiers |
| AARP assurance envelope | `aarp.Profile` (`internal/aarp/doc.go:50`) | `"aarp/v0.1"` | `aarp.Verify` (`internal/aarp/verify.go:67`) |

### Evidence recovery seal v1

A recovery seal is a separate signed artifact in the existing predecessor claim filename, `chain-link-<predecessor-session>.json`. It records an observed torn-shard boundary and binds the damaged shard, complete recorder prefix, receipt tail, and successor run's signed opening receipt. It doesn't extend ActionReceipt v1 or change the `ChainLink` v1 schema, so continuous links keep their existing meaning.

The seal is strict and versioned. Go, TypeScript, and Rust directory verifiers reject unknown fields, missing or null fields, duplicate keys, unsupported versions, invalid signatures, and placement or content mismatches. Older strict chain-link readers reject the new artifact and can't silently report it as a continuous link. A new verifier reports a valid seal as `attested_discontinuity`; the directory remains damaged and verification exits nonzero. See the [recovery seal v1 specification](../specs/evidence-recovery-seal-v1.md) for canonical signing bytes, field order, binding rules, and compatibility behavior.

### ActionReceipt v1

The flat JSON envelope:

```json
{
  "version": 1,
  "action_record": { "version": 1, ... },
  "signature": "ed25519:<128 hex chars>",
  "signer_key": "<64 hex chars>"
}
```

The outer `version` is `receipt.ReceiptVersion = 1`. The nested `action_record.version`
is `receipt.ActionRecordVersion = 1`. Both constants live in `internal/receipt/`.

The verifier (`receipt.VerifyWithKey`) rejects any receipt whose outer `version` differs
from `ReceiptVersion` with the error "unsupported receipt version N (expected 1)".
Likewise `ActionRecord.Validate` rejects records whose inner `version` differs from
`ActionRecordVersion`.

#### Strict unknown-field contract

The verify-side parser (`receipt.Unmarshal`) is **fail-closed on unknown fields**. A v1
receipt, and every signed object nested inside it (`action_record`, `session_control` and
its `open`/`heartbeat`/`close` payloads, `key_transition`, `redaction`, `shield`, and each
`recent_taint_sources` element), may carry ONLY the fields the schema defines. An
unrecognized field at any nesting depth is rejected, not accept-and-ignored, because an
ignored sidecar field lets a downstream consumer trust content the signature never covered.
Duplicate object keys (at any depth) and trailing tokens after the receipt are rejected for
the same parser-differential reasons.

The four independent reference implementations — Go (`internal/receipt`), Rust,
TypeScript, and Python — enforce this identically. The cross-language
conformance gate (`sdk/conformance/corpus-gate.sh`) fails if they disagree on
accept/reject. The in-browser wasm surface compiles the Go implementation, so it
inherits the Go parser rather than counting as a fifth independent
implementation.

#### The `ext` forward-compat bag

The single, deliberate exception is a top-level `ext` object:

```json
{
  "version": 1,
  "action_record": { "version": 1, ... },
  "signature": "ed25519:<128 hex chars>",
  "signer_key": "<64 hex chars>",
  "ext": { "vendor": "example", "note": "advisory metadata" }
}
```

`ext` is **unsigned** (the signature covers only the canonical action record), **ignored by
verification**, and **never contributes to a verified claim**. It is the ONLY tolerated
unknown top-level surface; anything else unknown is rejected. Producers that need to attach
non-authoritative forward-compat metadata put it here; consumers must treat it as untrusted.
The same escape-hatch/`crit`-guard shape is used by the AARP assurance envelope (below).

#### Two-mode recorder extraction

Reading receipts out of a flight-recorder evidence file has two explicit modes, both
fail-closed on an entry whose `type` is outside the recorder taxonomy
(`action_receipt`, `evidence_receipt`, `checkpoint`, `transcript_root`, `decision`,
`capture`, `capture_drop`):

- **Receipt-chain mode** (`receipt.ExtractReceiptsBytes`) returns the receipt subsequence,
  skipping the known operational entry types. A success certifies the *receipt subsequence*,
  not whole-file integrity.
- **Whole-recorder mode** (`receipt.ExtractAndVerifyWholeRecorderBytes`) additionally
  verifies the recorder hash chain over every entry present. A success certifies that
  those entries are chained and in taxonomy; it cannot prove a retained file has no
  missing tail.

An unknown record type is rejected in both modes rather than silently skipped, so a file
that mixes a valid receipt chain with an unexpected record cannot be reported as valid.

### EvidenceReceipt v2

The typed v2 envelope uses `record_type: "evidence_receipt_v2"`,
`receipt_version: 2`, a closed `payload_kind` registry and explicit critical
features. Its existing JCS and Ed25519 PureEdDSA signing recipe is defined by
`EvidenceReceipt.SignablePreimage` in `internal/contract/receipt/receipt.go`.
Unknown payload kinds, unknown critical features and unknown signed fields are
rejected. A new payload shape does not silently change an existing kind.

`secret_egress_decision_v1` is declared a **live** typed payload. It requires
`canonicalization` and `secret_egress_decision_v1` in `crit`, an envelope
`policy_hash`, and the `receipt-signing` key purpose. Its payload contains exactly
`registry_hash` and the versioned `decision` object. See the
[secret-egress contract](../specs/secret-egress-evidence-v1.md) for the schema,
registry commitment and the distinction between signed facts and confirmation.
Pipelock's reverse-proxy, WebSocket, MCP and HTTP proxy egress-evidence writers
sign this kind on legacy flight recorders. `live` means only that a production
path emits the kind. A valid record doesn't establish complete coverage or
durability. The declaration isn't part of the signed record, so records signed
while the kind was still declared fixture-only have the same format and verify
the same way.

Go, TypeScript, Rust and Python reference validators must agree on new-kind
acceptance and rejection before live emission. An older reader which does not
understand the new kind must reject it explicitly. Existing v1 and v2 fixtures
retain their original meaning and remain verifiable.

A source span in `proxy_decision_with_spans` names the text normalization that
produced its view in `transform_profile`. `pipelock-transform-v1` is the
normalization through 3.9. `pipelock-transform-v2` maps look-alike letters after
removing combining marks and strips the invisible characters Unicode defines.
The receipt builder always writes the live profile. The normalization in a
published profile never changes, so a normalization change adds a new one, with
test vectors in
[`transform-profile`](../../sdk/conformance/testdata/transform-profile/).

Some views are decoded before they are normalized, for example from base64 or
quoted-printable. A profile doesn't select those decoders: a recheck uses the
ones in the verifier's own build. The test vectors include decoded views so a
decoder change that alters them fails a test; preserving historical decoded
replay across such a change would also require preserving or versioning the
decoder behavior itself, not just adding a normalization profile.

Every verifier checks the signature and shape of a span with any
`pipelock-transform-vN` name. Rebuilding the view from source text
(`pipelock-verifier receipt --recheck-source`) needs a build that knows the
profile, and one that doesn't refuses the recheck. The envelope's
`redaction_ruleset_id` is a separate fixed value.

### Receipt v3

[Receipt v3](../specs/receipt-v3.md) records each step of a decision as a signed line in a hash-linked stream. In a new evidence directory, Pipelock defaults to ActionReceipt v1 and EvidenceReceipt v2. In Pipelock 3.9.0 and later, opt in with `flight_recorder.receipt_format: v3` and use one receipt chain and one writer per evidence directory.

When you switch an existing directory to v3, its first v3 stream binds an inventory of the older chains' final positions. Verify the whole directory to check those links. ActionReceipt v1 and EvidenceReceipt v2 retain their own separate chains and remain verifiable. To roll back to an older binary or switch back to legacy writing, use a new, empty evidence directory. Keep the switched directory and its inventory together for verification. See [supported v3 readers](../guides/receipt-verification.md#receipt-v3-readers).

### AARP v0.1 assurance envelope

Every AARP assurance envelope carries `"profile": "aarp/v0.1"` in both the top-level
envelope object and each signature's protected header. The verifier (`aarp.Verify`) rejects
envelopes whose top-level `profile` is not `aarp.Profile` ("aarp/v0.1") with a schema-fatal
error. A per-signature `protected.profile` mismatch is reported per-signature as
`unknown_suite`, not envelope-fatal (AARP-CORPUS-CONTRACT.md §"Envelope-fatal vs
per-signature").

## Forward-compatibility guarantee

**Verifiers must keep accepting frozen v1 receipts across every release.** A future Pipelock
release that introduces a new version number must continue to parse and verify all correctly
signed v1 receipts and v0.1 envelopes. This guarantee is enforced mechanically:

- Frozen v1 fixtures live in `sdk/conformance/testdata/frozen/v1/`.
- `TestFrozenV1ReceiptFixtures` in `sdk/conformance/frozen_v1_test.go` loads each fixture
  and asserts the current verifier accepts it on every CI run.
- The test also checks each fixture's SHA-256 against a pinned value (drift guard). If a
  frozen file is mutated the test fails immediately with a "frozen fixture drift" message.

## What changes bump the version

### ActionReceipt

A new outer `version` integer (e.g. `2`) is warranted only when the wire format changes in
a way that makes a v1 verifier fail to parse the new receipt correctly. Examples that
require a bump:

- Removing `action_record` or `signature` fields from the envelope.
- Changing the signing input (currently `SHA-256(canonical JSON of action_record)`).
- Changing the signature wire format (currently `"ed25519:<hex>"`).

Adding a NEW field to a signed object (`action_record` or any nested signed object) is a
**coordinated schema change**, not a silently-tolerated addition: because verifiers reject
unknown fields (see "Strict unknown-field contract" above), a new signed field must be added
to all four independent reference implementations in lockstep, and it enters
the canonical signing projection. The wasm surface follows the Go schema when
rebuilt. Purely advisory, non-authoritative metadata that must NOT be signed
goes in the top-level `ext` bag instead and needs no verifier change. Removing
or renaming existing required fields requires a version bump.

### EvidenceReceipt

A new versioned payload kind and required critical feature may extend the v2
envelope when its common fields, canonicalization and signing interpretation are
unchanged. The payload-kind registry, purpose authorization, policy-hash rules,
strict/exact-byte validators, maturity declaration and cross-language fixtures
must move together. Redefining an existing kind is not an additive extension.

An incompatible change to the common envelope or signing interpretation requires
a new envelope version and continued verification of the old versions. A kind
declared `fixture_only` cannot be described as live solely because validators or
builders exist; the production producer and its behavioral coverage are separate
requirements.

### AARP assurance envelope

The profile string advances (e.g. `"aarp/v1.0"`) only when the signing input, canonical
payload shape, or the core verified-claim vocabulary changes incompatibly. The profile must
match identically; AARP envelopes have no "compatible subset" tolerance.

## Deprecation

When a new version is introduced:

1. The old version remains verifiable (forward-compat guarantee above).
2. The old version is marked deprecated in this file with the Pipelock release version that
   introduced the replacement.
3. The frozen fixtures for the deprecated version remain in
   `sdk/conformance/testdata/frozen/<version>/` permanently. They are never deleted.
4. A deprecation notice is added to the emitter so operators know when they are emitting
   a deprecated format.
5. Removal of OLD-version support requires a major release and a migration guide.

## Forward compatibility and selective disclosure

AARP envelopes carry `"ext"` (non-critical extensions) which are excluded from the signed
payload and ignored safely by verifiers that do not recognize them. This is intentional:
non-critical extensions allow producers to attach advisory metadata (e.g. redaction
markers, selective-disclosure hints) without breaking cross-version verification. Critical
extensions are listed in `crit_ext`; an unknown entry in `crit_ext` causes the envelope to
be rejected (fail-closed). New critical extension names are a protocol change and require
community coordination before deployment.

ActionReceipt v1's extension mechanism is the top-level `ext` bag described under "The `ext`
forward-compat bag" above: unsigned, ignored by verification, and the only tolerated unknown
top-level surface. Unlike the pre-strict behavior, unrecognized fields outside `ext` are
rejected fail-closed rather than accept-and-ignored, so a new *signed* field is a coordinated
cross-verifier schema change, not a silent addition.


Detached [receipt witness statements](../specs/receipt-v3-witness.md) have
their own versions. Adding a witness leaves the receipt versions, record
signatures and receipt verdicts intact. Request witness coverage separately
when verifying v3 or standalone legacy evidence with independently pinned
keys.
