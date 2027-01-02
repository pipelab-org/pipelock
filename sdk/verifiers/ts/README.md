# Pipelock TypeScript Verifier

Reference TypeScript verifier for Pipelock Audit Packet v0, action receipts,
receipt chains, and the EvidenceReceipt v2 spanned proxy-decision conformance
fixture.

## Install

From npm (published as [`@pipelock/verifier-ts`](https://www.npmjs.com/package/@pipelock/verifier-ts)):

```bash
# Global CLI:
npm install -g @pipelock/verifier-ts
pipelock-verifier-ts receipt receipt.json --key <hex>

# Or as a project dependency (CLI available via npx):
npm install @pipelock/verifier-ts
npx pipelock-verifier-ts receipt receipt.json --key <hex>
```

The Audit Packet v0 schema is bundled in the package, so verification works
fully offline with no network access.

The SDK requires Node 20.19 or later.

### Build from source

```bash
npm install
npm run build
```

The package exposes `pipelock-verifier-ts` after build.

## Usage

```bash
pipelock-verifier-ts audit-packet PATH [--json] [--key HEX_OR_FILE]... [--offline]
pipelock-verifier-ts chain PATH [--json] [--key HEX_OR_FILE]... [--rotation-endorsement FILE]... [--allow-unpinned] [--allow-prefix] [--expect-head HASH] [--expect-seq N] [--dir] [--session-id ID] [--group ID]
pipelock-verifier-ts receipt PATH [--json] [--key HEX_OR_FILE]
pipelock-verifier-ts aarp PATH --trust TRUST_JSON [--chain] [--allow-prefix] [--expect-head HASH] [--expect-seq N] [--json]
```

Exit codes match the Go verifier:

| Code | Meaning                                                                  |
| ---- | ------------------------------------------------------------------------ |
| 0    | valid                                                                    |
| 1    | invalid                                                                  |
| 2    | runtime error                                                            |
| 3    | valid prefix, end unproven (`chain`, `aarp --chain`, and `audit-packet`) |
| 64   | CLI usage error                                                          |

`aarp --chain` verifies contiguous links and a trusted signature on each
envelope. The first envelope must be the genesis link. AARP has no terminal
record, so the default result is `VALID PREFIX, END UNPROVEN` with exit code `3`.
`--expect-head` or `--expect-seq` proves the endpoint when it matches; the
explicit `--allow-prefix` option returns zero and keeps the prefix status.

`audit-packet` validates `packet.json` against `sdk/audit-packet/v0.json`, applies the structural v0 checks, and re-verifies the referenced receipt chain unless `--offline` is set. `chain` accepts either an `evidence.jsonl` file or a recorder session directory with `--dir`. `receipt` verifies one receipt JSON file. For EvidenceReceipt v2, `receipt` requires a pinned `--key`, verifies the JCS preimage, and enforces strict validation for supported v2 payload kinds, including source-span rules for `proxy_decision_with_spans`.

Every Pipelock process run writes its own receipt chain, named `<base>.run.<id>`, and a restart can leave a signed `chain-link-<predecessor>.json` file naming the exact tail it continues. With `--dir` and no `--session-id`, `pipelock-verifier-ts chain DIR --dir --key KEY` verifies every run chain of the `proxy` base, then checks each link file: its signature, that it names the predecessor's exact last receipt, that no predecessor has two successors, and that a signing-key change across a restart is covered by `--key` or a `--rotation-endorsement` signed by the retiring key. The report lists each run, then a `RESTART CONTINUITY` summary with linked and unlinked runs. An unlinked run is not a failure, because a first run, concurrent runs, and runs by older binaries are all unlinked, but it's also what a deleted link file looks like, so a passing result doesn't prove no run's evidence is missing. With `--session-id S`, run S is verified and S's whole base is still checked, so the result fails when any run in that base has a finding, and the finding names that run. A directory with no run chains keeps single-session verification. A file belongs to a session only when its parsed name matches exactly, so session `s` doesn't read `evidence-s-evil-0.jsonl`, and every entry in it must carry that session's `session_id`: a file named for one run that holds another run's entries is refused. Inside the directory, a symlinked evidence or link file is refused; a file you name on the command line is read as given, symlink or not. The directory you pass can't be a symlink or go through one, even when a later `..` in the path cancels it lexically, because that path opens a different directory from the one its text names. A current run writes an ActionReceipt v1 chain and an EvidenceReceipt v2 chain into the same files; when a file or session holds both, it's valid only when both verify, and a failure names the chain it came from. A file or shard holding only v2 receipts is verified as a v2 chain. The recorder's own entry hash chain is checked in every mode and reported as `outer_chain_broken`. That chain is unkeyed, so it catches an edit made without recomputing the hashes and nothing more; the receipt signatures are what authenticate the content. Read alone, a shard after a session's first fails that check, because its first entry doesn't start the chain. Two runs whose signed action records carry the same `run_nonce` are reported as `duplicate_run_nonce`, because one process run writes one chain. These checks match the Go reference `pipelock verify-receipt --chain DIR`. Every failing run prints a one-line `verification failed:` reason on stderr, in JSON mode too.

For a multi-chain receipt group, pass its exact group ID with `--group` while verifying the evidence directory:

```bash
pipelock-verifier-ts chain evidence-dir --dir --group GROUP_ID --key signer.pub
```

Group mode verifies the signed opening and close manifests, every listed shard's ActionReceipt v1 chain head and its EvidenceReceipt v2 chain (v2 receipts may follow the signed close and verify against the group signer), the signed transcript root and final checkpoint, native AEL streams, and successor transitions. A predecessor that was never closed is checked over its complete prefix: the group gate and its covering checkpoint, every checkpoint signature, and both receipt chains, whether or not a recovery seal covers a torn tail, and its writer must be gone: the run's `writer-<session>.lock` file must exist and no live writer may hold it. Go, Rust and Python probe the lock with `flock`; Node has no `flock`, so TypeScript reads `/proc/locks` on Linux. The kernel filters that file by the PID namespace of the procfs mount, so TypeScript trusts it only when `/proc/self/ns/pid` is the initial PID namespace (`pid:[4026531836]`, the kernel's `PROC_PID_INIT_INO`). Inside a container, or where lock state can't be read, it can't prove the writer exited and returns `GROUP_INVALID`; verify such a group with the Go, Rust or Python verifier. Every other session in the directory (neighbor groups, the predecessor and legacy runs) is walked as a whole v1 chain against the pinned keys, so one forged or untrusted receipt fails the group, not only a bad `session_open`. It prints `GROUP_VALID` only when the complete group verifies with a pinned key. A missing close prints `GROUP_INCOMPLETE` and exits 1; malformed, changed, unpinned, or falsely bound artifacts print `GROUP_INVALID` and exit 1. Native AEL streams have a shared 256 MiB file limit in the Go, TypeScript, Rust, and Python verifiers; individual records retain their 1 MiB limit, which all four verifiers apply to every line, blank ones included, counting the newline. The programmatic API is `verifyReceiptGroup(directory, groupID, trustedSignerKeys)` from `@pipelock/verifier-ts`.

When a run's last shard was torn by a crash, its `chain-link-<predecessor>.json` slot can hold a signed recovery seal (`kind: recovery_seal`, version 1) instead of an ordinary link. The verifier checks the seal's signature, that it names the damaged shard's exact bytes, size and complete-prefix tail, and that it names the successor run's opening receipt. A valid seal is reported as `attested_discontinuity`: the successor counts as linked across an attested gap, and that finding alone keeps the result failing. When the torn suffix can't be parsed as a record, the predecessor is also reported as `corrupt_chain`; when the only damage is a complete final record missing its newline, `attested_discontinuity` is the finding. A seal moved to another shard, run or slot, or a shard changed after sealing, is rejected and the successor stays unlinked. A seal records what Pipelock observed, not that the damage was accidental. See `docs/specs/evidence-recovery-seal-v1.md`.

For an ActionReceipt v1 chain that rotated signing keys, pin the original root
and pass one `--rotation-endorsement` for each rotation boundary:

```bash
pipelock-verifier-ts chain evidence.jsonl \
  --key receipt-root.pub \
  --session-id proxy \
  --rotation-endorsement rotation-2026-07-30.json
```

Each endorsement is verified under the retiring key and matched to the exact
prior sequence, tail hash, recorder session, and successor key. Missing,
altered, duplicate, replayed, cross-session, and unused endorsements fail
closed.

`--key` repeats to pin a set of trusted keys, as it does for the Go reference. `audit-packet` verifies both receipt chains its evidence file holds, so a forged EvidenceReceipt v2 fails the packet even though the packet's counts and root describe the ActionReceipt v1 chain.

Trusted Audit Packet verification requires an external `--key` or an
out-of-band `--expect-sha256` packet digest. A packet's embedded signer key
cannot establish its own provenance. The explicitly weaker
`--allow-self-consistent-only` and `--no-trust-required` modes retain their
documented opt-in behavior. `--offline` is schema-only and deliberately skips
receipt-chain verification.

When full verification fails, the report never repeats the packet's own trust claim: a packet that claimed `verdict: valid` or `self_consistent_only` is reported as `verdict: invalid` with `trusted: false` and `valid: false`. A successful report is unchanged.

## Receipt v3

Run `pipelock-verifier-ts v3 --key HEX PATH` to verify one file, a set of v3 files, or a directory with v3 evidence. Mixed old-format and v3 evidence returns `USE_HOST_VERIFIER`; run `pipelock verify-receipt --chain <dir>`. Repeat `--key` to pin multiple signers. Use `--format v3` for a single file whose name omits the v3 suffix. Use `v3 --claims PATH` to check which format the file claims.

The command writes a canonical JSON verification result. Pass `--output projection` for the fields compared across verifiers. The result carries the process exit code. Usage and read errors exit 2 with a message on stderr.

```ts
import { canonicalV3, verifyV3Paths } from "@pipelock/verifier-ts";

const { result, projection } = await verifyV3Paths(["evidence-dir"], {
  directory: true,
  keys: [publicKeyHex],
});
console.log(result.verdict);
console.log(canonicalV3(projection));
```

### Detached receipt witnesses

```bash
pipelock-verifier-ts v3 --key "$PUBLIC_KEY_HEX" \
  --witness witness.json --witness-key witness.pub 00000000000000000000000000000000-0000000000000000.receipt-v3.jsonl
```

Use independently obtained pins. Repeat `--witness-key` for rotation. Library
callers can use `verifyV3Witness(paths, receiptKey, witnessPath, witnessKeyPaths)`.
A result with `witness: verified` and exit 0 covers the exact closed v3 files
for version 1 or one v3 stream position for version 2. Keep files in signing
order for version 1. Use the native verifier for legacy chains, group
witnesses, and whole-directory checks. Those requests exit 3 in this reader.

## Development

```bash
npm run typecheck
npm run build
npm test
```

The ActionReceipt v1 canonical encoder intentionally mirrors Go `encoding/json` for the receipt structs: declaration-order fields, Go `omitempty`, sorted map keys, compact output, and Go's default HTML escaping. This byte-level behavior is part of the v1 verifier contract. EvidenceReceipt v2 signatures use their declared JCS profile instead.

### Schema-only Audit Packet checks

`audit-packet --offline` checks the packet schema without authenticating its
signer or verdict. The report uses `verdict: schema_checked_trust_unverified`,
`trusted: false`, and `valid: false`; the CLI exits nonzero. JSON and CI
consumers must require full chain verification before accepting a trusted
verdict.

## Secret-egress receipts

The `receipt` command also understands the EvidenceReceipt v2 kind
`secret_egress_decision_v1`, exercised by the shared signed corpus under
`sdk/conformance/testdata/secret-egress-v1/`. It requires the matching critical
feature, policy hash, registry commitment and strict typed decision fields.
Ordinary JCS formatting semantics are preserved. Structural/signature success
does not establish registry membership, policy compliance, producer coverage or
durable append. Pipelock signs this kind on legacy flight recorders.

Use `runReceipt` or recorder extraction for untrusted serialized input. These
paths check the new-kind source profile before typed verification, including
integer-token spelling. `normalizeEvidenceReceipt` and `verifyEvidenceReceipt`
accept already-decoded objects: JavaScript represents parsed `1`, `1.0` and
`1e0` as the same number, so those APIs cannot certify the discarded spelling.
They still reject an unsupported version value such as `1.5`.

The source profile permits JCS-equivalent whitespace, property order and escaped
property names. It is not a byte-for-byte comparison with Go's emitted JSON;
Go's separate `VerifyV2BytesWithKey` API supplies that stronger check. The
new-kind integer, timestamp and signature-string restrictions still apply.

## Receipt-chain endpoints

Receipt-chain CLI verification returns 0 only when integrity verifies and the end is proven for the declared scope. A valid open prefix returns 3 with `VALID PREFIX, END UNPROVEN`. Invalid evidence returns 1. `--allow-prefix` returns 0 for that prefix while preserving the label and JSON status; it never accepts a broken chain or a mismatching pin.

A terminal signed `session_close` proves the action-chain endpoint when its run's `session_open` names a per-run recorder session (`<base>.run.<id>`). Chains written before Pipelock v3.6.0 recorded every run under one shared session and resumed it after each restart, so their closes don't prove the end; pin those or accept the prefix. A complete receipt-group close proves its group scope. `--expect-head HASH` or `--expect-seq N` checks an independently known final receipt hash or sequence. A signer key, restart link, or recovery seal alone doesn't prove an end. Mixed action/evidence input verifies both chains, with pins applied to the evidence chain. Directory verification requires proof for every selected run; select one run before supplying a pin across several runs.

JSON separates `integrity`, `end_proof` (`proven` and checked `evidence`), `scope`, and `status` from signer trust. Low-level prefix-verification APIs and signed formats retain their existing contracts. Provenance and single-receipt commands retain their existing exit codes. `audit-packet` returns `3` when the packet's chain verifies but doesn't end with a signed `session_close` from a per-run session; it has no prefix opt-in. AARP chain mode returns `3` for a valid prefix unless an endpoint pin or `--allow-prefix` is supplied.
