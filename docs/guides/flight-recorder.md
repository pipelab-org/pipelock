# Flight Recorder Guide

The flight recorder writes configured enforcement evidence to a hash-chained log for each writer. It records allow receipts in best-effort mode when emission succeeds. Clean stream frames are summarized rather than receipted one by one.

Set `flight_recorder.require_receipts: true` to require a successful allow-path receipt before traffic is forwarded. For allow decisions, the `X-Pipelock-Receipt` response header is returned only when `require_receipts` is enabled.

Each recorded entry is cryptographically linked to the one before it. Deleting or modifying an entry inside the chain breaks verification of that writer's chain. Cutting entries off the end leaves a shorter chain that still passes chain-only verification. On a clean shutdown the recorder writes a `transcript_root` seal naming the final receipt, and `pipelock verify-receipt --whole-recorder --chain --key <signer-public-key>` checks it, so a missing tail is detected there. Without a trusted key, `--allow-unpinned` runs the same structural check but can't authenticate the signer. A run that ended without a seal, such as one killed by SIGKILL, needs another completeness check: a signed checkpoint or a copy held elsewhere. Entries written after the last checkpoint have no such anchor.

Signed checkpoints prove the chain state one writer recorded at specific points. They can't prove that Pipelock recorded traffic that bypassed it or that several processes sharing one recorder directory formed one deployment-wide sequence. Use `pipelock evidence doctor DIR` to find structural fork damage. The recorder supports post-incident investigation, compliance evidence, and forensic replay.

**On by default.** `enabled` defaults to `true` so receipts are available out of the box ("verify the boundary"). It only *records* once a `dir` is configured, and because `sign_checkpoints` defaults to `true` a signing key is required alongside it unless you opt into an unsigned recorder with `sign_checkpoints: false`. Without a `dir` the recorder is inert and writes nothing, so the default flip never breaks an existing config. `pipelock init` generates a recorder directory and an Ed25519 signing key and writes them into the config, which is what makes receipts live. Receipt emission is best-effort by default; set `require_receipts: true` when allow-path receipt failures must fail closed before traffic is forwarded.

`pipelock init` creates the signing key next to the config and records it in your user config directory so later runs can reuse it. Outside the default config folder, init stops before writing if it finds a valid key with no record of creating or accepting it. Pass `--reuse-signing-key` if the key is yours, or choose an `--output` in another folder. If init warns that it couldn't save the record, pass `--reuse-signing-key` again when rerunning with `--force`. In the default config folder, init can reuse a valid existing key without a record. The check runs when init writes or replaces a config; `--dry-run` doesn't report it, and init doesn't check the key of a config it leaves in place.

To create a receipt-signing key without running `pipelock init`, generate a deployment-level key file and set `flight_recorder.signing_key_path` to that file:

```bash
pipelock signing key generate \
  --purpose receipt-signing \
  --out /etc/pipelock/keys/receipt-signing.json
```

## Whole-Corpus Auditor

On Linux, `pipelock init` prints a disclosure naming the unit and then installs
and enables the user-systemd `pipelock-evidence-corpus-auditor.timer`. Every 15
minutes it runs `pipelock evidence doctor` across the configured recorder
directory and writes `pipelock_evidence_corpus_integrity_ok` plus its audit
timestamp in Prometheus textfile format. The generated alert rule is
`PipelockEvidenceCorpusIntegrityFailed` under
`$XDG_CONFIG_HOME/pipelock/prometheus/rules/`.

The doctor checks up to 4,096 evidence files per recorder location, counting
both JSONL shards and raw escrow sidecars. Before scanning, it checks the
folder tree for unsupported formats. That check covers up to 12,420
directories including the root and 49,354 entries across the tree. A run
can use several files, so the number of runs that fit varies. If the doctor
exceeds any of these limits, it reports an inconclusive result, exits
nonzero and sets the integrity metric to zero.

The doctor also lists runs with no recorded end, where it read a signed opening
and no valid close. The run may still be going, it may have been killed before it
recorded its end, or its end may be lost or unreadable. Its last events may be
missing. The newest ten are shown with their start times. The list does not
change the verdict, the exit status or the metric. In older logs where several
runs share one session, one close counts for all of them, so an unfinished run
can be missed.

Pass `--no-auditor` to `pipelock init` to skip installing it, or `--dry-run` to
see what would be installed without installing anything. If the host has no
usable `systemd --user` session (no `systemctl` binary, no `XDG_RUNTIME_DIR`,
or the session bus is unreachable), init skips the auditor with a printed
notice instead of failing. `running` and `degraded` both count as usable.
While the session reports `starting` or `initializing`, a login-time `init`
retries briefly (a bound of well under a second) before treating the session
as unavailable, so a normal login race no longer causes a permanent skip; any
other reported state (for example `offline`) skips immediately with that
state named in the notice. Stop and disable an installed timer with
`systemctl --user disable --now pipelock-evidence-corpus-auditor.timer`; that
leaves the generated unit, alert and metric files in place but inert, so delete
them under `$XDG_CONFIG_HOME/systemd/user/` and
`$XDG_CONFIG_HOME/pipelock/prometheus/` if you want them gone. The
init summary names the auditor's outcome either way (installed, skipped by
flag, skipped because no user systemd session exists, skipped because an
existing config configures no `flight_recorder.dir` to audit, skipped because
an existing config could not be read, or skipped for a dry run). A cancelled
run fails rather than reporting a skip, and a disclosure that cannot be written
fails before anything is installed. Under `--json` the outcome is also reported in the
`evidence_corpus_auditor` object, and the disclosure is written to stderr so
stdout stays a single JSON document.

Rerunning `init` never silently retargets an already-installed auditor: if the
existing managed service's executable or `flight_recorder.dir` differs from
what this run would install, or an unmanaged file exists with the same name,
init fails with an error rather than replacing it. To migrate deliberately,
stop the timer with `systemctl --user`, update the service's `ExecStart` to
the intended binary and recorder directory, run
`systemctl --user daemon-reload`, then rerun `init`.

Point the Prometheus node-exporter textfile collector at
`$XDG_CONFIG_HOME/pipelock/prometheus/textfile/`, and add a rule-file GLOB such
as `$XDG_CONFIG_HOME/pipelock/prometheus/rules/*` to Prometheus `rule_files`.
`rule_files` accepts file paths and globs, not directories, so naming the
directory alone loads no rules and the alert never fires. The alert fires for
damage, an incomplete scan, a stale audit, or no metric. Stop evidence export for
investigation; the auditor never gates proxy requests. A process-local
`require_receipts` failure can
still stop that process's own mediated actions, but a different writer's
historical damage cannot.

## What Gets Recorded

The recorder captures two categories of evidence:

- **Enforcement decisions**: each recorded allow, block, warn, redirect, and ask verdict with the scanner layer, pattern name, match text, transport, and tool name that triggered it.
- **Checkpoint entries**: periodic summaries covering N entries, with an Ed25519 signature over the chain state.

Each entry has a type field. Common types: `decision`, `checkpoint`. Session IDs tie entries to a specific proxy session.

## Configuration

Add a `flight_recorder` block to your `pipelock.yaml`:

```yaml
flight_recorder:
  enabled: true
  dir: /var/lib/pipelock/evidence
  checkpoint_interval: 1000      # entry count that triggers a checkpoint
  retention_days: 90             # auto-expire raw-escrow sidecars older than 90 days (0 = forever)
  redact: true                   # DLP redaction before commit (recommended)
  require_receipts: false        # fail closed before forwarding when allow receipts cannot be emitted
  require_containment_evidence: false # set true to refuse startup unless a verified containment proof is available
  posture_signer_key: /etc/pipelock/keys/flight-recorder-signing.key.pub # required when containment evidence is required
  sign_checkpoints: true         # Ed25519 signed checkpoints
  signing_key_path: /etc/pipelock/keys/flight-recorder-signing.key   # `pipelock init` writes this next to your config
  max_entries_per_file: 10000    # rotate to a new file after this many entries
  raw_escrow: false              # encrypted raw sidecar (see below)
  escrow_public_key: ""          # legacy X25519 hex or prefixed hybrid public key
```

| Field | Default | Description |
|-------|---------|-------------|
| `enabled` | true | Master switch. **On by default.** Recording requires `dir` and a signing key too — `enabled: true` with no `dir` is inert (nothing is written), not an error. Set `enabled: false` to opt out. |
| `dir` | (empty) | Directory for evidence files. The recorder stays inert until this is set; created if absent. `pipelock init` generates one. |
| `checkpoint_interval` | 1000 | Entry count that triggers a checkpoint. [Conductor followers](conductor.md) can checkpoint earlier to fit the audit payload limit. |
| `retention_days` | 0 | Auto-expire raw-escrow sidecars after N days. JSONL receipt-chain shards are preserved. 0 = never expire. |
| `redact` | true | DLP scan each entry before writing. Replaces matched content with a redaction marker. |
| `require_receipts` | false | Require receipt emission before allow-path traffic is forwarded. A missing request receipt stops admission with `receipt_emission_failed`. A missing response receipt can withhold a reply with `response_receipt_failed`. Receipts for blocked actions remain best-effort. |
| `require_containment_evidence` | false | Refuse signed-receipt startup unless the process can read a containment proof that verifies with `posture_signer_key`. This setting is startup-only. |
| `posture_signer_key` | (empty) | Pinned Ed25519 public key, as 64 hex characters or a public-key file. Required with `require_containment_evidence: true`; the key is read and pinned at startup. |
| `posture_signer_mldsa_public_key` | (empty) | Optional ML-DSA-87 public key in hex. When set, the containment proof needs both signatures. |
| `sign_checkpoints` | true | Sign each checkpoint with the agent's Ed25519 private key. |
| `max_entries_per_file` | 10000 | Rotate to a new JSONL file after this many entries. |
| `raw_escrow` | false | Write an encrypted sidecar with the unredacted detail for each entry. |
| `escrow_public_key` | "" | 64-hex X25519 or `mlkem1024p384:HEX` public key. Required when `raw_escrow: true`. |

The receipt-signing private key is loaded from
`flight_recorder.signing_key_path`.

`pipelock init` and `pipelock contain install` also write a public-key sidecar
next to that private key at `<signing_key_path>.pub`. The sidecar contains the
64-hex Ed25519 public key that verifiers pin with `--key`; it is safe to share.
Never share the private key file itself.

For an existing install, or to refresh the sidecar without rotating the key:

```bash
pipelock signing pubkey --config /etc/pipelock/pipelock.yaml --out /etc/pipelock/keys/flight-recorder-signing.key.pub
```

You can also derive from the private key directly:

```bash
pipelock signing pubkey --key-file /etc/pipelock/keys/flight-recorder-signing.key
```

### Fail-closed receipts (`require_receipts`)

Legacy `require_receipts` needs Linux physical space reservation and reserved rollover files. On Windows and macOS, startup refuses this combination with a message naming `flight_recorder.require_receipts`; a reload that enables it is rejected and keeps the previous configuration. `pipelock check` warns about the local platform without rejecting a config intended for another host. `pipelock doctor` reports a failure. Receipt v3 uses a separate admission path and doesn't need that reservation. To require receipts there, set `receipt_format: v3` and point `dir` at a new, empty directory.

By default, Pipelock logs receipt failures and usually lets traffic continue.
The exceptions below depend on the recorder and the stage of the request.
Set `require_receipts: true` to require an allow receipt before forwarding.
If Pipelock cannot confirm that receipt, it stops the request with
`receipt_emission_failed` before sending it. This applies to every
egress transport — `/fetch`, forward proxy, CONNECT tunnel admission,
TLS-intercepted CONNECT inner HTTP requests, WebSocket, reverse proxy, MCP
stdio, and MCP HTTP. Block-path receipts stay best-effort because the action is
already denied.

With legacy receipts, an unavailable native evidence writer is reported as a
receipt fault and optional traffic still goes through policy inspection. A
native stream reaching its verification capacity stops new admissions even
when receipts are optional. Already-admitted work settles under the same stop.
Work admitted during a writer outage has no native record budget.

With `receipt_format: v3`, an admission whose write started and failed can
still withhold the action in best-effort mode. If Pipelock cannot record
delivery of an HTTP response, it can return `response_receipt_failed`
with the retry hint `none`. The service may already have processed the
request. Older versions could report `receipt_emission_failed` in this
case. Check the operation at the service before retrying a write.

If the writer cannot establish a successor stream or record the required
repair, later admissions require a verified restart.

On TLS-intercepted requests, Pipelock also records credential-audience,
issuer-cookie and issuer-query allowances. With v3, supporting decisions
are recorded with the send they authorize. With required legacy receipts,
Pipelock confirms the separate allow receipt before forwarding.

When a client follows a redirect inside an intercepted tunnel, the
follow-up is a new request. If Pipelock cannot confirm the required
issuer receipt, it can return `receipt_emission_failed` before sending
the follow-up.

When the proxy itself checks a redirect during a fetch or forward request,
the first service has already replied. If the required issuer or
credential-audience receipt fails at that point, Pipelock can return
`response_receipt_failed`. Check the result of the first request before
repeating a write.

For separate allow receipts, check the layer. A credential-audience failure
uses `credential_audience_receipt`. Issuer-cookie and issuer-query failures
use `issuer_allow_receipt`. An admission receipt failure uses
`receipt_emission`. With `require_receipts` off, these allow records are
best-effort subject to the v3 admission behavior above.

MCP startup requests (`initialize` and `tools/list`), clean tool calls, and supported A2A calls receive correlated intent and outcome receipts in both recording modes. Legacy best-effort recording appends the intent before forwarding and attempts the matching outcome only after the intent append succeeds. It allows forwarding when a receipt fails and writes without a disk sync. An interruption can leave an intent open, and power loss can erase unsynced evidence. The `notifications/initialized` notification receives a durable forwarding receipt and does not claim a server response. Required recording still blocks forwarding when the recorder fails.

An MCP call can pass the input scan, get its intent receipt, and still be refused before Pipelock sends it. The stdio-to-HTTP bridge and the HTTP listener check the upstream against the live contract for every call, so a contract promoted mid-session can deny one. That call's outcome receipt has `verdict: block` under the intent's action ID, with `layer: mcp_contract` and `status=blocked` in its pattern. Tool calls sent as notifications get the same outcome even though no response goes back. The HTTP listener does the same when its `x-mcp-header` contract check refuses a current-protocol call after the input scan, including a call for a tool whose contract it first had to look up: the outcome has `verdict: block` and `layer: mcp_header_contract`, and its pattern gives the reason (`tool_header_contract_unavailable`, `tool_header_contract_invalid`, `mcp_param_header_mismatch`, or `tool_header_contract_wait_ended` when the request ended first). Intent/outcome pairing in the completeness checks matches on action ID and doesn't read the verdict, so a refused call counts as a closed pair, the same as a sent one. The completeness result doesn't tell them apart; the outcome receipt does, through its block verdict, its refusing layer and `status=blocked`.

Strict MCP recording currently supports startup, tool calls, and supported A2A methods. Other MCP methods, including resource and prompt operations, can be refused because their receipt identity is not defined. The error message distinguishes that limitation from a recorder failure; replacing the signing key does not add method support. Check the methods your client and server need before enabling strict recording.

Operational notes:

- **It needs a live signed recorder.** `require_receipts` has nothing to emit
  unless `enabled`, `dir`, and `signing_key_path` are all set. With no live
  emitter every request would fail closed, so `pipelock run` and
  `pipelock mcp proxy` **refuse to start** in that state rather than serve an
  all-blocked proxy. `require_receipts` is hot-reloadable, but because the
  recorder is built once at startup, what a reload does depends on whether a
  recorder and `signing_key_path` were bound at startup:
    - **Neither bound:** enabling it is **ignored**. Pipelock writes a warning to
      stderr and the audit channel, then keeps the previous setting. Restart with
      a configured recorder to enable receipt enforcement.
    - **Both bound, emitter unhealthy or absent:** reload rebuilds the emitter,
      whether receipts are already required or are being enabled by this reload.
      A successful rebuild applies the setting. A failed rebuild rejects the whole
      reload and keeps the existing setting, so an enable attempted in this state
      is refused rather than ignored.
  Turning `require_receipts` **off** through a reload is rejected in every case
  and takes a restart, because it is a required security contract.
- **A failed durability confirmation stops that receipt chain until restart.**
  A required receipt is confirmed with `fsync` before its request is forwarded.
  If that sync fails, every receipt waiting on it fails, and so does every later
  receipt on the same chain: after a failed `fsync` a later one can report
  success even though the earlier writes were lost, so nothing written after
  the failure can be confirmed. Requests are blocked with
  `receipt_emission_failed`; the first failure is counted under the
  `durability` reason and the later refusals under `durability_inherited`.
  Graceful shutdown then refuses to sign a final checkpoint over the failed
  chain. Fix the storage problem, then restart Pipelock or, with a single
  chain, reload its configuration: either way receipts continue in a new run
  and the failed run is kept as it was. That new run is not linked to the
  failed one by a recovery seal, so verification lists it as unlinked.
  With several receipt chains the storage failure is local to one chain, but
  under `require_receipts` Pipelock still stops the whole group, because a
  required group cannot keep writing to its surviving chains as if complete.
  Closing the group reports it incomplete.
- **Signed egress evidence stops separately, and says so.** Decisions on
  requests with a finding are also written to a signed log per traffic scope.
  If one of those records can't be signed, stored or confirmed in time, that
  scope stops recording. Pipelock writes a `CRITICAL: signed egress evidence
  stopped` warning to stderr that names the run. If stderr stalls, warnings
  wait their turn. A record that waits too long for its turn isn't written and
  doesn't print this warning. A failure in a run that a reload already
  replaced is reported as incomplete, not stopped. Under `require_receipts`,
  Pipelock refuses requests that need a record in that scope. The HTTP proxy
  reports `receipt_emission_failed`. After fixing the cause, restart Pipelock
  to open a new run. On the proxy server you can also reload the
  configuration.
- **An allowed request that is later blocked carries two receipts.** The
  pre-egress allow receipt attests the egress *decision*; if response scanning
  then blocks the reply, a block receipt is emitted under the **same
  `action_id`**. Under `require_receipts` you will therefore see an allow
  followed by a block for one action — the request did egress, and the response
  was blocked separately.

### Posture proof availability

When a signed receipt session starts, it records `posture_proof_availability`
in the unsigned top-level `ext` bag of its `session_open` receipt. The field is
advisory diagnosis for a human reader, not verifier input or containment proof.
It may be modified or removed without invalidating the individual receipt
signature, but it is part of the full receipt envelope hash: changing a
persisted `session_open` extension causes chain verification to fail once a
successor receipt links to it.

| Status | Runtime behavior | Meaning in the receipt |
|--------|------------------|------------------------|
| `attested` | Starts. | The proof was read and verified. A verified proof can still lack containment evidence. |
| `absent` | Starts by default. | No proof file was present at the configured path. |
| `unreadable` | Starts by default and writes a warning to stderr. | The process could not read the proof or traverse a parent directory. This does not establish that a proof exists. The warning names the path, filesystem cause, visible owner and group, and the access remedy. |
| `invalid` | Refuses to start. | A present proof was malformed, unverifiable, or expired. No receipt is emitted from that startup. |

Set `require_containment_evidence: true` when signed receipts must begin only
with containment evidence signed by an operator-pinned key. Configure
`posture_signer_key` with the key that signs the capsule; for containment runs
that use the recorder signing key, its `<signing_key_path>.pub` sidecar is the
natural value. In that mode `absent`, `unreadable`, an `attested` proof without
containment evidence, and a proof signed by another key refuse startup.
`invalid` always refuses startup. The setting requires `enabled`, `dir`,
`signing_key_path`, and `posture_signer_key`, and changing any of them through a
reload has no effect until restart.

`PIPELOCK_POSTURE_PROOF` may select an absolute proof path for a process. In
required mode the selected file still must verify with the pinned
`posture_signer_key`; setting the variable cannot make a self-signed capsule
satisfy containment evidence.

### Default-on footguns (handled)

Because the recorder is on by default, two footguns are bounded by the defaults — keep them in mind if you change them:

- **Disk growth.** Evidence files rotate at `max_entries_per_file` (default 10000). `retention_days` can trim old raw-escrow sidecars, but JSONL receipt-chain shards are preserved for offline verification; archive or explicitly prune evidence if you need a hard storage cap.
- **Privacy.** Receipts record the *targets* of mediated traffic. `redact` (default `true`) DLP-scrubs each entry before it touches disk so secrets are not persisted in the clear. Do not disable it unless you have a separate control around the evidence directory.
- **Sign-without-a-key.** `sign_checkpoints` defaults to `true`, so once you set a `dir` the recorder expects a signing key. Starting a persisting recorder with `sign_checkpoints: true` and no `signing_key_path` is a hard startup error (it would otherwise write checkpoints with an empty signature that `verify-receipt` later rejects as "missing signature"). Provide `signing_key_path`, or set `sign_checkpoints: false` for an explicitly unsigned hash-chained recorder. `pipelock init` sets both, so this only bites hand-written configs.

### Completeness anchor (transcript root)

On a **clean shutdown** the recorder writes a `transcript_root` entry naming the final receipt sequence number and receipt-chain root hash. `pipelock verify-receipt --whole-recorder --chain` verifies that commitment, along with every recorder entry present. Without `--whole-recorder`, `verify-receipt --chain` verifies only the receipt subsequence. In that mode a single-chain run that recorded EvidenceReceipt v2 receipts, which can come from allowed or blocked requests, reports `VALID PREFIX, END UNPROVEN` and exits 3 even after a clean shutdown, because the v2 chain carries no end marker of its own. Use `--whole-recorder` to prove that a recorder run ended. After a signing-key rotation, the root commits the final signing segment; verification still checks the trusted receipt chain and rotation continuity across every preceding segment.

Scope and limits:

- **Clean exit only.** The root is written during graceful shutdown, after in-flight receipt emits have drained (drain-then-seal). With `--whole-recorder`, an unsealed run is reported as `INCOMPLETE` and `VALID PREFIX, END UNPROVEN` with exit 3, whether you verify the directory, select a run with `--session`, or check a single file; directory and `--session` output also lists it under `INCOMPLETE RUNS`. `--allow-prefix` changes that exit to 0, and `--require-seal` makes a missing seal invalid evidence (exit 1) even with `--allow-prefix`. An unsealed run can be live or have ended unexpectedly. The root cannot prove that a trailing checkpoint written after the root is present.
- **Drain failures stay unsealed.** Main, agent, reverse-proxy, MCP HTTP and Scan API listeners drain through the same admission gate. It counts running handlers and reverse-proxy SSE scanning through its completion callback. The grace period (five seconds by default) bounds work that waits on a peer. Forward HTTP, fetch, opaque CONNECT, WebSocket, and reverse-proxy handlers that have already delivered their response and have only local receipt emission left are joined past the initial grace period instead: the drain waits while at least one such handler finishes every grace period, up to ten additional grace periods (eleven grace periods in all, 55 seconds by default), so a slow receipt scan queue does not leave the run unsealed. After that wait, open connections get at most one more grace period to finish writing their responses before they close. TLS-intercepted inner requests, MCP HTTP handlers, and reverse-proxy SSE background scanning keep the strict single grace period. If any other receipt-producing work remains at the deadline, or the receipt-tail wait stalls or reaches its limit, `pipelock run` returns a listener error and omits `session_close` and `transcript_root`. Standalone `pipelock mcp proxy --listen` also exits nonzero after an incomplete drain; multi-chain runs omit the receipt group's signed close. Failed graceful drains force-close HTTP connections. Unread or half-sent requests that reached no handler are closed without making the run incomplete. Once the gate closes, late requests receive 503 with `Connection: close`, and no new asynchronous scan starts. CONNECT tunnels (including TLS interception) and WebSocket connections close at shutdown start; opaque CONNECT and WebSocket handlers join their outcome receipts under the receipt-tail bound above, while TLS-intercepted inner requests must still finish within the initial grace period before the run can seal.
- **A restart starts a new chain.** A transcript root seals one process run. When `flight_recorder.signing_key_path` is configured, the next start verifies the predecessor's native evidence and records a new run chain beside it (see [One chain per process run](#one-chain-per-process-run)). If a run lost a receipt because its write failed, or its process was killed after its receipt close but before its native close was complete, startup prints a `WARNING` that names one such log and continues. A run killed before either close, with nothing missing in the middle, is an ordinary unfinished run and starts without a warning. The log stays on disk. `pipelock verify-receipt` reports a missing receipt. `pipelock evidence doctor` reports that gap and, for a run whose receipts closed, a native log that has no close or does not verify. See [Whole-Corpus Auditor](#whole-corpus-auditor) for scan limits. If the earliest runs have no native log, it treats them as recorded before native evidence existed. `verify-receipt` does not read the native close, so a log whose only absence is that close can still pass it. Every stored receipt also gets a native record, so when a gap appears in a run whose native log is closed, and that log has more records than the receipts account for, a stored receipt was removed and startup is refused. If only the native close is missing, the native log must have exactly one record for each receipt before the close, or startup is refused. If neither log closed, as after a crash, a removed receipt can't be told from a lost one, so it gets the warning. Records inside the log that are altered, repeated or wrongly signed also refuse startup, and so do two files that claim the same position in one run, or a newest file that is a broken link. A log whose last receipt can't be read or doesn't verify is skipped, as before, so a successful start doesn't prove every old log is intact. If Pipelock can't tell whether an old run has stopped, for example because its `writer-*.lock` file is missing, startup prints a `WARNING`, leaves that log unchecked and unlinked, and continues. This warning is the single-chain startup check. A receipt group or a v3 stream keeps its own check. Startup refuses a predecessor stream above 256 MiB during that check. Startup without a signing key skips native predecessor verification. Preserve that directory and set `flight_recorder.dir` to a new empty directory to start a separate evidence history.
- **Native evidence capacity.** The recorder reserves space for admitted work and each signed close within the 256 MiB native stream limit. If any chain cannot reserve space for the next unit, the whole process refuses new work with a capacity reason. Admitted work settles, and open CONNECT, WebSocket and SSE streams close. Streams with a working writer record signed terminal evidence. Pipelock verifies the shard heads, publishes the signed group close when using multiple chains, then exits 1 so a supervisor can restart it into a new run.
- **Advisory warning summaries.** A unit of work signs its first 16 DLP advisory warnings individually. One additional signed warning reports overflow counts by pattern. The audit log still records every warning.
- **Large evidence directories keep emitting.** Resume reads only the tail record it needs and is not subject to the bounded directory-read cap used by query and dashboard paths. Display reads stay bounded and report truncation. Native verification, group lifecycle operations and anchoring read complete session history through separate authoritative readers. Resume and health selection parse the session id out of each shard filename instead of matching a raw prefix, so a session such as `agent` cannot accidentally adopt shards from `agent-debug`.

### Stop budget

Stopping a recording proxy takes time. On SIGTERM, Pipelock stops accepting traffic, drains in-flight receipts, then closes the receipt group: it finishes verifying segments the background worker hasn't reached and rehashes the run's earlier evidence before signing the close. That work grows with recorded history and shrinks with available CPU. In one development measurement with 8 chains and required receipts, a run of 300,000 requests closed in about 15 seconds on 8 CPUs and 109 seconds on 2. These are single measurements, not limits.

Every deployment Pipelock ships states a 10-minute stop budget instead of its manager's default:

| Deployment | Setting | Manager default |
|---|---|---|
| `pipelock contain install` systemd unit | `TimeoutStopSec=600` | 90 s |
| Helm chart | `terminationGracePeriodSeconds: 600` (value `terminationGracePeriodSeconds`) | 30 s |
| `pipelock init sidecar` generated proxy Deployment and Helm values | `terminationGracePeriodSeconds: 600` | 30 s |
| `pipelock generate docker-compose`, the Compose examples and the guides' Compose snippets | `stop_grace_period: 10m` | 10 s |

`pipelock contain upgrade` from 3.7.0 or later adds `TimeoutStopSec=600` to an existing unit's `[Service]` section unless the unit already sets `TimeoutStopSec` or `TimeoutSec` there; a drop-in under `pipelock.service.d/` still overrides it. An upgrade run by an earlier binary doesn't add it, because the old binary performs the upgrade; afterwards, run `pipelock contain install` with the new binary to rewrite the unit. For `docker run`, pass `--stop-timeout 600`, or `docker stop --timeout 600` when stopping it by hand. Ten minutes is a chosen budget, not a proven bound. Raise it for a long-lived recorder on a small CPU limit, and size CPU and memory limits for recording separately: a longer grace period doesn't help a container that runs out of memory.

In Kubernetes the grace period is shared by the whole pod. Time spent in `preStop` hooks or waiting to signal native sidecars reduces the time left for those containers to stop. A helper container that ignores SIGTERM, such as a shell loop running as PID 1, can keep the pod alive until the shared deadline even after Pipelock has exited, and a `Recreate` rollout waits for it before starting the replacement. Make helpers exit on SIGTERM, for example with `trap 'exit 0' TERM` and a background `sleep` followed by `wait "$!"` in place of a bare `sleep`.

If the manager kills Pipelock before the close finishes, receipts that were already durable stay on disk and still authenticate, but the group has no signed close. `pipelock verify-receipt --chain DIR --group <group-id> --key <signer-public-key>` reports it as `GROUP_INCOMPLETE` and exits nonzero, so a killed run can't pass as complete. A kill earlier in shutdown, while requests are still draining, can also leave a torn final record or, with best-effort receipts, an action without its receipt.

### One chain per process run

Each Pipelock process run records its own receipt chain under a session named `<base>.run.<id>`, for example `proxy.run.3f9c...`. Two processes sharing one evidence directory therefore never extend the same chain. Each run chain holds only entry types the shipped verifiers already accept, and it opens with an ordinary genesis `session_open`. Verify the full run with `pipelock verify-receipt --chain DIR --session <session> --whole-recorder --key KEY`, where `DIR` contains all its shards. A single-file command checks only the named shard.

The TypeScript and Rust verifier CLIs default `--dir` to the legacy `proxy` session. For a full run chain, pass `--session-id proxy.run.<id>` with `--dir`. Passing `evidence-proxy.run.<id>-0.jsonl` directly checks only the first shard. Obtain the full session ID from the evidence filename.

Evidence written by older binaries lives in the plain `proxy` session. It is still verified as before.

An incomplete final write is reported as a torn tail: trailing NUL bytes, a truncated final line, or a final JSON record without its newline. Pipelock never appends to that shard or rewrites it. A reload that encounters a torn tail in its current run starts a fresh run session and publishes the configuration only after the new receipt emitter opens successfully. Malformed complete records, invalid signatures, and broken hash links still reject the reload. If the fresh run cannot open, inspect `flight_recorder.dir` storage and `flight_recorder.signing_key_path`; `flight_recorder.require_receipts` continues to enforce receipt availability.

The unsigned `evidence_health.torn_tails` snapshot records the latest observed shard path, byte offset, and observation time. `pipelock_evidence_torn_tails_total` counts each observed shard boundary once per process. `pipelock evidence doctor DIR` reports retained torn shards as damaged. Recovery doesn't restore missing evidence. When a fresh run opens after torn-tail recovery, Pipelock also writes a signed recovery seal in the predecessor's chain-link claim file. The seal identifies the damaged shard, its raw digest and size, the complete prefix, and the successor run. It records what the signer observed; it doesn't prove the damage was accidental or that no earlier evidence was removed. See [Recovery seals](../specs/evidence-recovery-seal-v1.md).

Alerting must watch `pipelock_evidence_torn_tail_present == 1`, also exposed as `evidence_health.torn_tail_present` in `/stats`. This damage signal remains set until process restart, including after a successful reload or recovery into a fresh run. `local_recorder_operational` and `run_state: OPEN` describe the current run and can remain healthy while an older shard is damaged. Restart clears process-local observations; use `pipelock evidence doctor DIR` and the whole-corpus integrity alert to inspect retained damage.

**Restart continuity uses one optional predecessor claim file.** When a run writes its first receipt, it looks for the most recent chain of the same base whose writer has exited and that no run has continued yet. For a complete predecessor, it publishes a signed `ChainLink` v1 in `chain-link-<predecessor>.json`, naming the predecessor's exact final receipt (sequence and hash). After torn-tail recovery, it publishes a signed `recovery_seal` v1 in that same slot. Both claim files are created atomically and only if absent, so at most one run can continue a given predecessor. The claim lives beside the chain, never inside it.

A run is legitimately *unlinked* when it is the first run, when its predecessor was still running (concurrent processes), when its predecessor's tail was damaged, or when the platform cannot prove the earlier writer has exited. Unlinked runs are reported, not treated as failures.

`pipelock verify-receipt --chain DIR` verifies every run chain of the base, then every predecessor claim. For a `ChainLink`, it checks the signature, exact predecessor receipt tail, absence of later predecessor entries, one-successor rule, and key continuity; a changed key must be pinned with `--key` or authorized by a `--rotation-endorsement`. For a recovery seal, it checks the signature and binds the damaged shard bytes, complete prefix, and successor opening receipt. The successor is reported as linked across an attested discontinuity, while the evidence remains damaged and verification exits nonzero. The command lists linked runs, unlinked runs, and findings. `pipelock evidence doctor DIR` checks claim signatures and placement without judging key trust, and reports recovery discontinuities separately from structural health.

What this does not prove:

- **Deleting a link file is not detected.** Its successor then looks exactly like an honest unlinked run. The unlinked list shows it, but nothing marks it as tampering.
- **A structurally clean directory does not prove continuity.** Sequence and hash checks pass for every chain even when a whole run's evidence is missing.
- Tamper-resistant completeness across runs needs a signed head commitment that a later run or an outside witness can check. Pipelock does not provide one yet. See [hard limits](../evidence/hard-limits.md#l-restart-continuity-deletion---restart-continuity-deletion).

### Held calls and restart recovery

For legacy receipts, an MCP proxy with recording enabled and an active `defer` policy locks the journal until it exits. With recording off, the proxy cannot sign a new hold and refuses the call. Other proxies check an existing journal under the same lock during startup, even if they can no longer defer calls. If another proxy is recovering calls, wait for recovery to finish and retry. If a running proxy keeps the journal locked, stop it before starting its replacement or use separate recorder directories for concurrent proxies.

Before upgrading or rolling back, stop every proxy using that directory, including the version you are replacing. Older versions do not check the journal lock. Never replace or remove a live journal.

Before rolling back, let this version close any calls left over from an interruption. With every proxy stopped, start an MCP proxy (`pipelock mcp proxy`) using that `flight_recorder.dir` with signed recording on, wait until it is ready, then stop it. An HTTP proxy (`pipelock run`) does not recover held MCP calls, and a `defer` rule does not need to stay enabled for recovery.

Then check how the journal ends. Older versions write straight after the last byte, so a final entry without a newline would run into the next one and make the journal unreadable. Run this in `flight_recorder.dir`:

```bash
tail -n 1 deferred-actions.jsonl
tail -c 1 deferred-actions.jsonl | wc -l
```

The second command prints `1` when the newline is there. If it prints `0` and the last entry is complete JSON for a settled state (not `resolved_allow`, `deferred_held`, or `refusal_pending: true`), add the newline with `printf '\n' >> deferred-actions.jsonl`. If the last entry is still `resolved_allow`, `deferred_held`, or `refusal_pending: true`, do not add a newline; recovery did not run on this journal, so repeat the MCP proxy start above with signed recording on. If the entry is cut short, leave the file alone and follow [Repair a cut-off journal](#repair-a-cut-off-journal). An empty or missing journal needs no change.

With legacy recording and an active `defer` policy, check that the proxy can write to the journal **before startup**, even if no calls are pending. If startup fails for lack of access, restore write access for the proxy account and restart. A proxy that only checks for abandoned holds can read a settled journal without write access. It needs write access and signed recording to close pending holds.

The journal must be a regular file at `flight_recorder.dir/deferred-actions.jsonl`. If that path is a symbolic link, stop all proxies using the directory and preserve the original journal and its signed evidence. Restore the original journal as a regular file at that path before restarting. An empty file or a new directory leaves the old holds unresolved.

If startup says it can't read the journal, stop every proxy using that directory and keep the journal and its signed receipts. Then see [Repair a cut-off journal](#repair-a-cut-off-journal). Pipelock accepts a complete final entry without a newline. If that entry is `resolved_allow`, the write was cut short and the call was never sent, so the next start closes it with a block receipt. When Pipelock finishes such a row it writes a space before the newline, which keeps the interruption visible.

When a `defer` rule holds an MCP call, Pipelock tracks the hold in `deferred-actions.jsonl` under `flight_recorder.dir` and writes its signed resolution receipt to the chain. It syncs every journal entry to disk before acting on it. Releasing an allowed hold takes three steps in order. First a `deferred_held` row with `release_pending: true`, then the signed allow resolution receipt, then a `resolved_allow` row, and only then does the call go out. A hold whose release reached neither `resolved_allow` nor a closing `resolved_block` row is still pending at the next start, and restart recovery closes it with a block receipt (`resolution_source: restart_recovery`). The journal doesn't store the call's payload, so a recovered hold is never sent. Recovery syncs that receipt before it records the hold as closed. Older Pipelock releases read a `release_pending` row as an ordinary held row, so after a rollback they also close the hold to block.

With `flight_recorder.require_receipts` enabled, configuration validation
requires `flight_recorder.dir`. The MCP proxy uses that directory for the
journal automatically. If a deferred request reaches the proxy without a
journal path, it is blocked before a hold is created. Approval checks the
health of every configured receipt family on the hold's assigned chain.

If the journal accepts the release and the receipt but then can't confirm `resolved_allow`, the call isn't sent and resolves to block with the reason `release could not be journaled`. Pipelock writes the corrective block receipt before the corrective terminal block row. If the corrective receipt also fails, Pipelock does not write a terminal block row. When the surviving journal still shows the hold as pending, restart recovery closes it or refuses to start until it can write the receipt. If both receipts succeed, that hold has two resolution receipts, and `pipelock verify-receipt --clean-report` refuses the chain instead of reporting the call as allowed. A storage error can also leave a complete `resolved_allow` row on disk. This happens when its sync reports failure. Restart recovery can't tell from that row whether the call went out. The allow receipt is written before the send, so it records that Pipelock released the call, not that the upstream received it. If Pipelock stops after the `resolved_allow` row and before the send, the hold stays closed as allowed even though the call never went out. If a deferred stdio write returns an error, Pipelock attempts a corrective block receipt with the reason `upstream_write_failed`. The journal still records the approval. If the corrective write fails, restart recovery treats the hold as already closed and leaves the evidence gap.

Grouped receipts also persist each held call's selected shard in the journal. Recovery writes the block resolution to that same shard index in the successor group. Changing `flight_recorder.receipt_chains` is supported only when the saved index still exists. If it doesn't, startup refuses recovery and names the minimum count; set `receipt_chains` back to at least that count (the original count works) and restart. The refused start leaves its own group unclosed, and the next start at a sufficient count builds on it. Journal entries from a single-chain run or an older release have no saved selection and can't be recovered into a receipt group. Start once with `receipt_chains` set to 1, which recovers them, then restore the group setting. Preserve the journal and its receipt evidence; don't delete pending entries or assign a replacement shard to force startup. Group verification authenticates the successor evidence, but a per-session clean report doesn't pair a hold from the previous run with its recovery resolution in the new run.

#### Repair a cut-off journal

A disk error or power loss can leave a half-written last line in `deferred-actions.jsonl`, and Pipelock then refuses to start. Removing that one line is safe for calls that were still waiting, because an earlier line records each of them.

With every proxy stopped, run this in `flight_recorder.dir`:

```bash
tail -c 1 deferred-actions.jsonl | wc -l
```

If it prints `1`, the last line has a newline. Don't edit the file with this procedure. Compare it with the signed receipts to find out what happened to each call.

If it prints `0`, inspect the last line with `tail -n 1 deferred-actions.jsonl`. Continue only if the line holds a single entry that is visibly cut off within its JSON. If a complete entry comes first on that line (`}{` marks where the next one starts), stop: this procedure would remove both. A complete final entry can lack a newline, and an empty or missing journal needs no repair.

Keep a uniquely named copy of the damaged journal. Run these commands as the account the proxy runs as, so the repaired file keeps its owner. They write the repaired content to a separate file in the same directory before replacing the original:

```bash
damaged=$(mktemp deferred-actions.damaged.XXXXXX) &&
  cp -p deferred-actions.jsonl "$damaged" &&
  repaired=$(mktemp deferred-actions.repaired.XXXXXX) &&
  cp -p "$damaged" "$repaired" &&
  chmod u+w "$repaired" &&
  sed '$d' "$damaged" > "$repaired" &&
  sync &&
  mv "$repaired" deferred-actions.jsonl &&
  sync
```

If a command before `mv` fails or is interrupted, the original is unchanged. Fix the cause, such as a full disk, and run them again.

Start the MCP proxy with signed recording on. It never sends a call that was still waiting. It closes each one with a block receipt. If the cut-off line was closing a call, that call can have two block receipts, both true. If startup still can't read the journal, put the damaged file back the same way (copy it to a new file in this directory, then `mv` that file over the journal) and treat it as damage somewhere else.

**Check approved calls against their receipts.** Pipelock can approve a call and then stop it at the last moment. If the cut-off line names a call whose last complete entry is `resolved_allow`, it was recording that stop. The repaired journal then says only that the call was approved, and the next start doesn't write a block receipt for it. (If that approval has a space before its line break, it was never confirmed, and the next start does write one.) Write down that the call was being stopped, and keep the damaged copy as the only record of it. A line cut off before the call's ID can't tell you which call it was. Before you rely on a `resolved_allow` near the end of the file, look for a later block receipt for the same call. If there is none, the evidence can't show whether the call went out. Keep the damaged copy with the receipts.

### Key-free evidence capture (`--capture-output`)

Signed action receipts require a signing key. To capture evidence **without** a
key, use the `--capture-output` flag, available on both the HTTP proxy and the
MCP proxy:

```bash
pipelock run --capture-output /var/lib/pipelock/evidence
pipelock mcp proxy --capture-output /var/lib/pipelock/evidence -- node server.js
```

This writes `evidence-*.jsonl` for every scan verdict (DLP, injection,
tool-policy, CEE) across all transports — including all MCP transports (stdio,
streamable-HTTP, HTTP-reverse, WS-listener) — using the same on-disk format as
the signed recorder, minus the signatures. Pass `--capture-escrow-public-key`
with a 64-hex X25519 or `mlkem1024p384:HEX` public key to encrypt payload sidecars. Captured payloads are
DLP-redacted before they reach disk unless `flight_recorder.redact` is set to
`false`. Signed receipts (`signing_key_path`) and key-free capture
(`--capture-output`) are independent evidence streams and can run together.

CEE capture summaries include optional `inspection_mode` (`raw` or
`partitioned`) and `fallback_reason` fields. They describe the CEE surface
only: `partitioned` means keyed JSON leaf streams were inspected; `raw` means
the raw payload was inspected, with `fallback_reason` populated when JSON
partitioning could not complete. Their absence identifies evidence written by
an older producer.

### Windows evidence locks

Windows writers and offline ceremonies coordinate through `LockFileEx`. Presence locks use a reserved byte beyond evidence data so readers can inspect a live file. Writer probes distinguish a busy writer from an unexpected lock error; an error is reported rather than silently skipping predecessor verification. After a crash, Windows may take a moment to release locks. Until then, a receipt group or v3 start refuses the folder, so retry it, and a single-chain start leaves that run unlinked. Older evidence folders need no format migration. Stop older Windows writers before upgrading: versions without evidence ownership locks cannot participate in the new coordination.

### Windows file-permission enforcement

The signing-key, license, secrets, CA-key, salt, and `--header-file` loaders
enforce strict file permissions on Unix as a fail-closed gate (a key readable or
writable by group/other is rejected before it is read). On Windows this check is
**skipped**: Go derives the file mode from the read-only attribute and never
reflects the NTFS ACL, so the reported bits (`0666`/`0444`) are not
security-meaningful — enforcing the Unix mask would reject every key. Enforce
access control on Windows with NTFS ACLs at deployment time; Pipelock does not
inspect them.

### Rotating the signing key

Pipelock **rejects `flight_recorder.signing_key_path` changes at hot-reload time.** If you edit the config and SIGHUP (or rely on fsnotify), pipelock keeps the previously loaded key in memory, logs `WARNING: config reload: flight_recorder.signing_key_path changed — receipt chain cannot rotate at runtime, ignoring (restart required)`, and continues signing with the old key. This is intentional: rotating the key mid-run would break chain verification (consumers would see entries signed with two different public keys under one `chain_id`). To rotate safely:

1. Stop pipelock so the old run chain closes cleanly at its last checkpoint.
2. Swap the key file referenced by `signing_key_path`.
3. Start pipelock. The new run records a new chain signed by the new key, and
   its link file names the old run's exact tail (see
   [One chain per process run](#one-chain-per-process-run)).

If you keep the same `signing_key_path` and replace the key file at
that path, a reload re-reads the file contents. Treat that as an
advanced operation: the documented operator-safe path is still a
restart so the old chain closes cleanly before the new key starts
signing.

`pipelock verify-receipt --chain DIR --key old.pub --key new.pub` verifies
both run chains and the link between them, and reports the link as
`trusted_key`. A chain in the legacy `proxy` session that rotated keys in place
still carries a `KeyTransition` marker and verifies as one segmented chain; see
the
[receipt verification guide](receipt-verification.md#chains-that-rotated-the-signing-key).

To let a verifier trust the successor from the original pinned key instead of
pinning every key separately, prepare an old-key-signed rotation endorsement
while Pipelock is stopped. Pass `--session` the run session of the process you
just stopped: the newest `proxy.run.<id>` in the directory, which
`pipelock verify-receipt --chain DIR` lists. For evidence written only by an
older binary, the session is `proxy`.

```bash
sudo pipelock signing pubkey \
  --key-file /etc/pipelock/keys/flight-recorder-signing.key \
  --out /etc/pipelock/keys/flight-recorder-signing.root.pub

sudo pipelock signing key generate \
  --purpose receipt-signing \
  --out /etc/pipelock/keys/flight-recorder-signing.next.json

sudo systemctl stop pipelock

sudo pipelock signing receipt-rotation endorse \
  --chain /var/lib/pipelock/evidence \
  --session proxy.run.<id-of-the-stopped-run> \
  --prior-key-file /etc/pipelock/keys/flight-recorder-signing.key \
  --new-key-file /etc/pipelock/keys/flight-recorder-signing.next.json \
  --root-key /etc/pipelock/keys/flight-recorder-signing.root.pub \
  --out /etc/pipelock/keys/receipt-rotation-2026-07-30.json

sudo install -m 0600 \
  /etc/pipelock/keys/flight-recorder-signing.next.json \
  /etc/pipelock/keys/flight-recorder-signing.key
sudo systemctl start pipelock
```

Rollback is safe only before the restarted process emits with the successor:
restore the retiring key and restart. Once the successor has emitted, do not
reinstall an earlier signer. That creates an `A -> B -> A` cycle which cannot be
authorized by the endorsement ceremony. If the activated successor must be
replaced, generate a fresh key and rotate forward from `B -> C`, passing the
earlier endorsement when preparing and verifying the new boundary.

The endorsement command does not stop, restart, or replace keys. It refuses an
open chain, an unpinned root, a retiring key that does not sign the closed tail,
a successor that signed any earlier segment, and an existing output file. The
successor must be the purpose-bound JSON file produced by
`pipelock signing key generate --purpose receipt-signing`; a legacy purpose-less
retiring key remains accepted so existing deployments can migrate. Keep the
retiring key in offline custody until the retention window for its receipts
expires.

The command also acquires an exclusive lock on the evidence directory from
before verification through endorsement publication. A running recorder holds
the conflicting writer lock, so the command refuses to proceed even if the
chain happens to end in a close receipt. Platforms without cross-process
ceremony locking fail closed. Windows uses a persistent `writer-evidence-directory.lock` file inside the evidence directory for this coordination; keep it in place, and run the command where that folder is writable. The output
directory must support hard links so create-only publication stays atomic and
never exposes a partially written signed artifact.

After the restarted process emits at least one receipt, verify from the original
root:

```bash
pipelock verify-receipt \
  --chain /var/lib/pipelock/evidence \
  --key /etc/pipelock/keys/flight-recorder-signing.root.pub \
  --rotation-endorsement /etc/pipelock/keys/receipt-rotation-2026-07-30.json
```

Without `--whole-recorder` this command checks the receipt chain only. A run
that has not ended in a signed `session_close` exits 3 with
`VALID PREFIX, END UNPROVEN`. Against a recorder that is still running, the
command can also fail with exit 1 if a shard or link changes during verification;
use `pipelock evidence doctor DIR` for a live check, or verify a copy. A clean
stop writes that `session_close`. If the run recorded no EvidenceReceipt v2
receipts, the same command can then exit 0, which proves the receipt chain
ended but not the recorder entries around it. A single-chain run that recorded v2 receipts,
which can come from allowed or blocked requests, still exits 3 with
`VALID PREFIX, END UNPROVEN` after a clean stop. Add `--whole-recorder`, and
keep `--key` and every `--rotation-endorsement` flag, to check the
`transcript_root` seal.

For a later rotation, pin the same original root and pass each earlier
`--rotation-endorsement` to both the endorsement command and the verifier. This
proves the full delegation path instead of treating the latest key as a new
root.

## Evidence File Format

Each file is named `evidence-<session_id>-<seq_start>.jsonl`. One JSON object per line. Example entry:

```json
{
  "v": 1,
  "seq": 42,
  "ts": "2026-03-01T10:00:00.123456789Z",
  "session_id": "abc123",
  "type": "decision",
  "transport": "forward",
  "summary": "block: dlp (AWS access key pattern)",
  "detail": {
    "version": 1,
    "type": "decision_record",
    "session_id": "abc123",
    "timestamp": "2026-03-01T10:00:00.123456789Z",
    "verdict": "block",
    "scanner_result": {
      "layer": "dlp",
      "pattern": "AWS access key pattern",
      "match_text": "[REDACTED:AWS access key pattern]",
      "confidence": "high"
    },
    "policy_rule": {
      "source": "dlp",
      "section": "dlp.patterns"
    },
    "request_context": {
      "transport": "forward"
    }
  },
  "prev_hash": "a1b2c3d4...",
  "hash": "e5f6a7b8..."
}
```

Fields:

| Field | Description |
|-------|-------------|
| `v` | Schema version. This release writes v2 and reads v1, v2, and v3. Readers reject other versions. |
| `seq` | Monotonically increasing sequence number within the session. |
| `ts` | RFC 3339 timestamp with nanosecond precision. |
| `session_id` | Proxy session identifier. |
| `chain_kind` | v3 chain namespace kind. Omitted from v1 and v2 records. |
| `writer_instance_id` | v3 per-process namespace claim. Omitted from v1 and v2 records. This field separates cooperating writers; it does not authenticate the writer. |
| `type` | Entry type: `decision`, `checkpoint`. |
| `transport` | Proxy transport: `fetch`, `forward`, `connect`, `websocket`, `mcp-stdio`, `mcp-http`. |
| `summary` | One-line human-readable description. |
| `detail` | Typed payload. For `decision` entries, a `DecisionRecord`. For `checkpoint`, a `CheckpointDetail`. |
| `raw_ref` | Filename of the encrypted escrow sidecar, if present. |
| `prev_hash` | SHA-256 hex hash of the previous entry. First entry has `"genesis"`. |
| `hash` | SHA-256 hex hash of this entry over all fields except `hash`. |

## Hash Chain

Each schema version has a frozen field projection joined with null-byte separators. V1 uses:

```text
SHA256(v \0 seq \0 ts \0 session_id \0 trace_id \0 type \0 transport \0 summary \0 detail_json \0 raw_ref \0 prev_hash)
```

V2 inserts `event_kind` after `type`. V3 inserts `chain_kind` and
`writer_instance_id` after `session_id`. The recorder continues writing v2
during the reader-first compatibility window. These flight-recorder entry
schema versions (`v1`/`v2`/`v3`) are separate from the opt-in
Receipt v3 format (`docs/specs/receipt-v3.md`).

The first entry in a writer chain has `prev_hash: "genesis"`. Each subsequent entry's `prev_hash` must equal the `hash` of the previous entry from that writer. Any gap, deletion, modification, or concurrent-writer fork breaks the chain. Current binaries give every process run its own chain, so processes sharing a recorder directory do not fork each other. An older binary writing the legacy `proxy` session alongside another writer still can. The whole-corpus auditor installed by `pipelock init` detects the resulting damage; run `pipelock evidence doctor DIR` manually when investigating its alert. The doctor reports symptoms rather than causes; a concurrent-writer fork and a deliberate edit can produce the same structure.

To verify a chain:

```go
entries, err := recorder.ReadEntries("evidence-abc123-0.jsonl")
if err != nil {
    // Treat ErrEvidenceReadLimitExceeded as incomplete evidence, not as a
    // successful partial read.
    return err
}
err := recorder.VerifyChain(entries)
```

Pass a public key to also verify checkpoint signatures:

```go
err := recorder.VerifyChain(entries, pubKey)
```

## Checkpoints

The recorder writes a checkpoint after `checkpoint_interval` entries and
closes any remaining span at shutdown. With Conductor audit delivery enabled,
it can close a span earlier to fit the [encoded upload](conductor.md#audit-batches-and-recorder-sessions).
Each span includes its signed checkpoint. An indivisible entry can exceed
the 768 KiB target. The local recorder keeps it even if it cannot be exported.
The checkpoint detail contains the actual span length.

```json
{
  "entry_count": 1000,
  "first_seq": 0,
  "last_seq": 999,
  "signature": "ed25519-hex-signature"
}
```

The signature authenticates the checkpoint entry's `prev_hash`. To check
the preceding entries against that signed value, verify the hash chain too.
The checkpoint alone cannot tell you whether a receiver stored the batch.

To verify checkpoints independently:

```go
entries, err := recorder.ReadEntries(path)
if err != nil {
    return err
}
err := recorder.VerifyCheckpoints(entries, pubKey)
```

Checkpoints without signatures are rejected if a public key is provided.

## DLP Redaction

When `redact: true`, each entry's `detail` field is scanned by the DLP engine before being written. If a DLP pattern matches, the entire `detail` is replaced with a redaction marker:

```json
{
  "redacted": true,
  "detected_patterns": ["[REDACTED:AWS access key pattern]"],
  "original_size": 412
}
```

Redaction is surgical at the entry level but wholesale at the detail level: if any pattern matches, the entire detail is replaced. The original_size field lets you confirm the content existed and measure how much was withheld.

When `raw_escrow: true`, the unredacted detail is preserved in an encrypted sidecar before redaction runs. This gives you forensic replay capability without storing plaintext secrets in the main evidence file.

## Raw Escrow

Raw escrow writes an encrypted sidecar file alongside each evidence entry:

```
evidence-abc123-42-raw-4b6f5a8c9d0e1f23456789abcdef0123.raw.enc
```

The final 32-hex-character token is generated for each payload. It keeps
sidecars distinct when multiple recorder processes share a session and sequence.

Generate a hybrid keypair on the machine where you will recover evidence:

```bash
pipelock signing key generate-escrow --out escrow.key
```

The command prints the public key and saves the private key in a new mode-0600
file. Keep the private key offline. Set `flight_recorder.raw_escrow: true` and
copy the printed public key into `flight_recorder.escrow_public_key`. Restart
Pipelock to apply the key. For policy capture, pass the same public key to
`--capture-escrow-public-key`.

A hybrid key protects the confidentiality of newly encrypted sidecars with
ML-KEM-1024 and P-384. Earlier sidecars and any copies keep the protection they
had when written. A 64-hex X25519 key still writes the legacy NaCl format.
Retain each matching private key for as long as you retain its evidence. See
the [escrow sidecar format](../specs/escrow-sidecars.md).

To recover raw recorder detail, take the `raw_ref` from the evidence entry and
keep its basename. Run this offline with the matching private key file:

```bash
pipelock evidence decrypt-escrow ./evidence-abc123-42-raw-4b6f5a8c9d0e1f23456789abcdef0123.raw.enc \
  --key-file escrow.key --out recovered-detail.json
```

The command accepts sidecars up to 256 MiB and writes a new mode-0600 file.
The output contains the original detail and may contain secrets. For legacy
recovery, put the 64-hex private key in the key file.

For mixed capture sessions, give `policy replay` both keys. Each sidecar
selects its reader from its stored format:

```bash
pipelock policy replay --config candidate.yaml --sessions ./sessions \
  --escrow-private-key-file legacy.key --escrow-private-key-file escrow.key
```

Use the same key-file flags with `learn shadow`. Replay accepts one key per
format. To replay captures from multiple keys of the same format, run replay
separately on the sessions encrypted to each key.

Raw escrow is off by default.

## See where detected secrets went

With the recorder on and a signing key configured, Pipelock signs a record when one of its covered checks on outgoing traffic finds something that looks like a secret. `pipelock evidence egress` verifies those records and adds them up by destination:

```bash
pipelock evidence egress --receipt-dir /var/lib/pipelock/evidence --trusted-signer file=/etc/pipelock/keys/flight-recorder-signing.key.pub
```

Use your own recorder directory and public key if they are somewhere else. It works offline, changes nothing, and needs no license.

| Column | Meaning |
|---|---|
| Blocked | Policy blocked the finding. Nothing was sent. |
| Not sent | Nothing was sent, for another reason. |
| Redacted | The finding was selected for redaction and changed bytes were sent. |
| Rewritten | The request was changed before it was sent, but the record doesn't say this finding was the part replaced. |
| Unchanged | Some or all of the original bytes were sent. |
| Unknown | The record can't say what was sent. |

Counts are findings, not secrets or requests. One request can be checked in several places, and one check can record more than one finding.

A finding you exempted is counted too. Read the columns to see whether the value was sent, changed or stopped: redaction can still rewrite it, and another check can still refuse the request. `--details` names the setting that exempted it:

| Name in the report | Setting |
|---|---|
| `exemption.suppress.<rule>` | `suppress` |
| `exemption.disabled.<rule>` | `request_body_scanning.disable_patterns` |
| `exemption.exempt_domains.<rule>` | `exempt_domains` on a DLP pattern |
| `exemption.sigv4_route` | `request_body_scanning.sigv4_credential_routes` |
| `exemption.sigv4` | None. This is the built-in allowance for signed requests to AWS. |

`<rule>` is the rule's name in lowercase, with spaces and most punctuation replaced by `_`, so `A/B` and `A B` both show as `a_b`. Long names are cut short.

Several values under the same exemption in one request body or header set count once, as unchanged if any of them was sent as is. A value in a header Pipelock strips before sending isn't counted. A rule you delete from the config finds nothing, so it leaves no record.

Read the status before the counts:

| Status | JSON value | Meaning | Exit |
|---|---|---|---|
| No findings recorded | `checked_no_findings` | Every recorded run closed normally with all of its checks on, and none found anything. | 0 |
| Findings recorded | `findings` | Same, and at least one check found something. | 0 |
| Unverified | `unverified` | At least one run is still recording, ended early, had a check turned off, or can't be read. The report lists the reasons. Findings that verified are still shown. | 0 |
| Invalid | `invalid` | At least one run failed verification. Its findings are left out. | 1 |
| No evidence | `no_evidence` | The directory has no egress runs. | 1 |

The command also exits 1 if any run is signed by a key you didn't pass, even though its status is `unverified`. After a signing key change, repeat `--trusted-signer` for each key. Scripts should read the status as well as the exit code.

An unverified report with no findings doesn't mean nothing was sent. A recorded run counts as unverified if any check for its kind of traffic is off; the report includes the reason `collection_disabled`.

A run that is still recording can't be verified yet. While Pipelock runs, `/stats` has the current run's status.

What the report can't tell you:

- It covers recorded runs, not the time between them. It can't notice a run whose files were all deleted.
- Whether every check was on comes from a closing report that Pipelock writes beside the records. That file isn't signed. The command compares it with the signed records and refuses a mismatch, but someone who can write to the directory could delete a run's records and forge a closing report that says it found nothing. Keep the directory writable only by Pipelock.
- A run with no findings has no signed records, so there is no signature for `--trusted-signer` to check. Its clean result rests on the closing report alone.
- Run IDs aren't part of the signature. Someone who can write to the directory could move signed records under another run's name. The destinations and outcomes they show are still signed.
- Pipelock only keeps the latest closing report for each proxy listener, so earlier runs show as unverified after a reload or restart. An MCP proxy writes its own for each process, so a restart doesn't replace it.
- It leaves out agent hook checks, responses, encrypted traffic Pipelock can't inspect, and traffic that doesn't go through Pipelock.
- A check can only report secrets it recognizes.
- It reads the legacy receipt format. It refuses the directory when v3 evidence is in a directory it can check. If a subdirectory can't be checked, the command names it in a warning and the status is `unverified`, unless the report is already `invalid`. Symlinks aren't followed, so a subdirectory that contains one counts as unchecked. If the evidence directory, its `egress-evidence` folder or the `recorder` folder inside that can't be read, the command fails without a report.

The report names destination hosts, so treat it as private. It doesn't include the bytes that matched. If Pipelock recognized a secret in a hostname, the record left the hostname out and the report shows it as withheld. A hostname with a secret Pipelock didn't recognize is shown as it is. Add `--details` for run IDs and the rule and permission names recorded with findings, or `--json` for scripts. Don't put secrets in those names.

## Find a tool call in the evidence viewer

For a single finished MCP proxy run with signed receipts, open the folder containing the configuration file used for that run. Look for `Config written to:` in the output of `pipelock init`. By default, the file is in your user configuration directory under `pipelock`. If you used `--output`, use the folder containing that file.

The commands below use the generated `recorder` and `keys` folders beside the configuration file. If you customized those paths, substitute the actual recorder directory and trusted public key.

If the call returned `tool_policy_deny`, a specific rule blocked it even if startup said `policy=warn`. Use an allowed tool if it provides the public information you need. For restricted information, ask the policy owner about approved access.

For an existing installation use a public key you already trust from the operator. Don't trust a key just because it came with a report.

```sh
pipelock verify-receipt --chain ./recorder --whole-recorder --require-seal --key ./keys/flight-recorder-signing.key.pub &&
pipelock evidence view --receipt-dir ./recorder --trusted-signer file=./keys/flight-recorder-signing.key.pub --out office-report.html
```

Without `--session`, the report opens the recording with the newest request it finds. Proxy start and stop records and routine MCP stream opens and closes are skipped. A WebSocket connection may leave only the receipt written when it closes, so it counts at the time it closed. The viewer also skips allowed MCP receipts with the startup targets `initialize`, `notifications/initialized`, or `tools/list`, and forwarded `notifications/initialized` receipts. Use `--session` for a recording with a tool that shares one of these target names. The command prints which recording it chose. It reads recordings in order of file modification time, newest first. Once it has checked at least 200 recordings and found a request, it stops. It warns when it leaves recordings unchecked, finds damaged ones, passes over ones that name more than one agent, or hits a display limit while comparing them. If it has no permission to open a file in the folder, it names the file and stops.

Use a fresh output filename each time. Only open the new report in your browser if both commands succeeded. Look for a valid, sealed chain and **Signatures verify** against the trusted key. A readable report marked **Unverified** shows recorded events. It can't verify them for you. Without the trusted key or a complete check, say what you observed and leave verification open. A record marked **unverifiable** sits at or after a break in the chain. Don't rely on it.

The verifier's **Anchor** line reports signed checkpoints in the recorder. The offline viewer doesn't check separate inclusion proofs, so it always shows **Not anchored**, even when the signatures verify. That label alone can't tell you whether a separate proof exists. See [Anchoring receipts](receipt-verification.md#anchoring-receipts).

1. Check **Session** to confirm the report is for the run you want. If you know the session ID, add `--session ID` to open it directly.
2. Use the browser’s Find command for the tool name, such as `office_hours`. Match **Target** and the time in **Timeline**. Select **Seq** to open **Decision Detail**. In older reports, find **Target** in the details and match the sequence number back to the timeline. A reason of `unclassified` can still have a named target.
3. Read the heading's verdict. A block can still have a separate **Taint Decision** of allow. The heading gives the verdict for that one record. For a block, check **Layer** and **Pattern** for the rule.
4. An allow is permission to proceed. Look for a separate record with **Decision Phase** set to `outcome`. A **Pattern** containing `status=result` and `reason=complete` on that record confirms a result came back. Look for the same **Action ID** on both records. If the matching outcome says block, the call was stopped. Older reports may omit the ID. In that case, only pair them if the tool was called once in the complete session. Two entries can describe one call.
5. If you saved an action ID from a verified report, find the full ID in the same session and check the target and verdict. A matching ID helps group records. If the ID is shared across calls or is the fallback value `00000000-0000-7000-8000-000000000000`, don’t use it to identify your call. An action ID does not authenticate the caller. A limited timeline may omit the event.

Keep the session ID and the relevant sequence numbers together. They locate the receipts in that run. If several calls fit, a nearby time or adjacent row can't identify yours. If nothing fits, say “I couldn't verify that request.” A missing match doesn't tell you whether it ran. Don't repeat an action to prove an earlier one.

## Save one decision for someone else

When you only need to prove one event, skip the full report. List recent requests, then save the signed record of the one you want:

```bash
pipelock explain event --config ./pipelock.yaml
pipelock explain event REQUEST_ID --config ./pipelock.yaml --save-receipt event.json
```

The second command checks the record's signature, writes it to a new file, and prints the `pipelock verify-receipt` command to check it offline. See [`pipelock explain event`](../cli/explain.md#save-one-event-as-proof) for when it refuses to save.

## Session Querying

Query evidence for a specific session:

```go
result, err := recorder.QuerySession(
    "/var/lib/pipelock/evidence",
    "abc123",
    &recorder.QueryFilter{
        Type:      "decision",
        Transport: "forward",
    },
)
```

Filter fields:

| Field | Description |
|-------|-------------|
| `SessionID` | Exact match. Empty = all sessions. |
| `Type` | Entry type filter. |
| `Transport` | Transport filter. |
| `After` | Include entries after this time. |
| `Before` | Include entries before this time. |
| `MinSeq` | Include entries at or above this sequence number. |
| `MaxSeq` | Include entries at or below this sequence number. |
| `MaxEntriesRead` | Optional parsed-entry ceiling. Positive values apply across the session query. Zero uses the default per-file parsed-entry ceiling. If reached, `QueryResult.Truncated` is true. |
| `MaxDirectoryEntries` | Optional evidence-directory entry ceiling. Zero uses the default ceiling. |
| `MaxBytesRead` | Optional byte ceiling. Positive values apply across scanned evidence files. Zero uses the default per-file byte ceiling. If reached, `QueryResult.Truncated` is true. |

Display reads are bounded. `ReadEntries` and `ReadEntriesFromReader` return an
error if the default evidence size or entry-count ceiling is exceeded. Query
APIs that can return read metadata set `QueryResult.Truncated` instead of
silently returning a partial session as complete.

List sessions with recorded evidence:

```go
sessions, err := recorder.ListSessions("/var/lib/pipelock/evidence")
```

Session listing is also bounded by default. Use `ListSessionsBoundedResult` when
a UI can display an explicit truncation warning; strict helpers return an error
when the directory entry cap is exceeded.

Authoritative consumers use `WalkSessionHistory` or `WalkSessionHistoryFiles` to stream complete history, and `WalkHistorySessions` to enumerate sessions without a display budget. These readers keep the recorder's 1 MiB entry limit, secure file opens, session membership checks and change detection. Capture replay and coverage-certificate generation use this path too. Callers that extract receipts into a slice still need memory proportional to the receipts they retain. Evidence doctor has separate diagnostic limits; the Rust, TypeScript and Python verifiers and browser archive ingress also have their own input limits.

## File Rotation and Retention

Files rotate when a file reaches `max_entries_per_file` entries. The new file picks up where the old one left off, with the new file's first entry linking to the last entry in the previous file via `prev_hash`.

Pipelock automatically expires raw-escrow sidecars older than `retention_days` days based on file modification time. Expiry runs once when the flight recorder starts and then periodically while the process is running. Expiry is best-effort: cleanup errors are surfaced as warnings, but they do not block proxy traffic.

JSONL shards are preserved even when they are older than `retention_days`. They are the hash-chain spine: deleting an older shard while retaining a newer shard can preserve append continuity, but it breaks full-history offline verification and can make a published anchor impossible to replay from local evidence.

To trigger cleanup immediately, run:

```bash
pipelock evidence expire --config pipelock.yaml
```

`pipelock doctor` warns when any session reaches 200 shards. Receipt emission is not affected by shard count. Resume scans the session's shards to find the newest one that actually holds entries, walking past empty shards left by a crash between file creation and the first write, and reads only that tail. The candidate scan is not capped and each file read is, so emission keeps working past the 256-entry ceiling used by query and the dashboard. The scan does hold one filename and sequence per shard in memory while it runs, so it is bounded by available resources rather than unconditionally, and bounding that is tracked follow-up work. The 256-entry ceiling applies to query and the dashboard, so those surfaces degrade on a directory past it. `evidence view` and `evidence serve` list the full directory. For the chosen session, they read up to 5,000 recorder entries and show up to 500 timeline rows. Verification, receipt group close, successor creation and anchoring don't use those readers: they read the session's complete history and ignore unrelated files in the directory.

The warning matters anyway, because nothing prunes chain shards. Retention expires raw sidecars only; `.jsonl` shards are the hash-chain spine and removing one breaks full-history verification and can strand external anchors, so a long-running session grows without bound. Treat a warning as a signal to archive and verify, not as a countdown to an outage.

Expired raw sidecars are gone. If you need long-term raw-payload recovery, either increase `retention_days` or copy evidence files to external storage before they expire. If you need to reduce JSONL storage, archive the chain first and verify the archive before pruning local shards.

## Integration with Session Manifest and AgBOM

The flight recorder is one component of a larger evidence pipeline. When pipelock assess runs, the evidence directory can be included as an annex in the assessment bundle. The recorded decisions provide a per-session audit trail that complements the assessment's aggregate scoring.

For compliance purposes, the combination of:
- Hash-chained JSONL evidence (tamper detection)
- Ed25519 signed checkpoints (tamper-evidence with point-in-time proof)
- Optional encrypted raw escrow with legacy X25519 or hybrid HPKE

provides a defensible evidence record for incident investigation and regulatory audits.

## Verifying Evidence Files Externally

Compute the SHA-256 of an evidence file for external verification:

```go
hash, err := recorder.ComputeFileHash("/var/lib/pipelock/evidence/evidence-abc123-0.jsonl")
```

This hash can be committed to an external ledger or included in an assessment artifact manifest to prove the evidence file has not been modified.

### Verify a live receipt chain end-to-end

Signed action receipts are produced once `flight_recorder` is enabled with a
`dir` and a `signing_key_path` (all three are needed — without a key the
recorder can only hash-chain, not sign). Setting `require_receipts: true`
additionally makes a successful signed emission a precondition for allow-path
traffic, so a receipt failure fails closed instead of forwarding silently.

The full loop uses only shipped commands and verifies offline against the public
key — no server, no account:

```bash
# 1. Provision the recorder: pipelock init writes flight_recorder.enabled/dir/
#    signing_key_path into the config, generates the Ed25519 signing key, and
#    writes the shareable public-key sidecar at <signing_key_path>.pub.
pipelock init

# 2. Run one proxy writer. Mediated allow/block decisions are signed into that
#    writer's hash-linked chain under flight_recorder.dir.
pipelock run --config /etc/pipelock/pipelock.yaml

# 3. Stop it cleanly (Ctrl-C / SIGTERM). Graceful shutdown writes a
#    transcript_root receipt commitment; a SIGKILL skips the seal and leaves
#    the recorder unsealed (--whole-recorder then reports INCOMPLETE).

# 4. Verify the retained writer chain offline with the public-key sidecar. Use
#    the dir and .pub path that step 1 wrote into your config.
pipelock verify-receipt --whole-recorder --chain /var/lib/pipelock/evidence \
  --key /etc/pipelock/keys/flight-recorder-signing.key.pub
```

`--whole-recorder --chain` walks the selected session's evidence files in the directory (across
rotations and restarts), checks every recorder entry's hash linkage and taxonomy,
verifies each receipt signature against the pinned key, and confirms the sealed
`transcript_root` receipt commitment. Only one trailing checkpoint may follow that root; it is hash-chain-verified but not covered by the seal, and any other entry after the root makes the result INCOMPLETE. Signed checkpoints (the `sign_checkpoints` default) are verified against the key that was active where each one sits, the signer of the receipt segment it belongs to, including a successor key authorized by a rotation endorsement; they are what authenticate the non-receipt entries before them, and a retired key cannot anchor entries written after its rotation. A checkpoint whose signature does not verify under its segment key, or whose span does not match its position, fails verification; an unsigned checkpoint is accepted but is not an anchor, so a session that changed `sign_checkpoints` between restarts still verifies as long as a signed checkpoint covers the seal. The seal must be covered by a signed trailing checkpoint; a recorder where none follows the seal (absent, unsigned, or removed) is refused unless `--allow-unanchored-seal` is passed, since a rewrite could have removed it while an older checkpoint still verifies; with the flag, the output names the entries that are not authenticated. If the writer chain rotated its signing key, pass each public
key with a repeated `--key`. Because JSONL shards are preserved, this verifies
every retained writer entry unless an operator has explicitly pruned or moved
shards. Copy evidence to external storage before manual pruning if you need
full-history offline verification later.


## Automatic receipt witnesses

A witness is a second signature on your receipt history, made with an ML-DSA-87
key and kept in its own file. Checking for one is up to whoever verifies the
evidence. Receipts verify without it as before.

A config written by `pipelock init` already has this on. The private key is
`keys/receipt-witness.key` beside the config, and the public key is the same
name with `.pub`. `pipelock contain install` copies the private key for its
service. Move a copy of the public key off the machine, because a check is only
as good as your own copy of the key. Back up the private key with the receipt
signing key.

To turn it on for an existing config, make the key and restart:

```bash
pipelock signing key generate-witness --out /etc/pipelock/keys/receipt-witness.key \
  > receipt-witness.key.pub
```

Then set `flight_recorder.witness_key_path` to the private key. The Pipelock
account must own that file, with mode `0600`. Remove the setting and restart to
turn witnesses off. Evidence you already have stays valid.

If Pipelock is killed before a standalone legacy chain reaches its first signed
checkpoint, that chain gets no witness, and a `--directory` check reports it.

V3 streams get witnesses for confirmed prefixes, close and rollover.
On restart, a verified predecessor can receive a witness. An unsealed
predecessor remains unsealed. Standalone legacy chains get a witness at
signed checkpoints, including the final checkpoint on a clean shutdown.
For a low-volume legacy chain, choose a shorter `checkpoint_interval` if
you need the coverage to advance after fewer events.

Multi-chain legacy groups get one witness over the signed close manifest
after clean shutdown. A restart can witness an interrupted predecessor's
verified positions using the successor's signed transition. The predecessor
remains unsealed. An active group without a close or a verified successor
transition has no witness yet.

Run `pipelock evidence witness verify --directory` with independently
pinned receipt and witness keys to check coverage. The command reports
which sequences or groups are witnessed. Copy the sidecars with their evidence.
Offline compaction preserves a standalone chain's witness in both copies.
It refuses signed groups, so preserve the complete group directory.
Raw escrow expiry leaves receipt histories and their witnesses in place.

Check audit logs or `pipelock_evidence_witness_failures_total` for background
failures. Witness production never blocks traffic. See the
[statement definitions and pinned verification commands](../specs/receipt-v3-witness.md#version-2-automatic-head-statements).
