# `pipelock explain`

`explain response` and `explain mcp-response` describe the findings in the supplied response. Wording alone is a taint warning. The configured scanner action decides response delivery. `pipelock session explain` and session inspection show live session findings alongside the current taint level. Older hostile state without recorded causes stays hostile and reports that its cause was not recorded. Signed receipts omit finding-kind metadata.

`pipelock explain <url>` runs a URL through the scanner pipeline using the loaded config and explains the verdict so that a block is **remediable**. For a blocked URL it prints the scanner/layer that produced the verdict, the matching pattern (for DLP and blocklist), which part of the URL was inspected, the destination host, the effective config path, and — most importantly — the **exact remediation knob that scanner consults**, plus any broader option and its tradeoff.

```sh
pipelock explain https://example.com/path
pipelock explain --config /etc/pipelock/pipelock.yaml "https://example.com/download?id=42"
pipelock explain --json https://10.0.0.1/internal
```

The remediation guidance is the point of the command: a hint must name a knob the blocking scanner *actually* consults. Pointing an operator at a knob the scanner ignores (for example, suggesting top-level `suppress:` for a URL-DLP block, which URL DLP never reads) trains them to believe they changed policy when they changed nothing. `explain` is built so every block names the correct, narrowest knob.

## No network access

`explain` does not resolve DNS or fetch anything. It runs the layers that fire **before** DNS resolution: scheme, CRLF injection, path traversal, allowlist, blocklist, the immutable core SSRF literal check, core and URL DLP, path/query/subdomain entropy, and nested query-parameter destinations (allowlist, blocklist, and the literal-IP floor; nested DNS is not resolved). The hostname-based SSRF layer resolves DNS at runtime, so `explain` reports when a verdict would *additionally* depend on resolution rather than reaching out itself. Standard and legacy numeric IP forms such as `8.8` are deterministic literals, so they are not marked `dns_dependent`. IP literals that fall in private/loopback/link-local ranges are still caught here by the immutable core SSRF literal check, which needs no resolution.

## Per-scanner remediation mapping

| Scanner / layer | Why it blocked | Correct (narrowest) knob | Broader option + tradeoff |
|---|---|---|---|
| `dlp` (URL DLP) | A configurable DLP pattern matched the URL | `dlp.patterns[].exempt_domains` for that pattern. Built-in provider-key and messaging patterns carry a compiled audience: an entry the audience already covers is ignored with a warning, and one outside it skips the pattern for that host only and warns. A core pattern, such as GitHub tokens, refuses `exempt_domains`. Prefer sending the credential only to its issuer on the documented header — see [Provider-Key DLP Coverage](../security/provider-key-dlp-coverage.md). **The top-level `suppress:` list does NOT apply to URL DLP** — it is body-DLP and response-scanning only. If a long token in the query also trips entropy, you may *additionally* need `fetch_proxy.monitoring.query_entropy_param_exclusions` for an exact endpoint+parameter, or `fetch_proxy.monitoring.query_entropy_exclusions` as the broader host-wide fallback (a separate gate). | `tls_interception.passthrough_domains` exempts the host in one line but blinds Pipelock to all inner TLS (method, path, body, response). Only for can't-scan-by-construction hosts. |
| `core_dlp` | An immutable critical-credential pattern matched | None — core DLP is a safety floor and cannot be exempted by config. A genuine false positive must be fixed by tightening the pattern in a release. | — |
| `entropy` (query entropy) | A high-entropy query key/value crossed the threshold | `fetch_proxy.monitoring.query_entropy_param_exclusions` for an exact HTTPS endpoint+parameter when host, path, and param are known; otherwise `fetch_proxy.monitoring.query_entropy_exclusions` is the broader host-wide fallback. **Separate gate from DLP** — exempting a DLP pattern does not lift an entropy block. | Raising `fetch_proxy.monitoring.entropy_threshold` lowers sensitivity for every destination. |
| `entropy` (path entropy) | A high-entropy path segment crossed the threshold | `fetch_proxy.monitoring.path_entropy_exclusions` with `host` and `path_prefix`; omit `scheme` for HTTPS or add a separate `scheme: http` entry for HTTP. This lifts path entropy only; HTTP paths remain visible on the network. `query_entropy_exclusions` does **not** lift path entropy blocks. | `fetch_proxy.monitoring.subdomain_entropy_exclusions` lifts both path and subdomain entropy across the host. Raising `fetch_proxy.monitoring.entropy_threshold` lowers sensitivity for every destination. |
| `entropy` (URL userinfo) | A username or password in the URL crossed the entropy threshold | Remove credentials from the URL. Use the destination's supported authorization method. Path exclusions do not apply. | `fetch_proxy.monitoring.entropy_threshold` affects other entropy checks too. |
| `subdomain_entropy` | A high-entropy, hex, base32 or chunked DNS label was detected | `fetch_proxy.monitoring.subdomain_entropy_exclusions`. | For a high-entropy label score only, raising `fetch_proxy.monitoring.subdomain_entropy_threshold` globally; it does not lift hex, base32 or chunked label refusals. |
| `blocklist` | The host is on the domain blocklist | Remove or narrow the entry in `fetch_proxy.monitoring.blocklist`. | — |
| `allowlist` | Strict mode and the host is not allowlisted | Add the host to `api_allowlist`. | Switching `mode` from `strict` to `balanced` permits monitored browsing for all destinations. |
| `ssrf` / `ssrf_metadata` | The host resolves (at runtime) to a private/metadata IP | `destination_grants` for an exact TCP host and port; broader alternatives are `trusted_domains` (hostname) and `ssrf.ip_allowlist` (IP range). Metadata and other protected addresses cannot be granted. This verdict depends on DNS resolution. | Disabling SSRF (`internal: []`) removes private-range protection for all destinations. |
| `core_ssrf` | A private/loopback/link-local IP literal | `destination_grants` for an exact TCP address and port, or `ssrf.ip_allowlist` for an address range. Neither exempts metadata, link-local, multicast, or unspecified addresses. The floor cannot be disabled wholesale. | — |
| `ratelimit` | Per-base-domain request ceiling reached (all subdomains share it) | `fetch_proxy.monitoring.max_requests_per_minute`, retry after the window, or (Pro) `agents.<name>.rate_limit.max_requests_per_minute`; an agent `rate_limit` block replaces both per-minute ceilings. | — |
| `length` | URL exceeds the max length | `fetch_proxy.monitoring.max_url_length`, or inspect for query-param data stuffing. | — |
| `databudget` | Per-base-domain data ceiling reached (all subdomains share it) | `fetch_proxy.monitoring.max_data_per_minute` (0 disables it), or (Pro) `agents.<name>.rate_limit.max_data_per_minute`; an agent `rate_limit` block replaces both per-minute ceilings. | — |
| `crlf_injection` / `path_traversal` | A header-injection or directory-escape sequence | None — never legitimate in a normal URL. Correct the URL at its source. | — |
| `scheme` | A non-http/https scheme | None — use an `http`/`https` URL. | — |

For a non-core compiled-audience pattern, `explain` also names the audience
outcome: a block prints `blocked: credential audience mismatch (pattern
<name>, canonical destination <host>, immutable audience hosts <hosts>)`, and
an allowed URL that matched such a pattern at its audience prints `allowed:
credential audience match (pattern <name>, canonical destination <host>)`.
Core-floor patterns never report a mismatch note here, because the core URL
floor blocks them before the audience check runs.

## Flags

| Flag | Default | Purpose |
|---|---|---|
| `--config`, `-c` | built-in defaults | Config file to load. Without it, the built-in default config is used. |
| `--json` | `false` | Emit a structured report instead of human-readable text. |

## `pipelock explain event`

Run `pipelock explain event` with no ID to list the requests with the latest activity in the audit log, latest first. With `--blocked`, the order follows each request's latest block. Add `--last` to jump straight to the full explanation of the latest matching event (combine with `--blocked`, `--since`, `--until`, `--save-receipt`, or `--json`). Each entry has the result, a short reason and the ID. The list covers logged web requests, MCP events with a request ID and tool calls that a [Claude Code](../guides/claude-code.md#claude-code-hooks-pretooluse) or [Cursor](../guides/cursor.md) hook refused. It doesn't identify which program sent a request. Some MCP tool calls have no request ID and won't appear. A missing entry doesn't show where a request went, so don't assume Pipelock checked it.

```bash
pipelock explain event                                        # recent requests
pipelock explain event --blocked                              # recorded blocks, including replies
pipelock explain event --blocked --last                       # explain the latest block directly
pipelock explain event --blocked --last --save-receipt ev.json # export signed proof of latest block
pipelock explain event --blocked --since 2h                   # blocks in the last two hours
pipelock explain event --since 14:00 --until 15:00            # activity around a time
pipelock explain event req-abc-123                            # explain one (or unique short prefix)
pipelock explain event req-abc-123 --save-receipt event.json  # save its signed record
```

`--since` and `--until` take a length of time such as `2h`, a clock time, a date, a date and time in quotes, or an RFC 3339 time. Times without a zone are local. A clock time means the last time the clock showed it. If an `--until` clock time falls before `--since`, it means that time on the next day. `--until` with a date includes that whole day. With either flag, the list shows only what happened inside the window, and a log line whose time can't be read is counted as skipped.

`--last` uses the same time window for the full explanation. When several blocks
share one request ID (such as multiple requests inside an intercepted tunnel),
`--last` reports the latest blocking event by log order and lists earlier events
as related context. It can also select a row without a request ID when that row
has a supported event, action, or defer ID.

Without `--config`, the command looks for `PIPELOCK_CONFIG`, then the user config, then `/etc/pipelock/pipelock.yaml` on Linux and macOS. On Unix, it rejects discovered config files that the group or other users can write to. On Windows, use a config location whose permissions allow only trusted users to change it. Pipelock doesn't check Windows access control lists.

`pipelock status`, `pipelock doctor` and `pipelock logs` use the same search order when they need a config. If discovery or loading fails, the command reports the error. When you name the log with `--log` and omit both `--config` and `--save-receipt`, `explain event` can still read the log and tells you when it used only built-in redaction rules. `pipelock run` warns when it starts on built-in defaults while a saved config exists.

### Save one event as proof

The audit log isn't signed, so the report above is an explanation and not proof. `--save-receipt FILE` writes the signed record of that one decision to a new file, which can't end in `.jsonl`, and prints a `pipelock verify-receipt` command to check it offline. Give the other person the key separately from the file, because a key that travels with the file proves nothing about who signed it.

Choose a new file on a filesystem that supports hard links. This lets Pipelock publish the complete receipt without overwriting an existing file.

Nothing is saved when:

- no signed record matches the event, or several decisions share its request ID
- the event has no matching signed action link, as can happen with older MCP response audit entries
- the signature doesn't match the recorder's public key
- the signed verdict disagrees with the audit log
- the output file already exists

The recorder must contain a matching v1 action receipt. Evidence-only v2 or v3 records cannot be exported here. The record shows what this Pipelock decided. It says nothing about traffic that took another route.

### Explain one event

`pipelock explain event <id>` looks up a past decision in a Pipelock JSONL audit
log and explains the operator-facing reason. It matches `request_id` first,
then `event_id`, `id`, `action_id`, and `defer_id`, and it uses the configured
DLP rules when redacting untrusted log content before printing it. When no exact
match exists, a unique prefix of at least 8 characters for `req-`/`act_`/`evt_`/`def_`
IDs (or 6 characters otherwise) resolves the event; ambiguous prefixes fail
closed and list matching IDs so you can supply more characters. Use the full
ID if unreadable log lines prevent the command from checking uniqueness.

The report opens with a short answer. It adds "It was refused before being sent to that destination" only for certain refusals made during request checks and nothing else under that ID was delivered or redirected. Other refusals leave that line out, because part of the exchange may already have happened.

When the selected HTTP record shows a 4xx or 5xx status, the summary includes it. For intercepted requests, `SENT` means Pipelock observed an upstream write or response. Pipelock can still withhold the reply, so the timing record alone can't tell you who returned the error. The summary also shows a recorded cancellation. If the connection opening remains the reported event, the summary labels any error or cancellation from the first request inside that connection separately. A separate block under the same request ID takes priority and keeps its own reason.

The report only describes the recorded outcome. A response finding logged with `warn` is reported as warned, and a rewritten response is reported as modified. An operator-approved response is reported as allowed with a note that the scan found a match.

When the record says a response was only partly scanned or shielded, the report says `partial` instead of `allowed` and includes recorded byte coverage when it is available. An explicit block remains blocked even when coverage was partial. A partial result doesn't prove the full response was scanned. Records without a terminal outcome remain unknown.

```bash
pipelock explain event req-abc-123 \
  --config /etc/pipelock/pipelock.yaml \
  --log /var/log/pipelock/audit.jsonl

pipelock explain event req-abc-123 \
  --config /etc/pipelock/pipelock.yaml \
  --log /var/log/pipelock/audit.jsonl \
  --json
```

When `--log` is omitted, the command uses `logging.file` from the config when
that config writes JSONL audit events to a file. The command is read-only: it
does not contact the proxy and does not mutate the log. The text and JSON reports count all malformed lines skipped throughout the log. An unreadable line could belong to the requested event.

### Should I repeat an MCP tool call?

If a tool saves a note and Pipelock withholds the reply, the note can still be there. Check the file before asking the tool to add the same entry again.

| What the report says | What to do |
| --- | --- |
| Pipelock refused the request before forwarding it | Review the input or tool rule that stopped this attempt. |
| Pipelock withheld the reply | Check the destination for the change. The tool may have acted. |
| The reply timed out or the record leaves the outcome unknown | Check the destination's history. If you can't tell what happened, ask its operator before repeating the action. |

The recent list and the individual report use the direction recorded in the audit log. An older entry may lack that detail. When an old MCP inspection hint recommends an unconditional retry, `explain event` displays current guidance and leaves the log intact.

If the connection closes during a tool call or the reply can't reach the client, there may be no blocked event to look up. With a stdio client, check the proxy's standard error for `MCP tool outcome unknown`. That warning is best effort and doesn't apply to the HTTP listener.

If standard error stalls while the stdio-to-HTTP bridge writes this warning, the bridge can skip later diagnostic messages until the write finishes. Check the destination even if you see no warning.

### Why the MCP HTTP listener refused a request

With blocked audit logging enabled, look for `MCP input refused` on the listener's standard error for recorded POST input refusals. Match its `request_id` to the blocked audit event. A client can reuse a JSON-RPC ID, so that ID can't identify the request.

For example, `original=warn adaptive=warn->block baseline=none terminal=adaptive_enforcement inputs=policy:warn` means tool policy supplied a warning and adaptive enforcement raised it to a block. An existing block can show `original=block adaptive=unchanged` at the same session level.

`inputs` lists the actions from content checks, tool policy, session binding and tool sequences that went into `original`. A `clean` original means none contributed an action. `not_checked` means the adaptive comparison didn't run. `baseline` shows any separate behavioral baseline action.

`terminal` matches the blocked audit event. In audit mode that event can still name a content check or tool policy when the rule contributed only a warning. Read `adaptive` and `reason` to see whether that warning became a block.

An effective `baseline=block` stops the request at any session level. The input path can't prompt for approval, so a legacy `baseline=ask` is refused when no other action outranks it. When the baseline stops the request, `reason="baseline_deviation"` means a completed check found a deviation. A failed check can carry the same audit label. Its explanation reads `reason="behavioral baseline (cause unknown)"`.

An early refusal can leave the original action `unknown`. If the ID is `unknown`, don't associate the line with another event. The listener doesn't save this comparison in the audit event or signed receipt. `explain event` can't reconstruct it from a later session score.

A receipt error alone doesn't tell you whether the request reached the upstream service. The listener can encounter an error while preparing a reply after the service has already received the request.

### Requests with several events

One request often writes several audit events under the same `request_id`, such as an anomaly, a block, and a transport record. The command reads every line with that id and does not stop at the first.

- **Reported event.** A lookup by ID describes the first blocking event in log order; `--last` describes the latest. A line is blocking when its event is `blocked`, its `action`, `verdict`, or `decision` (written by `taint_decision` lines) is `block`, or it is a `kill_switch_deny`, `airlock_deny`, `ws_blocked`, or `sni_mismatch` line with no other verdict. An explicit allow, warn, strip, or partial verdict is not treated as a block. When no event recorded a block, the report describes the first flagged event, or the latest with `--last`. Without one, when the log opens with a tunnel or TLS interception line, it describes the first intercepted request (the latest with `--last`) with upstream timing, which alone does not record a verdict. Otherwise it describes the first event in log order. If any outcomes are unknown, a note gives their count. Log order is the only ordering the audit log guarantees, because timestamps can tie or be missing.
- **More than one block.** The report says how many events were blocked (`multiple_blocks`, `correlated_blocked`). Each listed block shows its own reason and remediation, since blocks can differ. The reason comes from the line's `reason` or `pattern` field. The remediation comes from its `remediation_hint`, or from the scanner's guidance when the line names a scanner. Other fields, such as the `deny_message` of a `kill_switch_deny` line, are not read, so a listed block can have no reason or remediation. Blocks past the listing cap are included in that count and in a note; their remediation is not shown.
- **Related events.** When more than one event matches, the text report adds a "Related events" section listing each event's sequence, outcome, event type, scanner, and reason. The reported event is marked with `*`.
- **Listing bound.** The first 50 matching events are listed in log order. After that, only blocking events are added, until the list holds 200 blocking events. A lookup by ID always lists the first block, and a note gives the number of later blocks left off. With `--last`, the reported event is always listed. Past 200 blocks it takes the place of the last listed block, and the note counts the other blocks left off. `correlated_total` and `correlated_blocked` still count every match. `correlated_truncated` is set when the list omits any matching event.

A request with a single matching event has no correlation fields. In `--json`, these fields are added only when more than one event matches. `correlated_blocked` is left out when the count is zero, and `correlated_truncated` and `multiple_blocks` are left out when false:

| Field | Meaning |
|---|---|
| `correlated_events` | One entry per listed event: `sequence`, `time`, `event`, `outcome` (`unknown` when none was recorded), `scanner`, `reason`, `remediation_hint` (blocked events only), and `primary` on the reported event. |
| `correlated_total` | Number of events with this `request_id`. |
| `correlated_blocked` | Number of those events that were blocked. |
| `correlated_truncated` | `true` when `correlated_events` omits some matching events. |
| `multiple_blocks` | `true` when more than one matching event was blocked. |

Lookups by `event_id`, `id`, `action_id`, or `defer_id` are unchanged and report a single event. A `request_id` match takes precedence over those fields.

## `pipelock explain mcp-response`

`pipelock explain mcp-response` reads a JSON-RPC response from standard input and runs the configured response checks without contacting the upstream server. Supply the matching request's A2A method and URL to evaluate A2A response policy, including Agent Card signatures:

```bash
pipelock explain mcp-response \
  --config /etc/pipelock/pipelock.yaml \
  --a2a-method GetExtendedAgentCard \
  --a2a-origin https://agent.vendor.example/.well-known/agent-card.json \
  --json < response.json
```

DLP findings can include a note with the scanner's view labels. For example, `whitespace` means the scanner found a match in the whitespace-joined view. The report lists pattern names and view labels without showing the matched bytes.

Both A2A flags must be supplied together. Without them, the report covers generic MCP response scanning and explicitly says A2A policy was not evaluated. A one-shot explanation has no previous Agent Card baseline and cannot evaluate stateful card drift.

## `pipelock explain response`

`pipelock explain response` reads a saved HTTP response body from standard input and runs the raw-body response scanner that the forward proxy, TLS interception, the reverse proxy and non-HTML fetch use. It names every matching pattern, the scanner view it matched in, the byte position and length inside that view, a SHA-256 of the body and a SHA-256 of the retained match text. It never fetches a URL and never prints the matched text, because a blocked response can carry attacker instructions or credentials.

```bash
pipelock explain response --config /etc/pipelock/pipelock.yaml < saved-response.bin
pipelock explain response --config /etc/pipelock/pipelock.yaml --json < saved-response.bin
```

Position, length and match SHA-256 index the named scanner view, not the raw stdin bytes, so slice that view rather than the saved file when you compare fingerprints. The report states the action the loaded config applies: under `response_scanning.action: warn` a match is reported as allowed with a note that runtime forwards the response and logs the finding. When `response_scanning.enabled` is `false`, a match on a core response pattern is reported as blocked whatever the action says, because runtime blocks it.

Text output includes `Wording assessment: <status> (basic)`; JSON includes `assessment.checker` and `assessment.status`. Status is `off`, `not_assessed`, `benign`, `partial`, `finding` or `incomplete`. `partial` means only the built-in core patterns ran because response scanning is disabled. An allowed response can have wording detection off or a warning finding. A body without an inspectable wording view is not assessed, unless wording detection is off. A scan failure reports incomplete and exits 2. These statuses describe the existing extracted wording views, not image pixels or a live stream.

| Assessment status | Meaning |
|---|---|
| `off` | Wording detection is disabled. |
| `not_assessed` | No wording view was evaluated, including empty input while wording detection is on. |
| `benign` | The built-in wording check completed without findings. |
| `partial` | Only the built-in core patterns ran. |
| `finding` | Enforcing, warned, observed or suppressed wording findings were recorded. |
| `incomplete` | Inspection failed. |

`benign`, `partial` and `off` mean inspection finished without a finding, so they can qualify for adaptive clean-request recovery. `finding`, `incomplete`, `not_assessed` and missing or unknown statuses never qualify. The other recovery conditions are in the [configuration reference](../configuration.md#adaptive-enforcement). Delivery permission is separate from assessment.


This isn't a replay of a fetch HTML block. Fetch scans HTML after hidden-content extraction and readability and applies destination-scoped suppressions using the final response URL, so a saved HTML document can disagree with a live fetch verdict. Reconstruct the extracted text when diagnosing a fetch HTML block.

| Exit code | Meaning |
|---|---|
| 0 | The loaded config lets the response through (no match, or only matches the configured action forwards). |
| 2 | The config failed to load, or reading or scanning the input failed. |
| 3 | A match the loaded config does not simply forward. Under `response_scanning.action: block` runtime blocks the response. Under `strip` the report still says blocked, but runtime replaces the matched text and delivers the rest of the response, unless the rewrite fails or the response is a partial (206) one, in which case runtime blocks it. |

## URL explanation exit codes

These exit codes apply to `pipelock explain <url>`. `pipelock explain event`
uses normal command success/failure semantics for log lookup and rendering.

| Exit code | Meaning |
|---|---|
| 0 | The URL is allowed under the loaded config. |
| 2 | Config load failed, or the URL was empty/unparseable. |
| 3 | The URL is blocked. The report names the scanner and the remediation. |

The non-zero exit on a block lets scripts branch on the verdict without parsing output.

## An allowed verdict says what it did not check

`explain` runs the pre-resolution layers with no network access and no session
history, so it cannot evaluate anything that depends on state it does not hold.
A bare `ALLOWED` would read as "this URL is fine" when it means "the layers I
could run found nothing."

Every enabled control the verdict did not evaluate is therefore named in the
report, together with the fact that it can still block the request at runtime:

```text
Verdict: ALLOWED
note: this config's SSRF layer resolves DNS at runtime; explain did not
      resolve, so a private/metadata IP or DNS failure could still block this URL
      when proxied
note: this verdict covers URL-layer checks only; explain does not fetch the URL,
      so response scanning and request body scanning did not run and can still
      block this request at runtime
```

Notes are emitted for each of these when the relevant control is enabled:

| Not evaluated | Why explain cannot reach it |
|---|---|
| The hostname SSRF layer | It resolves DNS at runtime; `explain` does not resolve. |
| Response scanning | Needs the response, which `explain` never requests. |
| Request body scanning | Needs the request body. |
| Cross-request detection | Accumulates across a session; `explain` holds no session history. |
| Adaptive enforcement | Escalates from accumulated state, for the same reason. |
| Kill switch | With `kill_switch.enabled` set, every request is refused at runtime except exempt endpoints and allowlisted IPs, whatever the verdict above says. |
| Environment-variable leak matching (`--command`, `--tool`, `--file`) | `explain` runs in its own process and does not read the runtime's environment, so with `dlp.scan_env` enabled, input containing one of the runtime's environment values can still be blocked as an Environment Variable Leak. |

The notes follow the loaded config rather than printing unconditionally. With
`response_scanning.enabled: false` the response-scanning note does not appear,
because no enabled control is being skipped. A note that printed either way would
be a disclaimer rather than a disclosure.

## JSON report fields

`--json` emits a stable report shape: `url`, `config_file`, `mode`, `version`, `allowed`, `scanner`, `layer`, `target_view` (`url_query` / `host` / `path` / `scheme` / `url`), `host`, `pattern_name` (for DLP/blocklist), `reason`, `score`, `dns_dependent`, `notes`, `warn_matches`, and a `remediation` object with `knob`, `broader`, and `immutable`.

For URL DLP, `match_view` is the scanner's view label when a match span is available. For example, `dlp_normalized:query_subsequence` means the match came from joining selected query values. The field also appears on new URL DLP audit blocks and in `pipelock explain event` when present in the audit record. It carries neither the matched text nor its offsets.

## See also

- [`pipelock doctor`](doctor.md) — audits whether configured protections are actually enforceable.
- [`pipelock check`](../../README.md) — validate a config and scan a single URL for an allow/block verdict.
- [False-positive tuning](../false-positive-tuning.md) — the knob-selection guide this command's remediation mapping is built from.
