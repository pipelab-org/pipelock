# X-Pipelock-Block-Reason Header

When Pipelock returns an HTTP refusal, response headers identify the reason, severity and retry hint. Check the [transport](#transports) for errors carried in an MCP reply or WebSocket close frame. An interruption after an HTTP stream starts cannot change the headers already sent.

The schema is locked at v1. Additive changes (new reason codes, new optional headers) keep v1.

## Headers emitted

| Header | Required? | Example |
|---|---|---|
| `X-Pipelock-Block-Reason` | Always | `dlp_match` |
| `X-Pipelock-Block-Reason-Version` | Always | `1` |
| `X-Pipelock-Block-Reason-Severity` | Always | `critical` |
| `X-Pipelock-Block-Reason-Retry` | Always | `none` |
| `X-Pipelock-Block-Reason-Layer` | Optional | `body_dlp` |
| `X-Pipelock-Block-Reason-Receipt` | Optional | `0190a3c4-1234-7abc-89ab-0123456789ab` |

The version header lets a future v2 schema break compatibility cleanly. Receivers should parse the version header first and reject unknown majors.

## Reason vocabulary

Pipelock's block reasons are grouped by layer. The values are stable strings; agents can switch on them without parsing English.

### Egress / network

| Reason | When |
|---|---|
| `scheme_blocked` | URL scheme is not http/https. |
| `domain_not_allowed` | Strict mode refused a destination outside the allowlist. Check the host against `api_allowlist`, including any URL in a query parameter. Older proxies can report `parse_error` with layer `allowlist`. |
| `domain_blocklist` | Hostname matches a configured blocklist or rule. |
| `connect_port_not_allowed` | CONNECT requested a port outside `forward_proxy.connect_ports`. |
| `ssrf_private_ip` | DNS resolves to a private / loopback / link-local address. Also emitted when DNS resolution fails, including when nested query-parameter destinations exceed their shared resolution budget; that case is resolver availability and a retry may succeed even though `retry` reports `none`. |
| `ssrf_metadata` | DNS resolves to a cloud metadata endpoint (169.254.169.254, etc.). |
| `ssrf_dns_rebind` | Hostname's DNS answer differs between resolution and connect, indicating rebinding. |
| `path_entropy` | A path segment or URL userinfo field (username or password) exceeds the entropy threshold. Ordinary repository or package names can trigger this check in strict mode. |
| `query_entropy` | URL query key or value triggers the high-entropy detector. |
| `subdomain_entropy` | Subdomain triggers the high-entropy detector. |
| `url_length` | URL exceeds `monitoring.max_url_length`. |
| `rate_limit` | Per-session, tunnel-capacity, or per-base-domain rate ceiling exceeded; every subdomain of a site shares the URL scanner's budget. |
| `data_budget` | Per-session data or capacity budget exhausted, or the URL scanner's per-base-domain `max_data_per_minute` ceiling reached (shared by all subdomains). |
| `response_size` | The response exceeded the configured scan limit. Check the applicable [transport limits](../specs/block-reason-header.md#egress--network-layer). |
| `response_incomplete` | Forward, TLS-intercepted, or reverse proxy refused a partial (`206`) or not-modified (`304`) origin response. Request the complete resource; Browser Shield exemptions skip rewriting only and cannot bypass this refusal. |

### Content / payload

| Reason | When |
|---|---|
| `dlp_match` | DLP pattern matched in body, header, or URL. |
| `request_body_inspection_limit` | Inspection of encoded content or structured numbers hit a limit. Reduce the size or encoding of the request body before trying again. |
| `body_entropy` | A request body, WebSocket frame or A2A payload triggered the content entropy detector. Ordinary prose can exceed the blocking thresholds in the `strict` and `hostile-model` presets. |
| `prompt_injection` | Response body, or an outbound request body, matched an injection pattern. |
| `request_policy_deny` | A `request_policy` rule denied a named-dangerous outbound API operation. |
| `redaction_failure` | Body could not be redacted safely; fail-closed. |
| `media_policy` | Media policy rejected the response (binary type, EXIF, SVG refused for active content or failed validation, etc.). |

### MCP / tool

| Reason | When |
|---|---|
| `tool_policy_deny` | A `mcp_tool_policy` rule blocked the call. |
| `tool_chain_blocked` | A configured chain pattern matched the recent tool sequence. |
| `tool_poisoning` | A tool description matched a poisoning pattern (rug-pull, suffix injection, etc.). |
| `session_binding` | Session binding refused a tool call with an unlisted name, a missing name, or no recorded tool list. This reason also covers A2A binding refusals and [HTTP listener state refusals](../specs/block-reason-header.md#mcp--tool-layer). |

### Posture / runtime

| Reason | When |
|---|---|
| `airlock_active` | Adaptive enforcement raised the airlock; all egress denied for the cooldown window. |
| `kill_switch_active` | The kill switch is asserted by an active source (config, API, Conductor remote kill, Conductor stale bundle, uncertain Conductor apply, SIGUSR1, or sentinel file). |
| `envelope_verify_failed` | Inbound mediation envelope verification failed. |
| `outbound_envelope_failed` | Outbound envelope injection, refresh, or signing failed before forwarding. |
| `receipt_emission_failed` | Pipelock could not record the request decision. Check the audit log using the request ID. A `content_rejected` error can recur on the same input even with a `transient` hint. |
| `response_receipt_failed` | Pipelock could not confirm a receipt for the response. The service may already have processed the request. Do not retry automatically. Verify the result at the service. |
| `redirect_scan_denied` | A followed redirect target was denied by the scanner pipeline. |
| `authority_mismatch` | Operator authority for the requested action is missing or below threshold. |
| `escalation_level` | Adaptive enforcement raised an escalation tier that blocks the requested action class. At a `block_all` level every refusal uses this reason, even when a scanner also found a problem. The kill switch keeps `kill_switch_active`. |
| `session_anomaly` | Session profiling rejected the request because anomaly action is `block`. |
| `cross_request_deny` | Cross-request entropy or fragment reassembly denied the request as exfiltration. |

### Contracts

| Reason | When |
|---|---|
| `contract_default_deny` | An active contract covers this request and no rule allows it. |
| `contract_enforce_default` | An enforcing rule covers the host but no rule matches the requested method, path or action. |
| `contract_non_default_port` | The host matched an enforcing rule that excludes the requested non-default port. |
| `contract_invalid_path` | Pipelock could not canonicalize the path. Check the [retry hint](#retry-hints). |
| `contract_observed_only` | Shadow or capture mode recorded what the contract would have blocked. This annotation appears in receipts and drift telemetry only. |

### Generic

| Reason | When |
|---|---|
| `parse_error` | Check the layer. This includes malformed input and refusals without a dedicated reason, such as `path_traversal` and `crlf_injection`. For `response_scan_error`, fetch and forward proxy return `503` because the response scan failed. |
| `timeout` | A scanner or upstream operation timed out; fail-closed. |
| `pattern_unavailable` | A configured pattern set is not loaded; fail-closed. |
| `not_enabled` | The requested feature is disabled by config. |
| `bad_request` | The request itself is malformed (e.g. missing required headers, bad CONNECT target). |
| `compressed_response` | A response used an encoding Pipelock cannot decode (gzip and deflate are decoded and scanned; other encodings, stacked or malformed bodies are not). |
| `browser_shield_oversize` | Response exceeded Browser Shield's size limit. |
| `browser_shield_uninspectable` | Browser Shield could not safely decode a declared or detected UTF-16 response, scan-head mode refused a partial character stream, or fetch received a partial (`206`) response that Shield would have to rewrite. |
| `block_reason_overflow` | Internal sentinel used when WebSocket close-frame metadata would exceed RFC 6455's 123-byte payload limit. Distinct from `parse_error` so the operator sees that the block metadata itself was malformed, not the underlying request. |

## Severity

The three values are `info`, `warn` and `critical`. Read the severity on the response. The HTTP contract gate and the MCP listener can report a stricter severity than the [default for the reason](../specs/block-reason-header.md#severity). Operators control the external sink thresholds (`emit.webhook.min_severity`, `emit.syslog.min_severity`, `emit.otlp.min_severity`).

## Retry hints

Four values:

- `none` — do not retry the same request. This applies to `dlp_match` and `ssrf_private_ip`.
- `transient` — a temporary condition such as `rate_limit`, `airlock_active`, or `kill_switch_active` may clear. Check that retrying is safe and use backoff.
- `policy` — wait for an operator to review the policy before retrying. This applies to `domain_not_allowed`, `domain_blocklist`, and `tool_policy_deny`.
- `retry-with-canonical-path` — for `contract_invalid_path`, check the intended resource and supply its canonical URL path. Retry only if the corrected path identifies the same resource.

Use the retry hint when present. New reason codes can ship in any v1.x release. If the hint is missing or unknown, stop for operator review.

The `transient` hint describes the condition that blocked the operation. Under adaptive `block_all`, the same `escalation_level` refusal with `transient` can arrive before Pipelock sends a POST or after the service has processed it. Even after the block clears, check the result at the service before repeating a write.

## Optional fields

`X-Pipelock-Block-Reason-Layer` carries the scanner label that fired (e.g. `subdomain_entropy`, `body_dlp`, `tool_policy`). Useful for telemetry attribution. Bounded to 32 characters; longer labels are dropped, not silently truncated.

`X-Pipelock-Block-Reason-Receipt` carries an opaque receipt identifier when the block path has one available. The validator accepts either a 26-character Crockford-base32 ULID or a canonical 36-character hyphenated UUIDv7; live receipt `action_id` values use the UUIDv7 form. When populated, an auditor can pull the matching receipt by ID from the receipt store. Receipts are signed; see [`receipt-transports.md`](receipt-transports.md).

## Privacy: what the headers do NOT carry

The header validators reject any value not in the fixed vocabulary or the documented ID format. The headers therefore cannot carry:

- Matched secret content (DLP would defeat itself).
- Specific DLP pattern names (an attacker probing patterns gets only `dlp_match`, not the rule name).
- Agent identifiers, session IDs, or tenant IDs.
- Free-form error messages.

Privacy is enforced at validation, not by convention. The `New()` and `NewForReason()` constructors reject any value that is not in the closed vocabulary at construction time; the `MustNew()` / `MustNewForReason()` startup-grade variants panic on invalid input so a programming error is caught at startup, not at runtime. The static **production-path matrix test** (`internal/blockreason/production_path_matrix_test.go`) fails the build if a reason code ships without at least one production emit site or a documented exemption, so the header surface stays bounded by code, not by reviewer attention.

## Transports

Check the response headers when Pipelock refuses an HTTP request. A refusal can also arrive after the headers were sent. For MCP, check the JSON-RPC reply even when the HTTP status is 200. For example, an ordinary A2A header refusal on POST returns error `-32001` without a block reason, severity or retry hint.

| Transport | Where the block happens | Surface |
|---|---|---|
| Forward proxy (CONNECT, absolute-URI) | `internal/proxy/forward.go` | HTTP response header |
| Fetch (`/fetch?url=...`) | `internal/proxy/proxy.go` (fetch handler) | HTTP response header |
| TLS-intercepted CONNECT | `internal/proxy/intercept.go` | HTTP response header |
| Reverse HTTP proxy | `internal/proxy/reverse.go` | HTTP response header |
| WebSocket | `internal/proxy/websocket.go` | HTTP headers before upgrade, then a close-frame payload (RFC 6455 limits it to 123 bytes). |
| MCP HTTP / SSE | `internal/mcp/mcp_http_reverse.go`, `internal/mcp/denial_listener.go` | Headers on HTTP refusals. Check `error.data.block_reason` on JSON-RPC errors, including errors delivered as events. |
| MCP stdio (JSON-RPC) | `internal/mcp/proxy.go`, `internal/mcp/input.go` | JSON-RPC error metadata — no HTTP header surface |

In a WebSocket close frame, `response_receipt_failed` and the request ID can leave too little room for `retry`. Use the request ID to check the audit log before deciding how to recover.

For example, when strict mode refuses an MCP `resources/read` URL outside the allowlist, the client can receive error `-32001` with `error.data.block_reason` set to `domain_not_allowed`. The request ID identifies the refused read. The server never receives that read.

### The two status codes on `/fetch`

`/fetch` carries two independent statuses and they answer different questions. Reading one as the other is the single easiest mistake to make against this endpoint.

| Where | What it means |
|---|---|
| The HTTP status Pipelock returns | **Pipelock's own verdict.** `200` means Pipelock completed the fetch. `403` means Pipelock refused the request or withheld the response. A `503` with reason `parse_error` and layer `response_scan_error` means response scanning could not finish. |
| `status_code` in the JSON body | The upstream status on a completed fetch. A missing status gives no proof of delivery. For example, the upstream may have replied before response scanning withheld the content. |

For example, HTTP 200 with `"status_code": 404` means the fetch succeeded and the site returned 404. This separation applies to `/fetch`. The forward proxy can also relay a site's own HTTP error.

### Production-path matrix exemptions

The [production-path matrix test](../../internal/blockreason/production_path_matrix_test.go) checks for references to the public codes in production code. It lists exceptions such as MCP errors carried in JSON-RPC and the WebSocket fallback `block_reason_overflow`. It cannot verify the response a client receives.

## Agent integration

An upstream service can return its own 403. A trusted Pipelock reason, the matching audit event, and the stage of the refusal help distinguish a policy decision from a service error. For example, `domain_not_allowed` points to the destination policy. Check the hostname, including any nested URL. If the reason is `path_entropy` or `body_entropy`, check the indicated content and the effective preset. [False positive tuning](false-positive-tuning.md) explains how to investigate these findings.

Before repeating an operation that writes data, confirm whether the service processed it. A withheld response or an interrupted stream can follow a successful write. Older proxies can return `receipt_emission_failed` with a `transient` hint even after the service received the request. Restoring the recorder cannot undo a write.

The following helper takes headers from a verified Pipelock refusal. An unknown version or retry hint requires operator review.

```python
def retry_hint(headers):
    if headers.get("X-Pipelock-Block-Reason-Version") != "1":
        return "policy"
    hint = headers.get("X-Pipelock-Block-Reason-Retry")
    known = ("none", "transient", "policy", "retry-with-canonical-path")
    return hint if hint in known else "policy"
```

## Versioning policy

- Additive changes (new reason codes, new optional headers) keep `version: 1`.
- Removing a reason code, changing the meaning of an existing severity / retry value, or renaming a header bumps the major version.
- Removing the version header bumps the major version.

Receivers that handle unknown reason codes by falling back to the retry hint are forward-compatible across all v1 releases.

## See also

- [`docs/configuration.md`](../configuration.md) — `emit.webhook.min_severity`, `emit.syslog.min_severity`, and `emit.otlp.min_severity` control which event severities reach external sinks.
- [`receipt-transports.md`](receipt-transports.md) — verifying the receipt referenced by `X-Pipelock-Block-Reason-Receipt`.
- [`learn-and-lock.md`](learn-and-lock.md) — contract-aware blocks emit reason codes; learn-and-lock lifecycle and shadow events emit `EvidenceReceipt v2`.
