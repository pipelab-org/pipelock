# Receipt Transport Coverage

Pipelock emits Ed25519-signed action receipts for enforcement decisions across proxy transports. The tables below describe legacy receipts. The flight recorder writes ActionReceipt v1 as `action_receipt` entries linked by `chain_prev_hash` and `chain_seq`.

For HTTP-shaped responses, `X-Pipelock-Receipt` optionally returns the proxy-minted `action_id` after the matching receipt has been recorded. A caller can retain that value beside its own request ID and later verify the signed receipt; the header alone is not proof. The header is available for blocks and for allow responses when `flight_recorder.require_receipts` records admission before egress. Best-effort allow responses intentionally remain uncorrelated until a pre-emission design is introduced.

The full-response policy on `forward`, `intercept`, and `reverse` records refusals of partial (`206`) and not-modified (`304`) responses on layer `browser_cache`, with pattern `response_incomplete`. The same code appears in the block-reason header and JSON body. Browser Shield exemptions skip rewriting only and do not bypass this policy.

## Transports and Event Kinds

| Transport | Event Kind | Layer / Subsurface | Description |
|-----------|-----------|--------------------|-------------|
| `fetch` | URL block | scanner layer name | URL scan finding in enforce or escalated audit mode |
| `fetch` | Redirect block | `redirect` | Cross-origin redirect blocked |
| `fetch` | Response size | `response_size` or `budget` | Response exceeds config limit or byte budget |
| `fetch` | Shield oversize | `shield_oversize` | Shieldable response exceeded `browser_shield.max_shield_bytes`; pattern names the host, size, and remedies |
| `fetch` | Media policy | `media_policy` | Blocked media type |
| `fetch` | Response scan | `response_scan` | A wording rule matched the response content |
| `fetch` | Header DLP | `dlp_header` | Secret found in request headers |
| `fetch` | Session profiling | `session_profiling` | Session recorder blocked the request |
| `fetch` | Session deny | `session_deny` | Adaptive escalation block_all |
| `fetch` | Budget | `budget` | Request/domain budget exceeded |
| `fetch` | Cross-request | `cross_request` | CEE exfiltration detection |
| `fetch` | Shield capacity | `session_capacity` | Shield rewrite could not record its adaptive signal; 503 |
| `fetch` | Shield uninspectable | `shield_uninspectable` | Partial or undecodable shieldable response |
| `fetch` | Response scan error | `response_scan_error` | Response could not be fully scanned and was blocked |
| `fetch` | Allow | (empty) | Successful fetch |
| `websocket` | URL block | scanner layer name | URL scan finding |
| `websocket` | Header DLP | `dlp_header` | Secret in forwarded headers |
| `websocket` | Session profiling | `session_profiling` | Session recorder blocked |
| `websocket` | Session deny | `session_deny` | Adaptive escalation block_all |
| `websocket` | Budget | `budget` | Budget exceeded |
| `websocket` | Airlock | `airlock` | Quarantine admission denied |
| `websocket` | Kill switch | `kill_switch` | Kill switch activated mid-stream |
| `websocket` | Protocol | `ws_protocol` | Binary frames denied, fragment violation, compressed frames |
| `websocket` | Request redaction | `redaction` | Redaction fail-closed on fragmented or non-JSON outbound messages |
| `websocket` | Media policy | `media_policy` | Blocked binary media frame after content sniffing |
| `websocket` | DLP | `dlp` | DLP match in text frame |
| `websocket` | Address protection | `address_protection` | Address poisoning detected |
| `websocket` | Cross-request | `cross_request` | CEE exfiltration in frame |
| `websocket` | Wording match | `response_scan` | A wording rule matched the upstream frame |
| `websocket` | Session close | `session_close` | Connection closed (verdict reflects blocked status) |
| `websocket` | Response scan error | `response_scan_error` | Response could not be fully scanned and was blocked |
| `connect` | CONNECT deny / allow | scanner layer name, `airlock`, `kill_switch` | CONNECT tunnel admission decisions before interception |
| `forward` | URL block | scanner layer name | URL scan finding |
| `forward` | Request body | `dlp`, `address_protection`, or `redaction` | Request-body DLP, address finding, or redaction fail-closed before upstream |
| `forward` | A2A header | `a2a_header` | A2A-Extensions header blocked URI |
| `forward` | A2A stream | `a2a_stream` | SSE stream finding or compressed stream |
| `forward` | A2A response | `a2a_response` | A2A response body finding |
| `forward` | Response scan | `response_scan` | A wording rule matched the response |
| `forward` | Response scan error | `response_scan_error` | Response could not be fully scanned and was blocked |
| `forward` | Cross-request | `cross_request` | CEE exfiltration detection |
| `forward` | Allow | (empty) | Successful forward |
| `intercept` | Request / response / A2A scanning | various | TLS-intercepted traffic inside CONNECT tunnels, including request-body redaction, response-scan, DLP, media policy, and A2A coverage |
| `intercept` | Response scan error | `response_scan_error` | Response could not be fully scanned and was blocked |
| `intercept` | Allow | (empty) | Successful inner HTTP request; under `require_receipts`, the durable intent is emitted before the upstream request |
| `reverse` | URL block | scanner layer name | URL scan finding on the joined upstream path |
| `reverse` | Request body | `dlp`, `dlp_header`, or `redaction` | Request-body DLP, header DLP, or redaction fail-closed before upstream |
| `reverse` | Airlock | `airlock` | Quarantine admission denied |
| `reverse` | Session profiling / deny | `session_profiling`, `session_deny` | Session recorder blocked the request or adaptive escalation block_all |
| `reverse` | Cross-request | `cross_request` | CEE exfiltration detection |
| `reverse` | Taint | `taint_policy` | Taint policy denial |
| `reverse` | Response scan | `reverse_response_blocked` | Wording-rule or media-policy block in the upstream response |
| `reverse` | Response scan error | `response_scan_error` | Response could not be fully scanned and was blocked |
| `reverse` | Shield oversize | `shield_oversize` | Shieldable response exceeded `browser_shield.max_shield_bytes` |
| `reverse` | Shield uninspectable | `shield_uninspectable` | Partial or undecodable shieldable response |
| `reverse` | Shield capacity | `session_capacity` | Shield rewrite could not record its adaptive signal; 503 |
| `reverse` | Mediation envelope | `mediation_envelope` | Envelope injection failure |
| `reverse` | Budget | `request_scan_inflight_budget` | Scan admission capacity exhausted; 503 |
| `reverse` | Allow | (empty) | Successful reverse-proxy request |
| `mcp_stdio` | Input scan | `mcp_input_scanning` | Input scan finding, such as DLP or a wording match |
| `mcp_stdio` | Input redaction | `mcp_input_redaction` | Request-side redaction refused a `tools/call` |
| `mcp_stdio` | Tool scan | `mcp_tool_scan` | Schema drift (rug-pull), lookalike name, or wording match in `tools/list` |
| `mcp_stdio` | Tool policy | `mcp_tool_policy` | Pre-execution allow/deny/redirect decision |
| `mcp_stdio` | Chain detection | `mcp_chain_detection` | Multi-call subsequence match |
| `mcp_stdio` | Session binding | `mcp_session_binding` | Session binding refused a tool call or an A2A call |
| `mcp_stdio` | Response scan | `mcp_response_scan` | Secret or wording match in a tool result |
| `mcp_stdio` | Cross-request | `cross_request` | CEE block; `pattern` is the matched DLP pattern name or a block-kind token (`entropy_budget`, `inspection_depth`, `session_capacity`, `fragment_owner_mismatch`) |
| `mcp_http_upstream` | All of the above | same as stdio | Stdio client bridged to an upstream HTTP / SSE MCP server |
| `mcp_http_listener` | All of the above | same as stdio | Listener-bound HTTP / SSE MCP proxy variant |
| `mcp_http_listener` | A2A header block | `mcp_a2a_scanning` | A2A-Extensions header URI rejected by the URL scanner |
| `mcp_http_listener` | A2A body block | `mcp_a2a_scanning` | A2A method body blocked by the A2A field scan or general content/DLP scan |
| `mcp_ws` | All of the above | same as stdio | WebSocket MCP proxy variant |

MCP response transports (`mcp_stdio`, `mcp_http_upstream`, `mcp_http_listener`, `mcp_ws`) emit `mcp_response_scan` for response secret or wording findings and `media_policy` when a tool result carries blocked base64 media in `content[].data`, `content[].blob`, or `content[].raw`.

On the MCP HTTP listener, agent-to-agent (A2A) decision points — the A2A-Extensions header block and A2A method body blocks — now emit a policy-hash-bearing block receipt in the `mcp_a2a_scanning` layer, closing a parity gap where a blocked A2A action left no evidence while the forward proxy already recorded its A2A blocks. By default a synthetic action ID is minted only when an A2A request is actually blocked, so clean/allowed A2A and ordinary `tools/call` traffic emit nothing extra. Under `flight_recorder.require_receipts: true`, a clean A2A method allow additionally mints an action ID and emits an `allow` receipt (with the A2A method name, e.g. `SendMessage`, as `target`), so the provable-allow guarantee covers A2A allows the same way it already covers clean `tools/call` allows. If that required receipt cannot be emitted, the request is blocked fail-closed instead of forwarded.

## Receipt Fields

Every receipt contains these fields:

| Field | Source | Description |
|-------|--------|-------------|
| `action_id` | `receipt.NewActionID()` | UUIDv7 correlation handle |
| `action_type` | Classified from method/tool | `read`, `write`, `delegate`, etc. |
| `verdict` | `block`, `allow`, `warn` | Enforcement outcome |
| `transport` | `fetch`, `websocket`, `connect`, `forward`, `intercept`, `mcp_stdio`, `mcp_http_upstream`, `mcp_http_listener`, `mcp_ws`, `reverse` | Which proxy mode handled the action |
| `method` | HTTP method or `WS` | Request method |
| `target` | Destination or tool identifier | HTTP/WebSocket URLs retain scheme, host and port; CONNECT authorities and MCP tool names retain their identifiers |
| `layer` | Scanner layer name | Which scanning layer triggered |
| `pattern` | Reason string | What was matched |
| `request_id` | Proxy-minted `req-` UUIDv7 or caller value | Request correlation; only a process-proven generated ID is excluded from receipt content scanning |
| `redaction` | Request redaction summary | Present only when request-side redaction replaced one or more values; includes `profile`, `provider`, `parser`, `total_redactions`, and `by_class` |
| `actor` | Recorded actor label | V1 does not record how Pipelock selected the policy or whether it authenticated the caller. |
| `principal` | Emitter configuration | The principal Pipelock recorded for the action. |
| `chain_prev_hash` | SHA-256 of previous receipt | Hash chain linkage |
| `chain_seq` | Monotonic counter | Position in chain |
| `policy_hash` | Config hash | Which config version was active |
| `signer_key` | Ed25519 public key hex | Public key that signed the receipt; export it with `pipelock signing pubkey` for verifier pinning |

Taint-aware fields (when session profiling is active):

| Field | Description |
|-------|-------------|
| `session_taint_level` | Current taint risk level |
| `session_contaminated` | Whether session is contaminated |
| `recent_taint_sources` | Recent taint source references |
| `session_task_id` | Current task ID |
| `session_task_label` | Current task label when present |
| `authority_kind` | Authority classification |
| `taint_decision` | Policy decision after taint evaluation |
| `taint_decision_reason` | Stable reason string for the taint decision |
| `task_override_applied` | True when a runtime task-scoped override allowed the action |

When request-side redaction succeeds, the receipt keeps the underlying transport verdict and adds the `redaction` summary block. When no values were rewritten, the field is omitted so legacy receipts remain byte-identical.

URL targets and `recent_taint_sources[].url` drop userinfo, path, query and fragment before signing, even when DLP finds no match or `flight_recorder.redact` is false. The destination, method, request ID, verdict and layer remain available for correlation. DLP redaction still applies to retained content when enabled. Existing signed receipts retain their original values and remain verifiable. A blocked request's reason text names the triggering query parameter by its position in the query string. It does not repeat the parameter name.

## Chain Integrity

Each writer chain has its own receipt sequence and previous-hash links. The default is one chain per process run; `flight_recorder.receipt_chains` can select multiple chains bound by signed group openings and closes. A request stays on its admitted chain. Current run-bound genesis values and legacy `genesis` values have different formats; use the verifier rather than testing a string shape. A single-shard verdict cannot establish group completeness.

Verify a single run file with `pipelock verify-receipt evidence-proxy.run.<id>-0.jsonl --key <signer.pub>`, substituting the full filename on disk. A single-chain run that recorded EvidenceReceipt v2 receipts reports `VALID PREFIX, END UNPROVEN` and exits 3 in this mode, even after a clean shutdown; add `--whole-recorder` to prove the run's end from its transcript root. A single shard cannot establish multi-chain group completeness; a file containing the group-opening record is rejected with exit 1. Verify the complete group with `pipelock verify-receipt --chain <evidence-dir> --group <group-id> --key <signer.pub>`. Verification is safe by default: an unpinned run (no `--key`) is structural-only and exits non-zero unless you pass `--allow-unpinned`. Verify all run chains and their links with `pipelock verify-receipt --chain <evidence-dir> --key <signer.pub>`; for a chain whose signing key rotated, pass `--key` once per trusted segment key. See the [receipt verification guide](receipt-verification.md) for the full flow.

## Emit Failure Behavior

With required receipts, each configured receipt family must confirm its durable write before the covered effect. This includes covered response rewrites, warned SSE events and permitted A2A findings, as well as outbound requests, MCP redirects and legacy HTTP methods. Failure refuses the effect through the transport's denial path: buffered HTTP returns 403, MCP reports a JSON-RPC refusal, WebSocket closes and SSE stops before the affected event. One family's success cannot stand in for another. A post-header upstream truncation aborts the connection and records an incomplete outcome, so it cannot look like a complete response.

With `flight_recorder.require_receipts: true`, Pipelock confirms the allow-path receipt before sending a request. If it cannot confirm that receipt, it stops the request with `receipt_emission_failed`. For an HTTP request inside a TLS-intercepted CONNECT tunnel, the proxy records the durable `intent` receipt before sending the request. Block-path receipts remain best-effort because the underlying action has already been denied.

If a receipt failure withholds an HTTP response before Pipelock sends the headers, Pipelock can return `response_receipt_failed` with the retry hint `none`. The service may already have acted. Older versions could use `receipt_emission_failed` for either step. With v3 receipts, a failure to record delivery can prevent the client from receiving the reply even when receipts are optional.

Once Pipelock sends the headers, it cannot replace them with a refusal. If receipt confirmation fails while scanning a later server-sent event, the client can see an interrupted stream with no new block reason or retry hint. Check the upstream result before retrying a write.

`require_receipts` covers the per-request, configured receipt-covered enforcement points — `allow`/`block` decisions on `tools/call` and on A2A methods, plus the request-path proxy decisions — not "every byte that flows." It does not mint a separate receipt for each clean frame of a streamed exchange: per-frame allow receipts on a long-lived stream (for example each clean WebSocket frame, or each clean SSE chunk) would be O(n) in stream length, so clean streaming frames are intentionally summarized rather than emitted individually. A blocked frame still emits its block receipt. CONNECT handshake-header DLP blocks are logged and counted without a signed receipt. See the [transport coverage matrix](transport-modes.md#signed-action-receipt-coverage) for receipt-covered paths and exceptions.

## Receipt v3

With v3 and required receipts, Pipelock confirms the releasing record on disk before it releases the covered effect. The record shows what Pipelock decided. A separate outcome record shows what Pipelock observed. When an intent survives without a confirmed outcome, the verifier can report `outcome_unknown`. If a write or flush fails, a successor stream pins the last confirmed record. After a crash without a signed close, a successor can pin the last complete record it found, and the predecessor's end remains unproven unless independently established.

The v3 action record's `policy.source` names the source of the policy hash or records that it was unavailable. See the [receipt v3 setup guide](receipt-verification.md#enable-v3-receipts) and the [receipt v3 specification](../specs/receipt-v3.md).
