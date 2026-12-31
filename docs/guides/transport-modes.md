# Transport Mode Comparison

Pipelock can check traffic that reaches it. Installing a binary or container image makes the software available. `pipelock init` writes a configuration. Neither step changes how an existing tool connects.

## Which process makes the request?

Suppose an assistant downloads a report and saves a draft. If it asks a mail server to send the draft, the mail server can make its own connections. Check how each program starts, where it runs and which requests reach Pipelock.

| What you're setting up | What to check |
| --- | --- |
| An existing tool and a running proxy | `pipelock run` starts the proxy. [`pipelock exec`](../cli/exec.md) gives a command proxy settings. A program can ignore them. A healthy proxy confirms that the service is available. |
| One command with a Linux sandbox | [`pipelock sandbox`](../cli/sandbox.md) starts its own proxy. Check the reported network and file restrictions. With a private network, direct internet connections fail. A fallback to proxy settings alone depends on the program using them. |
| A Linux job with declared file access | The [Guard preview](../cli/guard.md) requires a private network and restricts access to files. It keeps the caller's environment. Check which local programs the job can ask to act on its behalf. |
| Registered tools on a managed Linux host | [`pipelock contain install`](../contain-cli.md#pipelock-contain-install) sets up accounts, a Pipelock system service and network rules. Launch a registered tool through the managed path. Check the route and the tool's access to the draft directory separately. |
| A tool server or gateway | The [Model Context Protocol (MCP) proxy](../glossary/mcp-and-tools/GLOSSARY.md) checks messages on the configured connection. A server that downloads the report needs its own network controls. |
| An existing browser, another container or a remote service | Check what routes that process can use. [Putting a proxy next to a workload](../cli/init-sidecar.md) only restricts direct connections when the surrounding network enforces the policy. |

Running a job unattended changes who's available to approve a request. It doesn't change the job's network or file permissions. A successful download alone can't tell you which proxy handled it. Check the request in that proxy's records and, if available, verify its [signed receipt](../evidence/README.md).

The transport determines what Pipelock can inspect. For example, with HTTPS passthrough Pipelock can check the tunnel destination while the request body stays encrypted.

## Mode Summary

| Mode | Endpoint | Protocol | Content Inspection | Response Scanning | Best For |
|------|----------|----------|-------------------|-------------------|----------|
| Fetch | `/fetch?url=...` | HTTP | Full body | Wording rules | AI agents that need extracted text |
| CONNECT | `HTTPS_PROXY` | HTTPS tunnel | CONNECT metadata and handshake headers; no encrypted content | None | Standard HTTPS clients (no interception) |
| CONNECT + TLS interception | `HTTPS_PROXY` | HTTPS tunnel (MITM) | Full body + headers | Wording rules; DLP on event streams and A2A | DLP on HTTPS requests |
| Absolute-URI | `HTTP_PROXY` | HTTP | URL, request headers and body | Wording rules; DLP on event streams and A2A | Plaintext HTTP clients |
| WebSocket | `/ws?url=...` | WS/WSS | Bidirectional frames | DLP + wording rules (client→server), wording rules (server→client) | Real-time agent communication |
| MCP stdio | `pipelock mcp proxy -- CMD` | stdio | JSON-RPC messages | Secret checks, tool-definition checks, wording rules | Local MCP servers |
| MCP HTTP | `pipelock mcp proxy --upstream URL` | HTTP | JSON-RPC messages | Secret checks, tool-definition checks, wording rules | Remote MCP servers (HTTP) |
| MCP WebSocket | `pipelock mcp proxy --upstream ws://...` | WS/WSS | JSON-RPC messages | Secret checks, tool-definition checks, wording rules | Remote MCP servers (WS) |

Response entries are the checks each mode can run. [Exempt hosts](../configuration.md#response-scanning) and your settings can skip some of them.

"Wording rules" in this table means active built-in rules, your own patterns, and rules from other bundle publishers. Built-in phrase rules are off unless you [opt in](upgrading-wording-rules.md). Your own response patterns and other publishers' response rules run while `response_scanning.enabled` is `true`. Setting `prompt_injection_detection.enabled: false` turns all wording rules off.

## Detailed Breakdown

### Routing through an HTTP parent proxy

Configure [`egress_proxy`](../configuration.md#egress-proxy) when Pipelock has to reach origins through a corporate proxy. Fetch, absolute-URI forwarding, CONNECT, intercepted HTTPS, WebSocket proxying, and reverse submit use this route. Pipelock checks the requested destination and asks the parent to tunnel to the validated numeric IP and port. Origin TLS still uses the requested hostname.

Configured MCP upstreams, generic reverse-proxy upstreams, webhook and OTLP exporters, and Conductor clients dial separately. For a local MCP subprocess, use the [cooperative child proxy](sandbox.md#cooperative-mcp-child-proxy) or the Linux sandbox bridge to bring the child's own web traffic through Pipelock.

### Fetch Proxy (`/fetch?url=...`)

The highest-protection mode. Designed for AI agents that need web content.

**Scanning:**
- Ordered URL scan (length/parsing, scheme, CRLF injection, path traversal, destination policy, immutable SSRF/DLP floors, configured DLP, entropy, nested query-parameter destinations, DNS SSRF/rebinding, rate limit, data budget, and context checks)
- `request_policy` route and operation checks, including followed redirect hops
- Hidden-content scan built from the HTML parse tree: comments, `style` and `noscript` bodies, non-executable data `<script>` bodies, and text inside elements hidden by the `hidden` attribute or inline `display:none`/`visibility:hidden` (executable JavaScript bodies are not scanned as hidden text)
- Readability text extraction (strips HTML, returns clean text)
- Wording rules that are on, applied to extracted content
- Redirect chain: each hop traverses the ordered URL scanner pipeline

**What the agent receives:** Extracted text content, not raw HTML. Hidden text is still checked for wording rules that are on, even though the agent never sees the markup.

**Use when:** Your agent fetches web pages and you want both URL scanning and content inspection.

```bash
curl "http://localhost:8888/fetch?url=https://example.com"
```

### CONNECT Tunnel (via `HTTPS_PROXY`)

Standard HTTP CONNECT proxy. Without TLS interception, pipelock cannot see the encrypted traffic after the tunnel is established.

**Scanning (without TLS interception):**
- Ordered URL scan on the target hostname (before tunnel)
- CONNECT handshake-header DLP when header scanning is enabled
- Tunnel accounting and applicable metadata controls; see [TLS interception](tls-interception.md#what-is-enforced-when-interception-is-off)
- No content inspection during the tunnel (encrypted bytes)
- No response scanning

**Scanning (with `tls_interception.enabled: true`):**
- Ordered URL scan on the target hostname (before tunnel)
- Full request body DLP (JSON, form, multipart extraction)
- Request header DLP scanning
- Authority enforcement (Host must match CONNECT target)
- `request_policy` route and operation checks on the inner HTTP request
- Wording rules that are on (buffered scan-then-send)
- Compressed response bodies decoded (gzip/deflate) then scanned; undecodable encodings fail closed

**What the agent receives:** Without interception: raw HTTPS response from the origin server. With interception: response re-encrypted by pipelock after scanning.

**Use when:** Your agent or SDK uses `HTTPS_PROXY` natively. Enable TLS interception to inspect HTTPS request content and responses. Without interception, controls use CONNECT metadata and tunnel accounting; the inner HTTPS content stays opaque.

```bash
# Without TLS interception (CONNECT metadata and tunnel controls)
HTTPS_PROXY=http://localhost:8888 curl https://example.com

# With TLS interception (full body/header DLP + response scanning)
# Requires: tls_interception.enabled: true in config
# Requires: pipelock CA trusted by the agent (pipelock tls install-ca)
HTTPS_PROXY=http://localhost:8888 curl --cacert ~/.pipelock/ca.pem https://example.com
```

### Absolute-URI Forward Proxy (via `HTTP_PROXY`)

Handles plaintext HTTP requests where the client sends the full URL as the request target.

**Scanning:**
- Ordered URL scan on the full URL
- DLP on request headers and body, subject to the configured scan settings
- `request_policy` route and operation checks
- Wording rules that are on (buffer-then-scan-then-send); compressed responses decoded (gzip/deflate) then scanned, undecodable encodings fail closed
- Response body buffered (up to MaxResponseMB), checked, then forwarded; oversized buffered responses are blocked fail-closed
- Data budget tracking on response size

**What the agent receives:** The origin response, subject to the configured checks.

Pipelock handles server-sent events (`text/event-stream`) as a stream. On a
clean completion, the `forward_http` audit event reports the response body
bytes the writer accepted, including event framing. The legacy outcome receipt
reports the same count when required receipts are enabled and the final flush
succeeds. A failed final flush leaves the receipt count unknown. A byte count
alone cannot establish that the client processed the events.

If a session enters lockdown while the origin is replying, Pipelock can
replace an upstream error with a 403 refusal. On completed forward HTTP
responses, the audit event and the legacy outcome report the 403 and the
size of the refusal body, which is zero for a `HEAD` request. For a buffered
reply, byte budgets use the count returned by the original body write.
That count can differ from the refusal size in the audit log.

An interrupted event stream keeps its failure reason and unknown size.
With v3 receipts, the upstream send and the refusal to deliver the origin
response are separate decisions. Pipelock flushes the fixed 403 before
closing an interrupted response. A disconnected client can still miss the
refusal. If a required v3 receipt fails before Pipelock releases a buffered
response, the `forward_http` event reports the status and body size of the
refusal.

**Redirects and browser sessions:** Absolute-URI forwarding returns an allowed
origin redirect (`3xx`, `Location`, and separate `Set-Cookie` headers) to the
client instead of following it inside Pipelock. For redirects the outbound
client could follow, existing target admission still runs before the response
is released, including destination, credential,
request-policy, taint, airlock, contract and body-replay restrictions. The
original redirect response then passes normal response scanning and header
sanitization. Responses already left unfollowed, such as a `307`/`308` with a
non-replayable body, keep that behavior. A denied target is not contacted.
For client-followable redirect statuses, ambiguous `Location` values (duplicates,
raw backslashes or literal ASCII whitespace) fail closed before any redirect or
cookie header is released. Ordinary single relative or absolute locations remain
supported.

The browser owns navigation and cookie state, so cookies retain the issuing
origin and path. Pipelock does not create a shared cookie jar or move cookies
between origins. Each client-followed request must still use the configured
proxy route and receives full admission for its actual URL, headers and body.
Earlier redirect approval cannot authorize different credentials on that request.

Client-followed hops are separate requests, with fresh action/receipt IDs and
fresh mediation envelopes, not one internally followed signed chain. The client
controls its redirect limit; Pipelock's internal `/fetch` redirect counter does
not carry across these separate requests. Configured per-request and session limits
still apply. Confirmation policies can prompt for redirect preflight and again
for the actual subsequent request; approval is not shared between them.
Forward redirect preflight checks remaining rate-limit capacity without consuming
it; each actual request charges once, while `/fetch` keeps charging its internally
followed hops.
`/fetch` retains its existing bounded internal follow-and-rescan behavior.

**Use when:** Your application makes plaintext HTTP requests through `HTTP_PROXY`. Note that most modern APIs use HTTPS, making this mode less common.

```bash
HTTP_PROXY=http://localhost:8888 curl http://example.com
```

### WebSocket Proxy (`/ws?url=...`)

Bidirectional WebSocket proxy with frame-level scanning.

**Scanning:**
- Ordered URL scan on the target URL
- `request_policy` route-only checks on the upgrade and per-frame operation checks on reassembled text frames
- DLP scanning on WebSocket upgrade request headers
- Client-to-server text frames: DLP, and wording rules that are on (those phrases follow `request_body_scanning`)
- Server-to-client text frames: wording rules that are on; no DLP scanning in this direction
- Content split across messages is scanned joined (DLP for client messages, wording rules for server messages): raw text, and per JSON string field for JSON messages
- Fragment reassembly for multi-frame messages
- Compression rejection (RSV1 bit check prevents deflate-based DLP bypass)
- Data budget tracking per domain

**Learn-and-lock contracts:** WebSocket handshakes use HTTP GET semantics. A signed GET rule for `https://api.example.com/stream` also authorizes a `/ws?url=wss://api.example.com/stream` handshake; frame-level DLP and wording rules that are on still run after the connection is established.

**What the agent receives:** WebSocket frames, scanned in both directions.

**Use when:** Your agent uses WebSocket connections for real-time communication and you need DLP scanning on the message content.

```bash
# Agent connects to pipelock, which proxies to the target
ws://localhost:8888/ws?url=wss://api.example.com/stream
```

### MCP stdio proxy (`pipelock mcp proxy -- COMMAND`)

Pipelock starts a local MCP server and checks messages in both directions over standard input and output. Use `--child-proxy` to give the server web proxy settings it can ignore. Use `--sandbox` for process restrictions on supported systems. These options can't be combined. The Linux sandbox has an HTTP and HTTPS bridge. The macOS option uses a `sandbox-exec` profile without that bridge.

With `--upstream`, the server or gateway runs separately. Adding `--listen` to an HTTP upstream accepts HTTP clients. A running web proxy can also host the MCP listener with `pipelock run --mcp-listen` and `--mcp-upstream`. The client must use the MCP listener. The local sandbox option can't restrict the remote service.

**Scanning:**
- Response scanning: secrets, and wording rules that are on, in tool results
- Input scanning: DLP, and wording rules that are on, in tool arguments (when `mcp_input_scanning` enabled)
- Tool scanning: rug-pull drift, lookalike names, and wording rules that are on in descriptions (when `mcp_tool_scanning` enabled)
- Tool policy: pre-execution allow/deny rules with shell obfuscation detection (when `mcp_tool_policy` enabled); it reads the command text, so values that only exist at run time aren't resolved ([limits](../bypass-resistance.md#architectural-limits))
- Chain detection: suspicious tool call sequence patterns (when `tool_chain_detection` enabled)
- Session binding: checks calls against the session's recorded tool names (when `mcp_session_binding` enabled)

**What the agent receives:** MCP responses as sent, with matched text stripped, or an error, depending on the findings and configured actions.

**CPU use:** Over stdio a proxy serves one client, so it uses at most four CPUs, also with `--upstream`. Set `GOMAXPROCS` to choose another number. A proxy started with `--listen` can serve many clients and has no such limit.

**Use when:** You start a local tool server and want to check the messages that pass between it and the MCP client.

```json
{
  "mcpServers": {
    "filesystem": {
      "command": "pipelock",
      "args": ["mcp", "proxy", "--config", "pipelock.yaml", "--", "npx", "@modelcontextprotocol/server-filesystem", "/tmp"]
    }
  }
}
```

### MCP HTTP Proxy (`pipelock mcp proxy --upstream URL`)

Proxies a remote MCP server over HTTP with the same scanning as stdio mode.

**Scanning:** Same 6 layers as MCP stdio (response, input, tool, policy, chain, session binding).

Configured MCP upstreams are an exception to private-address SSRF blocking: local/private servers are allowed, but cloud metadata endpoints remain blocked. The upstream URL comes from operator configuration, not from the agent's request.

**Transport sub-modes:**
- **Stdio-to-HTTP bridge** (`pipelock mcp proxy --upstream URL`): Translates stdio JSON-RPC to HTTP requests against a streamable HTTP MCP server
- **HTTP reverse proxy** (`pipelock mcp proxy --listen ADDR --upstream URL` or `pipelock run --mcp-listen ADDR --mcp-upstream URL`): Listens on an HTTP port and reverse-proxies to the upstream MCP server

Non-loopback reverse-proxy listeners fail closed unless a bearer token file is
configured. Standalone mode uses `--listener-auth-token-file`; combined mode
uses `--mcp-auth-token-file`. Clients authenticate to Pipelock with
`Proxy-Authorization: Bearer ...`; the independent `Authorization` header is
preserved for the upstream. Browser clients instead use `Authorization` for
the listener credential because browsers do not expose `Proxy-Authorization`
to JavaScript; that consumed header is not forwarded, so configure any browser
upstream credential separately. Browser requests carrying `Origin` are rejected by
default and can be admitted one exact origin at a time with
`--listener-allowed-origin` or `--mcp-allowed-origin`. The explicit
`--listener-allow-unauthenticated` / `--mcp-allow-unauthenticated` escape hatch
is for deployments where a verified network policy is the access boundary.
Standalone reverse-listener mode also honors `--header` / `--header-file` for
operator-configured upstream credentials; those values take precedence over
client-supplied Authorization, MCP protocol-version, and A2A service headers.
Duplicate or malformed session/protocol service headers are rejected before
forwarding. A tokenless loopback listener additionally requires the request
Host to be `localhost` or a literal loopback address on the listener's actual
port, closing the browser DNS-rebinding path that a loopback bind alone leaves
open.

**Use when:** Connecting to remote MCP servers over HTTP and you want the same scanning coverage as local stdio servers.

**Authenticated upstreams (`--header`):** When the upstream MCP server requires a static auth header (Bearer token, API key), pass it via `--header`:

```bash
pipelock mcp proxy --upstream https://mcp.example.com/v1 \
  --header "Authorization: Bearer $UPSTREAM_TOKEN"
```

The flag is repeatable. Pipelock validates header names as RFC 7230 tokens and rejects ASCII control bytes, DEL, CRLF, and Unicode whitespace in values. The transport-managed and connection-critical headers `Mcp-Session-Id`, `Content-Type`, `Accept`, `Content-Length`, `Transfer-Encoding`, and `Host` are blocked case-insensitively at both the CLI flag-parser and the transport layer so an attacker-controlled extra header cannot shadow Pipelock's session correlation or smuggle a request via header injection.

**Routing headers.** Protocol revision `2026-07-28` requires `Mcp-Method` on every Streamable HTTP POST, and `Mcp-Name` where the call names an entity, such as the tool on a `tools/call`. Unnamed methods like `tools/list` carry no `Mcp-Name`. These are not blocked, because an upstream that enforces them rejects a request without them, but they are treated as security-relevant rather than passed through blindly:

- The reverse proxy refuses any request whose `Mcp-Method` disagrees with the JSON-RPC method in the body, or whose `Mcp-Name` disagrees with a `tools/call` tool name, answering `HeaderMismatch` (`-32020`) before the request leaves Pipelock. The upstream routes on the header while Pipelock scans the body, so a disagreement would mean Pipelock inspects one call and the upstream performs another.
- Both headers must be a single visible-ASCII value of at most 256 bytes. Duplicate, empty, control-character, non-ASCII and oversized values are refused.
- An operator value pinned through `--header` or `--header-file` overrides a client's, is validated at startup rather than per request, and is the value the agreement check compares against, so a check can never reject bytes the upstream would not have received.
- An **absent** routing header is accepted. Revisions before `2026-07-28` never send these headers, and a mixed-revision fleet is the normal state through the deprecation window.

**Upstream statuses.** The reverse proxy hands an upstream refusal back to the client instead of hiding it behind a gateway error. A `4xx` keeps its status code, its body, and the headers a client acts on: `WWW-Authenticate` (so OAuth discovery and token refresh work through Pipelock), `Allow`, `Retry-After`, and a JSON, problem-details or plain-text `Content-Type`. Any other type is relayed as plain text, with `Content-Security-Policy: default-src 'none'`. Pipelock runs those header values and the body through response scanning first. A JSON-RPC body must be an error, either for the exact request ID or with a null ID, the way servers answer an expired session with `404`. Results, server requests, batches, SSE bodies and errors naming another request are withheld, and so is a body whose declared charset could read its bytes differently than UTF-8. Any finding, in any response-scanning mode, gets the sanitized `502` with code `-32003` instead, and so does a body Pipelock can't read in full: over 64 KiB, in an encoding it can't decode, or not UTF-8. The upstream's bytes then reach neither the client nor the log. A `5xx` always gets that `502`, and so does an upstream `407`, because the listener uses `407` for its own credential challenge. An empty acknowledgment of a notification (`202`, `204`, or another `2xx` declaring no body) reaches the client as `202 Accepted`, the status the MCP specification requires. A request is owed an answer, so only the legacy `202` acknowledges one; any other empty `2xx` gets the sanitized `502`. The stdio-to-HTTP bridge accepts the same empty acknowledgments and forwards a `4xx` only when its body is the JSON-RPC error for that exact request, which then goes through normal response scanning.

### MCP WebSocket Proxy (`pipelock mcp proxy --upstream ws://...`)

Proxies a remote MCP server over WebSocket with the same scanning as stdio mode.

**Scanning:** Same 6 layers as MCP stdio (response, input, tool, policy, chain, session binding).

**How it works:** When `--upstream` receives a `ws://` or `wss://` URL, pipelock connects to the upstream over WebSocket and translates between stdin/stdout JSON-RPC and WebSocket text frames. Each JSON-RPC message maps to one WebSocket text frame. Fragment reassembly is handled automatically.

**Use when:** Connecting to MCP servers that expose a WebSocket endpoint (common with OpenClaw gateways and other real-time MCP hosts).

```json
{
  "mcpServers": {
    "remote": {
      "command": "pipelock",
      "args": ["mcp", "proxy", "--config", "pipelock.yaml", "--upstream", "ws://localhost:3000/mcp"]
    }
  }
}
```

## Security Implications

### CONNECT Tunnels: With and Without TLS Interception

Without TLS interception (`tls_interception.enabled: false`, the default), CONNECT tunnels carry opaque encrypted bytes after the handshake. DLP can inspect CONNECT handshake headers when header scanning is enabled, but cannot inspect the inner HTTPS headers or bodies. It can't check encrypted responses either.

With TLS interception enabled, pipelock performs a TLS MITM: it terminates TLS with the client (forged certificate), scans the decrypted traffic, then forwards to the upstream server over a separate TLS connection. This closes the body-blindness gap.

**Without interception:**
- DLP cannot detect secrets in HTTPS request bodies or event streams
- Wording rules never see the responses
- Controls can use CONNECT metadata, handshake headers, and tunnel accounting; encrypted request and response content remains opaque

**With interception:**
- Full request body DLP (JSON, form, multipart)
- Request header DLP (Authorization, Cookie, etc.)
- Wording rules that are on, for responses (buffered, scan-then-send), plus DLP on event streams
- Authority enforcement (Host must match CONNECT target)

If your agent handles secrets and you need content-level DLP on HTTPS traffic, either enable TLS interception or use the **fetch proxy** or **MCP proxy** modes.

### Fetch Proxy vs CONNECT: Trade-offs

| Concern | Fetch Proxy | CONNECT (no interception) | CONNECT (TLS interception) |
|---------|-------------|---------------------------|---------------------------|
| URL scanning | Ordered pipeline | Ordered pipeline | Ordered pipeline |
| DLP on request bodies | N/A | No (encrypted) | Yes |
| DLP on responses | No | No (encrypted) | Event streams and A2A only |
| Wording rules on responses | Yes, when on | No (encrypted) | Yes, when on |
| Agent receives | Extracted text | Raw HTTPS response | Raw HTTPS response (re-encrypted) |
| TLS termination | Pipelock terminates | End-to-end | Pipelock MITM (forged cert) |
| SDK compatibility | Requires `/fetch` API | Native `HTTPS_PROXY` | Native `HTTPS_PROXY` + CA trust |
| Performance | Slower (extraction) | Fastest (pass-through) | Moderate (decrypt + scan + re-encrypt) |

## Signed Action Receipt Coverage

The table below lists deny paths covered by signed action receipts. Under `flight_recorder.require_receipts: true`, per-request proxy and MCP allow paths require receipts before forwarding (including A2A method allows). Coverage is not universal: CONNECT handshake-header DLP blocks are logged and counted but currently do not emit a signed block receipt. Clean frames of a long-lived stream are summarized rather than individually receipted; see [Intentional no-receipt and summarized cases](#intentional-no-receipt-and-summarized-cases) below.

| Transport | Pre-forward blocks | Post-forward blocks | Transport-specific blocks | Receipt path |
|-----------|-------------------|---------------------|---------------------------|--------------|
| Fetch (`/fetch`) | URL scan, DLP, SSRF | Redirect block, response scan, audit-mode escalation, session profiling, header DLP, budget exhaustion, cross-request exfiltration | — | Direct emit to flight recorder |
| CONNECT (no TLS intercept) | URL scan, URL DLP, SSRF, blocklist | — | Inner redirects are not visible | CONNECT decision receipts; excludes handshake-header DLP blocks and inner HTTPS content |
| CONNECT + TLS interception | URL scan + full hostname DLP | Body DLP, header DLP, response scan | Authority mismatch | Full content receipts; required inner-request allows are durable before upstream |
| Absolute-URI (forward proxy) | URL scan, DLP, SSRF | Redirect block, response scan, audit-mode escalation, session profiling, header DLP, budget exhaustion, CEE | A2A header scan, A2A stream scan, A2A response body scan | Full content receipts |
| WebSocket (`/ws`) | Handshake-time URL scan, DLP | Frame-level DLP, wording rules, address poisoning, CEE | Session close reason | Per-frame **block** receipts + session close (clean frames summarized, not individually receipted) |
| MCP stdio | Input scan, tool scan, policy, session binding, chain detection | Response scan (secrets, wording rules) | Tool call, tool response, policy decision | Full content receipts |
| MCP HTTP / SSE | Input scan, tool scan, policy, session binding, chain detection | Response scan (secrets, wording rules) | Tool call, tool response, policy decision | Full content receipts, stream-aware |
| MCP HTTP reverse proxy | Input scan, tool scan, policy, session binding, chain detection | Response scan (secrets, wording rules) | Tool call, tool response, policy decision | Full content receipts |

Receipt emission is best-effort by default on the async flight-recorder channel and survives config reload across all transports. Set `flight_recorder.require_receipts: true` to fail closed before allow-path proxy/MCP traffic is forwarded when the required receipt cannot be emitted; for TLS-intercepted CONNECT, the inner HTTP request's durable `intent` receipt is emitted before the upstream request. Block-path receipts stay best-effort because the action is already denied. Receipts chain via `chain_prev_hash` / `chain_seq` for tamper-evidence. See [`docs/guides/receipt-verification.md`](receipt-verification.md) for the verify CLI and the cross-implementation conformance suite.

### Intentional no-receipt and summarized cases

Receipt emission depends on the transport and enforcement path. CONNECT handshake-header DLP blocks are logged and counted without a signed receipt. The matrix below is the canonical, single-source-of-truth list of when a signed action receipt is and is not emitted, including summarized cases (clean streaming frames are summarized to avoid an O(n)-in-stream-length receipt flood that a chatty peer could weaponize as a denial-of-service vector). It is generated from and drift-checked against `TestReceiptCoverage_MatrixMatchesDocs` in `internal/proxy/receipt_coverage_matrix_test.go`; edit the matrix there and run `UPDATE_GOLDEN=1 go test ./internal/proxy/ -run TestReceiptCoverage_MatrixMatchesDocs` to regenerate this block.

<!-- BEGIN receipt-coverage-matrix (generated; edit internal/proxy/receipt_coverage_matrix_test.go) -->

| Scenario | Receipt | Notes |
|----------|---------|-------|
| `tools/call` block | yes | Block receipt (best-effort: the action is already denied). |
| `tools/call` allow, `require_receipts: true` | yes | Allow receipt; fails closed if emission fails. |
| `tools/call` allow, default | no | Allow receipts are opt-in via `require_receipts`. |
| A2A method block | yes | Block receipt with the A2A method name as `target`. |
| A2A method allow, `require_receipts: true` | yes | Allow receipt; fails closed if emission fails. |
| A2A method allow, default | no | Allow receipts are opt-in via `require_receipts`. |
| Proxy block (fetch / CONNECT / forward / WS handshake) | yes | Pre- or post-forward block receipt, except CONNECT handshake-header DLP blocks (logged and counted only). |
| Proxy allow, `require_receipts: true` | yes | Allow receipt; fails closed if emission fails. |
| Clean WebSocket frame | no (intentional) | Per-frame allow receipts are O(n) in stream length; summarized, not emitted, to avoid a receipt-flood denial-of-service vector. |
| Clean SSE / streamed response chunk | no (intentional) | Streamed response chunks are summarized, not receipted per chunk. |
| WebSocket session close | yes | Session-close receipt records the close reason. |
| Required receipt emission fails | block | Pipelock can stop a request with `receipt_emission_failed` or withhold an HTTP response with `response_receipt_failed`. Verify the upstream result before retrying a write. |

<!-- END receipt-coverage-matrix -->

## See Also

- [Configuration Reference](../configuration.md) for all config fields controlling each proxy mode
- [OpenClaw Integration](openclaw.md) for deploying pipelock with OpenClaw gateways
- [Deployment Recipes](deployment-recipes.md) for Docker Compose, Kubernetes, and host-level enforcement
- [`pipelock init sidecar`](../cli/init-sidecar.md) for the generated companion-proxy deployment
- [`pipelock session`](../cli/session.md) for airlock inspection and recovery
- [Bypass Resistance](../bypass-resistance.md) for details on how each scanning layer resists evasion
- [Attacks Blocked](../attacks-blocked.md) for real-world attack examples across all transport modes
