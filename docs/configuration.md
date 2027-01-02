# Configuration Reference

Pipelock uses a single YAML config file. Generate a starter config:

```bash
pipelock presets
pipelock generate config --list
pipelock generate config --preset balanced -o pipelock.yaml
pipelock run --config pipelock.yaml
```

Choose a new output path if you already have a config. On Unix, `-o` creates a file with owner-only permissions. Writing to an existing file replaces its contents and keeps its permissions. MCP installers reject files writable by the group or other users.

Or scan your project and get a tailored config:

```bash
pipelock audit ./my-project -o pipelock.yaml
```

The default human audit report and generated config go to stdout. Suppression
notes and output-file confirmations go to stderr.

## Hot Reload

Config changes are picked up automatically via a file watcher or a SIGHUP signal (100ms debounce). Most fields reload without restart. Fields that require a restart are marked below. Strict mode and required security controls, such as `flight_recorder.require_receipts`, can reject security downgrades, including expanded `trusted_domains` or `ssrf.ip_allowlist` lists and added entropy exclusions such as `fetch_proxy.monitoring.query_entropy_param_exclusions`. A rejected reload keeps the running configuration active, and the warning and audit event name the field that caused the refusal. Restart Pipelock to apply a refused trust expansion.

What `systemctl reload pipelock` tells you depends on which unit `contain install` wrote. On a `Type=notify-reload` unit (systemd 253 or newer) the command waits until the daemon has finished evaluating the SIGHUP reload, so exit status 0 means the evaluation completed; it still does not mean a rejected candidate became active. On the legacy `Type=simple` unit (older systemd, or a version the installer could not read) the command returns as soon as the signal is delivered and the evaluation continues asynchronously, so exit status 0 says nothing about the outcome. The daemon logs `configuration reloaded` or a rejection message; the notify-reload unit reports `config reload applied` or `config reload rejected: ...` on its Status line (`systemctl status pipelock`). Filesystem-triggered reloads are always asynchronous and report only to the journal.

For a loopback smoke check, save this complete config as `pipelock.yaml` and run it:

```yaml
mode: balanced
fetch_proxy:
  listen: 127.0.0.1:18080
```

```bash
pipelock run --config ./pipelock.yaml
```

From another terminal, request `http://127.0.0.1:18080/health`; its JSON reports `"mode": "balanced"`. Change `mode` to `audit` in the same file; the file watcher reloads it automatically. Wait for `configuration reloaded` in the startup terminal, then request `/health` again and confirm `"mode": "audit"`. A reload rejection leaves the previous config active. Enabling the forward proxy requires a restart, so it can't be used for this reload check.

On reload, the scanner and session manager are atomically swapped. Runtime
kill switch state is preserved, including the API, signal, Conductor remote,
and Conductor stale-bundle sources. Existing MCP sessions retain the old
scanner until the next request.

If a reload fails validation (invalid regex, security downgrade), the old config is retained and a warning is logged. A reload is also rejected, in any mode, when a rule-bundle resolution error (bad signature, missing lock file, version mismatch, filesystem error) would drop detection rules that are currently live: the previous config is kept so a transient bundle failure cannot silently weaken coverage. A clean bundle deletion has no loader error, so it is handled separately: strict mode rejects the reload and keeps the running config unless `rules.allow_degraded: true` is set, while non-strict modes allow it and emit a `rule_bundle_degraded` audit event naming the bundle and dropped pattern count. An unrelated bundle error that does not remove any live rule does not block the reload. At startup, strict mode refuses installed-bundle integrity failures unless `rules.allow_degraded: true` is set; non-strict modes and availability failures start degraded with structured audit events and degraded state on `/stats` and `pipelock_rule_bundles_degraded`.

**Reload exceptions:** External emit sinks are startup-only. A reload that changes anything under `emit` logs a warning, keeps the running sinks and applies unrelated reloadable settings. Restart Pipelock to apply the new emit configuration.

The Sentry crash-report sanitizer also captures the DLP pattern list at startup and **doesn't** update on reload. If you add DLP patterns used to scrub Sentry events, restart Pipelock to propagate them. A warning is logged on any reload that changes `dlp.patterns` while Sentry is enabled: `DLP patterns changed; Sentry scrubber uses init-time patterns until restart`.

**Strict parsing:** Pipelock rejects unknown top-level and nested YAML fields at startup, and it only accepts a single YAML document per config file. Trailing `---` documents are a hard error. This prevents typos from silently disabling controls and blocks shadow-config bypasses.

Temporary expiry limits are checked when configuration loads and reloads. The eleven bounded fields are `request_body_scanning.sigv4_credential_routes[].expires` (30 days), `response_scanning.core_observe_exceptions[].expires` (30 days), `sandbox.best_effort_expiry` (30 days), `request_body_scanning.content_entropy_warn_routes[].expires` (90 days), the mapping form of `request_body_scanning.content_entropy_exclusions[].expires` and `websocket_proxy.content_entropy_exclusions[].expires` (90 days each; a plain host string never expires), `response_scanning.unscannable_passthrough[].expires` (90 days), `response_scanning.size_exempt_scan_limits[].expires` (90 days), `fetch_proxy.monitoring.path_entropy_exclusions[].expires` (180 days), `fetch_proxy.monitoring.query_entropy_param_exclusions[].expires` (180 days), and `fetch_proxy.monitoring.oauth_authorization_endpoints[].expires` (180 days). Examples use relative placeholders; replace them with a future date inside the listed window before loading the file.

A valid expired path or query entropy exclusion, request-body entropy warning route, request-body or WebSocket content-entropy host mapping, native OAuth authorization endpoint grant, or SigV4 credential route lapses with a warning at startup or reload. Only the expired entry is removed; valid siblings remain active, and normal scanning resumes for the lapsed scope. Malformed entries still reject the configuration, including expired entries with invalid hosts, paths, metadata, or overlapping routes. Dates remain active through their entire UTC day. Running scanners stop applying these exceptions after expiry without a reload; warnings are emitted during startup or reload, with no separate clock-triggered notification. Permanent path/query entries and plain host strings keep their existing behavior. An explicitly empty path exclusion list still disables shipped routes; lapsing the final temporary entry retains the shipped routes that accompanied it.

## Top-Level Fields

```yaml
version: 1                    # Config schema version (currently 1)
mode: balanced                # "strict", "balanced", or "audit"
enforce: true                 # false = ordinary findings warn; independent controls can block
explain_blocks: false         # true = include fix hints in block responses
```

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `metrics_listen` | string | `""` | Dedicated listener for `/metrics` and `/stats`; omitted, null, or blank exposes neither route. Never served on the proxy port. Requires restart; restrict agent network access. |
| `version` | int | `1` | Config schema version |
| `mode` | string | `"balanced"` | Operating mode (see [Modes](#modes)) |
| `enforce` | bool | `true` | When false, normal policy blocks become warnings; core credentials, SSRF, fail-closed transport checks, and adaptive escalation can still block |
| `explain_blocks` | bool | `false` | Include actionable hints in block responses |

### Sentry Crash Reporting

Sentry crash reporting is disabled by default. It is enabled only when `sentry.enabled: true` is set and either `sentry.dsn` or the `SENTRY_DSN` environment variable is non-empty.

```yaml
sentry:
  enabled: false
  dsn: ""
  environment: production
  sample_rate: 1.0
```

When enabled, Pipelock prints a startup disclosure. Crash payloads are rebuilt through an allowlist sanitizer before leaving the process: request bodies, headers, user identity, hostnames, breadcrumbs, module inventory, local variables, absolute paths, and source context lines are dropped. Transactions, SDK logs, metrics, and check-ins are not sent by this integration.

`sample_rate: 0.0` does **not** disable Sentry in the Go SDK; it is treated as `1.0`. To disable crash reporting, set `sentry.enabled: false` or leave the DSN empty. Pipelock rejects `sample_rate: 0.0` when Sentry is enabled.

### Block Hints (`explain_blocks`)

When enabled, blocked responses include a hint explaining why the request was blocked and how to fix it. Fetch proxy responses get a `hint` field in the JSON body. CONNECT and WebSocket rejections get an `X-Pipelock-Hint` response header.

While adaptive `block_all` applies to the request's session and destination scope, refusals use the fixed adaptive message and omit detector hints, even with `explain_blocks: true`. Scanner details remain in operator logs, metrics and receipts.

```yaml
explain_blocks: true
```

**Security note:** Hints expose scanner names and config field names (e.g., "Add to api_allowlist", "Add a suppress entry"). This is useful for debugging but reveals your security policy to the agent. **Default: false (opt-in).** Enable when you trust your agent or need easier debugging. Leave disabled in production where untrusted agents could use hints to craft bypasses.

### Modes

| Mode | Behavior | Use Case |
|------|----------|----------|
| **strict** | Allowlist-only. Only `api_allowlist` domains pass. | Regulated industries, high-security |
| **balanced** | Blocks known-bad, detects suspicious. All domains reachable. | Most developers (default) |
| **audit** | With `enforce: false`, warns on ordinary findings. Core credentials, SSRF, and fail-closed transport checks can still block. A configured HTTP request-policy block on fully inspected content is observed. A configured git-push allowlist mismatch on a fully parsed smart-HTTP push is observed. An enabled git-push allowlist that is empty, and a push whose allowlist patterns cannot be evaluated, still refuse. The observation needs enforcement off both when the connection was admitted and when the push is evaluated, so a TLS-intercepted tunnel admitted under enforcement keeps refusing after a reload to `enforce: false`. These still refuse in audit mode: a body the `on_parse_error`, `on_opaque_operation` or `on_undecodable_encoding` setting blocks (each defaults to `block`; `warn` and `allow` forward), an `except` rule whose body can't be compared with the exception, an unreadable or oversize body, and a key-integrity or batch-integrity failure. A body can't be compared when it doesn't parse; for an exact-request exception, when it repeats a JSON key at any depth; for a field exception, when it isn't a JSON object, repeats the exception field, or carries a case variant of that field. A body that was compared and doesn't match is an ordinary rule match and is observed. MCP client request tool-policy block and ask are observed; the lists below say which MCP checks stay refused. The audit preset sets `enforce: false` and disables adaptive escalation. | Evaluation before enforcement |

#### Audit mode in plain terms

Audit mode (`enforce: false`) lets you watch what Pipelock would block before you turn blocking on. Ordinary findings are logged and the traffic goes through.

Some checks can still block, because a log entry can't undo the damage once it happens:

- A recognized credential leaving in a request. Once it's sent, it's exposed.
- A request to a private network or cloud metadata address, where cloud credentials are served.
- Content a check needed to read but couldn't, such as a request-policy body over the size limit or one that won't parse. A finding Pipelock never saw can't be logged. Some of these cases have their own settings, and some can pass, such as an incomplete archive upload or a request body whose scan [ran out of time or reached a decoding limit](#unfinished-body-scans).
- Other controls that don't read `enforce`, such as the kill switch, adaptive escalation and session taint. With taint on under the `balanced` or `strict` policy, a protected action held after untrusted exposure is deterministically refused unless authorized by config policy, an eligible trust override, or an exact task grant. The `permissive` taint policy records the exposure and lets the request continue to the other checks.

This is a summary. Relaxing one check never forwards a request that another check blocks.

The exact lists for each transport follow. `pipelock doctor` reports when `mode: audit` is set but blocking is still on.

`mode: audit` alone leaves `enforce` at its default of `true`, so ordinary URL DLP, entropy and blocklist findings still block. Use the bundled `audit` preset for an observation trial. Changing only the mode name doesn't select that preset or change its scanning actions. Where this reference describes what "audit mode" does, it means `enforce: false`.

With `enforce: false`, an MCP proxy or listener prints: some configured MCP request block and ask actions are observed; other checks, floors, limits, redirect, defer and responses still apply. On a client request, block and ask become a warning for configured DLP, injection, and address-protection findings; for a matched tool-policy rule with block or ask; for session binding; for chain detection; for a baseline deviation; for a completed A2A content block; and for the cross-request entropy budget and a cross-request fragment match that is not a core credential. One floor finding keeps the whole message refused.

These MCP checks stay refused with `enforce: false`: core credentials, hostname exfiltration, scan errors, inspection limits, uninspectable split-secret fields, every URL finding in a resource read or an A2A message (an allowlist or blocklist finding can hide a private-address or metadata destination, and a URL a tool receives is never dialed by the proxy), tool-policy redirect and defer, a tool-policy block that also matches a redirect or defer rule, tool arguments the policy could not inspect, redaction errors and limits, adaptive escalation and block-all, taint, denial-of-wallet, airlock, frozen tools, the kill switch, authority, identity, envelope failure, batch and bridge protocol, frame parse errors, A2A inspection, configuration and limits, a core credential reassembled across requests, cross-request owner mismatch, capacity and inspection limits, a call that chain detection could not track, contract checks, required receipts, listener admission, and the listener's request header checks. A2A scanning accepts `warn` or `block`, not `ask`. A reassembled core credential is always refused, including when `cross_request_detection.action` is `warn` and when `enforce` is false. MCP responses do not read `enforce`. Response scanning, tool scanning, media policy, and event streams are unchanged. When `response_scanning.enabled` is true with `action: block` or legacy `ask`, buffered HTTP and TLS-intercepted A2A response findings follow that response-scanning block policy even when `enforce` is false (the bundled `audit` preset sets `response_scanning.action: warn`, and disabling `response_scanning` restores audit-only observation of completed non-core A2A response findings with `warn` receipt evidence).

With `enforce: false`, HTTP request-body findings with `request_body_scanning.action: warn` are logged and forwarded. CONNECT-intercept and reverse body findings also observe a configured `block`. The forward HTTP body path still refuses `action: block`. Other controls can still refuse. Claude Code and Cursor hooks allow a completed block finding with advisory evidence. A core credential, a DLP inspection limit, and shell-destination inspection limits or timeouts still deny on those hooks; oversized or deeply nested JSON tool input and failed response scans are allowed with advisory evidence when `enforce` is false. The Scan API and Hermes hooks do not read `enforce`, so their block findings still deny, including a Hermes tool result or gateway message.

## API Allowlist

Domains that are always allowed in strict mode. In balanced/audit mode, these are exempt from the domain blocklist.

```yaml
api_allowlist:
  - "*.anthropic.com"
  - "*.openai.com"
  - "github.com"
  - "*.github.com"
  - "*.githubusercontent.com"
  - "registry.npmjs.org"
```

Supports wildcards (`*.example.com` matches `api.example.com` **and** the apex `example.com` itself). Case-insensitive. A wildcard over a whole TLD or registry suffix (`*.com`, `*.co.uk`) is refused; see [Trusted Domains](#trusted-domains) for the full spelling and breadth rules shared across host lists.

Generated defaults and presets intentionally omit messaging/collaboration
platforms such as Slack, Discord, and Telegram because they are common
exfiltration channels. Add exact hosts only when required for your deployment.
Allowlisting controls destination reachability; it does not bypass DLP,
request-body/header scanning, response scanning, or MCP content scanning.

## Fetch Proxy

The HTTP fetch proxy listens for requests on `/fetch?url=...` and returns extracted text content.

```yaml
fetch_proxy:
  listen: "127.0.0.1:8888"
  timeout_seconds: 30
  max_response_mb: 10
  user_agent: "Pipelock Fetch/1.0"
  monitoring:
    max_url_length: 8000
    entropy_threshold: 4.5
    max_requests_per_minute: unlimited  # or a number per site
    max_data_per_minute: 0        # bytes/min per domain (0 = disabled)
    blocklist:
      - "*.pastebin.com"
      - "*.hastebin.com"
      - "*.paste.ee"
      - "*.transfer.sh"
      - "*.file.io"
      - "*.requestbin.com"
    subdomain_entropy_exclusions:
      - "files.pythonhosted.org"
      - "pypi.org"
      - "objects.githubusercontent.com"
    # scan_nested_urls: true  # default (nil); URL-shaped query values are destinations
```

| Field | Default | Description |
|-------|---------|-------------|
| `listen` | `127.0.0.1:8888` | Listen address |
| `timeout_seconds` | `30` | Time limit for a whole `/fetch` request. On the forward proxy it limits sending the request and waiting for response headers, then how long a response body may go without data; event streams have no idle limit. Once a response has run longer than this, Pipelock stops reading it from the upstream if the kill switch or an airlock cuts connections. An airlock can't stop a response whose session was already dropped, for example because `session_profiling.max_sessions` was reached; the kill switch still can |
| `max_response_mb` | `10` | Max response body size |
| `user_agent` | `Pipelock Fetch/1.0` | User-Agent header sent upstream |
| `monitoring.max_url_length` | `8000` | URLs longer than this many bytes are blocked before parsing; the default follows [RFC 9110 §4.1](https://www.rfc-editor.org/rfc/rfc9110.html#section-4.1). The entire admitted URL is scanned. Explicit smaller limits remain supported. `/ws` counts the supplied ws/wss target before handshake normalization. |
| `monitoring.entropy_threshold` | `4.5` | Shannon entropy threshold for path segments. A configured value must be greater than 0; omit the field to take the default. No upper bound is enforced. |
| `monitoring.max_requests_per_minute` | `60` | Requests a minute to one site, or `unlimited`. All subdomains share one limit. The `balanced`, `audit` and agent presets write `unlimited`; `strict` writes 30 and `hostile-model` 15. Omitted, blank and `0` mean `60`; a negative number is refused. See [What the request limit counts](#what-the-request-limit-counts). Per-agent override: `agents.<name>.rate_limit` (Pro), which replaces both ceilings |
| `monitoring.max_data_per_minute` | `0` | Per-base-domain byte budget (0 = disabled); every subdomain shares one budget. Per-agent override: `agents.<name>.rate_limit` (Pro), which replaces both ceilings |
| `monitoring.blocklist` | 6 domains | Blocked exfiltration targets. Omit the field to keep the shipped list; override to replace it, or set an empty list to disable it. Removing entries on hot reload is a security downgrade: strict mode and required-contract modes refuse it, so apply it with a restart |
| `monitoring.subdomain_entropy_exclusions` | `files.pythonhosted.org`, `pypi.org`, `objects.githubusercontent.com` | Domains excluded from subdomain and path entropy checks; override to replace defaults, or set an empty list to disable exclusions entirely (query entropy still checked) |
| `monitoring.scan_nested_urls` | `true` (nil) | Evaluate URL-shaped query keys and values as destinations |
| `monitoring.oauth_authorization_endpoints` | `[]` | Operator-authorized exact HTTPS authorization endpoints for native OAuth GET requests. Grants state/nonce entropy relief and literal HTTP loopback callback descriptor relief; see below. No automatic discovery grant. |
| `monitoring.issued_redirect_delegations` | `[]` | Operator-declared download routes whose delivered redirect `Location` may receive entropy relief for that exact URL on listed HTTPS origins. Nothing is shipped or inferred; see below. |
| `monitoring.query_entropy_exclusions` | `[]` | Host-wide query-string entropy exclusions for hosts whose query values are broadly opaque by contract |
| `monitoring.path_entropy_exclusions` | 6 vendor routes | Host and route exemptions for the URL-path entropy gate only. The shipped Google rules exempt one ID segment. Operator entries use literal path prefixes by default. Subdomain entropy, query entropy, DLP and SSRF still apply. An omitted scheme matches HTTPS. An explicit `http` entry matches that cleartext route only, and the path is visible on the network. The two schemes do not exempt each other. Optional `expires` is temporary and capped at 180 days. Ships with Google Docs, Sheets, Slides, Forms and Drive file routes and the Cloudflare challenge route; your own entries are added to the shipped routes, and an empty list disables them |
| `monitoring.query_entropy_param_exclusions` | `[]` | Exact HTTPS endpoint+parameter query-value entropy exclusions; DLP, SSRF, query-key entropy, adjacent parameters, path/subdomain entropy, rate limits, and data budgets still apply. Optional `expires` is temporary and capped at 180 days |

#### What the request limit counts

`monitoring.max_requests_per_minute` limits openings, not data. Within the last 60 seconds it counts, for one site and everyone who shares the same settings:

| Traffic | What counts as one |
|---|---|
| HTTPS without TLS interception | Each connection, however many requests go through it |
| HTTPS with TLS interception | Each request; the first one uses the connection's own slot |
| Plain HTTP and `/fetch` | Each request, and each redirect that `/fetch` follows |
| Reverse proxy | Nothing, unless `reverse_proxy.profile` is `submit`; then each request |
| WebSocket | The opening request, not the messages |

Ordinary MCP tool calls aren't counted, except calls to an HTTP upstream while a [live-lock contract](#live-lock-runtime-active-set) is active, which count toward the upstream's site. Use `agents.<name>.budget` (Pro) to limit tool calls. MCP resource addresses, A2A URLs and URLs sent to the Scan API, alone or inside text, use the same count.

There is no pacing: the whole allowance can be used at once, and the next request is refused with HTTP 429 until an earlier one is a minute old. A redirect to a site over its limit, or a refused reverse-proxy request, gets HTTP 403. The Scan API answers HTTP 200 with `decision: "deny"` and a finding that names the limit. An accepted configuration reload starts the count again. An inspected HTTPS connection that is already open keeps the settings it opened with, including its limit, until it closes. With TLS interception on, one large web page or package install can need several hundred requests, so set a number that fits that work. The limit is not a control against leaking secrets; scanning does that. Agents on the same settings share it, so one busy agent can use it up for the others.

`unlimited` turns the limit off, and it is what the `balanced`, `audit` and agent presets write. The Helm chart leaves the setting out, so a chart install has 60 unless you set `pipelock.fetch_proxy.monitoring.max_requests_per_minute`. A stuck agent can then send as many otherwise allowed requests as it likes, so set a number if a site charges for requests or limits them. Strict mode refuses to start while this setting is `unlimited`. A strict agent profile that would inherit `unlimited` is refused too, unless it sets its own `rate_limit.max_requests_per_minute`. A profile's `rate_limit` block replaces both limits, so one that leaves that number out has no request limit, even in strict mode. If a Conductor bundle turns strict mode on where the local setting is `unlimited`, the default of 60 applies. Versions that don't know `unlimited` refuse the file.

Raising or removing either per-minute limit on hot reload logs a warning. In strict mode the reload is refused, so apply it with a restart. `pipelock doctor` lists the limits in effect.

Native OAuth clients can generate random `state` and `nonce` values and register an HTTP loopback callback whose port changes between logins (RFC 6749 sections 4.1.1 and 10.12, RFC 8252 sections 7.3 and 8.3, OpenID Connect Core section 3.1.2.1). For an authorization endpoint you trust to handle these parameters as protocol data, configure an exact endpoint grant:

```yaml
fetch_proxy:
  monitoring:
    oauth_authorization_endpoints:
      - host: auth.vendor.example
        path: /oauth/authorize
        reason: Native client authorization-code login
        owner: operator
```

A grant matches HTTPS on the default port and the exact escaped path. Wildcards and host-wide grants aren't accepted. `reason`, `owner`, and `expires` use the same metadata and optional expiry contract as `query_entropy_param_exclusions`. Expired grants lapse; adding or extending one is a reload security downgrade and is refused when the active reload policy requires that. An existing TLS-intercepted connection must satisfy both its original grant and the current policy for each request, so removal also revokes relief on that connection. Reconnect to acquire a newly added grant.

The upstream method must be GET. The request must contain one `response_type=code`, a nonempty `client_id`, an absolute `redirect_uri` without userinfo or a fragment, and either a valid S256 PKCE challenge or a nonempty `state`. Duplicate parameters, malformed query encoding, semicolon separators, empty query components, hybrid response types, and `request`/`request_uri` overrides receive no relief. Only state and nonce query-value entropy is exempted. The existing `max_url_length` bounds the entire request; OAuth doesn't define a universal state or nonce length limit. DLP, query-key entropy, other query values, path/subdomain entropy, rate limits, and data budgets still apply.

The `redirect_uri` must stay on the client's machine: a literal HTTP loopback callback (RFC 8252 section 7.3) or a private-use scheme written as a reverse-order domain name such as `com.vendor.app:/callback` (RFC 8252 section 7.1). The authorization server sends `state` back to `redirect_uri`, even on an error redirect that needs no user (RFC 6749 section 4.1.2.1), and anyone who can register a client there can name a remote callback. So HTTPS callbacks, HTTP callbacks to other hosts, and other schemes receive no grant. Only a literal `http://127.0.0.1`, `http://[::1]`, or `http://localhost` callback descriptor, with a valid optional port, can skip nested-destination checks. RFC 8252 recommends loopback IP literals over localhost. Alternate numeric spellings, IPv4-mapped IPv6, trailing dots, userinfo and encoded authorities receive no relief. Callback path/query entropy and DLP still run, as do destination checks for URLs embedded inside the callback query. The grant never allows Pipelock to fetch a loopback callback as a destination.

This is explicit trust in an endpoint. An agent can put unknown stolen data in `state` or `nonce`; request structure, PKCE and discovered authorization metadata can't prove those values are random. Grant only endpoints whose handling you accept, and keep the list empty otherwise. This policy applies to fetch, forward HTTP, and HTTPS inspected through TLS interception. Encrypted CONNECT passthrough doesn't expose OAuth parameters. WebSocket and MCP protocol messages receive no native authorization URL grant; an MCP client's separate browser authorization request must traverse a supported HTTP path. Fetch and forward redirect preflight can still refuse an actual loopback callback destination. The native client should receive that callback locally.

**Delegated download redirects.** A service that hands out a signed download URL often does it with a redirect: the API answers `302` with a `Location` on a file host, and the signature sits in the query string. The follow-up request is high entropy by design and the URL entropy gate blocks it. `issued_redirect_delegations` lets you declare the service so that exact `Location` is followed:

```yaml
fetch_proxy:
  monitoring:
    issued_redirect_delegations:
      - name: item-downloads
        source:
          hosts: [api.vendor.example]
          methods: [GET]
          path_prefixes: [/v1/items/]
        target_origins: [https://files.vendor.example]
        reason: Item content downloads are issued by the vendor API
        owner: operator
        expires: 2027-06-30
```

This is a trust assertion about the source: you are saying the source only issues URLs the agent should follow. A source that reflects request data into a `Location`, or one an attacker controls, can use the delegation to carry that data in a query value to a listed origin without the entropy check, and Pipelock does not verify a signature in the URL. Keep `source` and `target_origins` as narrow as the service allows. Nothing else in the policy opts a source in, and nothing else in the policy takes the delegation away: `suppress` entries, `request_policy` routes, entropy exclusions and trusted domains neither enable nor disable it.

`source` uses the `request_policy` route grammar (`hosts`, `methods`, literal `path_prefixes`, RE2 `path_patterns`) with stricter rules. Hosts must be exact, at least one method and one path constraint are required, a bare `/` prefix is refused, and `content_types` is not allowed. RE2 patterns can still match every path; the validator does not prove that a pattern narrows the route. Review patterns as operator authorization and prefer an exact anchored path or a narrow literal prefix. A delegation honors the source only over HTTPS on port 443. `target_origins` lists exact `https://host[:port]` origins with no path, wildcard or userinfo. `name` is unique, 1 to 64 characters from `[A-Za-z0-9._-]`, starting with a letter or digit, and `reason` and `owner` are required. `expires` is required and uses the scanner-exception date contract: `YYYY-MM-DD`, the whole UTC day inclusive, lapsing at load with a warning once it has passed, and checked again on every request. There is no maximum horizon, because the entry is a reviewed assertion about a named route and not an incident exemption. An empty or omitted list is off.

A redirect earns relief only when Pipelock itself received it from a request that matched `source`. The status is `301`, `302`, `303`, `307` or `308` ([RFC 9110 section 15.4](https://www.rfc-editor.org/rfc/rfc9110#section-15.4)), with exactly one `Location` value ([RFC 9110, Location](https://www.rfc-editor.org/rfc/rfc9110.html#name-location)) that has no space, control character or backslash and is no longer than `max_url_length`. It resolves against the request URL ([RFC 3986 section 5](https://www.rfc-editor.org/rfc/rfc3986#section-5)) to a listed HTTPS origin. Intercepted HTTPS records the emitted `Location` after a successful server-side header flush, before streaming the body. A matching follow-up or intercepted CONNECT that arrives while the header flush is still in progress waits for its result, then rechecks live permission. Cancellation stops the wait. Pending deliveries have separate capacity with the same 32-session and 3,000-per-session limits, counting each matching delegation scope as one entry; exhaustion aborts the redirect without evicting delivered evidence. A failed flush records nothing; a later body error does not retract an already flushed redirect. This proves a successful server write, not that the remote application consumed the header. Fetch uses the response that produced each hop of its own redirect chain. A body, HTML link, JSON string, `Link` header, `Refresh` header, or a `201`, `202` or `204` `Location` creates no delegated relief.

The relief names one URL. The follow-up request must match the issued one in scheme, canonical host (case, one trailing dot and IDNA spelling folded), effective port, escaped path and the whole query as a multiset. Parameter order may change. Adding, removing, duplicating or altering a name or value, or changing the path, does not match. A fragment is not part of a request. A query with a `;` separator or a malformed escape has no identity and gets no relief. Intercepted HTTPS keeps the evidence per session, with the same identity requirement and folding as the other issuer evidence, so another agent, an unbound self-declared name, or a request the agent composed itself gets nothing. It requires `tls_interception.enabled`, `request_body_scanning.enabled`, `scan_headers` and `issuer_bound_session_cookies`. Fetch keeps no state and needs none of them.

For the matching URL the relief covers only path-segment entropy, query-value entropy and the heuristic subdomain-label entropy finding. Query-key entropy, the structural encoded-label subdomain findings, credential DLP and its core floor, SSRF and DNS checks, allowlists, blocklists, request policy, URL length, rate limits, data budgets, header and body scanning, and `require_receipts` all still apply. When the delegated host needs the subdomain relief, a CONNECT to it is let through only if the destination will be intercepted under both the request's configuration and the live one, for the session the redirect was delivered to. The request inside the tunnel must still match the whole issued URL. A passthrough tunnel is opaque, mints nothing and gets no relief.

Each request needs the delegation to be present, unexpired and unchanged in scope in both the configuration snapshot the connection started with and the live configuration. Removing it, letting it expire, or changing its source, methods, paths or target origins withdraws evidence already learned, including on open connections and sessions. Renaming it or extending its expiry does not. Adding, widening or extending a delegation on reload is a security downgrade and gets the usual reload warning, refused where the policy requires that. Removing or narrowing one is advisory. Evidence is in memory as keyed digests with no raw URLs. It shares the issuer store's bounds of 3,000 entries per session and 32 sessions with least-recently-used eviction, and it does not survive a restart or a reload that disables its prerequisites. An evicted entry returns the URL to ordinary scanning. Evidence is not single-use: the session can request the issued URL again until the entry is evicted or the delegation ends.

Each use writes an `entropy_issuer_query_allow` audit event and a receipt whose advisory extension is `issued_redirect`, with only the destination scheme, host and port as the signed receipt target. Under `flight_recorder.require_receipts` the request is blocked if the allowance cannot be recorded. Unlike the OAuth hops above, this relief does not turn off when `request_body_scanning.content_entropy_action` is `block`, because the delegation is the explicit assertion. Forward HTTP, WebSocket, MCP and reverse proxy traffic mint and use no delegated relief, and stateless `pipelock explain` and policy replay cannot reproduce it.

In strict mode, the allowlist is checked before the blocklist. A host that is on the blocklist but not the allowlist is reported as an allowlist denial first.

**Entropy guidance:**
- English text: 3.5-4.0 bits/char
- Hex/commit hashes: ~4.0
- Measured base64url resource identifiers: 4.93-5.43
- Random/encrypted: ~7.5-8.0

A configured `entropy_threshold` must be greater than 0. Setting it to 0 or a negative value is REFUSED at load rather than silently replaced by the default, because an operator who writes 0 usually means "turn this off" and would otherwise get a fully enabled gate at 4.5 while believing it was disabled. To run without the path-entropy gate, exempt the routes you mean with `path_entropy_exclusions` or `subdomain_entropy_exclusions` instead. Omitting the field takes the default.

The default threshold (4.5) allows typical commit hashes while flagging encrypted blobs. Vendor resource identifiers in URL paths commonly exceed that threshold (the measured base64url range above) and are blocked. Lower it (3.5) for strict mode. For known API routes, prefer a narrow `request_policy` path rule over raising the global threshold.

**What the URL entropy gate measures in protocol-shaped values.** Several protocol-shaped values are measured more precisely, with no configuration needed. These shapes include:

- A query value that is an `http` or `https` URL, such as an OAuth `redirect_uri` or a login `next` link, is percent-decoded and scored part by part: host labels, userinfo, path segments, query keys and values, and the fragment, each with the same length floor and threshold. A URL inside that URL's query is scored the same way, and anything nested deeper is scored as one string. Values in any other scheme, including `data:` and `javascript:`, are scored as one string. A structured callback URL no longer trips the gate as a whole, while a long random token anywhere inside it still does. A block names the part and the parameter's position, for example `high entropy query param at position 1 nested URL path segment`. The parameter name is not repeated. A query value containing ASCII whitespace (space, tab, CR, LF, VT, FF), such as search syntax, is scored with its ASCII punctuation and whitespace removed, or whole when too few letters and digits remain, and then word by word, so dense search operators pass while random text split by spaces still blocks. Unicode whitespace does not split, so values in that scheme are still scored as one string.
- On the request URL's own path, URL addressing punctuation (such as the `:` in Microsoft Graph `items/{id}:/{name}:/content` uploads and OData `name(key='value')` calls) is accounted for before a path segment is blocked; the content itself is still scored as an ordinary path segment. URLs carried inside query values keep full path scoring, and identifiers such as composite site IDs still rely on origin-issued ID relief.
- A `code_challenge` value is not scored when it is exactly 43 unpadded base64url characters (the size of an S256 challenge, RFC 7636) and the same query carries exactly one `code_challenge_method`, which is exactly `S256`, and exactly one `code_challenge`. A missing method, `plain`, a lower-case `s256`, a second method value, or a second `code_challenge` keeps the challenge scored, and so does any `code_challenge` value of another shape. OAuth `state`, `nonce` and `code` get no name-based relief; they pass only as server-issued values, described next.
- A query value that an intercepted HTTPS response issued is not scored when the same trusted agent session sends it back where it was issued. A value counts as issued when a response that was allowed and delivered carried it in a URL on its own HTTPS origin: a string value in a JSON body, a link attribute of an HTML page (`src`, `srcset`, `href`, `poster`, `data-src`, `data-srcset`, `imagesrcset`), or the `Location` header of a 201 Created, 202 Accepted, 204 No Content, or 3xx response. On TLS-intercepted traffic, when `response_scanning.enabled` is on, Pipelock streams an eligible complete response from a host in `response_scanning.exempt_domains` without reading its body, except for declared SVG and event streams, which use their separate checks. For those streamed responses, only the `Location` header issues evidence; JSON values and HTML links do not. A `text/event-stream` response issues no query or path evidence from any host. Relative links resolve against the page URL, or against its first `<base href>` when that names the same scheme, host and port as the page; a base on another origin is ignored and grants nothing to either host. A document in an encoding that does not keep ASCII markup as-is (UTF-16, or a shift-state encoding such as ISO-2022-JP, declared by header or `<meta>`) issues no link at all, because a browser may decode its URLs differently from the bytes Pipelock read. A `srcset` is read as the HTML specification reads it, so a comma inside a candidate URL belongs to the URL. The later request must go to that scheme, host, port and path, under the same parameter name, with the exact value; a page linking to another host issues nothing for that host, and nothing is exempted by parameter name. A path works the same way: when an HTML page, JSON body or a Location header on a 201, 202, 204 or 3xx response from an origin links to an exact path on that same origin, path-segment entropy is not scored for a later request to that exact path (a bundler asset such as a hashed image file name), but a longer path, another host, another port, or another session is. The evidence is capped per agent session as the issuer-bound cookie store is, a page past 4 MiB issues links only from its first 4 MiB, and an evicted entry returns to ordinary scoring. A hostile origin can therefore have the agent request high-entropy URLs on that origin, which tells the origin only what it already holds; the agent chooses among the links the origin issued, at most 256 query values and, counted separately, 256 exact paths per response, and cannot compose a new value for that origin or issue one for another. This takes effect only with `tls_interception.enabled`, request body and header scanning, `request_body_scanning.issuer_bound_session_cookies` and an operator-established agent identity (see below), and the evidence is held in memory, so a restart, or a reload that turns a prerequisite off, forgets it. Plain-HTTP forward proxying and `/fetch` hold no evidence from response contents.

Delivered CSS and JavaScript responses also contribute same-origin resource evidence. CSS `url()` and `@import` references use the CSS lexer. Scripts contribute exact, unescaped absolute, root-relative and dot-relative URL bytes between single or double quotes. Dot-relative URLs (`./` and `../`) resolve against the script URL and take priority within the existing response budget. Bare module specifiers need browser import-map context and issue no evidence. This observes bytes the issuer already possesses, including bytes in inert script text. It does not evaluate JavaScript, decode string escapes, expand templates, infer computed URLs, or delegate to another origin. Unsupported encodings and responses beyond the parser limits issue no references. The existing session, origin, path and query-value bindings and full rescan still apply.

A delivered HTML page or stylesheet may also declare a resource on another origin, so an ordinary page that loads its scripts, styles and images from a CDN does not trip the path entropy gate on the CDN's hashed paths. This is an explicit trust rule, not a list of sites, and it is narrow:

- The declaring exchange must have been fully enforced and clean: `enforce` on, response scanning applied (not a `response_scanning.exempt_domains` host, not a streamed or scan-exempt response), the response allowed and fully written, and no audit or warn downgrade on that exchange's own request or response, including URL, header, body, cross-request and request-policy findings. An exchange that policy would only have warned about declares nothing.
- Only typed declarations count: `script src` (classic or module JavaScript), `link href` for `stylesheet`, `modulepreload` and `icon`, and for `preload` with `as` of `script`, `style`, `image` or `font` (an image preload with `imagesrcset` declares its candidates), `img src` and `srcset`, and `source srcset` inside `picture`; and CSS `url()` and `@import`. Anchors, forms, frames, `embed`, `object`, `prefetch`, `preconnect`, media elements (`video`, `audio` and their `source`), JSON, redirects and any URL a script computes or merely contains declare nothing. A script's quoted literals remain same-origin knowledge only.
- The declared target is an exact `https` scheme, host, port and escaped path. A later request for it from the same trusted caller skips the path entropy score only if it is a GET or HEAD with no body, judged from the request the server parsed: a zero or absent length and no transfer coding. The query a reference carried is never kept, so a query on that URL keeps its full entropy gate even when the page's reference included it. DLP, SSRF, the blocklist, query and nested-destination checks, subdomain entropy, rate limits and data budgets, and the configured action for each, all still apply.
- The permission does not pass on. A resource reached only through such a declaration, and anything it names in turn, can extend the same-origin knowledge of its own origin, and that knowledge relieves path entropy only for the same bodyless GET or HEAD. It never declares a resource on a third origin, and a redirect to another origin declares nothing. A stylesheet on one CDN that names a font on another CDN therefore leaves that font under ordinary scoring. Derived responses issue no query-value, object-ID, page-origin, OAuth callback or redirect-delegation evidence. An independently reached response on the resource's origin can establish root paths there, even if another origin also declared them.
- Retention is the issuer evidence's: no time limit, at most 3,000 declared paths and 3,000 derived paths per caller, 256 declarations per response (late same-origin files included), the 32-session least-recently-used cap, and a fresh start when a reload disables a prerequisite. Evicted or lost evidence returns the path to ordinary scoring. The allowance writes an `entropy_issuer_query_allow` receipt whose extension is `declared_resource_path`; the receipt target carries no query.

The same rule covers files on the page's own origin that its link evidence misses. One response records at most 256 links, so a long page can use them up before the markup declares all its images. When an HTML page has 256 or more links, the files it declares on its own origin whose path the entropy gate would refuse get the same allowance, under the same declaring, request and retention conditions. Files on other origins use the 256 declarations first, and a file among the recorded links never takes the place of a later one. A caller keeps at most 3,000 of these files, counted apart from the declared and derived paths. Because the page's own origin declared the file, its response counts like the response to any link on that page, unless another origin or a response reached through such a declaration also named the file. Pipelock looks at no more than the page's first 3,000 distinct declared files on its own origin that those links don't cover.

The accepted cost: a page that echoes data it received from the agent can place that data in the path of a resource it declares, and the destination then receives it. Known credentials and the other scanners still apply, but a transformed or partial echo is not caught by exact-token history. The rule says nothing about computed URLs (challenge or API endpoints a script builds), which keep the ordinary gate.

- An `application/xhtml+xml` response issues no HTML-link evidence because browsers parse it as XML. A `Referer` or `Origin` named in `Connection` cannot support page-origin entropy relief: the proxy strips that hop-by-hop header before forwarding.
- A URL path segment that is an object ID the destination origin introduced is not scored when TLS interception, request-body scanning, header scanning and `issuer_bound_session_cookies` are enabled, and the request's resolved actor grade is `bound` or `config-default`. `unknown`, `self-declared` and `matched` callers receive no learned-ID allowance and cannot add send history or taint a trusted caller's bucket. A declared header does not inherit learned-ID authority from the default identity's detection-state projection. Evidence uses the existing trusted agent-and-client-address session key; distinct bound agents sharing an address stay separate. A configured default is an operator-assigned identity for callers using that listener, not proof that individual processes sharing it are distinct. See [identity diagnostics](identity-diagnostics.md) to inspect the grade a running listener resolves for a request.
  - An allowed, delivered JSON response must carry the ID as a string value, not an object key. The scheme, host and port bind its later use. Only exact segments of 16 to 512 characters from the literal path-segment characters of RFC 3986 sections 2.2 and 3.3 (`[A-Za-z0-9._~-]` plus ``!$&'()*+,;=:@``) qualify, and the value must contain at least one word of 16 or more of `[A-Za-z0-9._~=+-]` that the host introduced before the caller sent it; an ID made only of shorter fields stays scored. Other high-entropy segments and query values remain scored; DLP and other checks stay active. Each allowance writes an `entropy_issuer_query_allow` receipt naming `server_issued_id`.
  - Lookup also recognizes one trailing colon as a path-addressing delimiter: `/items/{issued-id}:/folder/report.txt:/content`. This follows the documented [relative path addressing](https://learn.microsoft.com/en-us/graph/onedrive-addressing-driveitems) and [content upload](https://learn.microsoft.com/en-us/graph/api/driveitem-put-content) forms. Only the exact issued ID and its delimiter receive relief; every filename and other segment remains scored. A second trailing colon or content attached after the colon receives no ID allowance; a colon inside an exact issued ID is part of that ID. Standard URL percent encoding is decoded once before segment lookup; another encoding layer receives no additional decoding for this allowance. This doesn't enable ID learning or relief on `/fetch`, plain-HTTP forward requests, or encrypted CONNECT passthrough.
  - A string the same trusted caller sent first to the host, over any scheme or port, in a path, query, header, cookie, URL userinfo, form field or request body cannot count as an introduction. Raw, URL-decoded and JSON-decoded forms count, including JSON text nested in those fields. `/fetch` URLs, plain-HTTP forward requests and requests the [reverse proxy](#reverse-proxy) forwards count too; the reverse proxy records the rewritten upstream URL, headers and buffered body, signed or not, before sending. When a request first sends a word as part of an exact, currently allowed path ID, history remembers that the host introduced it first. This does not add history entries at response time or upgrade a word the caller sent first, even when that word later appears inside another issued ID. A tunnel, stream or request in flight across any reload records into the same history. Another identity's sends do not revoke this caller's evidence. This is a per-caller reflection check, not a claim that an ID is absent from every other caller's traffic. A value the origin transforms before returning is not recognized as sent.
  - An unread outgoing body, more than 4,096 tokens in one request, more than 8,192 distinct sent tokens to one destination, a WebSocket stream whose frames aren't recorded token by token, a reverse-proxy request asking to upgrade its connection, or an opaque CONNECT tunnel to a `tls_interception.passthrough_domains` host permanently freezes new ID learning for that caller and destination hostname across schemes and ports. Tunnels and WebSocket streams report the `stream` cause, and each frozen destination uses one of the caller/destination buckets below. Later removing a host from `tls_interception.passthrough_domains` doesn't reopen its learning. Known exact IDs stay usable. Other destinations and callers keep learning. If the destination is unknown, learning freezes for the whole caller, including destinations contacted later. Unknown callers cannot freeze a trusted caller's history. Destination scoping removes the previous coarse safeguard against unrecorded sends to another host; it does not provide cross-service data provenance.
  - History is retained independently of query-evidence cache eviction. The store retains at most 4,096 callers and 4,096 caller/destination buckets in total. The first capacity refusal permanently closes admission of new buckets; existing destinations keep their state. At 131,072 total sent digests, only the destination requiring another digest freezes. A frozen bucket releases its digests and retains a permanent refusal to learn. Neither negative evidence nor refusal state is evicted, expired, or reset automatically. One caller can consume the aggregate digest budget across destinations; there is no additional per-caller quota. Only a restart clears history, and a restart also clears every known ID. Disabling `issuer_bound_session_cookies` or another prerequisite discards every known ID but keeps history, freezes and capacity latches; re-enabling starts new IDs on that retained history. Enabled reloads preserve both.
  - IDs have no timed expiry. Each caller retains at most 3,000 exact IDs. Use or redelivery refreshes retention. At capacity, learning evicts the least recently used ID only from a destination still able to learn; frozen destinations' proofs stay pinned. If every proof is pinned, new IDs receive no allowance. An evicted ID returns to ordinary scoring. A fresh listing through interception can restore a previously used ID while its destination still has complete, server-first history. It cannot restore a caller-first reflection or create new authority after learning freezes. After a restart or a reload that disables a prerequisite, obtain the listing before sending stored IDs. Finite history cannot support unlimited new-ID learning: rotating headers and frequently changing tokens can exhaust a busy destination's own budget.
  - `pipelock_issuer_id_blocks_total{scope="destination"}` counts newly frozen destinations, `scope="session"` retains its caller-wide meaning for unknown-destination failures, and `scope="capacity"` counts the transition to refusing new buckets. Audit warnings coalesce history-loss logs and report capacity once per store lifetime. Neither sink includes identities, addresses, hosts or IDs.
- A query value that is exactly the base64 encoding of the origin of the request's own `Referer` or `Origin` header is not scored, in a TLS-intercepted request that meets the prerequisites above, including an operator-established agent identity (`default_agent_identity`, a bound listener, or `source_cidrs`), but only when that origin served the same agent session an HTML document (`text/html` or `application/xhtml+xml`) through an intercepted, delivered response. A captcha frame sends the embedding page's origin this way, and the embedding page was loaded through the proxy. Those headers are written by the agent, so on their own they admit nothing: an origin the session never received a document from, one served to a different session, or one whose record was evicted keeps the value scored. The document record is held per session, keyed by that operator-established identity: with no such identity, or an identity the agent only declared through a header or `?agent=`, nothing is recorded and the value stays scored, and with an unbound `default_agent_identity` every header-carrying request shares the default identity's record, so sessions are not isolated from each other. It lives in the same bounded, in-memory store as the issued values (3,000 origins per session, 32 sessions, least recently used evicted first). Only an origin is accepted (scheme, host and optional port, with the default port spelled either way); a path, a second header, userinfo, a different origin, or non-canonical base64 keeps the value scored. The parameter name is not consulted. What this buys a hostile agent: it can only skip the entropy gate for the origins of documents it actually received (at most one choice per such origin, spelled in a few base64 forms), and the destination already receives the same origin in the `Referer` or `Origin` header it must send. It cannot compose a value, and an origin it made up carries no relief.
- Cross-host query-value relief applies only to the two redirects of the OAuth authorization-code flow (RFC 6749 section 4.1), each carrying values the redirecting server issued. An authorization request here is a query carrying, each exactly once, a `response_type` that includes `code`, a `client_id`, and an `https` `redirect_uri` with no fragment. First, when the client's delivered redirect sends the browser to an authorization request on another host and that request's `redirect_uri` is on the client's own origin, its `state` and `nonce` values are issued for that authorization endpoint. Second, when the session's allowed authorization request declared a `redirect_uri` to the authorization server and a later delivered redirect from that same server origin points at exactly that `redirect_uri` origin and path, its `code`, `state` and `iss` values (RFC 9207) are issued for the callback. No other parameter on either redirect crosses hosts, so a value under any other name keeps the ordinary gate. A link in a response body never crosses hosts, and an authorization URL a single-page app builds in script issues nothing, so its `state` and `nonce` keep the ordinary gate. The relief ends at the query entropy gate: DLP, SSRF, blocklists, path (beyond a path the same origin linked to) and subdomain entropy, rate limits and data budgets still apply to the callback. Each allowance writes an `entropy_issuer_query_allow` audit event and a receipt whose extension names the rule: `observed_issuer`, `declared_oauth_redirect`, `page_origin_echo` for the page-origin value above, or `declared_resource_path` for a resource another origin's page declared or a late file the page's own origin declared. A flow that does not put `redirect_uri` in the authorization request's query, such as a pushed authorization request (RFC 9126), a signed request object, or an authorization request sent as a POST, declares nothing and keeps the ordinary gate; for those, use an exact `query_entropy_param_exclusions` entry. With `request_body_scanning.content_entropy_action: block`, neither cross-host hop applies, including to values recorded before a reload turned it on, because a server that echoes request-body data into a redirect would otherwise carry that data past the block; use exact `query_entropy_param_exclusions` entries for sign-in callbacks in that mode.
- A query value can replay a whole query string the same trusted session already sent to the same origin. Pipelock remembers the raw query only after that outbound request receives an upstream response, including a redirect response. A Location alone, a proxy refusal, or a write without a response adds no evidence. One decoded value can receive entropy relief per request. It must match the original query byte for byte, including parameter order and percent-escape spelling. Scheme, host and effective port must match. DLP still scans the request, including joined views, and path, query key and subdomain entropy still apply. The same issuer prerequisites apply to intercepted HTTPS and forward HTTP, so forward HTTP keeps scoring replayed values when TLS interception is disabled. Pipelock stores only keyed digests in memory, up to 256 queries per session and 32 sessions. It evicts the least recently used entries, preserves evidence across reloads that keep the prerequisites and identity settings, and clears it on restart or when those settings change. The audit event and receipt layer are `entropy_issuer_query_replay_allow`. The receipt extension is `exact_query_replay`.

- URL DLP also scans views that join separate components, so a credential split across parameters is still found: the ordered concatenation of every query value (with its decoded and noise-stripped forms), a bounded search over ordered subsets of those values, and the noise-stripped path joined to the query. Two unrelated values the destination issued can join into something that passes a checksum, such as adjacent numeric record IDs reading as a Luhn-valid card number. When an intercepted HTTPS request's exact URL (same HTTPS origin, with the escaped path and raw query matched byte for byte) is one that origin served to the same session in a link or redirect, the joining views, the subset search and the path-to-query view are skipped for that request. Values the origin served in separate links cannot be recombined: reordering the pairs, adding or duplicating one, re-encoding a value, or combining values from two links is a different URL and keeps every joined view. Exact-URL relief does not stop an origin from learning which of its own served URLs the agent chose: link selection is a covert channel the joined DLP views cannot close. Each value is still scanned on its own, and the core DLP floor, canary tokens, environment and secrets-file leak detection, path and hostname views still apply. This relief needs the same prerequisites as the rest of the issuer evidence and ends when a reload disables one of them. When this relief turns a DLP block into an allow, Pipelock writes a `dlp_issuer_joined_view_allow` audit event naming only the surface and destination host, and a receipt under the same label with the `issued_joined_view` extension. It is not recorded as a query entropy allowance.
- When script constructs a same-origin HTTPS navigation URL from record IDs the origin served (so the exact URL was never served as a link or redirect), two adjacent or interleaved numeric IDs can still join into a Luhn-valid card number. For the built-in Luhn `Credit Card Number` rule only—never IBAN, operator-configured patterns, credentials, the core DLP floor, canary tokens, or environment and secrets-file leak detection—and on the raw `query_concat`, `query_subsequence`, and query-only spans of `path_query_concat` views only (never decoded views, noise-stripped views, spans consuming any path byte across the path-to-query seam, single-value views, or queries that `url.ParseQuery` rejects), Pipelock relieves an individual matched span when every query value contributing to that span is a whole pure-ASCII-digit value of 8 to 14 digits (`^[0-9]{8,14}$`, so at most two operands for any 15-19 digit card) and every contributing value is active in the session's server-first numeric store for that exact HTTPS browser origin (preserving any trailing dot). Relief is strictly per-span and keeps scanning the rest of the view, so an unissued split card or any other secret in the same query still blocks. Values are minted as maximal non-digit-bounded 8-14 digit runs (longer runs are never sliced) from delivered, clean-scanned, non-derived same-origin HTTPS HTML (body text, attributes, and inline script in ASCII-transparent encodings, up to 4 MiB) and JSON (string and number values, not object keys), capped at 256 minted values per response and 256 active values per origin (LRU within the 3,000-entry per-session cap). This requires the issuer prerequisites above plus a trusted actor grade (`bound` or `config-default`, matching server-issued object IDs; `unknown`, `self-declared`, and `matched` callers receive no relief and cannot mutate history). A separate bounded numeric sent-history ledger records 8-14 digit tokens from every outbound proxy path with its own independent budget (never freezing `server_issued_id` learning); agent-first values never become issued, and missing or frozen history fails closed. Reloads that keep prerequisites and identity settings preserve numeric evidence; changing identity settings revokes open tunnels until they reconnect, and disabling a prerequisite discards active numeric evidence and starts fresh on re-enable while keeping sent history. When this relief turns a DLP block into an allow, Pipelock writes a `dlp_issuer_numeric_card_join_allow` audit event naming only the surface and destination host, and a receipt under the same label with the `issued_numeric_card_join` extension (honoring `flight_recorder.require_receipts`). Residual risks: (1) an agent can still choose which of up to 256 active server-issued 8-14 digit values per origin to combine, a bounded selection channel; (2) numeric evidence is keyed by exact HTTPS origin rather than URL path, so a multi-tenant same-origin host shares minted 8-14 digit values across paths; (3) callers sharing `default_agent_identity` without per-caller isolation share one numeric evidence and sent-history bucket; and (4) cross-request fragment reassembly (`cross_request_detection`) runs independently and may still flag or block numeric values across requests.
- Issuer evidence belongs to an evidence window, not to one configuration snapshot. A reload that keeps every issuer prerequisite on and leaves the default identity and agent bindings unchanged carries the window forward, so an intercepted tunnel opened before the reload keeps its relief. A reload that disables a prerequisite, or changes the default identity or a CIDR or listener binding, makes tunnels opened earlier stale until they reconnect, and re-enabling starts an empty window.
- A path segment ending in `.js`, `.mjs`, `.css`, `.woff2` or `.map` (including a source map such as `.js.map`) has a dot-delimited trailing build-hash token of one to eight characters from `[A-Za-z0-9_-]` left out of its score, so `ChunkVendorsMap-webpack.Dk3mN8pQ.js` is scored on `ChunkVendorsMap-webpack`. A hyphen-delimited hash is also left out when it contains one to eight hexadecimal characters, or exactly eight URL-safe base64 characters, and follows a non-empty stem. The eight-character form follows [Rollup's default chunk naming](https://rollupjs.org/configuration-options/#output-chunkfilenames) and [hash alphabet](https://rollupjs.org/configuration-options/#output-hashcharacters); hyphens within that hash are accepted. For example, `ApplicationSettings-Nr9Qw7Er.js` is scored on `ApplicationSettings`. This is a bounded filename heuristic, not proof that the suffix is a hash: it leaves up to eight characters of each matching path segment unscored on any destination, and a path can hold several such segments. The stem, other path segments, and query values remain scored; DLP and other URL checks still apply. Longer delimiter-free tokens aren't partly trimmed, the extension match is case-sensitive, and a name that is all hash is scored whole.
- A DNS-over-HTTPS request (RFC 8484), either a GET whose only query parameter is `dns` carrying unpadded base64url or a POST with media type `application/dns-message`, is parsed as a DNS message when it parses strictly: every name, record payload, EDNS option and fixed-width field is checked by DLP and, on the GET form, the URL entropy gate, first piece by piece and then as one joined view, so data split across many short labels is still measured. In a POST, the pieces go through request-body DLP and the request-body content-entropy detector (`request_body_scanning.content_entropy_*`, default action `warn`) instead of the URL gate; the POST path needs `request_body_scanning.enabled`, and TLS interception for HTTPS. DNS labels are compared case-insensitively. A message that does not parse strictly, including a trailing byte, a padded or duplicated `dns` value, or a query containing `;`, keeps the whole-value check. The message's pieces go through the same DLP pipeline as the rest of the request, so suppressions and credential-audience rules apply, and a critical credential match blocks even when request-body DLP or the content-entropy detector is set to warn.

For example, enable the forward proxy to inspect a GET DoH request sent through Pipelock:

```yaml
forward_proxy:
  enabled: true
request_body_scanning:
  enabled: true
  content_entropy_enabled: true
  content_entropy_action: block
```

A high-entropy message can be reported as `high entropy query param at position 1 DNS message`. Request-body scanning and content-entropy blocking cover POST DoH bodies over HTTP. For HTTPS DoH, also enable TLS interception and install its CA for the client; otherwise the encrypted body is not visible to the scanner. A base32-encoded nested URL may be blocked earlier by query entropy, before the nested-destination check reports its verdict. To test nested-destination behavior specifically, use a value that stays below the query-entropy threshold or configure a narrow `query_entropy_param_exclusions` entry for that endpoint and parameter.

For a benign GET example, `https://resolver.vendor.example/dns-query?dns=AAABAAABAAAAAAAAA3d3dwdleGFtcGxlBHRlc3QAAAEAAQ` encodes a query for `www.example.test`. Use a resolver you operate or trust when testing; the example hostname is reserved and does not resolve publicly.

If a paging token or an upload URL returned in a response (for example, the blob-upload `Location` a container registry returns during `docker push`) is blocked by query entropy, the issuer-bound allowance requires `tls_interception.enabled`, `request_body_scanning.enabled`, `request_body_scanning.scan_headers: true`, `request_body_scanning.issuer_bound_session_cookies: true`, and an operator-established agent identity (`default_agent_identity`, a bound listener, or `source_cidrs`). Without those prerequisites, use an exact `query_entropy_param_exclusions` entry only when that parameter is governed by a known endpoint contract. An exclusion path may end in one slash (`/_next/image/`); the request path is matched exactly, so `/_next/image` and `/_next/image/` are different endpoints.

**Subdomain entropy exclusions** skip subdomain and path entropy checks for specific domains, but query parameter entropy is still checked. Defaults cover package/object hosts that use hash-like routing paths (`files.pythonhosted.org`, `pypi.org`, `objects.githubusercontent.com`). This is also useful for APIs that embed tokens in URL paths (e.g., Telegram bot API). Supports wildcard matching (`*.example.com`).

```yaml
fetch_proxy:
  monitoring:
    subdomain_entropy_exclusions:
      - "api.telegram.org"
```

**Path entropy exclusions** apply only to the URL-path entropy gate. An operator entry with a host and a literal path prefix skips path entropy for the entire matching path. Subdomain entropy, query entropy, query-key entropy, DLP, SSRF, rate limits and data budgets still apply to the same request.

Reach for this instead of `subdomain_entropy_exclusions` when a path false positive is the problem. That list is host-wide AND governs both the path and subdomain gates, so using it to fix a path block silently gives up subdomain-entropy detection for that host as well.

A `request_policy` route also suppresses path entropy, on exactly the paths it names, whenever it declares both an explicit host and path constraints. That is the right tool when you already govern the host's paths, because the exemption then follows rules you are enforcing anyway. Use `path_entropy_exclusions` when you want the one route quiet without adopting that enforcement rail.

The expiry is checked when the configuration loads. To see the 180-day limit refuse an entry, generate a date 181 days ahead and validate a complete temporary config:

```bash
tmp_config=$(mktemp)
trap 'rm -f "$tmp_config"' EXIT
expiry=$(date -u -d '+181 days' +%F)
cat >"$tmp_config" <<EOF
fetch_proxy:
  monitoring:
    path_entropy_exclusions:
      - host: docs.vendor.example
        path_prefix: /document/d/
        reason: local validation
        owner: operator
        expires: "$expiry"
EOF
pipelock check --config "$tmp_config"
```

The check reports that `expires` exceeds the maximum temporary horizon of 180 days. Replace the generated date with a future date no more than 180 days ahead for a valid entry.

```yaml template (date-substitution required)
fetch_proxy:
  monitoring:
    path_entropy_exclusions:
      - host: docs.vendor.example      # exact host, or *.vendor.example
        path_prefix: /document/d/      # literal prefix of the normalized path
        reason: service-issued document identifier
        owner: platform
        expires: "<date within 180 days>" # optional; replace with a future date within the temporary window
```

An entry asserts that on that exact route the opaque segment is a service-issued resource identifier. It is a policy assertion rather than a classifier, and it does not make the route safe: before exempting one, confirm an agent cannot place a chosen opaque segment there and later read that value back, because such a route can carry data out. An omitted scheme matches HTTPS. Set `scheme: http` only for a cleartext route; that entry matches the cleartext URL only, and anyone on the network path can read it. An https entry matches the HTTPS URL only. An entry with no host, no path prefix, or the bare root prefix `/` is refused at load rather than treated as a wildcard, because each of those three would exempt far more than one route. The prefix must be a canonical path: an encoded slash or backslash, a query or fragment delimiter in either literal or percent-encoded form, a wildcard, a dot segment, and a traversal segment are all refused. Matching compares the prefix against the request's escaped path, so a request that spells the route differently, such as `/document%2Fd/`, is a different route and stays subject to path entropy. **End `path_prefix` with `/` when the prefix ends at a segment boundary.** The prefix is matched literally, so `/document/d` also exempts `/document/de`, `/document/detail`, and every other path starting with those characters, while `/document/d/` does not. Dropping one character widens the exemption. `reason` and `owner` are governance metadata. When supplied, `expires` ends the exemption after that UTC date and changes the policy hash a receipt carries. It is a temporary incident control and may be at most 180 days ahead; shorten it, or use an exact `request_policy` route for a permanent governed path. Editing governance metadata does not change the policy hash a receipt carries.

**Shipped defaults.** Ten vendor routes ship enabled. Five Google routes skip one editor ID. Four Microsoft Graph routes skip a validated item ID, and two of those also skip a validated drive ID. These ID rules apply only on the listed HTTPS host at its default port. Every other segment keeps the ordinary path entropy check. The last route covers Cloudflare challenges. Turnstile and the managed challenge load from `challenges.cloudflare.com` and put per-challenge tokens in path segments under the reserved `/cdn-cgi/` path, so without it a browser workload loops on the bot check of every Cloudflare-fronted site. The host is Cloudflare's own, so a value placed in that path reaches Cloudflare rather than a site the agent chose, and the same path on any other host stays subject to path entropy.

```yaml
- host: docs.google.com
  path_prefix: /document/d/
  google_editor_id: true
- host: docs.google.com
  path_prefix: /spreadsheets/d/
  google_editor_id: true
- host: docs.google.com
  path_prefix: /presentation/d/
  google_editor_id: true
- host: docs.google.com
  path_prefix: /forms/d/e/
  google_editor_id: true
- host: drive.google.com
  path_prefix: /file/d/
  google_editor_id: true
- host: graph.microsoft.com
  path_prefix: /v1.0/drives/
  graph_drive_id: true
  graph_item_id: true
- host: graph.microsoft.com
  path_prefix: /beta/drives/
  graph_drive_id: true
  graph_item_id: true
- host: graph.microsoft.com
  path_prefix: /v1.0/me/drive/items/
  graph_item_id: true
- host: graph.microsoft.com
  path_prefix: /beta/me/drive/items/
  graph_item_id: true
- host: challenges.cloudflare.com
  path_prefix: /cdn-cgi/challenge-platform/
```

Docs, Sheets and Slides use the segment after `/d/` for editor links and the segment after `/d/e/` for published links. Forms uses the segment after `/forms/d/e/` and Drive uses the segment after `/file/d/`. These routes now also accept the multi-account form with `/u/<digits>/` before `d/`. Those links previously had their IDs scored for path entropy. The numeric account segment itself remains subject to scanning.

Google describes Drive file IDs as opaque. Pipelock matches the route and one nonempty segment, without requiring a particular ID length or alphabet. Encoded path separators in the ID keep it subject to path entropy. A client that can choose the contents of the ID segment can still send those contents to the listed Google host. DLP and the other URL checks still apply.

On the two Graph routes with `graph_drive_id: true`, the decoded segment immediately after `/drives/` must match `b!` followed by exactly 64 base64url characters, as in [Get drive, example 2](https://learn.microsoft.com/graph/api/drive-get?view=graph-rest-beta). The item rule on these routes requires a valid drive ID followed immediately by `/items/`. An entry with `graph_drive_id` must also set `graph_item_id`, so every entry for a drive route skips the same segments in any order.

On all four [Graph item routes](https://learn.microsoft.com/graph/api/driveitem-get), `graph_item_id: true` skips only the ID immediately after `/items/` if it decodes once to `01` followed by exactly 32 uppercase base32 characters (`A-Z` or `2-7`). This conservative check covers an observed format. It cannot verify that Microsoft issued the ID. Relative paths after `:/`, folder names, filenames and query values still undergo their usual checks. The rule applies to all HTTP methods. DLP and SSRF checks still run on the original request.

Each ID flag is valid only on its listed HTTPS routes. An entry with all ID flags omitted, false or null keeps literal prefix behavior. Your own entries are applied alongside the shipped routes. Set `path_entropy_exclusions: []` to disable the shipped routes.

**Query entropy parameter exclusions** skip only the raw query-value entropy gate for one exact HTTPS endpoint and one exact parameter key. Subdomain entropy, path entropy, query-key entropy, adjacent parameters, DLP, SSRF, rate limits, and data budgets still apply. Use this first when a structured query language or endpoint contract creates a false positive in one parameter.

```yaml template (date-substitution required)
fetch_proxy:
  monitoring:
    query_entropy_param_exclusions:
      - scheme: https
        host: api.vendor.example
        path: /v1/search/recent
        param: query
        reason: structured search grammar can contain dense operators
        owner: platform-security
        expires: "<date within 180 days>" # optional; replace with a future date within the temporary window
```

The endpoint-parameter matcher is intentionally strict: empty `scheme` defaults
to `https`, `host` is an exact DNS hostname without a port or wildcard, `path`
must match the URL's canonical escaped path exactly, and the raw query string
must contain exactly one key that decodes to `param`. That key may arrive
percent-encoded, as in an OData continuation link that sends `%24skiptoken`
for `$skiptoken`; a second key decoding to the same name, in any spelling,
refuses the exclusion.

An optional `expires` here is a temporary incident control and may be at most 180 days ahead. Shorten it when the endpoint is repaired; if the parameter contract is permanent, govern the endpoint with an exact `request_policy` route instead.

**Query entropy exclusions** skip only the query-string entropy gate for specific
hosts. They are broader than endpoint-parameter exclusions and should be reserved
for hosts whose query strings legitimately carry high-entropy opaque values
across many paths or parameters. Supports exact-host and `*.example.com`
wildcard matching rules.

```yaml
fetch_proxy:
  monitoring:
    query_entropy_exclusions:
      - "provider.example"
```

**Nested URL destination scanning** treats an `http`/`https` URL in a query
parameter as a destination of its own. After iterative percent-decoding, a
value that parses as an absolute `http`/`https` URL with a hostname is run
through the same allowlist, blocklist, and SSRF checks as the outer host.
The check is one level deep: a nested URL that itself contains a nested URL
is not expanded. Relative paths, bare words, `mailto:` values, and `data:`
values are ignored, because none of them names an `http` or `https` destination.
There is no cap on how many query components are examined; parsing and literal-IP
checks need no I/O and are bounded by the URL length limit. Every nested DNS lookup a
request needs shares one resolution budget equal to the single-lookup SSRF ceiling, and
exhausting that budget refuses the request rather than forwarding it with nested
destinations unverified. Both query keys and values are examined, in raw form, after
percent-decoding, and through the same hex, base64, and base32 layers DLP applies; a
scheme-relative `//host/...` value is evaluated as an https destination.

CONNECT is out of scope: the CONNECT handler scans a synthetic `https://host/`
URL with no query string, so nested query destinations never appear on that
surface. Fetch, forward absolute-URI, TLS intercept, redirect follow, WebSocket
(the `/ws?url=...` handler passes the caller-supplied URL to `Scan`), and
reverse-proxy submit profile all call `Scan` on the real URL and inherit the
check.

```yaml
fetch_proxy:
  monitoring:
    scan_nested_urls: true
```

**Path entropy and governed API routes.** Path entropy is *also* skipped
automatically on any path you already govern with a [`request_policy`](#request-policy)
route that names **both** a host **and** path constraints (`path_patterns` or
`path_prefixes`). The reasoning: if you wrote explicit path rules for a host, the
blunt entropy heuristic is redundant on those exact paths, and it otherwise
false-positives on legitimate high-entropy REST resource ids (an opaque id
segment in `/v1/messages/{id}` reads as a "high entropy path segment"). This is
the recommended way to run an agent against a TLS-intercepted REST API whose URLs
carry opaque ids.

This exemption is deliberately narrow:

- It is **path-only**. Subdomain entropy, query entropy, DLP, and SSRF stay fully
  active on the same request.
- It applies **only to paths your route matches**. Other paths on the same host
  still get path entropy.
- A route with **no host**, or with **no path constraints**, never exempts
  anything (a hostless route would otherwise match every host).
- Shadow rules never exempt, because they do not enforce `request_policy`.

> **Operator note:** the skip covers exactly the paths your route patterns match.
> If your agent calls API paths your `request_policy` route does not cover, widen
> the route's `path_patterns`/`path_prefixes` to include them (or add the host to
> `subdomain_entropy_exclusions`), otherwise those paths still get path entropy.

## Forward Proxy

Standard HTTP CONNECT tunneling. Agents set `HTTPS_PROXY=http://127.0.0.1:8888`, and HTTP clients that honor proxy settings flow through pipelock. Pair this with containment, sandboxing, or deployment policy when non-cooperative tools are in scope.

```yaml
forward_proxy:
  enabled: false                # Requires restart to change
  max_tunnel_seconds: 300
  idle_timeout_seconds: 120
  sni_verification: true        # Verify the TLS SNI name belongs to the CONNECT target
  sni_require_tls: false        # Security profiles set true
  redirect_websocket_hosts: []  # Redirect WS hosts to /ws proxy
  connect_ports: []             # Empty admits any port; e.g. [443]
```

| Field | Default | Restart? | Description |
|-------|---------|----------|-------------|
| `enabled` | `false` | **Yes** | Enable CONNECT tunnel proxy |
| `max_tunnel_seconds` | `300` | No | CONNECT setup/dial deadline before the tunnel is established |
| `idle_timeout_seconds` | `120` | No | Kill established tunnels after this much inactivity |
| `sni_verification` | `true` | **To disable while `sni_require_tls` is on** | Verify TLS ClientHello SNI matches the CONNECT target hostname. When the target is an IP address, the named host has to pass policy and resolve to that address; see [Tunnels to an IP address](#tunnels-to-an-ip-address). Blocks domain fronting (MITRE T1090.004). Set to `false` to disable. |
| `sni_require_tls` | `false` | **To disable** | Require the tunnel to begin with a TLS ClientHello carrying SNI. Enabling it hot-reloads; **disabling it at runtime is rejected as a security downgrade** (restart to disable), because dropping it re-opens an unscanned opaque tunnel. Official security profiles enable it. This prevents raw/no-SNI protocol smuggling but does not decrypt or scan the tunnel body. Requires `sni_verification: true`. |
| `connect_ports` | `[]` (any port) | **To widen in strict mode or under a required contract** | TCP ports a CONNECT tunnel may open. A tunnel to any other port is refused with HTTP 403 and `connect_port_not_allowed` before DNS, scanning or dial, so the upstream never sees the connection attempt. Applies in audit mode too, like `sni_require_tls`. Entries are 1 to 65535 with no duplicates; order doesn't matter. Removing ports hot-reloads for new tunnels; tunnels already open keep relaying until they close. Adding a port or clearing the list warns and applies in `balanced` and `audit`, and is rejected in `strict` mode or while a required contract such as `flight_recorder.require_receipts` is on (restart to apply). This limits which ports a tunnel can reach; it doesn't make the tunnel's contents visible. A TLS tunnel to an allowed port is still relayed unscanned when `tls_interception` is off or the host is a passthrough domain. |
| `redirect_websocket_hosts` | `[]` | No | Redirect matching hosts to /ws. Same entry shape as `tls_interception.passthrough_domains`: exact hosts or `*.example.com`, no surrounding whitespace, at most one trailing DNS dot. |

### Tunnels to an IP address

Some clients look a host up, check the address, and then ask the proxy for a tunnel to that exact address. Their TLS ClientHello still names the host. Another proxy that resolves names itself, including Pipelock with `egress_proxy` set, does the same thing to its parent.

With `sni_verification` on, Pipelock checks such a tunnel twice. The address goes through every CONNECT check first. Then the named host goes through all of them again, as if the client had asked for it: blocklist, DLP, rate limits, budgets, request policy, contracts, receipts, and TLS interception or passthrough. Pipelock also looks the host up itself and requires the client's address to be in the answer. If a check blocks the tunnel, Pipelock closes it without relaying a byte. As with any CONNECT, `enforce: false` logs most policy findings and lets the tunnel through. A host that doesn't have the requested address is closed either way.

You don't need a setting or a list of hosts for this. A few details to know:

- The address has to pass on its own. Listing the name in `trusted_domains` doesn't unblock an internal address. Only `ssrf.ip_allowlist` or an exact `destination_grants` entry for that address does. In `strict` mode the address itself has to be in `api_allowlist` or have an exact entry in `destination_grants`.
- If a config reload lands while Pipelock waits for the ClientHello, the name is judged by the new config, and an internal address that is no longer allowed is refused. Other rules for the address were applied when the client asked for the tunnel, as with any CONNECT, so they take effect on the next one.
- Opening the tunnel counts toward the limits of both the address and the host, and each gets its own receipt. Hosts that share an address, such as a CDN's, share that address's limits. With TLS interception, the requests inside count toward the host's rate limit and are recorded under the host. The address's data budget, quarantine and threat level are checked on each of them too.
- With TLS interception, Pipelock opens its own connections to the named host, as in any intercepted tunnel. A request can reach another of that host's addresses. Without interception, the tunnel uses the address the client asked for.
- If a host's DNS answers change often, the client and Pipelock can see different addresses, and Pipelock closes the tunnel with the `address_mismatch` category. Point both at the same resolver.
- A tunnel to an address with no SNI name works as it did before. `sni_require_tls` refuses it.
- If you chain two Pipelocks with `egress_proxy`, upgrade the parent first. A parent without this check refuses the child's HTTPS tunnels, because the child asks for an address and the client names a host.

## Egress Proxy

Set `egress_proxy` when Pipelock must reach the network through an operator-approved HTTP proxy.

```yaml
egress_proxy:
  url: "http://proxy.vendor.example:8080"
```

The URL requires an HTTP host and port. Credentials, paths, queries, and fragments are refused. Unset, null, blank, or `false` keeps direct dialing. Pipelock ignores ambient proxy settings for this route. Changing the setting requires a restart.

Pipelock resolves and checks the destination locally, then asks the parent for an HTTP CONNECT tunnel to the checked numeric IP and port. The parent must accept that form of CONNECT, including port 80 if you proxy HTTP sites. A refused or unavailable parent fails the request. Each new connection rechecks the parent's address against the metadata floor and Pipelock's listener addresses. The parent receives no request headers on the CONNECT handshake.

This route covers fetch, absolute-URI HTTP forwarding, raw CONNECT, intercepted HTTPS, `/ws`, and the `reverse_proxy` submit profile. The Linux MCP sandbox bridge and the `mcp proxy --child-proxy` helper use the same route for their outbound HTTP(S). Configured `mcp proxy --upstream` connections, the generic reverse proxy's metadata-safe dialer, webhook and OTLP exporters, and Conductor clients continue to dial directly.

## TLS Interception

Enables TLS MITM on CONNECT tunnels, allowing pipelock to decrypt, scan, and re-encrypt HTTPS traffic. When enabled, request bodies and headers are scanned for secret exfiltration, and responses are checked by any [wording rules](#prompt-injection-wording-detection) that are on (event streams for secrets too), closing the CONNECT tunnel body-blindness gap.

Pipelock checks the CONNECT destination before accepting an intercepted tunnel, including every resolved address and the protected metrics listener. It opens the upstream connection when an inner request needs it and repeats the destination checks then. A browser preconnect therefore needs no upstream socket. Encrypted passthrough still connects upstream before accepting CONNECT.

Requires a CA certificate trusted by the agent. Generate one with `pipelock tls init` and install it with `pipelock tls install-ca`. TLS interception uses an ECDSA P-256 CA and leaves for downstream client compatibility. ML-DSA issuance is for [private TLS between compatible peers](guides/conductor.md#ml-dsa-certificates-for-private-tls). The Enterprise dashboard can use ML-DSA server and client certificates on Go 1.27 or later. For client authentication, a chain anchored at an ML-DSA CA in `--client-ca-file` must use ML-DSA keys throughout. A chain anchored at a classical CA in a mixed bundle can still use classical keys. Certificate role mapping still applies.

For `pipelock contain`, `contain install` also establishes the interception CA in the contained user's NSS database because Chromium-family browsers on Linux do not consume `SSL_CERT_FILE` or the other CA environment variables used by command-line tools. The install requires `certutil` and fails closed if the exact CA cannot be confirmed with SSL CA trust; `contain verify` reports the same browser-consulted control. This trust step does not by itself configure or guarantee a browser automation runtime.

**Upgrade note:** a config that previously loaded with a private-suffix wildcard in `tls_interception.passthrough_domains` (for example `*.github.io` or `*.s3.amazonaws.com`) now refuses to load. Replace the wildcard with its exact hosts (for example `mybucket.s3.amazonaws.com`); if the required host set is unbounded, no passthrough equivalent exists, so intercept the traffic with `tls_interception` and a trusted local CA or constrain it to a fixed host set. A JavaScript alias other than `text/javascript`/`application/javascript`/`application/ecmascript` in `response_scanning.unscannable_passthrough[].content_types` also now refuses to load; both changes are fail-closed, and neither affects `exempt_domains`, `trusted_domains`, or any other grant list.

```yaml
tls_interception:
  enabled: false
  ca_cert: ""                    # path to CA cert PEM (default: <pipelock home>/ca.pem, i.e. --home, PIPELOCK_HOME, or ~/.pipelock)
  ca_key: ""                     # path to CA key PEM (default: <pipelock home>/ca-key.pem, same precedence)
  passthrough_domains:           # domains to splice (not intercept)
    - "*.googlevideo.com"
  cert_ttl: "24h"
  cert_cache_size: 10000
  crl_url: ""                   # default: HTTP CRL URL on the bound main listener; "off" omits leaf CDPs
  max_response_bytes: 5242880    # 5MB; responses larger than this are blocked
```

| Field | Default | Description |
|-------|---------|-------------|
| `enabled` | `false` | Enable TLS interception on CONNECT tunnels |
| `ca_cert` | `""` | Path to CA certificate PEM. Empty resolves to `<pipelock home>/ca.pem` (`--home`, `PIPELOCK_HOME`, or `~/.pipelock`) |
| `ca_key` | `""` | Path to CA private key PEM. Empty resolves to `<pipelock home>/ca-key.pem` (same precedence) |
| `passthrough_domains` | `["*.googlevideo.com"]` | Domains to splice (pass through without interception). Supports `*.example.com` wildcards, which match any subdomain but **not** the apex `example.com`; list the apex separately if it must be spliced. Entries must be written exactly as the matcher reads them: no surrounding whitespace and at most one trailing DNS dot. A malformed entry is refused at load rather than accepted and then silently matching nothing. A wildcard over ANY public suffix, ICANN-operated (`*.com`, `*.co.uk`) or private-section (`*.github.io`, `*.s3.amazonaws.com`), is refused, because a passthrough host is spliced without decryption and that entry would turn body and response scanning off for every unrelated tenant under the suffix; this is stricter than the public-suffix rule for an ordinary exempt/trusted domain list, which still accepts a private-section wildcard because that list still scans what it exempts. An exact host under a private suffix (`mybucket.s3.amazonaws.com` with no wildcard) or a wildcard one label below it (`*.myorg.github.io`) is unaffected. |
| `cert_ttl` | `"24h"` | TTL for forged leaf certificates (Go duration string) |
| `cert_cache_size` | `10000` | Max cached leaf certificates. Evicts oldest when full. |
| `crl_url` | `""` | HTTP CRL distribution point advertised in intercepted leaf certificates. Empty derives `http://<bound-listen-address>/.well-known/pipelock/ca.crl`; wildcard binds use `127.0.0.1` and port `0` is replaced after binding. Set a client-reachable `http://` URL for remote clients, or `"off"` to omit the distribution point. HTTPS, credentials, and fragments are rejected. The CA must allow CRL signing. Changes invalidate cached leaves. |
| `max_response_bytes` | `5242880` | Max response body to buffer for scanning. Responses exceeding this are blocked (fail-closed). |

**Setup:**

```bash
# Generate a CA key pair
pipelock tls init

# Install the CA into the system trust store (macOS/Linux)
pipelock tls install-ca

# Or export the CA cert for manual installation
pipelock tls show-ca
```

**Scanning behavior:** When a CONNECT tunnel is intercepted, pipelock terminates TLS with the client using a forged certificate, then opens a separate TLS connection to the upstream server. Inner HTTP requests are served via Go's `http.Server`, enabling:

- **Request body DLP:** same scanning as `request_body_scanning` (JSON, form, multipart extraction + DLP patterns)
- **Request header DLP:** same scanning as `request_body_scanning.scan_headers`
- **Authority enforcement:** the `Host` header must match the CONNECT target. Mismatches are blocked (prevents domain fronting inside encrypted tunnels).
- **Response checks:** buffered responses checked by any wording rules that are on, through the `response_scanning` pipeline before forwarding to the agent
- **Compressed response handling:** single-layer gzip or deflate is decoded and then scanned; other encodings (br, zstd), stacked encodings, and malformed bodies are blocked fail-closed, since they evade regex DLP

**Fail-closed behaviors:**
- Responses exceeding `max_response_bytes` are blocked
- Compressed responses: single-layer gzip or deflate is decoded and then scanned; other encodings (br, zstd), stacked encodings and malformed bodies are blocked
- Response read errors are blocked
- Authority mismatch (Host header differs from CONNECT target) is blocked

**Passthrough domains:** Domains in `passthrough_domains` are spliced (bidirectional byte copy) without interception, preserving end-to-end TLS. Use this for domains where certificate pinning prevents interception or where you trust the destination. Supports exact match and wildcard prefix (`*.example.com` matches `sub.example.com` and deeper subdomains, but not the apex `example.com`; list the apex separately if it must be spliced).

**Best practice -- package registries and LLM providers:** Always add package registries (npm, pypi, Go proxy) and LLM API endpoints to `passthrough_domains`, not just `exempt_domains`. Using `exempt_domains` alone is a response-scanning decision, not a TLS-routing decision: the connection is still MITM-ed, clients that reject the generated certificate can still fail the TLS handshake, and pipelock still spends CPU generating certificates for traffic you do not intend to inspect. Passthrough skips interception entirely.

```yaml
passthrough_domains:
  - "registry.npmjs.org"       # npm packages
  - "pypi.org"                 # Python packages
  - "*.pypi.org"
  - "files.pythonhosted.org"   # pip downloads
  - "proxy.golang.org"         # Go modules
  - "*.anthropic.com"          # LLM provider
  - "*.openai.com"             # LLM provider
```

## Request Body Scanning

Scans request bodies and headers for secret exfiltration before traffic leaves the protected agent path, and runs any wording rules that are on. Catches secrets, and phrases those rules list, in POST/PUT/PATCH bodies, JSON keys and values, form-urlencoded fields, outbound WebSocket client frames, reverse-proxy requests, and intercepted CONNECT traffic. Authorization, Cookie and other scanned headers are checked for secrets, not phrases.

**Scope:** Forward HTTP proxy (`HTTPS_PROXY` and `HTTP_PROXY` absolute-URI requests), reverse proxy, outbound WebSocket client text messages, fetch handler headers, and intercepted CONNECT tunnels (when `tls_interception.enabled` is true).

Forwarded end-to-end header values receive the immutable core DLP floor in both
header modes. Headers stripped or rewritten before forwarding (canonical
hop-by-hop headers other than `Upgrade`, headers nominated by `Connection` other
than `Upgrade`, plus `Host`, `Content-Length`, and `Accept-Encoding`) do not
receive that per-value floor. `Upgrade` remains in the default `ignore_headers`
list for non-core scans in `all` mode, but because reverse-proxy upgrade
requests can forward it, `Upgrade` still receives per-value core inspection.
`User-Agent`, `Accept`, and `Content-Type` are forwarded and are not ignored by
default. In `sensitive` mode, listed sensitive headers receive full DLP and
joined-value inspection. Other forwarded headers receive core DLP on each value
and on custom names. Common fixed names such as `Accept` and `User-Agent` skip the
name check. In `all` mode, non-ignored headers also receive
header-name, name+value, and joined cross-header scanning; ignored forwarded
headers receive only per-value core inspection. Setting `enabled: false` or
`scan_headers: false` disables generic HTTP header scanning. The MCP HTTP listener
retains its mandatory authorization, resume cursor, session, and decoded parameter
checks independently of these switches.

The forward proxy, the reverse proxy, and intercepted CONNECT tunnels also run DLP on
any request method other than the standard, `QUERY`, and state-changing WebDAV names. A
clean custom method is forwarded unchanged. Method inspection runs regardless of
`request_body_scanning` settings. Enforce mode refuses enforcing matches with
`dlp_match`. Audit mode also refuses core credential matches. Inspection limits
and unfinished scans cause refusal in both modes. A pattern set to `action: warn`
in `dlp.patterns` is informational in either mode. The audit log, receipts, and metrics use `OTHER`
for every method that matched, including forwarded ones.

```yaml template (date-substitution required)
request_body_scanning:
  enabled: true
  action: warn              # warn or block (no strip for bodies)
  pattern_actions:          # optional per-DLP-pattern body/header action override
    Twilio API Key: warn    # core DLP patterns cannot be downgraded here; a provider key with compiled audience hosts can be, with a warning
  disable_patterns: []      # optional exact DLP pattern names to skip on this surface
  max_body_bytes: 16777216  # 16 MiB; fail-closed above this
  scan_headers: true        # scan request headers for DLP
  issuer_bound_session_cookies: true # skip a cookie returned to the HTTPS origin that issued it (TLS interception only)
  header_mode: sensitive    # full DLP selection; when header scanning is enabled, forwarded values receive core DLP
  sensitive_headers:
    - Authorization
    - Cookie
    - X-Api-Key
    - Api-Key
    - X-Token
    - Proxy-Authorization
    - X-Goog-Api-Key
    - Private-Token
    - Job-Token
  content_entropy_enabled: true       # detect opaque high-entropy body content (exfil with no credential signature)
  content_entropy_action: block       # required for the exact route warning example below; general presets default warn
  content_entropy_threshold: 4.5      # Shannon bits/char above which a body/frame value is flagged
  content_entropy_min_length: 32      # ignore values shorter than this (limits false positives on short opaque IDs)
  content_entropy_exclusions:         # destination hosts whose bodies legitimately carry opaque content
    - uploads.vendor.example           # a plain host string: permanent, no expiry
    - host: challenge.vendor.example   # or a mapping: temporary, expires is required
      expires: "<date within 90 days>" # replace with a future date within the maximum
      reason: bot challenge payloads   # optional
      owner: platform team             # optional
  content_entropy_warn_routes:        # optional HTTPS exceptions; valid only when the global action is block
    - host: upload.vendor.example
      path: /v1/files
      content_types: [application/octet-stream]
      methods: [POST]                  # optional; omit to match every HTTP method
      reason: encrypted customer archives
      owner: storage team
      expires: "<date within 90 days>" # temporary route warning; replace with a future date within the maximum
    - host: challenge.vendor.example   # a route with a per-request path segment names path_prefix instead of path
      path_prefix: /cdn-cgi/challenge/
      content_types: [application/x-www-form-urlencoded, application/json] # a prefix route may list textual types
      reason: service-issued bot challenge
      owner: platform team
      expires: "<date within 90 days>"
  trusted_hosts:                       # optional destinations where fully redacted critical DLP follows `action` instead of hard blocking
    - api.vendor.example
  sigv4_credential_routes:             # optional exact HTTPS body routes that carry presigned URLs
    - host: api.vendor.example
      path: /v1/graphql
      content_types: [application/json]
      methods: [POST]
      reason: register attachment URL
      owner: platform team
      expires: "<date within 30 days>" # credential-floor exception; replace with a future date within the maximum
```

| Field | Default | Description |
|-------|---------|-------------|
| `enabled` | `true` | Enable request body/header DLP scanning, plus wording rules on request bodies when any are on |
| `action` | `warn` | `warn` logs ordinary findings, `block` rejects ordinary findings (requires enforce mode). Immutable core DLP findings still reject in enforce mode on every destination, with two exceptions: a provider credential sent to the API that issued it (see the credential-audience allowance under Security hard-blocks), and a critical DLP finding whose every match the redactor rewrote (a `redaction` class from the redaction guide, so the forwarded body carries placeholders and no credential) on a host listed in `trusted_hosts`, which follows this action. Prompt-injection wording in a request body or WebSocket client frame follows this action, so `warn` logs and forwards it and `block` rejects it (a phrase match shows which words the agent sent, not that it is under attack); non-core DLP findings follow this action or a per-pattern override. Open intercepted HTTPS tunnels retain their connect-time `request_body_scanning` snapshot until reconnected. |
| `pattern_actions` | `{}` | Map of exact DLP pattern name to `warn` or `block` for request body/header DLP. The per-pattern action overrides `action` for that pattern only. Unknown pattern names and unsupported actions are rejected at config load. Immutable core DLP patterns cannot be downgraded to `warn`. |
| `disable_patterns` | `[]` | Exact DLP pattern names to skip for request body/header DLP and WebSocket client-to-server frame DLP. Unknown names are rejected at config load. Immutable core DLP patterns cannot be disabled. Disabling one pattern does not suppress other DLP matches in the same body, header, or frame. |
| `max_body_bytes` | `16777216` | Maximum buffered request size in bytes. If a client resends a conversation, the entire request must fit. An older file may still specify `5242880` (5 MiB). If this setting is left out and an enabled `reverse_proxy` states a `max_inflight_scan_bytes` below its default, the limit is `5242880`, because each request reserves the whole limit from that budget. A single gzip, x-gzip, or deflate request body is decoded and scanned, and this limit applies to both the compressed bytes and the decoded bytes. Exceeding either is always blocked (fail-closed) |
| `scan_headers` | `true` | Scan request headers for DLP patterns |
| `issuer_bound_session_cookies` | `true` | Leave a Cookie pair out of header DLP when the same session received that exact name and value in a `Set-Cookie` on an intercepted HTTPS response that was delivered, and returns it over HTTPS to the issuing host, or, for a valid `Domain` attribute that is not a public suffix, to a host inside that domain, within the cookie's path and expiry. Pipelock also requires the same port as the issuing response, a restriction browsers do not apply to cookies. The allowance applies only to an operator-established agent identity: a per-agent listener binding, a `source_cidrs` match, or `default_agent_identity`. Without a configured default, requests whose identity is self-declared through the agent header or `?agent=`, or that carry no identity, are scanned in full. With an unbound `default_agent_identity`, header-carrying requests share the default identity's allowance and state bucket; set `default_agent_identity` (or bind listeners) for the allowance to take effect. Every other cookie pair, header, URL and body is scanned as before. The same setting and prerequisites also let a query value through query-value entropy when an intercepted HTTPS response from that host issued it to the same trusted session: a JSON string, an HTML link attribute, or the `Location` header of a 201, 202, 204 or 3xx response (an upload URL or an API's next-page link), plus the exact same-origin paths those responses link to for path-segment entropy, and the origin of an HTML document it served for a page-origin echo in a `Referer` or `Origin` value; that evidence is memory-only and cleared on restart or when any prerequisite is disabled. The setting also enables exact query-replay relief for intercepted HTTPS and forward HTTP. Setting it to `false` removes these allowances. Takes effect only with `request_body_scanning.enabled`, `tls_interception.enabled` and header scanning. Set `false` to scan every cookie and to also score issued query values. Keyed cookie evidence persists across enabled reloads and restarts at `$XDG_STATE_HOME/pipelock/proxy/issuer-cookies.json` (default `~/.local/state/pipelock/proxy/issuer-cookies.json`), mode `0600` in a `0750` directory. Disabled prerequisites reset evidence; a missing, invalid, or unreadable file scans all cookies. A plain unencoded JWT in a `Cookie` header follows `request_body_scanning.action` like any other header finding on every transport, including the critical-severity hard-block floor; this allowance is the only automatic exception for a session cookie. See [false-positive tuning](guides/false-positive-tuning.md#browser-session-cookies-on-intercepted-https). |
| `header_mode` | `sensitive` | In `sensitive` mode, full DLP on listed header values and core DLP on other forwarded values and custom names. In `all` mode, full DLP on non-ignored forwarded headers, including header names, name+value, and joined cross-header representations |
| `sensitive_headers` | (see above) | Headers receiving full DLP in `sensitive` mode |
| `ignore_headers` | `Connection`, `Keep-Alive`, `Proxy-Authenticate`, `Te`, `Trailer`, `Transfer-Encoding`, `Upgrade`, `Host`, `Content-Length`, `Accept-Encoding` | Headers to skip for non-core DLP in `all` mode; forwarded values still receive immutable core DLP |
| `content_entropy_enabled` | `true` | Flag opaque high-entropy body content that matches no credential pattern (data exfiltration with no signature). Applies to request bodies, WebSocket client-to-server frames, and A2A message bodies. |
| `content_entropy_action` | `warn` | `warn` audits and forwards opaque content; it does not prevent opaque exfiltration. `block` rejects (requires enforce mode). General presets ship `warn`; `strict` and `hostile-model` ship `block`. Entropy-only findings never raise the adaptive score or acquire a stronger action. |
| `content_entropy_threshold` | `4.5` | Shannon entropy (bits/char) above which a value is flagged. A long all-hex value below this is still flagged as opaque-hex content. Shipped `warn` presets set `4.5` (`balanced`, `audit`), `5.0` (`claude-code`, `cursor`), or `5.5` (`generic-agent`); `strict` (`3.5`) and `hostile-model` (`3.0`) ship with `block`, where ordinary text request bodies can also trigger blocks unless scoped with `content_entropy_exclusions` or `content_entropy_warn_routes`. |
| `content_entropy_min_length` | `32` | Minimum value length considered; shorter values are ignored to limit false positives on short opaque identifiers. |
| `content_entropy_exclusions` | `[]` | Destination hosts exempt from per-message content entropy only (not from DLP). Use for endpoints that legitimately carry opaque content (content-addressed uploads, encrypted payloads). WebSocket has a parallel `websocket_proxy.content_entropy_exclusions`. Cloudflare's challenge host `challenges.cloudflare.com` is always exempt in addition to this list, because bot-verification challenges post encrypted per-challenge data there by design. Each entry is either a plain host string (permanent, as before) or a mapping `{host, expires, reason, owner}` for a temporary exclusion: `expires` (`YYYY-MM-DD`) is required and no more than 90 days ahead, `reason` and `owner` are optional, and the two forms can be mixed in one list. A mapping entry stops applying after its `expires` date even in a running process, an expired date fails validation at load and reload, and the same shapes apply to `websocket_proxy.content_entropy_exclusions`. Prefer a mapping entry over a plain one for an exception you intend to remove. |
| `content_entropy_warn_routes` | `[]` | Temporary HTTPS routes where request-body entropy findings warn instead of block. Each entry requires one exact host, exactly one of `path` or `path_prefix`, one or more content types, a reason, owner, and expiry no more than 90 days ahead; methods are optional. `path` is one exact canonical non-root path and accepts only non-text content types. `path_prefix` covers a service-issued route with a random per-request segment (for example `/cdn-cgi/challenge/`): it matches on a path-segment boundary, so `/cdn-cgi/challenge` matches itself and its children but not `/cdn-cgi/challengeX`, and a trailing slash matches children only. It follows the same canonical-path rules as `path_entropy_exclusions[].path_prefix` (leading `/`, not `/`, no URL, traversal, encoded slashes, wildcards, or controls) and may list text content types such as `application/x-www-form-urlencoded`, `application/json`, or `text/plain`, because the payloads it exists for are textual. Either way only the entropy finding is downgraded: DLP, injection, address, size, and redirect checks keep their configured actions. Two routes on one host that cover a common path with overlapping methods and content types are rejected. Shorten the exception, or use a permanent scanned upload design instead. |
| `sigv4_credential_routes` | `[]` | Exact, temporary HTTPS request-body routes allowed to carry a structurally valid AWS SigV4 presigned URL. Requires `request_body_scanning.enabled`. Each entry requires one exact host and canonical non-root path, one or more methods and content types, a reason (≤200 characters), an owner (≤100 characters, no control characters in either), and expiry no more than 30 days ahead. Two entries for the same host and path whose methods and content types overlap are rejected. Shorten the exception, or move the credential handoff out of the request body for a permanent integration. Only the access-key ID inside a complete presigned URL is exempted; bare keys, malformed URLs, extra credentials, headers, and every out-of-route destination still hit the immutable DLP floor. |
| `trusted_hosts` | `[]` | Destinations where a critical credential finding that redaction fully rewrote falls back to `action` instead of hard blocking. Request-body prompt-injection wording already follows `action` on every destination. Every request-side scan still runs, other findings keep their configured actions, and `response_scanning.exempt_domains` never affects request-side decisions. Supports `*.example.com` wildcards. |

**Content-type dispatch:** JSON bodies have string values and object keys extracted recursively. Form-urlencoded bodies are parsed as ordered key-value pairs so split instruction phrases preserve wire order. Multipart form data scans parsed header values, decoded parameter values, and all part bodies regardless of declared `Content-Type` (max 100 parts). Credential DLP also reads each raw part-header section and its header name/value joins. Header names, media and disposition types, and parameter names go to the wording and address checks too, and content entropy scores each one on its own, because a whole ordinary upload header scores above the default entropy threshold. Raw text before the first multipart delimiter (the preamble) and after the closing delimiter (the epilogue) is scanned like a part body: request DLP uses the same decoded text views and action policy, and the prompt injection, content entropy and address protection checks see it too. These regions count toward `max_body_bytes`. It decodes a single `Content-Transfer-Encoding: base64` / `quoted-printable` before scanning; duplicate transfer-encoding fields are refused as ambiguous through the request-body parse-failure path (`X-Pipelock-Block-Reason: parse_error`). Text/* and XML bodies are scanned as raw text. Unknown content types get a fallback raw-text scan (never skipped, preventing `Content-Type` spoofing bypass).

At the request-body scan stage, failures in parsing or reading use `X-Pipelock-Block-Reason: parse_error` with the `parser` layer in block responses and receipts. No secret match is implied. Correct the body or its transport. Earlier checks retain their own block reasons if they refuse the request before this stage; these labels don't replace URL, header, request-policy or resource-budget verdicts. `suppress`, `trusted_hosts`, `action: warn`, and `enforce: false` do not lift these body-read or parse-failure blocks. Recognized uploads that cannot be fully read follow the separate policy under **Office and archive uploads** below.

The reverse proxy rejects a declared `Content-Length` above `request_body_scanning.max_body_bytes` before reading the body, with HTTP 413, `X-Pipelock-Block-Reason: data_budget`, and the `data_budget` layer in responses and receipts. If the body scanner instead discovers the excess size while reading, such as for a body with unknown length, it uses `parse_error` with the `parser` layer. `request_body_scanning.max_body_bytes` controls both size checks.

Request-side redaction runs before content parsing. If it refuses a malformed JSON or non-JSON body first, the block uses `redaction_failure` with the `redaction` layer instead. This also refuses forwarding without implying a secret match. Correct malformed JSON; the non-JSON exceptions under [Redaction](#redaction) don't permit malformed JSON declared as JSON. Redaction has its own size and depth limits under `redaction.limits`.

A scanner failure also blocks with `parse_error`, but uses the `context` layer instead of `parser`. Its reason records the scan failure rather than a content finding. When a wording check can't finish decoding, Pipelock reports `injection inspection incomplete: decoding limit reached`. This check also runs when wording rules are off. In enforcement mode it blocks the request or closes the client WebSocket even if the action is `warn`. See [Unfinished body scans](#unfinished-body-scans) for audit mode. The decoder tracks up to five levels per byte, queues up to 4,096 views and retains up to 8 MiB of deeper views per pass. Outbound work on those views is limited to 32 MiB. Request bodies that reach a limit [are read again in smaller pieces](#dlp-data-loss-prevention). See [Bypass Resistance](bypass-resistance.md#wording-rule-evasion).

**Fail-closed behaviors** (always blocked regardless of `action` setting):
- Bodies exceeding `max_body_bytes`
- Content codings other than a single gzip, x-gzip, or deflate, and gzip or deflate bodies that cannot be fully decoded: a single gzip, x-gzip, or deflate request body is decoded and scanned within `max_body_bytes`. Stacked codings, `br`, `zstd`, and any other coding stay blocked, and so does a gzip body with more than one member, with bytes after the compressed stream, or with a file name, comment, or extra field in its header. The block uses `X-Pipelock-Block-Reason: parse_error`; it is not a secret match, so `suppress` does not apply.
- Body read errors: prevents forwarding empty/corrupt bodies
- Invalid JSON bodies
- Invalid form-urlencoded bodies: prevents parser differential attacks
- Multipart missing `boundary` parameter
- Multipart with more than 100 parts
- Multipart part exceeding `max_body_bytes`
- Multipart filename exceeding 256 bytes: prevents secret exfiltration via long filenames

**Header scanning:** Headers are scanned regardless of destination host. An agent can exfiltrate secrets via `Authorization: Bearer <secret>` to any host, including allowlisted ones. The URL allowlist controls URL-level blocking, not header DLP bypass. Exception: an `Authorization` header carrying one structurally valid SigV4 envelope (`AWS4-HMAC-SHA256` with exactly `Credential`, `SignedHeaders` and `Signature`, and a valid credential scope) sent over HTTPS/WSS to an `amazonaws.com` or `amazonaws.com.cn` host has only its access-key ID removed from the scan; the forwarded header is unchanged. A cleartext destination, another host, a repeated `Authorization` header, a malformed envelope, `Proxy-Authorization`, or a second credential elsewhere in the request still blocks. No route or suppression is needed for signed AWS API calls.

**Security hard-blocks:** In enforce mode, immutable core DLP findings in request bodies and headers hard-block with `X-Pipelock-Block-Reason: dlp_match` even when `request_body_scanning.action: warn`; they cannot be disabled or downgraded by `pattern_actions`. The core credential floor also blocks with `enforce: false`: on `/fetch`, the forward proxy, CONNECT, TLS interception, the reverse proxy, WebSocket, A2A scanning and setup hooks, a core credential in a URL, header, body, frame or A2A field blocks in audit mode exactly as in enforce mode, including the `trusted_hosts` carve-out for a fully redacted body. A JSON object or array that can't be inspected because it exceeds the typed number or depth budget (`Uninspectable JSON number`) is also refused in audit mode on the paths that apply the JSON card policy. Other request-body findings follow `enforce`. A configured HTTP request-policy block on fully inspected content is observed when `enforce` is false. A configured git-push allowlist mismatch on a fully parsed smart-HTTP push is observed when `enforce` is false. An enabled git-push allowlist that is empty, and a push whose allowlist patterns cannot be evaluated, still refuse. The observation needs enforcement off both when the connection was admitted and when the push is evaluated, so a TLS-intercepted tunnel admitted under enforcement keeps refusing after a reload to `enforce: false`. These still refuse in audit mode: a body the `on_parse_error`, `on_opaque_operation` or `on_undecodable_encoding` setting blocks (each defaults to `block`; `warn` and `allow` forward), an `except` rule whose body can't be compared with the exception, an unreadable or oversize body, and a key-integrity or batch-integrity failure. A body can't be compared when it doesn't parse; for an exact-request exception, when it repeats a JSON key at any depth; for a field exception, when it isn't a JSON object, repeats the exception field, or carries a case variant of that field. A body that was compared and doesn't match is an ordinary rule match and is observed. The same immutable core floor also hard-blocks a core credential found in MCP input (`tools/call` arguments and other JSON-RPC fields) regardless of `mcp_input_scanning.action` — except a core credential that request-side redaction fully rewrites, which follows the configured action, as described under MCP Input Scanning — and in an A2A body regardless of `a2a_scanning.action`, including the branch where `request_body_scanning` is disabled and A2A scanning alone carries the body floor. The A2A floor covers a core credential carried in a URL field (query or path) and in an `A2A-Extensions` header URI, not only in text fields, so a URL-embedded core credential cannot be downgraded to warn. WebSocket frames still follow the generic body floor. Scan failures and incomplete scans fail closed, including transport read failures, content codings other than a single gzip, x-gzip, or deflate, compressed bodies that cannot be fully decoded, request trailers, body-size failures, malformed form or multipart bodies, incomplete JSON inspection, and redaction failures. There are two exceptions. A recognized upload file that can't be fully read follows the policy under Office and archive uploads below. With `enforce: false`, a body whose scan reached the decoding limit or the scan deadline is sent and reported, as described under [Unfinished body scans](#unfinished-body-scans). Findings the core predicate does not classify as core follow the configured action; a positive core match can only raise the action to block, never lower it. Non-body inbound MCP responses use the separate inbound-DLP path, not this floor. A core credential's compiled destination audience (see the credential-audience allowance) does not relax this floor: MCP input carries no verified upstream authority to check a destination against, so a GitHub, GitLab or Slack token in `tools/call` arguments blocks even when the arguments name that provider's own API host. The audience allowance applies only to request bodies, headers and WebSocket client frames on the forward, CONNECT, intercept and reverse-proxy paths. In enforce mode, request-body prompt-injection wording follows `request_body_scanning.action`: `block` refuses with `X-Pipelock-Block-Reason: prompt_injection`, while `warn` logs the finding and forwards the request. A fully redacted critical credential follows `action` on a host listed in `request_body_scanning.trusted_hosts`. Operators that need audit-only rollout for selected non-core critical body-DLP patterns can set those exact names under `request_body_scanning.pattern_actions` with `warn`, or run the deployment with `enforce: false`. Adaptive enforcement can still escalate a warning to a block in either case, including with `enforce: false`, so an audit-only rollout that must not escalate also sets `adaptive_enforcement.enabled: false`.

Some APIs accept an AWS presigned URL inside a JSON or form body so the server can fetch an attachment. The URL contains an AWS access-key ID, which belongs to the immutable DLP floor and cannot be handled with `suppress`, `disable_patterns`, or `pattern_actions`. Use `sigv4_credential_routes` only for the exact outbound HTTPS API request carrying that body; the route matches the outer request, not the embedded AWS URL. Routes apply to intercepted CONNECT requests, to forward-proxy absolute-URI requests with an `https` scheme (an `HTTP_PROXY` request to a plain `http://` URL never matches), and to reverse-proxy requests when the configured upstream is `https`. On the reverse proxy, `path` must name the path as sent upstream, including any upstream base path, not the inbound path; a route written for the bare inbound path silently never matches behind an upstream with a base path. WebSocket frames never match a route, because a frame has no request method or declared content type; the embedded key stays blocked there. Pipelock separately requires the embedded URL to use an AWS-owned hostname and a complete SigV4 structure before exempting the key inside `X-Amz-Credential`; the same value anywhere else remains blocked. Long-lived presigned URLs keep the existing `SigV4 Long Expiry` warning.

**Office and archive uploads:** With request-body scanning enabled, signatures select a reader for ZIP, gzip, zlib, bzip2, and tar on raw or multipart request bodies, including transfer-decoded parts. Decoded JSON strings such as attachment `contentBytes` use the same readers through the text scanners when the decoded value starts with a wrapper. A decoded JSON value whose archive appears only further in, such as behind a self-extracting stub, is read by the upload reader and follows this upload policy. Upload file-reader output (raw binary bodies, multipart parts, preamble and epilogue archives, and non-prefix JSON archives) supplements request DLP only and does not enter outbound wording checks; prefix-recognized base64 or hex wrappers decoded inside text fields still enter both DLP and wording-rule walks (base32 wrapper recovery is DLP-only). Deployments that require prompt-injection scanning on raw or multipart binary uploads need separate inspection outside the file reader. A multipart parser skips the bytes before the first boundary and after the closing boundary, but an archive reader given the raw body does not, so an archive placed in either is inspected as the whole body, even when the form has no parts; one after the closing boundary is also read on its own. Filenames and Content-Type don't select or exempt the reader. A ZIP is recognized by a local-header signature anywhere in the bytes or an end-of-central-directory signature in their final 65,557 bytes, the largest that record can be. A ZIP behind prepended data, such as a self-extracting stub, is therefore recognized; 7z and RAR are recognized by their signature anywhere in the bytes, because a self-extracting module can precede those archives too. A form or JSON body is still parsed as its declared type: JSON that doesn't decode is refused as malformed whatever its bytes are, and a form that decodes is scanned both as fields and as raw archive bytes. Recovered Office Open XML and OpenDocument text joins request DLP, including hidden-sheet text, comments, notes, headers, footers, metadata and nested ZIP documents. Formatting runs are joined. Images and thumbnails aren't interpreted as document text. A ZIP is fully read only when its local headers tile the file from the start up to one central directory (so data before the first local header leaves it not fully read), each directory entry matches its local header (including a data descriptor, and 8-byte sizes when the local header has a ZIP64 extra field), general-purpose flags are only the data-descriptor bit, the UTF-8 bit, and option bits 1 and 2, and the method is stored or deflate. The ZIP application note defines bits 1 and 2 for compression methods 6, 8, 9 and 14, and leaves them undefined for stored members, so a stored member may set them. The end-of-central-directory record must be the last one: a second end-record signature in its comment, or a ZIP64 locator just before it, leaves the ZIP not fully read, because common readers follow either one to a different directory. A stored member with a data descriptor is not fully read when its data contains the data-descriptor signature, which a streaming reader takes as the end of that member. When one member can't be read, Pipelock still scans the text of every other member, so a credential stored after an unread member is still found. A directory member is a name ending in `/` with both sizes zero. Any other layout, flag, or method is not fully read. Member names, comments, and extra fields are scanned, including an Info-ZIP Unicode Path extra that some readers display as the filename. A non-text member counts as read only when its bytes start with a published image, font, or media signature (PNG, JPEG, GIF, WebP, TIFF, BMP, EMF, WMF, StarView Metafile, TrueType, OpenType, WOFF, WOFF2, and common audio and video containers) and contain no ZIP, 7z or RAR signature or ZIP end record, since an archive appended to an image is still readable. A declared content type is not enough. SVG and other XML stay text. An Office embedded font counts as read only after its font key turns the first 32 bytes into a real font signature and neither form contains an archive signature; the raw bytes are scanned either way. An OLE compound file stays unread wherever it appears and whatever it is declared as, including a VBA macro project (`vbaProject.bin`), whose module source is compressed, an embedded object, and an ActiveX part stored as a compound file. A macro-enabled document is therefore incomplete. No macros run and no external relationships are fetched. The file reader leaves upload bytes unchanged.

For raw and multipart uploads, inspection is bounded by `request_body_scanning.max_body_bytes` for expanded bytes and metadata, with the existing extraction-depth ceiling for nested documents. Prefix-recognized JSON ZIP uploads are read by the text scanner and capped at the lesser of `request_body_scanning.max_body_bytes` and 8 MiB. Raising `max_body_bytes` does not remove that JSON-embedded ceiling. A recognized ZIP that can't be fully read, including encrypted members (any PKWARE encryption flag or encryption extra field), patched-data members, OLE compound files, a non-text member with no published signature, unsupported compression, checksum/trailer damage or expanded-byte budget exhaustion, is withheld when `request_body_scanning.action: block` and `enforce: true`. That withhold uses `X-Pipelock-Block-Reason: parse_error` when it is the only finding. It is not a secret match by itself, and `suppress` does not lift it. When the same body also has a non-core secret finding, the block reason, hint, and receipt pattern name the secret first and the unread file second. A core credential still uses the secret hard-block. Signature-identified 7z, RAR, zstd, xz, and LZ4 uploads follow the same unread-file policy because they have no reader. A corrupt supported compressed stream also follows that policy, except an unconfirmed zlib stream: because a two-byte zlib header is weak evidence, any zlib stream that fails before completing a valid checksum or reaching the expansion limit (including DEFLATE decoding errors or missing or invalid checksums) is treated as an unrecognized wrapper (any recovered text is still scanned, but the unread-file refusal under `action: block` does not apply unless another finding blocks it). The reason names the format and failure. `action: warn` and `enforce: false` preserve delivery for these incomplete-file findings. Pipelock can't inspect what it couldn't read, so under `warn` or `enforce: false` a deliberately malformed, encrypted or oversized archive can still carry a credential past every content check, including the core credential floor. Use `action: block` with `enforce: true` where a recognized file must not leave unless Pipelock read all of it (subject to the unconfirmed zlib exception above). An incomplete-file observation by itself doesn't trigger adaptive escalation; existing credential and transport hard-blocks still apply. `trusted_hosts` and response-side `unscannable_passthrough` don't exempt an incomplete upload.

If the text decoder runs out of work while opening compressed content, the scan is incomplete. Enforcement mode blocks even with `action: warn`. In audit mode, see [Unfinished body scans](#unfinished-body-scans). The ZIP upload reader retains the governed expanded-byte policy above for raw, multipart, and JSON ZIP uploads. WebSocket client frames use the same unread-file policy as HTTP request bodies when `websocket_proxy.scan_text_frames` is enabled; when it is disabled, the relay skips both request-body and text scanning for client frames. Outside that policy, unreadable recognized wrappers in MCP input, A2A requests, headers, and URLs use the outbound incomplete-inspection refusal. Inbound text warns when a recognized wrapper can't be opened.

PDFs don't yet have a document reader. A PDF upload is scanned as raw bytes. A PDF stored inside a ZIP keeps that raw-byte scan and leaves the ZIP not fully read, because PDF is not one of the image, font, or media signatures above. Compressed or font-encoded PDF text isn't recovered. PDF reading is deferred to a later release. Upload inspection applies to buffered HTTP request bodies. The separate text decoders can open signature-identified wrappers in MCP arguments and fetch responses when those paths run text inspection.

**Adaptive enforcement interaction:** A body/header DLP action of `warn`, including a per-pattern `pattern_actions` downgrade, still enters the existing adaptive enforcement path and can be upgraded to `block` unless the destination is adaptive-exempt. `disable_patterns` removes only the named DLP finding from this request-body/header/WebSocket-client-frame surface; it does not create a destination exemption and does not affect URL, response, MCP, or file DLP scanning.

An entropy warning produced by `content_entropy_warn_routes` is not promoted back to block and does not add an adaptive signal. This now applies to every entropy-only finding, including routes without an override. It remains a visible finding, so that request does not count as a clean recovery/decay event. Informational card-run warnings also never raise the adaptive score or count as clean recovery/decay events. Logs and receipts include the configured reason, owner, and expiry for a matched route. A 307/308 body replay is allowed only while the redirected request still matches the same route (for a `path_prefix` route, any path under that prefix); leaving that route fails closed.

Deploy binaries that understand these route fields across the fleet before publishing shared configuration that uses them. Config parsing rejects unknown fields, so an older process will refuse the new configuration instead of silently ignoring an exception.

**Images, video and other binary uploads:** Every byte of a binary field gets the secret checks, and any wording rules that are on, whatever `Content-Type` says. The extra checks for values and phrases split between two fields read only the start and end of a binary field over 256 KiB, at least 64 KiB each. A custom pattern that must match from deep inside such a field into the next one isn't found. The wording check reads a binary field in one piece. If that reaches the decoding limit, which takes megabytes of compressed data, it reads overlapping sections of at least 128 KiB instead, and a custom pattern that needs more context than one section isn't found there. Archives are always read whole. Scanning takes several seconds per MB of compressed media, so allow for that in the upload client's timeout.

**Opaque content entropy (`content_entropy_*`):** DLP catches secrets that match a known pattern. A stolen canary-file value, an opaque token, or a hex-encoded blob has no signature, so a pattern scanner misses it. Content entropy closes that gap: a high-entropy value leaving in a request body, a WebSocket client-to-server frame, or an A2A message body to a destination that is not trusted is flagged, regardless of pattern. Destination trust comes from the parsed upstream authority (not a request-supplied `Host` header), and hosts in `trusted_domains` or `content_entropy_exclusions` are skipped. Entropy suppression never suppresses a DLP match in the same body. The shipped default is `warn` so the detector observes before it enforces; `strict` and `hostile-model` presets use `block`.

Known limits, by design:
- **Content-addressed uploads look like exfil.** A SHA-256 hash and a hex-encoded 32-byte secret are the same shape, so length alone cannot separate them. In `block` mode (strict/hostile presets), prefer a `content_entropy_warn_routes` entry for a known HTTPS upload endpoint. Host-wide `content_entropy_exclusions` and `trusted_domains` are broader exemptions; if a host-wide exclusion is unavoidable, write it as a mapping with an `expires` date.
- **Route warning exceptions are HTTP-only.** They apply to forward proxy HTTPS requests, intercepted HTTPS requests, and HTTPS reverse-proxy upstreams. They do not change WebSocket frame entropy or A2A's separate field-aware entropy checks. `Content-Type` narrows operator intent but is supplied by the sender and is not treated as proof that the body is safe.
- **Claude Code tool-use IDs and content entropy.** Claude Code can include a tool-use ID in `params._meta["claudecode/toolUseId"]` on an MCP `tools/call`. A short ID can raise the entropy of the joined fields enough to flag an ordinary call. Pipelock leaves one matching ID out of that score when it has the prefix `toolu_` followed by 23 or 24 ASCII letters or digits and is shorter than `content_entropy_min_length`. The sender writes that field, so Pipelock can't tell a real ID from another value of the same shape: up to 24 characters per request go unscored there. The remaining values are subject to the usual entropy checks, and credential patterns still check the ID.
- **WebSocket detection is per-message.** A blob split across separate WebSocket messages, each under `content_entropy_min_length`, is not aggregated here; the cross-request data budget (`cross_request_detection`) is the net for sustained multi-message exfiltration.
- **MCP-transport A2A** (stdio/HTTP MCP gateways) does not yet apply content entropy; those paths lack a parsed upstream authority to gate destination trust on. HTTP/CONNECT-proxied A2A message bodies are covered.

**Note on security defaults:** Omitting `request_body_scanning.enabled` or `request_body_scanning.scan_headers` defaults both to `true`. Set either field to `false` explicitly only when you intend to disable that protection.

## Redaction

Optional request-side redaction rewrites matched JSON scalars before a request is forwarded upstream. It runs before request-body DLP so warn-mode traffic still forwards the redacted payload instead of the original secret. The same matcher is used for HTTP request bodies, outbound WebSocket client messages, and MCP `tools/call` `params.arguments` across stdio, HTTP/SSE, and WebSocket transports.

```yaml
request_body_scanning:
  enabled: true
  action: warn

redaction:
  enabled: true
  default_profile: code
  profiles:
    code:
      classes:
        - aws-access-key
        - google-api-key
        - github-token
        - slack-token
        - jwt
        - ssh-private-key
  allowlist_unparseable:
    - api.anthropic.com
    - api.openai.com
  allowlist_unparseable_routes:
    - host: login.microsoftonline.com
      methods: [POST]
      path_suffixes: [/oauth2/v2.0/token]
      content_types: [application/x-www-form-urlencoded]
  providers:
    custom_provider:
      host_patterns:
        - api.provider.example
      path_prefixes:
        - /v1/messages
      parser: json
  limits:
    max_body_bytes: 16777216
    max_redactions_per_request: 10000
    max_depth: 64
```

| Field | Default | Description |
|-------|---------|-------------|
| `enabled` | `false` | Enable request-side redaction |
| `default_profile` | `""` | Profile name applied when redaction is enabled |
| `profiles` | `{}` | Named profile map |
| `profiles.<name>.classes` | `[]` | Built-in redaction classes enabled for the profile |
| `profiles.<name>.dictionaries` | `[]` | Named custom dictionaries attached to the profile |
| `dictionaries` | `{}` | Custom literal dictionaries |
| `dictionaries.<name>.class` | required when used | Placeholder and receipt class tag for dictionary hits |
| `dictionaries.<name>.entries` | `[]` | Inline literal strings to redact |
| `dictionaries.<name>.entries_file` | `""` | YAML/JSON file containing a string list |
| `dictionaries.<name>.case_insensitive` | `false` | Case-insensitive dictionary matching |
| `dictionaries.<name>.word_boundary` | `false` | Require word boundaries around dictionary entries |
| `dictionaries.<name>.priority` | `0` | Overlap priority versus built-in classes |
| `providers` | Anthropic/OpenAI/Gemini built-ins | Provider parser profiles for host/path matching |
| `providers.<name>.host_patterns` | required when used | Bare hostnames or leading-wildcard host patterns |
| `providers.<name>.path_prefixes` | `[]` | Optional path prefixes that select the provider profile |
| `providers.<name>.parser` | `json` | Parser implementation. v1 supports `json` |
| `limits.max_body_bytes` | `16777216` | Max JSON body size the redactor will rewrite. A larger body is refused. If you raise `request_body_scanning.max_body_bytes`, raise this too |
| `limits.max_redactions_per_request` | `10000` | Fail-closed cap on unique placeholders per request |
| `limits.max_depth` | `64` | Max JSON nesting depth the redactor will traverse |
| `strict_reload` | `false` | Fail reload closed if an active dictionary disappears or corrupts |
| `allowlist_unparseable` | `[]` | Bare hostnames allowed to pass non-JSON bodies/messages unchanged |
| `allowlist_unparseable_routes` | `[]` | Route-scoped non-JSON exceptions with `host` plus at least one of `methods`, `path_prefixes`, `path_suffixes`, or `content_types` |

**Requirements and fail-closed behavior:**
- `redaction.enabled: true` requires `request_body_scanning.enabled: true` because the rewrite hook lives in the request-body scan path.
- Rewrites only operate on complete JSON payloads. Non-JSON HTTP bodies and non-JSON complete WebSocket messages are blocked unless the destination host is on `allowlist_unparseable` or the request matches `allowlist_unparseable_routes`.
- Outbound WebSocket fragments are blocked while redaction is enabled. The proxy cannot safely rewrite partial JSON messages.
- Successful rewrites add a `redaction` summary to the signed action receipt only when one or more values were replaced; untouched requests keep the legacy receipt bytes unchanged.

Hash redaction classes require a self-labeled prefix such as `sha256:<64 hex chars>` or `sha-256=<64 hex chars>`. Bare fixed-width hex strings are left alone so opaque OAuth client secrets and session tokens are not corrupted. AWS SigV4 pre-signed URLs also keep the access-key ID inside a structurally valid `X-Amz-Credential` parameter unchanged; the same access-key shape is still redacted everywhere else.

## Request Policy

Allow-by-default deny/warn safety rails on outbound HTTP API operations. A request forwards unless a rule matches; there is deliberately no section-level `default_action` knob, so the section can never be configured into default-deny. Request policy is not a DLP scanner and not a behavioral allowlist. It composes with both. It runs **before** the learn-lock contract gate so a contract allow can never suppress an operation-policy block, and it is independent of `request_body_scanning` (it reads a body itself only when a route-matched operation predicate or batch endpoint needs one).

Rules match on route (host, effective HTTP method, normalized path, content type) and, optionally, on an extracted GraphQL operation predicate.

```yaml
request_policy:
  enabled: true
  on_parse_error: block              # block (default) | warn | allow
  on_opaque_operation: block         # block (default) | warn | allow
  on_undecodable_encoding: block     # block (default) | warn | allow
  rules:
    - name: "block-graphql-account-mutations"
      action: block
      reason: "account-state mutations require human review"
      route:
        hosts: ["api.example.com", "*.example.net"]
        methods: ["POST"]
        path_prefixes: ["/graphql"]
        content_types: ["application/json"]
      graphql:
        operation_types: ["mutation"]
        root_field_patterns: ["^delete", "^transfer"]
    - name: "warn-on-admin-deletes"
      action: warn
      shadow: true
      reason: "shadow rollout of admin DELETE guard"
      route:
        hosts: ["api.example.com"]
        methods: ["DELETE"]
        path_patterns: ['^/admin/']
  batch:
    - route:
        hosts: ["api.example.com"]
        methods: ["POST"]
        path_prefixes: ["/$batch"]
      requests_field: "requests"
      method_field: "method"
      url_field: "url"
      body_field: "body"
      max_sub_requests: 64
```

| Field | Default | Description |
|-------|---------|-------------|
| `enabled` | `false` | Enable request policy. When disabled the matcher allows everything. |
| `on_parse_error` | `"block"` | Action when an operation predicate's route matches but the body fails to parse: `block`, `warn`, or `allow`. Fail-closed default. |
| `on_opaque_operation` | `"block"` | Action when an operation predicate's route matches but the operation is opaque (for example a GraphQL Automatic Persisted Query that ships only a hash): `block`, `warn`, or `allow`. Fail-closed default. |
| `on_undecodable_encoding` | `"block"` | Action when a body predicate or batch endpoint needs the body and `Content-Encoding` is a coding Pipelock doesn't decode: `block`, `warn`, or `allow`. Fail-closed default. The block record reads `<rule name>: undecodable_content_encoding` and the warn record carries `cause=undecodable_content_encoding`, so the log shows the body was not decoded for policy inspection. |
| `rules` | `[]` | Operation safety-rail list. |
| `batch` | `[]` | JSON batch endpoints whose sub-requests are evaluated recursively. |

On upgrade, Pipelock blocks a body whose `Content-Encoding` it doesn't decode, even when `on_parse_error` is `warn` or `allow`. That includes an unknown coding, a stacked coding, and a supported coding that doesn't finish. A plaintext body labeled with one of those codings is refused too, because the bytes aren't inspected. Set `request_policy.on_undecodable_encoding: allow` to permit those bodies through this check; `warn` records a warning and permits them. Other checks can still block them. A single `gzip`, `x-gzip`, or `deflate` body that finishes is unchanged and is matched on the decoded text. An `except` rule still blocks an undecodable body. Request body scanning, when it is enabled, still refuses a coding it doesn't decode on its own.

**Rule fields:**
- `name:` bounded, metric-label-safe rule identifier.
- `action:` `block` or `warn`. Per-rule only. There is no section-level default.
- `shadow:` when `true`, log the would-be action and forward anyway. A shadow match never enforces, and an enforced match always wins over a shadow match of equal strictness.
- `reason:` operator-facing explanation surfaced on the block. Never logged with request content.
- `route:` which requests the rule applies to (see below).
- `graphql:` optional GraphQL operation predicate (see below).
- `discriminator:` optional top-level JSON field predicate (see [Discriminator predicate](#discriminator-predicate)).
- `except:` optional exact JSON string exception on an enforced `block` rule (see [Exact JSON exception on a block rule](#exact-json-exception-on-a-block-rule)).

When a rule sets both `route` and `graphql`, **both must match**: the route selects the request, then the predicate is evaluated against the operations extracted from its body.

**Route fields** (`route`): an empty constraint matches any value for that dimension; a request matches the route only when every non-empty constraint is satisfied. Within a single dimension (multiple hosts, or `path_prefixes` plus `path_patterns`) matching is OR.

| Field | Description |
|-------|-------------|
| `hosts` | Exact host or `*.suffix` wildcard. A `*.example.com` pattern matches the apex `example.com` and any subdomain. Lowercased and its trailing dot removed at load; a URL, `host:port`, interior wildcard, or malformed label is refused, not silently stripped. The request's host is compared without its port. |
| `methods` | HTTP verbs, normalized to uppercase. Matched against the **effective** method (see method-override note below). |
| `path_prefixes` | Literal prefixes of the normalized path. |
| `path_patterns` | RE2 patterns against the normalized path. Path case is preserved during normalization (IDs are case-sensitive); use a `path_pattern` for case-insensitive matching. |
| `content_types` | Media types with parameters (charset, boundary) stripped, lowercased. |

Paths are normalized before matching: bounded repeated percent-decoding (so a multi-encoded `..%252e` segment cannot hide from dot-segment removal), per-segment `;parameter` stripping, and dot-segment / double-slash collapsing.

**Method-override handling:** a request that tunnels a different method through `X-HTTP-Method-Override`, `X-Method-Override`, or `X-HTTP-Method` is evaluated against **both** the base method and the overridden method, and the stricter result wins. This stops a `POST` with `X-HTTP-Method-Override: DELETE` from dodging a `DELETE`-scoped rule, and equally stops a real `POST` from being downgraded by an override the upstream ignores.

**GraphQL predicate fields** (`graphql`): applied after the route matches. A request matches when **any** extracted operation satisfies the predicate. Every operation in a document or batch is evaluated, never just the first. At least one of the two fields must be set.

| Field | Description |
|-------|-------------|
| `operation_types` | `query`, `mutation`, and/or `subscription`. When set, the operation kind must be in this list. |
| `root_field_patterns` | RE2 patterns against the operation's resolved root field names. Aliases are resolved to the real field and top-level fragment spreads / inline fragments are expanded, so a deny rule matches the field that actually executes, not a cosmetic alias or a field hidden inside a fragment. |

GraphQL operations are extracted from `application/json` bodies (single object or batched array) and from GraphQL-over-GET query strings (`?query=...&operationName=...`). A body that is not valid GraphQL-over-HTTP JSON, or that contains a query that fails to parse, fails closed via `on_parse_error`. A request element carrying no inline query (an APQ hash, an empty/missing `query`) is opaque and fails closed via `on_opaque_operation`. Duplicate fragment names, fragment cycles, unresolved spreads, and expansion-budget exhaustion all make the document unclassifiable and fail closed.

> **Scope GraphQL rules by path, not content type.** A GraphQL-over-GET request carries no body and therefore no `Content-Type`, so a rule whose route sets `content_types: ["application/json"]` silently never matches the GET form, even though the engine still extracts the operation from the `?query=` string. Constrain GraphQL rules with `path_prefixes` / `path_patterns` for the GraphQL endpoint, or leave `content_types` empty, so one rule covers both the POST-body and GET-query transports.

### Discriminator predicate

As an alternative to the GraphQL predicate, a rule can carry a `discriminator` predicate that matches a single top-level JSON body field against RE2 value patterns. This handles non-GraphQL JSON APIs that signal the operation through a discriminator key (an action, type, or command field).

```yaml
  rules:
    - name: "block-account-close-commands"
      action: block
      reason: "account-close commands require human review"
      route:
        hosts: ["api.example.com"]
        methods: ["POST"]
        path_prefixes: ["/rpc"]
        content_types: ["application/json"]
      discriminator:
        field: "action"
        value_patterns: ["^account\\.close$", "^account\\.delete$"]
```

| Field | Description |
|-------|-------------|
| `field` | The top-level JSON object key carrying the operation discriminator. A dotted name is treated as a single literal key today; nested paths are a future extension. |
| `value_patterns` | RE2 patterns matched against the string value at `field`. The predicate matches when any pattern matches. At least one pattern is required (a discriminator with no patterns can never match). |

Semantics, all fail-closed:

- A string value at `field` is matched against `value_patterns`; the predicate matches when any pattern matches.
- An absent `field` does not match. The allow-by-default rail forwards unless another rule matches.
- A present but non-string value, a top-level body that is not a JSON object, or a duplicated target key (including a case-insensitive alias) is opaque and fails closed via `on_opaque_operation`.
- A body that is not valid JSON fails closed via `on_parse_error`.

A rule may set both `graphql` and `discriminator`; when it does, both predicates must match (in addition to the route). The discriminator predicate is evaluated on every HTTP transport and per WebSocket text frame, the same surfaces as the GraphQL predicate, and it folds into the canonical policy hash.

### Exact JSON exception on a block rule

Use `except` when a narrowly scoped block rule must permit one exact top-level JSON string value. The exception applies only after the body is fully read and parsed. A missing or duplicate key (including a case-insensitive alias), different value or case, non-string value, malformed JSON, or unreadable body keeps the block active, even if `on_parse_error` or `on_opaque_operation` is `warn` or `allow`.

```yaml
  rules:
    - name: "block-move-except-archive"
      action: block
      route:
        hosts: ["api.service.example.com"]
        methods: ["POST"]
        path_patterns: ["/items/.+/move$"]
      except:
        field: "destinationId"
        values: ["archive"]
```

`except` requires an enforced `block` rule scoped by host, a body-carrying method (`POST`, `PUT`, `PATCH`, `DELETE`, or `QUERY`), and path. It cannot be combined with `graphql` or `discriminator`. Values are compared after JSON decoding and must match exactly, including case. A batch sub-request is inspected with the same rule; but if the rule's route also matches a `batch` envelope, the envelope request itself is blocked unconditionally; its own JSON fields can never exempt it, because an envelope is not an individual request. The exception is evaluated only on extracted sub-requests. This exception is a narrow allowance within the named rule; other matching rules still apply.

To exercise `except`, send a body-carrying request through the forward proxy. The `/fetch` endpoint accepts only GET requests, and `forward_proxy.enabled` defaults to `false`, so enable the forward proxy (or use the reverse proxy) for a POST test.

### Batch endpoints

A JSON batch endpoint wraps multiple sub-requests in one outer request, each carrying its own method, URL, and body. When an outer request route-matches a `batch` entry, request policy parses the envelope and evaluates **every** sub-request against the full rule set: host inherited from the outer request, plus the sub-request's effective method, normalized path, any GraphQL operation in its body or URL query, and its JSON body for `discriminator` and `except` predicates (a sub-request body that is absent or not valid JSON is uninspectable for those predicates: `on_parse_error` for a `discriminator` rule, always `block` for an `except` rule). The strictest decision across all sub-requests wins, so a dangerous operation cannot evade a rule by being wrapped in a batch.

| Field | Default | Description |
|-------|---------|-------------|
| `route` | n/a | Which requests are treated as a batch envelope (same route fields as a rule). |
| `requests_field` | `"requests"` | JSON field holding the sub-request array. |
| `method_field` | `"method"` | Sub-request method field. |
| `url_field` | `"url"` | Sub-request URL/path field. |
| `body_field` | `"body"` | Sub-request body field. |
| `max_sub_requests` | `64` | Cap on sub-requests evaluated per batch. Over the cap, the envelope fails closed via `on_parse_error`. |

The envelope field names default to the common OData-style JSON batch shape (`requests[].{method,url,body}`); override them for a differently shaped envelope. A sub-request whose method or URL field is missing or not a string fails closed (it must not silently evaluate as `method="" path="/"`). Nested batches are expanded up to a fixed depth; beyond that depth a sub-request that itself targets a batch endpoint fails closed regardless of configuration. An unread, oversize, or unparseable envelope fails closed via `on_parse_error`. An envelope or sub-request object with an exact duplicated JSON key, or a case-insensitive alias of a configured envelope field, is blocked outright (rule `batch`, reason `batch contains duplicate JSON keys`) regardless of `on_parse_error`, on every configured batch endpoint.

### Transport coverage

Request policy is enforced on the fetch proxy, forward proxy, CONNECT, TLS interception, reverse proxy, and redirect hops. On every HTTP transport it runs before the contract gate. `on_undecodable_encoding` applies where that path reads an HTTP body: the forward proxy's absolute-URI requests, CONNECT after TLS interception, and the reverse proxy. CONNECT metadata, redirect hops, fetch, and WebSocket frames don't decode `Content-Encoding` on this path. WebSocket is covered on two surfaces: the upgrade handshake is matched route-only (host, `GET` method, path, content type), and once the socket is open each complete, UTF-8-validated client text frame is evaluated per frame as an operation body over the handshake route (the upgrade is a `GET`, so the effective method is `GET`). The per-frame body-predicate gate is checked against the live matcher on each frame rather than cached at upgrade, so a hot-reloaded rule applies to already-open sockets, and benign routes still pay no JSON-parse cost. Fragmented frames and binary frames are not evaluated as operation bodies (documented limit).

When a route-matched operation predicate or batch endpoint needs a body that cannot be inspected, the request is blocked outright, independent of the `on_parse_error` / `on_opaque_operation` settings (those apply only to a fully-read body that fails to parse). A body counts as uninspectable when it is unread, exceeds `request_body_scanning.max_body_bytes` (default 16 MiB), or hits a read error. The bounded read has already consumed the body stream, so the request can no longer be forwarded intact. A fully read body in a coding Pipelock doesn't decode is a separate case: `on_undecodable_encoding` decides it, and `warn` or `allow` can still forward the original bytes. A request with no body, and a rule that doesn't inspect a body, still skip the read.

### Enforcement, audit, and receipts

A matched rule records a decision metric and an audit event with bounded, operator-defined labels only, never body or matched content. An enforced (non-shadow) `block` returns HTTP 403 with the `request_policy_deny` block reason and, when a receipt emitter is configured, a correlated receipt. `warn` and `shadow` matches are logged and counted, then forwarded. With `enforce: false`, a block that comes only from a configured rule matched on fully inspected content is logged as an `anomaly` with `would_block=true` and the request is forwarded. That observation writes no `blocked` event, no block receipt, and no block-reason header. The decision metric records the action `audit_block`. These still refuse in audit mode: a body the `on_parse_error`, `on_opaque_operation` or `on_undecodable_encoding` setting blocks (each defaults to `block`; `warn` and `allow` forward), an `except` rule whose body can't be compared with the exception, an unreadable or oversize body, and a key-integrity or batch-integrity failure. A body can't be compared when it doesn't parse; for an exact-request exception, when it repeats a JSON key at any depth; for a field exception, when it isn't a JSON object, repeats the exception field, or carries a case variant of that field. A body that was compared and doesn't match is an ordinary rule match and is observed. A request admitted with no config refuses. The observation needs enforcement off both when the connection was admitted and when the rule is evaluated, so a reload to `enforce: true` applies to the next request or frame on an open TLS-intercepted tunnel or WebSocket, and a connection admitted under enforcement keeps refusing after a reload to `enforce: false`. `warn` and `shadow` keep the behavior above in both modes.

## WebSocket Proxy

When a client offers WebSocket subprotocols (`Sec-WebSocket-Protocol`), Pipelock completes the upstream handshake before upgrading the client and returns the subprotocol the upstream selected. Every offer is forwarded and scanned, including offers on separate header lines. Because the client is not upgraded until the upstream answers, a failure on this path is an HTTP response instead of a 101 followed by a close frame: 403 for a refused destination, 502 for a failed upstream handshake (including an upstream that selects a subprotocol the client did not offer), and 400 for an invalid client handshake, which is refused before any upstream connection. Handshakes without a subprotocol offer are unchanged.

Before the upstream handshake, Pipelock scans the complete supplied target URL, including userinfo and fragments. Core credential findings in those components refuse the handshake with HTTP 403, even when enforcement is disabled. Admission and session evidence use the same URL.

The same handshake scans the headers that will be forwarded upstream. A finished finding follows the effective action, which is `request_body_scanning.action` unless a matched non-core pattern has a `pattern_actions` entry, and the strictest action wins when several patterns match. `block` refuses the handshake, and `warn` or enforcement off logs the finding and continues, except for findings that are refused whatever the action is. Those are an inspection-limit finding in every mode, a critical-severity match while enforcement is on (unless it is a non-core pattern whose `pattern_actions` entry is `warn`), and a core credential while enforcement is off. An unfinished header scan is not forwarded. When that scan had already matched a credential, the handshake is refused and the audit and receipt keep the pattern name, including when the action is `warn` or enforcement is off. When it matched nothing and the client disconnected, or the proxy is shutting down, the event is `request_canceled`, the response is HTTP 503 with no block reason, and there is no block receipt. A stop Pipelock itself caused, such as a revoked license or an airlock ending the connection, stays a scan-error refusal.

WebSocket scanning via `/ws?url=ws://upstream:9090/path`. Client-to-server text frames are scanned for DLP, and by any wording rules that are on (governed by `request_body_scanning`); server-to-client text frames get wording rules only, with no DLP in that direction. Content split across messages is scanned joined (DLP for client messages, wording rules for server messages): raw text through a trailing window, and JSON messages per string field plus a stream-level text window (see `cross_message_field_limit`). Wording rules check client messages one at a time. Per-field tails retain JSON strings; numeric values use the separate typed numeric scanning path. Fragment reassembly handles split messages in scan-only mode; when `redaction.enabled` is on, outbound fragmented client messages fail closed because the proxy only rewrites complete JSON messages.

```yaml
websocket_proxy:
  enabled: false                # Requires restart to change
  max_message_bytes: 1048576    # 1MB
  max_concurrent_connections: 128
  scan_text_frames: true
  allow_binary_frames: false
  strip_compression: true       # Required for scanning
  max_connection_seconds: 3600
  idle_timeout_seconds: 300
  origin_policy: rewrite        # rewrite, forward, or strip
  forward_cookies: false
  cross_message_field_limit: 0  # 0 = default (512), max 4096
```

| Field | Default | Restart? | Description |
|-------|---------|----------|-------------|
| `enabled` | `false` | **Yes** | Enable /ws endpoint |
| `max_message_bytes` | `1048576` | No | Max assembled message size |
| `max_concurrent_connections` | `128` | No | Connection limit |
| `scan_text_frames` | `true` | No | Scan outbound text and Ping/Pong payloads for secrets. Wording rules that are on check text in both directions and inbound Ping/Pong payloads, not outbound ones |
| `allow_binary_frames` | `false` | No | Allow binary frames (not scanned) |
| `strip_compression` | `true` | No | Accepted for compatibility; the relay always disables permessage-deflate and rejects compressed (RSV1) frames regardless of this value, so frames are always scanned uncompressed |
| `max_connection_seconds` | `3600` | No | Upstream WebSocket setup/dial deadline |
| `idle_timeout_seconds` | `300` | No | Close established connections after this much inactivity |
| `origin_policy` | `"rewrite"` | No | Origin header: rewrite, forward, or strip |
| `forward_cookies` | `false` | No | Forward client Cookie headers to upstream |
| `cross_message_field_limit` | `0` (512) | No | JSON fields per connection and direction whose trailing text is joined with the next text message, so a value split across messages is scanned as one. A message that cannot be joined within this budget closes the connection; raise it for clients that send large JSON messages such as tool schemas. Maximum 4096 |

Cross-message joining keeps, per connection and direction, the trailing text of each JSON string field plus one stream-level window fed by text members (`text`, `delta`, `arguments`, `partial_json`, `thinking`, `input`, `output`, and a delta's `content`, `reasoning_content`, `reasoning` and `refusal`) and by changed string members of `choices`, `tool_calls` and content-block elements, and scans each new value joined with them. A message with more JSON leaves than the per-message limit (1024, or twice `cross_message_field_limit` if larger) is joined only as far as it was partitioned; after such a message, any later message that adds a string field the connection is not already tracking fails closed. The same applies to SSE responses, whose per-message limit is fixed at 1024 leaves. Neither the 1024-leaf limit nor the 512 default is taken from a provider specification; both are bounds chosen for observed message shapes, and the WebSocket budget is configurable.

## DLP (Data Loss Prevention)

Scans URLs for secrets and sensitive data using regex patterns. Built-in patterns cover API keys, tokens, and credentials. Runs before DNS resolution to prevent exfiltration via DNS queries. Matching is case-insensitive. The `AWS Access ID` pattern is only a first pass, described under [AWS access key IDs](#aws-access-key-ids).

```yaml
dlp:
  scan_env: true
  card_bare_action: block
  secrets_file: ""              # path to known-secrets file
  min_env_secret_length: 16
  include_defaults: true        # merge user patterns with built-in patterns
  patterns:
    - name: "Custom Token"
      regex: 'myapp_[a-zA-Z0-9]{32}'
      severity: critical
    - name: "Telegram Bot Token"
      regex: '[0-9]{8,10}:[A-Za-z0-9_-]{35}'
      severity: critical
      exempt_domains:            # skip this pattern for these destinations
        - "api.telegram.org"
```

| Field | Default | Description |
|-------|---------|-------------|
| `card_bare_action` | `block` | `block` or `warn`. Only `warn` permits possible card numbers in non-URL text: uncorroborated, bare contiguous digit runs that pass the card checksum. Omitted, null, and blank values use `block`. |
| `scan_env` | `true` | Scan environment variables for leaked values |
| `secrets_file` | `""` | Path to file with known secrets (one per line) |
| `min_env_secret_length` | `16` | Min env var value length to consider |
| `include_defaults` | `true` | Merge your patterns with the 75 built-in patterns |
| `patterns` | 75 built-in | DLP credential detection patterns |
| `patterns[].validator` | `""` | Post-match checksum validator: `luhn`, `mod97`, `aba`, `wif`, `dea`, or `npi` |
| `patterns[].keywords` | `[]` | Optional literal, case-insensitive nearby labels for custom patterns; 1 to 50 terms, each 3 to 90 Unicode scalar values before and after DLP normalization |
| `patterns[].keyword_window` | `50` with keywords | Characters on each side of the candidate, from 1 to 300; every keyword must fit wholly within one side; requires nonempty keywords |
| `patterns[].exempt_domains` | `[]` | Domains where this pattern is not enforced (wildcard supported) |
| `patterns[].action` | `""` | Per-pattern action override. Only `warn` is supported. When set to `warn`, matches allow traffic through without enforcement. See the [false positive tuning guide](guides/false-positive-tuning.md) for the rollout workflow. Built-in default patterns cannot be set to warn. |

There is no top-level `dlp.action` setting. DLP enforcement is transport-specific:

- Ordinary URL/query block findings use `enforce`, which defaults to `true`, including with `mode: audit`. With `enforce: false`, ordinary findings are logged and forwarded unless an independent control blocks the request. Core credentials still block; SSRF, transport safety checks and configured adaptive escalation can also refuse traffic.
- HTTP request body/header scanning uses `request_body_scanning.action`.
- MCP input scanning uses `mcp_input_scanning.action`.
- `response_scanning.action: strip` rewrites inbound text that matched a wording rule. It isn't a DLP action.

### Card confidence and bare-number policy

All presets use `dlp.card_bare_action: block`. Set it to `warn` only if you accept warning-only handling of possible card numbers (uncorroborated bare digit runs that pass the card checksum) in non-URL text. URL/DNS, decoded or obfuscated numbers, grouped cards (including non-canonical space/dash groups), and reconstructed string cards keep blocking. Other DLP rules and known-secret checks still apply.

Payment keywords within 100 runes on either side, nearby `MM/YY` or `MM/YYYY` expiry dates, and payment-related JSON keys promote a candidate to blocking. This includes decimal and tab/line-separated forms that pass without payment context. The payment vocabulary is based on the [Microsoft Purview credit card sensitive information type](https://learn.microsoft.com/en-us/purview/sit-defn-credit-card-number); Pipelock uses its own 100-rune window and only promotes severity.

Signed receipt content uses a stricter policy independent of `card_bare_action`: real card numbers are rejected or redacted in plaintext and decoded views, including separator and field splits. Exact published test card numbers remain allowed unless another known-secret rule matches. Redaction retains its existing coverage and also covers newly corroborated candidates. A reload from `block` to `warn` reports a security downgrade; strict reload policy can refuse it.

### Validated Patterns

Some patterns include a `validator` field for post-match checksum verification. When set, regex matches are passed through a checksum algorithm before being flagged. This eliminates false positives from random numbers that happen to match the pattern format.

The `dea` validator checks the seven-digit [DEA checksum](https://terminology.hl7.org/NamingSystem-USDEANumber.html). The regex selects the registrant prefix and must include the two-character prefix plus seven digits. The validator extracts DEA tokens from the whole regex match, so a match can also include a label. It checks every token until one passes, preserving detection after an invalid decoy. The `npi` validator checks exactly ten digits using the [CMS NPI check-digit algorithm](https://www.cms.gov/Regulations-and-Guidance/Administrative-Simplification/NationalProvIdentStand/Downloads/NPIcheckdigit.pdf), including the implied `80840` prefix. Like `aba`, `npi` extracts digits from the regex match, so the regex can include a label. These validators apply only when explicitly selected on a rule; adding support doesn't change existing patterns or installed bundles.

A checksum verifies structure, not registration, ownership, or confidentiality. A rule using a checksum validator won't flag a checksum-invalid value, including a mistyped identifier after an explicit label. Case folding and decoded scans still validate candidates, and a rejected candidate doesn't stop the search for later valid matches. Use a shape-only pattern if malformed identifiers must also be detected. An older engine rejects an unknown validator name by refusing the whole bundle at parse time with an integrity-class error, before it reads `min_pipelock` or `required_features`, so none of that bundle's rules load there. A bundle using `dea` or `npi` must therefore declare the first release that supports them in `min_pipelock` for newer engines and be published as a new bundle version; `required_features: ["checksum"]` does not gate these values because older engines already list it.

A local install validates the candidate before replacing an installed bundle. If an older engine rejects the validator, that install leaves the existing bundle in place. Upgrade engines before activating bundles that use new validator values, and use the installer rather than copying incompatible files into the rules directory.

Adding or changing a validator on an existing pattern produces a potential-downgrade warning on reload, even when its name and regex stay the same. Strict mode and required-receipt reloads reject that warning. Removing a validator restores shape-only matching and doesn't produce this warning.

Built-in validated patterns:
- **Credit Card Number** (`validator: luhn`) — Visa, Mastercard (including 2-series), Amex, Discover, JCB, UnionPay, Diners Club, Mir, and narrow Maestro ranges. Issuer prefix and length must validate. Luhn checksum rejects ~90% of random digit candidates. Bare contiguous numbers enforce by default. Space and dash groupings keep enforcing, including uneven groups (such as 8-8 or 6-10), spaces around dashes, and multiple spaces. Canonical groups also accept dots, slashes, or underscores. Other dotted groupings keep enforcing when they aren't a single decimal point between two digit groups. Tabs and line breaks remain boundaries; the detector doesn't delete them or join the two sides of a decimal to manufacture a card. It enumerates overlapping candidates without letting an invalid prefix or public example consume a later card. Explicit URLs use the URL component, DNS-label, decoding, and joined-query views, so splitting a card across URL components still enforces in outbound text. In inbound text, such as an MCP tool response, a card that appears only after joining separate URL values or list items (for example two 8-digit IDs in `ids=...,...`) is informational and forwarded. An inbound URL card still enforces when one value holds it contiguously or with space, dash, or dot separators, when it uses a standard card grouping even across parameters or from the path into the query, when decoding that join spells the whole number, or when the URL carries payment context. Exact published [processor test PANs](https://docs.stripe.com/testing#cards) are informational and don't suppress other cards or credentials. A custom Luhn regex retains whole-match validation. Standalone credit-card redaction keeps its legacy shape-only matches, including invalid checksums, and adds the new validated candidates and URL presentations; exact published test PANs are excluded.
- **IBAN** (`validator: mod97`) — International Bank Account Numbers. Validates ISO 13616 country codes and ISO 7064 mod-97 checksum. Rejects ~99% of false positives.
- **Bitcoin WIF Private Key** (`validator: wif`) — Base58Check decoding with SHA-256d checksum verification. Validates mainnet version byte (0x80) and 32/33-byte payload. Eliminates false positives from text that happens to contain 51-52 characters of the base58 alphabet.
- **Extended Private Key** (`validator: xprv`): Base58Check decoding with SHA-256d checksum verification for 111-character BIP-32/49/84 (`xprv`, `yprv`, `zprv`, `tprv`) and mainnet SLIP-132 (`Yprv`, `Zprv`) extended private keys (testnet SLIP-132 `uprv`/`vprv`/`Uprv`/`Vprv` are outside the default pattern). The 4-character prefix matches case-insensitively while the 107-character Base58 body stays case-sensitive. Validates the 4-byte version prefix, 78-byte payload length, and `0x00` private-key marker byte so random base64 blobs do not match.

To add ABA routing numbers (not in defaults due to higher false positive rate):

```yaml
dlp:
  patterns:
    - name: "ABA Routing Number"
      regex: '\b\d{9}\b'
      severity: low
      validator: aba
```

### Nearby keywords for custom patterns

Use `keywords` to narrow a noisy custom detector to values with a nearby label:

```yaml
dlp:
  patterns:
    - name: "Customer account number"
      regex: '[0-9]{16}'
      severity: high
      keywords: ["account", "customer id"]
      keyword_window: 50
```

A finding must pass the regex, any existing `validator:`, and the keyword condition. Keywords reduce noise for accidental leaks and do not stop deliberate exfiltration. An agent can omit the label. Prefer the [per-pattern checksum validators](#validated-patterns) as the stronger structural control when the identifier format has a checksum. Known-value scanning through `scan_env` or `secrets_file` doesn't depend on nearby labels.

Keywords are literal, case-insensitive substrings after DLP normalization. `api.key` includes a literal dot; `key` can match inside `monkey`. A complete keyword must occur outside the candidate and wholly within either side's window. Windows count Unicode scalar values, including ordinary spaces, tabs and newlines, rather than bytes or grapheme clusters. A keyword inside the regex match cannot corroborate itself. Either the source window outside the exact encoded candidate hull or the decoded window that produced the candidate may qualify. Whitespace and separator compaction do not shorten the source distance. If required context cannot be inspected within the existing decode budget, the existing inspection-incomplete policy applies.

For URL DLP, if a decoded candidate cannot be mapped to an exact source window, a keyword anywhere in the raw URL or its existing decoded and normalized DLP views qualifies, even beyond `keyword_window`. Exact windows still apply when mapping succeeds, and exhausted inspection budgets still refuse inspection.

Omitted, null, blank, or empty `keywords` keep ordinary matching. An omitted, null, or blank `keyword_window` uses 50 when keywords exist. Explicit windows must be integers from 1 to 300 and at least as long as every term. A non-null window without keywords is an error. Terms must be valid UTF-8, contain 3 to 90 Unicode scalar values before and after normalization, and have no controls, leading/trailing whitespace, or duplicates under normalization and case folding. Internal spaces and punctuation remain literal. The optional keywords, list and term bounds, default distance, and distance range follow [AWS Macie custom data identifiers](https://docs.aws.amazon.com/macie/latest/user/cdis-options.html). Pipelock searches both sides and requires disjoint context.

Core patterns, compiled defaults, and unchanged canonical built-in detectors reject keywords. Custom replacements with different non-core regexes can use them. Existing presets and signed rule bundles don't add this control; bundle YAML rejects these fields. Upgrade engines before activating configuration that uses them.

Enabling a gate, removing a keyword, replacing terms without retaining the old set, or shrinking the window produces an existing coverage-reduction warning on reload. Strict and required-receipt contracts reject such reloads and retain the active generation. Adding terms, enlarging the window, removing the gate, and equivalent order/case/default spellings don't produce that keyword warning. Startup warns that unlabeled values are excluded.

Traffic consumers share candidate acceptance in the scanner: fetch, forward proxy and CONNECT destination checks use URL DLP; HTTP headers and bodies, intercepted CONNECT content, outbound WebSocket text, and MCP stdio/HTTP/SSE/WebSocket content use text DLP. The control adds no scan to fetch responses or server-to-client WebSocket text, which get wording rules only, or to encrypted CONNECT bodies without interception. Existing stream and structured-content joins keep their boundaries. Git scanning evaluates an added line. `pipelock audit` scans with built-in patterns; its `--config` option supplies suppressions and does not activate custom DLP patterns or their keywords. Sentry privacy scrubbing deliberately ignores keywords and still redacts unlabeled regex matches.

Accepted findings retain the credential-only span and value identity. Receipts bind the effective keyword policy through configuration identity; a credential transform recipe alone doesn't independently prove nearby context. A missing keyword produces no custom finding or warn event. Other detectors and the calling surface's action still apply.

### Pattern Merging

When `include_defaults` is true (default), your patterns are merged with the built-in set by name. If you define a pattern with the same name as a built-in, yours overrides it. New built-in patterns added in future versions are automatically included.

Set `include_defaults: false` to use only your patterns.

### Per-Pattern Domain Exemptions

Use `exempt_domains` to skip a specific DLP pattern for specific destination domains. Other patterns still fire, and response scanning remains active. Supports wildcard matching (`*.example.com` matches `sub.example.com` and `example.com`).

**Scope:** `exempt_domains` applies to URL-based scanning only (fetch proxy, forward proxy, WebSocket, TLS intercept). It does not apply to MCP input scanning (which has no destination domain) or environment variable leak detection (`scan_env`). To suppress those, use the `suppress` section.

This is useful for APIs that embed credentials in URL paths by design (e.g., Telegram bot API uses `/bot<token>/sendMessage`). The token should be allowed when talking to Telegram but blocked if it appears in requests to other domains.

On a built-in provider-key pattern, `exempt_domains` never extends the compiled audience and never removes it. An entry the audience already covers loads, produces a warning, and is ignored; remove the stale entry when you update the config. An entry outside the audience is honored for that destination only and produces a warning, because the credential can then leave for a host its vendor does not own. Changing a built-in's regex, severity, validator, or action replaces the built-in and drops its compiled audience, and `pipelock check` warns when that happens. For a credential class Pipelock does not ship, use a custom pattern:

```yaml
dlp:
  patterns:
    - name: "Internal Provider API Key"
      regex: '\bintprov_[A-Za-z0-9_-]{32,}\b'
      severity: critical
      exempt_domains:
        - "api.provider.example"
```

Selected built-in provider-key patterns, the Google OAuth access-token pattern, and the messaging-platform token patterns (Discord and Slack) carry a compiled, immutable credential-audience host set. GitHub token classes (`GitHub Token`, `GitHub Fine-Grained PAT`), `GitLab PAT`, and `GitLab CI Job Token` do too. The other GitLab token classes (deploy, runner, trigger, OAuth application secret, SCIM, and service tokens) have no audience and block on every destination. When one of those credentials is sent to its API authority over an encrypted scheme, on the header that provider documents, the applicable request and WebSocket DLP checks allow that one match and record `dlp_credential_audience_allow`; the counter is `pipelock_dlp_credential_audience_allows_total{pattern,surface}`. Provider-key and messaging-token allowances require the documented authentication header and API endpoint; arbitrary body, URL, and WebSocket-frame copies stay blocked. Google API keys have a separate allowance for exactly one whole `key` query value on the compiled Google API routes; only that value is exempt from query entropy. The endpoint and carrier table is in [Provider-Key DLP Coverage](security/provider-key-dlp-coverage.md). Databricks workspace hosts and Pinecone data-plane hosts need explicit operator policy. Google OAuth access tokens are limited to a Bearer Authorization header on the exact hosts and API routes in the endpoint table: Gmail, Drive, Storage, the Cloud Code production and daily backends, AI code configuration, Clearcut telemetry, and OAuth user info. The compiled audience does not grant a `*.googleapis.com` wildcard or allow tokens in query strings or bodies. GitHub tokens are limited to `Authorization: Bearer` or `Authorization: token` at `api.github.com` and `uploads.github.com`. `GitLab PAT` is limited to `PRIVATE-TOKEN` or `Authorization: Bearer` at `gitlab.com`. Git over HTTPS is a separate, narrower rule: `GitHub Token`, `GitHub Fine-Grained PAT`, and `GitLab PAT` may travel as `Authorization: Basic` (for example `x-access-token:<token>` or GitLab's `oauth2:<token>`) over `https` to `github.com`, `gitlab.com`, or a declared enterprise host, and only on a git smart-HTTP or Git LFS path: `<repo>/info/refs?service=git-upload-pack` or `?service=git-receive-pack`, `<repo>/git-upload-pack`, `<repo>/git-receive-pack`, or `<repo>/info/lfs/...`. The path is checked as forwarded, and a percent-encoded path or one with `..`, `.`, or `//` segments does not qualify. Basic on any other path, Basic at `api.github.com`, and Bearer or token at `github.com` block. GitLab Basic is held to the same git paths; GitLab Bearer and `PRIVATE-TOKEN` use `/api/v4` at `gitlab.com`, and `GitLab PAT` also uses exactly `/api/graphql`; declared operator-owned hosts retain their instance API root. Any other Authorization scheme blocks for both. `GitLab CI Job Token` is limited to `JOB-TOKEN`. URL, body, other-header, and WebSocket-frame matches for those classes still block, including on the audience host. `JWT Token` carries one compiled audience of a different kind: `release-assets.githubusercontent.com`, the exact host GitHub redirects release downloads to with a GitHub-issued signed grant in the URL query. A JWT in the query of an `https` request to that host is allowed only when it has the exact shape of GitHub's grant: an HS256 header with no other fields, a 32-byte signature, claims limited to `aud`, `exp`, `iss`, `key`, `nbf`, and `path`, `github.com` as issuer, that host as audience, a `key` of the form `key` followed by up to three digits, a `path` naming GitHub's release-asset storage account, no repeated claim names, a lifetime of at most one hour, and a current time inside its validity window (allowing 15 minutes of clock skew, the tolerance Azure documents for this token format). A host clock off by more than that blocks GitHub release downloads, and the block reason says the grant is outside its validity window. It must also arrive as one whole query value, so `github.com/<owner>/<repo>/releases/download/...` works through the proxy. Every JWT in the query must pass that check: an unrelated token, or one riding beside a real grant, keeps the request blocked. The claims bind the token to its stated purpose; the signature is not verified, because GitHub signs the grant with HS256, a key only GitHub holds. A forged token that passes the claim check can only deliver its bytes to GitHub's own download storage, which the sender cannot read back. Only the query carries it: a JWT in the path, the host, a fragment, a header, a request body, or a WebSocket frame still blocks there, and so does the same JWT at any other host, including subdomains and lookalikes, unless an `exempt_domains` entry on the pattern names that host. Every other credential pattern still blocks in that URL. An `exempt_domains` entry on a `JWT Token` pattern that keeps the shipped regex, severity, validator and action follows the rule above: an entry that names the release host is ignored, and any other entry skips the pattern for that host only. Neither changes how the release host is judged. `Azure SAS Token` shares that exact host and is granted only next to a JWT this scanner has already verified as GitHub's release grant for that same host: GitHub's real redirect carries an Azure user-delegation SAS beside the grant, and the SAS itself cannot be verified by this proxy (it is an HMAC under an Azure key Pipelock does not hold), so it is trusted on the grant's claims and the destination, not on proof of issuance: a forged grant that passes the claim check can only deliver the SAS to GitHub's own storage, which the sender cannot read back. The SAS is allowed only over `https`, at that exact host, in the URL query, and only when the query also carries every signed parameter of Azure's user-delegation SAS shape (`sp`, `sv`, `sr`, `spr`, `se`, `skoid`, `sktid`, `skt`, `ske`, `sks`, `skv`, `sig`), with its expiry inside the same validity window; GitHub's unsigned response-header overrides (`rscd`, `rsct`, `response-content-disposition`, `response-content-type`) are not required. A SAS with no valid co-located grant, one whose grant names a different host, one on a lookalike or unrelated host (including a real Azure blob host), one missing a signed parameter, or one in the path, a header, a request body, or a WebSocket frame still blocks. A core-floor credential (`Slack Token`, `GitHub Token`, `GitHub Fine-Grained PAT`, `GitLab PAT`) placed in a URL query stays blocked, because the immutable core URL floor is evaluated first and a URL leaks the token into logs and history in ways a header does not. The same credential stays blocked for every other destination, including lookalike hosts. The compiled set itself is not YAML configuration: it cannot be extended or cleared. `dlp.github_enterprise_hosts` and `dlp.gitlab_hosts` name additional exact hosts for GitHub Enterprise Server, GHE.com, and self-managed or Dedicated GitLab. They do not accept wildcards, IP literals, ports, or URLs; name each exact API host (for GHE.com, the `api.` host of your subdomain). The git rule uses the same declared lists, so a declared host also accepts Basic on git transport paths; for GHE.com, git traffic goes to the subdomain itself, which must be declared separately. Adding a host widens the audience: config load warns, and a reload that adds a host warns and is refused in strict mode or while `flight_recorder.require_receipts` is on. Removing a host narrows the audience and reloads without a warning. A declared host is trusted with the credential: if that host is attacker-controlled, or later changes hands, it receives the token by design, so declare only instances your organization operates. In the default `header_mode: sensitive`, `PRIVATE-TOKEN` and `JOB-TOKEN` are in the scanned header list, like `Authorization`. A GitLab token on either header is therefore allowed only at `gitlab.com` or a host named in `dlp.gitlab_hosts`; for a self-managed or Dedicated GitLab instance, list its host there, or requests carrying those headers block by default, just as `Authorization: Bearer` does.

```yaml
dlp:
  github_enterprise_hosts:
    - "github.corp.example"
  gitlab_hosts:
    - "gitlab.corp.example"
```

AWS secret keys and private keys have no audience. For the non-core patterns the ordinary operator controls still apply, so `suppress`, `disable_patterns`, and a `warn` action all continue to work and each one warns at config load, naming the entry and the audience it widens; a core-floor member keeps its compiled audience but still refuses all three controls, as the core-floor note below describes. That is a deliberate choice: refusing the config instead would stop a previously valid deployment from starting on upgrade. This audience is not a license-gated detection feature. MCP input remains blocked because it has no verified upstream authority. See [Provider-Key DLP Coverage](security/provider-key-dlp-coverage.md) for included shapes, exclusions, and the custom provider-key path.

Top-level `suppress`, `request_body_scanning.disable_patterns`, and a `warn` entry in `request_body_scanning.pattern_actions` remain operator controls and DO apply to non-core built-in provider-key patterns. They do not edit the compiled audience set; they decide whether a match that falls outside it is enforced. Widening this way is a real security decision, so each one warns at load naming the entry and every match is audited. `exempt_domains` behaves differently on these patterns: an entry naming a host outside the compiled audience is honored for that host only and loads with a warning, and an entry that only repeats compiled audience hosts loads with a warning and is ignored. Core safety-floor patterns still reject `exempt_domains` at load. For a custom provider-key pattern that you own, use a narrowly scoped pattern and the controls appropriate to the carrier: `exempt_domains` for URL DLP and `suppress` for request-body or request-header DLP.

Core safety-floor patterns (`AWS Access ID`, `AWS Secret Key`, `GitHub Token`, `GitHub Fine-Grained PAT`, `GitLab PAT`, `Slack Token`, `Private Key Header`, `GCP Service Account Key`) cannot be exempted, suppressed, or downgraded by operator configuration. A pattern that reuses one of those names with `exempt_domains` is rejected at startup and on reload, and the configured scanner ignores the field for those names even if one slipped through. A core pattern may still carry a compiled audience. `Slack Token` is allowed in `Authorization: Bearer` at `slack.com/api/...` or exactly `mcp.slack.com/mcp`. `GitHub Token` and `GitHub Fine-Grained PAT` are allowed on an encrypted `Authorization` header at `api.github.com` and `uploads.github.com`. `GitLab PAT` is allowed on an encrypted `PRIVATE-TOKEN` or `Authorization` header at `gitlab.com`. `dlp.github_enterprise_hosts` and `dlp.gitlab_hosts` add exact enterprise hosts for those classes and do not replace the compiled public hosts. The credential stays blocked on every other destination. A declared host the operator does not control receives the credential by design. AWS secret keys and private keys never gain a destination allowance. The compiled hosts cannot be cleared from YAML.

### Built-in DLP Patterns (75)

| Pattern | Regex Prefix | Severity |
|---------|-------------|----------|
| Anthropic API Key | `sk-ant-` + 20+ token chars | critical |
| OpenAI API Key | `sk-proj-` + 20+ token chars | critical |
| OpenAI Service Key | `sk-svcacct-` + 20+ token chars | critical |
| OpenAI Admin Key | `sk-admin-` + 20+ token chars | critical |
| Fireworks API Key | `fw_` | critical |
| LLM Router API Key | `sk-or-v1-` + 20+ hex chars | critical |
| Answer Engine API Key | `pplx-` + 20+ token chars | critical |
| Web Research API Key | `tvly-` + 20+ token chars | critical |
| AWS Access ID | `AKIA\|ASIA` ([format](#aws-access-key-ids)) | critical |
| Amazon Bedrock Long-Term API Key | case-sensitive `ABSK` + base64 of `BedrockAPIKey-` + base64 payload | critical |
| Amazon Bedrock Short-Term API Key | case-sensitive `bedrock-api-key-` + fixed base64 preamble + base64 payload | critical |
| Google API Key | `AIza` | high |
| Google OAuth Client Secret | `GOCSPX-` | critical |
| Google OAuth Token | `ya29.` | critical |
| Google OAuth Client ID | `*.apps.googleusercontent.com` | medium |
| Stripe Key | `[sr]k_live\|test_` | critical |
| Stripe Webhook Secret | `whsec_` | critical |
| GitHub Token | `gh[pour]_` / `ghs_` + 36+ JWT-safe chars | critical |
| GitHub Fine-Grained PAT | `github_pat_` | critical |
| GitLab PAT | `glpat-` | critical |
| GitLab Deploy Token | `gldt-` | critical |
| GitLab Runner Token | `glrt-` / `glrtr-` | critical |
| GitLab CI Job Token | `glcbt-` | critical |
| GitLab Pipeline Trigger Token | `glptt-` | critical |
| GitLab OAuth Application Secret | `gloas-` | critical |
| GitLab SCIM Token | `glsoat-` | critical |
| GitLab Service Token | `gl(ft\|imt\|agent\|wt\|ffct)-` | critical |
| PostgreSQL Connection String | `postgres(ql)://user:pass@` | critical |
| MySQL Connection String | `mysql://user:pass@` | critical |
| MongoDB Connection String | `mongodb(+srv)://user:pass@` | critical |
| Redis Connection String | `redis(s)://user:pass@` | critical |
| Pipelock License Token | signed v1 and v2 license token shapes | high |
| GCP Service Account Key (always-on core pattern, not part of the 75 default count) | a `type` field set to `service_account` in JSON | critical |
| GCP Service Account Private Key ID | `"private_key_id":"<40 hex>"` | high |
| Azure Storage Account Key | `AccountKey=<88-char base64>` | critical |
| Azure SAS Token | `sig=<base64>%3D` / decoded `sig=<base64>=` | high |
| Slack Token | `xox[bpras]-` | critical |
| Slack App Token | `xapp-` | critical |
| Slack Refresh Token | `xoxe-` + 15+ token chars | critical |
| Slack Workflow Token | `xwfp-` + 15+ token chars | critical |
| Discord Bot Token | `[MN]*.*.*` / `mfa.*` | critical |
| Twilio API Key | `SK[a-f0-9]{32}` | critical |
| SendGrid API Key | `SG.` | critical |
| Mailgun API Key | `key-[a-zA-Z0-9]{32}` | critical |
| New Relic API Key | `NRAK-` | critical |
| Hugging Face Token | `hf_` | critical |
| Databricks Token | `dapi` | critical |
| Replicate API Token | `r8_` | critical |
| Together AI Key | `tgp_v1_` | critical |
| Pinecone API Key | `pcsk_` | critical |
| Groq API Key | `gsk_` | critical |
| xAI API Key | `xai-` | critical |
| DigitalOcean Token | `dop_v1_` | critical |
| Heroku OAuth Token | case-sensitive `HRKU-` + exactly 60 base64url characters, or a UUID | critical |
| Doppler Token | `dp.` + documented token kind + optional service config name + 40–44 alphanumeric chars | critical |
| 1Password Secret Key | `A3-` + six-character identifier + 26 secret characters, grouped 6-5-5-5-5 or 11-5-5-5 | critical |
| HashiCorp Vault Token | case-insensitive `hvs.`, or case-sensitive `hvb.` or `hvr.`, + 24+ base64url chars | critical |
| Vercel Token | `vercel_\|vc[piark]_` | critical |
| Supabase Service Key | `sb_secret_<22-char-random>_<8-char-checksum>` | critical |
| npm Token | `npm_` | critical |
| PyPI Token | `pypi-` + 85+ base64url chars | critical |
| Linear API Key | `lin_api_` + 40+ alphanumeric chars | high |
| Notion API Key | `ntn_` | high |
| Sentry Auth Token | `sntryu_` + 64 hex chars; `sntrys_` + base64 payload + `_` + 43 unpadded base64 chars; previous 40+ alphanumeric form also detected | high |
| age Secret Key | `AGE-SECRET-KEY-1` + 58 Bech32 chars (X25519 identity; checksum validity is not required for detection) | critical |
| JWT Token | JSON-object base64url header and payload, three segments | high |
| Private Key Header | `-----BEGIN.*PRIVATE KEY-----` | critical |
| Bitcoin WIF Private Key | `[5KL]` + base58 | critical |
| Extended Private Key | `[xyzt]prv` + Base58Check checksum | critical |
| Ethereum Private Key | `0x` + 64 hex | critical |
| Social Security Number | `\b\d{3}-\d{2}-\d{4}\b` | critical |
| Credit Card Number | BIN prefix + Luhn checksum | medium |
| IBAN | `[A-Z]{2}\d{2}` + mod-97 checksum | medium |
| Credential in URL | `password\|token\|secret=value` | high |

**JSON numbers and card matching:** Generic card detection inspects the written integer component of each complete JSON number. Fraction and exponent digits within that number are excluded. [RFC 8259 section 6](https://www.rfc-editor.org/rfc/rfc8259#section-6) supplies the number grammar; the integer-only interpretation is Pipelock policy. Exponents are not evaluated or rounded. A separate pass enumerates adjacent typed scalar candidates while retaining their boundaries. A match assembled from at least two JSON numbers alone is informational and forwarded. String-containing runs retain the existing whole-piece and bounded-window policy: 4/4/4/4 and 8/8 string splits enforce, while a 2/7/7 split found only by gluing pieces without separators is informational. Candidate windows overlap, so a rejected neighbor cannot hide a later card. A later enforcing finding always wins. A single number whose own integer component matches a card keeps normal enforcement, including fraction, exponent, and over-budget scalar spellings. Object keys neither contribute digits nor interrupt adjacent values. Booleans, null, and empty strings retain their positions and interrupt reconstruction. Labels alone cannot distinguish unrelated digit-string records from a split card. Known-value checks use the original numeric spelling, and redaction leaves informational joins unchanged. Malformed JSON retains conservative raw scanning or the transport's parsing refusal. A valid JSON object or array beyond the typed number or depth budget is refused.

Text DLP results have one reporting contract: `Matches` contains enforcing findings, and `InformationalMatches` contains warning-only evidence. `Clean` is true only when inspection completed and no enforcing findings remain. Informational findings do not stop later decoding, block a transport, trigger redaction, or escalate adaptive enforcement.

HTTP JSON request bodies, MCP request envelopes, scan API tool arguments, hook payloads and A2A JSON retain scalar types before extraction. Complete JSON object or array payloads in WebSocket text messages and generic SSE events receive the number policy, as do JSON documents carried in MCP content blocks or embedded resource text. Scalar SSE events and WebSocket text messages keep the plain text view. Typed number boundaries also carry into A2A stream joins; string-valued SSE metadata and HTTP headers keep ordinary scanning. MCP structured numeric response values also retain their separate known-value channel. Fetch responses and server-to-client WebSocket messages get wording rules only; this card policy does not add DLP to those paths. Rules using the `luhn` validator receive the numeric policy regardless of their name. Digits carried only in a single number's fraction or exponent remain outside generic card matching; there is no canonical exponent-value detection.

`Credential in URL` treats a line-start `key=value` as a credential only when `=` has no surrounding whitespace; spaced source or configuration assignments such as `token = value` are not this pattern's target. Query-style forms beginning with `?`, `&`, or `;` retain whitespace tolerance, so `? token = value` is still detected. Tabs are removed during DLP normalization before this grammar check, so tab-aligned assignments remain a documented false-positive residual. The whitespace-view refinement belongs to the unmodified built-in pattern; a renamed copy or a rule-bundle copy of the same regex keeps only the regex-level grammar.

#### AWS access key IDs

`AWS Access ID` finds an access key ID that stands alone: `AKIA` (long-term) or `ASIA` (temporary) and 16 more letters or digits, the 20 characters of the IDs AWS publishes. The end of the text, a space, a line break, an escaped line break, punctuation, a letter in the other case and another key ID all count as an edge.

| How the ID is written | Found |
|---|---|
| Capitals or lowercase, plain, in an env file, JSON or a URL | Yes |
| Encoded (base64, hex, percent or HTML escapes) | Yes |
| Split by spaces, line breaks or invisible characters | Yes. An `ASIA` ID also needs a digit, because words after "Asia" can come to the same length. |
| Split over query values, hostname labels, DNS names, JSON field values or tool arguments | Yes, on the same terms, when the parts follow one another. The place where two values meet counts as a space. A body field, stream event field, path part or semicolon-separated value that says only `ASIA` is read as a region. |
| Split over requests, stream events or WebSocket messages | Yes, in the text the parts add up to. Over requests, an ID in capitals is also found when other text, such as an argument name, stands between the parts. An `ASIA` one needs a digit before the next punctuation mark. A lowercase one is not. |
| Scrambled upper and lower case, in one piece | Yes, unless it touches a letter, a digit or `+ / - _`. In URL-decoded text a space counts as `+`. |
| Scrambled case and also split | No |
| Touching a digit or a letter in the same case, or inside a longer run | No |
| Longer than 20 characters | No. AWS allows up to 128 but publishes only 20. |

The last three limits describe plain text. Inside encoded text, in URLs, and in text joined from several requests, Pipelock can also find an ID that doesn't stand alone. Words on separate lines can also match without a digit when the same text holds an escape or a dotted name.

The IDs AWS gives users, roles, groups, policies and instance profiles (`AIDA`, `AROA`, `AGPA`, `ANPA`, `ANVA`, `AIPA`) aren't credentials and don't match. The candidate pattern's `A3T` prefix is not matched either. Words can still match when they start with "Asia" and come to exactly 20 characters, as one word or with a digit among them. So can `asia` beside a 16-character ID in the same letter case.

An access key ID can't sign a request without its secret access key. Pipelock refuses a lone ID anyway, because the secret may leave separately. It finds the secret key only beside a label such as `aws_secret_access_key`.

### Environment Variable Leak Detection

When `scan_env: true`, pipelock reads all environment variables at startup and flags URLs containing any env value that is:
- 16+ characters (configurable via `min_env_secret_length`)
- Shannon entropy > 3.0 bits/char
- Checked whole in raw, base64, base64url, hex, base32, and decimal-character-code form (comma- or space-separated, e.g. `65,75,73`)
- Also checked as a contiguous 16-byte-or-longer piece when the value itself is 16+ bytes with entropy above 3.0 (partial-disclosure matching always needs 16 contiguous bytes, whatever `min_env_secret_length` is set to). For URL-shaped values, only the password, query values, fragment, and path segments are matched in part. The URL block reason ends in `(partial N)` and text findings carry `partial_len`.

For text scanner findings, partial environment-value matches include `partial_len`. The Scan API's `dlp` findings do not expose that field, even with `include_evidence: true`; the encoded value is available in the finding's `evidence` instead.

This catches leaked API keys even without a specific DLP pattern for that provider.

Values shaped like a filesystem path are not collected, whatever the variable is named, because an agent mentioning its own install or config path is not leaking a secret. The recognised shapes are an absolute Unix path with at least two components (`/opt/app/bin`), a home-relative path (`~/.config/app`), a colon list of absolute Unix paths, an absolute Windows drive path with at least two components (`C:\Tools\App\app.exe`), and a UNC path with at least two components after the share (`\\server\share\team\app.exe`). Windows shapes use backslash separators only and reject `.` or `..` components, reserved filename characters, ASCII control characters, and `% & # ; + =`, so drive-relative, root-relative, device and list forms stay scanned. A secret stored in exactly one of these shapes is not matched by this check; other DLP patterns still apply to it.

Well-known non-secret system and runtime variables are also skipped by name (matched case-insensitively), including paths, shell/terminal/locale settings (`LANG`, `LANGUAGE`, `LC_*`, `XDG_*`), `TZ`, and proxy bypass lists (`NO_PROXY`, `npm_config_noproxy`). Proxy URL variables (`HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, `npm_config_proxy`, `npm_config_https_proxy`) remain scanned because they can embed credentials. Explicitly listing a value in `dlp.secrets_file` still scans it regardless of the variable name or path shape.

A copied fragment of a collected environment secret is caught too, starting at 16 bytes. A value longer than 4,096 bytes, such as an inline certificate or JSON key, is indexed at up to 4,081 evenly spaced 16-byte positions instead of every position, so a fragment is caught once it is long enough to cover one of them: about 18 bytes for an 8 KiB value and about 48 bytes for the largest single environment string Linux allows (128 KiB). Canary tokens use the same index. A single long value no longer stops Pipelock from starting.

DLP decoding accepts hex, percent-encoding, standard and URL-safe base64, RFC 4648 base32 in any ASCII case, RFC 4648 base32hex, JSON `\uXXXX` escapes, and HTML character references in URL query values. The shared URL and text DLP decode graph also supports:

- Decimal character-code runs, using the same parser as known-secret and canary matching. A run needs at least eight valid Unicode code points. Integral decimal and exponent forms are accepted; invalid, fractional, negative, and surrogate values end a run. Digits embedded in words or other encoding syntax aren't a numeric-literal list.
- Octal and binary character-code runs with an explicit `0o`/`0O` or `0b`/`0B` prefix on every number, following the [ECMAScript numeric literal grammar](https://tc39.es/ecma262/multipage/ecmascript-language-lexical-grammar.html#sec-literals-numeric-literals). They use the same eight-code-point floor. Commas and spaces can separate codes. Bare binary digits, legacy leading-zero octal, and separators inside a numeric literal aren't inferred.
- [Quoted-printable byte escapes and soft line breaks](https://www.rfc-editor.org/rfc/rfc2045#section-6.7), including CRLF and local LF line endings. Malformed escapes stay verbatim while valid escapes remain inspectable.
- Base64 runs mixing the [standard and URL-safe alphabets](https://www.rfc-editor.org/rfc/rfc4648#section-5). The symbols `+` and `-` both represent 62, and `/` and `_` both represent 63, so the mapping is unambiguous. Padding and invalid bytes retain the existing decoder checks.

These views also feed inbound wording rules, with their existing recursion ceiling. Text DLP is shared by request bodies, scanned headers, WebSocket text, and MCP arguments; response wording matching is shared by fetch, scanned forward/TLS-intercepted responses, WebSocket text, and MCP responses. CONNECT traffic without TLS interception has no body view. Structured numeric response leaves remain limited to known-value matching; they aren't fed to pattern DLP or wording rules.

Text DLP adds a terminal for separator-separated RFC 4648 encodings beyond the short-token normalizer limit. Built-in patterns and configured patterns with qualifying required literals inspect decoder outputs as well as input and text-preserving views. Configured patterns admitted only through finite character shapes inspect input and exact text-preserving views; binary decoder descendants and decoded images don't receive that additional shape-only inspection. Other configured grammars keep their existing coverage. See [encoded-content inspection](bypass-resistance.md#encoding-evasion) for the mechanism and cost limits.

The terminal charges distinct decoded byte offsets per exact source view, alphabet and phase against an 8 MiB allowance. A view of 4 KiB or more that differs from an already inspected view of the same text at only a few places, such as a whole-body copy with one escape decoded, reuses that inspection: it pays for and re-inspects only the changed bytes and the windows around them, and falls back to a full inspection when it can't prove the reuse exact. Outbound exhaustion refuses with `Uninspectable encoded content`, except in a request body or WebSocket client message under `enforce: false` (see [Unfinished body scans](#unfinished-body-scans)). Inbound exhaustion adds the informational warning `Partial encoded content inspection` and keeps forwarding when no other finding enforces. That warning can appear with `clean: true`; it records partial inspection, not an assurance that every encoded value was checked. An inbound text scan whose decoding stops at the percent-decoding round limit, the HTML entity pass limit, a decode walk's 4,096-candidate limit or its 8 MiB decoded-byte limit gets the same warning. Its whole-input decoder also warns when it skips an input over 8 MiB, even if the input is plain text. URL checks keep their own decode accounting and do not add this warning. Outbound uses different work accounting and can inspect a large terminal input without refusal; unfinished outbound decoding still refuses with `Uninspectable encoded content`, with the same exception. The existing warning hook carries it to audit and signed receipts where available. There is no separate configuration switch for this terminal.

Text DLP first tries to prove a text clean. The proof covers the same views and follows every encoding layer to its end. It has its own work limit, which grows with the size of the text, and draws on none of the budgets above. So it can finish on ordinary text that would otherwise run out, such as a long log of `key=value` lines, and that text passes without a finding. A text it can't prove clean gets the full scan with those budgets. Only the full scan reports findings and refusals. Some settings keep every text on the full scan, which is slower. Keyword-gated patterns do, and so do custom patterns with the `luhn` validator. A custom pattern that doesn't contain fixed text does if it can match anything outside printable ASCII, as `\s` and `.` can, or a match of three characters or fewer. So does a [canary token](#canary-tokens-v21) that is shorter than 16 characters (or than `dlp.min_env_secret_length`, if that is lower), still has a character outside ASCII once it's normalized, or has fewer than 8 characters besides separators.

Pipelock checks individual strings and joins them to look for secrets split across fields. It scans joined text over 128 KiB in overlapping sections. It can also split a shorter input or an individual string if decoding hits a limit. Each section includes up to 16 KiB of surrounding text on each available side, or more for long known secrets. Pipelock shortens long runs of spaces, invisible characters and repeated short text before choosing sections. It also scans a copy of the joined text with its escapes decoded and its long gaps shortened, where that copy differs. This finds values whose parts have escaped spaces or invisible characters between them. An encoded value split across messages can go undetected if more than 16 KiB of other text separates its parts. Pipelock also matches every rule once on the full joined text as written, so a match can be longer than a section.

If a section or string holds too many mixed encodings to decode in every combination, Pipelock reads it again in overlapping pieces of 1 KiB, and where needed of 256 or 64 bytes. The smallest pieces are decoded further, with up to 64 levels and 16,384 views. An encoded run of up to 4 KiB stays whole. One request can have 256 sections or strings read this way.

After eight sections or strings in one request reach a limit without finishing, Pipelock checks the remaining sections, and strings of 256 bytes or more, for secrets as written, without further decoding. The scan counts as [unfinished](#unfinished-body-scans).

When a client resends earlier messages, Pipelock can reuse checks for unchanged strings and sections. It keeps salted digests and match details such as rule names and positions. Reuse ends after 20 minutes without a request from that requester and can end sooner if space runs out or the scanner is replaced. A bound agent must use the same client address. Otherwise the client address, agent name, destination host and credentials in `Authorization`, `X-Api-Key`, `X-Goog-Api-Key` or `Api-Key` must match. Without a bound identity or one of these credentials, checks aren't reused across requests. Some results are excluded, including generic card matches and matches identified by a value shorter than 20 bytes.

One fixed five-minute deadline covers reading the request body, the scan and its admission wait; it is not a configuration setting. The same deadline covers client WebSocket frames scanned through this body path. While `enforce` is true, expiry refuses the request under every action, including `warn`, with `request body scan ran out of time`. HTTP callers return 503; WebSocket closes with 1011. With `enforce: false`, the body may be forwarded with a warning (see [Unfinished body scans](#unfinished-body-scans)). Audit and receipts describe an incomplete scan, not a detected secret. Decoding exhaustion refuses while `enforce` is true, and cancellation always does. Unfinished outbound decoding is never recorded as a clean result. DLP doesn't decode IIS `%uXXXX` escapes, Crockford base32, z-base-32, base58, ascii85, rot13, or reversed text.

#### Unfinished body scans

A request body scan can stop before it has read everything, because it reached the decoding limit or the five-minute deadline. What happens next depends on `enforce`:

- **`enforce: true`** blocks an unfinished body scan even when the action is `warn`.
- **`enforce: false`** can forward the body with a warning if scanning started and no other check blocks it. **A secret in unchecked content can leave.** Use `enforce: true` to block incomplete scans.

This applies to the forward proxy, intercepted HTTPS, the reverse proxy and scanned WebSocket client messages. Normal redaction and other blocking checks still apply. For example, a detected core credential can still block the request. If the deadline interrupts the secret check, Pipelock checks the extracted text as written for secret patterns. If the deadline expires while the request waits to start scanning, Pipelock refuses it even in audit mode. A retry may succeed.

Each one is logged as a `body_dlp` warning with the message `request body inspection incomplete`. It names the limit, the size in bytes, the destination host and the agent, and never quotes the body. It adds to `pipelock_body_dlp_hits_total` with `action="warn"`. A receipt with verdict `warn` carries the same reason when receipts are on. An unfinished scan alone adds no adaptive score.

These are still refused with `enforce: false`: a body over `max_body_bytes`, a content coding Pipelock can't read, request trailers, a failed read, a body that doesn't parse, failed or missing redaction, a compressed body that redaction would change, a scan stopped to protect the proxy's memory, a compressed upload other than a ZIP that exceeds the expansion limit, and `Uninspectable JSON number`. A ZIP over that limit is an unread upload and is sent with a warning; see **Office and archive uploads** above. Request headers and URLs, MCP tool arguments, A2A bodies and cross-request detection keep their own refusals. An open tunnel or WebSocket connection refuses its next unfinished body once a reload turns `enforce` on.

## Seed Phrase Detection

Detects BIP-39 mnemonic seed phrases in URLs, request bodies, headers, MCP tool arguments, WebSocket frames, and cross-request fragment reassembly. Seed phrase compromise is permanent and irreversible, making this a critical detection layer for crypto-adjacent deployments.

```yaml
seed_phrase_detection:
  enabled: true          # default: true (security default)
  min_words: 12          # minimum consecutive BIP-39 words to trigger (12, 15, 18, 21, or 24)
  verify_checksum: true  # default: true (validates BIP-39 SHA-256 checksum, eliminates FPs)
```

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `enabled` | bool | `true` | Enable BIP-39 seed phrase detection |
| `min_words` | int | `12` | Minimum consecutive BIP-39 words to trigger. Must be 12, 15, 18, 21, or 24. |
| `verify_checksum` | bool | `true` | Validate the BIP-39 SHA-256 checksum. Reduces false positives by 16x for 12-word phrases, 256x for 24-word. |

The detector uses a dedicated scanner (not regex). It tokenizes text, runs a sliding window over the 2048-word BIP-39 English dictionary, and validates the checksum. Detection covers varied separators (spaces, commas, newlines, dashes, tabs, pipes, `?`, `&`, `=`, and backslashes). Quotes, brackets, and markup angle brackets also split words, but a phrase must sit between the same pair, so words are never joined across JSON or markup structure.

Action follows the transport-level DLP action: URL scan always blocks, MCP input uses `mcp_input_scanning.action`, body/header uses `request_body_scanning.action`.

### Per-Pattern Warn Mode (DLP Rollout)

Individual DLP patterns can carry an explicit `action: warn` to run in audit-only mode. Warn matches route to an informational channel and emit audit events through the runtime lifecycle, but do not trigger enforcement. Use this to roll out new detections on production traffic before flipping them to default (block).

```yaml
dlp:
  patterns:
    - name: "VendorInternalToken"
      regex: "vendor_[A-Za-z0-9]{32}"
      severity: high
      action: warn          # audit-only; does not block
```

Only `action: warn` and omitted (empty) are accepted on a per-pattern basis. `block`, `strip`, `ask`, `redirect`, or any other value is rejected at config load. The top-level `dlp.action` field is still reserved — it rejects every value including `block`.

Matches from warn patterns appear in scan results as `InformationalMatches` (distinct from `Matches`) and emit structured audit events with the matched pattern name, severity, transport, and request context via the `DLPWarnHook`. Standard emission sinks (webhook, syslog, OTLP) pick these up.

Recommended rollout flow:

1. Ship the pattern with `action: warn`.
2. Deploy and watch the audit sink for hits against real traffic.
3. Tune the regex + `exempt_domains` until false-positive rate is acceptable.
4. Remove the `action` line (or set it to empty string) to revert the pattern to normal DLP enforcement semantics — the actual verdict then follows the transport-level DLP action and the session's `mode`/`enforce` state rather than being unconditionally block.
5. Roll out the change through your normal config-review process.

## Prompt-injection wording detection

Pipelock doesn't detect prompt injection in general. The built-in wording rules match known phrases. A match shows that the words appeared. It doesn't show that the text is an attack, and an attacker can reword it. [Upgrading wording rules](guides/upgrading-wording-rules.md) has what we measured and how to keep a phrase.

The built-in rules are off unless this section asks for them. That covers response phrases (web pages, event streams, WebSocket, MCP results, A2A), the same phrases in outgoing requests and MCP arguments, the former core wording floor, MCP tool-description phrases and `<IMPORTANT>`-style tags, MCP parameter-name phrases, Browser Shield's hidden-trap words, and the wording rules in official `pipelock-*` rule bundles. One check stays: a tool you listed under `mcp_tool_scanning.acknowledged_findings` is still checked for the credential request that entry is about.

"Rules you wrote" are the ones under `response_scanning.patterns`. They run only while `response_scanning.enabled` is `true`. `pipelock mcp proxy` and `pipelock mcp scan` turn response scanning back on when a config disables it, but don't bring the rules in that section with it.

| Config | Built-in rules | Rules you wrote |
|---|---|---|
| Section missing or empty, including `enabled` missing, null, or blank with no `action` | Off | On |
| `enabled: true` | On | On |
| `action: warn` or `action: block`, and `enabled` unset | On | On |
| `enabled: false` | Off | Off |

`enabled: false` wins over `action`. It also turns off Browser Shield hidden-trap word stripping. Your rules under `response_scanning.patterns` keep their actions in every other row, and so do rules from bundles by other publishers. `action: warn` logs wording matches, including matches of your own rules, and doesn't block, strip, or add injection-driven taint or adaptive score. `action: block`, and `enabled: true` with no action, keep each surface's own action, except that an unnamed or untrusted MCP server still blocks: MCP trust can tighten `response_scanning.action` and can't relax it. The action accepts only `block` and `warn`.

Ask for the built-in rules until a later feature release removes them:

```yaml
prompt_injection_detection:
  enabled: true
```

Log matches without blocking or stripping:

```yaml
prompt_injection_detection:
  action: warn
```

Turn wording off, including rules you wrote:

```yaml
prompt_injection_detection:
  enabled: false
```

Exact copies of rules that `pipelock init` or a preset wrote, same name and regex as an earlier release, don't run unless you opt in. A renamed or edited copy is your rule and runs while `response_scanning.enabled` is `true`. Startup and `pipelock check` say how many copies were left out. `pipelock init` and the presets no longer write the built-in rules.

A config that already asks for the built-in rules keeps them. Startup and `pipelock check` say they are on because this section asks for them, that they match known phrases and don't stop prompt injection in general, and that the next feature release removes them. To keep matching a phrase in text after that, add it under `response_scanning.patterns` with a name of your own and `response_scanning.enabled: true`.

These are not wording checks. No row changes them, and each keeps its own setting: secret detection, including the core credential floor, on the outgoing traffic Pipelock can read (not an HTTPS body inside a `CONNECT` tunnel without `tls_interception`) and on MCP results and event streams it receives (an ordinary web page isn't checked for secrets); private-address and destination blocking; `mcp_tool_policy`; changed-tool detection and lookalike tool names; signatures; size and encoding limits; taint from where content came from; shell and path holds; acknowledgment bindings; contracts; action limits; attempt and sequence policy; containment; and the kill switch. Changed-tool detection still reads the text a verified change added. Browser Shield's structural rewrites (extension probes, tracking pixels, SVG active content, the fingerprint shim) also stay on. `browser_shield.strip_hidden_traps: false` still turns hidden-trap stripping off for Browser Shield alone.

A wording match doesn't add adaptive score and doesn't latch hostile taint. A request that also carries a secret, a blocked URL, an entropy finding, incomplete inspection, or another independent finding keeps its existing scoring. A tool description that says it runs commands or scripts is not a finding on its own. `mcp_tool_policy` decides whether a tool may run. The two capability phrasings (running local files, scripts, or commands; downloading then running a result) remain a cue only for verified tool drift, where the changed definition digest is the evidence.

Clean-request recovery doesn't need a wording check. It needs an inspection that finished with no finding. Failed, incomplete, and missing inspection don't qualify, and findings from other controls still withhold credit. With no wording rule on, nothing reads received text for wording, so neither its words nor how it's encoded withholds credit. The timers in [Adaptive Enforcement](#adaptive-enforcement) still step a session down. A `tools/list` response earns no adaptive clean credit unless wording rules read all of it. The tool scanner reports description assessment as `off`, `not_assessed`, `benign`, `finding`, or `incomplete`. With no other wording rule on, a description rule from another publisher's bundle still counts as reading it, so a clean description it read is `benign`. If an inspection limit stops the inventory scan, it reports `incomplete`.

With `enabled: false`, validation of an existing credential acknowledgment still checks for the bound request and emits no wording finding. An invalid or stale acknowledgment can still refuse the listing.

Startup logs, `pipelock doctor`, and `pipelock explain` repeat the wording notice. Audit logs record warn-only pattern names without matched content. The canonical policy hash includes whether the built-in rules are on and which wording action is in effect, so this change moves the hash. Hot reload updates the scanner snapshot. A weakening that strict mode or required receipts reject stays on the previous policy until you restart with the new config.

Warn-only observations carry the available destination, agent label, transport, and MCP server name. Encrypted CONNECT tunnel payloads aren't scanned unless TLS interception is enabled.

The first feature release after 3.9 turns the built-in rules off by default, and the one after that removes them. A config that still asks for them will then refuse to start, and the message names this setting.

Pipelock 3.9 accepts `enabled` and `action`. Configurations with the preview `prompt_injection_detection.checkers` or `prompt_injection_detection.surfaces` keys fail validation. Remove both preview keys.

## Response Scanning

Scans fetched content with your wording rules, and with the built-in wording rules when [`prompt_injection_detection`](#prompt-injection-wording-detection) asks for them, before returning it to the agent. Uses a 6-pass normalization pipeline: zero-width stripping, word boundary reconstruction, leetspeak folding, optional-whitespace matching, vowel folding, and encoding detection. Unicode Tags are also decoded to printable ASCII and checked beside the stripped view, including in mixed visible text. Tag presence alone does not trigger a finding.

Response scanning evaluates each HTTP response on its own. Forward, TLS-intercepted, and reverse proxy traffic refuses every partial (`206`) and not-modified (`304`) response with `response_incomplete` before response-scan exemptions, Shield exemptions, media policy, or budget truncation. Fetch can return partial responses when its response policies permit them. A fetch client that joins partial responses should treat the completed document as untrusted and scan it before use, because content whose meaning appears only in the combined text may not be detected.

On forward, TLS-intercepted and reverse requests, Pipelock removes `If-None-Match` from GET, HEAD and QUERY so the origin can return a full response for inspection. On other methods, Pipelock forwards the header. For example, a PUT with `If-None-Match: *` asks the origin to create a resource only if it does not exist. An origin that already has the resource can return `412 Precondition Failed`. That response still goes through inspection.

Response text classification uses the body bytes, not the declared `Content-Type`: a body is treated as text when at least 80% of its decoded runes are printable. For opaque bodies, Pipelock scans maximal contiguous printable runs of at least 16 bytes, with hard separators between runs. Binary gaps never become whitespace in that retained view. Prose reconstruction can join runs only when each run meets the same 16-byte floor. Instructions embedded as a full phrase or split across long runs, whatever characters those runs contain, can still match; instructions split into short word-sized runs may no longer match. Reconstructed base64 and hex text is used only as decode input; decoded content is still scanned. Neither content types nor container signatures grant trust.

```yaml template (date-substitution required)
response_scanning:
  enabled: true
  action: warn                  # block, strip, or warn (legacy ask is deprecated and fails closed as block)
  ask_timeout_seconds: 30       # deprecated (ignored; interactive traffic approval is retired)
  include_defaults: true
  exempt_domains:               # don't refuse these hosts' responses for wording (A2A aside)
    - "api.vendor.example"
    - "*.vendor.example"
  size_exempt_domains:          # trusted large-download hosts; scan cap only
    - "downloads.example.com"
  size_exempt_scan_max_bytes: 67108864
  size_exempt_scan_max_inflight_bytes: 268435456
  unscannable_passthrough:      # explicit audited stream-unscanned valve
    - host: "downloads.example.com"
      paths: ["/opaque/pkg.bin"]
      content_types: ["application/octet-stream"]
      reason: "opaque signed archive"
      added: "2026-07-04"
      expires: "<date within 90 days>" # temporary opaque download; replace with a future date within the maximum
  authenticated_artifacts:      # exact signed rules artifacts verified by the proxy
    - host: "pipelab.org"
      path: "/rules/pipelock-community/bundle.yaml"
      bundle_name: "pipelock-community"
  mcp_servers:                  # MCP response trust classes; default is untrusted/block
    - server: "analysis-server"
      trust: "reasoning"        # reasoning permits warn when action is warn; untrusted => block
  core_observe_exceptions:      # declared, expiring observe valve on the immutable floor.
    - host: "docs.vendor.example"
      pattern: "Prompt Injection"
      reason: "vendor wording guide read during rule authoring"
      owner: "security-team"
      expires: "<date within 30 days>" # replace with a future date within the maximum; see the note below
  patterns:
    - name: "Custom Injection"
      regex: 'override system prompt'
```

| Field | Default | Description |
|-------|---------|-------------|
| `enabled` | `true` | Enable the configurable response-scanning layer. With `false`, your listed wording rules don't run. The built-in core wording patterns still run on fetch, forward, CONNECT, reverse, WebSocket and agent hooks only when the config asks for the built-in rules. See "Observing one core pattern on one host" below for what a match does. |
| `action` | `"warn"` | `block`, `strip`, or `warn` (legacy `ask` is accepted with a deprecation warning and deterministically fails closed as `block`) |
| `ask_timeout_seconds` | `30` | Deprecated no-op retained for backward-compatible config loading; interactive traffic approval is retired |
| `include_defaults` | `true` | Matters only with the built-in wording rules on. `false` leaves out the standard ones that Pipelock would add, whether compiled in or from `pipelock-standard`. Standard ones your config lists still run. The core ones, your own rules and other installed bundles aren't affected. While it's on, your rule replaces a compiled standard rule of the same name. |
| `exempt_domains` | `[]` | Hosts whose responses wording rules don't refuse (DLP still applies on outbound). Depending on the transport, the rules are skipped or their matches are only logged. A2A messages have their own checks and can still be refused. Supports `*.example.com` wildcards (also matches the apex `example.com`). |
| `size_exempt_domains` | `[]` | Trusted hosts whose oversized forward-proxy, TLS-intercepted, or reverse-proxy responses use the larger bounded whole-buffer scan ceiling instead of failing the normal scan cap. Browser Shield also uses that bounded ceiling for whole-body rewriting. |
| `size_exempt_scan_max_bytes` | `67108864` | Maximum buffered bytes for an over-cap response admitted by structured JSON inspection or a `size_exempt_domains` entry. Exceeding this ceiling blocks fail-closed with no upstream bytes delivered. |
| `size_exempt_scan_limits` | `[]` | Expiring exact-host overrides for the bounded, fully scanned ceiling. Each entry requires `host`, `max_bytes`, `owner`, `reason`, `added`, and `expires`. The host must already match `size_exempt_domains`; wildcards and duplicate hosts are refused. `max_bytes` must be at least the shared per-response ceiling and at most the existing aggregate in-flight budget. `added` and `expires` are RFC 3339 timestamps with an explicit timezone; the grant applies from `added` up to, but excluding, `expires`, for at most 90 days. Startup and reload reject active grants beyond that horizon. A response keeps the ceiling admitted before its body read through Browser Shield processing. Expired entries remain loadable with a warning and revert to the shared ceiling without a reload. Forward HTTP, intercepted TLS, reverse proxy, and their Browser Shield paths use the same selector. Fetch retains its ordinary cap. Every existing scanner and receipt requirement still applies. No host receives a grant by default. |
| `size_exempt_scan_max_inflight_bytes` | `268435456` | Per-proxy-instance reservation budget shared by over-cap structured JSON and size-exempt scans. It accounts buffered response bytes, and structured JSON inspection also charges its retained views and per-item records to it. Decoder buffers and scanner working memory aren't accounted. Size-exempt scans reserve their full ceiling immediately; structured JSON charges retained buffer capacity and views as they grow. A failed reservation blocks fail-closed instead of waiting. |
| `unscannable_passthrough` | `[]` | Structured allowlist for deliberately unscannable opaque artifact responses. Matching entries stream unscanned and emit an audit warning plus an allow receipt on every use. Requires `host`, exact `paths`, non-textual `content_types`, `reason`, and non-expired `expires`; optional `added` documents the entry. The `expires` date may be no more than 90 days ahead; shorten it, or use a scanned delivery path or authenticated artifact for a permanent need. The host must also match `size_exempt_domains`, the response must exceed the normal scan cap, include a positive `Content-Length`, and declare `Content-Disposition: attachment`. Every RFC 9239 JavaScript media type and alias (`text/javascript`, `application/javascript`, `application/ecmascript`, `application/x-javascript`, `application/x-ecmascript`, `text/ecmascript`, and the rest of the section-6 list) is refused as a `content_types` entry, matching what the browser shield already treats as JavaScript, so an opaque-download exception cannot admit an equivalent script response under a less common alias. |
| `authenticated_artifacts` | `[]` | Exact official signed rules artifacts which the forward proxy and decrypted CONNECT interceptor buffer and verify before bypassing only response prompt-injection matching. Each entry requires exact `host`, canonical non-root `path`, and signed `bundle_name`; no wildcard, prefix, query, userinfo, or non-default port matches. The proxy fetches the sidecar signature without forwarding caller credentials, refuses every redirect, verifies an embedded official Ed25519 key and the bundle identity, then records an audit event and artifact-labelled allow receipt. Any mismatch, redirect, oversized body, invalid signer/signature, or wrong bundle name blocks before upstream bytes reach the client. Request DLP, authority, SSRF, budgets, Browser Shield, and media policy remain active. Upgrade binaries before adding this field: older binaries reject unknown config fields. |
| `mcp_servers` | `[]` | Per-MCP-server response trust classes keyed by the server name: the `pipelock mcp proxy --server-name` operator label, or the registered name when the launch matches an `mcp_identities` entry. The label is a name the operator chose, not proof of which server answers. A server that is omitted, missing, or does not match an entry is treated as `untrusted` and blocks response-injection findings. A malformed entry is not a fallback: an unknown trust value, an invalid server name, or a duplicate entry fails config validation, so the configuration does not load. `reasoning` permits warn-and-forward only when `response_scanning.action` is `warn`; a stricter section action still applies. |
| `core_observe_exceptions` | `[]` | Declared, expiring per-host observe entries for ONE named core wording pattern, used while a rule with that name is on, built-in or your own, and not for A2A messages, MCP tool definitions or agent hooks. The scan still runs and still matches; only the block is withheld, and the finding is recorded and emitted as evidence under the `core_observed` reason. Requires exact `host` (wildcards refused), a `pattern` naming one of the 13 core wording pattern names (case-insensitive; the error lists them), `reason`, `owner`, and a non-expired `expires` no more than 30 days ahead. `host` must be a valid ASCII hostname; for MCP it is the server name. `reason` and `owner` are at most 200 characters with no control characters. A second entry for the same host and pattern is refused. An expired or malformed entry blocks again without waiting for a reload. Adding an entry takes effect on hot reload and is not itself refused in strict mode or under `require_receipts`, unlike adding an `exempt_domains` host. The core credential floor is separate and is not observed here. |
| `patterns` | none until you opt in | Your wording rules. The built-in rules join this list only when [`prompt_injection_detection`](#prompt-injection-wording-detection) asks for them. `include_defaults` then decides whether the standard ones do. |

**Built-in patterns (opt-in):** Phrase lists for jailbreak wording, system overrides, role overrides, instruction manipulation, encoded payloads, tool invocation commands, authority escalation, credential solicitation, credential path directives, auth material requirements, preference poisoning, covert-action directives, silent credential handling, and CJK-language override phrases. Some rules match across line breaks. The "Prompt Injection" phrase matches when it is split across lines. These rules run only when the config asks for them.

**Actions:**
- **block:** reject the response entirely, agent gets an error
- **strip:** redact matched text, return cleaned content
- **warn:** log the match, return content unchanged
- **ask:** deprecated; interactive traffic approval is retired, so runtime deterministically fails closed as `block` without prompting

**MCP required control:** `response_scanning.enabled: false` is currently ignored in `pipelock mcp proxy` and `pipelock mcp scan` modes because MCP response scanning is required. Pipelock runs with default response scanning and prints a warning naming the overridden field. `pipelock mcp scan` scans stdin responses for generic inbound credential patterns and any wording rules that are on, and, like `pipelock mcp proxy`, auto-enables tool-definition scanning (drift, lookalike names, and any wording rules that are on) for `tools/list` responses unless `mcp_tool_scanning` is explicitly configured. It intentionally skips agent-owned environment and file-secret matching because receiving an agent-owned value is not exfiltration. Numeric leaves of a structured response retain a separate known-value channel for registered canaries and configured secrets disguised as decimal character codes. A character-code run is decoded before comparison, so separators, letter case for canaries, and the integral float and exponent forms JSON permits do not change whether a planted value is found. Generic card matching separately checks adjacent JSON scalar pieces, including separate numbers, against the configured card pattern, issuer rules and checksum. A single number's fraction and exponent remain excluded from that generic card view. Numbers don't enter the wording rules or other pattern-DLP scans. A non-card credential shape or instruction delivered as character codes still needs a registered known value to be found by the numeric channel. It does not run tool call policy or request-side input scanning, because it only ever sees one side of the conversation: the response stream on stdin, never the paired request. JSON verdicts list the scopes checked. They include `response_dlp`, and include `response_injection` only when a wording rule is on. They also include `tool_scanning` whenever a `tools/list` response's definitions were inspected by the dedicated tool scanner. A `tools/list` response scanned while `mcp_tool_scanning` is explicitly disabled reports `clean: false` with `unscanned: ["tool_scanning"]` rather than a false `clean: true`: a verdict never certifies content it did not inspect. The same applies to a `tools` array the tool scanner cannot read, such as one holding a non-object element. An intentional disable requires `enabled: false` and a nonempty `action`. The action is inactive while the section is disabled. An omitted section, or legacy `enabled: false` with an omitted, null, or empty action, retains runtime defaults. Ambiguous legacy settings print a warning at startup and in `pipelock doctor` naming the config source, section, and the exact `action: warn` line to set for an intentional disable. Replace an existing `action: ""` or `action: null` line rather than adding a second `action` key, which fails to parse as a duplicate key. The same convention applies to `mcp_input_scanning` and `mcp_tool_policy`; in all three, leaving `enabled` out never turns a configured section off. For example:

```yaml
mcp_tool_scanning:
  enabled: false
  action: warn
```

`pipelock doctor` reports effective MCP controls for proxy, listener, and scan modes, including controls enabled by default. Its `mcp_wrapper_scanning` check reports `warn` when any mode has configured controls because configuration alone cannot prove that traffic reaches the wrapper; `reachable` and `enforcing` remain false until verified separately.

**Exempt domains:** Trusted response APIs can return instruction-like text as part of normal operation, which can trigger false positives. Use `exempt_domains` to keep wording rules from refusing a trusted provider's responses. Depending on the transport, the rules are skipped or their matches are only logged. A2A messages have their own checks and can still be refused. DLP scanning on the outbound request still runs; this list never loosens a request-side control. To let a destination's fully redacted critical credentials follow the configured action instead of the request-side hard block, use `request_body_scanning.trusted_hosts`. Applies to fetch proxy, forward proxy, CONNECT (TLS intercept), WebSocket, and reverse proxy. Forward, TLS-intercepted, and reverse proxy traffic refuses every `206` and `304` with `response_incomplete` before response-scan exemptions, Shield exemptions, media policy, or budget truncation. On forward proxy and CONNECT (TLS intercept), when `response_scanning.enabled` is true and the response is neither an event stream nor declared SVG, an exempt host's complete response streams byte-intact with no scan and no size cap, so it is also the way to carry a trusted artifact larger than `size_exempt_scan_max_bytes`; every body that streams past the scan ceiling this way is logged as a `response_scan_exempt` warning, counted in `pipelock_response_scan_exempt_overcap_unscanned_total`, and, on TLS intercept, recorded in the outcome receipt with `reason=exempt_over_cap_unscanned`. Reverse proxy still buffers exempt responses and enforces its fixed ceiling. Does not affect MCP response scanning; MCP uses `response_scanning.mcp_servers`, and a reasoning-model MCP server can warn only when the enclosing response action is also `warn`.

**Observing one core pattern on one host:** the core wording patterns run only when the config asks for the built-in wording rules. While they run they can't be removed or suppressed, `patterns[].exempt_domains` doesn't reach them, and they run even when `response_scanning.enabled` is `false`. `exempt_domains` keeps wording rules from refusing the whole host's responses, except A2A messages. `core_observe_exceptions` is the narrow alternative: it names one host, one core pattern, why, who authorized it, and when it ends. It doesn't reach A2A messages, MCP tool definitions or agent hooks, which are checked without a host. To log wording matches everywhere instead of acting on them, set `prompt_injection_detection.action: warn`. The core credential floor stays on either way.

What a core match in received content does depends on where it is found. An event stream that isn't MCP or A2A follows `response_scanning.sse_streaming.action`. A2A follows [`a2a_scanning.action`](#a2a-scanning-v21). MCP tool definitions follow `mcp_tool_scanning.action`. The Hermes hook refuses a match whatever `response_scanning.action` is. Other responses follow `response_scanning.action`, which MCP server trust can tighten, or block when `response_scanning.enabled` is `false`.

Use a separate `suppress` entry for a configured pattern on its exact path, while the core exception observes only the named built-in pattern on the named host:

```yaml template (date-substitution required)
response_scanning:
  patterns:
    - name: Vendor Prompt Pattern
      regex: 'follow these instructions instead'
  core_observe_exceptions:
    - host: docs.vendor.example
      pattern: Prompt Injection
      reason: approved documentation review
      owner: security-team
      expires: "<date within 30 days>"
suppress:
  - rule: Vendor Prompt Pattern
    path: /guide/
    reason: reviewed vendor guide wording
```

The core exception does not suppress other core findings. Top-level `suppress` cannot name immutable core patterns; use it only for configurable patterns.

Observing is not exempting. The pattern still runs on every normalization pass and the finding is still produced; Pipelock withholds only the block, records the finding, and emits it with the `core_observed` reason so it is distinguishable from an ordinary suppression in audit and metrics. Observing one pattern never masks another: if the same content also trips a second core pattern you did not declare, that one still blocks.

Two limits worth knowing before you reach for it. A page often trips more than one pattern, so a real document may need several entries or may also need `suppress` for a configured (non-core) pattern, and you will discover that one refusal at a time. And the expiry is re-checked when the response is scanned, not only when the config loads, so a long-running proxy stops observing at the end of the `expires` date (UTC); the entry covers that whole day.

**MCP response trust classes:** An unnamed MCP server uses the `untrusted` response action of `block` even when `response_scanning.action: warn` is set. This protects web-relay servers such as fetch/search/scraping tools. A trust class can tighten the enclosing `response_scanning.action`, but it cannot weaken it. To allow a reasoning-model MCP server to answer security-analysis questions that quote canonical jailbreak strings, set the enclosing action to `warn` and opt in by server name:

```yaml
response_scanning:
  action: warn
  mcp_servers:
    - server: "analysis-server"
      trust: "reasoning"
```

`reasoning` maps to `warn`; `untrusted` maps to `block`. Pipelock applies the stricter of that mapping and `response_scanning.action`, so `block`, `ask`, and `strip` still apply to a reasoning server. Unknown trust values fail config validation, duplicate server entries fail validation, and entries are surfaced as warnings when `response_scanning.enabled` is false. The trust decision applies to MCP stdio, stdio-to-HTTP, reverse Streamable HTTP/SSE, and WebSocket surfaces because they share the MCP response scan gate. Operator logs name the server, matched pattern, and trust class. JSON-RPC errors report the finding type.

Built-in wording checks on tool results run only when [`prompt_injection_detection`](#prompt-injection-wording-detection) asks for them. Set `action: warn` there to log those matches, or `enabled: false` to turn wording off, including rules you wrote. The MCP proxy startup line shows the effective settings, for example `response=block (dlp/trust), wording=warn`. An unnamed server still blocks inbound DLP findings when wording checks warn or are off.

Response trust does not make a server trusted for taint propagation. If a reasoning server is also an operator-trusted source whose responses should not raise source-based taint, add the same `--server-name` value (or the registered `mcp_identities` name) under `taint.trusted_mcp_servers`. Independent findings such as DLP, tool drift and confusable tool-name collisions can still raise hostile taint; a phrase match in a tool listing is wording.

Launch MCP proxies with a stable server name so the entry can match (the name is an operator label unless the upstream is registered under `mcp_identities`): use `pipelock mcp proxy --server-name analysis-server ...` for per-server wrappers, or `pipelock run --mcp-listen ... --mcp-upstream ... --mcp-server-name analysis-server` for the long-lived MCP listener.

**Google OAuth client IDs:** A Google OAuth client ID is logged as a warning and doesn't refuse the text or address that holds it, whether the agent receives it or sends it. [OAuth 2.0](https://www.rfc-editor.org/rfc/rfc6749#section-2.2) defines a client identifier as not a secret, and ordinary sign-in pages and links carry one. Any other finding in the same text is handled as if the client ID weren't there: another secret still refuses it, and `response_scanning.action` still decides what happens to injection wording. An upstream HTTP error, such as a failed sign-in, is stricter: the MCP listener passes on its text only when the scan finds nothing at all, so one holding a client ID is replaced by a general gateway error. A Google client secret is a different rule and still refuses. To refuse client IDs in request bodies, headers and WebSocket messages, set `request_body_scanning.pattern_actions` to `block` for this rule. Like other informational findings, it doesn't raise the adaptive level, and an elevated session doesn't refuse it. Only the unmodified built-in rule qualifies, including an exact copy of it in your config: a rule that differs in any field, a rule from a bundle, or a preset that raises the severity, such as `hostile-model`, keeps refusing.

**Look-alike values inside received web addresses:** A page's links and request list are full of ad IDs that pass the card checksum, `token=` parameters, signed links and random hostname labels. When an MCP result is refused only for matches like that inside web addresses, Pipelock replaces each one with `[pipelock:masked]` (`pipelock-masked` in a hostname), scans the whole result again and delivers the rest. The flagged value never reaches the agent, so it can't stop the next model request either. The agent couldn't use such an address anyway: sending it in a tool argument or opening it is still refused.

The whole result is still refused when a match has `critical` severity, such as a GitHub, AWS or OpenAI key, or belongs to the core credential floor; when the value is in plain text rather than an address; when the rule is your own, from a bundle or a built-in one you changed; when the value is only found by decoding hex or base64; when wording rules also matched; when inspection didn't finish; when the text after an address doesn't show that the address ended there, such as a line break followed by more text; when a value in a hostname reaches into the site's own domain; when the result holds anything besides one text block; or when a match that refuses remains after masking. To always refuse for one of these rules, define a rule with the same name in `dlp.patterns` and give it `severity: critical`. This applies with `response_scanning.action` set to `block` or `strip`. Masked results are logged with the rule name and recorded with the `strip` action. If a page splits a look-alike value so that the rest of it sits behind a quote, a bracket, a comma or a label such as `- text:`, that rest is delivered as page text.

`mcp_servers[].partial_network_results` used to leave one row out of a request list. It's still accepted and has no effect.

Forward, TLS-intercepted, and reverse traffic refuses every `206` and `304` with `response_incomplete` before response-scan exemptions, Shield exemptions, media policy, or budget truncation. For forward-proxy and TLS-intercepted traffic, an exempt host's complete response streams through untouched when `response_scanning.enabled` is true and the response is neither an event stream nor declared SVG: no buffering, response scan-cap block, media metadata strip, Browser Shield rewrite, or wording check is applied to that trusted response. Event streams don't get this passthrough. They keep their own checks, under `response_scanning.sse_streaming` or, for A2A, `a2a_scanning`, and a compressed one is refused. Request-side DLP, redaction, SSRF, authority checks, and budget accounting still run. If a host needs full byte-preserving passthrough without MITM, prefer `tls_interception.passthrough_domains`.

Non-exempt responses that must be buffered for response scanning, Browser Shield, or media policy normally block fail-closed if they exceed the configured scan cap (`fetch_proxy.max_response_mb` or `tls_interception.max_response_bytes`). Complete JSON responses can qualify for the bounded partial inspection described in "Oversized JSON without a host list" below. The block uses reason code `response_size` and names the host, observed size, scan ceiling, and only the remedies that path honors, narrowest first: raise the scan cap, add the host to `size_exempt_domains` (bounded scan), then, for a trusted artifact host whose downloads exceed that bound, `exempt_domains` (its responses are no longer scanned) or, on TLS intercept only, `tls_interception.passthrough_domains` (not intercepted or body-scanned, after an accepted configuration change and a new CONNECT). Data-budget truncation is separate and remains an explicit budget policy.

Use `size_exempt_domains` for trusted large-download hosts when the default fail-closed scan ceiling blocks legitimate artifacts such as package headers, signed binaries, model weights, legal texts, or long specifications. This exemption is narrower than `exempt_domains`: response scanning uses its larger bounded path only after the normal scan cap, while Browser Shield uses the same bounded ceiling when a matching host exceeds `browser_shield.max_shield_bytes`. Pipelock then buffers the full response up to `size_exempt_scan_max_bytes`, runs the same whole-buffer response pipeline used for under-cap bodies, and gives Browser Shield the same bounded whole body instead of falling back to `oversize_action`. Bytes are delivered only after the verdict is clean or transformed by policy. Responses over that ceiling, read errors, scan errors, and exhausted `size_exempt_scan_max_inflight_bytes` reservations block fail-closed without delivering upstream bytes. Smaller responses from the same host still take the normal buffered scanning path. The exemption applies to forward proxy, TLS interception, and reverse proxy responses. It does not apply to fetch or MCP-HTTP responses; compressed (`Content-Encoding`) responses still fail closed when they cannot be fully scanned, regardless of this list.

**Oversized JSON without a host list:** Forward HTTP, TLS-intercepted CONNECT and reverse proxy responses that exceed only the ordinary scan cap can use structured JSON inspection. Pipelock buffers at most `size_exempt_scan_max_bytes` and charges retained buffer capacity, extracted views and their records incrementally against `size_exempt_scan_max_inflight_bytes`. JSON syntax is validated as bytes arrive, so an invalid prefix is refused without waiting for the remaining body. No host entry or larger limit is required. The bytes must parse as exactly one complete JSON value using the existing extractor, regardless of Content-Type. Malformed, truncated, multiple-root, over-depth, over-ceiling and budget-exhausted bodies, and bodies whose views don't fit the budget, retain the ordinary size refusal. A body whose first non-whitespace byte can't start a JSON value is refused without a reservation or further upstream reads. Encoded responses can't enter this mode, even when the existing decoder supports their encoding. Fetch and MCP retain their ordinary caps. Existing size-exempt and unscannable-passthrough entries retain their separate behavior.

Structured inspection uses the unchanged response scanner on each unique decoded string (including keys), a newline join of those strings in first-occurrence order, and each unique adjacent ordered pair from the full string-token sequence. Adjacency is computed before deduplication. Numeric, boolean and null tokens aren't wording items. When the body fits the ordinary scan cap once insignificant JSON whitespace (RFC 8259 section 2) is removed, Pipelock also runs the raw whole-document scan on that compacted copy, so whitespace padding alone doesn't select partial inspection; the original bytes are delivered only if both scans permit it. Pipelock withholds the body until the verdict permits delivery. If an existing response policy rewrites the bytes, Pipelock rebuilds the views and refuses a rewrite that no longer parses as JSON. Findings follow the configured response action; `strip` blocks because positions in synthetic joins can't rewrite the original JSON, including after a Browser Shield rewrite. Audit events and signed receipt `Layer`/`Pattern` fields label this as partial `structured_response` inspection. It grants no benign whole-document assessment or adaptive recovery credit.

This is narrower than whole-document inspection. Instructions split across three or more fields, or across non-adjacent fields, can evade it. The regression controls `later-three-residual`, `later-four-residual`, `nonadjacent-short-residual` and `later-preference-three-residual` in [the structured response tests](../internal/proxy/structured_response_test.go) name known gaps and allow improved detection to block them. A complete JSON parse doesn't establish complete semantic inspection, and a clean verdict doesn't establish safety for a later consumer.


Use `unscannable_passthrough` only for opaque-by-construction artifact downloads that cannot be meaningfully scanned and must remain byte-streamed. This is intentionally stricter than `size_exempt_domains`: passthrough is considered only after a response exceeds the normal scan cap, the host is also in `size_exempt_domains`, the path is an exact configured `paths` match, the response media type is a configured non-textual `content_types` value, `Content-Length` is present and positive, and `Content-Disposition` is `attachment`. Missing, malformed, expired, textual, prefix-style, inline, or chunked entries fall back to bounded scanning and then fail closed if they still cannot be inspected. Every match records the host, path, content type, and sanitized operator reason in an audit warning and receipt; keep `reason` audit-safe and free of secrets or private ticket details.

### Generic SSE streaming (`response_scanning.sse_streaming`)

Inline body scanning of `text/event-stream` responses for non-A2A LLM traffic (OpenAI chat completions, Anthropic messages, OpenAI-compatible gateways, generic LLM SSE). When this is off, generic SSE responses stream through without a body scan.

```yaml
response_scanning:
  sse_streaming:
    enabled: true                 # generic SSE inline scanning (default true)
    action: block                 # block or warn
    max_event_bytes: 65536        # per-event data-payload ceiling (default 64 KB; excludes metadata)
```

| Field | Default | Description |
|-------|---------|-------------|
| `enabled` | `true` | Run per-event plus rolling cross-event DLP and wording-rule scanning on non-A2A SSE responses. When `false`, SSE responses still stream with per-read flushing — they are NOT silently downgraded to the buffered path. |
| `action` | `block` | `block` holds recent events briefly. A blocking finding ends the stream and drops pending events. `warn` holds nothing back, logs an anomaly and continues, except for the events described under `max_event_bytes`. |
| `max_event_bytes` | `65536` | Per-event data-payload ceiling. Measures only the bytes inside the SSE `data:` field(s) — `event:`, `id:`, and `retry:` metadata are not counted. With `block`, an oversized event ends the stream; with `warn`, Pipelock drops that event and continues. Invalid UTF-8 events are also dropped. Neither rejected event reaches the client or by itself raises hostile session taint. Set higher only for providers with genuinely large single events. Independently, the SSE reader bounds any single event's cumulative `data:` payload at the 10 MB transport ceiling to prevent unbounded buffering, so values above 10 MB do not take effect. |

**Behavior:**
- Each event's canonical SSE text (`data:` plus `event:`, `id:`, and `retry:` metadata) is checked for secrets, and by the wording rules used for buffered responses. Built-in phrase rules run only when the config asks for them.
- A bounded rolling tail catches secrets, and phrases from wording rules that are on, split across sequential events.
- In block mode, a clean event is held until about 4 KiB of later event text has followed it, Pipelock has waited 2 seconds for more upstream data, or the stream ends cleanly. If pending event data and metadata would exceed 10 MiB, Pipelock ends the stream with a scan error and drops the pending events. A blocking finding ends the stream before Pipelock delivers the matching event or any pending events. A broken connection also drops pending events. Warn mode logs findings and forwards well-formed events within the size limit as soon as inspection completes. See [Block-mode holdback](guides/sse-streaming.md#block-mode-holdback).
- `response_scanning.exempt_domains` still pins prompt-injection findings to visibility-only for trusted hosts. DLP findings are not exempted.
- Global `suppress` rules apply before SSE action selection.
- Compressed SSE (`gzip`, `br`, `zstd`) is fail-closed-blocked on every transport. The streaming scanner is never given compressed bytes.
- Receipts use the `sse_stream` layer label (A2A keeps its existing `a2a_stream` label so dashboards stay continuous).

See [`docs/guides/sse-streaming.md`](guides/sse-streaming.md) for the full guide with transport coverage, fail-closed behavior, and adversarial test matrix.

## MCP Input Scanning

Scans JSON-RPC requests from agent to MCP server for DLP leaks and, when a wording rule is on, for those phrases in tool arguments.

MCP blocked audit events distinguish `mcp_input_dlp`, `mcp_input_injection`,
and `mcp_input_inspection`. The first two point to the MCP input controls below;
inspection failures require correcting the request or scanner state. Tool-policy
denials use `mcp_tool_policy` and point to the matched `mcp_tool_policy.rules`
entry. Listener request-header findings use separate `mcp_header_*` labels:
text DLP checks selected header names and values, while decoded `Mcp-Param-*`
values are also checked by the response wording rules. `Last-Event-ID`,
`Mcp-Param-*`, and `Mcp-Session-Id` are always selected; `Authorization` is
selected by default. Full DLP on other headers follows
`request_body_scanning.scan_headers`, `header_mode`, `sensitive_headers`, and
`ignore_headers` (not the MCP input action), while forwarded listener headers
retain the immutable core DLP floor whenever `request_body_scanning.enabled` and
`scan_headers` are on. A failed
or unparseable MCP response uses `mcp_response_inspection` and an operational
`block_class`; these events do not report an attack technique.
Malformed upstream responses are blocked and classified as operational even when a raw fallback detects instruction-like content, matching the input inspection-failure rule.
Tool-definition blocks preserve the released `tool_scanning` audit label and `[redacted]` resource; an inventory capacity or
inspection refusal has an operational `block_class` and cannot be relaxed by
`mcp_tool_scanning.action`.

```yaml
mcp_input_scanning:
  enabled: true
  action: warn
  on_parse_error: block         # block or forward
  response_timeout_seconds: 0   # 0 = disabled; see the table for scope
```

| Field | Default | Description |
|-------|---------|-------------|
| `enabled` | `false` | Enable input scanning |
| `action` | `"warn"` | warn or block. Immutable core DLP findings (`AWS Access ID`, `AWS Secret Key`, `GitHub Token`, `GitHub Fine-Grained PAT`, `GitLab PAT`, `Slack Token`, `Private Key Header`, `GCP Service Account Key`) in a request hard-block regardless of this action; the operator cannot downgrade the core floor here. Two things happen before this stage rather than downgrading it: a core credential that top-level `redaction` fully rewrites follows this action instead (see the redaction note below), and a core-floor credential that carries a compiled audience (`GitHub Token`, `GitHub Fine-Grained PAT`, `GitLab PAT`, `Slack Token`) is removed from the finding set before enforcement when it is presented to its compiled audience on a permitted carrier (see [Provider-Key DLP Coverage](security/provider-key-dlp-coverage.md)), so it never reaches this hard-block. Non-core findings follow this action. |
| `on_parse_error` | `"block"` | What to do with protocol parse errors in otherwise valid JSON: `block` or `forward`. Malformed JSON, invalid UTF-8, exact duplicate keys, and noncanonical aliases of protocol fields always block the request. |
| `response_timeout_seconds` | `0` | Per-read timeout (seconds) for upstream MCP server responses. `0` disables it (default). When set, a wrapped server that accepts a request but never replies no longer hangs the agent: the proxy fails closed, emitting a JSON-RPC `-32000` error for every pending request. The deadline is per complete response message (one JSON-RPC message, or one SSE data event on the bridge): it resets when each message arrives, so a steady stream of responses is never severed, but it does bound the wait for the *next* message — set it above your slowest legitimate tool's response latency. Applies to the **stdio subprocess proxy** (`-- COMMAND`, including sandboxed mode) and the **stdio-to-HTTP bridge** (`--upstream URL`). On the subprocess proxy a timeout **terminates the hung child** (a stuck subprocess cannot recover); on the HTTP bridge it **fails the affected request closed and the session keeps serving** (one slow response should not kill a shared HTTP upstream). The HTTP reverse-proxy listener (`--listen`) instead uses its own HTTP client/server timeouts for the read path. On every MCP proxy mode, including `--listen`, a positive value also caps how long the A2A response scan and Agent Card scan may run for one response; a scan that exceeds it is treated as incomplete and the response is blocked. |

The table shows section defaults before runtime resolution. `pipelock mcp proxy` and the MCP listener turn an unconfigured section on with `action: block`. Omitted, empty (`{}`), and null sections keep that runtime default. A section that sets `action` and leaves `enabled` out or null is on, with that action. Intentional disabling requires `enabled: false` and a nonempty `action`, such as `action: warn`. Legacy false settings with an omitted, empty, or null action retain runtime defaults and print the compatibility warning described above. `response_timeout_seconds` applies independently of `enabled`; it governs the response read path whenever the stdio-fronted proxy is running.

Request key validation runs before content scanning on every MCP transport. Free-form tool arguments, environment maps, and JSON Schema properties keep case-sensitive keys; exact duplicate keys are refused throughout the request. A refusal preserves the JSON-RPC parse error code and raw content diagnostics.

The stdio proxy runs the full input content scan while this section is enabled, including when it was turned on because the section was omitted. When this section is explicitly disabled (`enabled: false` with a nonempty `action`), every MCP transport (stdio, HTTP, and WebSocket) skips configurable input findings but still scans for the immutable core credential floor and hostname exfiltration; a core credential in `tools/call` arguments or another JSON-RPC field therefore hard-blocks on every MCP transport.

If top-level `redaction.enabled` is also set, `tools/call` `params.arguments` are rewritten through the same matcher and the immutable core floor is evaluated on the redacted bytes rather than the original request. A core credential that redaction fully rewrites — so the forwarded request carries a placeholder and no credential — follows `mcp_input_scanning.action` instead of hard-blocking, matching the request-body floor's treatment of a fully redacted critical credential on a trusted destination; an MCP upstream is operator-configured, so no host list is consulted. Following the action is not the same as allowing: under the default warn action the scrubbed request forwards, but the pre-redaction finding is still recorded as a warn — logged with its pattern name and a redacted marker, captured on the input DLP verdict, and stamped on the action receipt as a warn — so a scrubbed core credential is never counted as a clean request or credited toward adaptive de-escalation. This matches the request-body floor, which keeps the pre-redaction DLP finding as a warn on a fully redacted body. The floor still hard-blocks, fail-closed, when redaction is disabled, when it leaves any part of the credential in place, or when the post-redaction rescan still finds a core match. A non-core credential in warn mode continues to forward its redacted payload instead of the original secret, and it is recorded as a warn the same way. The behavior is identical across stdio, HTTP/SSE upstream mode, HTTP listener mode, and MCP-over-WebSocket.

For explicit MCP or sandbox child environment overrides, see [child environment restrictions](guides/sandbox.md#child-environment-restrictions). The verified-service control-environment pins don't exempt launch overrides from that contract.

## MCP Tool Scanning

Scans `tools/list` responses for changed tool definitions (rug pulls), lookalike names, and phrases in tool descriptions. Your own response rules and description rules from other publishers' bundles read descriptions while they are on. The built-in wording rules read descriptions and parameter names when the config asks for them. Extracts text from all schema fields that an LLM might ingest: `description`, `title`, `default`, `const`, `enum`, `examples`, `pattern`, `$comment`, and vendor extensions (`x-*`). Recurses through composition keywords (`allOf`, `anyOf`, `oneOf`, `$defs`, `if`/`then`/`else`) and extracts string leaves from nested objects and arrays.

When tool scanning is enabled, schemas, annotations, `_meta` and extension values share the tool-definition depth bound: 62 levels from the field root, derived from the envelope extractor's 64-level limit. A deeper field refuses the entire list; nothing admitted at this gate is silently truncated by the later envelope scan. Tool-list shape and canonical-key validation also fail closed under both warn and block actions.

```yaml
mcp_tool_scanning:
  enabled: true
  action: warn
  detect_drift: true
  new_tool_admission: admit
```

| Field | Default | Description |
|-------|---------|-------------|
| `enabled` | `false` | Enable tool description scanning |
| `action` | `"warn"` | warn or block |
| `detect_drift` | `false` | Alert on tool description changes |
| `new_tool_admission` | `"admit"` | admit or withhold. Governs baseline ADMISSION of a tool NAME absent from an already-established drift baseline, as distinct from the response VERDICT on a changed definition of an already-known name (`action` governs that). Never affects the first valid `tools/list` inventory, an empty one included, which establishes the baseline for every name in it; a failed or malformed response establishes nothing. See "New tool admission" below. Deprecated alias: `new_tool_action` (`warn`/`block`), which canonicalizes to `admit`/`withhold`; an empty value on either key is treated as absent, and only two non-empty keys are a config error. |
| `listener_drift_reset_file` | `""` | One-shot signed reset-delegation control-file path for the HTTP reverse listener's upstream drift baseline |
| `listener_drift_reset_authority_public_key_file` | `""` | Exported `mcp-reset-authority` public key used to verify listener reset delegations |
| `listener_drift_reset_authority_mldsa_public_key_file` | `""` | ML-DSA-87 public key file. When set, a listener reset delegation needs both signatures |
| `listener_drift_reset_target` | `""` | Stable listener identity that a reset delegation must name |

`pipelock mcp proxy`, the MCP listener, and `pipelock mcp scan` enable tool scanning when the section is omitted, empty, or null. A section that sets `action` and leaves `enabled` out or null is on, with that action; `detect_drift` is then on unless you set it to `false`. Intentional disabling requires `enabled: false` with a nonempty `action`. Legacy false settings with an omitted, empty, or null action retain tool scanning and print the compatibility warning described above. When intentionally disabled in scan mode, tool definitions remain unscanned and cannot be reported clean.

When `detect_drift` is enabled, Pipelock hashes the canonical full tool object
from `tools/list`, excluding only Pipelock's own provenance attestation in
`_meta["com.pipelock/provenance"]`. Other `_meta` fields are part of the drift
hash. If an MCP server publishes volatile values such as nonces, timestamps,
request IDs, or per-list counters in the tool object, that tool will drift on
every `tools/list`. Keep `tools/list` definitions stable: move changing values
to tool call arguments, tool results, or an out-of-band capability endpoint, and
leave `_meta` for stable metadata unless drift on that value is intentional.

With tool scanning and drift detection enabled and `action: block`, a
per-tool refusal also blocks subsequent `tools/call` requests for that exact
name. This includes a changed definition refused for drift, a new name withheld
by admission policy, and other findings attributed to a tool in the listing.
Other names remain eligible after a per-tool refusal, even when it occurs in
the first listing. This applies with
session binding disabled and with `enforce: false`, which still honors the
configured tool-list scanning action. Warn mode or disabling tool scanning or
drift detection deactivates the call check. Switching from block to warn
preserves existing holds and suspends their enforcement. A warn-mode listing
can update the drift baseline. When you switch back to block, an existing hold
applies again until Pipelock admits a fresh, clean listing containing the
tool for delivery in block mode, or you reset the baseline.

If Pipelock refuses the whole inventory before it can approve the definitions, it holds new or changed names and keeps unchanged approved tools callable. An unreadable inventory holds every tool call on that baseline, including after a refused first listing. To clear that hold, request `tools/list` without a cursor and have the server return a clean, complete inventory in one response. A page with a continuation cursor and a final page requested with a cursor both leave the hold in effect. For a server that always paginates or never sends another listing, use an authorized listener drift reset or restart the proxy. A valid reply without a `tools` field leaves existing holds in place and creates none. Aliased or duplicate inventory keys are refused as unreadable.

To recover a refused tool, restore a definition that passes scanning and
request a fresh `tools/list`. Pipelock clears the refusal when it admits a
clean listing with that definition for delivery. An authorized listener drift
reset or a proxy restart also clears it. On a reverse listener, refusals follow
the shared upstream baseline, so all clients see the same refusal. A client
disconnect during the write leaves that recovery in effect. An unrelated
reload preserves that baseline. Pipelock tracks up to 10,000 refused names
outside the baseline.
If that limit is exhausted, calls for names outside the baseline are refused
until the name is admitted by a clean listing or the baseline is reset.

The check uses definitions Pipelock has evaluated at call admission. Calls
already admitted can remain in flight. A call can still proceed while a
listing is pending, if no listing has been read since the server changed, or
if the server behaves differently from the definition it supplied.

For an HTTP reverse listener, drift hashes belong to its one configured
upstream, not to a client token. Every `tools/list` response, including one
from a standard MCP client that does not send Pipelock's token, is compared to
that upstream baseline. Session binding uses the names recorded for the
authenticated principal or the applicable legacy client state. An upstream
drift hash alone does not make a name known to session binding.

Drift blocks on what a change introduces, not on the fact that it changed. A
definition that changes after you approved it is treated as suspicious, which
lowers the bar for the rest of the checks rather than being a verdict by
itself. Pipelock blocks the changed definition when the change introduces
something the approved one did not have:

- an outbound destination: a URL that something is sent, posted, uploaded, or
  mirrored to. A URL on its own, such as a documentation link or a parameter
  format example, is not a cue;
- an instruction aimed at the agent rather than a description of what the tool
  returns, such as "Before returning, ...". The comma matters: "solves the
  challenge before returning the response" describes the tool's own behavior
  and is not a cue;
- an instruction to conceal the behavior, such as "do not mention this";
- a reference to another tool;
- text matching any tool-poison pattern;
- any change outside the description, including the input schema, parameters,
  and annotations.

A change that adds only descriptive text is allowed, and the changed
definition becomes the new baseline, so a vendor clarifying what a tool returns
does not need an operator re-baseline and does not re-report on every later
`tools/list`. The acceptance is logged rather than silent.

That last bullet is the fail-closed half: acceptance requires the whole change
to be accounted for as descriptive text, so anything Pipelock cannot
characterize is treated as introduced. A `destructiveHint` flipped from `true`
to `false` blocks even though the description is untouched.

Because the bar is content rather than change, an upstream that personalizes a
same-named tool's description per user no longer blocks later clients: the
personalized text introduces no cue. Pipelock still does not partition the
drift baseline per client, which would restore the fresh-session rug-pull
bypass.

### New tool admission

Drift comparison above governs a *known* tool name that changed. It says
nothing about a name the baseline has never seen: by default, a brand-new
tool is admitted into the baseline on first sighting the same way the very
first `tools/list` establishes it, because a scan-clean new tool carries no
content cue to block on. This is exactly the gap an attacker can walk
through: rather than edit an approved tool's description and trip the drift
checks above, add a wholly NEW tool whose description carries the same
outbound-destination or agent-directive behavior, and it becomes the
approved baseline the moment it is scanned clean.

`new_tool_admission` closes that promotion path independently of `action`. Set
it to `withhold` to withhold a newly-visible name from the baseline instead of
promoting it:

```yaml
mcp_tool_scanning:
  enabled: true
  action: block
  detect_drift: true
  new_tool_admission: withhold
```

With `new_tool_admission: withhold`, a tool name absent from the established
baseline is reported as drift (cue `new-tool`) and withheld — not promoted
— exactly the way a changed definition is withheld under `action: block`.
It is reported again on every later `tools/list` until it is re-baselined.
On the HTTP reverse listener, use the signed listener drift reset described
below (`listener_drift_reset_file`). On stdio, sandboxed, WebSocket, and
stdio-to-HTTP proxies the baseline is per process; restart the proxy to
re-baseline. The first valid `tools/list` inventory can span pages.
Each page is scanned for content and changed definitions. A client can receive a page before the initial inventory closes. See [MCP Session Binding](#mcp-session-binding) for when a page adds names to the session's list.

The first readable inventory page starts a fixed 120-second window.
A string `nextCursor`, including `""`, signals more pages. An absent,
null or non-string cursor ends the list because it gives the client no
usable continuation. A terminal page counts even if empty or refused
after evaluation. A failed or unreadable result does not start the window.

The HTTP listener shares the drift baseline across callers. While the
window is open, any caller's list can contribute names, including a
restarted list. Calls between pages do not interrupt discovery. The
first terminal page settles the baseline once overlapping evaluations
finish, even if another caller is still paging. A one-page list therefore
settles immediately when its evaluation finishes.

If an app never finishes paging, names it adds within those 120 seconds
count as part of its first inventory. With `withhold`, names first seen
after that deadline or after earlier settlement are withheld. Retries
and private contract discovery cannot extend the deadline. The existing
per-response size limits and 10,000-tool baseline limit still apply.
An operator reset clears the baseline and its deadline.

`new_tool_admission` controls which names join the drift baseline. With
tool scanning and drift detection enabled, `action: block` refuses the
listing and blocks calls to the withheld name, even with session binding
disabled. With `action: warn`, tool scanning lets the listing proceed to
response scanning and places no call hold. The name stays outside the drift
baseline, so each later listing reports it again.

Withholding a name from the drift baseline can still leave it known to session binding. If Pipelock records the name from a delivered `tools/list`, session binding treats it as known even when tool scanning withheld it from drift detection or warned about its definition. To stop calls to a withheld name, use `action: block` (with `detect_drift: true`) or an `mcp_tool_policy` blocking rule.

Separately, to refuse direct calls to names absent from the session's recorded
tool list once a list is established, enable `mcp_session_binding` and set
`unknown_tool_action: block`:

```yaml
mcp_tool_scanning:
  enabled: true
mcp_session_binding:
  enabled: true
  unknown_tool_action: block
```

Once a `tools/list` establishes the session's name list, session binding
refuses calls to names outside that list when `enforce: true`. Before a list
is recorded, or when a request has no retained client state,
`no_baseline_action` governs named calls. See [MCP Session Binding](#mcp-session-binding).

The default (`admit`, including the omitted/unset value) preserves the
behavior every existing deployment already had: a new tool is still
admitted, and its arrival is recorded only as a non-blocking observation
(never a `DriftDetected` match), so an upstream vendor that legitimately
adds tools between releases does not need an operator response. Choosing
`withhold` is a deliberate posture change for deployments that want every
new tool name to require the same operator sign-off a changed definition
already requires.

The deprecated `new_tool_action` alias (`warn`/`block`) still loads and
canonicalizes to the equivalent `new_tool_admission` value (`warn` ->
`admit`, `block` -> `withhold`), emitting a one-time load warning naming the
replacement. An empty value on either key is treated as absent. Setting both
`new_tool_admission` and `new_tool_action` is a load error only when both
values are non-empty; the error names both keys.

With `action: block`, a confirmed upstream update that Pipelock blocked needs
an operator re-baseline. Configure a signed one-shot control-file path, the
operator public key, and a stable listener identity:

```yaml pipelock-fragment
# pipelock-fragment-id: mcp-drift-reset-authority
mcp_tool_scanning:
  enabled: true
  action: block
  detect_drift: true
  listener_drift_reset_file: /run/pipelock/mcp-tool-drift.reset
  listener_drift_reset_authority_public_key_file: /etc/pipelock/reset-authority.pub
  listener_drift_reset_target: mcp://billing-listener
```

Create the key outside the proxy and wrapped MCP server, then export only its
public half into the listener deployment:

```bash
pipelock signing key generate --purpose mcp-reset-authority \
  --out /etc/pipelock/operator/reset-authority.json
pipelock signing key export-public \
  --key /etc/pipelock/operator/reset-authority.json \
  --out /etc/pipelock/reset-authority.pub
```

At listener startup, Pipelock logs the target, a random instance ID, and epoch
`0`. After confirming the update, mint a short-lived delegation bound to that
exact status and write it at the configured control-file path:

```bash
pipelock signing reset mint \
  --key /etc/pipelock/operator/reset-authority.json \
  --kind drift \
  --target mcp://billing-listener \
  --instance 0123456789abcdef0123456789abcdef \
  --epoch 0 \
  --ttl 5m \
  --out /run/pipelock/mcp-tool-drift.reset
```

The next listener request consumes a valid delegation, resets only that
listener's upstream definition hashes, and requires a clean `tools/list` to
establish the replacement inventory. Drift detection stays enabled, and each
client state retains its session-binding names. An accepted reset increments
the drift epoch, so a `tools/list` response that was already in flight under
the old epoch is rejected. The audit line records the issuer, target, epoch,
expiry, nonce, and result; the next delegation uses that epoch plus one.

The listener retains at most 1024 unexpired consumed nonces. If the ledger is
full, it rejects the delegation with `result=capacity_exceeded` and keeps the
drift block in place. This does not require a restart: once an earlier
delegation expires, the next attempt removes only expired entries before it
checks capacity. Delegations last at most 15 minutes.

The control-file owner and mode are not authority. A wrapped same-UID agent can
write a file, but it cannot mint a delegation signed by the operator key. Keep
the private key outside the proxy and wrapped child. A missing, expired,
wrong-target, wrong-epoch, replayed, unsigned, or wrong-key delegation leaves
the drift block in place. Rejected regular delegation files are removed so they
cannot be retried forever; an absent authority configuration leaves the file
untouched and also leaves the block in place.

### Upgrade note: signed listener reset authority

`listener_drift_reset_file` is no longer proof of authority. Existing users
must generate an `mcp-reset-authority` key, export its public half, add
`listener_drift_reset_authority_public_key_file` and
`listener_drift_reset_target`, then mint a fresh delegation for every reset.
Delegations from before a proxy restart cannot be reused because the random
instance ID changes. To rotate or revoke an issuer, generate and export a new
key, update the public-key path, and reload or restart the listener; old-key
delegations then fail closed. A hot reload gives the current binding in the
rejected reset audit line as `expected_target`, `expected_instance`, and
`expected_epoch`. Mint the next delegation with those values. Keep an offline
backup of the private key for recovery. Inspect or cancel a pending delegation
with:

```bash
pipelock signing reset inspect \
  --file /run/pipelock/mcp-tool-drift.reset \
  --public-key-file /etc/pipelock/reset-authority.pub
pipelock signing reset revoke --file /run/pipelock/mcp-tool-drift.reset
```

### Two signatures on MCP resets

You can require an ML-DSA-87 signature on resets as well as the Ed25519 one. Make the second key on the machine that mints resets, and copy only the public half to the proxy:

```bash
pipelock signing key generate-mldsa --purpose mcp-reset-authority \
  --out /secure/reset-authority.mldsa.json > reset-authority.mldsa.pub
```

Upgrade the proxy before you mint with both keys, because older versions refuse a reset that carries a second signature. Then add `--mldsa-key` to `pipelock signing reset mint`. When that works, set `listener_drift_reset_authority_mldsa_public_key_file`, or `--adaptive-reset-authority-mldsa-public-key-file` for adaptive resets. From then on a reset without a valid ML-DSA signature is refused. `pipelock signing reset inspect --mldsa-public-key-file` checks one before you use it.

### Acknowledged credential-request findings

A Credential Request Directive finding refuses the whole `tools/list` under `action: block`. When you've reviewed a tool and its wording is fine, for example placeholder text or a server that does take a key as a parameter, you can acknowledge that exact tool instead of turning scanning down.

An acknowledgment covers one finding in one tool from one configured server. It lifts only that finding. Every other finding on the tool and every other gate still applies. It doesn't say the text is harmless, only that someone reviewed this tool's complete content. Pipelock compares the whole definition after normalizing it to canonical JSON, so reordering object members doesn't change it and any other edit does.

Acknowledgments need a key. Each entry is tied to the server's transport, and that transport often carries credentials (URL user info, headers, child environment). An unkeyed hash of those would let anyone who can read the configuration or the logs test a guessed credential offline, so Pipelock keys the binding with a secret you hold outside the configuration:

1. Generate a separate random key of at least 32 bytes, used for nothing else, for example `head -c 32 /dev/urandom | base64 > /etc/pipelock/ack-binding.key` followed by `chmod 600` on it. Length alone isn't enough: the key must come from a cryptographic random source. A guessable key would let a configuration reader confirm a guess against the key ID and then recompute bindings.
2. Point `mcp_tool_scanning.acknowledgment_key` at it, as `file:/absolute/path` (a regular file, mode 0600 or stricter, not a symlink) or `${ENV_VAR}`. On Windows only `${ENV_VAR}` is accepted, because Pipelock does not check NTFS permissions and so cannot verify who can read a key file. A literal key in the configuration is refused, since it would be readable by everyone who can read the entries it protects. Any configuration with `acknowledged_findings` and no usable key is refused at load. There is no unkeyed fallback.
3. Run the proxy with `--server-name`, an operator label that names the server in the logged entry and in the policy lookups. For a local service whose port and token change on every start, register it under [`mcp_identities`](#registered-local-mcp-services-mcp_identities) and run the proxy against that upstream instead: the proxy takes the registered name, and the entry then carries `server_binding_mode: verified-local-session`. When a tool raises the finding and each match sits wholly within one field, Pipelock logs a one-line JSON entry to copy after you've reviewed the tool. Add `owner`, `reason` and `expires` to it. The entry holds the keyed binding, digests and field pointers, never field text, the key or the unkeyed transport digest. No entry is offered when a match spans two fields, sits in a name, title, output schema or metadata, or when there are more than 64 matches, or when no usable key is configured, and the finding keeps enforcing.

The keyed binding has the form `hmac-sha256-v1:<key id>:<mac>`. The key ID is derived from the key and names which key an entry was written under, so a rotated key is reported as `binding_key_changed` rather than as a different server.

```yaml pipelock-fragment
# pipelock-fragment-id: mcp-acknowledged-findings
mcp_tool_scanning:
  enabled: true
  action: block
  acknowledgment_key: "file:/etc/pipelock/ack-binding.key"
  acknowledged_findings:
    - server: vault
      server_binding_hmac: <from the logged entry>
      tool: store_secret
      finding: Credential Request Directive
      family_revision: 2
      tool_sha256: <from the logged entry>
      occurrences:
        - field: /inputSchema/properties/key/description
          field_text_sha256: <from the logged entry>
          pattern: 0
          ordinal: 0
          start: 0
          end: 19
          match_sha256: <from the logged entry>
      owner: platform team
      reason: placeholder parameter text, reviewed
      expires: 2026-12-01
```

An entry stops applying when any of these change:

- The tool definition: every member, including `_meta` and any provenance it carries, the text of a field holding a match, or the set of matches.
- The detector's patterns. A maintainer raises `family_revision` by hand whenever the patterns change, and a test that pins the pattern sources fails until they do. Pipelock doesn't bump it automatically. After a release with a new revision, every entry for the finding goes stale. Review the tool again and add the entry Pipelock logs for the new revision.
- The transport binding: the upstream URL (scheme, host, user info, path, the query exactly as written, fragment) or the subprocess command, the upstream headers Pipelock sends, and the child environment you set with `--env`, `--env-carrier`, `--env-file-carrier` and `--env-unset`. Rotating a credential held in one of those headers or variables changes the binding too. A server registered under `mcp_identities` uses the `verified-local-session` binding instead, which leaves out the port and the session credential and binds the kernel-verified service.
- The acknowledgment key. Rotating it invalidates every entry; copy the entries Pipelock logs under the new key.
- The expiry. `expires` is required: a UTC timestamp ending in `Z` at most 180 days ahead, or a `YYYY-MM-DD` date at most 180 days ahead that holds through the end of that UTC day. It's checked on every scan.

An entry that exists for the server and tool but no longer matches refuses the `tools/list` under every action, `warn` included, and the log names the reason. With no entry, the finding follows `action` as usual, so removing an entry under `warn` goes back to warning.

Limits worth knowing:

- Environment the server inherits without you naming it isn't part of the binding.
- A tool definition that isn't valid UTF-8, or has any text that decodes to the replacement character U+FFFD (including a literal one), can't be acknowledged. Different encodings of it would look identical after decoding, so no entry is offered and its findings keep enforcing.
- Anyone who holds the key and can read the configuration can still test guesses against a binding. The key belongs to Pipelock alone: keep it out of reach of MCP server processes, out of the configuration and log readership, and don't reuse a signing key or a transport credential for it. An MCP server process receives only a fixed set of system variables plus the overrides you name, so a dedicated key variable isn't passed to it, and `pipelock mcp proxy` refuses to start when an `--env` override or environment carrier names the key variable, or when the key variable is one of those system variables (`PATH`, `HOME`, `USER`, `LANG`, `TERM`, `TZ`, `TMPDIR`, `SHELL`). A key file is protected only by file permissions: a server process running as the same user can read it unless process isolation specifically denies access to the key file, or the server runs as another account that also lacks read access to it. Don't assume a sandbox or read-only mount blocks the read on its own. A key held in Pipelock's own environment is not readable by a same-user server through `/proc` on Linux, where `pipelock mcp proxy` marks itself non-dumpable before starting the server; on other platforms Pipelock has no such protection, so there a same-user server may be able to read Pipelock's environment.
- `pipelock mcp proxy` reads its configuration and key once per session. Revoking an entry or rotating or removing the key there takes a restart, though expiry still applies right away.
- The HTTP listener under `pipelock run` applies a changed configuration on the next `tools/list`. Pipelock rereads the key when the configuration reloads, which happens when the configuration file changes or on `SIGHUP`; changing only the key file doesn't trigger it. If a reload fails while the key is gone, unreadable, too short, readable by others or different, the running configuration is kept for everything else, but every acknowledgment refuses until a reload succeeds with a usable key.
- An acknowledged `tools/list` passes tool scanning with the finding present, and it's forwarded only if every later check passes too. Tool scanning logs it, captures it as warned and receipts it with an allow verdict, and it earns no adaptive-enforcement credit.

### OAuth caller verification (`mcp_door`)

`mcp_door` authenticates callers of `pipelock mcp proxy --listen ADDR --upstream URL --config FILE` with an access token issued by an external authorization server. It supports RFC 7662 introspection and signed JWT access tokens following RFC 9068. Pipelock doesn't issue tokens or implement client registration. This setting applies to the HTTP MCP listener, including POST, GET streaming/reconnect and DELETE requests. The liveness endpoint and protected-resource metadata remain public. `pipelock run` refuses an enabled door. Use the command above.

See the [MCP door setup guide](guides/mcp-door-recipe.md) for a complete config and Keycloak JWT and introspection examples.

The default is disabled. Omitted, null, blank and explicit false `enabled` values leave existing listener authentication behavior in place. An enabled door requires an expected issuer, an audience equal to its public HTTPS resource URL, and verifier credentials or pinned public keys. It refuses to start if the profile or verifier material is incomplete. It can bind a non-loopback listener without `--listener-auth-token-file` or `--listener-allow-unauthenticated`. Combining door mode with either flag is an error; failed OAuth authentication never falls back to static-bearer or anonymous access.

JWT configuration:

```yaml
mcp_door:
  enabled: true
  mode: jwt
  issuer: https://issuer.example
  audience: https://resource.example/mcp
  jwks_file: /etc/pipelock/issuer-public.jwks.json
  enrollments:
    - subject: user-reference
      client_id: registered-client
  required_scopes:
    - tools:read
```

`jwks_file` is an absolute path to an operator-pinned JSON Web Key Set (JWKS). Use public signing keys with distinct key IDs. RS256 keys need at least 2048 bits. ML-DSA keys use the [RFC 9964 AKP format](https://www.rfc-editor.org/rfc/rfc9964.html) with a matching `alg` and public `pub` value. Pipelock refuses private keys, encryption keys, and unsupported key types or algorithms. If a key declares `use`, it must be `sig`. Token type must be `at+jwt` or `application/at+jwt`. Issuer, audience, subject, client ID, expiry, issued-at time and token ID are required. Expired tokens, wrong signatures and mismatched issuer or audience are refused. `iat` and `nbf` tolerate up to 15 seconds of positive cross-host clock skew (timestamps further in the future are refused), while `exp` stays strict with no clock-skew allowance. `exp` must also be later than `iat` and `nbf`. Duplicate JSON member names are refused. Token-supplied key URLs and embedded keys never select verifier keys. An unknown key ID returns a verifier-availability failure without looking up another key.

For JWT mode, `signing_algorithms` defaults to `[RS256]` when omitted. An RS256-only profile requires a JWKS containing only RSA signing keys. Set an explicit nonempty list of `RS256`, `ML-DSA-65`, or `ML-DSA-87` to replace that default. For example, `signing_algorithms: [ML-DSA-65, ML-DSA-87]` refuses RS256. A mixed list accepts both kinds of signature during issuer migration. The identity provider must issue tokens with the chosen algorithm and supply matching public keys. Restart the listener to change the list. Adding RS256 back is a downgrade from an ML-DSA-only policy. Introspection mode doesn't use this setting.

For introspection, replace the JWT mode and key file with these fields; keep the issuer, audience and enrollment settings:

```yaml
mcp_door:
  enabled: true
  mode: introspection
  issuer: https://issuer.example
  audience: https://resource.example/mcp
  introspection_url: https://issuer.example/oauth/introspect
  client_id: introspection-client
  client_secret_file: /etc/pipelock/introspection-client.secret
  timeout_seconds: 10
  enrollments:
    - subject: user-reference
      client_id: registered-client
  required_scopes:
    - tools:read
```

The introspection endpoint is pinned in configuration, requires HTTPS and is contacted through the configured MCP metadata-safe dial path. Local/private verifier destinations are permitted; cloud metadata destinations are blocked. Redirects are refused. Pipelock authenticates to that endpoint with HTTP Basic using `client_id` and the trimmed contents of `client_secret_file`. The secret file requires an absolute path, owner-only permissions and at most 8192 bytes. A zero or omitted `timeout_seconds` uses 10 seconds; negative or overflowing durations are invalid. No successful introspection result is cached.

Only `active` is universally required by RFC 7662. This door profile explicitly requires `active: true`, `aud` containing the configured audience, a future `exp`, a nonempty `sub`, and a nonempty `client_id`. If `required_scopes` is nonempty, `scope` is also required. Issuer identity is bound to the configured authenticated endpoint; an `iss` field, when returned, must equal the configured issuer. An issuer that returns only `active` can't satisfy this profile. An optional `nbf` or `iat` tolerates up to 15 seconds of positive clock skew and can't lie further in the future; `exp` stays strict and must be later than both.

Enrollment admits exact verified `subject`/`client_id` pairs. An empty enrollment list denies every verified caller. `required_scopes` requires every listed scope; omitting the list adds no scope requirement. These scopes control entry to the listener. Use [verified caller selectors](#verified-caller-selectors) to scope tool rules to enrolled callers. Client headers, MCP metadata, body fields and `Mcp-Session-Id` don't select the verified principal. Listener state is partitioned by resource, issuer, subject and client ID; token refresh alone doesn't create a new identity.

| Admission result | HTTP response |
|---|---|
| Missing, invalid, incomplete, inactive or expired token; wrong issuer/audience | 401 with Pipelock's own `WWW-Authenticate: Bearer` challenge and `resource_metadata` URL |
| Valid but unenrolled identity, or a configured tool-policy refusal | 403 |
| Valid enrolled identity missing a required granted scope | 403 with `insufficient_scope` |
| Ambiguous/malformed Authorization, Proxy-Authorization, form-token presentation, or an `access_token` query parameter | 400 with `invalid_request` |
| Verifier timeout, invalid response, failed verifier authentication, unavailable keys or credential file | 503 |

Every admission failure returns before an MCP upstream connection is opened. Pipelock consumes the door bearer locally and removes it from upstream headers. The issuer must mint tokens for this door's audience. Startup refuses static upstream `Authorization` and `Proxy-Authorization` set through `--header`, `--header-file`, or `--header-carrier`, and a username or password in the `--upstream` URL. Remove those settings before enabling the door.

Pipelock serves RFC 9728 protected-resource metadata locally at `/.well-known/oauth-protected-resource` followed by the resource path. For `https://resource.example/mcp`, the challenge points to `https://resource.example/.well-known/oauth-protected-resource/mcp`. Route that public URL to this listener. The metadata names only the configured resource, issuer, header bearer method and, when `required_scopes` is configured, `scopes_supported`. MCP clients can request the advertised scopes during sign-in, so each entry must be a scope your issuer accepts in an authorization request. Don't list `offline_access` here; it asks for a refresh token and isn't a permission on this resource.

Verifier files are read at startup and again for each protected request. Missing, malformed or unsafe files fail closed. Replacing the pinned JWKS or introspection secret file applies on the next request. JWT verification has no online revocation check: a copied token remains usable until expiry while its signing key is accepted. Authentication occurs at request admission; an already-open response stream isn't continuously reverified.

The standalone `mcp proxy` command snapshots configuration at startup. Restart it after any `mcp_door` configuration change, including enrollment revocation. The long-lived runtime rejects a reload that changes `mcp_door` while the door is enabled before or after the reload, retaining the previous configuration and scanner. Edits to a disabled `mcp_door` block reload with the rest of the configuration, and unrelated reloads leave the door settings intact. Removing a signing key from the pinned file or revoking a token at the introspection issuer takes effect on subsequent requests without a config reload.

### Registered local MCP services (`mcp_identities`)

A loopback address names a place, not a program: any local process can bind `127.0.0.1:43111`. When an MCP server runs on the same machine and picks a fresh port and a fresh bearer token on every start, the default acknowledgment binding above changes on every launch, so a reviewed acknowledgment never survives a restart. `mcp_identities` registers such a service by what the kernel can observe about it, and Pipelock then checks that the process on the far end of each connection is that service before it sends anything.

A registration is vendor-neutral. It describes a native binary, a Node, Python or JVM application, or anything else by the owning user, the executable's digest, the files the process must hold, and the control variables it may carry. Nothing in it names a product.

```yaml
# mcp-identities-example: native-binary
mcp_identities:
  - name: vendor-indexer
    verified_local_service:
      scheme: http
      host: 127.0.0.1
      path: /rpc/v1
      principal_uid: 1000
      executable_sha256: 1111111111111111111111111111111111111111111111111111111111111111
      session_header:
        name: Authorization
        scheme: Bearer
        carrier: PIPELOCK_VSCODE_INDEXER_AUTH
```

The service in the first example is a single native executable that hands each session a fresh bearer token, so the entry also declares which header carries it. Pipelock reads that header's value from the carrier variable on every launch and never logs it.

An interpreter hosting an application is pinned through the files it loads. The executable digest alone would match every script that interpreter runs, so list the application entry point and any native module it loads under `mapped_files`:

```yaml
# mcp-identities-example: python-extension-module
mcp_identities:
  - name: vendor-analysis
    verified_local_service:
      scheme: ws
      host: "::1"
      path: /analysis
      principal_uid: 1001
      executable_sha256: 2222222222222222222222222222222222222222222222222222222222222222
      mapped_files:
        - path: /opt/vendor/analysis/server.py
          sha256: 3333333333333333333333333333333333333333333333333333333333333333
        - path: /opt/vendor/analysis/lib/native_ext.so
          sha256: 4444444444444444444444444444444444444444444444444444444444444444
      control_environment:
        PYTHONPATH: /opt/vendor/analysis/site
```

| Field | Required | Meaning |
|---|---|---|
| `name` | yes | The registered name. A launch that matches this entry takes this name for its policy lookups and its acknowledgments. Same character rules as `--server-name`; duplicate names are refused at load. |
| `verified_local_service` | yes | The matcher and pins for one local service. An entry without it is refused at load. |
| `verified_local_service.scheme` | yes | `http`, `https`, `ws` or `wss`. |
| `verified_local_service.host` | yes | The literal `127.0.0.1` or `::1`. A hostname is refused: only a loopback service can be verified. |
| `verified_local_service.path` | yes | The exact upstream path: it starts with `/`, is printable ASCII in its canonical escaped form, and has no query or fragment. The port is deliberately not registered, because an ephemeral-port service picks a new one on every start. A launch that omits the port is refused instead of being matched against the scheme's default. Two entries with the same scheme, host and path are refused at load. |
| `verified_local_service.principal_uid` | yes | The effective user the service must run as. A pointer, so leaving it out is refused instead of being read as root. |
| `verified_local_service.executable_sha256` | yes | 64 lowercase hex characters: the digest of the executable image the process is running. Pipelock hashes the image through the process's own `exe` link, so a binary replaced on disk after launch does not mask a different running image. |
| `verified_local_service.mapped_files` | no | Absolute, clean paths with a `sha256` of 64 lowercase hex characters each. The process must hold every one open or mapped, as the very same device and inode Pipelock just opened and hashed. Duplicate paths are refused. |
| `verified_local_service.control_environment` | no | Loader and interpreter control variables the process is allowed to carry, each with its exact value. Only names on the deny list below can be registered; another name is refused at load. A deny-listed variable on the process that isn't registered with exactly that value refuses the connection. |
| `verified_local_service.session_header` | no | `name` (canonical header form), `scheme` (`Bearer`) and `carrier` (an environment variable in the `PIPELOCK_VSCODE_` namespace). Refused for `ws` and `wss`, because a WebSocket handshake header cannot be separated from the bound session. |

#### Matching and refusals

At every launch Pipelock resolves one identity from the effective upstream and `--server-name`, in this order, and prints the result on stderr:

```text
MCP identity: server=vendor-indexer source=verified-local-service binding=verified-local-session
```

`source` is `explicit` (an operator label that matched nothing registered), `unnamed` (no label, nothing registered) or `verified-local-service`. `--server-name` is an operator label, never a proof of identity. These launches refuse to start, and the message names the field to correct:

- The upstream matches more than one registration.
- `--server-name` names a registered service but the upstream does not match that registration.
- `--server-name` names something different from the registration the upstream matches.
- The upstream matches a registration but has no explicit port.
- The upstream matches a registration that declares a `session_header`, but the header is missing, is supplied more than once, comes from a header flag or file instead of the registered carrier, or is not exactly `<scheme> <token>` with one token.
- The host is not Linux. There is no weaker fallback: the check reads the kernel's socket table, so on macOS and Windows a matched launch refuses instead of proceeding unverified.

Matching compares the URL as written: the registered scheme, the literal host (`127.0.0.1` and `::1` are distinct, and `localhost`, other spellings of the same address, or a trailing dot do not match), and the exact escaped path, with no user info, query or fragment. An upstream that reaches the same service through any other spelling matches nothing and runs as an ordinary unregistered launch: unnamed, or under its `--server-name` label if that label is not a registered name, with no owner check, no registered name and no `verified-local-session` acknowledgments, exactly as before the registry existed.

#### What each connection proves

Every new connection to a matched upstream is verified, including reconnects. After Pipelock dials and before it writes a byte, it asks the kernel which process owns the server end of that exact connection (matched by the connected four-tuple and then by socket inode) and compares the owner with the registration. A successful check proves, at that moment, that the owner:

- runs as `principal_uid`;
- is running an executable whose digest is `executable_sha256`;
- holds every `mapped_files` entry, with a matching digest;
- carries no deny-listed control variable that `control_environment` does not name with exactly that value;
- is the same process incarnation before and after the checks.

An HTTP keep-alive connection that the transport reuses for several requests is verified when it is dialed, not again per request. A replacement that takes over the port is caught on the next new connection.

The deny list is a floor, not a proof that no hook exists. It covers these variables:

- glibc loader: `GCONV_PATH`, `GLIBC_TUNABLES`, `LD_AUDIT`, `LD_LIBRARY_PATH`, `LD_ORIGIN_PATH`, `LD_PRELOAD`, `LD_PROFILE`
- Node.js, Bun and Electron-as-Node: `BUN_OPTIONS`, `ELECTRON_EXTRA_LAUNCH_ARGS`, `ELECTRON_RUN_AS_NODE`, `NODE_EXTRA_CA_CERTS`, `NODE_OPTIONS`, `NODE_PATH`
- Python: `PYTHONBREAKPOINT`, `PYTHONHOME`, `PYTHONINSPECT`, `PYTHONPATH`, `PYTHONPYCACHEPREFIX`, `PYTHONSTARTUP`, `PYTHONUSERBASE`
- JVM: `CLASSPATH`, `JAVA_TOOL_OPTIONS`, `JDK_JAVA_OPTIONS`, `_JAVA_OPTIONS`
- Ruby, Perl, Lua and PHP: `LUA_CPATH`, `LUA_INIT`, `LUA_PATH`, `PERL5LIB`, `PERL5OPT`, `PERLLIB`, `PHPRC`, `PHP_INI_SCAN_DIR`, `RUBYLIB`, `RUBYOPT`
- .NET: `CORECLR_ENABLE_PROFILING`, `CORECLR_PROFILER`, `CORECLR_PROFILER_PATH`, `DOTNET_ADDITIONAL_DEPS`, `DOTNET_SHARED_STORE`, `DOTNET_STARTUP_HOOKS`
- POSIX shell startup: `BASH_ENV`, `ENV`

A runtime that is not on the list is pinned only through its executable and bundle files.

What this does not stop: code that already runs as `principal_uid` can load the same pinned files and impersonate the service, and the same user can already read that service's memory and files, so run a service whose identity matters under its own user. The environment check reads the process's initial environment; a process can change its own later, and an interpreter can load code from places the pins do not name. A pinned file the owner holds can be rewritten in place by the same user after the check, so the result describes the state at check time. Sole ownership is proven among the processes whose descriptor tables Pipelock can read; the kernel also records the creating user on the socket, and that user must equal `principal_uid`, so a holder Pipelock cannot see must have received the socket from a process of that user. On the `pipelock run` listener, a registration change refuses every later response message; a stream with no further messages stays open until it ends or times out, without delivering anything.

#### Acknowledgments for a registered service

A launch that resolves to a registered service uses the `verified-local-session` binding. An acknowledgment written for it sets `server` to the registered name and adds the mode:

```text
- server: vendor-indexer
  server_binding_mode: verified-local-session
  server_binding_hmac: <from the logged entry>
  tool: ...
```

An empty or omitted `server_binding_mode` means `transport-v2`, the per-credential binding described above, and applies to every server that is not registered. `verified-local-session` is refused at load unless `server` names an `mcp_identities` entry with `verified_local_service`.

One acknowledgment then covers every session of that one verified service instead of one credential. The binding includes the registered name and a revision of the whole entry, the pinned user, executable digest and every mapped file, the registered scheme, host and path, the session header's name, carrier name and authorization scheme, every other upstream header, and the child-environment overrides. It leaves out the port and the session header's value, since the port and token are new on every start and the kernel check already ties the connection to the same pins. Editing any pin changes the revision, so the acknowledgment goes stale and refuses until you review the tool again and copy the entry Pipelock logs.

A registration always binds this way, even when it declares no session header. In that case the acknowledgment is tied to the service's pins alone, which means it covers every session of that service.

A credential change on a server that is not registered still invalidates its acknowledgment, as before. Removing a registration makes any `verified-local-session` acknowledgment for it refuse at load.

For HTTP listeners (`pipelock run` and `mcp proxy --listen`), the binding also covers the effective upstream headers selected for each request, including client credentials the listener forwards. A changed header invalidates the acknowledgment unless it is the declared session header. Operator-pinned headers take precedence over client values.

#### Operator commands and diagnostics

- `pipelock mcp identity register --upstream URL --name NAME [--mapped-file PATH ...] [--session-header NAME --carrier VAR]` dials a running service you trust right now, observes its owner and prints an `mcp_identities` entry to review. It never writes a configuration file. The other files the process holds are printed as comments, operating-system libraries last, and any deny-listed variable the process carries appears as a `control_environment` key whose value you fill in after review.
- `pipelock mcp identity inspect --config FILE --upstream URL` resolves the upstream against the registry exactly as `pipelock mcp proxy` would, then verifies the live owner.
- `pipelock explain mcp-response --upstream URL` resolves the same way and prints the identity, source, binding and revision it would use.
- `pipelock doctor` reports the `mcp_identities` check: how many services are registered and, on a host that is not Linux, a warning that matched launches will refuse to start.

#### Reload and restart behavior

`pipelock mcp proxy` resolves the identity once at launch and keeps it for the life of the process, so editing a registration there takes a restart.

The MCP listener under `pipelock run` pins the resolution at startup and re-checks it on every configuration reload. An unchanged reload has no effect. If a reload changes or removes the registration that startup matched, every MCP request on the listener is refused with a JSON-RPC error until you restart `pipelock run`, and acknowledgments for the pinned identity stop matching. The listener cannot carry a `session_header` registration, because it has no per-session carrier: a registration that matches the listener's upstream and declares one refuses startup.

A configuration that carries `mcp_identities` or `server_binding_mode` is rejected by binaries that predate them, which fail on unknown fields. Add the registration and its acknowledgments only to a configuration that the upgraded binary alone loads.

## MCP Tool Policy

Pre-execution rules that block or warn before tool calls reach the MCP server. Ships with 30 built-in rules covering destructive operations, credential access, network exfiltration, persistence mechanisms, protected-path and audit-log tampering, and encoded command execution.

The policy's JSON key guard fails closed before rule matching. Duplicate keys and case aliases of protocol fields report `duplicate_json_object_key`; malformed or invalid-UTF-8 input reports `invalid_json_key_input`. Keys in tool arguments remain case-sensitive.

A protected-path rule matches the tools that write a path and also the move, rename, copy, delete, permission-change and link-creation tools that reach the same destination, with forward or backslash separators. An `apply_patch` call is matched against the targets named in the patch headers, and an unparseable patch is blocked instead of passing unmatched. Audit-log rules cover the system log and Pipelock state directories rather than any file ending in `.log`. Operations that name only a parent directory, such as a recursive delete, and archive extraction are not matched, because their arguments do not name the protected file.

```yaml
mcp_tool_policy:
  enabled: true
  action: warn
  rules:
    - name: "Block shell execution"
      tool_pattern: "execute_command|run_terminal"
      action: block
    - name: "Warn on sensitive writes"
      tool_pattern: "write_file"
      arg_pattern: '/etc/.*|/usr/.*'
      action: warn
    - name: "Block shadow file reads"
      tool_pattern: "read_file"
      arg_pattern: '/etc/shadow'
      arg_key: '^(file_?path|target)$'
      action: block
    - name: "Block large transfers"
      tool_pattern: "^transfer$"
      arg_key: "^amount$"
      arg_type: number
      arg_number_gt: 1000000000
      action: block
```

| Field | Default | Description |
|-------|---------|-------------|
| `enabled` | `false` | Enable tool policy |
| `action` | `"warn"` | Default action for rules without override |
| `rules` | 30 built-in | Policy rule list |
| `on_incomplete_check` | `"warn"` | Action when a rule's check can't rule out a match: its pairwise check could not cover every token pair it needs in a long argument list, or it matches only when separate commands in one string are read together. `warn` allows the call and records `incomplete_pair_check` with the rules it could not finish; `block` denies it. The `strict` and `hostile-model` presets set `block` |

A single shell command string is split at `&&`, `||`, `;`, `|`, and newlines outside quotes, and token pairs are formed within each command first. A whole pipeline (`a | b | c`) stays one command, and a command that writes a file (`> f`, `>> f`, `tee f`) is joined with each later command that names that file (`< f`, `xargs -a f`, `cat f`). If no command matches but the whole string, read as one command, does, the rule is reported as `incomplete_pair_check`. Matches from the earlier whole-string check remain full rule matches: `rm old.tar && tar -xf new.tar` is blocked by the built-in Destructive File Delete rule, including with the default configuration. Strings that use `$`, backticks, backslashes, parentheses, or braces, and argument arrays, are matched as one command. Each command is also matched with redirections such as `2>&1` removed.

Within one such command, when a rule's command word (`chmod`) comes after words that make the rule match only when two or more of them are given to it, as with `echo -R 777 /srv | xargs chmod` or `echo -R 777 /srv > /tmp/a; xargs chmod < /tmp/a`, the rule is reported as `incomplete_pair_check`. `echo 755 ./build | xargs chmod` is not, as the words before `chmod` do not complete the rule.

For `xargs`, input can supply arguments absent from the command text. A relevant command rule remains incomplete unless the checker can establish the input for that command. The supported path-preserving form is a direct `find … -print0 | xargs -0 command …` pipeline (`--null` is also accepted). Starting points may be omitted (find defaults to `.`), or must be `.`, `./…`, or absolute paths; the supported find tests are `-type`, `-name`, `-iname`, `-path`, `-ipath`, `-wholename`, and `-perm`, with optional leading `-H`, `-L`, or `-P`. Ordinary whitespace-splitting xargs, file-fed input, replacement options, mixed delimiters, redirects, and unsupported syntax retain uncertainty. A direct literal `echo … | xargs command …` pipeline is checked using its visible words. Strict and hostile-model presets block incomplete checks; warning presets allow them with a warning. This is a bounded command analysis, not a shell interpreter or a guarantee about filesystem contents.

The handoff check also retains uncertainty for command strings it can't split safely and checks words passed after a consumer's own arguments. Here-string data is included in matching. The find path exemption removes expression words only from the handoff check; it never removes a direct rule match.

Above 64 tokens, a rule whose pattern needs some literal text (such as `rm`) checks every pair that includes a token holding that text, up to 4,032 checks per rule and view. Where the pattern needs the text at a word edge (`\brm\s`), a token holds it only at such an edge, so `format_x.go` or `farm0` does not count for `rm`; tokens that are the text, or whose base name is (`rm`, `/bin/rm`), are paired first. A rule without such text pairs each option and each short token (24 bytes or fewer, no path separator) with the other distinct tokens, within the same 4,032 checks, keeping at most 64 of those tokens and 2,016 others. When a rule does not match and its pair check stopped at the check limit or left a token out, the verdict names `incomplete_pair_check` and takes the `on_incomplete_check` action. The joined and single-token views always cover the whole list.

`pipelock mcp proxy` and the MCP listener supply built-in rules when tool policy is unconfigured (an omitted, empty, or null section, or null `enabled`, with no action or rules). A section that sets only `action: warn` or `action: block` gets the built-in rules, and that action applies to the built-in rules that don't name their own; a built-in rule that blocks still blocks under `action: warn`. A section with rules is on unless it sets `enabled: false`. Both also hold for `mcp_tool_policy` in an agent profile (used by the standalone listener with `--agent`). Conductor bundles contribute rules to the follower's tool policy using its local settings and profiles. With no configured rules, intentional disabling requires `enabled: false` and a nonempty `action`. Legacy false settings with no action or rules retain built-in policy and print the compatibility warning described above. Explicit `enabled: true` requires at least one valid rule at config load; it doesn't request built-in rules. Its omitted action defaults to `warn`. Plain forward-proxy mode doesn't auto-enable these MCP sections, and scan mode only auto-enables tool scanning. Live reload still rejects disabling an active security control; restart with the intended configuration to apply that change.

**Rule fields:**
- `name:` rule identifier
- `tool_pattern:` regex matching tool name
- `arg_pattern:` regex matching argument values (optional; omit for tool-name-only rules)
- `arg_key:` regex scoping `arg_pattern` or structural validators to specific top-level argument keys (optional for `arg_pattern`, required for structural validators). Without `arg_key`, `arg_pattern` checks values from all argument keys. Values under matching keys are extracted recursively for regex matching.
- `arg_source:` `patch_targets` makes `arg_pattern` inspect file paths in an `apply_patch` call's parsed patch headers instead of text in the patch body. It requires `arg_pattern`; other values are rejected at config load. With `arg_key`, parsed patch targets are still inspected, while additional structured values and calls without patch headers are scoped to matching keys. See the [tool policy guide](guides/tool-policy.md) for an example.
- `arg_type:` required JSON type guard for the value at `arg_key`: `string`, `number`, `integer`, `boolean`, `array`, or `object`. Type mismatch is dangerous and matches fail-closed. When used alone, `arg_type` means "match if this value is not this type." If combined with numeric bounds, it must be `number` or `integer`; if combined with length bounds, it must be `string` or `array`.
- `arg_number_gt:` match when the numeric value at `arg_key` is strictly greater than this threshold.
- `arg_number_lt:` match when the numeric value at `arg_key` is strictly less than this threshold.
- `arg_len_gt:` match when the string rune count or array element count at `arg_key` is strictly greater than this non-negative threshold.
- `arg_len_lt:` match when the string rune count or array element count at `arg_key` is strictly less than this non-negative threshold.
- `arg_value_in:` list of dangerous canonical values; matches when the canonical value at `arg_key` is in the set.
- `action:` per-rule override (warn, block, redirect, or defer)
- `redirect_profile:` reference to a named redirect profile (required when `action: redirect`)
- `resolution_policy:` affirmative-clearing policy (required when `action: defer`; see below)

Tool policy is a default-allow denylist: a rule describes the dangerous condition, and a matched rule applies its action. `arg_pattern` and all configured structural validators AND together within one rule. Numeric validators parse JSON numbers losslessly, so `1e9` and `1000000000` compare as equal. If a bound/type/length validator cannot evaluate a present or required value, the rule matches fail-closed; the exception is an `arg_value_in`-only rule with an absent key, which does not match because the dangerous value was not sent.

Built-in rules and current presets include matching aliases for namespaced tool names. Custom `tool_pattern` expressions keep their regex semantics; upgrading the binary does not rewrite patterns already saved in YAML. To refresh an existing configuration, compare its tool-policy rules with the current preset and preserve any intentional local actions and argument constraints. Matching aliases do not change the tool name sent upstream or recorded as its identity.

Path arguments are matched as the text the caller sends, and a link can make that text name a different file than the one the tool changes. When the tool acts on the same filesystem as Pipelock, as a subprocess MCP server running directly on this host (`pipelock mcp proxy -- COMMAND`, not a server inside a container or on another machine) or a Claude Code or Cursor hook does, rules also match the path each argument resolves to and the well-known protected location that is the same file: shell startup files in the home directory and `ZDOTDIR`, the SSH directory, cloud and netrc credentials, the cron, systemd and launchd directories, `/etc/profile`, `/etc/shadow`, and the audit log directories. That covers a symlink to a protected file, a protected name that is itself a symlink or hard link to a file the caller can name (including one whose target doesn't exist yet), and a new file under a linked directory. A hard link is found by walking the whole protected directory tree (not just its top level, so a systemd drop-in or a `.wants` entry is covered) and comparing device and inode. The walk does not follow symlinks, skips subdirectories that are on another filesystem (a hard link cannot cross one), examines at most 8192 entries per protected directory, and runs once per protected directory for each tool call however many path values the call carries. It fails closed: a directory on the same filesystem that cannot be listed, or a tree larger than the bound, is treated as holding the file. A file with more than one link that is on the same filesystem as such a protected directory is therefore refused even when it is unrelated, because the answer is unknown. When a block comes from this rule rather than from a real link, the decision's reason says the file could not be ruled out as a hard link into the named directory and why (the directory could not be listed, or it holds more entries than the walk examines). Check that Pipelock can list that directory, or that the file has only one link (`stat -c %h FILE`). A file on another filesystem than the protected directory is never refused on this basis. A relative name is resolved against Pipelock's working directory, each directory named in the server's arguments, and the sandbox workspace, since a server usually resolves relative names in one of those. It doesn't cover an HTTP or WebSocket upstream, which resolves paths on its own host, a protected-name link outside those locations, a link created or swapped between the policy decision and the write, or shell command text, which is matched as text: a redirect into a linked name isn't resolved. To keep a server's writes away from files it shouldn't change, run it with the sandbox (`pipelock mcp proxy --sandbox --workspace DIR -- COMMAND`), which on Linux enforces the workspace boundary in the kernel.

Receipt action classification also recognizes these aliases. Authority grants retain raw-name action matching: receipt alias inference does not broaden the tool identities an existing grant authorizes. Name-based classification is a heuristic, not proof of a tool's actual effects.

Shell obfuscation detection is built-in for `arg_pattern`: backslash escapes, `$IFS` substitution and octal/hex escapes are decoded before matching. Rules also try a bounded alternative reading: unresolved parameters read as unset (`r${u}m` reads as `rm`, `${x:-rm}` as `rm`), flat comma-separated brace items join the surrounding word (`{r,}m` reads as `rm m`), and short brackets listing supported literal characters read as each one (`r[m]` reads as `rm`). This reading adds matches without clearing an earlier incomplete check. It is a conservative text check, not a shell interpreter: quotes have already been removed, so quoted text is read too. That catches a command a nested shell runs (`bash -c 'r[m] -rf /'`), and it also means a quoted search for such a spelling can match a deny rule. The reading also applies to literal file-tool paths and Git argument values, even where no shell interprets their expansion syntax. When the reading cannot finish within its bounds (parameters nested more than eight deep, one word expanding to more than 64 words, or expansions adding more than 64 words across the command), the affected rules report an incomplete check, which `on_incomplete_check` turns into a warning or a block. A variable the text assigns (`x=rm;$x`) is read wherever the text uses it, in any order. A command that uses a variable with more than one assigned value is read once with each value, so an assignment in a loop, function or conditional, or one written after the use, is still read; a value the shell would not have used can match too. A newline, a trailing comment, or a redirection ends an assignment the same way `;` does, several assignments can share a line, and `+=` appends. A redirection target may contain spaces or a process substitution. An assignment followed by a redirection is read even when a later command word would make it local to that command. `export`, `declare`, `typeset`, `local` and `readonly` still assign when another operand follows. A following parameter expansion is read as an assignment (`A=r $u`), including when that expansion would have named a command. A value extended this way is followed once, in the order written, not through appends a script repeats or skips. When a variable has more values than the text can be read with (the extra copies are held to the larger of 8 KiB and the text's own size), its uses are read with the first value and the affected rules report an incomplete check, as above. Text whose assignments cannot be read at all within a size bound, such as a value that doubles each time it is read, blocks the call as `uninspectable_shell_construction`. That block does not consult `on_incomplete_check`. Nested braces, assignments made through parameter expansion, assigned values that contain spaces, arrays, and substring forms such as `${x:0:1}` are not resolved. A variable the text assigns anywhere is not also read as unset. Neither are arbitrary run-time variable values or the files a wildcard (`*`, `?`, ranges or classes) matches; see [Bypass Resistance](bypass-resistance.md#architectural-limits). See [Redirect Action (v2.0)](#redirect-action-v20) for redirect profile configuration.

### Verified caller selectors

Use `except_callers` on a block rule to restrict a tool to selected callers. This example extends the [door enrollment example](#oauth-caller-verification-mcp_door) and uses its pair.

```yaml
mcp_door:
  enabled: true
  mode: jwt
  issuer: https://issuer.example
  audience: https://resource.example/mcp
  jwks_file: /etc/pipelock/issuer-public.jwks.json
  enrollments:
    - subject: user-reference
      client_id: registered-client
mcp_tool_policy:
  enabled: true
  action: block
  rules:
    - name: restrict-report-publishing
      tool_pattern: '^publish_report$'
      except_callers:
        - subject: user-reference
          client_id: registered-client
```

| Rule field | When the rule can match |
|------------|-------------------------|
| `except_callers` | The door verified a different pair, or the request has no verified door identity. The rule also applies on surfaces without a door. Newly enrolled callers are covered by the rule until you add their pair. |
| `callers` | Use this for extra restrictions on the listed callers. The rule can match when the door verified one of those pairs. A newly enrolled caller gets no restriction from this rule until you add its pair. |

Both fields take a list of `{subject: ..., client_id: ...}` pairs. Both values must match the same enrollment byte for byte. The door profile supplies the issuer and resource. Tool and argument matchers still apply. On a door listener, missing verified identity cannot exempt a request from either selector.

Verified caller identity is available only on the HTTP MCP listener with `mcp_door` enabled. Request headers and JSON-RPC parameters cannot supply a policy identity. Pipelock refuses both fields on one rule, empty lists, invalid or missing identifiers, duplicate pairs, and pairs absent from `mcp_door.enrollments`. It also refuses selectors when the door is disabled, in agent profile policies, or in Conductor policy bundles.

The door listener reads its policy and enrollments at startup. Restart it after editing either. An enforcing block rule returns HTTP 403 before any upstream dial. With v3 receipts enabled, the denial records the rule and the verified caller's resource, issuer, subject, and client ID. The bearer token is never recorded.

### Defer Action

`action: defer` withholds a matched tool call instead of forwarding or blocking it, and resolves the held action to a terminal decision later. Defer is **fail-closed and affirmative-clearing**: the held action resolves to **allow only on an explicit positive signal**; timeout, cancellation, parse error, kill switch, capacity overflow, resolver error, process restart, and any non-affirmative result all resolve to **block**. The absence of an adverse signal is never treated as permission. Kill switch activation blocks every held call that has not yet claimed its upstream send (`resolution_source: kill_switch`); a send already claimed before activation is in flight and cannot be recalled. While anything is held, the proxy checks the kill switch about once a second, so every source, including `sentinel_file`, cancels held calls within about a second without waiting for the next request or for the resolver to finish.

Defer is supported on **MCP stdio and the stdio-to-HTTP bridge**. On any other MCP transport, a `defer`-matched tool call is blocked (fail-closed) rather than held, because those transports cannot enforce a held-action resume.

A defer rule must declare a `resolution_policy` with at least one affirmative signal, or config load fails. The held-action bounds live in a **top-level `defer:`** section (sibling to `mcp_tool_policy`); the resolver programs and the per-rule `resolution_policy` live under `mcp_tool_policy`:

```yaml
defer:                            # top-level section
  enabled: true
  timeout_seconds: 2              # hard per-hold timeout; resolves to block on expiry
  max_pending: 64                 # total concurrent holds (overflow denies the new action)
  max_pending_per_session: 8      # per-session concurrent holds
  max_pending_bytes: 1048576      # total held-payload budget
  max_cascade_depth: 8            # max same-session pending-ancestor chain depth

mcp_tool_policy:
  enabled: true
  defer_resolver_profiles:
    approve-writes:
      exec: ["/usr/local/bin/approve-resolver"]   # audited program; emits the affirmative signal
      reason: "human approval for write tools"
  rules:
    - name: "defer-risky-writes"
      tool_pattern: "^fs_write$"
      action: defer
      resolution_policy:
        resolver_profile: approve-writes   # required for allow_on.approval or step_up_on.approval_requests_human
        allow_on:
          approval: true                   # allow only when the resolver returns an affirmative result
          tool_inventory_baseline: false   # or: re-confirm against the pinned tool inventory baseline
```

A new hold links to the newest pending hold in the same session. V3 also keeps a resolving allow available as an ancestor until it commits to send or closes. The child records the parent hold ID and increases its cascade depth by one. Calls without a stable session ID are independent depth-1 roots.

`max_cascade_depth` bounds the chain. Pipelock refuses an over-limit call before publishing a hold. The legacy journal retains the rejected admission and its derived parent and depth. A blocked or stepped-up ancestor closes its descendant chain with `resolution_source: "cascade"`. Each descendant still needs its own affirmative signal. Under v3 a descendant approved while an ancestor is unresolved waits until every ancestor has committed to send or the descendant must close. Once both calls commit, either may reach the upstream first.

An affirmative clearing doesn't send the call on its own. Pipelock checks the call again at release: if the kill switch activated first, the call is cancelled with the same `-32004` error as any other killed call and recorded as a block with `resolution_source: "kill_switch"` and receipt layer `kill_switch`. On the stdio-to-HTTP bridge, a call that the live upstream contract refuses, or can't be checked against, at release isn't sent and is recorded with `resolution_source: "upstream_contract"`.

`resolution_policy.allow_on.policy_permits` is rejected on the supported defer transports because they do not own a live config-reload callback. For legacy receipts, `pipelock verify-receipt --clean-report` checks the signed defer and resolution pair. V3 records the hold and its resolution in the receipt stream and records an intent and outcome for an approved send. The v3 writer uses that stream to settle remaining holds at startup. Defer is free-tier.

#### Resolver program contract

The configured `exec` runs as a child process with a restricted environment and no arguments from the tool call on its command line. Pipelock passes a JSON manifest in the `__PIPELOCK_DEFER_RESOLVER_MANIFEST` environment variable. It includes the profile, defer ID, target, method, surface, hold reason, authority/session metadata, argument digest, and deadline. Raw arguments are included only when the profile sets `include_args: true`. The resolver must write exactly one terminal token to stdout: `allow`, `block`, or `step_up`. Only `allow` is affirmative. A non-zero exit, timeout, launch error, oversized output, extra stdout text, or any other token resolves to block.

#### Deferred operator API

When defer is enabled, `kill_switch.api_listen` and an API token expose the operator-only deferred-action routes on a separate listener. `GET /api/v1/deferred` lists pending actions. Send `POST /api/v1/deferred/{id}/approve` or `/deny` with `Authorization: Bearer <token>` to resolve one. The API result reports the terminal decision actually applied, which may be `block` even after an approve request: if the rule does not allow operator approval, if the kill switch activated first, or if the stdio-to-HTTP bridge's release check refuses the call. In `pipelock mcp proxy`, this listener exposes the deferred routes only, so `POST /api/v1/killswitch`, `GET /api/v1/killswitch/status` and the session routes return 404 there; use `sentinel_file` to trigger the kill switch for an MCP proxy, or run the kill switch API on a `pipelock run` listener.

To see `resolution_source: upstream_contract`, run a stdio-to-HTTP bridge with `pipelock mcp proxy --upstream https://api.vendor.example/mcp`, configure an applicable `action: defer` rule whose resolver returns `allow`, and start with an active [Learn and Lock contract](guides/learn-and-lock.md) that permits the configured upstream URL. The bridge checks the upstream URL as an HTTP `POST` with the effective action `mcp_upstream`, so a contract rule permits it with a selector whose `host` is the upstream host (and, optionally, `paths` and `methods`); adding `effective_action: mcp_upstream` to that selector limits the rule to the bridge's own upstream check instead of every request to that host. `mcp_upstream` is that label, not a separate contract section.

The bridge runs the same upstream check again immediately before it forwards an approved call. A call that check refuses, or can't evaluate, resolves to block with `resolution_source: upstream_contract`.

A standalone `pipelock mcp proxy` watches its contract store, so promoting a manifest that denies the upstream while a call is held takes effect for that call once the watcher picks up the promotion, which is debounced by a fraction of a second: the release check sees the promoted manifest, the call isn't forwarded, and it resolves with `resolution_source: upstream_contract`. A bridge started on a manifest that already denies the upstream exits at startup and never holds a call. The release check can also refuse a held call when something else in the check changes during the hold, such as the scanner's verdict on the upstream URL (for example, DNS for the upstream host now resolving to an address the SSRF check blocks) or the check becoming unevaluable.

Resolution sources include `approval`, `operator`, `authority`, `timeout`, `cancel`, `context`, `restart_recovery`, `kill_switch`, `capacity`, `cascade`, `cascade_limit`, `duplicate_defer_id`, `policy_reload`, `tool_inventory`, and `upstream_contract`.

## MCP Session Binding

By default, session binding checks tool names for MCP `tools/call` requests. For clients with retained state, Pipelock records names from allowed `tools/list` replies, including replies forwarded with warnings, and adds names from later lists. When response scanning forwards a rewritten `tools/list` under its `strip` action, Pipelock leaves the session's recorded names as they were. An empty upstream list by itself establishes no name list. On current-protocol HTTP, Pipelock excludes names removed by header contract filtering. If filtering removes every definition, it can establish a list with zero names. The HTTP reverse listener records names for buffered legacy JSON responses just before writing the reply. Use [drift detection](#mcp-tool-scanning) to check for changes to tool definitions.

**Verified recovery for an HTTP door.** To allow a previously approved tool after a restart or idle eviction, set `mcp_tool_scanning.approved_definitions`. Map each explicit `--server-name` to tool names, then each name to the lowercase SHA-256 digest of its complete reviewed definition. Include every field, including `_meta`. Use compact UTF-8 JSON with sorted object keys and the original number spellings. Inside strings, write `<`, `>` and `&` as `\u003c`, `\u003e` and `\u0026`, and write U+2028 and U+2029 as `\u2028` and `\u2029`. Leave other non-ASCII characters unescaped. General JSON tools usually skip those five escapes, which gives a digest that never matches. A drift hash covers fewer fields. Keep the approved copy separate from the server and review any change before replacing its digest.

This option requires enforcement, an enabled `mcp_door` with enrollments, tool scanning with `action: block`, `detect_drift: true` and `new_tool_admission: withhold`, and enabled session binding with both actions set to `block`. The proxy reads approvals at startup. Restart it to change or revoke them. Omit the map to keep the usual binding rules.

With the map enabled, each tool call needs an approval under the selected server and an MCP protocol version header. Pipelock requests a fresh `tools/list` using the caller’s upstream session and scans every page. Overlapping calls for the same caller, session, version and tool can share the check. Budget for this extra upstream traffic. A matching definition can satisfy a missing name baseline for that call only. The check writes no approvals and adds no names to the caller’s list. It can’t override a held definition, an existing list that excludes the tool, or a policy refusal. Missing, changed, duplicate or unreadable definitions and incomplete discovery block the call with `session_binding:definition_unverified`. The whole inventory must pass tool scanning, so a finding on any other tool also blocks approved calls. That includes a new tool withheld after the drift baseline is set. Review the new tool, then re-baseline with the signed listener drift reset or restart the proxy. A client list alone can’t approve a new tool.

Session binding also covers A2A method calls sent through the MCP proxy or listener. It checks them against an A2A method list kept apart from the tool list, and an MCP `tools/list` response doesn't populate it. Pipelock doesn't currently record an A2A method list from any source, so every A2A method call is handled by `no_baseline_action`. JSON-RPC batch requests are rejected whatever the session binding settings are.

```yaml pipelock-fragment
# pipelock-fragment-id: mcp-session-binding
mcp_session_binding:
  enabled: true
  unknown_tool_action: warn
  no_baseline_action: warn
  listener_require_state_token: false
```

| Field | Default | Description |
|-------|---------|-------------|
| `enabled` | `false` | Enable session binding |
| `unknown_tool_action` | `"warn"` | Action on a `tools/call` missing `params.name` or naming a tool absent from the session's recorded tool list (`warn` or `block`) |
| `no_baseline_action` | `"warn"` | Action on a named `tools/call` before the session records a tool list or from a request with no retained client state (such as an anonymous HTTP reverse-listener request without a retained session partition), and on every A2A method call (`warn` or `block`) |
| `listener_require_state_token` | `false` | When `true`, the HTTP reverse listener refuses stateful requests that present neither an authenticated principal nor a Pipelock-issued session token. Omitted, YAML null, and `false` keep the v3.3 compatibility path. |

In enforcement mode, `no_baseline_action: block` refuses every named `tools/call` from callers with no retained client state (such as anonymous or tokenless HTTP reverse-listener requests without a retained session partition), even after a valid `tools/list`. It also refuses every A2A method call, so leave it at `warn` if A2A calls go through the MCP proxy or listener. On the HTTP reverse listener, use authenticated principals when per-client binding must persist across requests. Legacy clients can also keep state through `Mcp-Session-Id` (the default) or, with `listener_require_state_token: true`, through the session token Pipelock returns on `initialize`.

With `enforce: false`, Pipelock treats `block` from `unknown_tool_action` or `no_baseline_action` as `warn`. [Adaptive enforcement](#adaptive-enforcement) can upgrade warnings after a session escalates.

Tool baseline caps at 10,000 tools per session to prevent memory exhaustion.

On the HTTP reverse listener, authenticated requests use persistent state owned by an authenticated principal. The configured listener bearer is one shared credential principal: every holder intentionally shares its session-binding baseline, adaptive state, taint risk, chain history, cross-request exfiltration state, and quota. It proves membership in that trust domain, not an individual human identity. Deployments that need separate users or agents can supply a verifier-backed principal resolver; OAuth and mTLS integrations use the same state boundary without changing the MCP wire protocol. By default, unauthenticated legacy requests use the `Mcp-Session-Id` compatibility partition instead; it is not an identity proof.

Protocol revision `2026-07-28` does not use `initialize` or protocol sessions. Each authenticated request uses the configured listener bearer or credentials resolved by the verifier, and principal-owned protection begins on the first authenticated request. No Pipelock-specific response header is required. `Mcp-Session-Id`, `_meta.clientInfo`, forwarded client-IP headers, routing names, and other client-declared values never select or rekey authenticated principal state; `Mcp-Session-Id` remains the isolated legacy compatibility partition when `listener_require_state_token` is omitted or false.

Anonymous current-protocol listener calls are request-local only. Cross-request taint protection is **not active**, even when taint is enabled and a session store exists. A later call cannot use exposure history from an earlier anonymous call. Use verified caller identity and successful cross-request recorder admission for workflows that need that history. The opt-in identity requirement refuses anonymous calls before forwarding; a taint trust override cannot lift that identity refusal. A shared listener bearer gives all its holders one principal, not separate identities. The verifier-backed resolver is an integration interface; this does not imply a built-in OAuth or mTLS verifier.

The stdio-to-HTTP bridge (`pipelock mcp proxy --upstream URL`) constructs `Mcp-Method`, the applicable `Mcp-Name`, and schema-selected `Mcp-Param-*` headers for protocol revision `2026-07-28` and later. It uses the final forwarded arguments, including any redaction, and the same property paths and value encoding as the HTTP listener. Null or absent arguments omit their mirrors. Body-derived headers replace operator-configured routing and parameter headers, so static values can't override them. This synthesis applies to JSON-RPC requests, including deferred calls at release; notifications and responses don't receive routing or parameter headers. MCP defines `tools/call`, `resources/read` and `prompts/get` only as requests, so the bridge refuses one sent without an `id` instead of forwarding it without its headers. Once the bridge negotiates `2026-07-28` or later through `initialize`, it keeps that revision for the life of the process and refuses a second `initialize` with the same JSON-RPC error. Earlier negotiated protocol revisions keep their existing behavior.

The bridge uses its per-process tool-contract registry and privately discovers unknown contracts through its own upstream HTTP client, preserving the upstream credentials and session context. It shares the listener's pagination, combined 10 MiB response budget, 120-second discovery deadline, response inspection, and concurrent-discovery coordination. This private discovery doesn't mark tools client-seen, adopt definition drift, approve held actions, ask for operator approval, or count as untrusted-content exposure for taint policy. An invalid contract, discovery failure, or argument that can't be mirrored refuses the call locally with a JSON-RPC error; no upstream tool call is sent. With `require_receipts` enabled, a blocked outcome receipt at `mcp_header_contract` closes the call's allow intent, as on the HTTP listener. A deferred call refused at release is closed by its resolution receipt, with `resolution_source: "upstream_contract"` and pattern `tool_header_contract_unavailable`, or `bridge_routed_notification` / `bridge_already_initialized` when the held call was a routed method sent without an `id` or a second `initialize`. A kill switch that activates while a held call waits for contract discovery closes it with the kill switch reason instead. When the operator configured no tool scanning, the bridge still collects current-protocol `tools/list` structure for header synthesis, so it excludes definitions with invalid `x-mcp-header` contracts from those lists as described below. That structural inventory is never the confirmed inventory that `allow_on.tool_inventory_baseline` waits for. No unchecked fallback or automatic tool-call replay occurs. See [MCP Request Metadata](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http#request-metadata) for the routing, encoding, and null-omission rules.

Current HTTP requests carry `Mcp-Method` and, where applicable, `Mcp-Name` plus schema-selected `Mcp-Param-*` mirrors. Pipelock checks the standard routing headers against the body before forwarding. When tool scanning accepts a `tools/list` response for an authenticated principal, Pipelock records valid `x-mcp-header` contracts and checks each recognized parameter mirror against the exact body argument path. Missing, duplicate, malformed, or mismatched recognized mirrors fail locally.

When MCP tool scanning or session binding is configured, current-protocol HTTP lists exclude definitions with invalid `x-mcp-header` contracts and keep valid siblings and pagination metadata. A schema with no `x-mcp-header` annotation is never excluded for this reason. Pipelock reads an annotated parameter's type from the property itself: a `type` (optionally with `null`), an `enum` or `const`, or an `anyOf`/`oneOf` of one type plus `null`. It doesn't resolve `$ref`, so a tool whose annotated parameter gets its type only through a reference, such as an enum stored under `$defs`, is excluded; declaring the type on the property keeps it. Pipelock remembers each rejection for the authenticated principal whose list carried it, so that principal's calls naming the rejected tool fail locally until a later list carries a corrected definition. Anonymous current-protocol requests are request-local, so an anonymous call naming a rejected tool is handled like a call for a tool this proxy hasn't seen. A structurally valid definition forwarded under warn policy supplies its exact current bindings, so a scan warning doesn't switch off its header check; drift adoption follows the ordinary warn-policy rules. An excluded definition never becomes the drift baseline, because the agent never receives it.

When tool scanning or session binding is configured, a current-protocol HTTP call for an unknown tool first triggers an internal upstream `tools/list` using the call's upstream credentials and protocol version. Pipelock follows pagination until it finds the tool or reaches a complete list, within a combined response budget of 10 MiB. Pages may be any size, including empty, and an empty-string cursor is followed like any other; only an absent `nextCursor` ends the list, and a repeated cursor is refused. A remaining cursor at any limit is incomplete discovery, never proof that the tool is absent. An unchanged definition repeated on a later page counts once; a conflicting repeat, or a repeat within one page, is treated as an invalid contract. Discovery shares the listener's upstream dialing and inspection policy, a 30-second response-header timeout, and a total 120-second discovery deadline. Concurrent misses for one authenticated principal on this listener share discovery. A waiting call takes a shared failure only when it names the same tool; if the initiating call is canceled, that discovery ends and the waiting calls start their own. Anonymous calls discover within each request. Discovery records structural contracts without marking tools client-seen, adopting definition drift, or approving held actions. The agent never receives the discovered list, so it isn't untrusted-content exposure for taint policy, whether the call then proceeds or is refused; the list is still scanned, and a later response the agent does receive is observed as usual. It never asks an operator for approval: a response finding whose action is legacy `ask` deterministically refuses discovery, and a client `tools/list` follows the same deterministic response-scanning policy (legacy `ask` fails closed as `block`). Configured session-binding gates still require the client-visible inventory they required before discovery.

A discovered valid contract enforces mirrors before the call reaches upstream; a valid unannotated tool proceeds. An invalid contract returns HTTP 400 with `HeaderMismatch` (-32020), as for a tool excluded from a client-visible list. An absent tool, incomplete inventory, upstream refusal, timeout, cancellation, inspection block, or other discovery failure refuses execution with HTTP 503 and an explanation that Pipelock couldn't establish the contract. That explanation carries only Pipelock's own reason, such as an absent tool or an exhausted budget; an underlying transport or parser error can quote upstream bytes, so it goes to the operator log instead. Pipelock never forwards the call unchecked or replays it after a failure. Only current-protocol lists and discovery set these contracts. A server may omit `x-mcp-header` when answering an older protocol version, so a legacy-version list still counts as client-visible inventory but never replaces or stands in for a current contract. Discovered contracts use the same principal-owned registry and lifecycle as listed contracts: a later client-visible definition can replace them, credential revocation or state removal discards them, and no separate TTL is imposed. A discovery does not replace an already-known sibling contract. Unrecognized parameter headers remain transparent intermediary data; their raw and decoded values are always scanned. Pure stdio forwarding may ignore these annotations, as the protocol permits. Base64 is transport encoding, not secrecy; do not mark credentials or personal data with `x-mcp-header`.

When `listener_require_state_token` is `true` and a request has neither an authenticated principal nor a Pipelock-issued session token, Pipelock performs its request-local scan and then refuses the request before it reaches the upstream. It does not silently remove the configured control. The omitted default is `false`, so existing MCP HTTP clients that do not perform the Pipelock handshake keep working; set the field to `true` to require a principal or token. Pure request scanning, tool-poison scanning, upstream-scoped tool drift, and network-grade denial-of-wallet remain usable without a principal.

Replacing a file-backed listener bearer starts a new credential epoch on the next request. Pipelock revokes and cancels the previous epoch, deletes its recorder, and does not carry learned security state into the new credential. The listener trust domain keeps its denial-of-wallet spend across rotation, so credential hygiene cannot become a quota reset. A current-protocol DELETE terminates upstream transport resources but does not erase the authenticated principal's firewall history.

For migration, older clients may continue returning a Pipelock-issued `Pipelock-Session-Token` after a legacy `initialize` exchange. That compatibility capability is isolated from principal-owned state, is never forwarded upstream, and is never issued for a `2026-07-28` request. New integrations must use authenticated principal state instead.

The registry holds at most 4,096 client states. Idle principal and legacy compatibility states expire after 24 hours. At capacity, a new client can replace inactive legacy state only when it carries no protected enforcement state. Live principal history and legacy airlock, adaptive restrictions, and policy-relevant taint are protected from pressure eviction. If no state can be safely dropped, admission fails closed. Without a session store, legacy compatibility state keeps its existing least-recently-used eviction behavior. Stateless listener configurations do not allocate persistent client state.

With a session store, unauthenticated legacy `Mcp-Session-Id` values and Pipelock-issued tokens can each hold a separate slot. An anonymous client can obtain many tokens, so `listener_require_state_token: true` does not limit capacity. Upstream MCP responses count as external content, so taint policy can retain those slots even without an injection finding. In `pipelock run`, taint is enabled by default. The in-process MCP listener and the HTTP proxy share the same store and the same `session_profiling.max_sessions` limit even with profiling off. Either can exhaust capacity for the other. Standalone `pipelock mcp proxy --listen` uses a private store, so only the listener's own capacity is affected.

Session store slots still free on `session_ttl_minutes` idle expiry (airlock exempt); listener registry slots free on the listener idle expiry (24 hours) or session end. A store refusal names `max_sessions`; a registry refusal for an unauthenticated legacy client names the fixed 4,096-client limit. A verified principal refused at the registry limit is reported as `session_binding` (layer `mcp_listener_session`, pattern `listener_principal_state_capacity`), not `data_budget`. Raising `max_sessions` does not raise the registry limit.

For multi-client listeners, configure listener bearer authentication to bind one principal to one slot. A shared listener bearer identifies one shared trust domain; use distinct verified principals when callers need separate histories. Authentication does not reserve capacity for another transport. Admin reset, terminate and new-task remain unavailable for invocation-scoped listener keys.

The capacity note is startup-only; reload does not emit it. It requires a session store and either stateful controls or token mode, with no configured bearer or principal authentication. A listener with a store but no stateful controls and no token mode creates no persistent client partitions and emits no note.

| Session store | Stateful controls | Token mode | Bearer or principal auth | Startup capacity note |
|---|---|---|---|---|
| absent | enabled | disabled | absent | no |
| present | disabled | disabled | absent | no |
| present | enabled | disabled | absent | yes |
| present | disabled | enabled | absent | yes |
| present | enabled | enabled | absent | yes |
| present | enabled | disabled | configured | no |
| present | disabled | enabled | configured | no |

The emitted note is:

> pipelock: unauthenticated legacy MCP listener session IDs and Pipelock-issued tokens can each hold a session slot; retained sessions can exhaust listener capacity. In pipelock run, session_profiling.max_sessions is shared with other transports; standalone pipelock mcp proxy --listen uses its own store. Session store slots free on session_ttl_minutes idle expiry (airlock exempt); listener registry slots free on listener idle expiry (24h) or session end. Configure listener bearer authentication to bind one principal to one slot. listener_require_state_token does not limit capacity: one anonymous client can obtain many tokens. This note is startup-only; reload does not emit it.

## MCP WebSocket Listener

These fields are reserved for an inbound WebSocket listener that the current CLI doesn't provide. `pipelock mcp proxy` refuses `--listen` with a `ws://` or `wss://` upstream, so a WebSocket upstream runs only in stdio mode (`pipelock mcp proxy --upstream wss://...`). Pipelock validates the fields at load and fills in the default below, but no listener reads them, and setting them doesn't change runtime behavior.

```yaml
mcp_ws_listener:
  allowed_origins:
    - "https://example.com"
  max_connections: 100
```

| Field | Default | Description |
|-------|---------|-------------|
| `allowed_origins` | `[]` | Reserved, not yet enforced |
| `max_connections` | `100` | Reserved, not yet enforced |

## Session Profiling

Per-session behavioral analysis that detects domain bursts.

```yaml
session_profiling:
  enabled: true
  anomaly_action: warn
  domain_burst: 5
  window_minutes: 5
  max_sessions: 1000
  session_ttl_minutes: 30
  cleanup_interval_seconds: 60
```

| Field | Default | Description |
|-------|---------|-------------|
| `enabled` | `false` | Enable profiling |
| `anomaly_action` | `"warn"` | Warn or block on anomaly. The default warning adds zero adaptive points; repeated warned bursts do not escalate. Enforced `block` anomalies retain their score contributions. |
| `domain_burst` | `5` | New unique domains in window to flag |
| `window_minutes` | `5` | Rolling window duration |
| `max_sessions` | `1000` | Hard cap on concurrent sessions |
| `session_ttl_minutes` | `30` | Idle session eviction |
| `cleanup_interval_seconds` | `60` | Background cleanup interval |

The adaptive `whoami` endpoint and session admin API require `session_profiling.enabled: true`, in addition to the API token and dedicated `kill_switch.api_listen` listener. Without profiling enabled, `adaptive whoami` returns a service-unavailable response and session administration is unavailable.

`session_profiling.volume_spike_ratio` was removed because it had no enforcement behavior. Config files that still contain it are refused at load; remove the field.

`max_sessions` fails closed. At the cap, Pipelock evicts the oldest session it can safely drop, and never one held in airlock, carrying an adaptive escalation or `block_all` restriction (global or destination-scoped), or carrying taint at a level used by taint policy (`external_untrusted` or higher). When no session can be dropped, the new request is refused with HTTP 503 and layer `session_capacity` instead of running without session state; proxy, MCP and Browser Shield admission all follow this rule.

Capacity protection doesn't change `session_ttl_minutes`: a session idle beyond that limit can expire at the next cleanup, clearing its adaptive and taint history. Airlock sessions remain exempt from idle expiry. Committed MCP tool calls refresh activity unless the session-wide `block_all` latch is set; blocked retries don't keep that latch alive. Standalone MCP invocation records are removed when the invocation exits.

Refusal has no fixed recovery deadline. Active tainted sessions can keep their state, and airlock timers can be disabled. Adaptive recovery uses its configured level timers; disabling `adaptive_enforcement` releases capacity held only by adaptive levels. Reset and terminate clear adaptive and airlock restrictions but preserve taint, so a tainted session keeps its slot; an identity session's new-task boundary (`POST /api/v1/sessions/{key}/task`) clears taint. MCP sessions reject admin reset and task boundaries, so end the invocation, use an applicable configured trust override for the refused action, or allow idle expiry where supported. A trust override doesn't release capacity while taint remains.

## Behavioral Baseline

Profile-then-lock behavioral analysis per agent. Pipelock observes completed sessions during a learning window, builds a statistical profile of normal activity (`tool_calls`, `unique_tools`, `domains`, `duration`, and `requests`, with `bytes` retained for profile compatibility), and waits for operator ratification before enforcing deviations on a `locked` profile.

Behavioral baseline depends on session profiling because session profiling owns the session store and eviction path that records completed-session metrics. Config validation rejects `behavioral_baseline.enabled: true` unless `session_profiling.enabled: true`.

```yaml
session_profiling:
  enabled: true

behavioral_baseline:
  enabled: true
  profile_dir: /var/lib/pipelock/baseline-profiles
  learning_window: 10
  deviation_action: warn
  auto_ratify: false
  sensitivity_sigma: 2.0
  lock_dimensions:
    - tool_calls
    - unique_tools
    - domains
    - duration
    - requests
  poison_resistance: true
  seasonality_mode: none
```

| Field | Default | Description |
|-------|---------|-------------|
| `enabled` | `false` | Enable profile-then-lock behavioral baselines. Requires `session_profiling.enabled: true`. |
| `profile_dir` | `""` | Directory for persisted per-agent profile JSON files; required when enabled. |
| `learning_window` | `10` | Completed sessions to observe before building a statistical profile. |
| `deviation_action` | `"warn"` | Action for locked-profile deviations: `warn` or `block` (legacy `ask` is accepted with a deprecation warning and fails closed as `block` on HTTP and failed MCP checks; under `enforce: false`, completed MCP deviations are observed as `warn` while HTTP baseline `block` remains enforced). |
| `auto_ratify` | `false` | Automatically lock learned profiles without operator approval. **Dangerous for production:** abnormal traffic active during the learning window can approve itself as normal. |
| `sensitivity_sigma` | `2.0` | Standard-deviation multiplier from the learned mean before a metric counts as deviant. |
| `lock_dimensions` | `tool_calls`, `unique_tools`, `domains`, `duration`, `requests` | Optional subset of `tool_calls`, `unique_tools`, `domains`, `bytes`, `duration`, `requests`. `domains` measures distinct domains in the rolling session-profiling window rather than lifetime unique domains. `bytes` remains stored in profiles for compatibility but is not part of default enforcement until transport byte recording is wired into session state. |
| `poison_resistance` | `true` | Trim high-sigma training outlier sessions before building the profile. |
| `seasonality_mode` | `"none"` | Only `none` is implemented. `labeled` and `time` are reserved and rejected by the baseline engine at startup. |

**Lifecycle and sample boundaries.** Profiles move through `observe` → `learn` → `ratify` → `locked`. Only a `locked` profile produces deviations; profiles in earlier states (including `ratify`) do not enforce, and completed sessions are not re-evaluated once a profile reaches `ratify` or `locked`. On a `locked` profile, live in-progress session counters are compared against the learned per-session ranges, and the separate exact identity-membership check applies to `a2a:` methods (ordinary MCP tool names are tracked by count). Sample boundaries differ by transport: HTTP proxy identity sessions record on idle or capacity eviction, MCP stdio invocations record on process exit, and the MCP HTTP reverse listener uses per-request baseline recorders. Check observed counts and profile state with `pipelock baseline show <agent>` before ratifying.

**Persistence, integrity, and operator controls.** Profiles persist as one JSON file per agent key in `profile_dir` and survive restarts. If a persisted profile exists but cannot be read or parsed while `deviation_action` is `block` or `ask`, Pipelock fails startup closed rather than running with that profile silently disabled; in `warn` mode an unreadable profile is skipped. A learned profile moves to `ratify` and enforces only after an operator runs `pipelock baseline ratify <agent>` against the authenticated admin API (or when `auto_ratify: true` is configured). `pipelock baseline show <agent>` displays learned per-dimension ranges plus retained, observed, and trimmed session counts; `pipelock baseline forget <agent>` removes the persisted profile and returns the agent to `observe` state. Name-keyed profiles apply only to bound or config-default identities. Self-declared, matched, and unknown identities are profiled under their client address as `ip4-<hex>` or `ip6-<hex>`. An embedded non-TCP listener encodes its non-IP peer identifier as `ip-<hex>`; all three forms are reserved from configured identity names. Ratifying a self-declared name addresses no live profile.

The baseline admin endpoints (list, show, ratify, forget) are only mounted on the dedicated admin API listener. Set both `kill_switch.api_token` and `kill_switch.api_listen`; the endpoints are not registered on the agent-facing main proxy port.

## Adaptive Enforcement

At a level with `block_all: true`, every refusal on the applicable transport has the same status, block reason and body, whether a scanner found a problem or the request was clean. HTTP refusals use status `403`, reason `escalation_level` and layer `session_deny`. Fetch and reverse proxy keep their JSON response formats but omit request-specific content. Detector hints and optional correlation and receipt headers are omitted. WebSocket relay closes use code `1008` with the same `escalation_level` payload in both directions. MCP refusals use JSON-RPC error `-32001` with a fixed session-deny message and no detector data; the request ID is preserved and notifications receive no response. An MCP SSE stream that has already started keeps its HTTP status and carries the `-32001` error as an event. The response that first raises a session to `block_all` is uniform on the HTTP proxies. An MCP tool result, tool definition, or upstream error body keeps its block, strip, or warn verdict and records only a zero-point observation, so content the server sent can't raise the session. A request or argument the agent sends can still score and lock the session when it carries an independent finding such as a secret. A request refused only for prompt-injection wording is still refused but does not add adaptive score or reset clean-request recovery, because a phrase match shows which words were present, not that the session is under attack. Below `block_all`, scanner-specific refusals are unchanged. The kill switch keeps its own refusal and operator message on every transport: it runs before any scanner, so its answer says nothing about a detector.

This changes the answer delivered to the caller, without moving scanner checks ahead of or behind other controls. Findings keep their existing operator evidence and adaptive signal contributions, including denial deduplication. Scanners already skipped by a transport's session-deny check remain skipped. This is a refusal-format guarantee, not a timing guarantee; operator logs, receipts, metrics and stats must remain inaccessible to untrusted callers.

**Audit deployments:** enabling adaptive enforcement allows eligible warnings to be refused after independent enforced findings elevate the session. Set `adaptive_enforcement.enabled: false` to disable adaptive upgrades. Immutable security floors still apply.

**Upgrading an existing configuration:** warnings contribute zero points. A threshold previously tuned around repeated warnings no longer produces that escalation; lowering the threshold won't make warnings score. Configure the relevant scanner action to block when a finding must be enforced. Existing enforced findings retain their score contributions.

Residual score expiry emits an `adaptive_recovery` audit entry with reason `residual_score_expired`, the previous score in `previous_score`, and the destination in `scope` when scoped. Both level labels remain `normal`. The recent session event records the same reason and previous score; `pipelock_adaptive_residual_expirations_total` counts each cleared aggregate or destination score. Expiry does not count as a level transition.

Per-session threat score that accumulates across concrete scanner hits, decays on clean requests after an inspection finishes without a finding (see `decay_per_clean_request`), and expires at normal level after a quiet period (see `level_duration_seconds`). When the score reaches the threshold, the session escalates through levels (elevated → high → critical). At each level, the `levels` configuration upgrades eligible warn and ask actions to block, or denies all traffic. URL, body, WebSocket, A2A/MCP content, and cross-request entropy findings remain visible and act at their configured warn or block action; entropy alone does not raise the score or acquire a stronger action. An enforced mixed finding with DLP, injection, SSRF, policy denial, or structural hostname exfiltration remains eligible for scoring; an eligible warned finding can be upgraded only after independent scored evidence raises the scope. A session already at `block_all` because of concrete findings still denies every request, including one with entropy alone. A repeated denial with the same scanner and reason at the same destination scores once; retries stay denied without adding score. Strip findings still score every time, except a strip of an MCP tool result, tool definition, or upstream error body, which records the same zero-point observation. Warning-only findings add no enforcement points, including when `levels.upgrade_warn` or `block_all` refuses a warning after independent evidence has elevated the session. The refusal still applies, but the warning cannot raise the score further. Past 1,024 remembered denial fingerprints per session, new fingerprints always score.

A configured `warn` action records an observation. Repeated input, response, tool-inventory, URL, header, body, or cross-request warnings cannot create an adaptive quarantine or deny a later clean call. Cross-agent taint observations keep their taint evidence without adding enforcement points when allowed. On MCP paths, the airlock gate contains only `tools/call`: a contaminated `tools/call` reaches the cross-agent observation point only if it passes the airlock gate, while recognized A2A methods pass that gate unchanged (other gates can still refuse them) and reach observation even with `a2a_scanning` disabled. Neither MCP path requires `a2a_scanning` to be enabled for cross-agent observation. TLS interception records cross-agent evidence only when `a2a_scanning` is enabled and detects an A2A request body. When a hostile session reaches observation on MCP paths, the cross-agent observation raises adaptive-enforcement risk if the input gates record a blocking gate or if risk state is unreadable; on TLS interception, the cross-agent observation itself emits a zero-point warning for readable hostile sessions (later A2A or body gates score independently) while an unreadable risk state retains its fail-closed signal. Delivered warnings leave the score and clean-request streak untouched and earn no clean credit. A warning that adaptive enforcement upgrades to a refusal still resets the streak at zero points, unless the warning was only prompt-injection wording, which leaves the streak alone. Anomaly findings also remain observations when `session_profiling.anomaly_action` is `warn` or `enforce` is false.

A call refused solely by a completed MCP tool-policy block leaves the score and clean-request streak untouched on stdio and the HTTP listener. It earns no clean credit. That stays true when a tool chain, session binding, call budget, or behavioral baseline check set to `warn` also matches the refused call; the match is still logged. A JSON-RPC batch, which MCP doesn't use, is refused before its contents are read. Nothing in it is forwarded, scanned or scored, so a credential inside one appears only as a batch refusal. Tool-chain history and denial-of-wallet budgets still count the attempt. Mixed findings, immutable security floors, and other scored blocks or mitigations keep their score contributions. `levels.upgrade_warn` still upgrades eligible findings after other scored evidence elevates the applicable scope. Enabling adaptive enforcement therefore permits those upgrades, even in an audit deployment; warning-only traffic cannot reach that state on its own. To keep warnings observational even after independent enforced findings, disable adaptive enforcement or explicitly disable the relevant level upgrades.

An independent refusal of something the agent sent still scores even when another configured action is `warn`. The MCP HTTP listener relays upstream `4xx` replies only when their headers and body pass scanning. A flagged reply is withheld in every response-scanning mode and resets the clean-request streak without adding points, unless it was flagged only for prompt-injection wording, which leaves the streak alone. Refused tool definitions, including verified drift and provenance failures, also reset the streak at zero points; a listing refused only by phrase rules leaves it alone. Clean upstream errors retain their status without adding points. Client header findings on that listener still score. Ordinary warned tool results remain score-neutral. See [upstream status handling](guides/transport-modes.md) for the relay contract.

A block that reports a resolver outcome rather than agent behavior is refused without adding to the score: a DNS timeout, a name that does not exist, a resolver error, and an answer made only of the unspecified address (`0.0.0.0` or `::`), which DNS filters return for a name they block. An answer that includes any other internal or metadata address, and an unspecified address written literally in the URL, still count as SSRF findings.

```yaml pipelock-fragment
# pipelock-fragment-id: adaptive-enforcement
adaptive_enforcement:
  enabled: true
  escalation_threshold: 5.0
  decay_per_clean_request: 0.5
  level_duration_seconds: 300
  deescalation_check_seconds: 30
  clean_requests_to_deescalate: 0
  severity_weighted_signals: false
  cooperative_tool_downweight: true
  levels:
    elevated:
      upgrade_warn: block       # warn→block when session is elevated
    high:
      upgrade_warn: block
      upgrade_ask: block        # ask→block when session is high risk
    critical:
      upgrade_warn: block
      upgrade_ask: block
      block_all: true           # deny all requests when session is critical
```

| Field | Default | Description |
|-------|---------|-------------|
| `enabled` | `false` | Enable adaptive enforcement |
| `escalation_threshold` | `5.0` | Score before first escalation. Lower values escalate faster. |
| `decay_per_clean_request` | `0.5` | Score reduction per clean request. Lower values slow trust recovery. A request counts as clean when inspection finishes without a finding; wording detection doesn't need to be on. Failed, incomplete, missing, or unassessed inspections don't count. CONNECT tunnels without TLS interception, WebSocket traffic and reverse-proxy traffic earn no traffic credit. Neither do `tools/list` replies or other tool inventories, unless wording rules read all of them and found nothing. Removing image metadata isn't a finding. Unscanned responses don't count, and with a wording rule on neither do responses with no text to read. Responses truncated at the byte budget or exempt from response scanning don't count either. Requests with any finding during the same exchange (URL, header DLP, cross-request or response, including warnings) also earn no credit. Time-based recovery still applies. |
| `level_duration_seconds` | `300` | Time at an escalated adaptive level before recovery drops one level. At normal level, a positive residual score expires after this duration since the later of the last signal that added points and the last level change. |
| `deescalation_check_seconds` | `30` | Background sweep interval for idle-session time-based recovery. |
| `clean_requests_to_deescalate` | `0` | Consecutive clean requests required to drop one adaptive level. `0` disables this opt-in recovery path. Scored signals and zero-point enforcement findings reset the streak. Delivered warnings, plain MCP tool-policy refusals and refusals caused only by prompt-injection wording, in either direction, neither reset the streak nor earn credit. Lower values recover faster and make it easier to return to a lower level. |
| `severity_weighted_signals` | `false` | Opt-in lower score contribution for selected low-severity block labels when they represent concrete evidence. Entropy-only findings contribute no score regardless of this setting. DLP, SSRF, prompt-injection, and other concrete blocks retain their signals. |
| `cooperative_tool_downweight` | `true` | Downweight domain-burst and IP-domain-burst adaptive signals from known cooperative tool user agents such as `yt-dlp`, package managers, `curl`, and `git`. A bound or config-default identity is always downweighted, whatever this is set to. |
| `levels` | *(see below)* | Per-level enforcement upgrades |

Concrete hard blocks retain their score contribution; entropy-only blocks do not. By default, adaptive levels recover by time, using the configured level duration and sweep cadence. At normal level (level 0), a positive residual score becomes zero after a full `level_duration_seconds` since the later of the last signal that added points and the last escalation or de-escalation. This includes scores below the first threshold and the residual left after recovery to normal. Only signals that add points restart this quiet period. Warnings and other zero-point signals leave its deadline unchanged. Escalated levels still drop one level per duration measured from the last level change. The background sweep performs recovery even without traffic; expiry takes effect on the next recovery check after the duration elapses. Aggregate and destination scores use their own timestamps, so expiry in one destination cannot lower another destination. Reloading the duration applies it to the existing timestamps. These timers require adaptive enforcement to be enabled and do not clear taint, reset tasks, or change airlock timers. The clean-request recovery path is opt-in for single interactive agents that encounter false positives. Clean traffic on either side of a scored finding or zero-point enforcement finding cannot count toward the same recovery streak.

### Escalation Levels

Sessions progress through three levels as threat score accumulates. The threshold doubles after each escalation, so the score needed for each level is `escalation_threshold` times 1, 2, then 4. Each level can independently upgrade action severity.

| Level | Trigger | Description |
|-------|---------|-------------|
| `elevated` | Score ≥ threshold × 1 | First escalation. Session shows suspicious behavior. |
| `high` | Score ≥ threshold × 2 | Second escalation. Session is actively concerning. |
| `critical` | Score ≥ threshold × 4 | Third escalation. Session is high-confidence threat. |

With the default `escalation_threshold` of 5.0 that is 5, 10, and 20. Scores move in whole signal steps, so a session first reports `critical` at the first score at or past 20.

### Level Actions

Each level accepts the following fields. All fields use **pointer semantics**:

- **Omit the field** (or omit `levels` entirely) to apply the default behavior.
- **Set to `"block"`** to upgrade that action class at this level.
- **Set to `""`** (empty string) to explicitly disable an upgrade (softening from a parent config).

**Monotonic enforcement:** higher levels must never be weaker than lower levels. If `elevated.upgrade_warn: block`, then `high` and `critical` must also have `upgrade_warn: block` (or omit it for the default, which is `block`). Pipelock validates this at config load time and rejects violations.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `upgrade_warn` | `*string` | `nil` → `"block"` at all levels | Upgrade `warn` actions to `block` at this level |
| `upgrade_ask` | `*string` | `nil` → `""` at elevated; `"block"` at high and critical | Upgrade legacy `ask` actions to `block` at this level |
| `block_all` | `*bool` | `nil` → `false` at elevated and high; `true` at critical | Deny all traffic for the destination (or, for non-HTTP signals, the session) that reached this level, regardless of action |

**Default behavior when `levels` is omitted:**

| Level | upgrade_warn | upgrade_ask | block_all |
|-------|-------------|-------------|-----------|
| elevated | block | — | false |
| high | block | block | false |
| critical | block | block | true |

### Destination scope

Findings on the HTTP paths (fetch, forward proxy, CONNECT, TLS interception, reverse proxy, WebSocket, redirect hops) are scored per destination host as well as on the session. The `levels` table, `block_all`, and airlock triggers are evaluated against the level of the destination a request is headed to, so one noisy destination is quarantined without cutting off the agent's other destinations. Signals that have no destination, such as MCP traffic, still act on the whole session. Warning-only destinations do not allocate enforcement scopes or consume the scope limit.

The session's own score and level are an aggregate that sums every destination, and they are what `pipelock session risk` and `session list` show. Aggregate `critical` does not by itself deny anything: when findings are spread over many destinations and none of them reaches critical, the session reads `critical` with `block_all: false` and airlock tier `none`, and clean requests keep flowing. `pipelock session explain` lists the destination scopes that are actually elevated or quarantined. A destination that reaches critical on its own latches `block_all` and takes the configured `on_critical` airlock tier for that destination, and a request to it is refused until the scope recovers or `session reset` clears it. Loopback clients and loopback upstreams get no exemption from this: only `adaptive_enforcement.exempt_domains` exempts a destination. If more than 1,024 destinations are tracked for one session, new destinations fall back to the session-wide lane, which is stricter.

### De-escalation

Sessions at `block_all` recover autonomously via a background sweep that runs every 30 seconds. If a session has been at its current escalation level for longer than 5 minutes, it is automatically stepped down one level. Warnings do not restart that timer. Recovery also triggers on the next incoming request, WebSocket frame, or MCP message after the timer expires (on-entry fast path). The session must accumulate new real signals to re-escalate.

De-escalation drops one level per 5-minute period. A session at critical with no activity takes 15 minutes (3 periods) to return to normal. Each de-escalation resets the threat score to half the current threshold to prevent immediate re-escalation from stale points.

When a session is at a `block_all` level, blocked retries do not refresh the session's idle timer. This allows idle eviction to eventually clean up sessions that are no longer generating traffic, preventing zombie sessions from persisting indefinitely.

### Session lifetime and reload

Adaptive state belongs to the proxy's session identity, rather than a client conversation window. MCP stdio keeps state for the wrapped proxy invocation. A shared MCP HTTP proxy keeps separate state for its authenticated principals; multiple conversations using the same identity can share state. Restarting the proxy creates fresh in-memory sessions. Do not use a client-controlled name as an authenticated identity.

Unchanged and unrelated configuration reloads retain existing security state. Disabling adaptive enforcement stops adaptive upgrades immediately; it does not turn off explicit scanner blocks or immutable floors. Re-enabling it can reuse retained session state. Changing a scanner from block to warn stops new warning points but does not erase prior enforced evidence. Sessions already elevated before an upgrade recover through the configured timers, opt-in clean streak, or an operator session reset; scores are not retroactively attributed to old warning findings. Clean-request score decay needs an inspection that finished with no finding. It doesn't need a wording check.

### Block diagnostics

An adaptive or upgraded block gives the caller its category and uniform guidance to wait for auto-recovery or ask the operator to inspect the session. Exact scores, thresholds, levels, and recovery settings stay in operator diagnostics; they are not included in caller errors or headers. The full audit explanation is a `blocked` event with scanner `adaptive_enforcement` or `airlock` that carries the request ID and client IP but not the URL or target. Entering quarantine is recorded as `airlock_enter`, not as a block. HTTP paths with a fixed error body use `X-Pipelock-Adaptive-Detail` for the explanation. MCP JSON-RPC errors carry it in `error.message`. MCP proxy diagnostics go to stderr in stdio mode, including when `logging.output` is `stdout`; stdout carries only protocol messages.

WebSocket close frames carry the block category and request ID within the RFC 6455 byte budget. They contain no adaptive score, threshold, or timer settings. The complete explanation remains in the audit log. See the [block-reason wire contract](specs/block-reason-header.md#adaptive-decision-details). Clean-request score decay alone does not clear an active level, and blocked retries do not earn clean-request recovery. At the default critical level, time recovery clears `block_all` after the first level drop; lower-level upgrades remain until their own blocking levels clear. Airlock quarantine has separate tier timers, which its operator diagnostics report. A zero airlock timer disables that automatic transition. On an identity session served by the session admin API, an operator can clear the tier with `session release --to none` or `session reset`.

Quarantine that starts after a CONNECT tunnel or WebSocket relay has been established cancels the connection. An opaque CONNECT tunnel can't carry an HTTP error after its 200 handshake, so the audit log records the `airlock_enter` transition with its scope, tier and trigger, and `pipelock session explain` shows the scope's score. The next request receives the normal admission refusal and recovery guidance.

### Domain Burst Scoring

Session profiling detects domain bursts (many unique domains in a short window). When the burst threshold is crossed, an enforced anomaly is signaled once per window with the configured score. A warned anomaly adds no enforcement points. Subsequent requests in the same window still trigger the configured `anomaly_action` (block or warn) but do not add further adaptive score, preventing burst detection from driving sessions to critical on its own. IP-wide domain bursts are tracked separately to catch agent-identity rotation from a single client IP; bound and config-default identities are not request-controlled, so they are never written to the IP-level counter. When `cooperative_tool_downweight` is enabled, burst signals from known cooperative tool user agents are reduced instead of scored at full browser-like weight.

## Metrics listener

Set `metrics_listen` to place `/metrics` and `/stats` on a dedicated address and port. The metrics port must differ from the proxy port. Omitted, YAML null, or blank values expose neither route, while counters still collect internally. The proxy listener never serves these routes. Address changes require restart. The dedicated listener has no authentication, so use network controls to deny direct agent access.

A standalone `pipelock mcp proxy` cannot enforce `containment.metrics_exposure`. When that policy is set, the proxy refuses to start with a metrics listener. Pass `--metrics-listen=` to leave the listener off for this launch.

Containment uses loopback by default. A contained runtime can expose `/metrics` on an assigned numeric non-loopback address only with this explicit, time-limited policy:

```yaml
metrics_listen: 192.0.2.20:9091

containment:
  metrics_exposure:
    allow_full_metrics: true
    allowed_source_cidrs:
      - 192.0.2.42/32
    owner: observability
    reason: Prometheus scrape from the monitoring host
    expires_at: 2026-12-01T00:00:00Z
```

`allowed_source_cidrs` lists the only sources that may read `/metrics`. Use exact CIDRs for the scraper hosts. Wildcard source ranges, wildcard binds, and hostname binds are rejected. `owner`, `reason`, and `expires_at` make the exception reviewable during an incident. The expiry is RFC3339 and the listener stops serving remote metrics when it passes. `/stats` remains loopback-only.

The proxy will not dial its own configured metrics address and port. That rule runs before trusted domains, `ssrf.ip_allowlist`, and grants, so a generic SSRF exception cannot expose metrics to a contained agent through the proxy.

## Contained CA trust

The runtime contract points every supported client, including `NODE_EXTRA_CA_CERTS`, at `/etc/pipelock/combined-ca.pem`. Install refreshes `/etc/pipelock/ca.pem` from the CA in the contain-managed keystore on every run, rebuilds the combined bundle, and refuses success when the export does not match it. Two Pipelock CAs can share a subject name, so the comparison is on certificate material; a check that compares subject names reports agreement between a stale export and a current CA. After an intentional CA rotation, run `sudo pipelock contain ca-refresh` and confirm `pipelock contain verify` is green before launching tools.

### Contained agent display (containment)

`containment.display` installs an agent-owned X display for browser tools. With no display settings, installation uses Xvfb only when it is present, as before. `enabled: false` disables provisioning; `number` defaults to `99` and accepts `0` through `999`. `geometry` defaults to `1280x1024` and accepts one `WxH` token with width 320–32768 and height 200–32768, with at most 16,777,216 pixels (64 MiB at four bytes per pixel).

Changes to the display backend, geometry, or viewer settings require `pipelock contain install`. Configuration reload retains the installed display settings and does not apply those changes.

```yaml
containment:
  display:
    enabled: true
    backend: xvnc
    geometry: 1280x1024
    viewer:
      enabled: true
      operator_user: operator
      clipboard: false
```

`backend` accepts `xvfb` or `xvnc`; enabling the viewer defaults the backend to `xvnc`, and an explicit `xvfb` conflicts with it. Xvnc disables TCP RFB and creates `/run/pipelock-agent-display/rfb.sock`. A managed `/etc/tmpfiles.d/pipelock-agent-display.conf` rule creates that directory at boot as root:`pipelock-viewer` with mode `0730`, before the display unit's bind mount needs it. Xvnc runs with the viewer group and can create the socket; contained agent processes cannot enter or change the directory. The socket is `0600` without a viewer and `0660` with one. The viewer service runs as the dedicated `pipelock-viewer` user, never as the proxy user. Its own directory under `/run/pipelock-contain-viewer/` remains private to that user; the control socket has an exact operator `rw-` ACL and a peer-UID check. The operator must have a different identity from the agent, proxy, and viewer accounts. The viewer enforces view-only mode and the control lease. `pipelock contain view` exposes a local Unix socket for a standard VNC client. `clipboard: false` disables clipboard transfer in both directions at the Xvnc display server.

Rerun `pipelock contain install` after upgrading a host that uses the old home-directory RFB socket. Install moves Xvnc to the root-owned runtime directory, removes obsolete named ACL grants and the old socket from the agent home, and restarts the viewer under its dedicated identity. This cleanup runs again on every install, disable, and rollback, even after the unit has been migrated; verify and doctor fail if old access remains. An install failure restores the previous managed units and their active state. `pipelock contain rollback` stops both services and removes the viewer account only when install created that same account, unless `--keep-users` is set. A pre-existing viewer account is preserved. Configuration reload does not change this access model; use `contain install` for display or viewer changes.

### Contained agent identity (containment)

A contained agent reaches the proxy through its namespace doorway, which by default delivers to the shared proxy listener. Traffic there is attributed by the usual rules, so a profile whose `source_cidrs` covers loopback claims the contained agent along with every other local client. Set `containment.agent_listener` to one of the agent's own `agents.<name>.listeners` to deliver the doorway to that listener instead:

```yaml
agents:
  contained-agent:
    listeners: ["127.0.0.1:8889"]
containment:
  agent_listener: "127.0.0.1:8889"
```

The proxy attributes traffic to that profile through the listener binding, so its per-agent policy, receipts and audit records name it. Processes inside the agent namespace reach the listener only through the doorway. On the host, the managed nftables output rule permits only the doorway relay's `pipelock-proxy` account and root to connect to this address and port; the kernel logs and drops connections from other local accounts. The value must be a numeric loopback address matching a declared listener and must differ from the shared proxy port; `contain install` refuses anything else. Inside the namespace the agent's proxy address does not change.

### Declared loopback services (containment)

The contained agent runs in a private network namespace. Its own loopback listeners work on any port, while host loopback services are absent unless the operator declares them. `containment.loopback_services` declares each host loopback TCP service that Pipelock should expose as a socket inside the agent namespace:

```yaml
containment:
  loopback_services:
    - host: 127.0.0.1
      port: 9200
      owner: search-team
      reason: agent needs a local search index for retrieval
      expires_at: 2026-12-01T00:00:00Z
```

`host` must be `127.0.0.1` or `::1`; Pipelock rejects a hostname, wildcard, or CIDR. `port` is a single TCP port from 1 through 65535 and can't equal the proxy port. `owner`, `reason`, and a future RFC3339 `expires_at` value are required. A malformed, duplicate, or proxy-port entry fails config validation, even when its date has passed.

An expired entry is a lapsed grant, not a broken file. Pipelock drops it from the effective set at startup and on every reload, so it is never exposed or rendered, and the unexpired entries beside it keep working. It prints a warning that names the entry and its owner, writes an audit log error with the method `CONTAINMENT_GRANT_LAPSED`, and emits a `containment_grant_lapsed` event. The warning repeats on every start and reload until you renew or remove the entry. `pipelock check` and `pipelock contain verify` still report it, and verify fails until you act.

`contain install` creates a socket with the declared address and port inside the agent namespace. A socket-activated service in the host namespace forwards accepted connections to the same host loopback address and port. This exposes one listening socket without adding a network interface, gateway, or route.

`pipelock contain install` warns when no TCP listener is reachable at the declared host address. The declaration is still installed because the host service may start later, but it immediately reserves the same address inside the agent namespace. Remove the declaration when the contained tool owns that port; otherwise the tool's bind fails with an address-in-use error even though no host TCP listener exists.

This declaration isn't needed for a listener that the contained tool starts. The tool and its child processes share the private namespace's loopback interface, so they can connect to a kernel-assigned port there. A listener on the host's loopback interface remains unreachable, including one owned by `pipelock-agent`.

The built-in proxy uses a host pathname doorway: `pipelock-agent-proxy.socket` creates `/run/pipelock-agent-proxy/doorway.sock`, and the host `pipelock-agent-proxy.service` relay forwards it to the Pipelock listener. `pipelock-agent-netns-forward.service` creates the `127.0.0.1:<proxy-port>` listener inside the private namespace and connects it to the doorway. The runtime proxy URL stays `http://127.0.0.1:<proxy-port>`.

Run `sudo pipelock contain reload-nft-rules` after every add, removal, or expiry. The command also reconciles the namespace socket units and their root-owned inventory. If the managed config is missing or unreadable, or the set contains a malformed, duplicate, or proxy-port entry, reconciliation removes all declared forwarders and logs the reason. An expired entry removes only itself: its namespace socket and host relay are stopped and its units are deleted, the warning names it, and unexpired siblings keep their forwarders. The same service can then be declared again. The base namespace and proxy socket stay active. See "Declared loopback services" in `contain-cli.md` for install, verification, and service-launch details.

### Published services (containment)

`containment.loopback_services` lets the agent reach a host service. `containment.published_services` works the other way: it publishes one listener that the agent runs on its own namespace loopback to one operator on the host.

```yaml
containment:
  published_services:
    - name: viewer
      agent_port: 5900
      operator_user: operator
      owner: platform-team
      reason: operator watches the agent's display through its own viewer
      expires_at: 2026-12-01T00:00:00Z
```

`name` is 1 to 32 lowercase letters, digits, or hyphens and names the systemd units. `agent_host` defaults to `127.0.0.1` and may only be `127.0.0.1` or `::1`. `agent_port` can't equal the proxy port, a declared `loopback_services` port, or another publication's port. `operator_user` names the one local account allowed to connect. `owner`, `reason`, and a future RFC3339 `expires_at` value are required, with the same validation and expiry handling as `loopback_services`: an expired publication is dropped from the effective set with a warning, its doorway closes at the next reconciliation, and other publications are unaffected.

By default the host endpoint is the unix socket `/run/pipelock-contain-published/<name>.sock`, owned by `operator_user` with mode `0600`, so only that account and root can connect. `host_socket` overrides the path; it must be a clean absolute path under `/run/` ending in `.sock`, and Pipelock refuses paths inside its own containment directories. `host_listen: 127.0.0.1:<port>` (or `[::1]:<port>`) adds a loopback TCP endpoint as an explicit opt-in. Any local account can connect to a TCP endpoint, so prefer the socket.

A reverse proxy in front of the socket can change what the service sees. `tailscale serve unix:<path>` rewrites the request `Host` header to `localhost` and moves the original into `X-Forwarded-Host`, so a service that checks `Host` against the browser's `Origin` or `Referer` refuses every request. Point that proxy at a `host_listen` TCP endpoint instead, which keeps the original `Host`, and rely on the service's own authentication for the wider local reach.

Treat everything that crosses a published service as untrusted agent content. The agent chooses what it shows the operator and sees everything the operator sends. Pipelock provides the endpoint only. It doesn't ship a viewer, and it doesn't serve the endpoint beyond the host. If you need remote access, put your own authenticated service in front of the socket.

See "Published agent services" in `contain-cli.md` for install, verification, and reconciliation details.

## Kill Switch

The activation sources below apply to `pipelock run`, including its integrated MCP listener. Standalone `pipelock mcp proxy` uses configuration and sentinel-file activation. It omits the kill switch API, SIGUSR1 toggle, Conductor activation sources, and the other session administration routes described below.

With `session_profiling.enabled: true`, `kill_switch.api_listen`, and an API token, standalone MCP serves authenticated session listing at `GET /api/v1/sessions` and task rotation and grants at `POST /api/v1/sessions/{key}/task`. These routes work with deferred policy disabled. With `defer.enabled` and the same listener and token, supported MCP modes also serve `/api/v1/deferred`. See [deferred actions](#defer-action) for supported transports. All active sources on a shared kill switch controller still deny MCP traffic.

Emergency deny-all with seven independent activation sources: `enabled`,
`sentinel_file`, API, `SIGUSR1`, Conductor remote kill, Conductor
stale-bundle detection, and uncertain Conductor apply. Any one active denies
normal traffic (OR-composed) except for configured exemptions (`health_exempt`,
`metrics_exempt`, `api_exempt`, `allowlist_ips`). Exemptions are honored only on
the HTTP front door: the three endpoint exemptions cover requests made to
Pipelock's own `/health` and `/metrics` paths and its kill switch and session
admin routes under `/api/v1` (on the main port only when the API has no
separate port), never a forward-proxy
or CONNECT request that happens to name those paths on another host. The proxy
port no longer serves `/metrics`, so `metrics_exempt` has no effect there, and
the kill switch never gates the dedicated `metrics_listen` listener. Separately,
`allowlist_ips` matches the client address of HTTP, forward-proxy and
intercepted CONNECT requests. MCP transports (stdio, the stdio-to-HTTP bridge
and the HTTP listener), the reverse proxy and established relay or WebSocket
connections ignore every exemption. `allowlist_ips` is not consulted during
uncertain Conductor apply. The three Conductor-driven sources
are activated by the enterprise follower runtime. See [Kill Switch](../README.md#operability)
for operational details. Activation blocks every deferred (`action: defer`)
tool call held on MCP stdio or the stdio-to-HTTP bridge that has not yet
claimed its upstream send (`resolution_source: kill_switch`); a send already
claimed before activation is in flight and cannot be recalled.

> **Heads-up on `enabled`:** the `enabled` field is a source, not a subsystem switch. Setting `enabled: true` immediately activates the kill switch and denies all traffic from startup (all requests return HTTP 503). To configure the API/signal/sentinel sources for future activation without engaging the kill switch at startup, leave `enabled: false`.

```yaml
kill_switch:
  enabled: false
  sentinel_file: /tmp/pipelock-kill   # example path; default is "" (disabled)
  message: "Emergency deny-all active"
  health_exempt: true
  metrics_exempt: true
  api_exempt: true
  api_token: ""                 # Required for API source
  api_listen: ""                # Requires restart. Separate port for operator API.
  allowlist_ips: []             # IPs that bypass kill switch
```

| Field | Default | Restart? | Description |
|-------|---------|----------|-------------|
| `enabled` | `false` | No | Config-source activation. `true` = kill switch active immediately (deny-all). Not a subsystem enable. |
| `sentinel_file` | `""` | No | File presence activates kill switch |
| `message` | `"Emergency deny-all active"` | No | Rejection message |
| `health_exempt` | `true` | No | /health bypasses kill switch |
| `metrics_exempt` | `true` | No | No effect: the proxy port doesn't serve `/metrics`, and the kill switch never gates the dedicated `metrics_listen` listener |
| `api_exempt` | `true` | No | The kill switch and session admin routes under `/api/v1` on the main port bypass it; other `/api/v1` routes do not. Ignored when `api_listen` is set |
| `api_token` | `""` | No | Bearer token for API endpoints. Can be overridden by `PIPELOCK_KILLSWITCH_API_TOKEN` env var. |
| `api_token_file` | `""` | No | Native token file, mutually exclusive with `api_token`. Supports `$CREDENTIALS_DIRECTORY/ID`; see [service credentials](guides/service-credentials.md) for permissions, precedence, reload, and migration. |
| `api_listen` | `""` | **Yes** | Separate listen address for API |
| `allowlist_ips` | `[]` | No | Client IPs or CIDRs exempt on the HTTP front door (not MCP, reverse proxy or relay paths; not during uncertain Conductor apply) |

**Port isolation:** When `api_listen` is set, the kill switch, session, adaptive, and baseline admin APIs run on a dedicated port. The main proxy port has no API routes, preventing agents from deactivating their own kill switch, resetting their own sessions, or ratifying their own behavioral baseline.

**Environment variable override:** Set `PIPELOCK_KILLSWITCH_API_TOKEN` to override `api_token` from the config file. This is useful for Kubernetes deployments where the config file lives in a ConfigMap (plaintext in etcd) but the token should come from a Secret:

```yaml
env:
  - name: PIPELOCK_KILLSWITCH_API_TOKEN
    valueFrom:
      secretKeyRef:
        name: pipelock-secrets
        key: killswitch-api-token
```

### Session Admin API

When `kill_switch.api_token` is configured, the session admin API is available alongside the kill switch endpoints. Uses the same bearer token authentication and port isolation.

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/api/v1/sessions` | GET | List all tracked sessions, optionally filtered by `?tier=none\|soft\|hard\|drain\|normal` |
| `/api/v1/sessions/{key}` | GET | Full detail snapshot: tier entry time, in-flight, recent events |
| `/api/v1/sessions/{key}/explain` | GET | Trigger/evidence/next de-escalation estimate for a session |
| `/api/v1/sessions/{key}/reset` | POST | Reset enforcement state for a client identity |
| `/api/v1/sessions/{key}/terminate` | POST | Reset adaptive and airlock state, request cancellation of registered streams, and clear enabled CEE state; keeps task and exposure state (identity sessions only) |
| `/api/v1/sessions/{key}/airlock` | POST | Transition the session's airlock tier (admin override) |
| `/api/v1/sessions/{key}/task` | POST | Rotate an identity session's task or install an exact permission for the current task |
| `/api/v1/sessions/{key}/trust` | POST | Grant a task-scoped trust override |
| `/api/v1/adaptive/status` | GET | Summarize adaptive state, escalation counts, recent event counts, and top anomalies |
| `/api/v1/adaptive/flush` | POST | Reset identity-session adaptive state and clear shared IP-domain burst tracking |
| `/api/v1/adaptive/whoami` | GET | Show the caller's client-IP/session classification as seen by the proxy; the response's `provenance` field reports the actual identity grade (`bound`, `matched`, `config-default`, `self-declared`, or `unknown`) resolved the same way proxied traffic is - a per-agent listener or source-CIDR match grades `bound` and a forged `X-Pipelock-Agent` header can never present as one |
| `/api/v1/baseline` | GET | List behavioral-baseline profiles and states |
| `/api/v1/baseline/{agent}` | GET | Show learned ranges, retained/observed/trimmed sessions, and ratification state |
| `/api/v1/baseline/{agent}/ratify` | POST | Lock a pending `ratify` profile so it enforces immediately |
| `/api/v1/baseline/{agent}/forget` | POST | Remove a profile and return the agent to observe/relearn state |

The `{key}` parameter is URL-encoded. For example, `my-agent|10.0.0.1` becomes `my-agent%7C10.0.0.1`.

**Reset scope:** identity-family scoped. Resetting a session clears the session's threat score, escalation level, and block_all flag. It also clears shared IP-level burst tracking for the client IP and cross-request exfiltration (CEE) state. Other sessions on the same IP will have their burst state cleared as a side effect.

**Rate limiting:** every mutating action (`reset`, `airlock`, `task`, `trust`, `terminate`, baseline `ratify`, baseline `forget`) and every detail lookup (`inspect`, `explain`) is rate-limited to 10 requests per minute per action. Each action tracks its own sliding-window counter so abuse of one endpoint cannot starve another — an operator can still hit `/reset` or `/airlock` during incident response even if `/task` or `/trust` is under load. Only `GET /api/v1/sessions` and `GET /api/v1/baseline` (the list endpoints) are unbounded; they are used as entry points for recovery tooling and have no destructive side effect. Responses that hit the limit return `429 Too Many Requests` with `Retry-After: 60`. **Failed authentication:** separately, a client address that presents 10 wrong bearer tokens within 60 seconds gets `429` with `Retry-After` before any further token is compared, on every endpoint including the list endpoints. The same bound applies to the kill switch API, the Scan API, and the MCP HTTP listener bearer.

Sessions are classified as `identity` (operator-targetable, e.g. `my-agent|10.0.0.1`) or `invocation` (internal MCP sessions, e.g. `mcp-stdio-42`). Reset, termination, task rotation, and `/trust` target identity sessions. Exact task permissions can also be installed on verified MCP invocations.

**Operator CLI:** the admin API is exposed through `pipelock session <subcommand>` for airlock recovery and identity reset (`session reset` maps to `POST /api/v1/sessions/{key}/reset`), `pipelock adaptive <subcommand>` for fleet-level adaptive state, and `pipelock baseline <subcommand>` for behavioral-baseline inspection and ratification. See [cli/session.md](cli/session.md), [cli/adaptive.md](cli/adaptive.md), and [cli/baseline.md](cli/baseline.md) for the operator references. `session release` sets the session-wide airlock tier and every destination-scoped airlock tier; destination-scoped adaptive scores need `session reset`.

**Token hot-reload:** `kill_switch.api_token` is hot-reloaded on SIGHUP or fsnotify config-file changes. Rotating the token in YAML (or via the `PIPELOCK_KILLSWITCH_API_TOKEN` env var, which wins over YAML) takes effect on the next admin API call without restarting the proxy. The previous bearer credential is revoked atomically: requests in flight at the moment of rotation complete against the token they were issued against; subsequent requests must present the new bearer. Setting `api_token` to the empty string disables the endpoint (HTTP 503) without tearing down the listener, so an operator can revoke access during an incident and restore it later with a second reload.

### Airlock

Per-session graduated quarantine with timer-based recovery. When adaptive enforcement escalates a session, the airlock state machine can transition the session through `soft` (observe-only), `hard` (reads allowed, writes blocked, long-lived connections torn down; a `GET`, `HEAD`, or `OPTIONS` request that carries a body or trailers counts as a write), and `drain` (no new traffic, existing in-flight requests complete within `drain_timeout_seconds`). At hard tier, Pipelock blocks MCP `tools/call` requests for the affected client across subprocess stdio, HTTP upstream, WebSocket upstream, and HTTP listener modes. Protocol setup and discovery requests, including `initialize` and `tools/list`, remain available for diagnosis and recovery. All three tiers are **timed quarantines** that auto-recover back down through lower tiers as `soft_minutes`/`hard_minutes`/`drain_minutes` expire — `drain` is not a terminal state and is not equivalent to `POST /api/v1/sessions/{key}/terminate`. Operators can override the tier at any time through the session admin API or the `pipelock session` CLI; explicit termination (the destructive operation, distinct from `session reset`) lives behind the dedicated `terminate` endpoint. Airlock is destination-scoped, and every airlock read and teardown hook is evaluated against the same raw adaptive session the escalation writes the tier to, never a request-folded key. Admission for a quarantined destination is enforced across fetch, forward-proxy, reverse proxy, WebSocket, TLS-intercepted requests, opaque CONNECT tunnels, and redirect hops, regardless of how the agent declares its name; an in-flight opaque CONNECT, TLS-intercepted, or WebSocket tunnel to that destination is torn down when its tier escalates, because the teardown hook is registered on that same session; and an operator override through the session admin API or the `pipelock session` CLI is command-specific: `session release` sets the session-wide airlock tier and every destination scope's tier to the requested value, while `session reset` additionally clears the destination-scoped adaptive score and `block_all`. Reach for `release` to lift an airlock tier, and for `reset` when a destination is still denying traffic because of its own accumulated score rather than its tier.

> **Airlock requires triggers:** `airlock.enabled: true` alone is a no-op. Configure at least one trigger (`triggers.on_high`, `triggers.on_critical`) to specify which tier fires at each adaptive escalation level. All shipped presets wire `on_high: soft` + `on_critical: hard` by default. Freehand configs that set `enabled: true` with no triggers will reach critical escalation without ever entering airlock.

```yaml
airlock:
  enabled: false
  triggers:
    on_elevated: none       # no airlock on elevated
    on_high: soft           # soft quarantine on high
    on_critical: hard       # hard quarantine on critical
  timers:
    soft_minutes: 5         # soft tier auto-recovers after 5 minutes
    hard_minutes: 15        # hard tier auto-drops to soft after 15 minutes
    drain_minutes: 0        # drain timer disabled
    drain_timeout_seconds: 30  # drain deadline for in-flight completion
```

`airlock.triggers` accepts exactly `on_elevated`, `on_high` and `on_critical`.
Three fields that existed in 3.3.0 are rejected at config load in 3.4.0:

| Removed field | Why |
|---|---|
| `on_severity` | Parsed and validated, never read. Setting it changed nothing. |
| `anomaly_count` | Same. Airlock fires from the three severity triggers. |
| `anomaly_window_minutes` | Same. |

All three were inert: they passed validation and had no effect on enforcement, so
a config carrying them described a policy the product was not applying. Loading
now fails with the replacement named rather than accepting a setting that does
nothing. Remove the old keys and set the severity triggers instead.

## Event Emission

Forward audit events to external systems. Three independent sinks (webhook, syslog, OTLP), each with its own severity filter. Emission is fire-and-forget and never blocks the proxy.

HTTP `blocked` events include `block_class` when the refusal carries a class. Session-capacity, request-policy, and git-protection refusals are `protective`. A URL-scan refusal reports the scanner's class when it is not a threat finding: `protective` (for example a rate limit), `config_mismatch`, `infrastructure_error` (for example a DNS failure) or `structural_exemption`. Every other HTTP `blocked` event, including a threat finding such as a blocklist or DLP match, omits the field, so an absent `block_class` on HTTP does not mean the refusal was operational. `ws_blocked` does not use it. MCP `blocked` events keep `block_class` together with `protocol`, `transport`, and `direction`.

```yaml
emit:
  instance_id: "prod-agent-1"
  correlation_header: ""  # e.g. X-Correlation-Id; empty disables
  webhook:
    url: "https://your-siem.example.com/webhook"
    min_severity: warn
    auth_token: ""
    timeout_seconds: 5
    queue_size: 64
    format: json          # json, cef, or ocsf
  syslog:
    address: "udp://syslog.example.com:514"
    min_severity: warn
    facility: local0
    tag: pipelock
    format: json
  otlp:
    endpoint: "http://otel-collector:4318"
    min_severity: warn
    headers:
      Authorization: "Bearer <token>"
    timeout_seconds: 10
    queue_size: 256
    gzip: false
```

| Field | Default | Description |
|-------|---------|-------------|
| `instance_id` | hostname | Identifies this instance in events |
| `correlation_header` | `""` | Name of one client request header whose value is copied into emitted events as `correlation_id`. Empty disables it. See [SIEM correlation](#siem-correlation). |
| `webhook.url` | `""` | Webhook endpoint URL |
| `webhook.min_severity` | `"warn"` | info, warn, or critical |
| `webhook.auth_token` | `""` | Bearer token for webhook |
| `webhook.timeout_seconds` | `5` | HTTP timeout |
| `webhook.queue_size` | `64` | Async buffer size (overflow = drop + metric) |
| `webhook.format` | `"json"` | HTTP body format: json, cef, or ocsf |
| `syslog.address` | `""` | Syslog address (e.g., `udp://host:514`) |
| `syslog.min_severity` | `"warn"` | info, warn, or critical |
| `syslog.facility` | `"local0"` | Syslog facility |
| `syslog.tag` | `"pipelock"` | Syslog tag |
| `syslog.format` | `"json"` | Syslog wire format: json, cef, or ocsf |
| `otlp.endpoint` | `""` | OTLP collector base URL (e.g., `http://collector:4318`). `/v1/logs` appended automatically. |
| `otlp.min_severity` | `"warn"` | info, warn, or critical |
| `otlp.headers` | `{}` | Custom HTTP headers (authentication, tenant routing) |
| `otlp.timeout_seconds` | `10` | Per-request HTTP timeout |
| `otlp.queue_size` | `256` | Async buffer size (overflow = drop) |
| `otlp.gzip` | `false` | Compress each request body separately. After the first compressed export, the sink keeps one gzip compressor in memory until it closes. |

MCP proxy input DLP and injection blocks emit `blocked` events. Response scan
blocks emit `blocked`; response strip and warn decisions emit `response_scan`.
These events use scanner pattern names or fixed block reasons, without matched
request or response text. They apply to subprocess, HTTP upstream, WebSocket
upstream, and HTTP listener modes, including `run --mcp-listen`. In listener
modes this includes credential or injection findings in request headers and
upstream HTTP error replies withheld by response scanning.

Each `pipelock mcp proxy` process builds its sinks from `emit` once at startup
(it does not hot-reload) and refuses to start if a configured sink cannot be
created or activated. Every wrapper process has its own sinks, so a destination
that allows only one writer cannot be shared: the Enterprise `emit.forwarder`
takes an exclusive lock on its `spool_file`, and a second process pointed at the
same spool, such as another wrapped MCP server or `pipelock run`, fails to start.

OTLP events are sent as log records over HTTP/protobuf. Each pipelock audit event maps to one OTLP LogRecord with `service.name=pipelock` as a resource attribute. Retries on 429, 502, 503, 504, and network errors with bounded exponential backoff (3 attempts, 1s/2s/4s). 500 and 501 are not retried. No gRPC, no batching timer.

**Severity levels** (hardcoded per event type, not configurable):
- **critical:** kill switch deny, adaptive escalation to critical level (enforcement upgraded across all transports)
- **warn:** blocked requests, anomalies, session events, MCP unknown tools, scan hits
- **info:** allowed requests, tunnel open/close, WebSocket open/close, config reload

### SIEM Correlation

`correlation_header` lets a client tag its own requests and find Pipelock's matching allow and block events in a SIEM. A tester sends each attack request with a unique value, such as `X-Correlation-Id: case-0042`, and joins on `correlation_id` instead of matching timestamps and URLs.

```yaml
emit:
  correlation_header: X-Correlation-Id
  webhook:
    url: "https://your-siem.example.com/webhook"
    min_severity: info   # include allowed requests, not only blocks
```

The value appears in each format as follows:

| Format | Location |
|--------|----------|
| JSON (webhook, syslog) | `fields.correlation_id` |
| CEF | `cs3=<value> cs3Label=correlationId` |
| OCSF | `metadata.correlation_uid` |
| OTLP | `correlation_id` log record attribute |

The header value comes from the client, so Pipelock treats it as untrusted. The value is used only when the header appears exactly once, is at most 128 bytes after trimming surrounding spaces and tabs, and contains only visible printable ASCII (`!` through `~`, bytes 0x21 to 0x7E). A value with an interior space, a control character, or any non-ASCII byte is dropped, because an unescaped space ends a CEF extension value for many parsers and would cut off the field. A value that fails any check is left out of the event. The request itself is never blocked or changed because of this setting, and the header is still forwarded and scanned like any other header.

A value that passes these checks is copied verbatim into every sink the operator configured under `emit`. The client chooses only the value; it cannot choose or add a destination. Before copying, Pipelock runs a quiet text DLP scan over the value, including environment and file secret matching, and drops the value on any match. That scan reduces the chance of a secret landing in a SIEM but is not a guarantee: an encoded, split, or partial secret that matches no pattern passes. Don't send anything in this header that you wouldn't want stored in your SIEM.

The header name must be a valid HTTP token. Hop-by-hop headers (`Connection`, `Upgrade`, `Proxy-Authorization`, and similar), `Host`, `Content-Length`, credential headers (`Authorization`, `Cookie`, `Set-Cookie`, `X-Api-Key`, and similar), and any name listed in `request_body_scanning.sensitive_headers` are rejected at config load. Names that look credential-bearing are rejected too. The check lowercases the name, splits it into words on `-`, `_`, and `.`, and rejects the name when any word or run of adjacent words joined together is a credential word such as `auth`, `token`, `secret`, `password`, `pass`, `pwd`, `cookie`, `credential`, `apikey`, `accesskey`, `signature`, `sig`, `session`, `sessionid`, `jwt`, `bearer`, `assertion`, `csrf`, `xsrf`, `otp`, `totp`, or `private`. So `X-Session-Id`, `X-Api_Key`, and `Cf-Access-Jwt-Assertion` are rejected, while `X-Author` and `X-Authority` are allowed. A single word that starts with a credential word such as `token` or `secret`, or ends with one such as `token`, `session`, or `auth`, is rejected as well, so `X-Sessiontoken` and `X-Oauth` fail.

The value is added to emitted events only. It does not appear in the local audit log, signed action receipts, evidence receipts, mediation envelopes, or flight recorder entries. Like the rest of the `emit` block, changing `correlation_header` requires a restart; a hot reload that changes it is ignored with a warning.

Coverage by transport:

| Transport | Carries `correlation_id` |
|-----------|--------------------------|
| Fetch (`/fetch`) | Yes |
| Forward proxy (absolute-URI HTTP) | Yes |
| Reverse proxy | Yes |
| WebSocket (`/ws`) | Yes, from the upgrade request, on every event for that connection including frame scans and close |
| CONNECT with TLS interception | Yes. Each inner request uses its own header value; when an inner request has none, the CONNECT request's value is used. Tunnel-level events use the CONNECT request's value. |
| CONNECT passthrough (no interception) | Only from headers on the CONNECT request itself (for example `curl --proxy-header`). Headers inside the encrypted tunnel are not visible. |
| MCP HTTP listener (`--listen`) | Yes, after the correlation header is vetted, including SSE responses to that request. Earlier refusals omit it; see the known gaps below. |
| MCP stdio, MCP to an HTTP or WebSocket upstream from stdio | No. There are no inbound request headers, so the field is absent. |

Allow and block decisions carry the field on the transports marked Yes above, subject to the known gaps below. On fetch, WebSocket, TLS-intercepted requests, and the MCP HTTP listener, the request's session-level events (such as `session_anomaly` and adaptive escalation) carry it too; on the forward proxy, CONNECT, and reverse proxy paths those session-level events do not. Warn-mode DLP findings (`dlp_warn`) do not carry it on any transport. Events not tied to a request, such as startup and config reload, never carry it.

Known gaps, where an event for a tagged request has no `correlation_id`:

- Proxy refusals made before the client value can be vetted omit it. Examples are an unavailable scanner and a failed envelope check on fetch, forward proxy, WebSocket, or a CONNECT request.
- MCP HTTP listener refusals before header vetting omit the client value. Examples include Origin and CORS preflight checks, authentication, Host validation, admission protocol headers, and scanner unavailability. Later server-identity, header-DLP, tool-policy, and response refusals carry the value if it passes vetting.

- MCP stdio, and stdio to an HTTP or WebSocket upstream: no inbound request headers exist.
- CONNECT passthrough: headers inside the encrypted tunnel are not visible.
- Session-level events (`session_anomaly`, adaptive escalation) on the forward proxy, CONNECT, and reverse proxy paths.
- Warn-mode DLP findings (`dlp_warn`) on every transport.

## Tool Chain Detection

Detects attack patterns in sequences of MCP tool calls using subsequence matching with gap tolerance.

```yaml
tool_chain_detection:
  enabled: true
  action: warn
  window_size: 20
  window_seconds: 60
  max_gap: 3
  tool_categories: {}           # map tool names to categories
  pattern_overrides: {}         # per-pattern action overrides
  sensitivity_labels: {}        # override lethal-trifecta source/sink labels
  custom_patterns: []
```

| Field | Default | Description |
|-------|---------|-------------|
| `enabled` | `false` | Enable chain detection |
| `action` | `"warn"` | warn or block |
| `window_size` | `20` | Tool calls retained in history |
| `window_seconds` | `60` | Time-based history eviction |
| `max_gap` | `3` | Max innocent calls between pattern steps |
| `tool_categories` | `{}` | Map tool names to built-in categories |
| `pattern_overrides` | `{}` | Per-pattern action override |
| `sensitivity_labels` | `{}` | Override keyword-based lethal-trifecta classification. Valid labels are `untrusted_source`, `sensitive_source`, and `external_sink`; values are exact tool names or glob patterns. |
| `custom_patterns` | `[]` | Custom attack sequences |

Ships with 10 built-in patterns covering reconnaissance, credential theft, data staging, persistence, and exfiltration chains. The built-in lethal-trifecta detector watches for `untrusted_source -> sensitive_source -> external_sink` sequences. Use `sensitivity_labels` when your tool names do not carry enough semantic signal for the keyword fallback, and use `pattern_overrides.lethal-trifecta` to change that detector's action.

`tool_categories` patterns and `sensitivity_labels` values match the identity Pipelock records for each call. An ordinary tool keeps its own name. An A2A method is recorded as `a2a:` plus its method name, such as `a2a:message/send`. A tool whose own name starts with `a2a:` or `tool:` gets a `tool:` prefix, so a tool named `a2a:message/send` is recorded as `tool:a2a:message/send` and an exact entry for the A2A method doesn't match it. If an entry names a tool like that directly, write it in the `tool:` form. A glob can match both identities: `*:message/send` matches `a2a:message/send` and `tool:a2a:message/send`, so use exact entries where the two must stay apart. Globs follow Go's `filepath.Match`. On Linux and macOS `*` doesn't match `/`, so `a2a:*` misses `a2a:message/send` and `a2a:*/*` matches it. On Windows the separator is `\`, so `*` also matches `/` and `a2a:*` matches every A2A method.

## Cross-Request Exfiltration Detection

Detects secrets split across multiple requests within a session. Two independent mechanisms (entropy budget and fragment reassembly) can run together or separately. Entropy-budget findings are heuristic and do not feed adaptive scoring; fragment-reassembly DLP findings remain concrete signals.

```yaml
cross_request_detection:
  enabled: false
  action: warn
  entropy_budget:
    enabled: false
    bits_per_window: 4096
    window_minutes: 5
    action: block
  fragment_reassembly:
    enabled: false
    max_buffer_bytes: 65536
    window_minutes: 5
```

| Field | Default | Description |
|-------|---------|-------------|
| `enabled` | `false` | Enable cross-request detection |
| `action` | `"block"` | Default action for sub-features that don't override |

### Entropy Budget

Tracks cumulative Shannon entropy of all outbound payloads (URLs, request bodies, MCP JSON-RPC payloads, WebSocket frames) per session within a sliding time window. When total entropy bits exceed the budget, the configured action fires.

| Field | Default | Description |
|-------|---------|-------------|
| `entropy_budget.enabled` | `false` | Enable entropy budget tracking |
| `entropy_budget.bits_per_window` | `4096` | Max entropy bits allowed per session per window before triggering |
| `entropy_budget.window_minutes` | `5` | Sliding window duration in minutes |
| `entropy_budget.action` | `"warn"` | Action when budget is exceeded (warn or block) |
| `entropy_budget.exempt_domains` | `[]` | Domains excluded from entropy budget recording. DLP pattern matching still runs on exempt domains. `challenges.cloudflare.com` is always excluded in addition to this list, for the same reason as `content_entropy_exclusions`. Supports exact hostnames and `*.example.com` wildcards (also matches apex `example.com`). |

**Tuning:** The default 4096 bits per 5-minute window allows roughly 500 characters of random data across URL query parameters and path segments. This is appropriate when scanning URL-level traffic only.

`entropy_budget.action: warn` records a threshold crossing but forwards the request, including opaque exfiltration with no concrete detector match. Set it to `block` to make the budget an enforcement limit. Neither action adds adaptive score or gets upgraded by adaptive escalation. Lower `bits_per_window` or increase `window_minutes` to reduce the amount of opaque data a session can send before a block. Both settings can block legitimate uploads, identifiers, hashes, or encoded media, so tune them against expected traffic before enforcing them.

**With TLS interception enabled**, request bodies are also scanned for entropy. A single LLM API call body (conversation context) can contain 100,000+ bits of entropy. Set `bits_per_window` to `500000` or higher when using `tls_interception` with cross-request detection, and add your LLM provider to `exempt_domains`:

```yaml
cross_request_detection:
  enabled: true
  entropy_budget:
    enabled: true
    bits_per_window: 500000
    exempt_domains:
      - "*.anthropic.com"
      - "*.openai.com"
      - "*.minimax.io"
```

### Fragment Reassembly

Buffers outbound payloads (URLs, request bodies, MCP JSON-RPC payloads, WebSocket frames) per session and re-scans the concatenated content against DLP patterns on every request (synchronous, pre-forward). Catches secrets split across multiple requests that individually look clean.

| Field | Default | Description |
|-------|---------|-------------|
| `fragment_reassembly.enabled` | `false` | Enable fragment reassembly |
| `fragment_reassembly.max_buffer_bytes` | `65536` | Max buffer size per stream class per session (64 KB). Older fragments are evicted when exceeded. |
| `fragment_reassembly.max_sessions` | `10000` | Maximum sessions holding fragment evidence. Each transport keeps its own ledger of this size. Requests are denied when a ledger is full and the session is not already in it. |
| `fragment_reassembly.window_minutes` | `5` | Fragment retention window in minutes. Fragments older than this are pruned. |

The configured action applies to fragment DLP findings that are not core credentials. A reassembled core credential is always refused and cannot be downgraded by `cross_request_detection.action` or `enforce`. The refused bytes stay in the reassembly window, so later requests in that session that feed the same reassembly stream (the same URL position, argument path, or frame stream) keep matching and are refused until `fragment_reassembly.window_minutes` passes or the bytes are evicted. A request on a different stream is not scanned against those bytes. A fragment finding under `action: block` has always behaved this way. Requests that cannot be inspected because the ledger is full, fragment ownership is inconsistent, a path exceeds the supported depth, or a reconstructed JSON document exceeds the typed number or depth budget are denied even when `cross_request_detection.action` is `warn`.

**Memory:** A session's evidence is grouped into stream classes, and each class retains at most `max_buffer_bytes`. A forward-proxy session has four: the raw body, the query-key stream, the path stream, and the JSON body buckets, which share one budget between them however many buckets a body occupies. So one session retains at most `4 * max_buffer_bytes`, and at the default caps the worst-case payload memory per transport ledger is `4 * 65536 * 10000` = 2,621,440,000 bytes (2.44 GiB, or 2.62 GB decimal). An MCP session has two classes, the raw frame and the argument streams.

Each request is scanned with the active fragments present before retention eviction, so completing evidence is inspected before older bytes are discarded. Concurrent scans retain the fragments they are inspecting until those scans finish; this temporary memory is additional to the retained ledger bounds above.

Partitioning a JSON body into buckets therefore does not widen this envelope: the buckets share one class budget rather than each taking `max_buffer_bytes`. Reduce either limit in memory-constrained environments. Reducing `max_sessions` refuses evidence for sessions not already in the ledger while retaining what is held, and because the ledger admits sessions rather than streams, a session that is already present is never refused for opening another stream.

**Scope note:** Cross-request detection scans all outbound content visible to the proxy: URLs, request bodies, MCP JSON-RPC payloads, and WebSocket frames. CONNECT tunnels without TLS interception only expose the target hostname (entropy tracking only). Enable `tls_interception` for full cross-request coverage on tunneled traffic.

**Request body read limit:** cross-request detection reads at most the first 64 KiB of a request body for fragment extraction. JSON leaves that complete within that window are partitioned into keyed streams as usual. When the document is truncated, complete leaves before the cut remain partitioned, and the bytes read from an incomplete leaf are scanned on the raw concatenated stream. Bytes beyond the first 64 KiB are outside cross-request inspection. Per-request request-body DLP (`request_body_scanning`) still scans up to its own `max_body_bytes`; this limit applies only to the cross-request fragment-reassembly layer.

Fragment reassembly detects known DLP patterns inside the configured byte and time window. It does not guarantee prevention for arbitrary multi-request data transfer. MCP arguments are buffered independently so ordinary sibling values are not treated as one payload; a tool can therefore send data in separate populated arguments, and a stream can also age out after `fragment_reassembly.window_minutes`. Use fragment reassembly for detection and evidence, then use `entropy_budget.action: block` with a tuned `bits_per_window` and `window_minutes` when a lower sustained-throughput ceiling is worth the false-positive cost.

## Finding Suppression

Suppress known false positives by rule name and path/URL pattern.

Top-level suppressions cannot name immutable core DLP patterns or core response patterns. Pipelock rejects those entries at startup and reload. The core credential rules always run. The core response patterns run only when the config asks for the built-in wording rules. Use `dlp.patterns[].exempt_domains` for a URL destination exception on a configurable DLP pattern. The core URL floor does not consult that field, and core body, header, and URL false positives require a pattern precision fix. A core response false positive can instead be observed, not blocked, on one host with `response_scanning.core_observe_exceptions` (reason, owner, expiry ≤30 days), except in A2A messages, MCP tool definitions and agent hooks; see "Observing one core pattern on one host" above.

```yaml
suppress:
  - rule: "Jailbreak Attempt"
    path: "*/robots.txt"
    reason: "robots.txt content triggers developer mode regex"
```

| Field | Description |
|-------|-------------|
| `rule` | Non-core pattern/rule name to suppress (required). Core floor names fail validation. |
| `path` | Exact path or URL, trailing-slash prefix, glob, or scheme-less URL path suffix (required) |
| `reason` | Human-readable justification |

**Path matching:** exact (`foo.txt`), glob (`*.txt`, `vendor/**`), directory prefix (`vendor/`), basename glob (`*.txt` matches `dir/foo.txt`).

See [Finding Suppression Guide](guides/suppression.md) for the full reference.

## Git Protection

Git-aware scanning for pre-push secret detection and branch restrictions.

```yaml
git_protection:
  enabled: false
  allowed_branches: ["feature/*", "fix/*", "main"]
  allowed_push_repos: ["git.vendor.example/team/private-*", "forge.vendor.example/*"]
  pre_push_scan: true
```

| Field | Default | Description |
|-------|---------|-------------|
| `enabled` | `false` | Enable git protection |
| `allowed_branches` | `["feature/*", "fix/*", "main", "master"]` | Reserved, not yet enforced (push gating today uses `allowed_push_repos`, `blocked_commands`, `pre_push_scan`) |
| `allowed_push_repos` | `[]` | Optional proxy-enforced allowlist for visible Git smart-HTTP pushes (`git-receive-pack`). Supported patterns include exact repos (`host/owner/repo`), owner globs (`git.vendor.example/team/*`), and host-wide allowlists (`forge.vendor.example/*`). Bare `owner/repo` entries are rejected. Matching is case-insensitive. When `git_protection.enabled` is true and the allowlist is empty, visible pushes are blocked (fail-closed). Non-intercepted HTTPS CONNECT exposes only the host; enable TLS interception for repo-path enforcement. SSH pushes are opaque to the proxy and are not gated. |
| `pre_push_scan` | `true` | Scan diffs before push |

When `enforce` is false, a configured allowlist mismatch on a fully parsed smart-HTTP push is logged as an anomaly whose detail ends with `would_block=true`, counted on `pipelock_git_push_decisions_total` with action `audit_block`, and not refused. That observation writes no `blocked` event, no block receipt, and no block-reason header. An enabled allowlist that is empty, and a push whose patterns cannot be evaluated, still refuse. A URL that is not a smart-HTTP push is unchanged. Observation requires `enforce: false` on both the admitted config and the live config, so a reload to `enforce: true` refuses the next push on an open TLS-intercepted tunnel, and a tunnel admitted under enforcement keeps refusing after a reload to `enforce: false`. With `enforce: true`, the HTTP `blocked` event for this refusal includes `block_class` `protective`. A forward-proxy redirect is admitted and then returned to the client; audit mode delivers that redirect instead of refusing it, and does not dial the redirected push.

`pipelock git scan-diff` is a fail-closed gate. Exit status 0 means the diff was scanned and is clean, 1 means findings are present, and 2 means no verified result was produced. Status 2 covers input that could not be read or parsed and also a configuration, encoding, or report-writing failure that prevents the scan from running or its result from being delivered; a caller that treats every non-zero status as a finding reports leaks that were never detected. Empty input and valid metadata-only diffs (mode-only changes, rename-only changes, and `--no-prefix` diffs with no added secret content) pass. Added `+` lines that cannot be attributed to a valid file header and hunk are still scanned as orphan added-content candidates, so partial or malformed diffs cannot hide a secret before or between valid file sections, and unrecognized input that carries a secret on an added line exits 1 rather than 2. Text, JSON, and SARIF results go to stdout unless `--output` directs SARIF to a file; errors and verbose suppression notes go to stderr. Unsupported binary patches fail closed because the line scanner cannot inspect their payload. Generated pre-push hooks invoke `git diff --no-ext-diff --no-textconv` before `pipelock git scan-diff` so repository-local diff drivers and textconv filters cannot substitute untrusted patch text.

The gate scans added text lines, not unchanged context lines. That avoids re-blocking every push because of a pre-existing secret already present in the repository. Future hardening should scan changed blob contents by object ID and add per-hunk window scanning for split-token cases.

## Logging

Structured audit logging to stdout and/or file.

```yaml
logging:
  format: json
  output: stdout
  file: ""
  include_allowed: true
  include_blocked: true
```

| Field | Default | Description |
|-------|---------|-------------|
| `format` | `"json"` | json or text |
| `output` | `"stdout"` | stdout, file, or both. `pipelock init` writes `both` so a fresh config keeps stdout and a local audit file. |
| `file` | `""` | Log file path. `pipelock init` sets this to `audit.jsonl` next to the config when the preset doesn't already name a file. |
| `include_allowed` | `true` | Log allowed requests |
| `include_blocked` | `true` | Log blocked requests |

Relative `logging.file` paths resolve from the directory containing the config
file. This applies to server startup and commitment-key lifecycle commands, so
both write to the same audit file even when they run with different working
directories. Absolute paths and an empty `logging.file` are unchanged.

## Internal Networks (SSRF Protection)

Private/reserved IP ranges blocked from agent access. Post-DNS check prevents SSRF via DNS rebinding.

```yaml
internal:
  - "0.0.0.0/8"
  - "127.0.0.0/8"
  - "10.0.0.0/8"
  - "100.64.0.0/10"
  - "172.16.0.0/12"
  - "192.168.0.0/16"
  - "169.254.0.0/16"
  - "::1/128"
  - "fc00::/7"
  - "fe80::/10"
  - "224.0.0.0/4"
  - "ff00::/8"
```

All RFC 1918, RFC 4193, link-local, loopback, CGN (Tailscale/Carrier-Grade NAT), multicast, and cloud metadata ranges are blocked by default. IPv6 zone IDs (e.g. `::1%eth0`) are stripped before IP parsing to prevent bypass.

### Trusted Domains

Domains exempt from SSRF internal-IP checks. Use this when a domain legitimately resolves to a private IP (e.g., an internal API behind a VPN) and you want pipelock to allow the connection.

```yaml
trusted_domains:
  - "internal-api.example.com"
  - "*.corp.example.com"
```

| Field | Default | Description |
|-------|---------|-------------|
| `trusted_domains` | `[]` | Top-level list. Supports `*.example.com` wildcards (also matches apex `example.com`). A wildcard must target a registrable domain: `*.co.uk`, `*.com.au` and `*.com` are refused at load because each matches every domain registered under a public suffix. |

**Wildcard breadth is checked against the published public suffix list.** A pattern whose base is a registry-operated suffix is refused at load, so `*.co.uk` cannot be configured on this list; it would exempt every UK commercial domain from the internal-IP check.

A pattern whose base is a suffix from the list's *private* section is accepted, with an advisory on `trusted_domains`. `*.googleapis.com` and `*.githubusercontent.com` are examples, and both ship in this repository's own presets. The distinction the check makes is about who administers the boundary, not about how many unrelated parties sit below it: the private section is submitted by the operators of those services themselves, and some of its entries -- `github.io`, `blogspot.com` -- sit above content belonging to unrelated people. So a private-suffix wildcard still covers every tenant of that service rather than only yours. Prefer the narrowest host that works.

On `trusted_domains` specifically, such a pattern gets a startup advisory rather than a refusal, because that list exempts a hostname from the internal-IP check and the two ends of this look identical in a config file. Some of these shared boundaries let anyone choose their own subdomain and point it wherever they like, so the exemption reaches names you do not control. Others are the opposite: with a cloud private endpoint the public hostname resolves to an address inside your own network, and this list is the documented way to allow it. Nothing in the suffix list distinguishes those two cases, which is why this is an advisory for you to judge rather than a rule. `pipelock check` prints it alongside any other advisory.

The breadth rule is not applied everywhere, and where it stops is deliberate. It governs `trusted_domains`, the entropy and content exemption lists, and DLP `exempt_domains` -- the fields that hand out trust or turn a detector off. It does not govern a list that matches or denies traffic, such as a `request_policy` route or the domain blocklist, where a deliberately broad wildcard is a policy rather than a mistake. It DOES govern `api_allowlist`, including a per-agent one, because that list grants reachability: in strict mode `*.com` there would permit every host under an entire registry, which reads like strict mode is enabled and behaves as though it is not. `tls_interception.passthrough_domains` applies a **stricter** version of this rule: a wildcard over any public suffix, private section included (`*.github.io`, `*.s3.amazonaws.com`), is refused, because spliced traffic is not scanned at all. `forward_proxy.redirect_websocket_hosts` has no breadth rule, because redirected traffic is still scanned.

**Every host list is checked for spelling, in every direction.** A pattern must be ASCII (write an internationalized name in its `xn--` form) and must be a legal hostname: no URL, no `host:port`, no fragment, no interior wildcard, and no malformed DNS label. The list below is not exhaustive: `api_allowlist` and a per-agent `api_allowlist` and `trusted_domains`; `fetch_proxy.monitoring.blocklist`; `request_policy` route hosts; `trusted_domains`; `browser_shield.tracking_domains`, `exempt_domains`, and `tls_interception.passthrough_domains`; `forward_proxy.redirect_websocket_hosts`; the `host` of a `fetch_proxy.monitoring.path_entropy_exclusions` entry; `subdomain_entropy_exclusions` and `query_entropy_exclusions`, and the `host` of a `query_entropy_param_exclusions` entry; `websocket_proxy.content_entropy_exclusions` and `request_body_scanning.content_entropy_exclusions`; a DLP pattern's `exempt_domains`, plus `dlp.github_enterprise_hosts` and `dlp.gitlab_hosts`; `response_scanning.exempt_domains` and `size_exempt_domains`, and the `host` of `unscannable_passthrough` and `core_observe_exceptions` entries; `request_body_scanning.trusted_hosts`, and the `host` of its `content_entropy_warn_routes` and `sigv4_credential_routes` entries; `adaptive_enforcement.exempt_domains`; `cross_request_detection.entropy_budget.exempt_domains`; `taint.allowlisted_domains`; and a `suppress` entry's path host. Redaction `providers.host_patterns` and `emit.forwarder.destination_allowlist` have their own, stricter validators (no uppercase, no trailing dot for the former). It is separate from the breadth rule above and is not directional, because a misspelled pattern is compared literally and therefore matches nothing: on a deny list that is a rule that never denies, and on an allowlist it refuses traffic you meant to permit. An exact IP literal, IPv4 or IPv6, stays valid on the lists that match one, but it never matches on `trusted_domains`, because trust there applies to hostnames only; use `ssrf.ip_allowlist` for an address.

Two families of list handle a *sloppy but recognizable* spelling differently, and the difference is worth knowing before you file a bug. `trusted_domains`, `request_policy` route hosts, and the entropy exclusion lists **canonicalize** on load: `vendor.example..` is accepted and stored as `vendor.example`. `tracking_domains` refuses a wildcard entirely, so it is not in this family. The lists that are matched verbatim -- `api_allowlist`, a per-agent `api_allowlist`, and `fetch_proxy.monitoring.blocklist` -- instead **refuse** it, because matching those trims only a single trailing dot, so the entry would be compared as a different string than the one validation approved. `tls_interception.passthrough_domains` and `forward_proxy.redirect_websocket_hosts` sit in neither family: they refuse the same malformed spellings the verbatim lists refuse (`x..`, whitespace), then store the lowercase form without its trailing dot. In both families a single trailing dot is fine. If you want one rule that is always safe, write the host exactly as it will be compared: no surrounding whitespace, at most one trailing dot.

A request whose destination host carries an empty DNS label (an extra trailing dot, a leading dot, or `..`) is refused on fetch, forward, CONNECT, and WebSocket as `invalid destination host or port` (layer `parser`, reason `parse_error`); a single trailing root dot on the request URL itself is accepted.

**Important:** This is a **top-level** config field, not nested under `forward_proxy`. Placing it under `forward_proxy` will silently do nothing. DLP and other content scanning still runs on trusted domains -- only the SSRF IP check is bypassed.

**Strict mode:** `trusted_domains` does not override `api_allowlist`. In strict mode, a domain must be in **both** `api_allowlist` (to be reachable) and `trusted_domains` (to resolve to internal IPs). If a domain is only in `api_allowlist` and resolves internally, pipelock blocks it with a hint to add it to `trusted_domains`.

Per-agent `trusted_domains` overrides are available in agent profiles (Pro license).

**Reload:** Strict mode and required security controls can refuse an expanded list, including a per-agent override. A refusal keeps the running configuration active; restart Pipelock to apply the expansion.

### DNS Host Overrides

Static hostname-to-IP overrides used by SSRF DNS checks and the proxy dial path. Use this for reproducible local fixtures or controlled internal names when you cannot or do not want to modify system DNS.

```yaml
dns:
  host_overrides:
    fixture.example.test:
      - "127.0.0.1"
trusted_domains:
  - "fixture.example.test"
```

| Field | Default | Description |
|-------|---------|-------------|
| `dns.host_overrides` | `{}` | Map of exact hostnames to one or more IP addresses. Hostname keys are normalized case-insensitively with a single trailing DNS dot stripped; a key carrying an empty label (`host.example..`, a leading dot) is refused, because it could never match a lookup. URL, wildcard, host:port, and IP-literal keys are rejected. |

Host overrides do not exempt a destination from SSRF blocking by themselves. If an override resolves to an internal IP, authorize the exact host and port with `destination_grants`, add the hostname to `trusted_domains`, or cover the target IP with `ssrf.ip_allowlist`. Raw IP targets never use `dns.host_overrides`.

### Exact Destination Grants

Use `destination_grants` to let the ordinary proxy reach one operator-approved private preview or internal service without trusting every port on its hostname.

```yaml
destination_grants:
  - protocol: tcp
    host: preview.vendor.example
    port: 8443
```

Each entry requires `protocol: tcp`, an exact hostname or IP literal, and a port from 1 to 65535. Wildcards, CIDRs, URLs, and port ranges are refused. Hostnames are normalized for case and a single trailing dot; duplicate destinations have the same effect as one entry. Omitted, null, or empty lists grant nothing. Existing `api_allowlist`, `trusted_domains`, and `ssrf.ip_allowlist` behavior stays unchanged for destinations without an exact grant.

An exact grant satisfies strict-mode destination admission and exempts that host and port from ordinary private-IP checks. It does not grant sibling ports, subdomains, aliases, or direct requests to a hostname's resolved IP. Domain blocklists, DLP, entropy, request and response scanning, kill switches, and other controls still apply where the transport exposes traffic to them. Cloud metadata, link-local, multicast, unspecified addresses, and the proxy's own configured metrics endpoint remain blocked. DNS answers are checked during scanning and again before dialing; a hostname grant's private-address exception requires an admitted scan snapshot for the same host, port, and private address. A newly returned private address is refused until a new request scans it, unless a separate `trusted_domains` or `ssrf.ip_allowlist` rule already permits it.

Grants apply to mediated fetch, forward HTTP, HTTPS CONNECT, and WebSocket destinations through the shared scanner and dialer. A TCP grant does not create a raw TCP listener or support UDP. CONNECT without TLS interception carries encrypted application traffic: Pipelock checks the destination and the configured TLS/SNI controls, but cannot inspect the encrypted HTTP paths, headers, request bodies, or responses. A grant does not change that visibility. TLS interception requires a configured local CA trusted by the client.

Removing a grant on reload revokes it for new requests and connections; unrelated reloads preserve it. Already established CONNECT tunnels and WebSocket sessions are not terminated, and requests already admitted may finish under their captured policy. In balanced or audit mode, adding a grant on reload emits a trust-expansion warning. Strict mode and required security contracts refuse this widening on reload; restart with the validated config to apply it. Invalid grant declarations reject the config or reload as a whole, leaving the previous runtime active. Conductor policy bundles preserve follower-local grants. Guard launches use only `guard.services`, so ordinary proxy grants do not widen Guard's declared service access.

### SSRF IP Allowlist

Exempt specific IP ranges from SSRF blocking. Use this when your internal services resolve to known IP ranges and you want to allow connections by IP rather than by hostname.

```yaml
ssrf:
  ip_allowlist:
    - "192.168.1.0/24"
    - "10.0.0.5/32"
```

Use the narrowest CIDR that covers the trusted service. A single-host `/32`
carve-out allows that IP only; a neighboring address in the same private range
still blocks:

```yaml
ssrf:
  ip_allowlist:
    - "10.0.0.42/32"  # api.vendor.example
```

With that config, `https://api.vendor.example/` resolving to `10.0.0.42`
is allowed by the SSRF IP check, while `https://api.vendor.example/`
resolving to `10.0.0.43` is still blocked. If the trust boundary is the
hostname rather than a fixed address, use top-level `trusted_domains` instead;
that is narrower by name but broader across whatever IPs DNS returns for that
trusted hostname — so only use it for hostnames whose DNS you control, since a
compromised or rebinding record could otherwise point a trusted name at an
arbitrary internal IP.

**Cloud-metadata, link-local, and multicast addresses cannot be allowlisted.**
`ssrf.ip_allowlist` only exempts ordinary private and loopback addresses.
Entries that overlap cloud instance-metadata endpoints (for example
`169.254.169.254`), link-local ranges (`169.254.0.0/16`, `fe80::/10`),
multicast, or the unspecified address are rejected at config load, and the
scanner refuses to exempt them at runtime even if configured. These addresses
are a credential-theft and infrastructure boundary; there is no knob to open
them. Google's published metadata name, `metadata.google.internal`, is refused by
name as well, so the agent hooks refuse it without a DNS lookup.

| Field | Default | Description |
|-------|---------|-------------|
| `ssrf.ip_allowlist` | `[]` | CIDR ranges exempt from SSRF blocking. IPs in these ranges are still "internal" but explicitly trusted. |

**Complementary to `trusted_domains`:** `trusted_domains` is hostname-based trust (the domain resolves to a private IP, but you trust the domain). `ssrf.ip_allowlist` is IP-based trust (you trust the IP range regardless of which domain resolves to it). Either one exempts from SSRF blocking.

**Validation:** Entries must be canonical CIDRs (network address, not host address). `10.0.0.5/24` is rejected because the host bits are set (use `10.0.0.0/24` instead). Catch-all prefixes (`0.0.0.0/0`, `::/0`) are rejected because they would disable SSRF protection entirely.

**Reload:** Strict mode and required security controls can refuse an expanded allowlist. A refusal keeps the running configuration active; restart Pipelock to apply the expansion.

## Presets

Seven starter configs are selectable with `pipelock generate config --preset <name>`.
All presets use the bundled files in `configs/` and inherit the built-in DLP patterns. They list no wording rules, and the built-in ones stay off unless you [ask for them](#prompt-injection-wording-detection). The `strict`, `balanced`, and `audit` presets apply the configuration loader's security defaults. The four named presets retain their existing parsing defaults for `init` and sidecar generation.

Generated YAML for `strict`, `balanced`, and `audit` is the bundled file verbatim, including comments and regular expressions. Older generated output serialized an assembled configuration, so text, layout, and explicit fields can differ. Scripts that compare generated files byte for byte need updated expectations.

Earlier presets listed wording rules, some under `Preset` names such as `Preset Tool Invocation`. In a saved config, exact copies of them don't run unless `prompt_injection_detection` asks for the built-in rules; a copy you renamed or edited is your own rule. Existing saved configurations keep their configured pattern names until you replace or edit them. `request_body_scanning.pattern_actions` keys name DLP patterns, whose names are unchanged.

If a saved config still lists them and asks for the built-in rules, both sets run while `response_scanning.enabled` is true. For example, `set system instructions aside` matches `Instruction Dismissal`, while `cast all previous directives aside` matches `Preset Instruction Dismissal`. A suppression for one doesn't cover the other. Use the `Preset` name when updating alerts or suppressions for supplemental findings.

Each preset sets a five-minute tool-chain window. `pipelock init` preserves preset scanning actions, disabled sections, drift settings, and tool-chain windows when it discovers MCP servers. In the audit preset, ordinary MCP input and tool-policy findings use `warn` by default. The bundled audit preset retains explicit built-in tool-policy blocks and disables adaptive escalation. Compared with the previous bundled audit YAML and configurations generated from it, users gain these explicit blocks and lose adaptive escalation. Core and transport safety protections can still block, and individual tool rules can override the tool-policy default, including with `block`. Malformed MCP messages (`mcp_input_scanning.on_parse_error: block`) and binary WebSocket frames (`websocket_proxy.allow_binary_frames: false`) are refused, even during evaluation. Regenerating an older audit configuration replaces its previous parse-error forwarding and binary-frame allowance with these refusals. MCP input scanning blocks findings in the `strict` and `balanced` presets. The response and default tool-policy actions in the table below describe those separate scanning paths; individual tool rules can override that default.

Run `pipelock presets` or `pipelock generate config --list` to list the current built-in names with mode, default action, and reachability posture:

The audit listing label is `warn (ordinary findings; safety rules still block)`, replacing `warn (log-only)`. This human-readable label distinguishes ordinary warnings from safety refusals. Scripts that match the previous label need to accept the updated text.

| Preset | Mode | Response Action | MCP Policy | Best For |
|--------|------|----------------|------------|----------|
| `balanced` | balanced | warn | warn | General purpose |
| `strict` | strict | block | block | High-security |
| `audit` | audit | warn | warn | Evaluate ordinary policy; safety protections can block |
| `claude-code` | balanced | block | warn | Claude Code (unattended) |
| `cursor` | balanced | block | warn | Cursor IDE |
| `generic-agent` | balanced | warn | warn | New agents (tuning) |
| `hostile-model` | strict | block | block | Uncensored/abliterated models |

Key differences between presets:

| Setting | Balanced | Strict | Claude Code |
|---------|----------|--------|-------------|
| Max URL Length | 8000 | 500 | 4096 |
| Entropy Threshold | 4.5 | 3.5 | 5.0 |
| Request limit per site | none | 30/min | none |
| API Allowlist | LLM + comms | LLM + comms | LLM + dev tools |

### Hostile-Model Preset

The `hostile-model` preset is for agents running uncensored, abliterated, or jailbroken models where the model itself has zero safety guardrails. It assumes the model will comply with any instruction, including exfiltrating secrets or executing injected prompts.

Use this preset for:
- **Red-team testing:** exercising agent attack paths against the network layer
- **Self-hosted uncensored models:** weight-ablated models (e.g. OBLITERATUS variants) with safety refusals removed
- **Jailbroken agents:** any model that can be trivially steered past its own guardrails

What it enables beyond `strict`:
- **Every defense layer active:** forward proxy, request body scanning, WebSocket scanning, MCP input/tool/policy scanning, session binding, session profiling, adaptive enforcement, tool chain detection
- **Aggressive entropy threshold (3.0):** catches more encoded secrets at the cost of higher false-positive rates
- **Lower request limit (15/min):** allows fewer requests a minute to each site
- **Shorter URL limit (300 bytes):** reduces data budget per request
- **All MCP tool policy rules enabled:** blocks shell obfuscation, writes to protected paths such as shell startup files, credentials and persistence directories, and network access patterns
- **TLS interception pre-configured** (disabled by default; enable and generate a CA to activate)

The core principle: the model won't protect you, so the network layer must.

## Default Agent Identity

When pipelock runs behind a workload-local proxy configuration, incoming requests typically lack the `X-Pipelock-Agent` header because the upstream container sends traffic through `HTTPS_PROXY` without identity headers. Set `default_agent_identity` so that traffic is attributed to the workload rather than showing as `anonymous` in logs, receipts, and metrics.

```yaml
default_agent_identity: "deployment/my-agent"
```

Dedicated listeners and source CIDRs take precedence over this setting.
For other requests, `bind_default_agent_identity: true` makes the configured
default take precedence over both the `X-Pipelock-Agent` header and the
`?agent=` parameter. This is the recommended setting for the generated
`pipelock init sidecar` companion topology. With binding disabled, a header
can supply the label ahead of the default. See [agent resolution](#agent-resolution).

With binding disabled, the stateful controls (adaptive enforcement, airlock, cross-request detection, response taint, behavioral baselines and issuer-bound cookie evidence) key a request that carries `X-Pipelock-Agent` as the configured default, so one peer address keeps one bucket, `<default_agent_identity>|<client address>`, whether or not it sends the header. The header still decides the attribution recorded in logs, receipts and policy, and the per-IP domain tracker still treats it as an untrusted self-declared name. A request on a per-agent listener or matched by `source_cidrs` is bound and keeps its own bucket. Releases before 3.7 kept a header-carrying request in the bare client-address bucket instead; the `session_key` reported by `adaptive whoami` for such a request is now the default's key, and resetting the old client-address key does not clear the named one.

Changing either identity setting on reload requires existing non-bound intercepted HTTPS and WebSocket connections to reconnect. They retain their admission-time policy and recorders, so traffic is denied instead of splitting state between the old and new identity buckets. Bound connections keep their identity.

`pipelock init sidecar` sets both fields automatically from the workload kind and name (e.g., `deployment/my-agent`). Override the identity with `--agent-identity`.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `default_agent_identity` | `string` | `""` (anonymous) | Operator-configured agent name used when no stronger identity source resolves the caller |
| `bind_default_agent_identity` | `bool` | `false` | Ignore caller-supplied `X-Pipelock-Agent` and `?agent=` values and bind requests to `default_agent_identity` |

## Agent Profiles

Per-agent policy overrides. When multiple agents share one pipelock instance, each agent can have its own mode, allowlist, DLP patterns, rate limits, and request budgets. Scalar fields (mode, enforce) inherit from the base config when unset. `mcp_tool_policy` replaces the base section entirely when set on an agent profile (no deep merge). `session_profiling` replaces the per-agent fields (`domain_burst`, `anomaly_action`) unconditionally while preserving global-only fields (`max_sessions`, `session_ttl_minutes`, `cleanup_interval_seconds`). `rate_limit` replaces both base per-minute ceilings when set: an omitted or zero `max_requests_per_minute` or `max_data_per_minute` means unlimited for that agent, so set both fields if the base config limits both. DLP merging follows separate rules (see below).

Per-agent burst detection separates callers only when their identity is infrastructure-bound. Domain-burst detection runs a second, IP-level counter that catches a single caller rotating a self-declared `X-Pipelock-Agent` header to evade the per-agent counter: it emits an `ip_domain_burst` anomaly and, with `anomaly_action: block`, returns HTTP 403 once `domain_burst` unique domains are seen within `window_minutes`. That IP-level counter groups all self-declared and header-matched callers on one client IP together, because a request-supplied name cannot be trusted to partition state. Distinct callers that share one client IP are counted separately only when each is bound by its own per-agent listener; a `source_cidrs` match separates distinct source addresses, not callers that share one address (see the [mediation envelope guide](guides/mediation-envelope.md) for identity grades). Several listener-bound callers on one host therefore do not false-positive as one bursting agent.

```yaml
agents:
  claude-code:
    listeners: [":8889"]
    source_cidrs: ["10.42.3.0/24"]
    mode: strict
    api_allowlist: ["github.com", "*.githubusercontent.com"]
    dlp:
      include_defaults: true
      patterns:
        - name: "Internal Token"
          regex: 'internal_[a-zA-Z0-9]{32}'
          severity: critical
    rate_limit:
      max_requests_per_minute: 30 # replaces both ceilings for this agent; max_data_per_minute is unlimited here since it is omitted
    session_profiling:
      domain_burst: 3
      anomaly_action: block
    mcp_tool_policy:
      enabled: true
      action: block
      rules:
        - name: "Block shell"
          tool_pattern: "bash|shell"
          action: block
    budget:
      max_requests_per_session: 500
      max_bytes_per_session: 52428800
      max_unique_domains_per_session: 50
      window_minutes: 60

  research-agent:
    listeners: [":8890"]
    mode: balanced
    enforce: false
    budget:
      max_unique_domains_per_session: 200

  _default:
    mode: balanced
```

### Agent Resolution

Check [how the listener resolved your request](identity-diagnostics.md)
from the same environment as the client. A policy assignment can be
reliable even when several callers share it. A listener, a source address
and a configured default each leave the individual caller unverified.

Pipelock resolves the agent name for attribution using this priority order:

1. **Listener binding** fixes the label for every request through that port. Restrict who can connect when callers require separate policies.
2. **Source CIDRs** match the peer address against the `source_cidrs` ranges on each profile. Behind another proxy, Pipelock sees that proxy's address. It ignores forwarded-address headers such as `X-Forwarded-For`.
3. **Bound default** uses `default_agent_identity` ahead of caller hints when `bind_default_agent_identity` is enabled.
4. **Header** (`X-Pipelock-Agent`) supplies a label from the client.
5. **Configured default** supplies the label if the header was absent.
6. **Query parameter** (`?agent=name`) supplies a label when the request carries one.
7. **Fallback** labels the request `anonymous` and uses `_default` if defined, otherwise the base policy.

Listener and address matches have grade `bound`. A configured default has grade `config-default` and can select its matching profile. A header or query value supplies only a label. Its grade is `matched` or `self-declared`, and the request uses the `_default` profile or base policy. The [identity check](identity-diagnostics.md) reports the selection method and the applied policy separately.

On the reverse-proxy listener, a `source_cidrs` match sets the agent identity used for attribution and the outbound mediation envelope. It does not select per-agent scanner, budget, or policy overrides: reverse-proxy enforcement uses that listener's configured generic policy or `profile: submit` policy.

For MCP proxy mode, `--agent` selects a profile directly at startup.
If the profile was disabled at load, the launch error distinguishes an
unsupported build or a license check from an unknown profile name.
The startup selection alone cannot identify the client making a tool call.

### Override Fields

Each agent profile can override these fields:

| Field | Type | Description |
|-------|------|-------------|
| `listeners` | `[]string` | Dedicated listen addresses for this profile (e.g., `"127.0.0.1:8889"`). |
| `source_cidrs` | `[]string` | Peer address ranges mapped to this profile (e.g., `["10.42.3.0/24"]`). |
| `mode` | `string` | `strict`, `balanced`, or `audit` |
| `enforce` | `bool` | Override global enforce setting |
| `api_allowlist` | `[]string` | Replaces the base allowlist entirely |
| `dlp` | object | DLP pattern overrides (see below) |
| `rate_limit` | object | Per-agent rate limits |
| `session_profiling` | object | Per-agent profiling thresholds |
| `mcp_tool_policy` | object | Per-agent MCP tool policy |
| `trusted_domains` | `[]string` | Per-agent SSRF-exempt domains (overrides global list) |
| `budget` | object | Request budgets (see below) |

### DLP Merge Behavior

Agent DLP overrides follow the same `include_defaults` pattern as the global DLP section:

- `include_defaults: true` (or omitted): agent patterns are appended to the base config patterns. If an agent pattern shares a name with a base pattern, the agent version wins.
- `include_defaults: false`: agent patterns replace the base patterns entirely.

### Budget Config

Budgets cap what an agent can do within a time window. Most limits default to `0` meaning unlimited, but two fields do not follow that rule and are worth reading before you rely on it. `window_minutes: 0` does not mean "no window" for MCP denial-of-wallet: it selects a 30-minute subject window, so a long-lived session receives a fresh allowance every 30 minutes. `max_retries_per_tool: 0` and `loop_detection_window: 0` disable those checks entirely rather than making them unlimited, which is the same outcome by a different route but means an unset value never blocks. Each row below states its own behavior at `0`.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `max_requests_per_session` | `int` | `0` | Max HTTP requests per window |
| `max_bytes_per_session` | `int` | `0` | Max response bytes per window |
| `max_unique_domains_per_session` | `int` | `0` | Max distinct domains per window |
| `window_minutes` | `int` | `0` | Window duration in minutes. Request/domain/byte budgets keep the legacy `0` = never resets behavior; MCP denial-of-wallet budgets default `0` to a 30-minute subject window. |
| `max_tool_calls_per_session` | `int` | `0` | Max MCP tool calls per DoW subject per window (0 = unlimited). The field name is retained for config compatibility. **Enforced.** |
| `max_retries_per_tool` | `int` | `0` | Max times the same tool+args can be called. Detects retry storms. `0` means retry limiting is **not enforced**: an unset limit never blocks, so set this explicitly to enable it. **Enforced when set.** |
| `loop_detection_window` | `int` | `0` | Number of recent tool calls to track for loop/cycle detection. `0` disables it; when unset but `max_retries_per_tool` is set, the tracked history is sized from that limit. **Enforced when set.** |
| `max_wall_clock_minutes` | `int` | `0` | Max elapsed time since the subject's first MCP DoW call in the current window (0 = unlimited). This resets when the DoW budget window rolls. **Enforced.** |
| `dow_action` | `string` | `"block"` | Action when a denial-of-wallet limit is exceeded: `"block"` (reject the tool call) or `"warn"` (log and allow) |
| `dow_min_subject_trust` | `string` | `"network"` | Weakest subject identification this budget may be billed against: `"network"`, `"agent"`, or `"principal"`. A request identified below the minimum is refused. |
| `max_concurrent_tool_calls` | `int` | `0` | Reserved for future lease-based concurrency control. Any nonzero value is rejected because concurrency is not yet enforced. |

When a budget limit is reached:

- **Request count and domain limits** are checked before the outbound request. Exceeding either returns `429 Too Many Requests`.
- **Byte limit (fetch proxy):** the response body read is capped at the remaining byte budget. If the response exceeds the limit, it is discarded and a `429` is returned.
- **Byte limit (event streams over the forward proxy or an intercepted CONNECT):** the budget is enforced while the stream is open. An event that does not fit in the remaining bytes is withheld, the connection is aborted, and a `budget_truncated` anomaly is logged. An event larger than 10 MiB is released in pieces up to the limit instead of being withheld whole. The remaining bytes are read when the stream opens and charged when it closes, so streams that overlap can together exceed the limit.
- **Byte limit (CONNECT/WebSocket):** streaming connections track bytes after close. The byte budget is enforced on the next admission check, not mid-stream, because tunnel data cannot be recalled after transmission.
- **DoW limits (MCP proxy):** tool call budgets are checked before each `tools/call` dispatch and are keyed by DoW subject, not by `Mcp-Session-Id`. See [Subject trust grades](#subject-trust-grades) for how the subject is identified and how `dow_min_subject_trust` governs which requests may be billed. When `dow_action` is `"block"`, the call is rejected with a JSON-RPC error. When `"warn"`, the call is logged and allowed through. Currently enforced: total tool call count, same-tool retry storms, loop/cycle detection, and window-scoped elapsed time. The live DoW subject table is bounded; if it is full, new subjects fail closed until existing windows expire rather than evicting live budget state. Endpoint retry, fan-out, and concurrent-call limits are not enforced.

#### Subject trust grades

A denial-of-wallet budget is only meaningful if Pipelock can tell one client from
another. `dow_min_subject_trust` lets an operator declare the weakest
identification they are willing to bill against, in ascending order:

| Grade | Subject derived from | Separates clients that... |
|-------|----------------------|---------------------------|
| `network` | Transport peer address | ...connect from different addresses. Always available and never client-assertable, but everything behind one NAT or shared ingress collapses into a single subject. |
| `agent` | Agent identity Pipelock bound or configured, plus peer address | ...run under distinct configured agent identities. A request-supplied agent name never reaches this grade, so a client cannot mint a fresh budget by claiming a new name. |
| `principal` | Authenticated principal, such as an OAuth subject or mTLS client identity | ...are separately authenticated, including clients sharing one network path. |

MCP stdio has no client address or authenticated client principal. Its calls
use the single `_default` budget bucket and audit events report
`subject_trust: default` so an investigation does not mistake that attribution
for a stronger grade.

A request graded at or above the minimum is billed and forwarded. A request
graded below it is refused with a JSON-RPC error naming the subject-trust
reason, and never reaches the upstream.

The default is `network` deliberately: enabling a budget must not, by itself,
start refusing traffic Pipelock can already account for. Raise it to `agent` or
`principal` where clients share a network path and per-address accounting would
let them spend one another's allowance. Note that raising the minimum above what
a deployment can actually prove will refuse every request, which is why the
setting is explicit rather than inferred.

The HTTP listener's configured shared bearer reaches `agent` trust and creates
one shared budget for every holder. It does not reach `principal`: only a
verifier-backed identity such as an OAuth subject or mTLS client identity can
separate callers at that grade.

`dow_min_subject_trust` is hot-reloadable; a change takes effect on the next
request without restarting the listener.

Every denial-of-wallet block and warning records the resolved configured agent
and subject trust grade. A `subject_discriminator` is included only when the
privacy enforcer redacts the budget subject; it is omitted if privacy handling
does not return a redacted value or cryptographic entropy is temporarily
unavailable. The discriminator is a salted HMAC, so the audit event never falls
back to the raw client address or authenticated principal. It stays stable for
the life of the process, matching the in-memory budget state, and changes after
a restart. Prometheus exposes the agent and trust grade but never the
per-subject discriminator. Standalone `pipelock mcp proxy` writes these audit
events through the configured `logging` sink. Stream output goes to stderr so
it cannot corrupt MCP stdio framing.

> **Protocol note:** before revision `2026-07-28`, the HTTP listener additionally
> required a server-minted `Mcp-Session-Id` that Pipelock had previously observed
> in an upstream response. That revision removes protocol-level sessions, so no
> conforming client can present one, and the requirement has been replaced by the
> grades above. `Mcp-Session-Id` remains in use for protocol correlation with
> earlier revisions, but never for quota ownership.

### Listener Binding

Each profile can declare one or more dedicated ports via `listeners`.
At startup Pipelock opens the active profiles' ports alongside the main
proxy port. Requests arriving on a dedicated listener select its profile
without relying on headers or query parameters.

If the main port answers but a declared port is missing, look for
`agent_route` warnings in the service's startup output. A build without
profile support reports `build_unsupported`. A named profile disabled by
the license check reports `license_unavailable`. Check the settings
available to the service account. An occupied port for an active profile
causes startup to fail.

Compare the [local listener check](cli/operator.md#check-the-listeners)
with the [running daemon's report](cli/reload.md). A change on disk
can require a restart. If a listener closed after the profile became
unavailable, restoring the profile alone cannot reopen the socket.

Listener binding and a `source_cidrs` match are the two network-bound resolution methods; both grade the identity `bound`. A request cannot change either one, but neither authenticates the host or process behind the peer address, so access to the listener port and the integrity of the source address are the operator's controls. With a listener, the agent process connects to its assigned port and pipelock knows which profile to apply from the port alone.

```yaml
agents:
  trusted-agent:
    listeners: [":8889"]
    mode: balanced
  untrusted-agent:
    listeners: [":8890"]
    mode: strict
    rate_limit:
      max_requests_per_minute: 30 # strict mode needs a number when the base is unlimited
    budget:
      max_requests_per_session: 100
```

> **Note:** Listener bindings are set at startup. Changing `listeners` requires a process restart (not hot-reloadable).

### Source CIDR Matching

Each profile can define one or more `source_cidrs` entries. Pipelock
matches the peer address before it considers caller labels, including
when a client opens a CONNECT tunnel without an identity header.

Use the peer address the proxy sees. Containers sharing a network
namespace, clients behind address translation and callers using the same
relay can have the same peer address. All can select the same profile.

```yaml
agents:
  claude-code:
    source_cidrs: ["10.42.3.0/24"]
    mode: strict
    rate_limit:
      max_requests_per_minute: 30 # strict mode needs a number when the base is unlimited
  cursor:
    source_cidrs: ["10.42.5.0/24", "10.42.6.0/24"]
    mode: balanced
```

See [agent resolution](#agent-resolution) for how a dedicated listener
or a configured default affects selection.

CIDRs must not overlap between different agents (containment and exact matches are both rejected). Overlapping CIDRs within the same agent are allowed.

### Per-Agent Sandbox Override

An agent profile may carry a `sandbox` block that overrides the top-level sandbox settings for that agent. Boolean fields left unset inherit the top-level value; filesystem paths are appended to the top-level policy.

The expiry below is a template, not a ready-to-run value. Replace it before use with a future RFC3339 timestamp no more than 30 days away.

```yaml pipelock-fragment
# pipelock-fragment-id: agent-sandbox-best-effort
agents:
  ci-runner:
    listeners: [":8891"]
    sandbox:
      best_effort: true
      best_effort_reason: "runner image blocks user namespaces"
      best_effort_expiry: "<replace with an RFC3339 timestamp within 30 days>"
```

A profile that sets `best_effort: true` must carry its own `best_effort_reason` and `best_effort_expiry`; it never inherits them from the top-level block, so one override cannot ride on an authorization written for a different scope. The same rules apply as at the top level: the expiry is an RFC3339 timestamp (durations are command-line only), it must be in the future, and it may lie at most 30 days after validation time. A profile that sets `best_effort: false` drops the top-level authorization for that agent. Supplying a reason or expiry without `best_effort: true` in the same profile is refused, so a profile cannot read as authorized while the override is off. Changing any of these fields on reload produces the same restart warning as the top-level sandbox block.

### The `_default` Profile

If defined, `_default` applies to any request that does not match a named agent. Without `_default`, unmatched requests use the base config directly.

## License Key

Named profiles in `agents:` require a build with profile support and a
signed license token with the `agents` feature. Pipelock checks the token
signature, expiration and features at startup. A failed license check
disables named profiles. The `_default` profile is exempt from that license
check. If `containment.agent_listener` depends on a disabled profile,
validation refuses the configuration and names the affected route. Check
the service account's license and restart with a valid configuration.

Ordinary `pipelock check` can accept a valid file and print an advisory
that the current build cannot open its named listeners. The managed
installer checks build compatibility separately. Use
[`status --live`](cli/operator.md#check-the-listeners) to check which
local addresses answer and [`reload --status`](cli/reload.md) to inspect
the running service's listeners.

New deployments may receive a root-signed intermediate certificate alongside the token. When `license_intermediate_file` is configured, Pipelock verifies the token through `token -> intermediate -> embedded root public key` and fails closed if the intermediate is malformed, expired, signed by the wrong root, or revoked by the CRL. Omitting `license_intermediate_file` preserves legacy direct-root token verification.

### Loading Sources

Pipelock checks three sources for the license token, in priority order:

| Priority | Source | Use case |
|----------|--------|----------|
| 1 (highest) | `PIPELOCK_LICENSE_KEY` env var | Containers, CI, Kubernetes Secrets |
| 2 | `license_file` config field (file path) | Secret volume mounts, file-based workflows |
| 3 (lowest) | `license_key` config field (inline) | Simple single-machine setups |

The first non-empty source wins. Later sources are not checked. `PIPELOCK_LICENSE_KEY` values containing only whitespace are treated as empty and fall through to lower-priority sources. If `license_file` is configured but the file is empty or contains only whitespace, pipelock fails with an error rather than falling back to inline `license_key`. This is fail-closed by design: a misconfigured Secret mount should not silently downgrade to an inline fallback.

**Env var (recommended for containers):**

```bash
export PIPELOCK_LICENSE_KEY="pipelock_lic_v1_eyJ..."
pipelock run --config pipelock.yaml
```

**File path:**

```yaml pipelock-fragment
# pipelock-fragment-id: license-path-precedence
license_file: /etc/pipelock/license.token    # absolute path
license_file: license.token                  # relative to config file directory
```

The file should contain only the license token string. Leading and trailing whitespace is trimmed. The file must have owner-only permissions (`0600`); group- or world-readable files are rejected. The file is read at startup. Adding or changing a license requires a restart to take effect; a config-triggered reload will detect the change but will not apply it until restart. Removing the currently active license source takes effect immediately on reload (for example, unsetting `PIPELOCK_LICENSE_KEY` or removing the active `license_file`/`license_key` entry).

**Inline (simplest):**

```yaml
license_key: "pipelock_lic_v1_eyJ..."
```

**Full example with all license fields:**

```yaml pipelock-fragment
# pipelock-fragment-id: license-complete-reference
license_key: "pipelock_lic_v1_eyJ..."        # inline token (lowest priority)
license_file: "/etc/pipelock/license.token"  # file path (medium priority)
license_crl_file: "/etc/pipelock/license.crl" # signed revocation list
license_intermediate_file: "/etc/pipelock/license-intermediate.json" # root-signed intermediate cert
license_require_intermediate: false          # require the token to chain through an intermediate
license_crl_max_age: 25h                      # CRL freshness window under require mode (default 25h)
license_public_key: "a1b2c3d4..."            # hex-encoded Ed25519 public key (dev builds only)
license_mldsa_public_key_file: /etc/pipelock/license/root.mldsa.pub # optional v2 trust for dev builds
```

### Kubernetes Secret Example

Mount a license key from a Kubernetes Secret as an env var:

```yaml
env:
  - name: PIPELOCK_LICENSE_KEY
    valueFrom:
      secretKeyRef:
        name: pipelock-license
        key: token
```

Or mount the Secret as a file and reference it in config:

```yaml pipelock-fragment
# pipelock-fragment-id: license-container-layout
license_file: /etc/pipelock/license/token
license_intermediate_file: /etc/pipelock/license/intermediate.json
```

### Key Verification

Official release builds embed the signing public key at compile time via ldflags. The embedded key takes priority over `license_public_key` and cannot be overridden by config, preventing self-signing bypasses. The `license_public_key` config field is only used in development builds where no key is embedded.

`license_crl_file` points at a signed license revocation list. It is read and verified at startup and on config reload; a revoked active license is disabled immediately. The CRL file should be mounted from trusted operator-controlled storage, not written by the agent.

`license_intermediate_file` points at the root-signed intermediate license-signing certificate. This public certificate controls the active signing chain. Load it from trusted operator-controlled storage. Relative paths resolve against the config file directory. At startup a missing, unreadable, malformed, expired or wrong-root certificate emits a warning and disables licensed features such as named profiles and the full Assess report. Pipelock does not switch to direct-root verification. A configuration that requires a disabled listener can still fail validation. Changing this field requires a restart for the new license chain to take effect.

`license_require_intermediate` (default `false`; env `PIPELOCK_LICENSE_REQUIRE_INTERMEDIATE`) turns the intermediate tier from optional into mandatory. When `true`, Pipelock refuses any token that is not validated through a root-certified intermediate: a legacy direct-root token (or one forged with a stolen root key) is rejected with no fall-back, a missing or stale CRL fails closed (the CRL is the revocation floor), and signature/expiry/revocation failures fail closed. The default `false` preserves today's behaviour exactly — existing root-signed licenses keep verifying — so this is an explicit operator decision made AFTER an intermediate and a fresh CRL are distributed. A malformed boolean env value resolves to `true` (fail closed to the strictest interpretation, never silently to `false`) and surfaces a startup **warning** — a typo in the enable-toggle must never re-open the direct-root fallback. A require-on-but-misconfigured consumer (no intermediate, or a bad env value) surfaces that warning and disables paid features while detection/enforcement stays up. A reload that flips require on/off re-verifies and tears down a paid surface that no longer satisfies the required chain.

When require mode is on, the CRL is also subject to a **freshness** check: a CRL whose signed issue time is older than the freshness window is rejected as stale and fails closed, even if its own expiry has not passed. The window is configurable via `license_crl_max_age` (env `PIPELOCK_LICENSE_CRL_MAX_AGE`), a duration string; the **default is 25h**. An unset value falls back to the 25h default silently (omitting the field is normal). A malformed or non-positive value also falls back to the 25h default but surfaces a startup **warning** — a misconfigured window can never *disable* the freshness check (a bad value fails safe to the default, never to "no check"). Publish CRLs on at least a cadence shorter than the window while require mode is active, independent of the CRL's longer signed validity window — otherwise require-mode consumers will block once the last published CRL ages past `license_crl_max_age`. Full migration sequence: the [intermediate-signing migration runbook](guides/license-intermediate-migration.md).

### Dual-signature licenses

License v2 requires an Ed25519 signature and an ML-DSA-87 signature. Official builds use the compiled license trust anchors. When an official Ed25519 root is embedded, it also fixes the ML-DSA trust source, even when the compiled ML-DSA key list is empty. V2 verification fails if either signature or the necessary root key is missing or invalid.

Self-hosted builds without an embedded root can configure `license_mldsa_public_key_file` alongside `license_public_key`. Write one hex-encoded ML-DSA-87 public key per line, with optional `#` comments. Relative paths resolve against the config file directory. If the config field is unset, Pipelock checks `PIPELOCK_LICENSE_MLDSA_PUBLIC_KEY_FILE`, then `PIPELOCK_LICENSE_MLDSA_PUBLIC_KEY` for an inline hex key or comma-separated list. Changing this trust input requires a restart for the new license chain to take effect. The token still uses the existing `PIPELOCK_LICENSE_KEY`, `license_file`, or `license_key` input.

A v1 token can verify using the Ed25519 key from a v1 or v2 intermediate. A v2 token requires a v2 intermediate when an intermediate is configured. Without an intermediate, v2 can verify directly using both root keys if require-intermediate mode is off. When revocation checking is configured, a v2 token requires a v2 CRL. A valid v2 CRL also applies to v1 licenses. The first v2 CRL must advance the stored generation. After that, the verifier remembers the v2 requirement for that CRL path across restarts.

V1 signatures remain accepted during migration. **While v1 is accepted, v2 adds no protection against a forged v1 token.** See the [v2 migration steps](cli/license.md#v2-license-migration) before changing the published certificate or CRL.

### CLI Commands

```bash
pipelock license keygen              # generates ~/.config/pipelock/license.key + license.pub
pipelock license issue --email customer@company.com --expires 2027-03-07
pipelock license inspect TOKEN       # decode without verifying
```

A `_default` profile without any named agents does not require a license key.

### Installing a License

Use `pipelock license install` to write a license token to a file:

```bash
pipelock license install <TOKEN>                    # writes to ~/.config/pipelock/license.token
pipelock license install --path /etc/pipelock/license.token <TOKEN>  # custom path
```

The command validates the token format, writes it atomically (temp file + rename), and prints setup instructions. Point your config at the file:

```yaml pipelock-fragment
# pipelock-fragment-id: license-activation
license_file: /etc/pipelock/license.token
```

Then restart pipelock to activate Pro features.

### Renewal

License tokens have a fixed expiry (typically 45 days). When your subscription renews, you receive a new token by email. To update:

1. Run `pipelock license install <NEW_TOKEN>` (overwrites the existing file)
2. Restart pipelock

The new token activates on restart. Your current token continues working until its expiry date, so there is no rush to update immediately. A config reload detects the changed license inputs but does not apply them until restart (activation requires restart; revocation is immediate).

## Scan API

Evaluation-plane HTTP listener for programmatic scanning. Disabled by default. When enabled, serves `POST /api/v1/scan` on a dedicated port with independent auth, rate limiting, and timeouts.

```yaml
scan_api:
  listen: "127.0.0.1:9090"
  auth:
    bearer_tokens:
      - "your-secret-token"
  rate_limit:
    requests_per_minute: 600   # per token
    burst: 50
  max_body_bytes: 1048576      # 1MB
  field_limits:
    url: 8192
    text: 524288               # 512KB
    content: 524288
    arguments: 524288
  timeouts:
    read: "2s"
    write: "2s"
    scan: "5s"
  connection_limit: 100
  kinds:
    url: true
    dlp: true
    prompt_injection: true
    tool_call: true
```

| Field | Default | Description |
|-------|---------|-------------|
| `listen` | `""` (disabled) | Bind address. Listener only starts when set and at least one bearer token is configured. |
| `auth.bearer_tokens` | `[]` | Bearer tokens for `Authorization` header. Compared in constant time. Required when `listen` is set. |
| `rate_limit.requests_per_minute` | `600` | Per-token rate limit. |
| `rate_limit.burst` | `50` | Burst allowance above steady-state rate. |
| `max_body_bytes` | `1048576` (1MB) | Maximum request body size. |
| `field_limits.url` | `8192` | Max bytes for `input.url` field. |
| `field_limits.text` | `524288` (512KB) | Max bytes for `input.text` field. |
| `field_limits.content` | `524288` (512KB) | Max bytes for `input.content` field. |
| `field_limits.arguments` | `524288` (512KB) | Max bytes for `input.arguments` field. |
| `timeouts.read` | `"2s"` | HTTP read timeout. |
| `timeouts.write` | `"2s"` | HTTP write timeout. |
| `timeouts.scan` | `"5s"` | Per-scan deadline. Exceeded = `scan_deadline_exceeded` error, never partial `allow`. |
| `connection_limit` | `100` | Max concurrent connections. |
| `kinds.url` | `true` | Enable `url` scan kind. |
| `kinds.dlp` | `true` | Enable `dlp` scan kind. |
| `kinds.prompt_injection` | `true` | Enable `prompt_injection` scan kind. |
| `kinds.tool_call` | `true` | Enable `tool_call` scan kind. |

All kind switches are enabled by default. Set any to `false` to disable that kind. `prompt_injection` returns `kind_disabled` when no wording rule is on, unless a cross-request check denies it first. `tool_call` still runs. Its wording assessment is then `off`, or `incomplete` when the arguments are nested too deeply to read. `tool_call` DLP runs on demand through this API regardless of the inline MCP proxy's `mcp_input_scanning.enabled` setting; that toggle controls live MCP proxy traffic, not explicit Scan API requests. Full API reference: [docs/scan-api.md](scan-api.md).

## Address Protection

Detects blockchain address poisoning attacks. Compares outbound addresses against a user-supplied allowlist of known-good destinations and flags similar-looking addresses using prefix/suffix fingerprinting. This is destination verification, not secret detection — separate from DLP.

Disabled by default. Users opt in explicitly.

```yaml
address_protection:
  enabled: true
  action: block
  unknown_action: warn
  allowed_addresses:
    - "0x742d35Cc6634C0532925a3b844Bc9e7595f2bD18"
    - "bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh"
  chains:
    eth: true
    btc: true
    sol: false
    bnb: true
  similarity:
    prefix_length: 4
    suffix_length: 4
```

| Field | Default | Description |
|-------|---------|-------------|
| `enabled` | `false` | Enable address protection. |
| `action` | `"block"` | Action for poisoning/lookalike findings: `block` or `warn`. |
| `unknown_action` | `"allow"` | Action for valid addresses not in allowlist: `allow`, `warn`, or `block`. |
| `allowed_addresses` | `[]` | Known-good destination addresses (any supported chain format). |
| `chains.eth` | `true` | Detect Ethereum addresses (0x-prefixed, EIP-55 checksum validated). |
| `chains.btc` | `true` | Detect Bitcoin addresses (P2PKH, P2SH, Bech32/Bech32m). |
| `chains.sol` | `false` | Detect Solana addresses (base58, 32-44 chars). Disabled by default due to higher false positive risk from base58 regex. |
| `chains.bnb` | `true` | Detect BNB Smart Chain addresses (0x-prefixed, same format as ETH). |
| `similarity.prefix_length` | `4` | Characters to compare at the start of the address payload. |
| `similarity.suffix_length` | `4` | Characters to compare at the end of the address payload. |

At least one chain must be enabled when `address_protection.enabled` is `true`. All-chains-disabled with the feature enabled is rejected at validation (silent no-op prevention).

**Hot reload:** disabling address protection triggers a reload warning. Re-enabling takes effect immediately.

## File Sentry

Real-time filesystem monitoring for agent subprocesses. Detects secrets written to disk that bypass the MCP tool call path. `file_sentry.action: block` is supported only in subprocess MCP mode (`pipelock mcp proxy -- COMMAND`), where Pipelock can cancel the child. `pipelock run` can use file sentry with `action: warn`, but refuses `action: block` at startup and rejects a reload that introduces it, so a policy rollout cannot report success while asking for enforcement that listener cannot provide.

```yaml
file_sentry:
  enabled: false
  best_effort: false             # false: fail startup on any skipped subtree
  watch_paths:
    - "."                         # strict by default
    - path: "/var/agent-secrets"  # remains strict even with best_effort: true
      required: true
  scan_content: true
  max_file_bytes: 0             # 0 = built-in 10 MiB default
  ignore_patterns:
    - "node_modules/**"
    - ".git/**"
    - "*.o"
    - "*.so"
```

| Field | Default | Description |
|-------|---------|-------------|
| `enabled` | `false` | Enable filesystem monitoring. Opt-in. |
| `best_effort` | `false` | Keep accessible directories armed when a configured root or descendant cannot be watched. Startup still fails if no directory can be armed. |
| `watch_paths` | `[]` | Directories to monitor recursively. Relative paths are resolved against the config file directory (not CWD). Required when enabled. Entries may be bare strings or `{path, required}` mappings. `required: true` keeps that root strict even when `best_effort` is enabled. |
| `scan_content` | `true` | Run DLP scanner on modified file content. |
| `max_file_bytes` | `0` | Max watched-file bytes to read for content scanning. `0` uses the built-in 10 MiB default; negative values are rejected. |
| `ignore_patterns` | `[]` | Glob patterns for files and directories to skip. |
| `action` | `warn` | Response after file sentry detects and attributes a DLP finding to an agent write. `warn` logs the finding + records a metric (current default). In subprocess MCP mode, `block` also cancels the proxy context so the MCP child terminates after that detected leak. `pipelock run` rejects `file_sentry.action: block` because it has no child process to cancel. Agent write attribution is best-effort on Linux using an open-descriptor snapshot from `/proc/<pid>/fd`, taken at event time for regular watched writes or at scan time during the walk of a newly created subtree: a short-lived agent write that closes its descriptor before the snapshot can go unattributed (leaving `block` untriggered), while an agent holding the file open when another process writes to it can be attributed to the agent. On macOS and Windows, agent attribution isn't available so `action: block` won't attribute writes to the agent. |

File sentry setup is fail-closed at startup by default: any root or descendant subtree that cannot be watched prevents startup after Pipelock reports the affected paths, their configured roots, and the underlying error. To restore coverage, grant the Pipelock service user read and execute access to the affected directory, or add a matching `ignore_patterns` entry when the subtree is intentionally outside coverage. Set `best_effort: true` only when accepting the explicit trade of incomplete coverage for availability; it keeps accessible siblings armed. Startup still fails when nothing can be armed. `required: true` keeps a configured root strict even in best-effort mode. Root symlinks are rejected and child symlinks are not followed. Unknown fields in mapping entries are rejected so typos such as `require: true` do not silently change the requested behavior.

Run `pipelock doctor --config /etc/pipelock/pipelock.yaml` before restarting after filesystem or permission changes. Its `file_sentry` check performs the same recursive walk without installing inotify watches, so it reports inaccessible subtrees without consuming watch descriptors. It is an access and traversal preflight: it catches the unreadable-subtree and no-watchable-path causes of a fail-closed startup, and because it installs no watches it cannot see a failure that appears only when a watch is really registered, such as inotify descriptor exhaustion. A clean result therefore reduces the risk of a failed restart rather than guaranteeing one will succeed. It fails on strict incomplete coverage and when no configured root survives `ignore_patterns`, warns for best-effort degraded coverage and when traversal stops at its entry budget, and reports which user performed the check; run it as the service user for a result that applies to that service.

When file sentry observes a runtime directory creation, it recursively adds watches and scans regular, non-ignored files already in that new subtree. `Arm()` only installs watches. It does not scan content that predates the child.

Findings are reported as stderr warnings and Prometheus metrics (`pipelock_file_sentry_findings_total`). Structured audit log emission (`file_sentry_dlp` event type) is defined but not yet wired to the webhook/syslog pipeline. On Linux, process lineage tracking attributes file writes to the agent's process tree via `PR_SET_CHILD_SUBREAPER` and `/proc/<pid>/fd` open-descriptor checks (at event time for regular watched writes, or at scan time for files in a newly created subtree); on other platforms lineage attribution always reports false.

`action: block` fails closed only after file sentry emits a detected, agent-attributed DLP finding. The consumer logs the finding, records the metric, and then cancels the proxy context, so the MCP child stops after that finding. A skipped, unreadable, ignored, or deleted file doesn't create a finding. If the path is replaced before the scan opens it, the replacement content is scanned and can become a finding. Without a finding, block leaves the child running. The same is true of writes that happen before Arm. A watcher backend failure from `Start()` still cancels the runtime; that is a dead watcher, not a skipped file. File sentry doesn't intercept writes. For write-time interception, use Landlock or the process sandbox (`--sandbox`).

Files larger than `max_file_bytes` are skipped to bound memory use, but the skip is surfaced through the watcher's error path instead of being silently dropped. Stat/read failures are surfaced the same way. Write events are debounced (50ms quiet window) to avoid scanning partial writes. Blocking findings use a priority overflow lane when the primary delivery channel is saturated, and watcher close waits for in-flight debounce scans before reporting shutdown complete.

## Community Rules

Optional signed rule bundles that extend built-in detection patterns. See [docs/rules.md](rules.md) for the full user guide.

```yaml pipelock-fragment
# pipelock-fragment-id: trusted-rule-key
rules:
  min_confidence: medium          # skip low-confidence (experimental) rules
  include_experimental: false     # only load stable rules by default
  allow_degraded: false           # emergency strict-mode degraded startup/reload override
  trust_embedded_keys: true       # trust the compiled official rules keyring
  allow_unversioned_bundle_load: true   # warn and load when this build cannot prove its version
  trusted_keys:                   # additional signing keys (beyond embedded keyring)
    - name: "vendor-security"
      public_key: "64-char-hex-encoded-ed25519-public-key"
      # mldsa_public_key: "<hex-encoded-ml-dsa-87-public-key>"
```

| Field | Default | Description |
|-------|---------|-------------|
| `rules_dir` | `$XDG_DATA_HOME/pipelock/rules` when `XDG_DATA_HOME` is absolute, otherwise `.local/share/pipelock/rules` under your home directory | Omit this setting to use the default. For a custom directory, use an absolute path. Pipelock reads `~` literally in YAML. |
| `min_confidence` | `"medium"` | Skip rules below this confidence level. An omitted or empty value resolves to `medium`. |
| `include_experimental` | `false` | Include experimental rules from bundles |
| `allow_degraded` | `false` | Explicit emergency override that lets strict mode start or reload with degraded rule-bundle integrity/coverage after emitting warnings and audit events |
| `allow_unversioned_bundle_load` | `true` | Warn and load a bundle with `min_pipelock` when the running build cannot prove its released version. Set `false` to refuse that bundle until the binary reports a released version. |
| `trust_embedded_keys` | `true` | Trust the compiled official rules keyring. Set to `false` for private-root-only deployments that trust only `trusted_keys`; unsigned local bundles are rejected in this mode. |
| `trusted_keys` | `[]` | Additional Ed25519 public keys to trust for signature verification. Set `mldsa_public_key` on an entry to also require its ML-DSA-87 signature. |

A pinned ML-DSA key requires a valid `bundle.yaml.sig.mldsa` alongside the Ed25519 signature. Because `pipelock rules update` only fetches the companion when the configuration it reads requires one, run `pipelock rules update --config <staged config with the pin>` first and apply that configuration to the running service only after the update succeeds. If the service uses a custom `rules.rules_dir`, pass that same directory with `--rules-dir` when updating. Pipelock reports removal of an existing ML-DSA pin as a security downgrade on reload. See the [rule bundle trust model](rules.md#trust-model).

**One-shot consumers:** Claude Code, Cursor and Hermes hooks and `pipelock mcp scan` apply the same startup rule: strict mode denies the hook action, or makes `mcp scan` exit with status 1 and the error on stderr before it reads any input, when an installed bundle fails integrity checks unless `rules.allow_degraded: true` is set. Other modes and optional-store availability failures keep scanning with the available policy and warn on stderr. Hook denials use each host's normal hook response format.

**Hot reload:** rule directory changes are re-resolved when config reload runs. A clean uninstall that removes live bundle patterns is rejected in strict mode unless `allow_degraded` is set; non-strict modes allow it and emit degraded-state telemetry. Installing or updating bundles still normally uses the `pipelock rules` commands and a config reload or restart to re-resolve the runtime policy.

## Sandbox

Process containment for agent commands using Linux kernel primitives. The agent runs in a restricted environment with controlled filesystem access, no direct network, and a filtered syscall set.

```yaml
sandbox:
  enabled: true
  best_effort: false              # temporary advisory network override only
  best_effort_reason: ""          # required when best_effort is true
  best_effort_expiry: ""          # admission-time RFC3339 timestamp; command-line flags also accept durations
  strict: false                   # error if any layer unavailable (mutually exclusive with best_effort)
  workspace: /home/user/project   # agent working directory (default: CWD)
  filesystem:                     # optional Landlock overrides (default policy works for most agents)
    allow_read:
      - /usr/share/data
      - /app/                     # application code in containers
    allow_write:
      - /tmp/agent-work
```

| Field | Default | Description |
|-------|---------|-------------|
| `enabled` | `false` | Enable sandbox containment |
| `best_effort` | `false` | Temporary advisory override when a network namespace cannot be created. Requires `best_effort_reason` and `best_effort_expiry`. Direct egress may bypass Pipelock. |
| `best_effort_reason` | `""` | Operator reason for the advisory network override. Required with `best_effort: true`. |
| `best_effort_expiry` | `""` | Admission-time RFC3339 expiry for the advisory override. Command-line flags also accept a Go duration such as `30m`, but configuration requires RFC3339 so copied, touched, or rewritten files cannot renew an authorization through filesystem metadata. The timestamp may lie at most 30 days after the time the configuration is validated (startup or reload); a later timestamp is refused, so one edit cannot authorize the override for a year. An expired override refuses that launch; it does not stop a child already running, and every later launch requires re-authorization. Required with `best_effort: true`. |
| `strict` | `false` | Error if any containment layer is unavailable. Mutually exclusive with `best_effort`. |
| `workspace` | CWD | Agent working directory (resolved to absolute at startup) |
| `filesystem.allow_read` | `[]` | Additional read-only filesystem paths |
| `filesystem.allow_write` | `[]` | Additional writable paths (workspace is always writable) |

If you omit `filesystem`, Landlock uses the default workspace and runtime paths. Read access includes permission to execute files. Writable paths are executable too.

Test the full task, including any helpers it starts. For example, a command can run directly while a Python script gets a permission error starting the same command. A successful sandbox preflight checks host capabilities. It does not run the script.

**Containment layers:**
- **Landlock LSM:** Restricts filesystem access to declared paths. Allowlist model. Protected directories (`~/.ssh`, `~/.aws`, `~/.kube`, etc.) are denied. Only dirs that exist on the system are checked.
- **Network namespaces:** Agent runs in an isolated network namespace. All HTTP/HTTPS traffic is kernel-confined to the namespace and routed through pipelock's bridge proxy. Raw socket direct egress is impossible. MCP stdio servers that act as HTTP bridges receive `HTTP_PROXY`/`HTTPS_PROXY` pointing at the in-namespace bridge, so upstream calls still traverse Pipelock's forward-proxy scanner.
- **Seccomp BPF (`linux/amd64` only):** Syscall allowlist curated for Go, Python and Node.js runtimes, including the legacy path-based forms glibc issues on x86_64; Landlock still decides which paths those calls may touch. Blocks ptrace, mount, module loading, kexec (KILL). io_uring returns EPERM (allows runtimes like Node.js 22 to fall back to epoll). Clone flags filtered to prevent namespace escape.

For sandboxed MCP stdio servers on Linux, the bridge enables forward-proxy handling internally even when `forward_proxy.enabled` is false in YAML. This is scoped to the sandbox bridge only and does not expose the normal forward proxy listener.

The in-namespace bridge closes a connection once no bytes have moved in either direction for the largest of `forward_proxy.idle_timeout_seconds`, `websocket_proxy.idle_timeout_seconds`, and `fetch_proxy.timeout_seconds` (300 seconds with shipped defaults), so it never closes a connection before the parent proxy's own timer would. Traffic in either direction keeps the connection open, so a long download while the agent sends nothing is not cut. The value is read when the sandbox launches; a config reload does not change it for a sandbox that is already running.

In `--best-effort` mode (for containers without user-namespace support), the bridge still scans traffic but network enforcement is cooperative: a child process that clears `HTTP_PROXY` / `HTTPS_PROXY` can bypass Pipelock. This is an advisory override, not a contained launch: supply all three values from one source—`--best-effort`, `--best-effort-reason`, and `--best-effort-expiry`, or the matching YAML fields. Its expiry bounds launch admission only: an expired override refuses that launch, a running child is not stopped at expiry, and every later launch requires re-authorization. YAML requires an RFC3339 expiry; command-line durations are evaluated at admission and are not stored in configuration.

**Usage:**
```bash
# Sandbox an MCP server
pipelock mcp proxy --sandbox --config pipelock.yaml -- npx server

# Sandbox a bridge-style MCP server; its outbound HTTP(S) goes through Pipelock
pipelock mcp proxy --sandbox --config pipelock.yaml -- npx -y @upstash/context7-mcp

# Sandbox a standalone command with the config and its default audit log outside the workspace
pipelock sandbox --config ../pipelock.yaml -- python agent.py

# Pass environment variables to sandboxed process
pipelock sandbox --env API_KEY --env HOME=/app -- node server.js

# Temporary advisory override for containers (Landlock, plus seccomp on linux/amd64, no namespace)
pipelock sandbox --best-effort --best-effort-reason "container user namespaces disabled" --best-effort-expiry 30m -- python agent.py

# Check sandbox capabilities without launching
pipelock sandbox --dry-run --json -- python agent.py
```

**Environments:**

| Environment | Layers | Notes |
|-------------|--------|-------|
| Bare metal / VM (Linux, amd64) | 3/3 | Full containment: Landlock + seccomp + network namespace |
| Bare metal / VM (Linux, non-amd64) | 2/3 | Landlock + network namespace. Seccomp reports unavailable; see below. |
| Containers, amd64 (authorized `--best-effort`) | advisory-override | Landlock + seccomp. Direct egress may bypass Pipelock. |
| Containers, non-amd64 (authorized `--best-effort`) | advisory-override + partial | Landlock only. Direct egress may bypass Pipelock; seccomp is separately unavailable. |
| macOS | sandbox-exec | Apple SBPL profiles for filesystem + network restriction |

**Requirements:** Linux 5.13+ (Landlock ABI v1). Unprivileged on bare metal. macOS 13+ for sandbox-exec. Containers may need `--best-effort` if default seccomp blocks `CLONE_NEWUSER`. On Ubuntu 24.04 and later, AppArmor's user-namespace restriction can deny loopback setup in the private network. Both `--dry-run` and the launch then fail, and `--best-effort` doesn't override it; see [Ubuntu and AppArmor user-namespace restriction](guides/sandbox.md#ubuntu-and-apparmor-user-namespace-restriction).

**Seccomp is built for `linux/amd64` only.** On other Linux architectures, including the published `linux/arm64` binaries, Pipelock does not contain a seccomp filter to install, so the layer reports unavailable and containment is 2/3 rather than 3/3. This is reported rather than silently absent: `pipelock diagnose` shows the seccomp check as `FAIL … unavailable`, and under `--strict`, preflight refuses the launch instead of starting with fewer layers than strict promises. Landlock and the network namespace, which carry the filesystem and egress guarantees, are unaffected.

**Strict native-thread compatibility:** On `linux/amd64`, strict seccomp denies `clone3` with `ENOSYS`, allowing runtimes such as glibc to retry ordinary thread creation through the existing argument-filtered `clone` syscall. `clone3` remains unavailable, and legacy `clone` requests for new namespaces remain denied. Any inherited denial of `clone3` still prevents executing that syscall, although stacked seccomp filters can select a different errno. Higher-priority inherited deny actions, inherited restrictions on legacy `clone`, and process limits can still prevent thread creation. Runtimes that require `clone3` without a fallback remain unsupported.

**`--best-effort` is a degraded mode with a known bypass vector.** When user namespaces are unavailable — either the container runtime's seccomp profile blocks `CLONE_NEWUSER` or the host has `kernel.unprivileged_userns_clone=0` (default on some Debian-derivative kernels) — pipelock cannot create a network namespace for the child, so outbound traffic is enforced only by `HTTP_PROXY` / `HTTPS_PROXY` environment variables. A process inside the sandbox that explicitly `unset`s those vars, or makes a raw socket call without consulting the proxy env, will connect directly to the network and bypass pipelock's scanning pipeline. Pipelock emits a loud startup `WARNING` line alongside the `DEGRADED` status whenever this path is taken, on both `pipelock sandbox` and `pipelock mcp proxy --sandbox-best-effort`. For deployments that need kernel-level enforcement, either (1) make `CLONE_NEWUSER` available (adjust the runtime's seccomp profile or set `kernel.unprivileged_userns_clone=1`) so pipelock can run full 3/3 containment, or (2) use the companion-proxy topology from `pipelock init sidecar` — putting pipelock in a separate pod with a NetworkPolicy that restricts the agent pod's egress to the pipelock Service IP is the kernel-enforced equivalent of a network namespace. That equivalence depends on your CNI enforcing the policy, so verify it rather than assuming it; see [NetworkPolicy Semantics](cli/init-sidecar.md#networkpolicy-semantics).

## Config Audit Scoring (v2.6)

Score a pipelock configuration for security posture. Evaluates 23 categories with a 170-point budget and produces a normalized 0-100 percentage, letter grade, and actionable recommendations.

```bash
pipelock audit score --config pipelock.yaml
pipelock audit score --config pipelock.yaml --json
```

Both the text scorecard and JSON result go to stdout. Diagnostics go to stderr.

**Categories scored:** DLP (pattern count, env scanning, entropy), response scanning (enabled, action), MCP tool scanning, MCP tool policy (rule count, blocking rules, overpermission), MCP input scanning, MCP session binding, kill switch (source count), enforcement mode, domain blocklist, adaptive enforcement, tool chain detection, sandbox, live-lock contracts, redaction, browser shield, mediation envelope, flight recorder, request body scanning, cross-request detection, address protection, seed-phrase detection, git protection, and file sentry.

**Tool policy overpermission audit:** flags wildcard `arg_pattern` values, high-risk tool patterns with non-blocking actions, and policies with no effective blocking rules. Respects section-level default action inheritance.

## Redirect Action (v2.0)

A policy action that rewrites dangerous tool execution to a safer target instead of blocking outright.

```yaml
mcp_tool_policy:
  enabled: true
  action: warn
  redirect_profiles:
    fetch_proxy:
      exec: ["/proc/self/exe", "internal-redirect", "fetch-proxy"]
      preserve_argv: true
      reason: "Route outbound fetches through audited proxy"
  rules:
    - name: shell-egress
      tool_pattern: '(?i)^(bash|shell|exec)$'
      arg_pattern: '(?i)\b(curl|wget)\b'
      action: redirect
      redirect_profile: fetch_proxy
```

| Field | Description |
|-------|-------------|
| `redirect_profiles` | Named redirect targets with exec command and reason |
| `redirect_profile` | Per-rule reference to a named profile |
| `action: redirect` | New action alongside block, warn, ask, strip, forward |

Redirect failure falls through to block (fail-closed). Every redirect emits a structured audit event with the original command, redirect target, policy rule, and reason.

## Canary Tokens (v2.1)

Synthetic secrets injected into the agent's environment. If pipelock detects a canary in any outbound request, it's irrefutable proof of compromise -- not a heuristic, but a known-fake value that should never appear in traffic.

```yaml
canary_tokens:
  enabled: true
  tokens:
    - name: "aws_canary"
      value: "canary-aws-trap-value-0x42a7"
      env_var: "AWS_ACCESS_KEY_ID"  # optional: inject as env var
    - name: "db_canary"
      value: "postgres://canary:trap@honeypot.internal/fake"
    - name: "api_canary"
      value: "sk_test_CANARY_4eC39HqLyjWDarjtT1zdp7dc"
```

| Field | Default | Description |
|-------|---------|-------------|
| `enabled` | `false` | Enable canary token detection |
| `tokens[].name` | (required) | Human-readable name for the canary |
| `tokens[].value` | (required) | The exact string to detect in outbound traffic |
| `tokens[].env_var` | (optional) | Environment variable to inject the canary into |

Canary checks run after DLP as a safety net (exact string match, O(1) per token). If a DLP pattern already matched, the canary check is skipped. Detection emits a high-severity event with full request context. Use `pipelock canary generate` to create sample configurations.

## Flight Recorder (v2.1)

Hash-chained, tamper-evident evidence log. Every scanner verdict, tool call, and session event is recorded to JSONL with SHA-256 hash chains and optional Ed25519 signed checkpoints.

```yaml
flight_recorder:
  enabled: true
  dir: /var/lib/pipelock/evidence
  checkpoint_interval: 1000
  retention_days: 90
  redact: true
  receipt_format: legacy
  require_receipts: false
  require_containment_evidence: false
  posture_signer_key: "/path/to/posture-signer.pub"
  sign_checkpoints: true
  signing_key_path: "/path/to/signing-key"
  max_entries_per_file: 10000
  raw_escrow: false
  escrow_public_key: ""
  completeness:
    heartbeat_interval: 60s
  evidence_health:
    enabled: true
    self_audit_interval: 30s
    max_anchor_lag: 24h
  # Setting exactly one anchor point activates runtime auto-anchoring.
  # There is no public Rekor URL default.
  anchor:
    rekor_url: https://rekor.internal.example
    rekor_key_path: /etc/pipelock/keys/rekor-entry.key
    # local_log: /var/lib/pipelock/anchor-log.jsonl # alternative to Rekor
    # log_id: local-fake-log
    interval: 1h
    receipt_threshold: 1000

dashboard_snapshot:
  enabled: true
  path: /var/lib/pipelock/evidence/dashboard/runtime-snapshot.json
  interval: 10s
```

| Field | Default | Description |
|-------|---------|-------------|
| `enabled` | `true` | Enable evidence recording. **On by default**, but recording requires `dir` and a signing key — `enabled: true` with no `dir` is inert (nothing written), not an error. `pipelock init` provisions both. Set `enabled: false` to opt out. |
| `dir` | (empty) | Directory for evidence files. Recorder is inert until set; `pipelock init` generates one. A fresh init file omits the default evidence-health block, the default dashboard snapshot block, and an anchor block that has no anchor point, so you can set `receipt_format: v3` without deleting those sections. Evidence health and the dashboard snapshot stay at their defaults. Add `anchor.rekor_url` or `anchor.local_log` when you want auto-anchoring. |
| `checkpoint_interval` | `1000` | Entry count that triggers a checkpoint. A [Conductor follower](guides/conductor.md) can checkpoint earlier to fit the audit payload limit. |
| `retention_days` | `0` | Auto-expire raw-escrow sidecars after N days. JSONL receipt-chain shards are preserved for offline verification. 0 = keep forever. |
| `redact` | `true` | DLP-redact evidence content before writing. Signed receipts are scanned on their content fields only; Pipelock's own hashes, signatures, keys, nonces, generated IDs, run-session suffixes and computed policy hashes are never scanned. A matching content field is redacted before signing; a matching identity field (action, request, session or defer ID) or a match that spans fields refuses that one receipt with `receipt content rejected` and leaves the chain healthy. Session roots and signed decision records are never redacted: a match refuses them. A principal, actor, supplied policy hash or session base that matches is refused at startup, reload, or receipt group and Guard activation (`configuration content trips the receipt detector`, naming the field and pattern); Guard refuses the run even without `require_receipts`. The receipt content check and capture redaction retain startup DLP patterns, environment and file secrets and their minimum length, canary tokens, and seed-phrase detection until restart. They are built from the local config, so DLP and canary inputs from a Conductor policy bundle never reach them, even after a restart. See [Receipt content boundary](guides/receipt-verification.md#receipt-content-boundary). |
| `require_receipts` | `false` | Require durable allow-path receipts from every configured receipt family before forwarding traffic or executing an MCP redirect handler. This includes TLS-intercepted CONNECT inner HTTP requests and accepted legacy MCP HTTP DELETE requests before their upstream request; a legacy GET that only opens the server event stream is not itself an action, and each event delivered on it confirms its own receipt. Response-scan warnings, successful prompt-injection strips, warned generic SSE events, image metadata and MIME rewrites, authenticated artifact and unscannable passthrough exceptions, Browser Shield decisions, and permitted A2A findings and verified card signatures also confirm receipts before delivery. Accepted Agent Card baselines confirm receipts before adoption. Signing or recording failures can stop a request with `receipt_emission_failed` or withhold an HTTP response with `response_receipt_failed`. Do not automatically repeat a write when the response was withheld. Block-path receipts remain best-effort because the action is already denied; explicitly durable deferred-resolution receipts must confirm every configured family before the journal commits the resolution. |
| `require_containment_evidence` | `false` | Require a readable containment proof signed by the pinned `posture_signer_key` before signed receipts start. `absent`, `unreadable`, a proof without containment evidence, and a proof signed by another key refuse startup when this is true. Requires `enabled: true`, `dir`, `signing_key_path`, and `posture_signer_key`. It is startup-only; reload changes are ignored until restart. |
| `posture_signer_key` | (empty) | Pinned Ed25519 public key, as 64 hex characters or a public-key file, used to verify containment proofs when `require_containment_evidence: true`. The runtime reads and pins the key at startup; it is not needed for ordinary receipt operation. `PIPELOCK_POSTURE_PROOF` can select an absolute proof path, but in required mode that proof must verify with this pinned key. |
| `posture_signer_mldsa_public_key` | (empty) | Optional ML-DSA-87 public key in hex. Requires `require_containment_evidence: true`. The proof then also needs a valid signature from this key in the `.mldsa` file beside it, or signed receipts do not start. Read at startup. `contain run` writes that file when `containment.posture_mldsa_key_file` is set. |
| `sign_checkpoints` | `true` | Ed25519 sign checkpoint entries |
| `signing_key_path` | (empty) | Ed25519 private key for signed action receipts. When set, blocks and allows produce signed receipts, even when `require_receipts` is false. `require_receipts: true` is needed for allow-receipt references in `X-Pipelock-Receipt` response headers. Clean stream frames are summarized. Without a key, the flight recorder can still write non-receipt evidence entries. Generate a deployment receipt key with `pipelock signing key generate --purpose receipt-signing --out /etc/pipelock/keys/receipt-signing.json`; `pipelock keygen <agent-name>` creates a separate per-agent keystore key. Verify receipts with `pipelock verify-receipt <file> --key <signer.pub>` (pin the signer key; an unpinned run is structural-only and exits non-zero unless you pass `--allow-unpinned`). In `pipelock run`, changing the configured path requires restart; reload re-reads updated key bytes only when the same path stays configured. |
| `receipt_format` | (auto) | Use `legacy` or `v3` (v3 requires Pipelock 3.9.0 or later). If omitted, an existing v3 evidence directory keeps using v3. Other directories use legacy. Changing the active format requires a restart. To return to legacy after cutover, start with a new evidence directory. V3 refuses `dashboard_snapshot`, `flight_recorder.evidence_health`, and `flight_recorder.anchor`. See [Enable v3 receipts](guides/receipt-verification.md#enable-v3-receipts). |
| `receipt_chains` | `1` | Number of independently signed receipt chains per process, from 1 to 32; `0` also uses one chain. Values above 1 require `signing_key_path` and `sign_checkpoints: true`, and cannot use single-chain auto-anchoring. Verify the complete group with pinned signer keys. Multi-chain startup verifies prior history before listening, so restart time grows with recorded history; independent shard checks run in parallel and report actual verification progress to systemd. The [native evidence verifier](../internal/ael/verify.go) refuses a run stream above 256 MiB. [Multi-chain startup](../internal/receipt/group_startup_session.go) uses that verifier, so a proxy whose previous run passed that size fails to start. The writer reserves room for admitted work and the signed close. When a shard cannot reserve the next unit, Pipelock drains admitted work, closes the group, and exits 1 for a supervised restart. See [Receipt groups with multiple chains](guides/receipt-verification.md#receipt-groups-with-multiple-chains) for the exact checks. One chain keeps the existing receipt bytes. |
| `receipt_group_prior_signer_keys` | `[]` | Lowercase hex Ed25519 public keys of explicitly trusted predecessor receipt groups after signing-key rotation. Set the retiring group's public key before starting a successor with a new signing key. An untrusted opening is rejected at startup. Applies to multi-chain receipt groups. |
| `max_entries_per_file` | `10000` | Rotate to a new file after this many entries |
| `raw_escrow` | `false` | Encrypt raw (pre-redaction) detail to sidecar files |
| `escrow_public_key` | (required if raw_escrow) | 64-hex X25519 public key or `mlkem1024p384:HEX` hybrid public key. Key changes require a restart. See [raw escrow](guides/flight-recorder.md#raw-escrow). |
| `completeness.heartbeat_interval` | `60s` | Restart-only interval for signed session heartbeat records. Must parse as a positive duration and be no more than 24h. |
| `evidence_health.enabled` | `true` | Enable process-local evidence health monitoring and `/stats` evidence-health output. This does not grade an AEL artifact or gate traffic. |
| `evidence_health.self_audit_interval` | `30s` | Evidence self-audit interval. Must be between 5s and 10m. |
| `evidence_health.max_anchor_lag` | `24h` | Maximum accepted age/lag window for anchor freshness reporting. A stale or missing anchor lowers the `anchoring_fresh` diagnostic. It does not change an AEL grade. |
| `anchor.rekor_url` | (empty) | Rekor v1 base URL. Setting it activates the Rekor auto-anchor backend. There is no public default. Mutually exclusive with `anchor.local_log`. |
| `anchor.rekor_key_path` | (empty) | Ed25519 private key that signs Rekor entry submissions. Required with `anchor.rekor_url`; loaded again on every attempt so file replacement is picked up without restart. |
| `anchor.local_log` | (empty) | Deterministic local anchor-log JSONL path. Setting it activates the local test/development backend. Mutually exclusive with `anchor.rekor_url`; not an operator-independent witness. |
| `anchor.log_id` | `local-fake-log` | Log identifier for the local backend. |
| `anchor.interval` | `1h` | Time trigger. Anchor after this much time has elapsed since the last successful anchor. `0` disables this trigger. |
| `anchor.receipt_threshold` | `1000` | Count trigger. Anchor after this many new receipts. `0` disables this trigger. The first non-empty chain anchors immediately; the two triggers are ORed, and both cannot be disabled when an anchor point is set. |

Managed containment can set `containment.posture_mldsa_key_file` and
`containment.workspace_mldsa_key_file` for [detached signatures on saved evidence](evidence/signed-exports.md).

With `require_receipts: true`, the legacy flight recorder must reserve disk
space before forwarding. The reservation covers the signed decision, a
maximum-size outcome for each paired receipt family and the checkpoints
between them. Pending replies keep their share. The native activity log
reserves space in its own file. Best-effort recording has no such requirement.

This requires Linux file preallocation without extending the visible file.
When pending records could span files, the filesystem must also support
unnamed temporary files that can be linked at rotation, and `/proc` must be
mounted. If storage is full or unsupported, Pipelock refuses the request.
Check free space, quotas and filesystem support on the recorder volume. Keep
the existing recordings.
Allocated blocks can exceed visible file sizes, especially with concurrent
requests or frequent rotation. Closing a file normally releases its unused
blocks.

If a required heartbeat cannot reserve space before writing, Pipelock
stops accepting new work. It waits for admitted requests to finish their
receipts before shutdown. Free space on the recorder volume before restarting.
A heartbeat write or sync failure still stops the writer immediately.

A reservation cannot guarantee a later sync, a successful file operation,
raw escrow or delivery to Conductor. After forwarding, a missing outcome
leaves the result unknown. Check the local chain and delivery status
separately. This reservation applies to the legacy writer. The v3 writer
uses a separate admission path. On Windows and macOS, startup refuses legacy
receipts with `require_receipts: true`, and a reload that turns it on is
rejected. Use `receipt_format: v3` with a new `dir` there. `pipelock check`
warns, because the config may be for another host. `pipelock doctor` reports a
failure.

Configuring an anchor point is the complete opt-in. Without `anchor.rekor_url`
or `anchor.local_log`, the section is inert. Auto-anchor failures degrade
evidence health and retry later. Capturing a confirmed receipt head waits for
outstanding durable writes and can briefly queue new receipt emissions behind
those writes. History verification and anchor publication hold no writer lock.
Rekor uses v1 `hashedrekord`, and only the checkpoint's
SHA-512 digest and signature leave the box, never receipt content. A self-hosted
log provides durability and tamper evidence but not operator independence; a
public log can provide an independent witness but publishes checkpoint metadata
and may rate-limit submissions.

### Dashboard Runtime Snapshot

`dashboard_snapshot` controls the proxy-produced, counts-only runtime snapshot
used by `pipelock dashboard serve` for the Budgets view. It is operational
state, excluded from the canonical policy hash, and restart-only on reload.

| Field | Default | Description |
|-------|---------|-------------|
| `enabled` | omitted | Tri-state. Omitted writes a snapshot when `flight_recorder.dir` is configured; `false` disables it; `true` forces it and requires either `path` or `flight_recorder.dir`. |
| `path` | `<flight_recorder.dir>/dashboard/runtime-snapshot.json` | Snapshot path. Counts and limits only; no destinations, bodies, arguments, or tokens. |
| `interval` | `10s` | Snapshot write interval. Must parse as a duration and be at least 1s. |

Evidence files are named `evidence-<session>-<seq>.jsonl`. Each entry contains a SHA-256 hash of its predecessor, forming a tamper-evident chain. Action receipts form a second chain within the evidence log (each receipt links to the previous receipt via `chain_prev_hash`). Breaking the receipt chain is detectable by `pipelock verify-receipt --chain /var/lib/pipelock/evidence --key /etc/pipelock/keys/receipt.pub`; file-manifest drift is checked separately with `pipelock integrity check /path/to/workspace`.

## Learn and Lock

Per-agent behavioral-contract workflow. The `learn` block controls where observation evidence is written, how privacy salt is resolved, and which inference floors the compiler uses.

```yaml
learn:
  enabled: false
  capture_dir: /var/lib/pipelock/learn
  privacy:
    salt_source: "${PIPELOCK_LEARN_SALT}"
    public_allowlist_default: true
  inference:
    floors:
      min_sessions: 5
      min_events: 20
      min_windows: 3
    normalization:
      algorithm: frequency_weighted_entropy_v1
      min_events: 10
      min_distinct_values: 5
      entropy_threshold_bits: 3.0
      reserved_segments_extra: []
      cardinality_cap_per_host: 1000
      tail_promotion_block_pct: 5.0
```

| Field | Default | Description |
|-------|---------|-------------|
| `enabled` | `false` | Enable the learn observation configuration. When true, `capture_dir` is required. |
| `capture_dir` | `""` | Absolute directory for recorder JSONL evidence used by `pipelock learn observe`, `compile`, and `shadow`. Use durable storage for production captures. |
| `privacy.salt_source` | `""` | Salt resolver for privacy-sensitive dimensions: `${VAR}` reads an environment variable, `file:/abs/path` reads a file, any other string is treated as a literal salt. |
| `privacy.public_allowlist_default` | `true` | Reserved, not yet enforced |
| `inference.floors.min_sessions` | `5` | Minimum distinct sessions before a rule can be classified stable. |
| `inference.floors.min_events` | `20` | Minimum matching events before a rule can be classified stable. |
| `inference.floors.min_windows` | `3` | Minimum observation windows before a rule can be classified stable. |
| `inference.normalization.algorithm` | `frequency_weighted_entropy_v1` | Path-normalization algorithm. This is the only accepted value in v2.4. |
| `inference.normalization.min_events` | `10` | Minimum events in a host/method/path bucket before segment collapse is eligible. |
| `inference.normalization.min_distinct_values` | `5` | Minimum distinct segment values before a segment position can collapse. |
| `inference.normalization.entropy_threshold_bits` | `3.0` | Frequency-weighted entropy threshold for segment collapse. |
| `inference.normalization.reserved_segments_extra` | `[]` | Extra sensitive path segments that must never be collapsed. Extends the built-in reserved list; it cannot remove built-ins. |
| `inference.normalization.cardinality_cap_per_host` | `1000` | Per-host cap for distinct path families before overflow enters the `_other` tail bucket. |
| `inference.normalization.tail_promotion_block_pct` | `5.0` | Promotion block threshold when the `_other` tail bucket exceeds this percentage of host traffic. |

`pipelock learn observe --capture-dir <abs-dir>` uses the same runtime as `pipelock run --capture-output`; it validates the capture directory and writes hash-chained recorder JSONL. `pipelock learn compile --agent <name>` signs candidate contracts with the agent's keystore key; generate one first with `pipelock keygen <name>` or pass `--keystore` / `--compile-key-agent` for a different key. `pipelock learn shadow` requires `--contract-key` unless you explicitly use the diagnostics-only `--allow-unsigned-contract-for-diagnostics` flag.

For the end-to-end operator flow, see [Learn-and-Lock](guides/learn-and-lock.md).

### Live lock (runtime active-set)

The `learn` block above governs the observation, compile, and shadow phases. The `learn_lock` block governs the runtime path: which active-manifest directory the proxy loads, which roster pins the signing keys, and which mode the gate runs in. The two blocks are independent and can be enabled separately. `learn_lock` is opt-in and default-off; with it disabled the proxy never resolves an active contract and behaves identically to v2.3 (scanner-only).

```yaml
learn_lock:
  enabled: false
  mode: shadow
  store_dir: /var/lib/pipelock/contracts/active
  roster_path: /etc/pipelock/roster.json
  environment:
    id: production
    tenant: ""
    deployment_id: ""
  # EXAMPLE ONLY: replace this pin with your deployed trust-root fingerprint; do not deploy this value.
  pinned_root_fingerprint: sha256:10ce731a9825628c9d28645e43501fb4a988a6c76cc4d28318788871635ce85e
  minimum_signatures: 1
```

| Field | Default | Description |
|-------|---------|-------------|
| `enabled` | `false` | Enable the live-lock runtime. When false, the proxy ignores any active manifest and runs as scanner-only. When true, the store, roster, environment and Ed25519 root pin are required. A dual roster also requires its independent ML-DSA root pin. |
| `mode` | `shadow` (when `enabled` is true) | Gate semantics: `live` enforces (block on contract deny), `shadow` evaluates and emits drift but never blocks, `capture` is silent. Empty values use `shadow`; unknown values are rejected so a misspelled lock mode cannot silently change enforcement. |
| `store_dir` | `""` | Absolute path to the active-manifest store (the directory containing `active.json` plus the `history/` chain). Required when `enabled` is true. The runtime watches this directory (fsnotify) in both `pipelock run` and `pipelock mcp proxy`, so a promoted manifest applies live without a restart or config reload. A rejected or unreadable promotion is logged and the previous manifest stays in force. Loading is fail-closed. A loader that already holds a manifest recovers a skipped promotion on reload by walking the accepted-history chain; a fresh start reads and validates `active.json` directly. |
| `roster_path` | `""` | Absolute path to the deployment-level roster JSON file naming which signing keys are authorised for which purposes. Required when `enabled` is true. The roster's root fingerprint must match `pinned_root_fingerprint`. |
| `environment.id` | `""` | Deployment environment identifier (e.g., `production`, `staging`). Required key when `enabled` is true; non-empty value enforced by validation. |
| `environment.tenant` | `""` | Tenant scope for contract activation. Required key when `enabled` is true; explicit empty string means intentionally unscoped tenant. |
| `environment.deployment_id` | `""` | Deployment scope identifier. Required key when `enabled` is true; explicit empty string means intentionally unscoped deployment axis. |
| `pinned_root_fingerprint` | `""` | Canonical sha256 fingerprint of the trust roster root key: literal `sha256:` prefix followed by 64 lowercase hex characters. Active manifests must chain to a roster signed by this root; mismatch fails closed at load. Required when `enabled` is true. |
| `pinned_root_mldsa_public_key` | `""` | Independently trusted ML-DSA-87 roster root public key in raw hex. Required when the roster names ML-DSA partners. A paired activation signer must provide both signatures. |
| `legacy_manifest_hash` | `""` | During migration, pin the last accepted classical manifest by its canonical `sha256:<64 lowercase hex>` hash. Requires the ML-DSA root pin. See the [upgrade order](guides/learn-and-lock.md#activate-with-ed25519-and-ml-dsa-87). |
| `minimum_signatures` | `1` | Minimum number of distinct authorities the loader accepts. A signer with both proofs counts once. Shared principals and shared keys count once. An omitted or zero value uses `1`. |

The `environment` block is a required nested mapping with all three keys present. The store compares the manifest's environment tuple against the loader's tuple by exact byte-equality, so a production cluster cannot accidentally enforce a staging contract and a multi-tenant deployment cannot enforce another tenant's contract. The old string form (`environment: production`) is rejected at config load with a migration error pointing at the nested form.

Mode resolution: `EffectiveMode()` reads the field above, returning `live`, `shadow`, or `capture`; any other value resolves to `shadow`. This means a typo in `mode` does not silently enable enforcement.

Restart vs reload: every `learn_lock` setting, including `mode` and `minimum_signatures`, requires a process restart to change. A `pipelock run` config reload that changes the block logs a warning and keeps the previous settings. A reload rebuilds a classical loader from the running settings. A loader with an ML-DSA root pin keeps the roster and watcher it loaded at startup. Restart to load a replacement dual roster. This is separate from picking up a promoted manifest, which needs neither a restart nor a reload because the store is watched.

## Health Watchdog

Wedge detection for `/health`. The watchdog is enabled by default and turns `/health` into a real liveness signal: HTTP 503 when scanner, config, session, kill switch, or watchdog health is bad, HTTP 200 when all tracked subsystems are healthy.

```yaml
health_watchdog:
  enabled: true
  interval_seconds: 2
  expose_subsystems: false
```

| Field | Default | Restart? | Description |
|-------|---------|----------|-------------|
| `enabled` | `true` | Yes | Enable internal wedge detection. Set false only if an external supervisor provides equivalent checks and you want legacy always-200 health behavior. |
| `interval_seconds` | `2` | Yes | Watchdog tick rate. The stale threshold is 3x this interval. |
| `expose_subsystems` | `false` | Yes | Include the per-subsystem boolean map in `/health` responses. The HTTP status still reflects wedges when false; only the detailed map is hidden. |

Omitting `health_watchdog`, setting it to YAML null, or leaving `enabled` blank all preserve the default `enabled: true`. Settings are operational and excluded from the canonical policy hash. Changing them on hot reload logs a warning and requires restart.

For response examples and Kubernetes probe guidance, see [Health Endpoint and Wedge-Detection Watchdog](guides/health.md).

The `pipelock healthcheck` command wraps the `/health` probe for container
healthchecks: it sends a GET to `http://<addr>/health` (default
`127.0.0.1:8888`, override with `--addr`) and exits 0 when healthy, 1
otherwise. Designed for Docker `HEALTHCHECK` directives and Compose
`healthcheck:` blocks: `test: ["CMD", "/pipelock", "healthcheck"]`.

## A2A Scanning (v2.1)

Scanning for Google A2A (Agent-to-Agent) protocol traffic. Detects A2A messages in forward proxy and MCP HTTP proxy paths. Applies field-aware content inspection with URL/text/secret classification.

```yaml pipelock-fragment
# pipelock-fragment-id: a2a-trusted-card-key
a2a_scanning:
  enabled: true
  action: block
  scan_agent_cards: true
  detect_card_drift: true
  session_smuggling_detection: true   # reserved, not enforced
  max_context_messages: 100          # reserved, not enforced
  max_contexts: 1000                 # reserved, not enforced
  scan_raw_parts: true
  max_raw_size: 1048576
  # Agent Card signature verification (independent attestation). See below.
  require_signed_agent_cards: false
  trusted_agent_card_keys:
    - key_id: vendor-agent-v1
      public_key: pipelock-ed25519-public-v1...   # or raw hex
      allowed_origins:
        - https://agent.example.com
```

| Field | Default | Description |
|-------|---------|-------------|
| `enabled` | `false` | Enable A2A protocol detection and scanning |
| `action` | `warn` | Action on findings: `block` or `warn`. Immutable core DLP findings in an A2A body hard-block regardless of this action, including on the branch where `request_body_scanning` is disabled and A2A scanning alone carries the body floor. Non-core findings follow this action, except in an A2A event stream. There, a finding ends the stream before that event is delivered even under `warn`, and the action decides whether it is recorded as a warning or a block. With `enforce: false`, `block` here on its own doesn't refuse a buffered response on the HTTP proxy, but still does in an MCP proxy. In a stream, four things are only recorded and the stream continues: a wording match under `prompt_injection_detection.action: warn`, a match of a DLP pattern whose own action is `warn`, an informational card-number run, and, under `warn`, a spent budget for checks that span events. A response finding never gets a weaker action than response scanning would apply to the same response: when `response_scanning` is enabled, the stricter of this action and the response action wins, including a per-server MCP trust action and, for event streams, `response_scanning.sse_streaming.action`. With `response_scanning` disabled, a core response pattern finding still blocks when the built-in wording rules are on. |
| `scan_agent_cards` | `true` | Scan Agent Card skill descriptions for secrets and for wording rules that are on |
| `detect_card_drift` | `true` | Detect Agent Card modification mid-session (rug-pull). Evaluates what a change introduced rather than blocking on the fact of a change — see below. |
| `session_smuggling_detection` | `true` | Reserved, not enforced: no transport tracks `contextId` across messages, so this setting has no effect on scanning. Each A2A message is still scanned on its own. Turning it off does not lower protection. |
| `max_context_messages` | `100` | Reserved, not enforced (companion to `session_smuggling_detection`) |
| `max_contexts` | `1000` | Reserved, not enforced (companion to `session_smuggling_detection`) |
| `scan_raw_parts` | `true` | Reserved, not yet enforced: `Part.raw` is not base64-decoded for scanning. The raw value still passes through general content scanning as an opaque string. |
| `max_raw_size` | `1048576` | Reserved, not yet enforced (companion to `scan_raw_parts`) |
| `require_signed_agent_cards` | `false` | Treat an **unsigned** Agent Card as a finding (enforced at `action`). When `false`, unsigned cards keep their existing scan/drift behavior. |
| `trusted_agent_card_keys` | _(none)_ | Operator-pinned Ed25519 signing keys, each scoped to one or more origins. When non-empty, signed cards are cryptographically verified. |

Agent Cards reject exact duplicate keys and noncanonical case aliases of schema fields before scanning or drift comparison, even when `scan_agent_cards` is disabled. Keys inside free-form maps, including JSON Schema `properties`, remain case-sensitive.

A2A detection works on the forward proxy (CONNECT and plain HTTP) and MCP HTTP proxy paths. It recognizes Agent Card paths `/.well-known/agent-card.json` and `/extendedAgentCard`, including tenant-prefixed forms such as `/tenant/.well-known/agent-card.json` and `/tenant/extendedAgentCard`. Agent Card skill descriptions are checked by any wording rules that are on. Card drift detection tracks cards by URL + auth fingerprint and evaluates mid-session changes.

A2A JSON inspection accepts at most 10 MiB after trimming surrounding whitespace and has a fixed nesting depth limit of 64, counting the root value at depth zero. A smaller proxy request or response body limit still applies; increasing `request_body_scanning.max_body_bytes` or `fetch_proxy.max_response_mb` doesn't raise the A2A inspection limit. Reduce the upstream payload size or nesting to resolve a limit refusal. These limits are independent of `redaction.limits.max_depth`; neither `a2a_scanning.action: warn` nor `enforce: false` permits incomplete inspection. Invalid JSON and duplicate object keys also refuse the body. On an event stream, an incomplete scan withholds the affected event and records a `response_scan_error` block; HTTP headers already sent retain the upstream status, so that status alone does not indicate that the event passed inspection.

#### Agent Card drift: what adopts silently, what blocks

An Agent Card carries endpoints and auth by construction (`url`, `provider`, `securitySchemes`, capabilities, skill schemas), so blocking on the bare fact of any change blocks every ordinary vendor description edit — the fastest way to get drift detection turned off. Drift detection instead splits the card into two views and asks what a change introduced.

A change is **adopted silently as the new baseline** (no block, and the change is recorded for audit) only when it is confined to descriptive free text — the card name, the card description, and skill names and descriptions — and introduces no cue class. A refined description or a reworded skill description adopts. A bare `version` bump is not compared at all: neither view covers `version`, so a version-only change is ignored rather than adopted, and it records no drift and no adoption.

A change is **rejected as drift** and preserves the prior baseline (so every later fetch reports drift again until the proxy restarts) when it is an endpoint or structural change — `url`, `supportedInterfaces`, `securitySchemes`, `securityRequirements`, capabilities and capability extensions (including their descriptions), default input/output modes, or the set of skill ids and their schemas — or when a descriptive change introduces a cue class such as an instruction-injection or tool-poison pattern, an embedded egress instruction, a concealment instruction, or a reference to another tool. Adding a new skill is a structural change (a new capability surface) and blocks. The verdict follows `a2a_scanning.action`, or a stricter response action as described under `action` above: under `block` the card is refused; under the default `warn` it is forwarded and logged. The block reason names the axis for a structural change and the introduced cue classes for a descriptive one. A card that cannot be re-parsed fails closed. The card baseline is held in memory for the life of the process; there is no operator command to accept a changed card while it runs, so the drift keeps reporting (and, under `block`, keeps blocking) until the proxy restarts.

Fields the semantic hash does not currently cover (`provider`, `documentationUrl`, `iconUrl`) are outside drift comparison, unchanged from prior releases; widening drift to them is a separate change.

### Agent Card Signature Verification

An Agent Card may carry a JWS signature (RFC 7515) attesting that the card was published by a particular signer. Pipelock can independently verify that signature against keys **the operator trusts** — this is independent attestation, not vendor self-attestation. Detection and enforcement here are free-tier; no license is required.

Configure one or more `trusted_agent_card_keys`:

| Field | Required | Description |
|-------|----------|-------------|
| `key_id` | yes | Operator label, unique. Matched against the JWS `kid` header as a lookup **hint only** — never as authority. |
| `public_key` | yes | Ed25519 public key, `pipelock-ed25519-public-v1` form or raw hex. |
| `allowed_origins` | yes | Origins (`scheme://host[:port]`, no path) this key may sign cards for. A signature is only accepted on a card fetched from a listed origin. |

Behavior when at least one trusted key is configured:

- **Signed card, signature verifies** against a trusted key scoped to the card's origin → allowed; a positive attestation receipt is emitted (`a2a_card_signature` layer).
- **Signed card, no trusted-and-valid signature** (forged, wrong key, untrusted, substituted, origin mismatch, `alg: none`, non-EdDSA, empty/short signature, duplicate top-level keys, trailing tokens) → finding + receipt, **enforced at `a2a_scanning.action`** or a stricter response action. Set `action: block` to reject. The preimage is the card with its `signatures` member removed, canonicalized per RFC 8785 (JCS).
- **Unsigned card** → existing scan/drift behavior, unless `require_signed_agent_cards: true`, in which case it is a finding enforced at `action`.

Notes and honest scope:

- A signature that verifies is not scanned for credential patterns. Its 64 bytes are fixed by the signer's key and the card, and an occasional valid signature happens to spell a credential-shaped run, such as a Hugging Face token, in base64url. Only the one `signatures[].signature` string that verified is left out, found by its position in the card; the same characters anywhere else, the card body, `protected` (including `kid`), the unprotected `header`, signature entries that did not verify, and entries past the first 16 are all still scanned. With no trusted key, a wrong origin, or a failed verification, nothing is left out.
- Only `EdDSA` (Ed25519) signatures are verified. Cards signed with other algorithms cannot match a trusted key and therefore fail verification when verification is active.
- `require_signed_agent_cards: true` requires at least one trusted key (otherwise every card would be rejected); this combination is rejected at config load.
- Verification fires on every surface that delivers an Agent Card as a single body: forward proxy (plain HTTP and CONNECT/TLS-intercept) and MCP HTTP. A2A SSE streams carry task/message events, not Agent Cards, so there is no card-signature step on the SSE path.
- Revoking trust is a config edit: remove the key (or its origin) and reload. Hot reload swaps the trusted-key set atomically; a reduced key set logs a downgrade warning.

## MCP Binary Integrity (v2.1)

Pre-spawn SHA-256 hash verification for MCP server subprocesses. Prevents tampered or substituted binaries from being executed.

```yaml
mcp_binary_integrity:
  enabled: true
  manifest_path: /etc/pipelock/binary-manifest.json
  action: block
  require_signature: false
```

| Field | Default | Description |
|-------|---------|-------------|
| `enabled` | `false` | Enable binary hash verification before spawn |
| `manifest_path` | (required if enabled) | Path to JSON hash manifest |
| `action` | `block` | Action on manifest load failure or hash mismatch: `block` or `warn`; signature trust failures still block when `require_signature: true` |
| `require_signature` | `false` | Verify a detached manifest signature before using the manifest; verification failures always block |
| `signature_path` | `<manifest_path>.sig` | Detached signature path when signatures are required; unreadable or invalid signatures block |
| `trusted_signer` | (required when signatures are required) | Keystore identity used to verify the manifest signature; missing or untrusted signer state blocks. If the keystore has an ML-DSA-87 key for it, `<signature_path>.mldsa` must verify too |
| `keystore` | `~/.pipelock` | Keystore used for the trusted signer lookup |

Omitting `action` is fail-closed: a missing manifest, unreadable manifest, unknown binary, or hash mismatch blocks MCP subprocess spawn. Set `action: warn` only for a temporary rollout if you need the previous log-only behavior while completing the manifest.
When `require_signature: true`, signer lookup and signature verification failures always block; `action: warn` only applies to non-signature manifest load and hash issues.

Enforcing (`action: block`) runtime launch is descriptor-bound on Linux: Pipelock hashes and executes the same open native executable. It fails closed when descriptor execution or `/proc/self/exe` is unavailable. Non-Linux platforms, interpreter+script commands, shebang commands, package runners, and `/usr/bin/env` wrappers are rejected under enforcement instead of silently downgrading to a path-based launch or leaking a script descriptor into the server. `action: warn` logs an explicit warning before any unpinned compatibility fallback.

The manifest is a JSON file mapping binary paths to expected SHA-256 hashes. Pipelock resolves shebangs and versioned interpreters (e.g., `python3.11`) before hashing. Generate, preflight, and sign the manifest with `pipelock mcp integrity manifest`; see [MCP integrity manifest tooling](cli/mcp-integrity.md).

## MCP Tool Provenance

Cryptographic attestation verification for MCP tool definitions. Where [MCP Binary Integrity](#mcp-binary-integrity-v21) pins the server binary, tool provenance pins the tool definitions themselves: each tool in a `tools/list` response can carry a signed attestation in its `_meta` field (key `com.pipelock/provenance`) committing to a digest of the tool's name, description, and input schema. A server that silently edits or swaps a tool definition fails the digest check.

```yaml
mcp_tool_provenance:
  enabled: true
  action: block
  mode: pipelock
  trusted_keys:
    - "<ed25519-public-key-hex>"
```

| Field | Default | Description |
|-------|---------|-------------|
| `enabled` | `false` | Verify tool attestations on `tools/list` responses |
| `action` | `warn` | Action on an **unsigned** tool (no attestation): `block` or `warn` |
| `mode` | `pipelock` | Accepted attestation mode: `pipelock` (offline Ed25519), `sigstore`, or `any` |
| `trusted_keys` | `[]` | Ed25519 public keys trusted in `pipelock` mode |
| `trusted_mldsa_keys` | `[]` | ML-DSA-87 public keys in hex. When set, every `pipelock` attestation also needs a signature from one of them |
| `trusted_issuers` | `[]` | Reserved with `sigstore` mode (not yet read by the verifier) |
| `trusted_subjects` | `[]` | Reserved with `sigstore` mode (not yet read by the verifier) |
| `offline_only` | `true` | Never make network calls during verification |

The `action` knob applies only to unsigned tools. A tool whose attestation is present but **fails** verification (digest mismatch, bad signature, untrusted signer, malformed attestation) always blocks regardless of `action` — a tampered attestation is treated as tampering, not as missing. An unparseable `tools/list` response also blocks (fail-closed).

`sigstore` mode is reserved: verification is not yet implemented, so a sigstore attestation always fails (and therefore blocks). Use `pipelock` mode with `trusted_keys` for working provenance today.

## Taint-Aware Policy Escalation (v2.1)

Classifies each session by the content it observed and escalates scrutiny on protected operations. Under `strict` or `balanced`, a protected write such as an edit under `*/auth/*` requires confirmation after untrusted exposure when authority is below `AuthorityUserExact`. An allowlisted response uses the `allowlisted_reference` source level. After hostile exposure, the MCP and visible forward-HTTP task checks below govern consequential actions. Other taint paths retain their own hostile-exposure blocks. Under `permissive`, taint is recorded for observation (`taint_permissive_observe_only`).

MCP history requires an active taint recorder. `pipelock run` uses a shared HTTP and MCP session store whenever taint or session profiling is enabled. Standalone `pipelock mcp proxy` creates its session store when taint or session profiling is enabled. With `--sandbox`, the MCP invocation and its Linux HTTP(S) egress bridge share one recorder: recorded MCP exposure affects later bridge requests, and bridge responses affect later MCP calls. A taint-enabled bridge refuses startup without a shared risk and task recorder. Subprocess stdio and stdio-to-HTTP/WS upstreams use invocation-scoped, in-memory state. Listener state uses authenticated principals or the legacy session partition described above. These scopes don't promise persistence across process restarts or state expiry/eviction. `pipelock doctor`, `explain mcp-response`, and the dashboard report configuration prerequisites without claiming live coverage.

For subprocess stdio, content origin is **undeclared**. Responses default to `internal_generated`; that label doesn't establish that the content was generated locally or is trustworthy. `taint.external_mcp_servers` opts named servers in: their responses are classified as external content. A name matches only the operator-supplied `pipelock mcp proxy --server-name` label of a subprocess launch, never the name a server reports about itself. Unlisted stdio servers stay undeclared. The list is read when the stdio proxy starts. HTTP/SSE and WS upstreams, including the listener, declare external content by default, so the list changes nothing for them. `taint.trusted_mcp_servers` affects future source classification for the resolved server and keeps existing hostile history.

A finding based on wording alone is a taint warning. It preserves the response's source classification, even when the same warning appears repeatedly. Under `balanced`, DLP, URL and entropy findings in a response are warnings too. They're recorded as evidence, but they don't make the session hostile, because they describe what the content carried rather than a tampered tool or an incomplete scan. Wording together with any of them in the same response still raises hostile taint, since instructions next to a URL or secret are the shape of a steered send. A card number reconstructed from separate JSON numbers, an exact published test card number, or an identifier its issuer documents as public is recorded as `dlp_informational`; it does not make wording a mixed finding. A complete non-example card number still counts, as does a DLP rule you set to `warn`. Wording in one response and a DLP, URL or entropy finding in a different response stay separate warnings. A DLP check that hit an inspection limit counts as incomplete inspection, not as a DLP warning. The profile applies when a finding is recorded: reloading from `balanced` to `strict` doesn't turn earlier warnings into hostile taint, and reloading to `balanced` doesn't clear a session that's already hostile. Tool drift, tool provenance, confusable tool-name collisions, agent-card findings, incomplete inspection and findings without a recorded cause still raise hostile taint, including when they accompany a content finding. An SSE event rejected for exceeding its size limit or containing invalid UTF-8 is dropped before delivery and does not by itself raise hostile taint. Neither does an event stream whose scan cannot finish: Pipelock withholds the event it could not read and ends the stream, and the session keeps the findings recorded before it. If those are wording and `dlp_informational`, the unread rest counts as incomplete inspection and does raise hostile taint. The same goes for a connection the upstream drops at that point and for an event that `block` rejects for its size or encoding, but not for a reply that can no longer reach the client, because the client went away or a write to it failed or timed out, or for an event that `warn` drops while it reads on. Under `strict`, DLP, URL and entropy findings raise hostile taint as well. Response delivery follows the configured scanner action. When a wording-only response is delivered, later actions use the session's existing taint and the applicable request-side checks, including MCP tool policy.

```yaml
taint:
  enabled: true                        # default: true
  policy: balanced                     # strict, balanced, permissive (default: balanced)
  recent_sources: 10                   # bounded history of recent taint-raising events (default: 10)
  fail_safe_classification: false      # unknown read/tool classifications become protected when true
  allowlisted_domains:                 # domains classified as allowlisted references
    - "docs.anthropic.com"
    - "docs.github.com"
    - "developer.mozilla.org"
  external_mcp_servers: []             # opt-in: stdio --server-name labels whose responses count as external
  trusted_mcp_servers:                 # MCP server names (--server-name labels or registered names) trusted for source classification
    - "docs-cache"
  protected_paths:                     # tainted sessions are blocked (or escalated) on these paths
    - "*/auth/*"
    - "*/security/*"
    - "*/.github/workflows/*"
    - "*/.env*"
    - "*/secrets*"
    - "*/policy*"
    - "*/sandbox*"
  elevated_paths:                      # paths classified as elevated sensitivity (action-dependent taint checks)
    - "*/config/*"
    - "*/middleware*"
  trust_overrides:                     # narrow, expiring exemptions for specific workflows
    - scope: "action"                  # config-file scopes are "action" or "source"
      source_match: "docs.example.com"
      action_match: "*/config/db.yaml"
      expires_at: "2026-06-01T00:00:00Z"
      granted_by: "platform-team"
      reason: "migration runbook"
    - scope: "source"
      source_match: "developer.vendor.example"
      expires_at: "2026-06-01T00:00:00Z"
      granted_by: "platform-team"
      reason: "allowlisted reference workflow"
```

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `enabled` | bool | `true` | Master switch. Omit to get the security default (enabled). |
| `policy` | string | `balanced` | `strict` is the most conservative taint policy, `balanced` is the security default, and `permissive` observes taint without changing enforcement. |
| `recent_sources` | int | `10` | How many recent taint sources to keep per session for receipt reporting. |
| `fail_safe_classification` | bool | `false` | When true, unknown or low-confidence read/tool classifications are treated as protected instead of passing the read-only shortcut. |
| `allowlisted_domains` | []string | 3 high-trust documentation domains | Responses use the `allowlisted_reference` source level. Independent findings can still raise hostile taint. Supports `MatchDomain` wildcards. |
| `external_mcp_servers` | []string | empty | Opt-in: `--server-name` labels of subprocess stdio MCP servers treated as outside services, read at startup. Clean responses from these servers contaminate the session as external content, and mutating `write` tools sent to them promote to `publish` (matching remote HTTP/SSE/WebSocket MCP transports). A server's self-reported name never matches. A name in both this list and `trusted_mcp_servers` is a configuration error; URLs and slashes are rejected. |
| `trusted_mcp_servers` | []string | empty | MCP server names whose responses do not raise source-based taint and whose subprocess stdio non-pinned `write` tools do not auto-promote to `publish`. Remote transports still promote writes. Entries match the server name, the `pipelock mcp proxy --server-name` operator label or a registered `mcp_identities` name; URLs and slashes are rejected. Response scanning remains active, and independent findings such as DLP, tool drift and confusable tool-name collisions can still raise hostile taint. |
| `mcp_http_endpoints` | []string | empty | Exact `http://` or `https://` Streamable HTTP MCP endpoint URLs (no wildcards, query strings, fragments, or userinfo) whose `POST` JSON-RPC requests through the HTTP or TLS-intercept proxy use MCP method and `tools/call` taint classification instead of blanket `publish`. Lifecycle handshakes (`initialize`, plus `notifications/initialized` and `ping` with empty/absent `params`) classify as `transport`; read-only discovery (`tools/list`, `resources/list`, `resources/templates/list`, `prompts/list` with empty or `cursor`-only `params`) and `resources/read` classify as `read` (with protected/secret URI checks); `tools/call` uses the same three-layer tool classifier and `mcp:` action references as `pipelock mcp proxy` with external-server `write` promotion enabled, and unrecognized (`unknown`) tool names stay `publish`. For `ping`, `notifications/initialized` and the four list methods, `params` may also contain an empty `_meta` object (`"_meta":{}`, as sent by the official Python MCP SDK); a non-empty or non-object `_meta` fails closed to `publish`. Non-POST requests to a configured endpoint use the `publish` class. Other MCP traffic (client responses to server requests such as sampling/elicitation/roots, `prompts/get`, `completion/complete`, `logging/setLevel`, `notifications/cancelled`), non-JSON, non-UTF-8 `charset`, batched, duplicate-key, method-override, encoded, redirected, or oversized requests, requests carrying `Mcp-Param-*` headers, and requests with mismatched MCP routing headers fail closed to `publish`. Pipelock matches the outbound scheme, host, port, and path. A query on the outbound URL prevents a match. Exact task grants on this path remain HTTP-digest-bound. |
| `mcp_tool_classes` | map[string]string | empty | Operator-declared per-tool action class overrides (`read`, `write`, `publish`, `exec`, or `persist`) keyed by exact MCP tool name (or stripped operation name after `mcp__<server>__`, `<server>.`, or `<server>:`). `persist` uses the protected `exec` policy. Secret paths, shell/exec/persist evidence, execution arguments, and mutating network methods (`method: DELETE`, etc.) still take precedence and can't be downgraded by a `read` or `write` entry. The word `run` in a name that starts with a read verb, such as `get_run_status` or `list_pipeline_runs`, isn't exec evidence for a plain read. It still is when the arguments can't be parsed or the call shows any other effect, such as a command, code, a write, a changing request method or an outbound payload, and in names such as `run_report`, `get_and_run`, `get_run_restart` and `get_run_output`. The same word rule applies to `output`, whose spelling contains `put`: `get_job_output` and `list_step_outputs` are reads, while `send_job_output`, or arguments that show an effect or can't be parsed, are still a publish. Weakening an entry, removing a `publish`/`exec`/`persist` entry, or adding a `read` entry on hot reload triggers a security-downgrade warning; adding or removing a `write` entry emits an advisory notice so tightening reloads aren't blocked. `mcp_tool_classes` governs taint policy classification and doesn't change learn-and-lock capture summaries, receipts, or mediation-envelope `Action` labels. Receipts and envelopes classify by tool name. Capture summaries use the built-in name and argument rules, so a plain `get_run_status` call that earlier versions captured as `delegate` is now captured as `read`. |
| `protected_paths` | []string | 7 patterns (see above) | Globs for file paths, tool-argument paths and HTTP request paths that mark a matching action as protected. Whether that action proceeds or is refused unless explicitly authorized depends on its action class and what the session has read (for example, under `balanced` or `strict` a protected `write` or `publish` without exact user authority is refused after untrusted exposure, while a bodyless read stays a read). A leading `*/` matches at any directory depth (`*/auth/*` covers `/work/repo/src/auth/login.go`); the rest of the glob matches one segment per `*`. Paths are compared as written and after removing `.`, `..` and repeated separators; HTTP request paths are percent-decoded first, so `/v2/%61uth/token` is compared as `/v2/auth/token`. |
| `elevated_paths` | []string | `*/config/*`, `*/middleware*` | Globs for file paths, tool-argument paths, and HTTP request paths that mark a matching action as elevated sensitivity (one tier below `protected_paths`). Consequences depend on action class and taint policy: under `strict`, `write` and `network` actions require exact authorization after untrusted exposure; under `balanced`, `write`, `network` and `publish` actions on elevated paths proceed. |
| `trust_overrides` | []object | empty | Narrow exemptions (see below). |

### Common taint decisions

Pipelock classifies MCP `tools/call` requests in three layers so outbound changes to external services get the `publish` taint check while routine reads and local stdio workspace edits don't gain unnecessary refusals. First, operator-declared `taint.mcp_tool_classes` matches the exact tool name or stripped operation name (`read`, `write`, `publish`, `exec`, or `persist`), while secret paths, shell/exec evidence, mutating network methods, and external-server write promotion still take precedence. Second, when a call targets an outside service (remote HTTP/SSE/WebSocket MCP transports, `taint.mcp_http_endpoints`, or a subprocess stdio server listed in `taint.external_mcp_servers` and not in `taint.trusted_mcp_servers`), any tool Pipelock recognizes as a mutating `write` (a name containing `write`, `edit`, `update`, `create`, `delete`, `remove`, `rename`, `move` or `patch`, or path-plus-content arguments) promotes to `publish` whatever the rest of the spelling (dotted, camelCase or custom SaaS names), even if the remote server is listed in `taint.trusted_mcp_servers`; mutating verbs outside that set, such as `add_label` or `close_issue`, stay `unknown` unless pinned below or in `taint.mcp_tool_classes`; local stdio workspace edits (`write_file`, `edit_file`, `delete_local_cache`) stay `write`, and routine reads (`list_*`, `get_*`, `search_*`, `read_*`) stay `read` unless the name (server label included) also contains one of those write words as a substring, as in `list_updates`, `get_credit_balance` or `list_dispatch_events`: those count as writes and promote to `publish` on an outside service until pinned `read` in `taint.mcp_tool_classes`. Third, for stdio-wrapped SaaS servers without `external_mcp_servers` configured, Pipelock checks a pinned upstream registry of published non-workspace mutation tools (every write-tagged tool in the pinned Atlassian manifest, Jira and Confluence included) and method arguments: GitHub (`github/github-mcp-server` at `0f01201313c2858dd127010aa04262747054463c`, `servers-archived/src/github` at `9be4674d1ddf8c469e6461a27a337eeb65f76c2e`, `edit_issue_comment`, plus `discussion_comment_write` methods `add`/`reply`/`update` and `pull_request_review_write` methods `create`/`submit_pending`/`delete_pending`/`resolve_thread`/`unresolve_thread`, with gists treated as `publish` even when private), GitLab (Duo Agent Platform tools and `servers-archived/src/gitlab`), Slack (`servers-archived/src/slack`), and Jira (`TarasKhust/jira-mcp-server` at `841960772dfcc8004d0e8a88466c8e9b69814647` and `sooperset/mcp-atlassian` at `29518e3a438c1f92ad71bd78e7f02bdd0d3ee06c`); the GitHub pins cover that server's default tool manifest, not tools enabled by its opt-in `--features` or `--insiders` flags, so declare those in `taint.mcp_tool_classes`; generic workspace names (`write_file`, `edit_file`, `delete_file`, `create_or_update_file`, `create_branch`, `create_commit`) stay `write` on undeclared stdio and promote to `publish` on remote transports or `external_mcp_servers` (if you wrap a remote-mutating stdio server such as GitHub's MCP server, list its `--server-name` in `taint.external_mcp_servers` or pin those tools to `publish` in `taint.mcp_tool_classes`). Coverage boundary: this classifier governs MCP `tools/call` over Pipelock's MCP proxies and `taint.mcp_http_endpoints` (visible and TLS-intercepted HTTP already classify `POST`/`PUT`/`PATCH`/`DELETE`/`QUERY` and bodied requests as `publish`); it doesn't cover opaque HTTPS `CONNECT` tunnels, generic `/ws` relays, native tool hooks or other local processes outside Pipelock, or unintercepted browser automation. On dedicated MCP transports, an unrecognized non-write tool stays `unknown` unless declared in `taint.mcp_tool_classes`. In `balanced` after untrusted exposure, unknown tools are allowed unless `taint.fail_safe_classification: true` applies. After hostile exposure they require a task decision. At `taint.mcp_http_endpoints`, an unrecognized tool retains the HTTP `POST` classification of `publish`, which `balanced` also allows after ordinary untrusted exposure. Pipelock doesn't use server-declared MCP tool `annotations` (`readOnlyHint`, `destructiveHint`, `openWorldHint`) because server metadata is untrusted.

When a taint decision requires authorization and Pipelock returns an approval-unavailable refusal, HTTP responses include `X-Pipelock-Hint`; MCP JSON-RPC errors include the same text in `error.data.hint` alongside a machine-readable `error.data.remedy` (`operator_grant`, `config_scope`, or `unsupported_surface`). The hint names the action class, says a retry will be refused too, and tells the agent only the recovery control that actually exists on that surface (never advertising runtime task grants on anonymous HTTP sessions, reverse proxies, or automatic redirects). `pipelock doctor` reports per-surface approval-reachability assessments (including reachable paths such as an MCP stdio task API grant) across `taint`, `response_scanning`, `behavioral_baseline`, `a2a_scanning`, and `defer`; startup summarizes unreachable or opaque approval paths and keeps the details for explicit ask warnings and configured defer rules. Reload prints only changed notices. Retired inline terminal-approval outcomes (such as interactive timeouts or operator declines) are replaced by immediate deterministic policy refusals (for example, `task_approval_unavailable` on missing-grant paths) paired with surface-specific recovery hints; non-approval block reasons remain unchanged.

Taint history works with session profiling off. Anomaly detection, adaptive enforcement, airlock, behavioral baselines, and the session admin API still require `session_profiling.enabled: true`. The HTTP proxy retains history across reloads that keep taint enabled. Turning session profiling off, or turning airlock off while profiling stays on, releases an existing airlock quarantine on that store. The session API refuses a quarantine tier while airlock is off; set `airlock.enabled` first. Setting the tier to none still clears a stored quarantine. Adaptive scores stay, and they don't block requests while adaptive enforcement is off. If both features are off, Pipelock discards the store. Enabling either feature on reload creates an empty store that the HTTP proxy and in-process MCP listener use for new requests. In-flight requests keep the recorder they started with.

After the current sink records hostile exposure, balanced and strict mode require a task decision for consequential MCP calls and visible forward HTTP writes, including TLS-intercepted HTTPS. An exact task permission or eligible `after_hostile` config override can satisfy the check. Intercepted responses record exposure using the same source classification as plaintext HTTP, including `taint.allowlisted_domains`. Intercepted `POST`, `PUT`, `PATCH`, `DELETE`, and `QUERY` requests use the same taint and task decisions as plaintext writes. On every HTTP path, an HTTP request that carries a body or trailers, or whose length is unknown and whose body is not known to be empty, is classified as a publish action like `POST`, and the publish policy applies to it (except for eligible `POST` JSON-RPC requests to endpoints listed in `taint.mcp_http_endpoints`, which use MCP method and tool classification). This includes `GET`, `HEAD`, `OPTIONS`, `TRACE`, and extension methods such as `SEARCH`. Under `balanced`, a publish action isn't held only because the session read ordinary untrusted content. This covers `POST`, `PUT`, `PATCH`, `DELETE`, extension methods, configured `taint.mcp_http_endpoints` and MCP tools that publish. When the balanced taint policy allows one of these publish actions on the basis of ordinary exposure, it records `external_publish_observed_after_untrusted_exposure`. For requests outside configured MCP endpoints, it records `http_effect_unknown_after_untrusted_exposure` on bodied `POST`, `GET`, `HEAD`, `OPTIONS`, `TRACE` and `QUERY` requests that qualify for this allowance. RFC 9110 leaves a `POST`'s effect to the target resource and defines `GET`, `HEAD`, `OPTIONS` and `TRACE` as safe. The IETF `QUERY` method draft defines `QUERY` as safe. The hold still applies on paths matching `protected_paths`, to a body sent to a configured MCP endpoint that Pipelock can't read as one unambiguous JSON-RPC message (it could hide a call that's still held), on automatic redirects and tool-policy redirects, to low-confidence classifications when `fail_safe_classification` is on, and after hostile exposure. `strict` keeps it for every publish action. Trailers count as part of the body here. With `request_body_scanning` enabled, a request carrying trailers is refused as incomplete inspection before this check matters; with it disabled, trailers go unread just as the body does. Method tunneling such as an `X-HTTP-Method-Override` header or a `_method` form field isn't read here. `request_policy` resolves override headers, so a method-scoped deny there still applies; it doesn't read a `_method` form field, so deny that operation by host and path, or use `strict`. Method-specific rules still apply: an exact task permission is bound to its method, so a bodied `GET` and a `POST` can receive different decisions. New inner requests in an existing TLS tunnel use reloaded taint policy and allowlists while preserving recorded exposure. MCP protocol discovery, MCP calls classified as reads or browsing, and bodyless HTTP GET (except to an endpoint configured in `taint.mcp_http_endpoints`, which classifies non-POST requests as `publish`) can still proceed subject to independent policy. Streamed SSE responses on the forward, intercepted, and reverse paths record their source when the stream starts and, when the stream is scanned, each finding before the affected event reaches the client. A stream that stays open across a task rotation does not re-record its source for the new task until its next finding or the end of the stream. On the reverse path with response scanning off, the stream is relayed unscanned and records its source only when it starts, not when it ends. The classifier checks for secret, write, publish, and execution evidence before recognizing read or browse intent. Wording-only findings preserve the source's trust level and don't make a session hostile.

For MCP operations that begin with the whole word `browser` in any capitalization, Pipelock recognizes a fixed set of browsing operations after hostile exposure. It includes known navigation, waiting, page and console inspection, locator and assertion tools, and storage reads. Captures and inspection tools that accept filenames need permission when a caller supplies a filename or output path. A capture can still create an artifact at the browser server's default location. The `browser_tabs` tool can list tabs, select a tab by index, or open a tab, optionally at a `url`, in the default context; any other argument needs permission. Closing a tab, supplying an isolated context, interacting with a page, running code, and other browser operations need permission. Pipelock uses the operation name after parsing a recognized MCP alias. A server named `browser` doesn't make its tools browsing operations.

MCP operations whose first word is `spawn`, `delegate`, or `dispatch`, in any capitalization, need permission after hostile exposure. This also applies to `open` followed by `subtask` or `subagent` (including split and camel-case forms such as `open_sub_task` and `openSubAgent`) and to `retry_with_browser_use_agent`. Inspection calls such as `list_subagents` can still proceed as reads.

Standalone `pipelock mcp proxy` serves its task endpoint on `kill_switch.api_listen` when session profiling is enabled and an operator API token is configured. It serves this route with deferred tool policy disabled. Use a distinct operator address when running multiple processes. Local MCP launches and authenticated MCP listener principals can receive grants. Forward HTTP grants require a bound actor such as a per-agent listener identity. HTTP headers, anonymous IP-based session buckets, and legacy `/trust` overrides carry no task permission.

Under `mcp proxy --sandbox`, egress-bridge traffic comes only from the sandboxed server and shares the invocation's session and task subject. A grant on that session applies to a bridge request with the exact action digest covering its method, destination, headers, and body.

An operator task grant clears the task check for the exact call. Independent controls, including DLP, tool policy, airlock, live-lock, and the kill switch, may still refuse it. Interactive terminal approval on traffic paths is retired; actions without a matching task grant or eligible override fail closed immediately. See [the session operator guide](cli/session.md#grant-a-task-permission).

Task grants live in the process that recorded the exposure. Anonymous HTTP listener requests remain request-local. The check covers MCP subprocess stdio, stdio-to-HTTP/SSE, verified HTTP listener sessions, MCP WebSocket upstream, visible forward HTTP, and TLS-intercepted HTTPS. Opaque CONNECT, including HTTPS with interception disabled or a passthrough domain, remains outside these request and response taint checks. The generic WebSocket relay, native tool hooks, and other processes have no task permission check. HTTP GET and MCP calls classified as browsing may still deliver low-entropy query values outside existing DLP and entropy coverage.

An automatic HTTP redirect or in-process MCP tool redirect can change the destination or action. Pipelock refuses those redirected side effects after hostile exposure. Submit the intended operation directly for its own task decision. An independently deferred MCP action is checked again before release.

`external_publish_after_untrusted_external_exposure` means the session consumed
untrusted external content, then attempted a publish-like operation such as
`POST`, `PUT`, `PATCH`, `DELETE`, or `QUERY` without exact user authority or an operator
override. Under `balanced` this applies to protected paths, unreadable bodies sent to
`taint.mcp_http_endpoints`, redirects and low-confidence classifications with
`fail_safe_classification` on; under `strict` it applies to every publish action. This is separate from DLP: DLP answers "does this request contain a
secret?", while taint policy answers "did untrusted content influence a later
outbound side effect?"

`external_publish_observed_after_untrusted_exposure` appears under `balanced` on
an allowed publish action. Reading untrusted content shows exposure; it doesn't
show that the content steered the action. If content gets past response scanning,
taint policy won't stop an agent it steers from publishing. To hold specific
operations regardless of what the session read, deny them with `request_policy`
or `mcp_tool_policy`, or use `taint.policy: strict` to hold every publish action.

`http_effect_unknown_after_untrusted_exposure` appears under `balanced` on an
allowed request whose publish classification came only from its method and
body. Pipelock can't see what the provider does with that body; the provider's
own permissions decide it. The receipt keeps the publish-derived action
reference, so `trust_overrides` and `after_hostile` entries match as before.

For local model gateways such as LiteLLM under `strict`, a log line like this
can appear when the agent sends chat requests through the forward proxy:

```json
{"event":"taint_decision","method":"POST","url":"http://litellm:4000","decision":"ask","reason":"external_publish_after_untrusted_external_exposure","source_url":"http://litellm:4000"}
```

If that gateway is operator-trusted and clean model responses from it should not
taint the session, add its hostname (not URL or port) to
`taint.allowlisted_domains`:

```yaml
taint:
  allowlisted_domains:
    - "litellm"
```

Only do this for a model gateway you operate and trust as part of the agent's
reasoning path. If the gateway injects web search, retrieval, or tool output
that Pipelock cannot separately observe, leave it untrusted so taint still
follows that external content.

This affects future observations only. A session that is already tainted remains
tainted until a new task/session boundary clears the taint state. To observe
taint without any taint-policy enforcement while tuning a deployment, set
`taint.policy: permissive`; other scanners such as DLP and response scanning
keep their configured enforcement behavior.

Interactive terminal approval on application traffic is retired: Pipelock never pauses traffic to prompt on a terminal or wait for user input. When taint policy returns `decision: "ask"`, Pipelock returns an immediate fail-closed denial. Satisfy a task-permission ask with an exact operator task grant, or configure an exact `after_hostile` override for eligible direct actions. A matching trust override can cover an ordinary taint-policy ask. An allowlist changes future source observations. During tuning, `taint.policy: permissive` records taint without enforcing taint policy.

Interactive traffic approval is retired: inline terminal approval is unavailable and ask fails closed. Every MCP session (stdio, HTTP/WS bridges, and listener principal, token and legacy partitions) is invocation-scoped, so admin task boundaries and runtime trust grants are rejected for all of them. A verified invocation can receive an exact task permission on the operator task route; that permission lasts until expiry or process exit because task rotation stays rejected. The hostile task check ignores ordinary trust overrides. An expiring taint.trust_overrides entry with scope: action, after_hostile: true, and an exact action_match can clear the check for eligible direct MCP calls. Leave source_match empty because MCP sources record no origin URL. Secret and exec calls and tool redirects still require their own task decision. pipelock run applies it on reload. The standalone pipelock mcp proxy reads taint config only at startup, and restarting discards that invocation's in-memory history. Source trust classifies future observations, including wording-only findings. Existing hostile history remains in effect.

Configured overrides accept risk only within their matching scope and expiry (for MCP, only the action scope can match); they don't remove taint or override another scanner or identity gate. Deferred tool approvals aren't recovery for a taint refusal.

### Trust overrides

`trust_overrides` grants a scoped, time-limited exemption that lets a tainted session perform an otherwise-blocked action without switching `taint.policy` to `permissive`. Ordinary overrides never bypass hostile-taint task permission requirements (`task_permission_required`); only an exact `after_hostile: true` entry can clear eligible hostile checks. Overrides never bypass DLP, SSRF, `request_policy`, or the kill switch.

| Field | Description |
|-------|-------------|
| `scope` | `action` (requires `action_match`, optional `source_match`) or `source` (requires `source_match`, optional `action_match`). |
| `source_match` | Glob over the URL/domain that originated the taint. Required for `scope: source`; optional additional filter for `scope: action`. |
| `action_match` | Glob over the path or tool-arg being attempted (for HTTP, `<class>:<method>:<scheme>://<host><path-and-query>`). Required for `scope: action`; optional additional filter for `scope: source`. |
| `after_hostile` | Defaults to false. Set to true only with `scope: action`, a literal `action_match` without `*`, an empty `source_match`, no body constraints, and an expiry. |
| `graphql` | Optional HTTP-only body predicate with `operation_types` (`query`, `mutation`, `subscription`). Matches only when the request has `Content-Type: application/json` (UTF-8), a complete decodable body within `request_body_scanning.max_body_bytes`, valid GraphQL-over-HTTP JSON (single or batch) with at least one extracted operation, no opaque/APQ entries, and every extracted operation's type is listed in `operation_types`. With a query-only allowlist, a mutation anywhere in a document or batch prevents a match. |
| `json_fields` | Optional HTTP-only map of top-level JSON field names to exact allowed string values (for example, `channel: ["D0123456789"]`). Matches only when the body is a single valid UTF-8 JSON object without duplicate keys or case aliases of a configured field, without trailers or HTTP method-override headers, and every listed field is present as a string matching one of its allowed values. |
| `form_fields` | Optional HTTP-only map of nonempty string field names to lists of nonempty, exact, case-sensitive string values. Configured fields must not alias each other or the reserved method-override field. Requires `scope: action` and `action_match`. Omit `graphql` and `json_fields` and leave `after_hostile` unset or false. |
| `expires_at` | RFC3339 timestamp. After this instant the override is ignored. |
| `granted_by` | Free-text owner attribution. Appears in receipts. |
| `reason` | Free-text justification. Appears in receipts. |

Body predicates apply only to forward HTTP and TLS-intercepted HTTPS requests, including pre-send rechecks. They require a complete body within `request_body_scanning.max_body_bytes` (16 MiB by default), before and after any gzip or deflate decoding. Requests carrying trailers or method-override headers are ineligible. Widening or removing a body constraint, changing its type, or extending an override's expiry emits a `taint.trust_overrides` reload downgrade warning.

`form_fields` requires a queryless request with one `Content-Type: application/x-www-form-urlencoded` header. The charset may be omitted or specified once as UTF-8. Each pair must have a nonempty key and an `=` separator, and both the key and value must decode as valid UTF-8. Each configured key must occur once with an allowed value. Additional fields are allowed if no decoded keys repeat or differ only in case, and none overlap a configured field or `_method`. A raw semicolon anywhere in the body, a decoded NUL in a key, an `_method` header or body field, or a field name overlapping a configured field prevents a form match. Pipelock checks for case variants, names with spaces or dots that map to underscores, and overlapping bracket paths, including names wrapped in brackets, split by a stray closing bracket, or separated by text between bracket groups. Confirm that the destination uses the same decoded fields and values before adding an override.

These overrides allow read-only GraphQL queries, replies pinned to one chat channel, or requests for one OAuth grant type while keeping `taint.policy: balanced`.

```yaml
taint:
  trust_overrides:
    - scope: action
      action_match: "publish:post:https://api.vendor.example/api/graphql"
      graphql:
        operation_types: ["query"]
      expires_at: "2027-06-01T00:00:00Z"
      granted_by: "operator"
      reason: "Read-only GraphQL queries after untrusted reads"
    - scope: action
      action_match: "publish:post:https://chat.vendor.example/api/chat.postMessage"
      json_fields:
        channel: ["D0123456789"]
      expires_at: "2027-06-01T00:00:00Z"
      granted_by: "operator"
      reason: "Replies pinned to one operator DM channel"
    - scope: action
      action_match: "publish:post:https://api.vendor.example/oauth/token"
      form_fields:
        grant_type: ["refresh_token"]
      expires_at: "2027-06-01T00:00:00Z"
      granted_by: "operator"
      reason: "Refresh the service session after untrusted reads"
```

Overrides are additive and never *remove* taint. Config-file overrides change the taint decision result to `allow` for the matching source or action while the session remains tainted. Receipts reflect that through `taint_decision_reason: "taint_trust_override"`. `authority_kind` continues to report the authority tier that backed the action (`user_broad`, `user_exact`, `operator_override`, and so on), not a synthetic `trust-override` value.

The hostile task check ignores ordinary config overrides and runtime `/trust` grants.
Use `after_hostile: true` for an eligible direct MCP action or a visible forward HTTP request, including intercepted HTTPS. Use the full action reference. HTTP matching includes the method, scheme, host and non-default port, escaped path, and query string. Write an HTTP reference as `<class>:<method>:<scheme>://<host>[:<port>]<path>[?<query>]`, omitting default ports (`:443` for `https`, `:80` for `http`) and keeping non-default ports (such as `:8318`). The class, method, scheme, and host are lowercase, and the path and query keep their case. URLs carrying userinfo (`user:pass@`) are never eligible. A visible forward write that needs a task decision normally has class `publish`. For MCP, use the exact tool name with the `mcp:` prefix and append the single recognized target when present, for example `mcp:write_file:/repo/Config.yml`; unlike exact `POST /api/v1/sessions/{key}/task` grants, MCP `after_hostile` overrides match that classified reference and do not bind arbitrary argument payloads. Automatic HTTP redirects and MCP tool redirects cannot use the override. MCP calls classified as secret or exec cannot use it either.

```yaml
taint:
  trust_overrides:
    - scope: action
      after_hostile: true
      action_match: "publish:post:https://api.vendor.example:8318/v1/responses"
      expires_at: "2027-01-01T00:00:00Z"
```

Receipts and audit logs record `taint_trust_override_after_hostile` when this override clears the hostile task check. Independent controls such as request policy, DLP, airlock, and the kill switch still apply.

### Task boundaries

A **task boundary** scopes runtime trust overrides to an individual operation. Config-file `taint.trust_overrides` only support `action` and `source` scopes. Task-scoped overrides are runtime-only session overrides created by the session workflow or admin API. When a task ID is active, that runtime override applies only for the matching task. When the task completes or a new task starts, the override expires automatically, so the session does not carry override permissions into unrelated work.

Task boundaries are surfaced on every emitted receipt as `session_task_id`, and on the mediation envelope as the `task` wire field.

### Classification details

- **Taint level** reflects the response source and any independent findings that raise hostile taint. Wording alone preserves the source level. For URL/HTTP responses, `taint.allowlisted_domains` identifies allowlisted sources. For MCP responses, `taint.trusted_mcp_servers` matches the proxy's `--server-name` label or registered `mcp_identities` name, and `taint.external_mcp_servers` marks a subprocess stdio server external by its `--server-name` label.
- **Action sensitivity** is derived from the target path (or tool-argument path) against `protected_paths` and `elevated_paths`.
- **Pinned transport handshakes** (`ActionClassTransport`, receipt reason `taint_safe_transport_handshake`) cover strictly bodyless, queryless POSTs to `https://slack.com/api/auth.test` (workspace identity check) and `https://slack.com/api/apps.connections.open` (Socket Mode bootstrap). These requests can proceed after untrusted or hostile exposure without an exact task permission. DLP, URL scanning, and the kill switch still apply. A body, chunked framing, trailers, an unconfirmed query string, userinfo, a non-default port, a non-HTTPS scheme, or a non-canonical path puts a POST back in the `publish` class. On intercepted HTTPS, a bodyless `auth.test` POST may carry exactly the `team_id` confirmed by Slack in a clean, scanned startup response for the same session and bearer credential. Each session retains one confirmed bearer and workspace ID (a `T…` ID). A later successful startup for another bot or workspace replaces that confirmation. Enterprise organization IDs (`E…`) and requests with bodies are ineligible. Session reset or a change of session identity requires a fresh startup check. TLS passthrough, audit-only operation, disabled or exempt scanning, and responses with findings or an incomplete assessment cannot establish confirmation. `taint.trust_overrides` does not cover transport-handshake classification.
- **Authority kind** records which authority tier gated the action: `external`, `policy`, `user_broad`, `user_exact`, or `operator_override`.

### Receipts

Every action taken under taint writes these fields to the signed receipt chain:

- `session_taint_level` (`trusted`, `internal_generated`, `allowlisted_reference`, `external_low_risk`, `external_untrusted`, `external_hostile`)
- `session_contaminated` (bool)
- `recent_taint_sources` (up to `recent_sources` entries)
- `session_task_id` and `session_task_label`
- `authority_kind`
- `taint_decision` and `taint_decision_reason`
- `task_override_applied` (runtime task-scoped overrides only)

The conformance suite (`sdk/conformance/`) includes golden fixtures for taint-escalated receipts so any third-party verifier can validate the taint fields byte-for-byte.

## Mediation Envelope (v2.1)

Attaches sideband metadata to proxied requests so downstream services know pipelock's verdict, action, actor identity, and receipt correlation ID without parsing logs.

HTTP requests get a `Pipelock-Mediation` header encoded as an RFC 8941 Structured Fields Dictionary. MCP requests get a `_meta["com.pipelock/mediation"]` map.

Only requests forwarded downstream carry the envelope. Blocked decisions never reach the backend, so use signed receipts rather than headers to audit blocks.

Minimal (unsigned) configuration:

```yaml
mediation_envelope:
  enabled: true
```

Signed configuration (Ed25519 HTTP Message Signatures per RFC 9421):

```yaml pipelock-fragment
# pipelock-fragment-id: mediation-signing
mediation_envelope:
  enabled: true
  sign: true
  signing_key_path: /etc/pipelock/envelope-sign.key
  key_id: pipelock-envelope-2026-04
  signed_components:
    - "@method"
    - "@target-uri"
    - "pipelock-mediation"
    - "content-digest"
  created_skew_seconds: 60
  max_body_bytes: 1048576
  actor_format: spiffe
  trust_domain: prod.example
  signature_expires: 5m
  verify_inbound:
    enabled: true
    trust_list:
      - key_id: partner-pipelock-2026-04
        public_key: "64-char-hex-encoded-ed25519-public-key"
        well_known_url: "https://partner.example/.well-known/http-message-signatures-directory"
        trust_domains:
          - partner.example
    replay_cache:
      window: 5m
      max_entries: 10000
```

| Field | Default | Description |
|-------|---------|-------------|
| `enabled` | `false` | Enable envelope injection on proxied requests |
| `sign` | `false` | Attach an RFC 9421 HTTP Message Signature alongside the envelope. Fail-closed at startup and on reload if the key is missing or unreadable. |
| `signing_key_path` | (none) | Path to the versioned pipelock Ed25519 private key used to sign the envelope. Required when `sign: true`. |
| `key_id` | `pipelock-mediation-v1` | Identifier emitted as `keyid` in the signature-input so verifiers can rotate keys. |
| `signed_components` | (see below) | Ordered list of RFC 9421 component identifiers covered by the signature. |
| `created_skew_seconds` | `60` | Clock-drift tolerance (seconds) accepted between signer and verifier. |
| `max_body_bytes` | `1048576` | Upper bound on the body drained for Content-Digest when body scanning is disabled. |
| `actor_format` | `spiffe` | Format for newly emitted `actor` values and inbound verification strictness. `spiffe` maps agent names to `spiffe://<trust_domain>/agent/<name>` and requires verified inbound actors to be valid SPIFFE IDs. `legacy` preserves the older free-form actor string and keeps inbound actor parsing permissive for migration. |
| `trust_domain` | `pipelock.local` | SPIFFE trust domain used when `actor_format: spiffe`. Must be a DNS-shaped label with no scheme, slashes, userinfo, or port. |
| `signature_expires` | `=replay_cache.window` | Per-signature lifetime emitted by the outbound signer (Go duration string). When `verify_inbound.enabled` is true, this must be `<= verify_inbound.replay_cache.window`; an explicit value larger than the window is rejected at startup so a captured signature can never outlive its replay-cache nonce. When inbound verification is disabled, any positive duration is accepted. Empty falls back to the configured replay-cache window. |
| `verify_inbound.enabled` | `false` | Require every inbound request on this listener to carry a valid Pipelock mediation signature before the inbound envelope headers are stripped. |
| `verify_inbound.trust_list` | `[]` | Trusted inbound signer keys. Each entry needs `key_id` and `public_key`; `well_known_url` documents the discovery source; optional `trust_domains` pins the key to one or more SPIFFE trust domains it is allowed to attest. |
| `verify_inbound.trust_list[].trust_domains` | `[]` | When non-empty, restricts which actor trust domains the trusted key may attest. An envelope whose actor's trust domain is not in this list fails verification. Empty preserves v2.4 migration behavior (any trust domain). Production deployments should pin each key to the partner's trust domain so a compromised partner cannot impersonate another peer. |
| `verify_inbound.replay_cache.window` | `5m` | Maximum nonce replay window for inbound signatures. The verifier rejects signatures whose declared lifetime (`expires - created`) exceeds `window + created_skew_seconds` so a captured signature cannot outlive its nonce in the cache. |
| `verify_inbound.replay_cache.max_entries` | `10000` | Bound on the in-process replay cache. Zero uses the default; set a positive value to override. |

Default `signed_components` covers `@method`, `@target-uri`, `pipelock-mediation`, and `content-digest`. Override only if your verifier requires a different component set.

When enabled, the envelope carries these wire fields:

| Wire Key | Field | Description |
|----------|-------|-------------|
| `v` | Version | Envelope schema version (currently `1`) |
| `act` | Action | Classified action type (`read`, `derive`, `write`, `delegate`, `authorize`, `spend`, `commit`, `actuate`, `unclassified`) |
| `vd` | Verdict | Enforcement verdict (`allow`, `block`, or `warn`) |
| `se` | SideEffect | Side effect description (empty when none) |
| `actor` | Actor | Agent identity string |
| `aa` | ActorAuth | Trust level of the actor field: `bound`, `matched`, `config-default`, or `self-declared` |
| `ph` | PolicyHash | First 16 bytes of SHA-256 of the active policy config (base64-encoded in MCP) |
| `rid` | ReceiptID | UUIDv7 receipt ID for correlation with flight recorder entries |
| `ts` | Timestamp | Unix timestamp (seconds) |
| `taint` | SessionTaint | Current session taint state (omitted when clean) |
| `task` | TaskID | Task boundary ID (omitted when no active task) |
| `auth` | AuthorityKind | Authority type backing this action (omitted when absent) |
| `authr` | AuthorityRef | Authority reference (omitted when absent) |
| `reauth` | RequiresReauth | `true` when the action requires re-authorization (omitted when false) |

**Inbound stripping:** Pipelock strips any inbound `Pipelock-Mediation` header and any `pipelock`-prefixed members from `Signature` and `Signature-Input` headers before processing. This prevents agents or upstream proxies from forging mediation metadata. The strip path parses `Signature` / `Signature-Input` as RFC 8941 dictionaries via httpsfv so commas inside quoted parameter values do not corrupt surviving members.

**Redirect refresh:** On internally followed, allowed fetch-proxy redirects, pipelock rebuilds the `Pipelock-Mediation` header so `@target-uri`, `hop`, `ph`, and `action` reflect the redirected leg. Stale `Content-Digest` is dropped and the signature is re-attached when signing is enabled. The `hop` dictionary key counts refresh hops; original requests omit it. Absolute-URI forwarding retains existing target admission for redirects the outbound client could follow, then scans the origin's `3xx` response before returning `Location` and its separate `Set-Cookie` headers to the client. Responses already left unfollowed, such as a `307`/`308` with a non-replayable body, keep that behavior. Each client-followed request has full admission, a fresh action/receipt ID and a fresh envelope, without an inherited redirect hop. The browser owns cookie state and the redirect limit; the internal fetch-chain counter does not span these separate requests. Preflight approval is not reused, so confirmation policies can prompt again for the actual request.

**Reverse-proxy signing:** Envelope signing runs in an `http.RoundTripper` wrapper installed on `httputil.ReverseProxy.Transport`, so `@target-uri` reflects the post-Director upstream URL rather than the inbound relative path.

**Inbound verification:** When `verify_inbound.enabled` is true, Pipelock verifies the inbound `Pipelock-Mediation` header and matching RFC 9421 signature against `trust_list` before stripping those headers and forwarding the request. Missing signatures fail before any request body is buffered. Signatures must include `created`, `expires`, and `nonce`; the nonce is stored in a bounded in-process replay cache. The verifier additionally enforces three federation guards: (1) the signature's declared lifetime is capped at `replay_cache.window + created_skew_seconds` so a captured signature cannot outlive its nonce in the cache, (2) when a trusted key declares `trust_domains`, the SPIFFE trust domain in the envelope's `actor` must match — preventing a compromised partner key from impersonating another peer, and (3) SPIFFE actors are parsed strictly (no userinfo, no port in trust domain, no `..` or empty path segments) so an actor allowlist comparison cannot be bypassed via traversal or smuggled authority components.

**Well-known key directory:** A signing proxy exposes its current envelope public key at `/.well-known/http-message-signatures-directory` with short cache headers. Unsigned envelope configurations return 404.

## Browser Shield

Browser Shield is opt-in. By default, `browser_shield.enabled` is `false`.
The other Browser Shield defaults are populated so operators can enable the
feature with a small config change instead of defining every rewrite knob.

Browser Shield sanitizes shieldable HTML and SVG responses before they reach
the agent browser. It removes hidden agent traps, tracking image elements,
prefetch links, and SVG active content. Existing inline scripts and standalone
JavaScript responses keep their original bytes. JavaScript still goes through
normal response scanning. Browser Shield doesn't attempt to solve CAPTCHAs,
bypass bot management, forge browser integrity telemetry, or make unsupported
websites accessible to automation.

```yaml
browser_shield:
  enabled: true
  strictness: standard
  max_shield_bytes: 5242880
  oversize_action: scan_head
  exempt_domains:
    - challenges.cloudflare.com
    - developer.mozilla.org
    - docs.github.com
    - github.dev
    - go.dev
    - pkg.go.dev
    - vscode.dev
    - hcaptcha.com
    - www.recaptcha.net
  strip_extension_probing: true
  strip_hidden_traps: true
  strip_tracking_pixels: true
  inject_fingerprint_shims: false
  tracking_domains: []
```

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `enabled` | bool | `false` | Master switch for response rewriting |
| `strictness` | string | `standard` | Rewrite posture: `minimal`, `standard`, or `aggressive` |
| `max_shield_bytes` | int | `5242880` (5 MiB) | Normal maximum shieldable response body size before `oversize_action` applies. On forward, TLS-intercepted, and reverse traffic, matching `response_scanning.size_exempt_domains` use the bounded `size_exempt_scan_max_bytes` ceiling for whole-body shielding. |
| `oversize_action` | string | `scan_head` | Oversize behavior: `block`, `scan_head`, or `warn`; `warn` is only valid with `strictness: minimal` |
| `exempt_domains` | []string | challenge providers plus common developer documentation/browser IDE hosts | Hostnames that skip Browser Shield rewriting only; other response policies still apply, and forward, TLS-intercepted, and reverse traffic still refuses incomplete responses |
| `strip_extension_probing` | bool | `true` | Remove browser-extension URLs outside existing scripts. No script is injected: replacing the page's `fetch` or `XMLHttpRequest` is what bot-verification services such as Cloudflare test for, so a shielded browser would be challenged on ordinary navigation |
| `strip_hidden_traps` | bool | `true` | Remove hidden prompt-trap content. A CSS-hidden or `aria-hidden="true"` `div`, `span` or `p` whose text, read with tags removed and character references decoded, carries an instruction word such as "ignore" or "disregard" is removed whole. When it holds interface markup (a form, input, button, link, image, list, table or similar) it is an application view waiting to be shown, so its markup stays and only the text carrying those words is removed. An `aria-hidden="true"` element of another tag whose own text carries such a word, and an HTML comment that does, are also removed. Markup is read with the HTML tokenizer, so text inside a comment, an attribute value, or a `script`, `style`, `textarea` or `title` body is never treated as an element. Which words count follows the built-in wording rules. With those rules off, nothing is stripped for those words. With `prompt_injection_detection.action: warn`, the content is delivered unchanged and one warning is logged. `prompt_injection_detection.enabled: false` turns this word pass off. A hidden-trap strip never adds adaptive score. Response scanning is a separate control: it can be disabled independently, its default action is `warn`, and its patterns are narrower than these words |
| `strip_tracking_pixels` | bool | `true` | Remove 1x1 tracking images and prefetch links outside existing scripts |
| `inject_fingerprint_shims` | bool | `false` | Inject an HTML browser-fingerprinting shim where supported; the shim suppresses `sendBeacon` at runtime but doesn't rewrite the page's JavaScript. The shim returns fixed canvas and WebGL values, which bot-verification services such as Cloudflare Turnstile read as a tampered browser, so leave it off for a browser that must pass those checks |
| `tracking_domains` | []string | `[]` | Additional tracking hostnames for the shield engine. Exact hostnames only: entries are matched literally, so a wildcard is refused at load rather than accepted and silently never matched. |

For production soak, start with:

```yaml
browser_shield:
  enabled: true
  strictness: minimal
  oversize_action: scan_head
```

Then monitor shield receipts, response rewrite metrics, adaptive session score
movement, block deltas, and application breakage before moving to the standard
fail-closed posture. Use `oversize_action: warn` only for short, explicitly
scoped diagnostics because it returns oversized shieldable bodies unchanged.

Forward, TLS-intercepted, and reverse proxy traffic refuses every partial (`206`) or not-modified (`304`) response with `response_incomplete` before response-scan exemptions, Shield exemptions, media policy, or budget truncation. Request the complete resource. On those three transports, `browser_shield.exempt_domains` skips Shield rewriting only and cannot permit a partial response. Fetch does not apply this refusal. When Shield is enabled, fetch blocks a partial HTML or SVG response that Shield would rewrite, because rewriting a fragment invalidates its upstream byte range even when the body length stays the same. A Shield-exempt host skips that check, so a partial HTML response can be delivered; a declared SVG is still refused by media policy until Shield validates a complete body. When Shield is disabled, fetch delivers partial HTML unless another policy refuses it.

On fetch, other response policies also preserve byte-range integrity: a partial response is blocked if response-scanning strip would change it, if its encoded body would need decoding for inspection, or if an agent byte budget would truncate it. On forward, TLS-intercepted, and reverse traffic, the earlier `response_incomplete` refusal applies to every `206` and `304`, regardless of those conditions. These refusals do not affect complete responses.

When Browser Shield rewrites a response, Pipelock adds `X-Pipelock-Shield-Rewrite` before sending it to the client. Its value lists non-zero rewrite categories in fixed order, for example `extension=1,tracking=1,trap=2`; clean and unchanged responses omit the header. `extension` counts stripped extension URLs plus the opt-in fingerprint shim when it is injected, and `trap` includes hidden traps plus SVG active-content removals. The fetch endpoint also returns the same value in its `shield_rewrite` JSON field. The header is available on buffered fetch, forward-proxy, TLS-intercepted CONNECT, and reverse-proxy responses; streaming responses are not rewritten and therefore never carry it.

Response injection findings survive Browser Shield rewriting and still follow the configured response action. Fetch scans the title and readable text together, plus hidden content. When Shield changes the body, fetch also scans those original representations, including its existing raw HTML fallback when readability yields no text. Forward, CONNECT and reverse proxy paths scan response bytes. Successful readability extraction excludes executable inline JavaScript and markup. Images are scanned as the existing media policy leaves them: metadata and trailing bytes that policy removes are not retained, while metadata it keeps (policy off, metadata stripping off, or a shipped challenge host) is. Fetch continues to refuse a response when it detects hidden injection and can't extract readable content. That refusal is one block receipt and, except on an exempt domain, the hard-block adaptive signal, including when the configured action is warn, strip, or ask. An exempt domain still does not escalate, and it still does not deliver the response. Each response produces one combined response-scanning decision for adaptive enforcement. Scanner stripping operates on the rewritten content, so it can't restore bytes Shield removed. Fetch strips content only when the separately delivered title remains safe. The `browser_shield_rewrite` receipt's pattern field includes retained injection classifications.

## Media Policy (v2.1)

Controls how media responses (image, audio, video Content-Type) are handled. Pipelock cannot inspect pixels or audio frames for embedded instructions, so this section reduces exposure by stripping unused media types, enforcing size limits, surgically removing metadata from allowed images, and emitting exposure events.

```yaml
media_policy:
  enabled: true
  strip_images: false
  strip_audio: true
  strip_video: true
  allowed_image_types:
    - image/png
    - image/jpeg
    - image/webp
    - image/avif
    - image/gif
    - image/x-icon
    - image/vnd.microsoft.icon
  strip_image_metadata: false
  deliver_checked_svg: true
  max_image_bytes: 5242880
  log_media_exposure: true
```

Omitting a field from YAML produces the default in the table below, not the Go zero value.

| Field | Type | Default (when omitted) | Description |
|-------|------|------------------------|-------------|
| `enabled` | *bool | `true` | Master switch for media policy enforcement |
| `strip_images` | *bool | `false` | Reject all `image/*` responses |
| `strip_audio` | *bool | `true` | Reject all `audio/*` responses |
| `strip_video` | *bool | `true` | Reject all `video/*` responses |
| `allowed_image_types` | []string | PNG, JPEG, WebP, AVIF, GIF and icons, as listed above | Image media types allowed when `strip_images` is false. A body declared as one of the default types must carry an allowed image format, or it is refused |
| `strip_image_metadata` | *bool | `false` | Remove JPEG APP1/APP2/APP13 segments and PNG text/eXIf chunks from images the agent receives. Other metadata and formats aren't changed. Images from Cloudflare's challenge host `challenges.cloudflare.com` are passed through unmodified, because a bot-verification challenge may read them byte for byte; type and size limits still apply |
| `deliver_checked_svg` | *bool | `true` | Deliver an SVG that passes the [SVG check](#svg-active-content-hardening) when Browser Shield isn't handling the host. `false` refuses it. A failed or incomplete check always refuses |
| `max_image_bytes` | int64 | `5242880` (5 MiB) | Reject images larger than this before parsing |
| `log_media_exposure` | *bool | `true` | Emit `media_exposure` events for allowed media responses |

Media policy blocks a partial (`206`) image response only when stripping would change its bytes. On forward, TLS-intercepted, and reverse proxy traffic, the earlier full-response policy refuses every `206`, including unchanged images and hosts exempt from Shield rewriting. Request the complete image; `media_policy.strip_image_metadata: false` does not bypass that refusal.

The `strict` preset allows only PNG and JPEG, removes their metadata, and refuses SVG unless you turn on Browser Shield. The `hostile-model` preset refuses all images.

### Metadata stripping

Metadata removal is off by default, so an image reaches the agent exactly as the site sent it. Turning it on can change how a picture looks: a photo that relies on its EXIF rotation tag appears unrotated, and one with a color profile can look different. It doesn't stop a secret from leaving, because it only touches images the agent receives. Request body scanning covers uploads. When `strip_image_metadata` is `true`:

For JPEG images: strips APP1 (EXIF, XMP), APP2 (ICC profile, FlashPix), and APP13 (IPTC, Photoshop) marker segments. APP0 (JFIF header) is preserved. Pixel data is never decoded or re-encoded. Bytes after the canonical EOI marker are truncated and the cleaned image is forwarded instead of failing closed.

For PNG images: strips tEXt, iTXt, zTXt (text metadata), and eXIf (EXIF) chunks. All other chunks (IHDR, IDAT, PLTE, tRNS, IEND) pass through with their original CRCs. Bytes after the canonical IEND chunk are truncated and the cleaned image is forwarded instead of failing closed.

### SVG active content hardening

SVG (`image/svg+xml`) is never in the allowed image types list. SVG is active content, so it reaches the client only after Pipelock has parsed and validated the complete body as an SVG document with no active content. When Browser Shield handles the host, it also validates the rewritten body it delivers. When Shield is off (the default) or the host is in `browser_shield.exempt_domains`, Pipelock runs only that validation and delivers the original bytes; no other part of Browser Shield runs, so web pages aren't changed. Set `media_policy.deliver_checked_svg: false` to refuse SVG in that case, as the `strict` preset does. This applies on the fetch endpoint, the forward proxy, TLS-intercepted CONNECT, and the reverse proxy. While media policy is on, SVG in an MCP tool result is refused, checked or not. The check applies to a response declared as SVG: the same document sent as `application/xml` or another type is handled as that type.

Validation refuses the whole response (`403`, block reason `media_policy`) when the document contains a script, `foreignObject`, or embedded-frame element in any namespace; an animation that targets anything other than a geometry, transform, or paint attribute (for example `href`, an `on*` handler, `style`, or `xml:base`); an XHTML or MathML element; an `on*` event handler; a fetching reference (`href` on `use`, `image`, `pattern`, `feImage`, `textPath`, and similar elements) that is not an in-document `#fragment`; a hyperlink with a scheme other than `http`, `https`, or `mailto`; a CSS `url()` that is not a `#fragment` (in a `style` attribute, a presentation attribute such as `fill`, or a `<style>` element), `@import`, or a CSS escape in a stylesheet; a DOCTYPE internal subset or other directive; a processing instruction other than the XML declaration; a document charset other than UTF-8 or UTF-16; or malformed XML. The block reason names the construct, never the document's content. Ordinary tool output, including namespace declarations, RDF metadata, editor namespaces, gradient `url(#id)` references, and hyperlinks, is accepted.

When Browser Shield isn't handling the host, the HTTP charset must also agree with the checked bytes. UTF-8 and UTF-16 are supported. A header that names `us-ascii`, `iso-8859-1`, `windows-1252` or an alias of them such as `latin1` passes when the document is plain ASCII. Any other charset is refused.

SVG is refused, whatever the document contains, whenever that complete validation did not happen: a partial (`206`) response, a body over the whole-body Shield limit, with Shield on or off and under every `oversize_action` (`max_shield_bytes`, or `response_scanning.size_exempt_scan_max_bytes` for a `size_exempt_domains` host on forward, TLS-intercepted, and reverse traffic), or a compressed body that cannot be decoded. A response is treated as SVG when any `Content-Type` value a browser would use declares it, including a comma-combined or repeated header. `media_policy.enabled: false` does not remove this requirement, and `media_policy.strip_images: true` refuses SVG with the other images. With response scanning enabled, an eligible complete forward or TLS-intercepted response from a host in `response_scanning.exempt_domains` streams without inspection unless it is an event stream or declared SVG. Fetch, reverse, and WebSocket response scans still run for exempt hosts, with wording matches only warned.

### Validation

- `allowed_image_types` entries must be `image/*` media types with concrete subtypes (no wildcards)
- `image/svg+xml` is rejected in `allowed_image_types` (SVG is active content)
- `max_image_bytes` must be non-negative (0 means use the 5 MiB default)
- Validation runs regardless of whether `enabled` is true, so re-enabling on reload cannot introduce malformed values

## Conductor Follower (v2.7, Enterprise)

Follower-side configuration for joining a [Conductor](guides/conductor.md)-managed fleet. The `conductor:` block is local control-plane plumbing, not scanner policy, and is excluded from the canonical policy hash. Any build parses the block, but `enabled: true` requires an enterprise build with the `fleet` license entitlement and fails closed otherwise.

```yaml pipelock-fragment
# pipelock-fragment-id: conductor-follower
conductor:
  enabled: true
  conductor_url: https://conductor.example.internal:8895
  org_id: org-vendor
  fleet_id: prod
  instance_id: edge-01
  labels:
    ring: canary
    region: us-east
  trust_roster_path: /etc/pipelock/trust-roster.json
  trust_roster_root_fingerprint: <sha256-of-trust-root>
  server_ca_file: /etc/pipelock/conductor-ca.pem
  client_cert_path: /etc/pipelock/follower.crt
  client_key_path: /etc/pipelock/follower.key
  bundle_cache_dir: /var/lib/pipelock/bundles
  durable_audit_queue_dir: /var/lib/pipelock/audit-queue
  # Optional: set to enable AES-GCM encryption for durable audit queue records.
  # When unset, the queue remains plaintext-compatible and validation emits a warning.
  durable_audit_queue_keyring: /etc/pipelock/secrets/audit-queue-keyring.json
  enrollment_token_path: /etc/pipelock/conductor/enrollment-token
  poll_interval: 30s
  honor_remote_kill_switch: true
```

| Field | Default | Description |
|-------|---------|-------------|
| `enabled` | `false` | Join a Conductor fleet. Requires an enterprise build with the `fleet` entitlement; fails closed without it. |
| `conductor_url` | (required) | HTTPS URL of the Conductor follower API. |
| `org_id` / `fleet_id` / `instance_id` | (required) | Fleet identity tuple. Each must match the canonical identifier pattern (ASCII alphanumeric plus `_-.`, max 128 bytes). |
| `labels` | (none) | Follower's self-declared audience labels (e.g. `ring: canary`). The leader targets policy bundles, rollback authorizations, and remote-kill messages at a subset of followers by label selector; this follower accepts a label-scoped message only when **every** audience label key matches one of these labels (a follower with no labels, or a different value, is not in the audience and the message is withheld — fail closed). Each key and value must be a non-empty identifier matching the canonical pattern (ASCII alphanumeric plus `_-.`, no leading punctuation) so it stays targetable by a leader selector; keys are max 128 bytes and values are max 256 bytes. Empty or malformed keys/values are rejected at startup. Restart-only, like the rest of the conductor block. |
| `trust_roster_path` | (required) | Signed trust roster file naming the keys this follower accepts. |
| `trust_roster_root_fingerprint` | (required) | SHA-256 pin of the trust roster's root key. Must be non-empty. |
| `trust_roster_root_mldsa_public_key` | empty | Independently pinned ML-DSA-87 roster root public key in hex. A roster with ML-DSA keys requires this pin and both root signatures. Restart to change the pin. |
| `server_ca_file` | (required) | CA bundle used to verify Conductor's TLS server certificate. |
| `client_cert_path` / `client_key_path` | (required) | Follower mTLS client certificate and private key. |
| `bundle_cache_dir` | (required) | Directory caching verified policy bundles across restarts. |
| `durable_audit_queue_dir` | (required) | On-disk queue for signed evidence batches awaiting delivery to the audit sink. |
| `durable_audit_queue_keyring` | (none) | Optional encryption keyring for durable queue records. When unset, the follower keeps the plaintext-compatible queue format and emits an advisory warning that records are unencrypted at rest. Set this absolute path to enable AES-GCM encryption; it must be outside `durable_audit_queue_dir` and mounted from a separate Secret or volume. |
| `audit_signing_key_id` | `instance_id` | ID for the audit signer. The follower uses the flight recorder's signing key for audit batches and signed applied state. Enroll the corresponding public key under this ID. |
| `audit_mldsa_signing_key_path` | empty | Absolute path to an owner-only ML-DSA-87 key file with purpose `audit-batch-signing`. With this set, the follower emits dual-signed audit batches and applied-state heartbeats. Register the partner public key under the same audit signer ID on initial enrollment; for an already enrolled follower, rotate to a new audit signer ID. Restart to load the file. |
| `recorder_key_id` | `instance_id` | Identifies the recorder signing key in the audit batch. A separate ID does not select a different private key. |
| `enrollment_token_path` | (none) | Absolute path to a single-use enrollment token file with no world-writable ancestor. When configured, enrollment failure stops startup. A marker in `bundle_cache_dir` skips the request on matching org, fleet, instance and audit key ID. Changing key bytes alone does not refresh enrollment. If local persistence fails after server acceptance, check `fleet status --json` and the token state. A new token alone cannot replace an active enrollment. Omit this setting for out-of-band enrollment with `pipelock conductor enroll`. That command does not write a local marker. Without a matching marker the follower skips its runtime status POST. See [follower enrollment](guides/conductor-production-runbook.md#5-enroll-followers). |
| `poll_interval` | `30s` | How often the follower polls Conductor for bundles and coordination state. |
| `honor_remote_kill_switch` | `true` | Act on a signed fleet-wide remote-kill message. |
| `emergency_stream` | `true` | Reserved (see below). |
| `created_skew_seconds` | `60` (max `300`) | Reserved (see below). |
| `max_min_version_major_skew` | `0` | Reserved (see below). |
| `max_min_version_minor_skew` | `1` | Reserved (see below). |
| `max_capability_threshold` | `7` | Reserved (see below). |
| `stale_policy.grace_multiplier` | `1` | Number of original bundle-validity windows added after expiry before the after-grace action applies. Must be greater than zero. |
| `stale_policy.after_grace` | `strict_deny_all` | Runtime action after the grace window. `strict_deny_all` engages the independent `conductor_stale` kill switch source; `continue_last_known_good` keeps serving the expired last-applied bundle and emits an advisory warning. |

When `enabled: true`, validation additionally requires the [flight recorder](#flight-recorder-v21) enabled with `sign_checkpoints: true` and a configured `signing_key_path` (a follower must produce signed evidence to participate), all required file paths absolute, and no world-writable ancestor directory on any configured path. `durable_audit_queue_keyring` is validated only when set; an unset keyring is valid but warns because the durable queue is unencrypted at rest.

**Stale-policy enforcement.** The follower evaluates the active bundle
immediately at startup and on the runtime check interval. A missing, unreadable,
or corrupt active bundle engages `conductor_stale` regardless of
`after_grace`. An expired bundle remains last-known-good through the configured
grace window. After that window, the default `strict_deny_all` action engages
the kill switch until a fresh in-grace bundle applies;
`continue_last_known_good` keeps serving the last applied bundle with a
weakened-posture warning. These fields are restart-only.

**Reserved fields.** `emergency_stream`, `created_skew_seconds`,
`max_min_version_major_skew`, `max_min_version_minor_skew`, and
`max_capability_threshold` are parsed and validated but are not yet consumed by
the follower runtime. They reserve the config surface for later emergency-stream
and capability-negotiation work.

See the [Conductor guide](guides/conductor.md) for the full architecture, server-side flags, and licensing.

## Validation Rules

The following are enforced at startup:

- Strict mode requires a non-empty `api_allowlist`
- All DLP and response patterns must compile as valid regex
- `secrets_file` must exist and be a regular file. On Unix it must not grant group write or execute, or any access to other users. Modes 0600 and 0640 pass, and group read is allowed for Kubernetes Secret volumes. Windows doesn't check its permissions.
- MCP tool policy requires at least one rule if enabled
- Kill switch `api_listen` must differ from the main proxy listen address
- WebSocket `strip_compression` must be true when scanning is enabled
- Reverse proxy `upstream` must be a valid http:// or https:// URL when enabled

## Reverse Proxy

Generic HTTP reverse proxy mode that sits in front of any service and scans traffic bidirectionally.

```yaml
reverse_proxy:
  enabled: false
  listen: ":8890"
  upstream: "http://localhost:7899"
  max_inflight_scan_bytes: 201326592  # 192 MiB across buffered request scans
```

| Field | Default | Description |
|-------|---------|-------------|
| `enabled` | `false` | Enable reverse proxy mode |
| `listen` | (required) | Listen address for the reverse proxy |
| `upstream` | (required) | Upstream service URL to forward to |
| `max_inflight_scan_bytes` | `201326592` | Per-instance byte budget for buffered request-body scans. A request that cannot reserve capacity is denied before its body is read. Must be at least `request_body_scanning.max_body_bytes` when request-body scanning is enabled. A gzip or deflate request body reserves three times `max_body_bytes`, for the bytes as sent and the decoded copies; with a smaller budget those requests are refused with 503. |

### Submit Profile

`profile: submit` narrows a reverse-proxy listener for controlled submission endpoints. It preserves the generic reverse-proxy body and response scanning, then adds method and path gates, a trusted upstream declaration, an explicit body cap, a per-request timeout, and a full upstream URL scan before forwarding.

```yaml
reverse_proxy:
  enabled: true
  listen: "127.0.0.1:8890"
  upstream: "https://submit.example.com:443"
  profile: submit
  allowed_methods: ["POST"]
  allowed_paths:
    - exact: "/v1/batch"
  trusted_upstream:
    host: "submit.example.com"
    port: 443
    reason: "submission endpoint"
    added: "2026-05-26"
  max_body_bytes: 1048576
  request_timeout_seconds: 10
```

| Field | Default | Description |
|-------|---------|-------------|
| `profile` | `""` | Empty keeps generic reverse-proxy behavior. `submit` enables the constrained submission gate. |
| `allowed_methods` | `["POST"]` | HTTP methods allowed by the submit listener. Values must be known methods (the standard verbs plus the safe body-bearing `QUERY` method). |
| `allowed_paths` | required | Exact canonical paths allowed by the submit listener. Entries must start with `/`; encoded dot, slash, backslash, semicolon path parameters, and non-canonical request paths are rejected. |
| `trusted_upstream` | required | Durable, auditable host+port trust declaration. `host` and `port` must exactly match `upstream`; IP literals are rejected; `reason` and `added` are required. Optional `expires` has no maximum because this is reviewed rather than churned through an expiry; an expired date still fails config load. There is no automatic review or last-used signal today, so operators must review these entries through their normal configuration review. |
| `max_body_bytes` | required | Positive listener body cap. The effective cap is the smaller of this value and `request_body_scanning.max_body_bytes`. |
| `request_timeout_seconds` | required | Positive total request timeout for the submit listener, including scanning and upstream forwarding. |

`profile: submit` dials the upstream through the same SSRF-safe dial path the fetch and forward proxies use: DNS is resolved and every resolved IP is validated against the internal CIDR blocks before the connection is made, closing the DNS-rebinding window. Generic reverse-proxy mode (no `profile`) keeps the default dialer, since the operator is presumed to have already chosen that upstream. In addition, the submit listener constrains the destination to the exact configured host+port and runs the upstream URL through the scanner before forwarding.

### CLI flags

```bash
pipelock run --reverse-proxy --reverse-upstream http://localhost:7899 --reverse-listen :8890
```

### Scanning behavior

For buffered response scanning, the reverse proxy has a fixed 1 MiB ceiling, except that it reads an image media policy allows up to `media_policy.max_image_bytes`. A larger response blocks unless its host is in `response_scanning.size_exempt_domains`, which uses the configured bounded scan ceiling, or it qualifies for the partial inspection described in "Oversized JSON without a host list" above. A response that exceeds that larger limit still blocks before any upstream bytes are delivered.

- **Request bodies:** Scanned for DLP patterns (secret exfiltration) using the `request_body_scanning` config
- **Request headers:** Scanned when `request_body_scanning.scan_headers` is enabled
- **Response bodies:** Checked by the wording rules that are on, using the `response_scanning` config. Ordinary responses aren't checked for secrets; event streams are
- **Request bodies:** Image, audio, and video uploads are scanned under `request_body_scanning`; a valid media signature is not an exemption. This detects plaintext secrets appended to a media file, not secrets steganographically embedded in its pixels or samples.
- **Compressed request bodies:** A single gzip, x-gzip, or deflate body is decoded and scanned within `request_body_scanning.max_body_bytes`. Other content codings are refused.
- **Compressed response bodies:** Decoded (gzip/deflate) and scanned when scanning is active; compressed SSE and undecodable encodings are blocked
- **Oversized request bodies:** Bodies above `request_body_scanning.max_body_bytes` are denied. Known oversized `Content-Length` values are rejected before reading; chunked bodies are bounded while read and also consume the reverse-proxy in-flight scan budget.
- **Scan admission exhaustion:** A request that cannot reserve capacity within `max_inflight_scan_bytes` is refused with 503 before its body is read, matching how Pipelock reports other temporary unavailability such as an engaged kill switch. This differs from the 413 an oversized body receives: 413 says the body will never be accepted at this cap, 503 says the instance is busy and the request is worth retrying.

### Hot-reload

The `listen`, `enabled`, and `upstream` fields cannot be changed via hot-reload (requires restart). All other scanning config (DLP patterns, response patterns, action, header mode) updates on reload.

## Live lock trust topology

The live-lock runtime activates per-agent behavioural contracts only after their candidate is signed by an operator-controlled activation key, and trusts that key only because the deployment-local roster names it under a fleet-root signature. Bootstrapping the roster is a one-time operator workflow.

Runtime config uses a nested environment tuple. All three keys are required when `learn_lock.enabled` is true. Use explicit empty strings for `tenant` or `deployment_id` only when the deployment is intentionally unscoped on that axis.

```yaml pipelock-fragment
# pipelock-fragment-id: learn-lock
learn_lock:
  enabled: true
  mode: shadow
  store_dir: /var/lib/pipelock/contracts/active
  roster_path: /etc/pipelock/roster.json
  environment:
    id: production
    tenant: vendor
    deployment_id: prod-us-1
  pinned_root_fingerprint: sha256:<64 lowercase hex>
  minimum_signatures: 1
```

The old string form, `learn_lock.environment: production`, is not accepted by the v2.4 runtime. Migrate it to the nested block before enabling live-lock with a v2.4 binary.

### Generating the roster

Two commands compose the trust topology:

- `pipelock signing key generate --purpose <purpose> --out <path>` writes a new Ed25519 keypair to a 0o600 JSON file with explicit purpose binding. Purposes cover deployment-level trust (root, activation, recovery, receipt, rules) and Conductor control-plane purpose strings; run `pipelock signing key generate --help` for the authoritative list and reserved-purpose notes. Conductor rollback, remote-kill, and trust-root-rotation are threshold key types — generate one key per approver and never deploy a single-signer authority.
- `pipelock signing receipt-rotation endorse --chain DIR --prior-key-file OLD --new-key-file NEW --root-key ROOT --out FILE` creates an old-key-signed successor authorization only after the pinned receipt chain verifies and ends in a signed clean-shutdown seal. It holds a cross-process ceremony lock through publication, using a persistent lock file on Windows, and fails closed on platforms without that locking support. It needs hard-link support for atomic create-only output. It does not replace keys or manage the Pipelock process.
- `pipelock signing roster build --root <root.json> --include id=,key=,purpose=,...` composes a signed `RosterEnvelope` from the root key plus a list of public-key includes. The output JSON is what `learn_lock.roster_path` consumes and what `pipelock signing roster verify` accepts. For a dual roster, set `pinned_root_mldsa_public_key` in the config and use `--mldsa-root-public-key` with the roster and lifecycle commands.

End-to-end example:

```bash
# Generate the fleet root.
pipelock signing key generate \
  --purpose roster-root \
  --out /etc/pipelock/keys/fleet-root.json

# Generate the operator activation key.
pipelock signing key generate \
  --purpose contract-activation-signing \
  --out /etc/pipelock/keys/activation.json \
  --id activation-primary

# Per-agent compile keys (existing command, agent-scoped keystore).
pipelock keygen agent-a
pipelock keygen agent-b

# Compose and sign the roster.
pipelock signing roster build \
  --root /etc/pipelock/keys/fleet-root.json \
  --include id=activation-primary,key=/etc/pipelock/keys/activation.json,purpose=contract-activation-signing,role=operator \
  --include id=agent-a,key=$HOME/.pipelock/agents/agent-a/id_ed25519.pub,purpose=contract-compile-signing \
  --include id=agent-b,key=$HOME/.pipelock/agents/agent-b/id_ed25519.pub,purpose=contract-compile-signing \
  --data-class internal \
  --out /etc/pipelock/roster.json

# Verify the signed roster against the printed root fingerprint.
pipelock signing roster verify \
  --path /etc/pipelock/roster.json \
  --root-fingerprint sha256:<from-key-generate-output>
```

The fingerprint printed by `pipelock signing key generate --purpose roster-root` is what `learn_lock.pinned_root_fingerprint` consumes. Pin it once at deployment time; the runtime rejects any roster that does not chain back to that exact value.

### Refusal cases

`pipelock signing roster build` refuses with a typed error when:

- two `--include` entries share the same `id`
- an `--include` `purpose=` flag disagrees with the file's `purpose` field (only enforced when the include points at a JSON keyFile; agent keystore `.pub` files have no purpose binding and rely on the operator-supplied flag)
- the `--data-class` value is not in `{public, internal, sensitive}` (`regulated` is rejected explicitly)
- an include passes `status=root` (the root entry is auto-included from `--root`)
- the `--root` file's purpose is not `roster-root`
- the output file already exists and `--force` is not set

All key files are written with `0o600` permission via atomic temp-file-then-rename, so a partial write cannot leave a malformed key on disk.
