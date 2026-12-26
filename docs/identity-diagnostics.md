# Check how the proxy resolved a request

`pipelock status --identity-url` adds a live identity check to the local status report. Run it from the same environment, source address and listener as the traffic you want to understand. A check from the host reports the host caller; it doesn't establish the identity of a contained process or a different client.

```bash
pipelock status --identity-url http://127.0.0.1:8888
pipelock status --identity-url http://127.0.0.1:8888 --json
pipelock status --identity-url http://127.0.0.1:8888 --identity-agent sample-client
```

The command connects directly to the chosen listener, as the command-launch readiness check does. It doesn't follow redirects, has a bounded timeout, and uses normal HTTPS certificate verification. `--identity-agent` sends a synthetic `X-Pipelock-Agent` header to show how that request resolves. Supplying a name doesn't authenticate it. No credentials are needed.

Plain `status` reads local configuration and audit history. Use
[`status --live`](cli/operator.md#check-the-listeners) separately to
check reachability. Use authenticated [`reload --status`](cli/reload.md)
to see what the daemon opened and what it observed on each socket.

The equivalent read-only API is `GET /health?identity=1` on the proxy listener. Plain `/health` retains its usual response. Identity diagnostics use the running edition's request resolver, including per-agent listener and source-CIDR bindings. The `identity` object reports only this caller, with no identity name, client address, credentials, session key, listener address or list of other agents. Responses carry `Cache-Control: no-store`.

| Field | Meaning |
| --- | --- |
| `runtime_source` | `loaded-runtime`: this check used the running proxy's loaded configuration and resolver. |
| `available` | Whether the runtime resolved this request using an available policy and entitlement. |
| `actor_auth` | The actual request grade: `bound`, `config-default`, `matched`, `self-declared`, or `unknown`. |
| `selection_method` | What supplied the label for this request. Possible sources are `listener`, `source_ip`, `config_default`, `header`, `query` and `fallback`. |
| `policy_binding` | Which policy the resolver actually selected. `named_profile` selects a named profile. `fallback` uses the default profile or the base policy. |
| `caller_authentication` | `unverified` for this probe. A route can establish a policy assignment without identifying the process using it. |
| `trusted_for_identity` | The envelope accepts this grade for a policy identity (`bound` or `config-default`). Several clients can have the same identity. |
| `default_identity_configured` | An operator default identity exists in this request's effective loaded configuration. |
| `bind_default_agent_identity` | The effective loaded setting that ignores self-declared names in favor of the configured default. |
| `tls_interception_enabled` | TLS interception is enabled in the effective loaded policy. |
| `request_body_scan_enabled` | Request-body scanning is enabled in that policy. |
| `scan_headers` | Request-header scanning is enabled in that policy. |
| `issuer_bound_session_cookies` | The effective issuer-evidence feature switch. |
| `issuer_id_evidence_eligible` | This request has a trusted actual grade and all four issuer prerequisites above are enabled. |

Read the three fields together. Two programs on one machine can both
report `bound`, `source_ip` and `named_profile`. The proxy selected a policy
by address. It cannot tell those programs apart. A dedicated listener
reports `listener` and gives every client that can reach it the same
assignment. The text report calls the envelope's trust decision
`envelope_trusted`.

A known name sent in a header can yield `matched`, `header` and
`fallback`. The name matched a profile. The proxy still applied its
default policy. A configured default can select policy without a
request-supplied name. If a binding loses entitlement, the reported method
can remain the same while the grade changes to `unknown` and policy to
`fallback`.

When an older proxy omits all three fields, the CLI reports `unreported`
for each. It rejects a partial set or an inconsistent combination.

## What local audit events add

Local request events can also record these three fields. A reverse proxy
reports `policy_binding=reverse` because its own policy applies even if the
source address supplies a named label. An explicit MCP profile reports
`selection_method=launch` for the invocation. Its launch record leaves
per-message caller authentication `unreported`. On the child HTTP proxy,
`child_proxy_credential` means this request presented the credential
issued for that invocation. Several processes can hold the same credential.

These diagnostics are unsigned. A missing field supplies no evidence.
For a verified MCP HTTP principal on an individual action, check the
[signed receipt](guides/receipt-verification.md) with a trusted key.

## How the grade affects other checks

The diagnostic never substitutes a detection-state bucket's identity for the actual request grade. Cross-request tracking can place an untrusted request in the configured default's bucket to prevent header rotation from splitting state; that placement doesn't prove identity binding.

Eligibility describes prerequisites for issuer-bound identifier evidence. It doesn't assert that an identifier was observed, that evidence exists, or that a future request will pass its other checks. Only mediated, intercepted HTTPS traffic can supply that evidence. This HTTP diagnostic doesn't establish MCP identity or inspect other transports' sessions.

For an intercepted request denied by path entropy, its operator `blocked` audit event also carries `issuer_id_evidence`. This field describes that request's destination history and prerequisites. It is absent from the client response and contains no object identifier or matched bytes. `disabled`, `untrusted_actor`, `store_unavailable`, and `stale_runtime` identify unavailable prerequisites. `destination_unknown`, `destination_history_missing`, and `destination_history_capacity` identify unavailable destination history. `caller_learning_frozen` identifies the caller-wide unknown-destination fallback. `destination_learning_frozen_unread_body`, `destination_learning_frozen_request_limit`, `destination_learning_frozen_destination_limit`, `destination_learning_frozen_total_limit`, and `destination_learning_frozen_stream` retain the first cause of lost destination history; `destination_learning_frozen_incomplete` is an unspecified cause. These freezes stop new learning while preserving existing exact ID proofs. `no_allowance` means learning is available but no ID allowance resolved the denial. The segment may never have arrived in a listing Pipelock read, may have been refused because the caller sent it first, may have been evicted, or may not be an object identifier. A fresh listing can help only while destination learning remains available. No category changes the original denial. Only a restart clears history, and it also clears every known ID. Disabling issuer evidence discards every known ID but keeps history; an enabled reload preserves both.

The live `identity` section and the remaining status fields have different sources. JSON reports `configuration_source: "local-configuration"` alongside the live section. The identity section reads loaded runtime state, including reloads; configuration fields describe the selected file or built-in defaults. A last request comes from local audit history and may predate this run. Editing a file doesn't prove the running service loaded it. Missing, malformed, unavailable, unhealthy or inconsistent live diagnostics cause a probe error instead of a locally inferred identity grade. The command omits remote bodies and sensitive connection details from those errors.
