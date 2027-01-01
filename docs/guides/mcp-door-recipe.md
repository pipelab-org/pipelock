# Protect an MCP endpoint with an external issuer

Use `mcp_door` to admit one enrolled caller to a self-hosted app's HTTP MCP endpoint. Your OpenID Connect issuer issues the access token. Pipelock verifies it and consumes it at the listener. Restrict direct access to the upstream to trusted callers, such as the Pipelock host.

In this example, the public MCP URL is `https://mcp.vendor.example/mcp` and the upstream is `https://app.example.com/mcp`. At your TLS frontend, route `/mcp` and `/.well-known/oauth-protected-resource/mcp` on `mcp.vendor.example` to the Pipelock listener. Use the exact public URL as the token audience, including the path.

## JWT verification

Use this option with an issuer that emits RFC 9068 access tokens. For the default setup, give the caller an RS256-signed access token with a JOSE header type of `at+jwt` or `application/at+jwt`. The token must carry `iss`, `aud`, `sub`, `client_id`, `iat`, `exp`, and `jti`.

If your issuer supports [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964.html), publish its ML-DSA public signing keys in the pinned JWKS. Set `signing_algorithms: [ML-DSA-65, ML-DSA-87]` to require ML-DSA. Include `RS256` in the list only while you intend to accept RSA tokens. Restart the listener after changing the list. The issuer still has to issue tokens with an allowed algorithm.

If an enrolled caller gets a 401, check the access token profile at the issuer before changing enrollment. A generic `JWT` header type fails verification. An `azp` claim alone doesn't supply the required `client_id`. Keep tokens out of logs and support requests.

Save your issuer's public RSA signing keys as a pinned JSON Web Key Set (JWKS) at `/etc/pipelock/issuer-public.jwks.json`. Keep the key IDs intact. Copy this example to `door.yaml` and replace the issuer, audience, subject, and client ID with your values. The enrollment must match the token's `sub` and `client_id` exactly.

```yaml
mcp_door:
  enabled: true
  mode: jwt
  issuer: https://idp.example.com/realms/example
  audience: https://mcp.vendor.example/mcp
  jwks_file: /etc/pipelock/issuer-public.jwks.json
  enrollments:
    - subject: caller-subject
      client_id: mcp-caller
```

### JWT verification with Keycloak

Keycloak can emit RFC 9068 access tokens directly so Pipelock verifies tokens locally with pinned keys, without a separate confidential introspection client or outbound calls from the listener to Keycloak. On the caller's Keycloak OpenID Connect client:

1. Under **Advanced**, enable **Use "at+jwt" as access token header type** (client attribute `access.token.header.type.rfc9068` = `true`, emitting `typ: at+jwt`; available from Keycloak 26.2) and set the access token signature algorithm to `RS256`.
2. Add an **Audience** protocol mapper (`oidc-audience-mapper`) with **Included Client Audience** empty, **Included Custom Audience** set to `https://mcp.vendor.example/mcp`, and **Add to access token** enabled.
3. Add a **Hardcoded Claim** protocol mapper (`oidc-hardcoded-claim-mapper`) with claim name `client_id`, claim value set to the caller's client ID (`mcp-caller`), JSON type `String`, and **Add to access token** enabled, because Keycloak emits `azp` rather than `client_id` by default.
4. From the realm JWKS endpoint (`/realms/<realm>/protocol/openid-connect/certs`), save only the keys with `"use": "sig"` and `"alg": "RS256"` to `/etc/pipelock/issuer-public.jwks.json`, inside the same `{"keys": [...]}` wrapper. Don't save the whole response: a default realm also publishes an `RSA-OAEP` encryption key, and Pipelock refuses a file that contains it. Keep the key IDs (`kid`) intact and the file non-group/world-writable. When the realm rotates signing keys, add the new key before the realm starts signing with it and keep the old one until its tokens expire. Write updates to a temporary file in the same directory and rename it into place so live requests never read a partial file. A token with an unknown `kid` fails closed with `503`.

JWT mode has no online revocation check. Keep access token lifespans short (for example 5 minutes), or use [Introspection with Keycloak](#introspection-with-keycloak) when you need online revocation or can't emit `at+jwt` tokens.

For long-lived MCP assistants, give each assistant its own pre-registered confidential OIDC client with PKCE (`S256`) rather than sharing one client or relying on dynamic client registration. Don't widen realm-wide online SSO session timeouts for unrelated apps. Use offline sessions instead:

- The assistant has to ask for one by adding `scope=offline_access` to its authorization request. Without it, the refresh token stays tied to the realm's online SSO session limits. The user also needs the realm `offline_access` role.
- Keycloak attaches `offline_access` as an optional client scope by default. Remove it from clients that shouldn't hold offline sessions.
- Turn on **Offline Session Max Limited** (`offlineSessionMaxLifespanEnabled`) on the realm. Without it, the offline user session has no maximum lifetime. The setting is realm-wide, so it also limits other apps' offline sessions.
- On each assistant client, set **Client Offline Session Idle** and **Client Offline Session Max** under **Advanced**. They can shorten the realm's offline limits for that client. Keycloak documents that the client Max applies only when the realm setting is on.

To revoke one assistant without affecting others, disable its client or revoke its offline session in Keycloak. Refreshes stop, and existing access tokens expire within their short lifespan. For immediate refusal, remove its `(subject, client_id)` pair from `mcp_door.enrollments` and from any `callers` or `except_callers` list, then restart. Startup refuses a tool rule that names an unenrolled pair, and also refuses an empty `callers` or `except_callers` list. If the revoked pair was the only entry in a `callers` list, remove that rule; if that leaves `mcp_tool_policy` with no rules, either add another rule if remaining callers still need restrictions or set `mcp_tool_policy.enabled: false` while keeping a nonempty `action` (for example `action: block`, since omitting `action` with no rules restores built-in rules) to disable this tool policy before restarting. If it was the only entry in an `except_callers` list, remove the `except_callers` key so the rule applies to every caller.

## Introspection with Keycloak

Use this option with a Keycloak realm whose access tokens don't match the JWT profile above. Keycloak allows introspection only when the confidential client's client ID is in the access token's `aud` claim. Pipelock also requires the public MCP URL in the introspection response's `aud`.

Add two Audience protocol mappers to a client scope assigned to the caller's client. On the first mapper, leave **Included Client Audience** empty and set **Included Custom Audience** to `https://mcp.vendor.example/mcp`. Keycloak uses a custom audience only when the client audience is empty, so the second mapper is separate. Set **Included Client Audience** to `mcp-introspector` and leave **Included Custom Audience** empty. On both mappers, leave **Add to access token** and **Add to token introspection** on. Assign the client scope to the caller's client as a **Default** client scope. Keycloak runs an **Optional** client scope's mappers only when the token request names that scope in its `scope` parameter, so a caller that omits it gets a token without either audience and Pipelock rejects it.

Use a confidential client named `mcp-introspector` for Pipelock to call the realm's introspection endpoint. Save its secret to `/etc/pipelock/introspection-client.secret`, with owner-only permissions (`0600` on Unix), readable by the account running Pipelock. For an enrolled caller's access token, check that the endpoint returns `active: true`, both audience values in `aud`, a future `exp`, and the enrolled `sub` and `client_id`. The enrollment's client ID is the **caller's** client ID. The top-level `client_id` under `mcp_door` identifies the confidential client that Pipelock uses for introspection.

Save this version as `door.yaml` if you're using introspection.

```yaml
mcp_door:
  enabled: true
  mode: introspection
  issuer: https://idp.example.com/realms/example
  audience: https://mcp.vendor.example/mcp
  introspection_url: https://idp.example.com/realms/example/protocol/openid-connect/token/introspect
  client_id: mcp-introspector
  client_secret_file: /etc/pipelock/introspection-client.secret
  timeout_seconds: 10
  enrollments:
    - subject: caller-subject
      client_id: mcp-caller
```

## Restrict a tool to selected callers

Add the `mcp_tool_policy` section below to the same `door.yaml` to reserve `publish_report` for the caller enrolled above. Other enrolled callers can still use tools outside the rule. A newly enrolled caller receives HTTP 403 for `publish_report` until you add its pair to `except_callers`. The complete JWT version of `door.yaml` then reads:

```yaml
mcp_door:
  enabled: true
  mode: jwt
  issuer: https://idp.example.com/realms/example
  audience: https://mcp.vendor.example/mcp
  jwks_file: /etc/pipelock/issuer-public.jwks.json
  enrollments:
    - subject: caller-subject
      client_id: mcp-caller
mcp_tool_policy:
  enabled: true
  action: block
  rules:
    - name: restrict-report-publishing
      tool_pattern: '^publish_report$'
      except_callers:
        - subject: caller-subject
          client_id: mcp-caller
```

## Check the setup

Run `pipelock check --config door.yaml` as the account that will start the listener. It exits successfully even when it prints an advisory, so read the output. It covers only the first step below. Do the other two after the listener is running.

1. **Verifier material.** In JWT mode, the operator pins the issuer's public signing keys in a local file. The listener verifies tokens locally. In introspection mode, the listener needs its own client secret and access to the issuer's introspection endpoint. `pipelock check` runs the listener's own startup check on the file, including its permissions and contents, and prints an advisory if the listener would refuse it. It doesn't contact the issuer, so it can't tell you whether the pinned keys are current or the issuer accepts the secret.
2. **OAuth discovery and sign-in.** Confirm the app can discover the resource and issuer, the browser can reach sign-in, and the OAuth client can exchange the code at the token endpoint. Match the registered redirect URI exactly. A tunnel to the MCP listener alone doesn't establish issuer access. If a hosted client or tunnel worker can't reach `/.well-known/oauth-protected-resource` discovery, and the client supports manual entry, configure the issuer's authorization and token URLs in the client and register its exact redirect URI at the issuer. When a tunnel worker routes its own outbound HTTPS traffic through a TLS-inspecting Pipelock proxy, configure the worker to trust Pipelock's CA (for example via `SSL_CERT_FILE`). Some runtimes ignore that variable; see [per-application trust](tls-interception.md#per-application-trust).
3. **End-to-end evidence.** To [check a signed reply](#check-a-signed-reply), first add [v3 receipts](receipt-verification.md#enable-v3-receipts) to `door.yaml`. The examples above don't write any.

## Start the listener

```bash
pipelock mcp proxy --listen localhost:8889 --upstream https://app.example.com/mcp --config door.yaml
```

Point your MCP client at the public MCP URL and send its access token in `Authorization: Bearer <access-token>`. Pipelock removes the door token before sending the request upstream. Startup refuses static upstream `Authorization` and `Proxy-Authorization` from `--header`, `--header-file`, or `--header-carrier`. Startup also refuses a username or password in the `--upstream` URL. Remove those settings when you enable the door.

| Response | Meaning |
| --- | --- |
| Upstream MCP response | The issuer's token matched the enrolled caller and the request passed Pipelock policy. |
| `401 Unauthorized` | The token was missing, invalid, or incomplete. Pipelock sends a `WWW-Authenticate: Bearer` challenge with the door's `resource_metadata` URL. |
| `403 Forbidden` | The verified caller lacks an enrollment or a required scope, or an enforcing tool policy denied the call. |
| `503 Service Unavailable` | The verifier timed out or returned an invalid response, or verifier keys or credentials became unavailable. Pipelock makes zero upstream dials for this request. |
| `400 Bad Request` | The token presentation was malformed, for example multiple `Authorization` values or an `access_token` query parameter. |

Listener logs record `pipelock: listener authentication refused` with the HTTP status (and OAuth error code when present) for `400`, `401`, and `403` door admission failures, and `pipelock: listener authentication unavailable` for `503` verifier or service failures, without logging tokens or headers. Enforcing tool-policy `403` refusals log under tool policy rather than listener authentication. A token naming a key ID that isn't in the pinned JWKS also counts as a `503`, so check the token's `kid` before treating that line as an outage.

Missing verifier material at startup prevents the listener from starting. Restart the proxy after editing `door.yaml`, including changes to enrollment. See [OAuth caller verification](../configuration.md#oauth-caller-verification-mcp_door) for claim validation, scopes, and verifier file rotation.

## Check a signed reply

Use a read-only tool with a known result. Choose a JSON-RPC request ID that's unique within the receipt stream, or run the read once in a fresh stream. Record the ID and what the client received. HTTP 200 can carry a JSON-RPC error. If Pipelock withholds a reply and sends an error, delivery of that error can still count as `completed`.

Stop the test listener cleanly to close the stream. Run `pipelock verify-receipt --chain <dir> --key <public-key>` with the recorder directory and a signer key you trusted before the test. Once [verification](receipt-verification.md#receipt-v3-readers) returns a pinned `VALID` result, inspect the matching action records in that same stream.

1. Check the request ID, method and target. Match `caller.authn` to `mcp_door_verified` and compare the issuer, resource, subject and client ID with the expected enrollment. The [caller summary](receipt-verification.md#count-caller-assertions) counts records. It can't identify a particular call.
2. For a forwarded read, count distinct `action_id` values in the matching `upstream_send` records. Continue only if you find exactly one. A single send can produce multiple records.
3. Match that `action_id` to the `parent_action_id` on the `downstream_delivery` records. Check every linked decision and outcome. A block followed by a completed error delivery means the original reply was withheld.
4. Confirm the client got the expected result. A signed send or a delivery count alone can't tell you whether the tool succeeded.
