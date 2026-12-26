# `pipelock reload`

Reload the running daemon's configured file and receive that request's activation result. The daemon loads the file under its own environment. Rejected candidates keep the working configuration and security downgrade checks remain enforced.

```bash
export PIPELOCK_API_URL=http://127.0.0.1:9090
# Set PIPELOCK_KILLSWITCH_API_TOKEN through your normal secret provisioning.
pipelock reload
pipelock reload --status --json
```

The command uses the existing authenticated admin API. Configure `kill_switch.api_token` or the daemon's `PIPELOCK_KILLSWITCH_API_TOKEN`. Without an API token there is no unauthenticated fallback. Routes use `kill_switch.api_listen` when configured, otherwise the shared proxy listener. For a shared listener, supply its base URL explicitly.

| Flag | Purpose |
|---|---|
| `--api-url` | Admin base URL; overrides `PIPELOCK_API_URL`. |
| `--api-token` | Bearer token; overrides `PIPELOCK_KILLSWITCH_API_TOKEN`. Prefer the environment or protected configuration over command-line credentials. |
| `--config` | Protected local file used only to resolve API connection credentials. It cannot choose the daemon's reload source. |
| `--status` | Query the current run, proxy listeners and last transaction without initiating a reload. |
| `--expect-instance ID` | With `--status`, require a previously saved `instance_id`. |
| `--json` | Print the daemon snapshot as JSON. |

Explicit or environment URL **and** token bypass local configuration loading. This permits recovery queries after the candidate YAML becomes invalid or disappears. Config-based connection resolution uses the same permission checks as `pipelock session`.

The API accepts `POST /api/v1/config/reload` and `GET /api/v1/config/status`. Both require the current bearer token, accept no body or query parameters, and return no configuration bytes or credential values. Token rotation takes effect through the existing admin authentication mechanism.

| Result | Meaning |
|---|---|
| `accepted` | The transaction applied its reloadable configuration. |
| `unchanged` | The completed attempt did not change runtime configuration or activation generation. |
| `rejected` | The candidate was refused before proxy publication; active identity is retained. |
| `restart_required` | Reloadable settings applied, but listed fields remain pending. The result may include both live changes and preserved settings. |
| `uncertain` | A failure occurred after publication or live/durable agreement could not be established. Traffic is denied through the uncertainty gate. Inspect daemon logs before recovery. |
| `compensated` | A Conductor transaction failed and restored the previous policy. |
| `unavailable` | The daemon has no reloadable configuration source. |

Exit zero requires `accepted` or `unchanged` with no pending restart fields. Rejection, partial application, uncertainty, compensation, unavailable service, unknown verdicts and malformed responses exit nonzero. A status query also exits nonzero when its reported state needs attention. There is no offline-validation fallback. Synchronous reload waits for completion or caller cancellation, without the short HTTP-client timeout used for status queries. A cancelled request or failed connection means the caller did not obtain a verdict; it doesn't prove that the daemon stopped processing the request. Query status before retrying an uncertain request.

Each snapshot includes a process `instance_id`, an `activation_generation`, the trigger, candidate raw `candidate_source_hash` when available, `last_accepted_source_hash`, `canonical_policy_hash`, verdict/reason, `pending_restart`, and `restart_required_fields`. It separately reports `reload_available` for synchronous file reload and `watcher_state` for automatic file/signal reload. Proxy readiness does not establish watcher availability.

Generation starts at one and advances when a publication changes the runtime configuration. Rejected attempts, identical retries and comment-only changes do not invent an activation. A restart creates a new process identity. Compensation can advance generation while restoring an earlier policy hash.

Raw source hashes identify file bytes, including comments. The last accepted source hash remains historical after partial application; it must not be interpreted as an effective whole-file identity. The canonical hash identifies the existing policy-semantic view, which excludes listener addresses and some operational settings. Neither hash proves that every candidate setting is live. Conductor bundles are enforcement-only input; their final snapshot is published after durable activation or compensation, and the whole-file accepted source hash is cleared. Their follower-local omissions do not create new restart drift.

Restart drift is recorded where the daemon preserves startup-bound settings. Pending fields remain visible across a rejected attempt. Reverting preserved settings to their live values and reloading clears that drift. Some containment fields instead require their documented install or firewall reconciliation command. The daemon cannot observe external firewall reconciliation, so its containment service fields remain pending until restart, including across repeated reloads. A restart resets this observation; it does not attest that external reconciliation succeeded. External file changes are observed when a reload attempt reads them; status is not a continuous comparison against disk.

Sentry client settings remain bound until restart, including disabling crash reporting. Live DLP changes still apply to traffic scanning. When the active crash-report scrubber differs from those DLP inputs, `sentry.scrubber` remains pending until restart or a reload restores matching inputs. This also covers changed contents at the same secrets-file path. A pending scrubber field means crash reports still use the startup redaction inputs.

Signal and filesystem reloads update the same snapshot. A queued signal remains attached to the newest coalesced candidate. systemd `STATUS` shows concise identity and verdict, but `READY=1` completes its notify-reload handshake even when the candidate is rejected. This command does not change installed units, `Type`, `ExecReload`, or `systemctl reload` exit semantics. Use `pipelock reload` when automation needs a synchronous activation verdict. See [systemd.service](https://www.freedesktop.org/software/systemd/man/latest/systemd.service.html) and [sd_notify](https://www.freedesktop.org/software/systemd/man/latest/sd_notify.html).

## What the daemon is serving

```bash
pipelock reload --status --json
pipelock reload --status --expect-instance "$saved_instance"
```

Save `instance_id` from a trusted observation if you need to follow one run.
A mismatch fails the second command and prints no snapshot. The comparison
happens locally. It detects a different reported run and cannot authenticate
the endpoint. Send the admin token only to your configured admin service.

The optional `runtime` section reports the base mode and enforcement setting,
forward and WebSocket proxy settings, TLS interception, kill switch state
and observation time. Older daemons can omit this section. The reload
verdict and its exit status still describe the configuration transaction.
A successful reload can leave an expected port closed.

When the daemon loads an `agents._default` profile, `runtime.default_profile`
shows its mode and enforcement setting after inheritance, even without a
dedicated port. For example, the base can have `enforce=true` while the
fallback has `enforce=false`. The shared port can serve several policies.
A source address or configured identity can select a different profile.
Use the [identity check](../identity-diagnostics.md) from the client's
environment to see how the proxy selected a policy for that request.
Older daemons can omit `default_profile`.

The command accepts responses up to 1 MiB (1,048,576 bytes). If a complete
status report is larger, for example because the file declares thousands of
profiles, the daemon omits the whole `runtime` section and still sends the
reload result and `instance_id`. Text output then says `runtime observations
unavailable from this daemon`.

Compare `runtime.listeners` with [the addresses in the file](operator.md#check-the-listeners).
`listen` records the configured address. `bound_address` records the address
the OS assigned. A profile listener can have its own mode and enforcement
setting. `unavailable_profiles` includes source-only profiles too.

| State | Meaning |
| --- | --- |
| `bound` | The daemon opened the socket. It has yet to enter the accept loop. |
| `accepting` | The listener entered its accept loop. Check reachability separately from the client. |
| `draining` | Shutdown started. |
| `closed` | The socket closed. Existing requests can still be finishing. |
| `close_unconfirmed` | The daemon could not confirm that the socket closed. |
| `omitted` | The daemon never bound the declared socket. Check the reason and the service's startup warnings. |

Activity starts with the first accept attempt. Each listener counts HTTP
requests, CONNECT admissions and WebSocket opens separately. An intercepted
tunnel can carry several requests. Encrypted passthrough hides those requests.
CONNECT stays pending while the proxy checks the TLS server name, even
after it sends HTTP 200. If the client requested an address and then named
a host, the listener counts one tunnel across both checks. A refusal at
either check or at session admission counts as blocked. An allow means the
proxy admitted the tunnel to interception or relay. It cannot confirm
that the client completed TLS.
The counters exclude health checks, admin traffic and individual WebSocket
frames. Other services such as MCP and reverse proxy have separate listeners.

`allowed` and `blocked` count proxy decisions. An upstream 403 can follow a
proxy allow. When the recorder is full and the proxy refuses a request,
the listener counts a block even though the client receives a 503.
`pending` means the handler has yet to record a decision. `unknown` counts
handlers that returned without one. Examples include malformed requests,
failed upstream connections and a client canceling while the proxy buffers
a response for inspection.

A stream can stay `pending` after the client receives data. For example,
the proxy can pass the first server-sent event and block the next one.
That request counts once, as `blocked`. A stream that finishes normally
counts as `allowed`. If the client, the upstream or a full recorder ends
an allowed response early, it still counts as `allowed`.

`last_decision` contains only the time, transport and verdict. Counts cover
this socket across reloads. Once it closes, only activity on existing
connections can extend the window. A new run starts a new window. A quiet
window cannot establish where a client sent its traffic.

If a clock correction puts the window or its last decision out of order,
the affected listener reports `activity unavailable` and omits `activity`
from JSON. The reload verdict, instance check and other listeners remain
available.
