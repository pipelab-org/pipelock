# pipelock session — operator CLI for airlock recovery

The `pipelock session` command group is the operator-facing surface on
top of pipelock's per-session airlock. Use it to inspect sessions that
adaptive enforcement has quarantined, explain why they are in their
current tier, and either release them back to normal or terminate them
entirely.

Every subcommand talks to the running pipelock instance's session admin
API. The admin API is gated by the `kill_switch.api_token` setting — if
you have not set that token, the CLI will refuse to connect. See
[configuration.md](../configuration.md) for the admin API options.

## Quick reference

| Command | Purpose |
|---|---|
| `pipelock session list [--tier hard] [--json]` | Enumerate sessions, optionally filtered by airlock tier |
| `pipelock session inspect <key> [--json]` | Full detail snapshot: tier, entry time, in-flight, recent events |
| `pipelock session risk [<key>] [--json]` | Compact adaptive risk view: score, level, block-all state, and auto-recover ETA |
| `pipelock session explain <key> [--json]` | Why the session is where it is: trigger, evidence, destination scopes, next auto-recovery time |
| `pipelock session reset <key> [--json]` | Clear adaptive score, airlock tiers, and `block_all` on an identity session without cutting connections. Keeps task and exposure state; may clear shared IP and enabled fragment/entropy tracking. |
| `pipelock session release <key> [--to none\|soft]` | Change airlock tiers only (session-wide and destination-scoped). Does not clear adaptive scores, `block_all`, or task/exposure state. |
| `pipelock session terminate <key>` | Reset adaptive state, request cancellation of registered streams, and clear enabled CEE state on an identity session. Not a full teardown: keeps task and exposure state. |
| `pipelock session recover <key> [--choice ...]` | Interactive workflow: inspect → explain → pick an action. Prefer `reset` when an identity session's adaptive score is the blocker; invocation sessions reject `reset` and `terminate` with 400. |
| `pipelock session deferred list [--json]` | Enumerate held (deferred) MCP actions awaiting an operator decision |
| `pipelock session deferred approve <defer-id>` | Approve a held action (opens it only if its rule permits) |
| `pipelock session deferred deny <defer-id>` | Deny a held action, resolving it closed (blocked) |

## What the tiers mean

Airlock has four tiers. The state machine moves sessions upward in
response to adaptive-enforcement escalations and downward in response
to configured timers or explicit operator action.

| Tier | Who can egress | Typical reason |
|---|---|---|
| `none` | Everyone | Normal steady state |
| `soft` | Everyone (observe-only) | Session crossed a `high` escalation threshold; logging and metrics record all traffic but no enforcement change |
| `hard` | Read methods only (GET/HEAD/OPTIONS) and fetch proxy | Session crossed `critical`; writes are blocked and long-lived connections are torn down |
| `drain` | No new traffic | Quarantine blocks admission. The tier can step down through configured recovery timers. |

Upward transitions happen automatically when adaptive enforcement
crosses a trigger threshold. Downward transitions happen automatically
when the tier timer expires — for example, `hard_minutes: 15` drops a
hard-tier session back to soft after 15 minutes without further
escalation. Operator commands override both.

## Typical airlock recovery workflow

```sh
# 1. Find quarantined sessions.
pipelock session list --tier hard

# 2. Figure out why one of them is quarantined.
pipelock session explain "agent|10.0.0.1"

# 3. Confirm the threat is resolved before releasing.
pipelock session inspect "agent|10.0.0.1"

# 4. Check adaptive risk and the auto-recover ETA.
pipelock session risk "agent|10.0.0.1"

# 5. If inspect shows airlock none and a destination is still blocked, reset.
pipelock session reset "agent|10.0.0.1"

# 6. Release session-wide airlock only when the global tier is the blocker.
pipelock session release "agent|10.0.0.1" --to none

# Or, to also request cancellation of registered streams while resetting adaptive/airlock state
# (keeps task/exposure; lifts quarantine — leave an untrusted session quarantined or move it to
# drain via /api/v1/sessions/{key}/airlock instead of terminating it):
pipelock session terminate "agent|10.0.0.1"
```

The interactive `pipelock session recover <key>` command runs the
inspect → explain → action portion of this workflow for the supplied
key (it does not perform the discovery/list step above). Use
`--choice reset|release-none|release-soft|terminate|leave` to script the
workflow non-interactively. Option 1 is reset, because release does not clear
a destination's accumulated adaptive score.

## Resolving the admin API endpoint

Every subcommand needs two pieces of config: the admin API URL and the
bearer token. They are resolved in this order:

1. Explicit flags: `--api-url`, `--api-token`
2. Environment variables: `PIPELOCK_API_URL`, `PIPELOCK_KILLSWITCH_API_TOKEN`
3. A pipelock config file, resolved via:
   - `--config` flag
   - `PIPELOCK_CONFIG` environment variable
   - `~/.config/pipelock/pipelock.yaml`
   - `/etc/pipelock/pipelock.yaml`

When the config file is used as the token source, the CLI refuses to
read world- or group-readable files — restrict your token file to
`0600` permissions before running any session command.

## Grant a task permission

After Pipelock records hostile exposure, a bound actor can retry an exact action with an operator grant. Find the session key and `current_task_id` through the authenticated `GET /api/v1/sessions` endpoint. For standalone MCP, this endpoint and `/task` are on the dedicated operator listener configured by `kill_switch.api_listen`. Pass the operator bearer token to both endpoints.

Send `POST /api/v1/sessions/{key}/task` with the current task ID and the verified action's selector. The action refusal includes the digest when this route is available. For MCP, copy the exact tool name, destination binding, and digest from the action you are approving. The MCP digest covers the compact JSON-RPC `params` bytes after input redaction, including the arguments, and is valid only in the proxy process that issued it. For visible forward HTTP, omit `tool` and supply the HTTP method and full outbound URL. The HTTP digest covers the effective end-to-end headers serialized by Go's `http.Header.Write`, a blank CRLF line, and the exact outbound body. Review the action before granting its digest.

```json
{
  "task_id": "task-ID-from-session-list",
  "permission": {
    "action": {
      "method": "tools/call",
      "destination": "binding-from-refusal",
      "tool": "write_file",
      "digest": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    },
    "expires_at": "2027-01-01T00:00:00Z"
  }
}
```

The API returns `204` on installation and `409` if the task generation has changed. Installation preserves the current taint. On an identity session, exact matches are valid until expiry or task rotation. An invocation session accepts the grant and still rejects rotation, so that grant lasts until expiry or the process exits. Use a short expiry for the intended operation.

## session list

```sh
pipelock session list [--tier none|soft|hard|drain|normal] [--json]
```

Enumerates every session the proxy currently tracks. Default output is
a human-readable table; `--json` returns the raw admin API response.

The `--tier` filter is validated both locally and on the server.
`normal` is accepted as an alias for `none`. Omitting `--tier` returns
all sessions regardless of tier.

## session inspect

```sh
pipelock session inspect <key> [--json]
```

Returns the full `SessionDetail` structure for the session, including
the tier entry time, adaptive escalation level, threat score,
auto-recover ETA, the in-flight request count, and the most recent 20
notable events (blocks, anomalies, and airlock transitions).

## session risk

```sh
pipelock session risk [<key>] [--json]
```

Shows the compact adaptive-enforcement state for one session: threat
score, escalation level, block-all state, auto-recover ETA, and the
operator recovery hint. The score and level are the session-wide
aggregate over every destination, and block-all and the airlock tier
shown here are the session-wide ones. HTTP findings are enforced per
destination, so a session whose aggregate reads `critical` can still
show `block_all: false` and tier `none` when no single destination has
reached critical; use `session explain` to see which destination scopes
are elevated or quarantined. When `<key>` is omitted, the command calls the
`adaptive whoami` endpoint and reports the risk state for the caller's
own identity session.

With a key, the text hint also reports any recorded cause of hostile task history, even when the adaptive level is `normal`. For example, an incomplete inspection can still matter after the score falls. Adaptive recovery leaves that history in place. Use `session inspect <key>` for details. The JSON view keeps `recover_hint`, `taint_level` and `finding_kinds` separate.

The auto-recover ETA is the earliest time the session becomes eligible
to drop one level. The background sweep applies it, so the actual
de-escalation can lag by up to `deescalation_check_seconds`.

## session explain

```sh
pipelock session explain <key> [--json]
```

Walks the operator through the state of the session:

- **tier** / **reason** — where the session sits and why
- **trigger** / **trigger_source** — which configured trigger fired
- **evidence** — the most recent event kind/target/detail that drove
  escalation
- **next_deescalation_tier** / **next_deescalation_at** — when the
  configured timer will automatically drop the tier

Sessions at the `none` tier return a `200` response. A destination-scoped
airlock still reports the hot adaptive-scope reason and destination
evidence. A session with no scoped quarantine returns
"session not quarantined" plus the most recent event (if any). That
makes it safe to call explain on any session as part of scripted
healthchecks.

## session release

```sh
pipelock session release <key> --to none|soft
```

Sets the session-wide airlock and every destination-scope airlock to a
lower tier via the admin API's airlock endpoint. The `--to` flag accepts
`none` (default), `normal` (alias for `none`), and `soft` (observe-only).
Release changes airlock tiers only. If an identity session's destination
is still denied because of its own score, use `session reset` to clear
adaptive state. Use the airlock endpoint directly for upward admin
overrides.

## session reset

```sh
pipelock session reset <key> [--json]
```

Clears an identity session's adaptive threat score, escalation level, every
destination-scoped airlock, and the `block_all` flag, and returns the
session-wide airlock to `none`. When the key includes a client IP, reset may
also clear shared per-IP burst/adaptive state and enabled cross-request
entropy/fragment tracking for that IP. In-flight connections are left
running. Reset keeps the current task and exposure/taint state; start a new
task only at a real context change (pending delivery can keep exposure
active).

Invocation sessions (ephemeral MCP transport keys like `mcp-stdio-42`,
`mcp-http-...`, `mcp-ws-...`) are rejected with a `400` error — those contexts
are not mutable through the admin API (a signed `--adaptive-reset-file`
control applies only to local subprocess MCP servers). A key that matches no
session returns a `404` error (CLI exit code `1`).

## session terminate

```sh
pipelock session terminate <key>
```

Resets an identity session's adaptive enforcement state (threat score,
escalation level, airlock tiers, `block_all` flag), requests cancellation of
registered long-lived streams, and may clear shared per-IP state and enabled
cross-request entropy/fragment tracking for both the named key (`agent|ip`)
and the folded client-IP key. Because the folded key is shared by every
self-declared or header-matched caller on that IP, their accumulated
cross-request evidence may be cleared too.

Terminate is **not** a full teardown: it keeps the current task and
exposure/taint state, and cancellation is requested only for registered
streams (not guaranteed for unregistered connections). Inspect any remaining
hold after terminate; start a new task only at a real context change
(pending delivery can keep exposure active).

Terminate rejects invocation sessions (ephemeral MCP transport keys
like `mcp-stdio-42`, `mcp-http-...`, `mcp-ws-...`) with a `400` error —
those contexts are not mutable through the admin API.

## session recover

```sh
pipelock session recover <key> [--choice reset|release-none|release-soft|terminate|leave]
```

Interactive recovery helper. Runs `inspect`, then `explain`, then
prompts for an action. Use `--choice` to skip the prompt in scripts.
The actions map to:

- `reset` — `session reset` (identity sessions only, clears adaptive score and airlock tiers)
- `release-none` — `session release --to none`
- `release-soft` — `session release --to soft`
- `terminate` — `session terminate` (identity sessions only, requests cancellation of registered streams and resets adaptive state)
- `leave` — no-op confirmation that the session is unchanged

## session deferred

```sh
pipelock session deferred list [--json]
pipelock session deferred approve <defer-id>
pipelock session deferred deny <defer-id>
```

Operate the deferred ("held") action surface. When a tool policy rule uses
`action: defer`, a matching MCP call is held pending an operator decision
instead of being allowed or blocked immediately. These commands list the
pending holds and resolve each one by its defer id.

This surface is only served by a `pipelock mcp proxy` running a defer-capable
transport (MCP stdio or `--upstream` streamable HTTP) **and** configured with a
dedicated operator port via `kill_switch.api_listen` + `kill_switch.api_token`.
Point `--api-url` at that operator port. The deferred routes are never mounted
on the agent-facing/MCP-data port, so a proxied agent can never approve its own
held actions.

- **`list`** returns each hold's identifying fields (defer id, surface, method,
  target, session, cascade depth, reason). It deliberately omits the raw held
  request payload and argument digest — an operator sees *what* is held, not the
  request bytes.
- **`approve`** sends an affirmative decision. It opens the hold **only if the
  matched rule permits approval** (`resolution_policy.allow_on.approval: true`);
  otherwise the hold resolves closed (blocked). The command prints the decision
  actually applied (`approve <id> -> block` when the rule forbids approval), so
  an approve is never a misleading success.
- **`deny`** resolves the hold closed (blocked). Denying a parent hold cascades:
  every held descendant of that action is blocked too.

Resolution is fail-closed: an unknown defer id returns `404` (exit `1`), and a
hold that a concurrent timeout, cascade, or other operator already resolved
returns `409` (exit `1`) rather than reporting a false success.

## Exit codes

The session commands use the standard pipelock exit codes:

| Code | Meaning |
|---|---|
| `0` | Success |
| `1` | Operational failure (HTTP 404, 429, 500, network error) |
| `2` | Configuration or auth failure (HTTP 401, 400, missing token, bad flags) |

Scripts should retry `1` with back-off and treat `2` as a fix-your-setup
signal that should be surfaced to a human.
