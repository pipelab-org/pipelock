# Operator convenience commands

These commands are read-only and are meant for setup, triage, and local
inspection. They do not contact a running proxy unless their help text says so,
and they do not mutate runtime state.

## `pipelock quickstart`

Prints a concrete getting-started walkthrough using shipped commands:

```bash
pipelock quickstart
```

Use this when an operator has installed the binary and wants the shortest path
from no config to a local smoke test.

## `pipelock status`

By default this command reads the local configuration. It prints mode,
listeners, scanner switches, license state and kill switch sources. It checks
the configured sentinel file. A previous request can still appear after the
proxy stops. The JSON fields `configuration_source` and `last_request_source`
identify the local configuration and, when a request is shown, the local
audit log. Use `--live` to check the listeners now.

```bash
pipelock status --config /etc/pipelock/pipelock.yaml
pipelock status --config /etc/pipelock/pipelock.yaml --json
```

The JSON form shows local config and scanner settings. Its ordinary URL and DLP action labels follow the top-level `enforce` value: `block` when true or omitted, and `warn` when false, including with `mode: audit`. `mode: audit` alone still blocks ordinary URL findings. Use the [audit preset](../configuration.md#presets) for an observation trial; independent safety controls can still block.

### Check the listeners

```bash
pipelock status --live --config /etc/pipelock/pipelock.yaml
pipelock status --live --config /etc/pipelock/pipelock.yaml --json
```

The command reads the shared address and every declared profile listener
before the service's license checks. It sends one anonymous `GET /health` per
distinct numeric loopback address and port, even when the local account
cannot read the service's license file or signing key. It parses the file
strictly and applies defaults. Use `pipelock check` for full configuration
validation. The live check skips hostnames, wildcard binds,
scoped addresses, remote IPs and port zero. It follows no redirects.
All probes share a three-second timeout.

| Result | What to check |
| --- | --- |
| `healthy` | Check forwarding and interception too. A fetch-only proxy can be healthy with forwarding off. |
| `unreachable` or `incomplete` | Check the service, port and access from the environment running the command. |
| `skipped` | Check the actual bound address in [daemon status](reload.md). |
| `denied` or `unrecognized` | Check the address, health access and daemon version. A plain HTTP 200 is insufficient. |
| `unhealthy` or `kill_switch_active` | Inspect service diagnostics and active stop reasons. |

These results describe the address. The profile name beside it comes from
the file, and an anonymous reply can't show which profile the daemon bound
there. `profile_binding` in the text and JSON output keeps the two apart.

| `profile_binding` | Meaning |
| --- | --- |
| `unverified` | The check didn't confirm the profile. It found no repeat of this address, or it skipped the address. |
| `ambiguous` | The file declares this address more than once. The command exits 1 even if the address is healthy and the service matches. |

An IPv4 address and its IPv4-mapped IPv6 form count as the same address.
Give each declaration its own address. To see which profile each listener
serves, use authenticated [`pipelock reload --status`](reload.md#what-the-daemon-is-serving).

A different process could be answering on the same port. On Linux, give
the name of the local system service to check the responding connection.

```bash
pipelock status --live --systemd-unit pipelock.service --config /etc/pipelock/pipelock.yaml
```

`expected_service=matched` means the main process held the server end of
that connection and the system manager reported the same running invocation,
process, instance and generation before and after the checks. This requires
the service's own reload status and visibility into its process descriptors.
If the service stopped, changed or could not be inspected, the match stays
unverified even if a healthy respondent took its place. A match does not
establish exclusive socket ownership or identify a client.

The unit needs `NotifyAccess=main` and the proxy's status notifications.
`pipelock contain install` sets up `Type=notify-reload` when it detects
systemd 253 or newer. Older systems get a simple unit without notifications.
For a running unit with incompatible notification access, the service state
is `notify_access_unsupported` and the command exits 1. Use authenticated
[reload status](reload.md) to inspect what the daemon is serving. That
query does not match a connection to a system service.

`--live` exits 0 when every declared listener answers healthy at its own
address and any requested service matches. It exits 1 for a failed,
incomplete or ambiguous check and 2 if it cannot load the configuration.
It cannot tell which path another program took.
For a request from this environment, run the [identity check](../identity-diagnostics.md)
separately. For actual traffic, see the [daemon's listener activity](reload.md).
To connect a specific client attempt to a signed decision, follow
[Verify one HTTPS request](exec.md#verify-one-https-request). A recent
decision on the same socket alone cannot make that connection.

## `pipelock presets`

Lists every built-in config preset accepted by
`pipelock generate config --preset NAME`, including mode, default action, and
reachability posture.

```bash
pipelock presets
pipelock generate config --list
pipelock generate config --preset balanced -o pipelock.yaml
```

Use `pipelock presets` before choosing a preset for a new deployment; use
`generate config --list` when you are already in the config-generation flow.
