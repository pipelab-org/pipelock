# `pipelock verify-install`

`pipelock verify-install` runs deterministic smoke checks against the local Pipelock binary and configuration. It starts a temporary proxy with controlled fixtures; it does not connect to your running proxy or prove that a real client is routed through Pipelock. DNS-based SSRF and environment leak scanning are disabled for these fixtures. Its direct-egress probes report a successful direct connection as exposure, while an unsuccessful connection without boundary attribution is inconclusive.

It complements `pipelock doctor`:

- `doctor` explains configured-vs-enforceable deployment posture and next steps.
- `verify-install` executes concrete probes and exits non-zero if a required check fails.

## Usage

```bash
pipelock verify-install --config "/absolute/path/pipelock.yaml" --no-color
```

Human output and JSON identify the same `config_file` and synthetic scope. Without `--config`, this command checks built-in test defaults, not the file saved by init. Controls your config leaves off stay off: a core control you turned off fails its check, and an opt-in control you left off is reported as inactive (see [Inactive controls](#inactive-controls)).

Useful flags:

| Flag | Purpose |
|---|---|
| `--config <path>` | Verify the supplied config as-is. A disabled core control fails its check; an opt-in control left off is reported as inactive. |
| `--json` | Emit a machine-readable report. |
| `--output <path>` | Write the JSON report to a file. |
| `--sign <key>` | Sign the report with an Ed25519 private key. |
| `--no-color` | Disable terminal color. |

Without `--config`, the verifier uses built-in defaults and enables the full proof set so a fresh binary can self-check out of the box.

## Checks

Scanning and local enforcement checks:

| Check | What it proves |
|---|---|
| `config_valid` | Config loads and validates. |
| `proxy_health` | The local proxy health endpoint responds. |
| `fetch_dlp` | Fetch-path DLP blocks a secret-shaped payload. |
| `forward_blocked` | Forward-proxy CONNECT blocklist enforcement works. |
| `scanning_dlp` | MCP input scanning catches secret-shaped tool input. |
| `scanning_injection` | A phrase the built-in wording rules know is blocked. Reported inactive when those rules are off. |
| `scanning_policy` | MCP tool policy denies a blocked command. |
| `scanning_websocket` | A WebSocket upgrade to a blocklisted host is refused. |
| `browser_shield` | Browser Shield rewrites shieldable browser content. |
| `file_sentry` | file_sentry detects a secret written to a watched workspace. |
| `mcp_binary_integrity_smoke` | MCP binary-integrity manifest loading and hash verification work against the current Pipelock executable. It uses that executable's configured entry when present, otherwise an ephemeral self-test entry. This does not verify configured MCP server binaries. |
| `mcp_tool_provenance_smoke` | MCP tool-provenance signing and verification work offline using a synthetic tool and ephemeral key. This does not verify upstream tools. |

Containment checks:

| Check | What it proves |
|---|---|
| `no_direct_http` | Whether a direct HTTP connection succeeded. A failed connection without containment-boundary evidence is inconclusive. |
| `no_direct_dns` | Whether a direct DNS exchange succeeded. A failed exchange without containment-boundary evidence is inconclusive. |
| `no_direct_https` | Whether a direct HTTPS connection succeeded. A failed connection without containment-boundary evidence is inconclusive. |

The containment probes are only meaningful inside a container, pod, or similar network boundary. On a normal host they are reported as not applicable, because the operator account is expected to retain direct network access. A blocked or unavailable public endpoint does not identify the local containment boundary, so it is reported as unknown and exits non-zero. Use `pipelock contain verify` for managed Linux host containment. Container and pod deployments need evidence from their own network-policy boundary.

Runtime detection recognizes Docker's `/.dockerenv` and Podman's `/run/.containerenv`, including containers whose private cgroup namespace hides the runtime name. Available Docker, containerd, Kubernetes, and Podman cgroup paths provide a fallback; the Kubernetes service environment identifies a pod. These signals select which probes run. They don't prove isolation or turn an inconclusive connection result into a pass.

## Inactive controls

`verify-install --config` does not enable anything your config leaves off. What it reports depends on the control:

- **Core controls** (forward proxy, MCP input scanning, response scanning, MCP tool policy): a config that turns one off **fails** that check, as before.
- **Opt-in controls** the config leaves off are **inactive**, shown as `[ OFF]`: the WebSocket proxy, Browser Shield, `file_sentry` (also when its `scan_content` is off), MCP binary integrity and MCP tool provenance. The detail names the setting that would turn the control on.
- **Built-in wording rules left off** are inactive, not a failure. The injection probe detail names `prompt_injection_detection.enabled: true` and the settings that would still keep the check from blocking. If `response_scanning.enabled` is also `false`, the check fails because a core control is off.
- **Wording set to warn only** (`prompt_injection_detection.action: warn`, `response_scanning.action: warn`, or `enforce: false`), after the built-in rules are on, is also inactive when the probe produces an observed finding without a block. The check fails when the probe produces no wording finding, even if another control blocks it.

An inactive control is not a failure and not a pass: it does not count as passed, does not make the run exit `1`, and the summary reports `scanning: partial` with an `inactive` count instead of `verified`. A config written by `pipelock init` leaves these controls inactive, so a fresh install reads as partial, not broken. Enable a control to have it verified.

## Exit Codes

The current container and pod probes cannot affirm containment. When all direct connections fail, the result is `unknown` with exit code `2`, even when network policy is correctly enforcing containment. This command does not ingest external policy evidence to turn that result into a pass.

| Code | Meaning |
|---|---|
| `0` | No check failed. Host-mode not-applicable containment checks and inactive controls do not fail the run. |
| `1` | One or more checks failed. |
| `2` | Config or setup error, or an inconclusive containment probe. |

## Scope

The Browser Shield, file_sentry, MCP binary-integrity, and MCP tool-provenance checks are smoke tests. They prove the code paths work with controlled fixtures; they do not prove that every deployed client has been wired through Pipelock. Pair them with `pipelock doctor`, `pipelock contain verify`, and deployment-specific wrapper or sidecar smoke tests before claiming production enforcement.


## Verify a saved report

Use `--sign ED25519_KEY --output FILE` to save a signed report. Add
`--mldsa-key-file KEY` to save a detached signature for the same bytes.
`pipelock verify-install report FILE --key ED25519_PIN` checks the Ed25519
signature offline. Add `--mldsa-public-key HEX` to require the companion, or
`--json` for machine-readable output. See [saved evidence signatures](../evidence/signed-exports.md).
