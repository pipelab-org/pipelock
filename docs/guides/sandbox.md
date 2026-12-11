# Sandbox launch posture

For flags and examples, see the [`pipelock sandbox` CLI reference](../cli/sandbox.md).

`pipelock sandbox` applies three independent Linux containment layers at launch: a network namespace, Landlock filesystem rules, and a seccomp filter on `linux/amd64`. The launch status is evidence from the child after it applies those layers; a preflight result is only a capability probe.

## Child environment restrictions

`pipelock mcp proxy` and `pipelock sandbox` start children with a filtered environment. Use `--env API_KEY` to pass an ordinary credential from the parent environment, or `--env REGION=eu` to supply an ordinary setting. A bare name passes a value only if the parent has it set. Keep credentials out of command-line values, which can appear in process listings or shell history.

Both commands refuse `--env` names from the shared [code-loading environment list](../../internal/envcontrol/envcontrol.go), even with an empty value or a bare name that's unset. These variables select libraries, runtime modules, or startup code. The list covers several runtimes; it isn't a complete inventory of every way a process can load code. Refusal happens before the target starts, rather than silently dropping a requested setting.

MCP also checks the target names in `--env-carrier` mappings and entries read through `--env-file-carrier` (the VS Code `envFile` path). A neutral carrier name doesn't make a blocked target acceptable. MCP matches blocked names without regard to case on every platform, and adds restrictions for macOS loaders, Git command/configuration controls, and proxy redirection. Its explicit `--env` also refuses the system names it already supplies, such as `PATH` and `HOME`. See the [MCP environment checks](../../internal/mcp/proxy.go) for those additional names.

The Linux sandbox checks the shared code-loading names with exact case, also refuses `CDPATH`, and refuses names ending in `_PROXY` without regard to case. It supplies its own proxy settings. See the [sandbox environment checks](../../internal/sandbox/env.go). These checks still apply to an authorized advisory network override.

A startup error naming a blocked variable means the requested child environment isn't supported. Remove that setting from the server configuration or env file and install the required runtime dependencies in their normal locations within the deployment's existing permissions. If the server requires a refused variable, choose a compatible server configuration before wrapping it. Moving the same setting into another carrier doesn't resolve the refusal.

For a [verified local MCP service](../configuration.md#registered-local-mcp-services-mcp_identities), `control_environment` pins code-loading values for the service's identity checks. Those pins don't exempt the MCP CLI's child-environment restrictions. That identity check also covers controls outside the shared code-loading list.

These are MCP and sandbox launch checks. `pipelock exec` steers cooperative clients through proxy environment settings, and `pipelock contain` uses a separate host containment boundary; neither command inherits this child-environment contract. The checks don't establish complete runtime or direct-egress coverage.

## Cooperative MCP child proxy

On Windows, macOS, or Linux, `pipelock mcp proxy --child-proxy -- <command>` starts an authenticated loopback HTTP proxy for a local unsandboxed MCP server. Pipelock supplies `HTTP_PROXY` and `HTTPS_PROXY` in both cases, clears `NO_PROXY`, enables Node's environment proxy support, and supplies a CA bundle when TLS interception is enabled. User-provided proxy overrides through `--env` or environment carriers are still refused.

The helper handles CONNECT and absolute-URI HTTP requests. It shares the MCP invocation's taint state, receipts, audit log, and kill switch. [`egress_proxy`](../configuration.md#egress-proxy) can route the helper's outbound traffic through an HTTP parent.

This is cooperative routing. A child can ignore the environment or use its own proxy settings, including WinINET or WPAD on Windows. Use the Linux sandbox bridge if you need network enforcement. `--child-proxy` and sandbox options are mutually exclusive.

## Outcomes

| Outcome | Meaning |
|---|---|
| `full` | Landlock, seccomp, and the network namespace applied. |
| `partial` | Landlock and the network namespace applied, but the build has no seccomp filter. This is the labelled `linux/arm64` state; it is not full containment. |
| `advisory-override` | An authorized `--best-effort` launch ran without a network namespace. Direct egress may bypass Pipelock. If seccomp is also unavailable, the status line reports both `ADVISORY-OVERRIDE (network)` and `PARTIAL (seccomp unavailable)` together. |
| `refused` | The child did not apply a required layer, so the target does not start. |

Unix socket access is restricted separately from filesystem reads and writes. On Landlock ABI 9 or newer, the sandbox permits the exact proxy socket and denies other host pathname sockets, including sockets inside a writable workspace. ABI 6 or newer also scopes abstract sockets and signals. On older `linux/amd64` kernels, a seccomp filter denies `socket(AF_UNIX)` and datagram socketpair creation in the workload. Connected stream and sequenced-packet socketpairs remain available for runtime signal handling and subprocess stdio. The trusted loopback proxy bridge retains its own doorway access. The fallback denies every `recvmsg` and `recvmmsg` call, including ordinary messages, because the filter cannot inspect message buffers to distinguish descriptor imports. An inherited Unix descriptor can still send; the fallback does not revoke existing descriptors. Programs requiring their own separately addressed Unix sockets or these receive calls need ABI 9 or newer. Normal `linux/arm64` launches on older kernels retain the labelled partial-isolation behavior and do not enforce the pathname socket boundary; below ABI 6 they also lack abstract socket isolation.

The fallback notice appears on the launch outcome line, including `FULL`: full means the three required layers applied, but these Unix socket restrictions still limit runtime features. Python 3.14 and newer multiprocessing with the `forkserver` start method and Node `child_process.fork` with IPC require Landlock ABI 9 or newer; the fallback can refuse the forkserver or leave Node IPC waiting. Ordinary Node subprocess spawn with piped stdio and Tokio signal handling retain their connected socketpairs.

The sandbox forwards MCP termination signals and standalone command cancellation from the OS thread that launched the command. This preserves signal delivery on ABI 6 and 7, where different Go threads can enter distinct Landlock domains even with identical rules. The command retains its filesystem and IPC restrictions.

Landlock is mandatory for the normal Linux sandbox. A host that cannot apply it refuses the launch because the process would otherwise retain access to host files the sandbox claims to fence off. Use host-level `pipelock contain` when that is the deployment boundary available on an older kernel.

On `linux/arm64` below Landlock ABI 9, a strict launch reports the missing Unix socket isolation requirement. ABI 9 does not remove the separate strict-mode seccomp requirement.

`--strict` requires seccomp and descendant cleanup (the Linux child subreaper) as well as the network namespace; it refuses to start without either. A non-strict launch prints one startup warning when descendant cleanup is degraded: a detached descendant can then outlive the session and hold proxy shutdown open. On `linux/arm64`, the normal non-strict launch can be `partial` because the seccomp filter is not built for that architecture. Do not describe that launch as fully contained.

## Refusals and audit lookup

A refusal of a mediated HTTP request can carry `X-Pipelock-Request-ID` and a block reason. When `logging.output` is `file` or `both`, `logging.file` names a valid audit file, and `logging.include_blocked` is enabled, the refusal also carries `X-Pipelock-Operator` with the event lookup command. Run it with the sandbox config:

```bash
pipelock explain event <request-id> --config pipelock.yaml
```

Use a private regular file outside the workspace and other filesystem grants. The path must be canonical, with no symbolic links in the path or hard links to the file. The child checks that path again after it adds its private temp directory and the bridge socket directory, and refuses to start if either grant reaches the file. Move a config-relative audit file out of a granted directory by setting an absolute `logging.file` path. The sandbox writes audit records only to the file, even when `logging.output` is `both`. If there is no file sink or blocked-event logging is disabled, the startup message explains why refusal responses omit `X-Pipelock-Operator`.

## Workspace renames and hard links

On Landlock ABI 2 or newer, when the kernel reports Landlock erratum 3 (disconnected directory handling) as fixed, the sandbox permits renames and hard links between directories within the writable workspace and explicitly writable directory grants. Landlock rights apply to everything beneath a granted directory, so a read-only grant nested inside a writable directory is already writable and can be reparented like the rest of that directory. Other read-only directories and ungranted directories don't get this permission: renaming or linking into them, or from them into the workspace, stays denied. Writable individual-file grants don't authorize reparenting their containing directory's entries.

Landlock ABI 1 permits same-directory operations but denies cross-directory renames and hard links with `EXDEV`, including moves within the workspace. Use a kernel supporting ABI 2 or newer for extract-then-move workflows.

A kernel that does not report erratum 3 as fixed, including one too old to report Landlock errata at all, gets the same `EXDEV` behavior as ABI 1. Without that fix, a rename or link through a bind mount can widen access and bypass `REFER` limits, so the sandbox withholds `REFER` rather than rely on it. See the kernel's [Errata](https://docs.kernel.org/userspace-api/landlock.html#landlock-errata) section.

On Landlock ABI 6 or newer, the filesystem rules and the IPC scope rules stay separate layers. When the kernel reports erratum 3 fixed, both layers grant `LANDLOCK_ACCESS_FS_REFER` on the writable directory grants, because the kernel denies an ungranted `REFER` in every layer, even one that only sets IPC scopes. See the kernel's [Filesystem flags](https://docs.kernel.org/userspace-api/landlock.html#filesystem-flags), [Layers of file path access rights](https://docs.kernel.org/userspace-api/landlock.html#layers-of-file-path-access-rights), and [File renaming and linking (ABI < 2)](https://docs.kernel.org/userspace-api/landlock.html#file-renaming-and-linking-abi-2) documentation (`Documentation/userspace-api/landlock.rst`).

## Ubuntu and AppArmor user-namespace restriction

Ubuntu 24.04 and later restrict unprivileged user namespaces with AppArmor by default (`kernel.apparmor_restrict_unprivileged_userns = 1`). On such a host `pipelock sandbox --dry-run` can report `CAPABILITIES_OK` with the network layer `available`, because the dry run only probes capabilities, and the real launch then fails after the network layer reports `ACTIVE`:

```text
[sandbox] loopback: netlink error: operation not permitted
exit status 1
```

Check the setting with `sysctl kernel.apparmor_restrict_unprivileged_userns`. A value of `1` means the restriction is on. There are two ways to let the sandbox start, and each one changes host policy:

- Give the `pipelock` binary an AppArmor profile that allows the `userns` permission. The rest of the host keeps the restriction, but AppArmor confinement carries across `exec`, so the agent the sandbox launches runs under the same profile and gets the same permission unless the profile moves it to a separate profile when it starts.
- Set `kernel.apparmor_restrict_unprivileged_userns=0` with `sysctl`. This lifts the restriction for every unprivileged program on the host, which gives up a hardening Ubuntu applies against user-namespace kernel exploits, so use it only on a machine you accept that for (a disposable test VM, for example).

## Advisory network override

The default for a missing network namespace is refusal. `--best-effort` is a temporary, explicit advisory override for environments such as containers that disable unprivileged user namespaces. It requires both an operator reason and a bounded expiry:

```bash
pipelock sandbox --best-effort \
  --best-effort-reason "container user namespaces disabled" \
  --best-effort-expiry 30m -- python agent.py
```

`--best-effort-expiry` accepts a duration or an RFC3339 timestamp. It bounds launch admission only: an expired override refuses that launch, it never stops an already running child, and every later launch must be re-authorized. YAML always requires RFC3339, so copying, touching, restoring, or rewriting its file cannot renew an authorization through filesystem metadata, and a YAML expiry may lie at most 30 days after the time the configuration is validated, so one edit cannot authorize the override for a year. Keep the override and both authorization fields in one source: all three command-line flags, or all three YAML fields. The status line explicitly warns that direct egress may bypass Pipelock; proxy environment variables still scan cooperative HTTP clients but are not a kernel network boundary.

The MCP subprocess equivalent is `--sandbox-best-effort`, `--sandbox-best-effort-reason`, and `--sandbox-best-effort-expiry`.
