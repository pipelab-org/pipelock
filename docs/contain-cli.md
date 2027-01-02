# `pipelock contain`, host containment lifecycle

Use `pipelock contain` on Linux to launch registered tools under a separate account with a private network. The operator starts a tool as `pipelock-agent`. A local socket connects it to the Pipelock system service running as `pipelock-proxy`. A tool that needs a direct internet connection can fail. See [filesystem confinement](#filesystem-confinement) for what the tool can read and write.

Installing or starting a proxy alone leaves other programs on their existing network. [Cooperative launch](cli/exec.md) points a command at a running proxy. The [Linux sandbox](cli/sandbox.md) starts its own proxy for one command. An [MCP proxy](guides/transport-modes.md) checks messages between a client and a tool server. Check the server's network access where it runs.

The subcommands are:

| Subcommand | What it does | Mutates state |
|---|---|---|
| `install` | Create users, systemd unit, nftables rules, wrappers, sudoers entry, CA bundle, runtime contract | yes (root only) |
| `upgrade` | Download, verify, replace, re-pin integrity, restart, and verify in one fail-closed command | yes (root only) |
| `run` | Verify the containment boundary, emit a signed posture capsule, then launch a registered tool as `pipelock-agent` | writes proof + starts process |
| `audit-workspace` | Compare workspace control paths with a host-local baseline | only with `--record` (root only) |
| `verify` | Check the installation and report pass, fail, skip, unknown or off for each probe | no |
| `doctor` | Try requests with common clients and check direct network access separately | no |
| `rollback` | Remove host containment and the deployed Pipelock executable. Keeps config and data by default. | yes (root only) |
| `add-tool` | Register an additional tool wrapper under `/usr/local/bin/plk-<name>` after install | yes (root only) |
| `explain` | Explain a contain egress block event and print remediation | no |
| `grant-workspace` | Grant the contained agent user ACL access to one project workspace | yes (root only) |
| `revoke-workspace` | Revoke a previously granted workspace ACL and clean unused parent traversal ACLs | yes (root only) |
| `list-workspaces` | List recorded workspace grants (path, mode, owner, expiry, status) | no |
| `ca-refresh` | Rebuild the combined CA bundle at `/etc/pipelock/combined-ca.pem` after a CA rotation | yes (root only) |
| `view` | Open a local VNC socket onto the contained display for the configured viewer operator | starts a relay (no persistent state) |
| `reload-nft-rules` | Reconcile loopback/published-service nftables units and namespace forwarders from the current config without a full reinstall | yes (root only) |

The mutating subcommands other than `upgrade` and `audit-workspace` accept `--dry-run` to print the planned actions without touching state.

## Why a separate user model

Managed containment uses separate Linux accounts so the host can restrict the agent's network access while the proxy and operator keep their own access. The administrator who runs setup can name another account as the operator.

- **Operator**. The account selected by `--operator-user` (by default, `$SUDO_USER`) can start registered tools with `plk` and `plk-<name>`. The operator doesn't need general administrator access.
- **`pipelock-proxy`**, runs `pipelock` itself. Owns the config, the CA bundle, the binary-integrity pin. The agent user cannot read its state directory.
- **`pipelock-agent`**, runs the AI agent process in a private network namespace. It has its own loopback interface and no external route. A namespace-bound socket at `127.0.0.1:<proxy-port>` forwards to `pipelock-proxy` in the host namespace.

The agent runs without raw sockets or network administration privileges. The private network has no direct route off the host. The managed nftables rules also restrict outgoing traffic by socket owner. A separate program under a different account can have its own network access. Keep privileged helpers and sudo permissions scoped to the jobs that need them. A signed launch posture records what Pipelock checked at launch (`kernel_observed`). It can't establish what every process did later.

## `pipelock contain run`

`contain run` is the recommended launch path once `contain install` has completed. Run it as root (typically via `sudo`) and pass the registered tool name after `--`:

```bash
sudo pipelock contain run -- claude
sudo pipelock contain run -- codex --ask-for-approval never
```

If you installed on port `9432`, use `sudo pipelock contain run --port 9432 -- claude` for a direct launch. Add `--dry-run` before `--` to check the setup without starting the tool. The installed `plk claude` and `plk-claude` commands already use the installation port. If a check reports a different port in the managed rules, confirm which port you intended and repeat the check with `--port` before changing the rules. The check keeps using the port you requested, which defaults to `8888`.

Input and output can be a terminal, a pipe or a file. The installed `plk-*` wrappers hand a redirected file straight to systemd, which SELinux refuses for files in home and temporary directories, so on Fedora and other SELinux systems pipe their output instead: `plk-claude | tee session.log`.

For `contain run` without `--lifecycle-output`, a Ctrl-C, SIGTERM or SIGHUP received by Pipelock is forwarded to the tool's service. Pipelock asks systemd to kill the service if it still has work after 5 seconds or you interrupt again. On a pseudo-terminal, Ctrl-C goes through the terminal to the tool. `contain run` reports a cleanup error with the unit name if systemd can't confirm the service stopped. In that case, the workspace change statement is unavailable. Once cleanup is confirmed, normal workspace reporting applies. The command returns the tool's status when available, or 128 plus the signal number when the interrupt ended the launcher. The installed `plk-*` wrappers don't do this: interrupting one whose output isn't a terminal can leave its tool running, contained, until you stop its unit.

A local tool can work through an installed shortcut while `contain run` refuses to start it. For example, `plk codex --version` can print a version on an offline host. The shortcut doesn't run the full installation checks. `contain run` needs evidence that the host blocked a direct connection by the agent and that the operator could reach `https://example.com/`. If either check is inconclusive, investigate before relying on the installation.

The launch checks also cover the following conditions.

- The system accounts, service, network rules, wrappers, CA bundle, local proxy, `NO_PROXY`, binary pin, tool list and registered tool paths must pass their checks.
- A temporary service running as `pipelock-agent` must be unable to see the operator's test files in `/tmp` and `/var/tmp`.
- The agent needs a separate network namespace. A test connection to a host loopback service must fail, and the namespace must reach its Pipelock proxy socket.
- The agent must be unable to run `sudo -n true` successfully.

After preflight, and before it launches, `contain run` prints a **session contract**: the exact boundary the agent is about to receive, derived from the same preflight state the launch uses. It lists the agent user, the proxy egress posture, the posture-capsule destination, whether the agent's `/tmp` is private, the registered tools, and every workspace grant with its owner, creation time, expiry, and status:

```text
pipelock contain run: session contract for claude
  agent user:       pipelock-agent
  proxy egress:     http://127.0.0.1:8888 (loopback proxy only; direct egress denied by nftables)
  posture capsule:  /var/lib/pipelock/contain/posture/proof.json
  agent temp dirs:  /tmp and /var/tmp private (isolated from the operator)
  registered tools: claude, codex
  workspaces:
    /home/alice/src/proj  read-write  owner=alice  created=2026-06-01T12:00:00Z  expires=never  [active]
```

Use `--dry-run` to run preflight, print the contract, and exit without emitting a posture capsule or launching. This is the way to review what a launch would grant before running it. It applies the same expiry gate as a real launch: a grant that has already expired fails preflight at the `workspace_access` check (probe 15) before any contract is printed, and the command exits 1. A grant that expires after probe 15 passes is refused by a final expiry check after the contract prints, and that refusal exits 2.

Without `--dry-run`, if preflight passes and no recorded workspace grant has expired, the command emits a signed posture capsule using `flight_recorder.signing_key_path` from the config. It then starts `/usr/local/bin/plk-launch <tool> ...` in a transient systemd service as `pipelock-agent` with `PrivateTmp=true`, `PrivateNetwork=true`, and `JoinsNamespaceOf=pipelock-agent-netns.service`. Each managed launch also configures temporary filesystems to mask host `/run` and `/dev/shm`, even when filesystem confinement is off. The limits of the runtime mount check are described under `service-posture` below. Only the root-owned network namespace identity is bound back under `/run`; proxy access uses the loopback forwarder. An expired grant is refused fail-closed (re-grant or `revoke-workspace` first). Pipelock doesn't read or store the agent's API keys. The launched tool loads its own credentials from the contained user's environment and config, the same as the `plk-*` wrappers.

The capsule stays schema version 1. An off-mode capsule has the same JSON fields as a capsule from before filesystem confinement: `filesystem_mode` and `filesystem_binds_sha256` are absent. An enforce-mode capsule adds those two fields on the launch evidence and the containment evidence. A verifier older than this release rejects an enforce-mode capsule, because it rejects unknown fields, and that rejection is fail-closed. Upgrade the verifier before it checks an enforce-mode capsule.

Flags:

| Flag | Default | Purpose |
|---|---|---|
| `--config` | `/etc/pipelock/pipelock.yaml` | Config used to sign the posture capsule. Must include `flight_recorder.signing_key_path`. |
| `--port` | `8888` | Loopback proxy port to verify before launch. |
| `--posture-output` | `/var/lib/pipelock/contain/posture` | Directory where the signed posture capsule is written. |
| `--dry-run` | off | Run preflight and print the session contract, then exit without emitting a posture capsule or launching. |
| `--lifecycle-output` | unset | Optional new root-private directory for invocation-bound transient-service lifecycle evidence. Linux only; incompatible with `--dry-run`. |
| `--workspace-diff-cap-bytes` | `10485760` (10 MiB) | Per-file content-digest cap for the comparison behind the workspace change statement below. Regular files at or under the cap are compared by SHA-256 digest; larger regular files are compared by size and modification time, and the statement is marked incomplete. Symlinks are compared by target. The digests are used for the comparison and are not written into the statement. |

### Optional transient-service lifecycle evidence

`--lifecycle-output` adds a bounded, machine-readable `lifecycle.json` report for
automation that needs to distinguish a stopped launch client from a stopped
contained service. It creates a nonce-named transient unit and binds the observed
systemd InvocationID, full launch-argument digest, candidate/config/policy hashes
and emitted posture-capsule digest. No argument values, environment values or
signing-key material are written to this report. The new directory must be
root-owned and private, outside any agent-writable workspace.

The optional path requires `busctl` typed-property support and cgroup v2 in
addition to the normal containment prerequisites. It observes the exact launch
arguments through systemd, never by parsing child stderr. On normal exit or
cancellation, cleanup acts only on the invocation whose identity, cgroup, user
and arguments it witnessed, and checks terminal service state plus an empty or
absent recorded cgroup. When filesystem enforcement is on and the unit's
filesystem properties can't be confirmed, that witnessed invocation is stopped
and the report stays incomplete. Missing ownership, changed identity,
unavailable cleanup evidence or observed cancellation cannot report successful
completion. An unobserved submitted service may still exist: preserve
the incomplete report and its exact unit identity for operator diagnosis, rather
than treating a stopped `systemd-run` client as cleanup proof. The ordinary launch
path is unchanged when the option is omitted.

### Workspace change statement

The posture capsule records the pre-launch containment checks. A separate signed **workspace change statement** records differences observed between launch and tool exit. `contain run` writes it next to the capsule as `workspace-change-statement.json`. A difference can come from any writer with access to the grant.

Before launch, `contain run` records a manifest of every granted workspace (the same grants shown in the session contract): each path's kind (file/dir/symlink/other), size, modification time, and a sha256 content digest for regular files at or under `--workspace-diff-cap-bytes`. The digest is read through a symlink-safe, identity-checked open, so a path swapped for a symlink or a different file between listing and reading is refused rather than silently hashed. Symlinks themselves are recorded by their target string and are never followed. When the kernel supplies mount IDs, any entry on a different mount than the granted root, file or directory, is recorded as unreadable/excluded with a reason and is never hashed or descended into. When mount IDs are unavailable, the statement records `boundary_check: "device-only"`, uses `st_dev` as a weaker fallback, and is incomplete with an explicit reason because same-device bind mounts cannot be excluded reliably. The walk also stops at a local entry-count and total-path-bytes budget (`internal/cli/contain/workspacediff.DefaultBudget`, currently 200,000 entries or 64 MiB of path bytes, a Pipelock operational default, not a standard) so a pathological tree cannot make evidence collection itself unbounded.

After the launched tool exits, whether it exited cleanly, crashed, or was refused, `contain run` takes the same manifest again and diffs the two, naming every path added, removed, or modified, plus an unreadable/excluded count. A path that is unreadable, mount-excluded, or identity-changed in either snapshot is excluded from added/removed/modified along with its entire subtree, a directory that merely became unreadable mid-session is never reported as if its still-present contents had been removed. Whenever any such exclusion exists, or a snapshot's walk budget was exceeded, or the granted workspace root itself disappeared during the session, the statement sets `incomplete: true` and names the reason, instead of reporting an empty, misleadingly-clean diff.

When the signing key (`flight_recorder.signing_key_path`) loads before launch, Pipelock uses that key for both the posture capsule and the workspace statement. Rotating the key during the session leaves that pair bound to the original key. If the initial key load fails, Pipelock reports the statement as unavailable and does not sign it. The pre-launch capsule must still succeed before the tool can start.

The statement binds itself to this exact session by carrying the sha256 digest of this run's posture capsule BYTES (`posture_capsule_sha256`). **This binding is checked only by `pipelock posture verify --workspace-statement <path>`, not by the statement's own signature.** A statement's signature alone proves only that the statement is authentic; it verifies just as well when paired with a capsule from an unrelated session. `--workspace-statement` additionally re-hashes the exact capsule file bytes at `--proof` and rejects the pair if that hash does not equal the statement's declared binding, so a mismatched capsule/statement pair, or a capsule file that was altered after the statement was bound to it, is caught rather than accepted as coherent evidence. An incomplete statement is authentic evidence of a partial observation, not a passing verification: the command reports its signed boundary-check mode and incomplete reason, then fails.

This is evidence, not backup: the written statement lists the paths that were added, removed, or modified, and each unreadable path with its reason, alongside the workspace root, digest cap, boundary check, generation time, completeness fields, and counts. It never carries file content or per-file sizes, modification times, or content digests; the snapshots that compared them stay in memory. There is no snapshot store, no restore path, no dedup, and no retention policy, Pipelock does not keep copies of what changed, only a signed record that it changed. A workspace statement failure leaves the tool's exit status intact. Every outcome is also printed as a single stable line an operator script can key on without parsing prose: `workspace_change_statement=written path=<path> boundary_check=<mode>`, `workspace_change_statement=incomplete reason="<why>" path=<path> boundary_check=<mode>`, or `workspace_change_statement=unavailable reason="<why>"`.

If there are no granted workspaces, no statement is written and no outcome line is printed.

Mount-boundary detection and the TOCTOU identity re-check rely on POSIX device/inode numbers and are available only where Go exposes them (Linux, and other unix targets); `contain run` itself is Linux-only today (see `containRunSupported`), so this is not a gap in current deployments.

#### Control-path observation

`pipelock contain run` reports changes to workspace Git metadata and agent and editor control paths after the tool exits. Pipelock takes separate start and end snapshots, so exhausting the whole-workspace diff budget does not erase the control-path observations. Every launched session with workspace grants gets this check, even if Pipelock cannot write a signed workspace statement.

Pipelock starts with the root Git directory or gitfile and the workspace's known control paths. It checks Git config, hooks, linked worktree and submodule metadata, alternate object store declarations, and in-progress rebase and sequencer files. It also checks literal in-workspace paths named by Git config for hooks, filesystem monitoring, and includes, including conditional includes. A gitfile or common-directory pointer is itself evidence. Pipelock inspects its target only within the grant. It records a symlink by its target string and also observes a target inside the grant, resolved from the link's own path, so edits behind a symlinked hook, config, or agent directory are reported. A path that Git config, a gitfile, or a common-directory pointer names is resolved the way Git resolves it, one component at a time: a symlinked directory in the path is followed, and `..` applies to the directory the path has reached, not the one it was written through. A target outside the grant is not followed. A path that leaves the grant and names it again, a symlink loop, more than 40 symlinks in one path, or a directory that can't be inspected makes the observation incomplete and names the file that referenced it. A missing directory or file means no configuration, and creating it is reported as an addition. The snapshot skips known volatile Git files such as the index and ref updates, and known data directories such as object shards, packs, and the Git LFS object store at `lfs/objects`, only when their filesystem type matches the expected type.

Pipelock then looks for nested Git directories, gitfiles, bare repositories, and the same fixed control paths at nested levels. A fixed control path is monitored as a whole, even when it is itself a repository. When a fixed control directory contains a checkout, Pipelock also inspects that checkout’s Git metadata. Its working-tree files stay monitored, because a repository cloned into a directory such as `.claude/skills` or `.claude/hooks` can hold scripts that run as the operator. The one exception is a linked worktree directly under a project's own `.claude/worktrees/`, not one inside another fixed control directory, where Claude Code's `--worktree` option places a full copy of the project. It counts only when its `.git` file names a directory under that project's own `.git/worktrees/` whose `gitdir` file points back at it, all inside the workspace; a standalone repository, a worktree of another repository, or a workspace whose own Git directory lives outside it is monitored whole like any other checkout. For such a worktree Pipelock inspects that checkout's Git metadata and the fixed control paths at its root, nested discovery continues into its directories to find deeper repositories and fixed control paths, and its ordinary source files fall outside the control scan. Those fixed paths are `.claude`, `.mcp.json`, `.codex`, `.cursor`, `.gemini`, `.vscode`, `.idea`, `.envrc`, `.direnv`, `.gitmodules`, and `.gitattributes`.

Each snapshot has Pipelock defaults of **16384 control entries**, **8 MiB of control paths**, **32 control path components**, **200000 discovery directories**, **64 discovery levels** below the workspace root, and **64 MiB of discovery paths**. The directory count includes the root. Discovery also reads up to 200000 directory entries, matching the full workspace diff's entry limit. Ordinary paths are enumerated without hashing their contents. Control files share the existing control entry and path budgets, and Pipelock applies `--workspace-diff-cap-bytes` to each control file.

Root checks fail closed on truncation. Unreadable paths, identity changes, and mount crossings in either pass also make the observation incomplete. If the nested pass runs out of budget, it reports partial discovery. Large or deep trees can still hit those limits, and so can an agent that creates enough files or directories. A large repository below a fixed control path, such as a cloned skill with installed dependencies, counts against the control entry limit and makes the observation incomplete, so keep such trees outside the granted workspace. Directories the pass did not reach were not searched for nested repositories, hooks, or fixed control paths, so partial discovery is not a clean result. Pipelock reports changes observed before truncation. Where collection leaves gaps, Pipelock only reports additions or removals when it has evidence that the path was absent at the other endpoint.

A signed `workspace-change-statement/v2` carries the changed paths and any incomplete or partial discovery reasons in each workspace's `control_surface` result. `contain run` warns for control path changes, incomplete observations, and partial nested discovery. The machine line `workspace_control_surface=clean|changed|partial|incomplete|unavailable` includes `nested=partial` and its reason when a nested check runs out of budget. A result with no changes and partial nested discovery reports `partial`, never `clean`. The tool's exit status is preserved.

`pipelock posture verify --workspace-statement <path>` reports the control surface status, changed paths, and partial discovery in text and JSON. Verification exits 2 for incomplete evidence. Observed changes require `--allow-control-surface-changes`, and partial discovery requires `--allow-partial-nested-discovery`. A statement with both findings requires both flags. Archived v1 statements show `not_recorded` and retain their original verification rules.

This is an end-of-session check against the state at launch. A control path that was already modified before launch is part of the baseline and is not reported. The fixed path list is not exhaustive: other files that run code when a project is opened or built, such as `AGENTS.md`-style instruction files, `.devcontainer`, build scripts, and programs named by Git config settings, appear only in the whole-workspace diff, which has its own budget. A tool with read-write access can change control paths during the session, and host tools can read changes before the warning appears. Snapshots cannot see edits reverted between observations or resolve Git settings outside the grant, including user and system config. The `plk-*` launchers and operator-managed services do not run this check yet.

#### Preventing .git metadata tampering: isolated agent-owned clone

Grant access to a separate, agent-owned clone and keep the operator checkout and its Git directory outside the agent's write access. Give the clone its own Git metadata and object store. A linked worktree shares a Git directory and does not provide this separation.

Ask the agent to commit its work to a branch in its clone. After the session, transfer that branch as a Git bundle. Use Git in the trusted operator checkout to verify the bundle and fetch it into a review branch before checking out the agent's changes.

```bash
# Produce the bundle from the agent-owned clone.
git -C "$agent_clone" bundle create "$bundle" refs/heads/agent-work

# Verify and fetch from the operator checkout.
git -C "$operator_repo" bundle verify "$bundle"
git -C "$operator_repo" fetch --no-tags "$bundle" refs/heads/agent-work:refs/heads/review/agent-work
git -C "$operator_repo" diff HEAD...review/agent-work
```

A bundle transfers committed objects and refs without copying the agent clone's local hooks or Git config. Tracked control files still transfer with the commit and will land in your working tree on checkout. Review those files before checking out or merging. Commit any work you want to transfer. Bundles omit uncommitted changes, and separate clones have separate working trees for edits in progress.

Exit codes:

- **0**, preflight passed and either `--dry-run` printed the session contract, or the posture capsule was written and the agent process exited successfully.
- **1**, a required check failed or was inconclusive, posture emission failed, or the launched agent exited non-zero. A recorded workspace grant that has expired fails preflight at probe 15 (`workspace_access`) and also exits 1, with or without `--dry-run`, and no contract is printed. A grant that expires after probe 15 passes is refused by the final expiry check with exit 2 after the contract prints. Nothing launches in either case. The error names the expired grants and the `grant-workspace` or `revoke-workspace` command that clears them.
- **2**, usage/precondition error, such as not running as root, an invalid tool name, or an invalid port.

Remaining operator responsibilities: register tools with `contain add-tool`, grant workspace ACLs with `contain grant-workspace`, keep the Pipelock service running as `pipelock-proxy`, and keep host-level setuid/sudo policy tight. The built-in sudo canary catches direct `pipelock-agent -> root` sudo access; it is not a full filesystem audit of every possible setuid helper on the host.

## `pipelock contain audit-workspace`

Record a trusted workspace on the Linux host before starting an agent. Audit
the same workspace after use. Review any listed paths before replacing the
baseline.

```bash
sudo pipelock contain audit-workspace --record --workspace /srv/project
sudo pipelock contain audit-workspace --workspace /srv/project
sudo pipelock contain audit-workspace --record --replace --workspace /srv/project
```

Use `--agent-user USER` in place of `--workspace PATH` to process every
grant for that user, including expired grants still in the inventory. Both
modes require root. Use the canonical workspace path. If a workspace path
traverses a symbolic link or contains `..`, the command refuses it. The
inventory stores a name that is not valid UTF-8 as U+FFFD, so
`--agent-user` refuses a grant path containing U+FFFD rather than audit a
directory the grant may not name; audit that directory with `--workspace` and
its exact name. An existing baseline requires `--record --replace`;
the command prints the observed differences before replacement. An incomplete
observation is saved as incomplete when no baseline exists, and continues to
fail audits until replaced with a usable observation. It never replaces a
complete baseline: the command keeps the old one and exits 2, so the next
replacement is still reviewed against it.

Audits use the saved per-file digest cap. They print the same warnings and
`workspace_control_surface=clean|changed|partial|incomplete|unavailable`
status line as `contain run`, with one result per workspace. A missing
baseline reports `unavailable`. For machine output, `--json` emits an array
with `workspace` and `workspace_control_surface` for each result. Observed
results also include `changed`, `incomplete`, `added`, `removed`,
`modified`, `unreadable`, and `counts`, plus
`incomplete_reason`, `nested_discovery_partial`, and
`nested_discovery_reason` when applicable. Findings include a `remedy`.
Unavailable results include a `reason`. If a workspace has an integrity or
observation error, the audit reports it as unavailable with reason
`audit_error`, prints the other workspace results, and exits 1.

```text
Exit codes:
  0  Clean, or all findings are allowed by the supplied flags.
  1  Integrity, I/O, or usage error.
  2  Unaccepted changes, unaccepted partial discovery, incomplete observation,
     or missing baseline.
```

In audit mode, `--allow-control-surface-changes` accepts observed changes
and `--allow-partial-nested-discovery` accepts partial nested discovery.
An audit with both findings requires both flags. Neither flag accepts an
incomplete observation. A kernel that does not report mount IDs (before
Linux 5.8) makes every audit incomplete. After a reboot or workspace root
identity or mount change, the audit is incomplete but still lists the changed paths; review them
before recording a replacement.

Baselines are stored in `/var/lib/pipelock-contain/control-audit/`. The
directories are owned by root with mode `0700`, and the files by root with
mode `0600`. The store is hidden by enforce-mode filesystem confinement
when present. Rollback preserves it by default and removes it when invoked
with `--keep-data=false`.

This command detects changes. It does not prevent them, and the `plk-*`
launchers do not run it automatically. Baselines are unsigned and host-local.
They cannot be verified offline as signed attestations. A compromised root
account can alter them and is outside this check's threat model.

## `pipelock contain install`

`contain install` sets up Pipelock as a **system service** on Linux. It can run without anyone signed in. You can start here even if you've never run a proxy. If you already run Pipelock, check how it starts.

| How you run Pipelock | How to check | What setup can change |
|---|---|---|
| In a terminal with `pipelock run` | Check the command and its configuration. | Setup leaves the process alone. Use an available port for the system service. |
| As a **user service** | Run `systemctl --user status pipelock` from that account. | Stopping it and taking its address at the next login require separate permissions. |
| As a **system service** | Run `systemctl status pipelock`. | Changing its account requires permission, even when the service is stopped. |

The two services can have the same name, `pipelock.service`, and different settings. Installing a service alone doesn't make every program use it. [Check which process makes the request](guides/transport-modes.md#which-process-makes-the-request).

Before installing, the host needs `certutil` (`libnss3-tools` on Debian/Ubuntu; see step 6 for other distributions) and at least one agent tool that `pipelock-agent` can run: `claude`, `codex`, `gemini`, or `playwright` in `/usr/local/bin`, or a runnable entry in an existing `/etc/pipelock/contain/tools.list`. Install checks both before changing the host. Register other tools with [`add-tool`](#pipelock-contain-add-tool) after install.

**Check the operator's home.** A fresh installation turns on [filesystem enforcement](#filesystem-confinement) when you omit the mode. The operator's home and the path it resolves to must both be under `/home` or `/root`. For example, a system service can start while registered tools refuse to launch for an operator whose home is `/srv/reports`. Check the account selected by `--operator-user` in the preview. If the account is correct, it needs a supported home to launch tools with enforcement.

Run the preview as root so it can read the firewall rules. If that check fails, the preview exits 2 before checking which proxy changes need permission. Keep `--dry-run`, the same operator and the same settings when retrying.

A preview without root can defer some later checks. For example, it may lack access to a private directory or a directory on sudo's `secure_path`. It marks these checks `[DEFERRED]` and the installer repeats them before making changes.

On a first install, run `pipelock init` as the operator in a private directory under your home, outside the workspace. Pass that file to both the preview and the install. The installer resolves a relative `--config` from the current directory. It leaves your configuration in place, copies the generated signing key and sets the system service's recorder and audit log paths.

```bash
pipelock init --output ./pipelock.yaml
sudo pipelock contain install --config ./pipelock.yaml --dry-run
sudo pipelock contain install --config ./pipelock.yaml
```

**Where to find a receipt.** If the recorder in your configuration is under the operator's home, earlier receipts stay there. The system service writes to `/var/lib/pipelock/recorder`. The two histories stay separate even when both use the same signing key. For example, if the system service handled a download before setup failed, look there for its receipt. Look in the original directory for downloads you made through the original proxy. Retrying setup leaves both histories in place.

**Which format the system service uses.** An explicit `flight_recorder.receipt_format` in your configuration takes precedence. If you leave it blank or omit it, setup keeps [v3](guides/receipt-verification.md#enable-v3-receipts) when it finds v3 streams in the original directory, the system service is new and its recorder is empty. Only the system copy of the configuration changes. A fresh installation with no earlier streams keeps the default format. An existing system recorder continues using its own history.

Setup checks stream names and format headers. To check signatures, use the [receipt verification guide](guides/receipt-verification.md). For a relative recorder path, setup looks beside the configuration file. If you ran the original proxy from another directory, give setup the absolute path to the original recorder in your configuration.

**Check each directory separately.** If `init` installed an [evidence timer](guides/flight-recorder.md#whole-corpus-auditor), it keeps checking the original directory. It can report a healthy result for an empty folder while the system service writes receipts elsewhere. Compare the directories shown by setup with the one in `systemctl --user cat pipelock-evidence-corpus-auditor.service`.

Replace `DIR` with the directory you're checking. For the system service, use `/var/lib/pipelock/recorder`. You may need administrator access to read it.

- For a [v3 recorder](guides/receipt-verification.md#receipt-v3-readers), run `pipelock verify-receipt --chain DIR --key TRUSTED_SIGNER.pub`. Repeat `--key` for each independently trusted signer, including earlier keys after a rotation and legacy signers in a mixed directory.
- For a legacy recorder, `pipelock evidence doctor DIR` checks the file structure. Check the file count as well as the verdict. Use the [receipt verifier](guides/receipt-verification.md) to check signatures.

Flags:

| Flag | Default | Purpose |
|---|---|---|
| `--dry-run` | false | Print the planned steps without mutating state. |
| `--operator-user` | `$SUDO_USER` | Operator account that the `plk-*` wrappers run from. |
| `--grant-operator-log-read` | false | Let the selected operator list the managed log directory and read all users' requests in the current activity log. See [log access](#who-can-read-the-activity-log). |
| `--replace-proxy-user NAME` | none | Replace the system service if it runs or would start under this account. Accepts a name or numeric user ID. Repeat for distinct accounts. |
| `--stop-user-proxy` | false | Stop the operator's running Pipelock user service. Leave login settings unchanged. |
| `--take-user-proxy-address ADDRESS` | none | Let the system service use an address saved for the operator's user service at login. Use the exact address shown in the preview. |
| `--proxy-port` | `8888` | Proxy port for the agent namespace and wrappers. It must match the port in `fetch_proxy.listen`. |
| `--pipelock-binary` | current process | File to install and pin. The [installer you start](#reinstalling-from-a-local-file) decides which services to stop. |
| `--config` | (required if not already in place) | Source `pipelock.yaml` copied to `/etc/pipelock/pipelock.yaml`. |

### Keeping or replacing an existing proxy

Run the preview first. Exit 0 from `--dry-run` means the plan was printed. Look for `[REQUIRED]` beside permissions still needed and `[DEFERRED]` beside checks left to installation.

A stopped system service still has a configured account. A running process can have a different account from the one configured for its next start. Setup checks both. A fresh installation or a repair under the same account needs no account change permission.

For example, a fleet job replacing a system service that runs as `previous` can use its normal administrator privileges and name the expected account. Setup doesn't prompt for approval on each machine.

```bash
sudo pipelock contain install --operator-user operator --config ./pipelock.yaml --replace-proxy-user previous
```

Setup leaves the operator's user service running by default. If both services need `127.0.0.1:8888`, choose a separate port to keep both, or explicitly allow the change. Stopping the user service requires `--stop-user-proxy`. Taking its login address requires `--take-user-proxy-address 127.0.0.1:8888` even while the operator is signed out. Supply both when both conditions apply. Permissions apply to this invocation. The startup link stays in place. After a restart, either service can take the address first. The other service can fail to start. A download can still succeed under a different policy and appear in a different activity log. To keep both services available, use separate ports.

If you change the user service's port without restarting it, setup checks the port in use and the one saved for login separately. For example, if the running proxy uses port 18881 and will use 8888 at login, taking 8888 only needs the address permission. If setup can't confirm the running address and the saved address conflicts, check the user service before deciding whether to stop it.

Use the address from the preview. A system service listening on all interfaces can also take a user service address such as `127.0.0.2:8888`. In that case, permission for `127.0.0.1:8888` won't match.

For the running service, setup checks the TCP addresses held by the main process of the operator's `pipelock.service`. It can find this process even after you move the unit file. Restore a moved file before relying on rollback to restart that service.

For the next login, setup reads the operator's `~/.config/systemd/user/pipelock.service`, its local drop-ins and login links. It checks direct `pipelock run` commands. It can read a literal listen address or a configuration file under the operator's home, including a relative path from the service's working directory. If setup can't determine an address, check the service before proceeding. Check system-wide user units, other unit locations, shell wrappers, dynamic settings and other users' login services separately.

### Who can read the activity log?

Permission to run a registered tool is separate from permission to read the system proxy's activity log. By default, setup gives the operator no new access to that log. Repair keeps existing grants for the same operator.

To give the operator access to every user's requests in the current file, add `--grant-operator-log-read` to both the preview and the installation. For example, review the preview for the account named `operator` before running the second command.

```bash
sudo pipelock contain install --operator-user operator --config ./pipelock.yaml --grant-operator-log-read --dry-run
sudo pipelock contain install --operator-user operator --config ./pipelock.yaml --grant-operator-log-read
```

Use `logging.output: file` or `both`. The preview must show a log file directly under `/var/lib/pipelock/logs`. For other locations, omit the flag and manage access separately.

After the service starts, the operator can list filenames in that directory and read the current log with `pipelock explain event`. The flag grants no write access or access to the contents of sibling files. If log rotation creates a new file, repeat setup with the flag to grant access to it.

Signed receipts and the system journal have separate permissions. For example, someone who can read legacy receipts may see other users' requests in `pipelock evidence view` without access to the log. For v3 recordings, use [a v3 verifier](guides/receipt-verification.md#receipt-v3-readers).

### Reinstalling from a local file

For a routine release update, use [`contain upgrade`](#pipelock-contain-upgrade). To reinstall from a local file, run the new binary itself. If you give the v3.9.0 installer a newer file with `--pipelock-binary`, the old installer still controls service changes. It can stop the operator's user service even when the services use different ports.

First verify the new binary's signature, checksum and attestation. Keep it in a location only an administrator can change. This example assumes you're the operator, the verified file is `/opt/next/pipelock` and you're keeping the existing system configuration.

```bash
sudo /opt/next/pipelock contain install --dry-run
```

For a root job, specify `--operator-user` in both steps. Review any `[REQUIRED]` and `[DEFERRED]` lines. When you're ready, run the same command without `--dry-run`. By default, setup installs the binary you ran and records its hash.

Check the running service as root. For the default port, run `sudo /opt/next/pipelock contain verify`. For a different port, add `--port` with the installed port number. Look for a pass on `binary_integrity_pin`. An unprivileged check can skip it, and `--enforcement-only` skips the running binary comparison.

If the new file was already in place before setup, the service can still be running the previous binary. A successful download won't reveal that difference. Investigate any unexpected change. For a planned replacement, verify the installed file before scheduling a restart of `pipelock.service`. A restart can interrupt requests. Repeat the full check afterward and [test a launch as the operator](#check-a-launch-as-the-operator).

### Choosing and checking a port

For a different port, set `fetch_proxy.listen` in the source configuration to a matching address such as `127.0.0.1:9432`. Use `--proxy-port 9432` for both the preview and installation. The flag sets the port in the agent's network namespace. It doesn't rewrite the proxy's listener. Preview and setup report a port mismatch before changing the host. If you installed for your own account, run `sudo pipelock contain verify --port 9432` and `sudo pipelock contain doctor --port 9432`, then try a registered tool as the operator.

When you install for someone else with `--operator-user`, test a registered tool as that operator. With `sudo`, `contain verify` compares the invoking account with the operator recorded in the rules. A different administrator can see a mismatch. A root job without an operator can check the rules but can't verify the operator's home with filesystem enforcement enabled. The same limits apply to verification during an upgrade.

With filesystem enforcement enabled, the launch check reads the installed port from the managed nftables rules. A binary update can correct that check without rewriting the wrappers. If the rules are unreadable or their managed header is missing or invalid, the check stops the launch. Older managed headers without a port use 8888.

If the managed configuration is missing, `contain verify` fails the namespace check before connecting to the proxy socket. A connection can start the service, which needs that file. Restore the saved file or preview a repair with the original source, port and operator options. For example, if you installed for your own account on port 9432, run `sudo pipelock contain install --config ./pipelock.yaml --proxy-port 9432 --dry-run`. Check the plan before removing `--dry-run`.

The installed config must set `forward_proxy.enabled: true`. Contained agents reach the internet through Pipelock's forward proxy (`CONNECT` tunnels and absolute-URI requests). `contain install` refuses omitted, null, blank, or false forwarding settings before changing the system, including reinstalls and dry runs, and checks the staged config again before promotion. Set the field in the `--config` file before installing, or edit `/etc/pipelock/pipelock.yaml` before reinstalling without `--config`. General fetch-only configurations and `pipelock init` defaults remain supported. `contain verify` can still pass with the forward proxy off; [`contain doctor`](#pipelock-contain-doctor) diagnoses the runtime configuration.

Install and `reload-nft-rules` share the same chain observation check: only a failed listing that confirms a missing table or chain counts as absence. An empty successful response is unknown and refuses nftables reconciliation. Install checks the existing nftables chain for reconciliation conflicts before changing users, files, or services. Dry-run performs the same read-only check and needs permission to read nftables state. An unreadable or empty observation refuses the install. On a clean host with no managed chain, missing managed users produce an explicit deferred check because their UIDs aren't known yet. Real install checks again with the created identities before applying rules. If the chain is already present and `pipelock-proxy` or `pipelock-agent` doesn't exist, install stops before creating users or changing rules. Restore that user, then rerun install so the existing planner can classify the chain. A listener or loopback error names the config file that was parsed.

### Recovering from an incomplete installation

If a step fails, `install` runs the undo steps in reverse order. For example, if validation rejects a configuration, setup restores the permissions it changed on existing directories and on matching files it reused. If the installer can't safely restore a file, such as one replaced during setup, it reports `rollback incomplete`. Check the reported paths before retrying.

When setup backs up a file that already has a `.bak`, it archives the earlier backup even if the two files match. If setup fails, undo can then restore both files. A later `pipelock contain rollback` needs the backup to tell a pre-existing file from one that setup created.

If a later step fails, setup tries to restore the owners and groups it changed under the configuration and data directories. Once setup has confirmed that the earlier service was running under the existing proxy account, it keeps the ownership changes that let that service restart. It reports this exception.

Setup keeps new log entries and receipts. If an existing audit log or receipt stream of the managed service or the service it replaced grew, setup can undo an ownership change after checking that the file still starts with all its original bytes. For the earlier service, this covers its own files at the paths in the managed configuration that setup replaced. A relative receipt directory isn't covered.

A replacement can serve requests before a later step fails. If the services use separate recorders, keep both histories and their public verification keys. The service that made the decision signed its receipt. Restarting the previous service doesn't transfer that signature.

If rollback removed the replacement settings, an administrator can still search its retained audit log with [`pipelock explain event`](cli/explain.md). For [v3 receipts](guides/receipt-verification.md#receipt-v3-readers), verify the retained directory with `pipelock verify-receipt --chain DIR --key TRUSTED_SIGNER.pub`. Repeat `--key` for each independently trusted signer in the directory, including earlier keys after a rotation and any legacy signers. The single-receipt export refuses v3 directories.

To export one **v1 action receipt** from a legacy file-based recorder, set `flight_recorder.dir` in a private temporary configuration to the retained recorder directory. Set `flight_recorder.signing_key_path` to a path such as `/path/to/review` and put the replacement's trusted public key at `/path/to/review.pub`. The export doesn't need a private key at that path.

```bash
pipelock explain event REQUEST_ID --config ./review.yaml --log /path/to/audit.log --save-receipt ./decision.json --json
pipelock verify-receipt ./decision.json --key /path/to/review.pub
```

Use the request ID from the retained log. The administrator can share the exported receipt with an authorized reader who verifies it against the trusted public key. This checks the recorded decision. It can't establish that every request was recorded.

Setup leaves the user and group IDs on new files unchanged during recovery. If two accounts used the same receipt directory, the previous service may be unable to read the new receipts. A closing report or runtime snapshot can also replace an earlier file. Setup reports incomplete recovery if it can't restore the original owner's access to a replaced file. It gives the total for each directory tree and names the first few files. Before reusing a removed account's user or group ID, inspect any paths the installer warns about.

If rollback can't restore the previous unit, binary, configuration or companion files, it skips the automatic restart of the system service. It also skips that restart if it can't undo an ownership or permission change under the configuration or data directory. The previous service might need a file there, such as its private CA key. Setup can't tell which files it needs, so a failed repair on an unused file can also delay the restart.

If the previous unit already named an account that setup had to create, its old process could be running under a different account. After a failed switch, recovery stops the replacement before removing the new account. It reports that it can't restart the unit without that account. Restore the previous working service definition and account, or fix the setup error and retry the install.

The system service may be stopped or still running the new version. Check which account needs access to each reported path before changing permissions. After fixing the errors, run the commands in the warning. Check `systemctl status pipelock` and, if the service exited, `sudo journalctl -u pipelock`.

If setup stopped your Pipelock user service, recovery tries to start it again separately. It can be running even when setup reports `rollback incomplete`. Check `systemctl --user is-active pipelock` from the account that ran it.

Systemd can accept a restart before a service is ready. Try a request through the proxy to confirm it works.

After `contain rollback` keeps the data, the saved record of operator access can outlast the permission itself. Before granting access again, setup checks for the operator's named entry on the data directory. If removal cleared that entry, a failed reinstall revokes the new grant. The installer doesn't take a snapshot of the host's access control lists. Masks and default entries can remain after removal of the operator's grant.

For a previously loaded containment table, it restores the captured prior contents; if those contents could not be captured, it keeps the loaded table and reports `rollback incomplete`. For declared loopback services and published services, rollback puts back their unit files and records but restarts only the entries that attempt still declares and that haven't expired. A doorway the attempt removed or found expired stays stopped and disabled even when a later step fails. A real install that refuses the early nft preflight still closes owned doorways revoked by either the installed policy or the candidate, under the same reconciliation lock. A published doorway whose operator, relay target, or listen address changes is one of those revocations even though its unit name stays the same. If closing a recorded loopback or published doorway fails, or restoring one of its unit files fails, removal leaves that doorway's unit files and inventory in place so the next attempt can find them. Rollback with `--keep-data=false` also leaves the config directory in place while those records still have to be retried. It does not open or renew grants; `--dry-run` only reports the refusal. The next successful reconciliation deletes its unit files, or puts back a file that was at the same path before Pipelock installed the unit. The error also names any file or unit restore that could not finish and tells the operator to rerun `pipelock contain install` as root.

### Configuration checks and installation steps

Before replacing the service binary, writing the system unit, restarting Pipelock, or loading nftables rules, install validates the candidate with the selected binary using the local service's configuration environment and static user identity.

When the manager and service identity are available, `--dry-run` reads your `--config` file and checks relative paths from `/etc/pipelock`. The service user does not need access to your source directory. A dry run does not copy license or key files from your home. It can fail if the file is missing or check an older copy already in place. If the service check has to wait, for example because `/etc/pipelock` does not exist yet, the plan says that validation was deferred.

The plan lists any files named by `license_file`, `flight_recorder.witness_key_path`, `mediation_envelope.signing_key_path`, `mcp_binary_integrity.manifest_path` and `learn_lock.roster_path`. It also lists `learn.privacy.salt_source` when you use a `file:` reference. For each setting, setup says whether it plans to copy the file from the operator's home or keep the configured path. A relative retained key path (`flight_recorder.signing_key_path`, `flight_recorder.witness_key_path`, or `mediation_envelope.signing_key_path`) is stored as its absolute path under the managed config directory. A warning can flag a missing or empty file, a symbolic link or a directory. The preview checks file metadata for this notice. It cannot validate the contents of a future copy. Install checks retained key files that stay in place through their runtime key loaders without modifying them, refusing the install when a file is missing, unreadable, a symlink, or not a valid key (`receipt-witness-signing` for `flight_recorder.witness_key_path`, or a valid versioned or JSON Ed25519 private key for `flight_recorder.signing_key_path` and `mediation_envelope.signing_key_path`). The recorder signing key has separate recovery rules when copied from the operator's home.

Real installs validate after creating the service identity and before config promotion. If that binary can parse the config but can't enforce it, for example named `agents.<profile>` entries under a build without agent profiles, install refuses. After writing the prospective unit and reloading systemd, install repeats validation against that loaded unit before starting or restarting it. See [`pipelock check --service pipelock`](cli/check.md) for supported environment sources and refusal conditions.

1. Create `pipelock-proxy` and `pipelock-agent` system users.
2. Lay down `/etc/pipelock/` and `/var/lib/pipelock/` with strict ownership and permissions, copy `pipelock.yaml`, and set proxy ownership on the config/data roots. Agent-readable config artifacts stay traversable under `/etc/pipelock`; proxy-owned runtime state stays private under `/var/lib/pipelock`.
3. Copy the pipelock binary into a system path the agent user cannot replace, then compute and pin its SHA-256 at `/etc/pipelock/integrity/binary-pin.sha256`. Subsequent `verify` runs re-hash the binary and compare against the pin.
4. Recheck the proposed service changes. Stop the operator's running user service only with permission. Write and enable the system unit running as `pipelock-proxy`, then export the Pipelock CA. Check systemd overrides if the installed service would start under a different account.
5. Bootstrap the combined CA bundle at `/etc/pipelock/combined-ca.pem` from the system trust store plus the Pipelock CA.
6. Install the private agent network namespace and its socket-activated proxy bridge, add the Pipelock CA to the contained agent's per-user NSS database so Chromium-family browsers trust it, then install the nftables containment ruleset: deny direct outbound traffic from the agent user while allowing the operator and `pipelock-proxy` to reach the internet. When `containment.agent_listener` is set, a preceding log-and-drop rule restricts its host loopback address and port to `pipelock-proxy` and root. Browser trust requires `certutil` (`libnss3-tools` on Debian/Ubuntu, `mozilla-nss-tools` on SUSE, `nss` on Arch, or `nss-tools` on Red Hat-family distributions); installation fails rather than reporting ready when it cannot be established. Raw-egress drops are classed in nft logs (`direct_dns_blocked` or `not_routing_through_pipelock`) and counted before the terminal drop.
7. Write `/etc/pipelock/contain/tools.list`, the runtime allowlist consumed by `plk-launch`.
8. Write the node undici proxy shim at `/etc/pipelock/contain/undici-shim.cjs` (see [Runtime contract](#runtime-contract)).
9. Drop the `plk-launch` wrapper, the root-owned contained launcher, and one wrapper per registered tool into `/usr/local/bin/`.
10. Drop the known-good `pipelock-curl` / `pipelock-python` / `pipelock-node` wrappers into `/usr/local/bin/`.
11. Write the login-shell runtime contract to `/etc/profile.d/pipelock-contain.sh`.
12. Write per-tool proxy + CA config (`git` / `npm` / `pip` / `cargo`) into the agent home, then merge the Chromium launch default into the agent's agent-browser user config (see [Browser launch default](#browser-launch-default)).
13. Write the wrapper inventory, then install the narrowly scoped sudoers entry that lets the operator invoke the root-owned contained launcher without a password prompt; it starts only the registered tool as `pipelock-agent` in the private network namespace.

On systemd 253 or newer, newly installed `pipelock.service` units are `Type=notify-reload`, so `sudo systemctl reload pipelock` sends SIGHUP and waits for the daemon to finish evaluating the config. Older systemd (Debian 12, RHEL 9 and Ubuntu 22.04 ship 252 or earlier) cannot load that unit type, so `contain install` renders the previous `Type=simple` unit there; its reload only confirms signal delivery, and the verdict is in the journal. The version that decides is the running manager's, read from PID 1, not the installed `systemctl` binary's, so a host that upgraded the systemd package without rebooting keeps the older unit until it reboots and `contain install` runs again. A version the installer cannot read gets the legacy unit too, because that shape loads on every systemd. On the notify-reload unit only, exit status 0 means evaluation finished, not that the candidate policy was applied; check `sudo systemctl status pipelock` for the `Status` line and `sudo journalctl -u pipelock` for the verdict. A rejected trust expansion leaves the active policy unchanged and requires `sudo systemctl restart pipelock` to take effect.

`contain install` writes the unit and runs `systemctl daemon-reload`; when it replaces the managed unit, binary, config or a migrated file such as the CA, it restarts a running proxy. It records the pending restart before writing those files and clears the record after the installed proxy passes its readiness checks. If the install is interrupted, rerun the original command, including its `--config` argument if supplied, to finish installing the files and apply the pending restart. An old `Type=simple` unit with a new binary remains compatible (the notifier is a no-op because systemd does not provide `NOTIFY_SOCKET`). A new `Type=notify-reload` unit needs the matching new binary: an old binary never sends `READY=1`, so systemd waits until its start timeout.

When a managed doorway socket's definition changes while it is active, install stops that socket, stops its managed relay, reloads systemd, starts the socket, and checks that the new socket pathname exists before starting its namespace forwarder. An unchanged active socket stays up. Before reporting success, install requests the proxy's `/health` endpoint from inside the agent namespace, using the same probe as `contain verify`. A failed doorway check triggers rollback, including restoration of the previous socket definition and listener.

Exit codes:

- **0**, all steps applied (or already in place).
- **1**, a step failed. Check the rollback messages for retained ownership, files and any step that couldn't be undone. Removed or expired doorways stay closed.
- **2**, precondition error: not root, missing executable, bad `--config`.

The proxy listener and every declared loopback listener inside the agent network namespace use systemd `Type=notify`. The forwarder reports `READY=1` only after it binds its TCP listener. Install waits for that readiness; a bind failure fails the start job and runs the existing rollback. The error names the namespace-local address and port and suggests checking for a collision inside that namespace. A host-side listener on the same address is expected and does not establish a namespace collision. Automatic restarts use the same readiness contract. The units state the existing service-start timeout, so a missing readiness notification cannot wait forever under an unbounded systemd default.

### Post-install output

The managed service writes only inside `/var/lib/pipelock`. When the flight recorder is configured and enabled, `flight_recorder.dir` must resolve to `/var/lib/pipelock/recorder`; a custom recorder location is refused, including another directory inside the data directory. Install checks the configuration after its home-directory path migration, before changing the host, and names the field and required replacement when refusing a path. Other configured runtime write paths must remain inside the data directory, including through symlinks. This includes `license_crl_file`: every CRL load writes anti-rollback high-water files beside the CRL, so a CRL kept in a read-only directory such as `/etc/pipelock` would fail the license check at runtime.

Private service state, including baseline integrity keys, must stay outside the reserved `logs` and `recorder` directories even when the operator has no log access. The recorder, its local anchor log, and dashboard snapshot may use `recorder`; the audit log may use `logs`. Install refuses other service writers in either evidence directory, including paths that resolve there through symlinks. It also refuses configured private material the service only reads, such as signing keys, the TLS CA key, the license token, keyrings and learn captures, when it resolves inside either evidence directory; that material may stay outside the data directory.

A real install refuses private-input paths or a data directory whose existing ancestors cannot be resolved; make those ancestors inspectable by the installer or move the private material outside the evidence directories and update its configuration path. Missing files are allowed when their existing ancestors resolve.

An unprivileged `--dry-run` prints `[DEFERRED]` for paths it cannot inspect because of permissions; the privileged install must check them before proceeding.

On success, `install` prints a **Next steps** block with:

- **sudo secure_path check** -- if `/usr/local/bin` is not in sudo's `secure_path`, a warning explains how to add it. Without this, `sudo pipelock ...` reports "command not found" even though the binary is installed. Install emits guidance rather than silently editing sudoers.
- **Agent registration** -- the exact command to register the first agent tool (`sudo pipelock contain add-tool <name> --target /path/to/<tool>`) and how to invoke it (`plk-<name> [args...]`).
- **System service configuration** shows the configured audit log file, receipt directory and any explicit receipt format. It also tells you if file logging or recording is off. The preview prints the same settings. Neither checks for new records.

### Check a launch as the operator

As the operator selected during setup, run a registered tool without adding `sudo`. For example, if Codex is installed and registered, try `plk-codex --version` and `plk codex --version`. Both should print the version without a password prompt. Testing as an administrator can hide a problem with the operator's rule.

On versions of `sudo-rs` that lack support for argument wildcards, the old rule can pass `visudo` and still block the operator. The new rule names the exact launcher without an argument pattern. The launcher still checks the tool against the managed list.

A binary upgrade leaves the existing rule in place. To replace it, review the [install steps](#pipelock-contain-install) and rerun `contain install` with the same operator and proxy settings. Setup can start the system service. [Check the proposed changes](#keeping-or-replacing-an-existing-proxy) before replacing an existing proxy.

### nftables version compatibility

The nftables step checks the installed `nft` version before generating rules. The containment ruleset requires nftables >= 0.8 (for `meta skuid`, inline `counter log prefix ... drop` syntax, and the `-c`/`--check` validation mode used by the install and rollback paths). On hosts with an older `nft` (seen on some older enterprise Linux images), install fails with a clear error naming the minimum version and the distro-appropriate upgrade command, rather than a cryptic parse error at load time.

A host installed before the private network namespace (pre-v3.6.0) carries owned-loopback cgroup-mark rules from the earlier scheme; `contain install` or `contain upgrade` migrates them automatically. Until that install or upgrade runs, `contain verify` probe 3 (`nftables_containment_ruleset`) reports the stale rules and names the fix — this is expected once on upgrade, not a regression.

## `pipelock contain upgrade`

`contain upgrade` downloads and verifies a release, updates the installed binary and its integrity pin, then checks containment. Running `pipelock update` alone leaves the pin stale. To use a binary you've already verified, see [Reinstalling from a local file](#reinstalling-from-a-local-file).

The sequence is:

1. Read the installed proxy port from the managed nftables rules and validate the managed config with the integrity-pinned deployed binary. Missing rules, a missing or invalid managed header, a mismatched listener port or unsafe metrics stop the upgrade before any binary or service change.
2. Download and verify the candidate release by invoking the **deployed** binary's `pipelock update --yes` (Ed25519 manifest + checksums + optional cosign), which replaces the binary only after those checks pass.
3. Re-pin the SHA-256 integrity hash against the newly deployed binary at `/etc/pipelock/integrity/binary-pin.sha256`.
4. Add the containment marker to `/etc/systemd/system/pipelock.service` if it is absent, so a host installed before the containment runtime guard existed gains that protection on upgrade rather than only on reinstall. This edits one `Environment=` line inside `[Service]` and leaves the rest of the unit alone; it is a no-op on a unit that already carries the marker.
5. Restart the `pipelock.service` systemd unit and wait for readiness.
6. Run `contain verify` on the port recorded in the installed nftables rules. Repeat the managed configuration check and roll back if the installed port changed. Exit 0 means every probe passed.
   A failing probe exits 1 and a skipped or inconclusive probe exits 2, so
   both roll the upgrade back.

If any step after binary replacement fails, the command restores the binary, its integrity pin and, when the upgrade migrated the service unit, the original unit file (bytes, owner and mode), reloads systemd, then best-effort restarts the service. A rollback step that fails is reported together with the original error.

`contain upgrade` replaces only the binary, so namespace forwarder definitions written before bind readiness keep `Type=simple`. Final verification accepts that exact earlier definition while its listener is `active/running`, and names the listener and `contain install` in its passing detail. The same listener still fails while it is auto-restarting, stopped, or loaded with any other type, and any other `Type=simple` edit fails as drift. `contain install` and `contain reload-nft-rules` rewrite both kinds of listener definition and restart active listeners, which completes the migration.

The deployed binary at `/usr/local/bin/pipelock` verifies the release signature, even if you start `contain upgrade` from another copy. Only the deployed copy needs the embedded release keyring. If it lacks that keyring, its `update` step refuses the release. Follow the [local reinstall steps](#reinstalling-from-a-local-file) after independent verification.

Must be run as root.

```bash
sudo pipelock contain upgrade              # upgrade to the latest release
sudo pipelock contain upgrade --version v3.2.0  # pin to a specific tag
```

Flags:

| Flag | Default | Purpose |
|---|---|---|
| `--version` | (latest) | Install a specific release tag instead of the latest. |

Exit codes:

- **0**, upgrade completed and all verification probes passed.
- **1**, upgrade failed; previous state was restored, or the error names each rollback step that could not be restored.
- **2**, precondition error (not root, deployed binary missing or not a regular file, or no integrity pin).

## `pipelock contain verify`

During maintenance, `verify` and `doctor` leave a stopped system service stopped. Checking the proxy from the private network or testing the managed runtime mounts would connect to a socket that can start it. If the commands can't confirm that `pipelock.service` is running, they tell you which measurements to repeat after maintenance.

With filesystem enforcement on, both commands still check which files the confined process can read and write. `verify` also checks live processes and published services. A failure in any of these checks produces exit 1 even when a proxy measurement is missing. An incomplete check with no failures reports `unknown` and produces exit 2.

`--enforcement-only` omits the separate unit, loopback and running binary checks. It still needs a running service to complete the socket checks. Setup and real tool launches can start the proxy.

Verify normally makes no host changes. It walks 19 fixed probes (numbered 1-14, 16, 19, 20, 21, and 27) plus the conditional workspace probe, numbered 15, when workspaces are configured. Probes 17 and 18 are published by `contain run`, not `verify`. When `containment.display` is enabled, or a prior display install is detected, verify adds `22 agent_display`. The Xvnc backend adds `23 agent_display_rfb`, `24 viewer_service`, and `25 viewer_rfb_access`; an agent home directory always adds `26 legacy_viewer_acl` to catch stale pre-namespace ACLs, whatever the current backend. It prints pass, fail, skip, unknown, or off for each probe. Probe 27 reports off when `containment.filesystem.mode` is omitted or `off`; that result is not a pass and does not fail the command.

```bash
pipelock contain verify
```

The operator's permission to start a registered tool doesn't cover every check in `verify`. Some checks run commands directly as the agent or the proxy account. If sudo refuses a check, have an administrator run verification as root. Keep the launcher rule scoped to the launcher.

When you invoke `verify` through sudo, it uses `SUDO_USER` for the operator checks. If an administrator installed for a different operator, that administrator's account can differ from the one in the installed rules. Check the reported accounts before changing the installation. [Test a launch as the intended operator](#check-a-launch-as-the-operator) separately.

| # | Probe name | Reports |
|---|---|---|
| 1 | `system_users_exist` | `pipelock-proxy` and `pipelock-agent` UIDs exist. |
| 2 | `pipelock_systemd_unit` | `pipelock.service` is running as `pipelock-proxy`. |
| 3 | `nftables_containment_ruleset` | The exact managed nftables chain is loaded as the active output base chain and contains the required attributed owner-match rules. |
| 4 | `wrapper_scripts_installed` | `plk-launch` plus the registered tool wrappers exist with correct mode. |
| 5 | `ca_bundle_present` | The verifier reads `/etc/pipelock/combined-ca.pem` and checks that it contains the selected Pipelock CA. This check doesn't test whether the agent can read the file. |
| 6 | `pipelock_listening_loopback` | Pipelock is accepting connections on `127.0.0.1:<proxy-port>`. |
| 7 | `no_proxy_env_correct` | `plk-launch` sets `NO_PROXY` to the loopback set documented in policy. |
| 8 | `cc_agent_egress_denied` | A DNS-free direct outbound canary from `pipelock-agent` reports that its TCP dial did not complete and coincides with an increment in the exact managed catch-all nftables DROP counter. |
| 9 | `operator_egress_reachable` | A separate HTTPS request to `example.com` from the invoking operator (or the current user without `SUDO_USER`) returns a 2xx or 3xx status. |
| 10 | `binary_integrity_pin` | The installed file matches the hash in `/etc/pipelock/integrity/binary-pin.sha256`. Full verification also checks that the system service runs that file and its hash matches the pin. |
| 11 | `cc_launch_allow_list_enforced` | The verifier runs `plk-launch` directly as the agent and checks that it rejects an unregistered tool. |
| 12 | `listed_tool_targets_resolvable` | The verifier finds each registered target and checks execute permission as the agent. It doesn't launch the tools. |
| 13 | `managed_config_metrics` | The managed config keeps metrics on a dedicated numeric loopback port or verifies a current, source-scoped remote metrics exception. It skips only when the config file is missing or permission is denied, and reports unknown for any other read failure. |
| 14 | `launch_env_allow_list` | `plk-launch` clears the operator environment with `env -i` before exec, so operator variables sudo leaves standing (e.g. `DISPLAY`, `XAUTHORITY`, `SUDO_*`) do not reach the contained agent. Fails if the launcher reverted to plain `env` or dropped the posture-proof forward. |
| 15 | `workspace_access` (conditional) | Present when `--workspace` paths are passed or recorded grants exist: each path is readable/traversable by the agent user, and no recorded grant has expired. Its published number remains stable. |
| 16 | `private_tmp_isolation` | A transient service cannot see temporary canaries created in the operator's `/tmp` and `/var/tmp`. Requires root; the canaries are removed before the probe returns. |
| 19 | `pipelock_ca_export_current` | `/etc/pipelock/ca.pem` is a valid CA and exactly matches the CA selected in the contain-managed keystore. It fails with `contain ca-refresh` when a rotation left the export stale. |
| 20 | `agent_browser_ca_trust` | The contained agent's per-user NSS database trusts the Pipelock CA with SSL CA trust `C`. It reports trust, not provenance: a matching certificate an operator added themselves passes, because the agent can browse either way. Fails when `certutil` is absent, when the nickname holds a different certificate, or when the trust flags were narrowed. Install and rollback consult the ownership marker so rollback removes only what install added. Probes 17 and 18 are published by `contain run`, not `verify`. |
| 21 | `agent_network_namespace` | The namespace anchor and socket-forwarder units match the managed definitions, every namespace listener has effective `Type=notify` (or, for the exact definition an earlier release wrote, `Type=simple`) and `active/running` service state, the namespace differs from the host network namespace, a contained process can't reach a host loopback canary, the namespace proxy socket reaches Pipelock, and every live process under the managed agent UID occupies that same namespace. |
| 22 | `agent_display` (conditional) | Present when `containment.display` is enabled, or a prior display install is detected. The configured fallback display is agent-owned and locally isolated. |
| 23 | `agent_display_rfb` (conditional) | Present with the Xvnc display backend. The agent RFB Unix socket is private and TCP RFB is disabled. |
| 24 | `viewer_service` (conditional) | Present with the Xvnc display backend. The contained display viewer socket is restricted to its operator. |
| 25 | `viewer_rfb_access` (conditional) | Present with the Xvnc display backend. RFB socket mode and group match the viewer setting. |
| 26 | `legacy_viewer_acl` (conditional) | Present whenever an agent home directory exists, whatever the current display backend. Obsolete pre-namespace agent-home viewer access is absent. |
| 27 | `filesystem_confinement` | In both filesystem modes, a transient service with the selected profile runs the same runtime-mount guard as the launcher; a refusal reports FAIL. When `containment.filesystem.mode` is `enforce`, a transient service with the same filesystem properties cannot read an operator-home canary or a hidden secret, cannot create a file on the protected filesystem, and can write a read-write workspace grant when one exists. Omitted or `off` reports `filesystem profile: off`. |

The namespace listener check is shared with `contain doctor` check 8. It reads `ActiveState`, `SubState`, `Type`, and `NRestarts` from `systemctl show`. An auto-restarting listener or repeated activation fails with the affected address and recovery guidance. A historical restart count does not fail an otherwise ready `active/running` listener. An unreadable or incomplete observation is inconclusive in doctor and fails verification; an ordinary state transition is also inconclusive until it settles.

## Filesystem confinement

`containment.filesystem.mode` is `off` or `enforce`. A config that parses and omits the key stays off. A fresh `contain install` writes `enforce`. Upgrading an existing config does not turn the profile on. Replacing an installed config that enforces it with one that omits the key keeps `enforce` and says so; set `off` in the new config to turn it off. A missing or unreadable config file is an error: `contain run` refuses the launch, and the installed wrapper stops because its property helper exits non-zero.

`off` retains host filesystem visibility except for private `/tmp` and `/var/tmp`, the runtime-directory masks described above, and the configured display bind when a display is enabled. It does not claim the host filesystem is hidden.

`enforce` launches the agent with `ProtectSystem=strict`, `ProtectHome=tmpfs`, and `NoNewPrivileges=true`. The agent home is bind-mounted read-write. Each unexpired workspace grant for that agent is bind-mounted at the same path: `read-write` becomes `BindPaths`, `read-only` becomes `BindReadOnlyPaths`, both with `norbind`. Expired grants are not mounted. The display socket, when one is configured, stays a read-only bind. The launch configures `/dev/shm` as a temporary filesystem; the runtime mount check has the limits described under `service-posture` below. Kernel tunables, kernel modules, and control groups are protected.

The profile hides secret subpaths the agent must not read: the integrity directory, the TLS private directory, signing keys, and the recorder, capture, baseline, contract, quarantine, log, and rules directories under the Pipelock data directory when those paths exist. It does not hide `/etc/pipelock/ca.pem`, the combined CA bundle, `tools.list`, or the posture proof the child reads. `ProtectSystem=strict` mounts the whole hierarchy read-only except `/dev`, `/proc`, `/sys`, and the paths this profile bind-mounts back. A secret path that is, or contains, a file the agent must read is refused before launch. An inaccessible parent cannot be reopened for one file inside it, and dropping the hide would leave the secret readable.

A path is refused before launch when it is empty, not an existing directory, contains a character systemd cannot put in a bind path, or resolves to `/`, `/home`, `/root`, a path inside `/run`, `/var/run`, or `/dev/shm`, or a path equal to or above the operator's home. An agent home that is the operator's home, or that contains it, is refused. An operator home outside `/home` or `/root` is refused, because enforce cannot hide it. `contain run`, `contain verify`, `contain doctor`, and the installed `plk-*` wrappers read that operator from `SUDO_USER`. They have no operator flag. Run them through sudo from the operator account; an enforce launch without that identity stops and names that command. `contain service-posture` does not read it, because that path does not claim filesystem confinement.

`contain verify`, `contain doctor`, and `contain run` all report the same profile. Enforce runs the canary inside a transient unit that has the agent's properties and refuses the launch when any check fails. The same commands first run in a unit without that profile, and the canary is not a proof unless the operator file and the secret file are readable there. The confined unit must then miss that operator file or see a different inode, fail to create a file in a root-created directory under `/var/lib` because the hierarchy is read-only, keep a read-write workspace grant writable, and fail to read a probe-owned file hidden with `InaccessiblePaths`. The installed `plk-*` wrappers ask the pinned `pipelock` binary for the property list at launch, so a later config change applies without reinstalling the wrapper. A helper failure stops the wrapper.

These limits remain. A process that can create a user namespace can remount filesystems inside it. The agent can still see its own `/proc`. Private `/tmp` is shared with the network-namespace anchor and its forwarders. Units the operator wrote by hand, including a service installed outside `contain install`, are not changed.

### Managed metrics invariant

Containment keeps `metrics_listen` on a numeric loopback address and a port other than the agent-accessible proxy port by default. Removing or blanking the key disables metrics exposure and is reported as managed-config drift; neither `/metrics` nor `/stats` is served on the agent-accessible proxy listener. A running service rejects a reload that removes or blanks the key: the existing metrics listener stays bound, `/metrics` returns `403` until a later valid reload clears the denial, and `/stats` keeps serving loopback clients. A restart with the key removed or blank disables the listener. Counters still collect internally.

Repair the managed config with a dedicated loopback listener such as:

```yaml
metrics_listen: 127.0.0.1:9091
```

Choose another unused non-proxy port if `9091` is unavailable. Keep `metrics_listen` configured to avoid managed-config drift. Removing it disables exposure after a restart, while counters still collect internally.

When a Prometheus server must scrape from another host, declare a short-lived exception with the listener's assigned numeric address and the exact source CIDRs that may scrape it. `allow_full_metrics` is deliberately explicit because `/metrics` contains live enforcement data. `owner` and `reason` record who accepted that exposure and why. `expires_at` uses RFC3339 and must remain in the future.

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

Replace the documentation addresses with addresses assigned to the host and scraper. Wildcard and hostname binds are rejected. An absent, malformed, or expired exception denies remote metrics requests, and probe 13 fails. `/metrics` returns 403 to every source outside `allowed_source_cidrs`. `/stats` remains loopback-only because it includes blocked domains and scanner categories.

The proxy also refuses to dial its configured metrics address and port. An `ssrf.ip_allowlist`, trusted domain, or grant cannot reopen this path through the agent's permitted proxy connection.

### Declared loopback services

The private namespace starts with one bridge to the host: the Pipelock proxy socket. An operator who needs the agent to reach another host loopback TCP service, such as a local search index, declares it in the managed config. Pipelock creates a socket with the same address and port inside the agent namespace and forwards accepted connections to the host service. The agent gets that socket, not a route to the host network.

## Dynamic listeners owned by the contained runtime

Some stock tools bind a loopback listener on a kernel-assigned TCP port and connect back to it. That works without a declared port because the tool and its child processes share the private namespace's loopback interface. A listener on the host's loopback interface remains unreachable, even when it runs under the same Unix account.

`pipelock contain install` creates and starts `pipelock-agent-netns.service`. The host-side `pipelock-agent-proxy.socket` creates the pathname doorway `/run/pipelock-agent-proxy/doorway.sock`; its `pipelock-agent-proxy.service` relay forwards connections to the host Pipelock listener. Inside the agent namespace, `pipelock-agent-netns-forward.service` creates the loopback proxy listener and connects it to that doorway. Each forwarder binds its doorway's dedicated directory, so a replacement socket becomes reachable without restarting the forwarder. Pipelock doesn't add a veth pair, a gateway, or a default route. The proxy stays in the host namespace for network egress.

```yaml
containment:
  loopback_services:
    - host: 127.0.0.1
      port: 9200
      owner: search-team
      reason: agent needs a local search index for retrieval
      expires_at: 2026-12-01T00:00:00Z
```

Each entry uses the same reviewable lifecycle as `containment.metrics_exposure`. `host` must be `127.0.0.1` or `::1`, and `port` must be from 1 through 65535 without colliding with the proxy port. `owner`, `reason`, and a future RFC3339 `expires_at` value are required. Pipelock rejects malformed, duplicate, and proxy-port entries during config validation. An expired entry is a lapsed grant instead: Pipelock drops it from the effective set, warns by name, and keeps starting, so a date passing can't stop the proxy or cut off every contained agent's egress.

`contain install` writes one socket and forwarder service pair for each declaration. It also writes a root-owned inventory containing the address, port, owner, reason, and expiry. `contain reload-nft-rules` re-reads the managed config and reconciles those units from the current declaration set. Removing an entry or letting it expire stops its namespace listener, its socket, and the host relay service the socket started, then deletes the three unit files, at the next successful reconciliation. A unit file that replaced an earlier file at the same path is replaced by that earlier file instead of deleted. Because the relay is stopped with the rest, you can declare the same port again afterward. Only units named in the inventory or matching Pipelock's complete rendered unit files are stopped. A familiar unit name alone doesn't establish ownership, and systemd's refusal to listen next to a foreign active service still stands. The host nftables rules never gain an allow for a declared service.

Managed host rules carry versioned `pipelock:contain:v1:` rule comments, using the rule comment attribute documented in nft(8). Install and reload use the same reconciliation plan. A complete ordered block from the older unmarked renderer can migrate to marked rules. An incomplete block, an unknown ownership marker, or an unowned rule that overlaps the boundary causes a conflict instead: Pipelock leaves it untouched, exits with an error, and names the rule handle, text, and inspection/removal command. A `dup`, `fwd`, or `tproxy` statement, or a nat statement that accepts implicitly (`redirect`, `dnat`, `snat`, `masquerade`), is the same kind of conflict when it already sits ahead of the agent drop or a replacement would move it there. A verdict map (`vmap`) counts as a verdict even when no `accept` appears in the rule text, because its accept can live in a named map that the chain listing doesn't expand. Confirm the rule is obsolete before using that command. Verify and doctor report the conflict and use the same planner to predict repairs.

A reload compares the live owned rules with the desired rules, including their order and multiplicity. After applying a batch, it reads the chain again; a mismatch is an error. A failed acknowledgement leaves the desired rules file available for retry, which observes whether the kernel already committed the batch. Doorway revocation also runs when the rules file or header can't be read. If an inventory can't be read, cleanup attempts independently identified managed unit files and still reports the inventory error. Units whose ownership can't be established require operator inspection.

`pipelock contain install` prints a warning when a declared address has no reachable host TCP listener. It keeps the declaration because the host service may be temporarily stopped or start later. This still reserves the address inside the private namespace: if the contained tool is supposed to bind that port itself, remove the declaration instead of ignoring the warning.

Run `sudo pipelock contain reload-nft-rules` after changing `containment.loopback_services`. The boot-time persistence unit runs the same reconciliation on startup. If the managed config is missing or unreadable, or the declared set is malformed, duplicated, or collides with the proxy port, reconciliation uses zero declared forwarders and logs the reason. An expired entry doesn't do that: reconciliation removes only the expired entry, prints a warning naming it, and keeps its unexpired siblings. The base namespace and proxy socket stay in place, so the agent loses the extra service without gaining another path. Reload attempts doorway reconciliation before returning listener-config or nft errors. If stopping a unit fails, reload reports that failure; an existing connection may remain open until cleanup succeeds.

The boot-time persistence unit runs the same reconciliation command on every boot.

`contain install` also enables a privileged expiry timer. Its oneshot service runs `contain reload-nft-rules`, so an expired forwarder disappears on the next successful reconciliation. The timer's calendar cadence and accuracy slack bound the normal delay. `Persistent=true` catches a firing missed while the timer was inactive, but it doesn't make expiry exact to the second.

`contain verify` requires the expiry timer and service to have the managed
linkage and command, the timer to be enabled, and the service not to be
masked. If it reports a masked unit, unmask that unit and rerun `pipelock
contain install` as root.

An exclusive lock prevents `contain install` and `contain reload-nft-rules` from reconciling the same config at once. The root-owned lock file lives beside the persisted rules under `/etc/nftables.d/`. Reconciliation rejects a symlink, named pipe, or non-root owner at that path.

`contain verify` still fails while the managed config carries an expired loopback or published entry, and the failure names the entry and its owner. It keeps checking the unexpired entries in the same probe, so a drifted sibling is reported next to the expired one. Renew or remove the expired entry and rerun reconciliation to clear it.

`contain verify` compares the declared set with the root-owned forwarder inventory and each managed unit file. It requires every declared socket to be persistently enabled and active. The live namespace probe fails when the namespace is missing, shares the host network namespace, reaches a host loopback canary, can't reach the Pipelock proxy socket, or finds a managed-agent process outside the namespace. The process check catches older and custom services that run under the correct user but never entered the managed namespace.

## Published agent services

`containment.published_services` publishes a listener that the contained agent runs on its own namespace loopback to one operator on the host, for example a viewer the agent runs for its own display. See "Published services (containment)" in `configuration.md` for the fields.

`containment.display.backend: xvnc` selects TigerVNC Xvnc instead of the existing Xvfb fallback. `contain install` requires the Xvnc binary and puts its RFB socket at `/run/pipelock-agent-display/rfb.sock`; TCP RFB is disabled.

The managed `/etc/tmpfiles.d/pipelock-agent-display.conf` rule creates the runtime directory at boot, owned by root with group `pipelock-viewer` and mode `0730`. Install applies that rule immediately with `systemd-tmpfiles --create /etc/tmpfiles.d/pipelock-agent-display.conf`, before starting the display. Disabling the Xvnc backend removes the managed rule. If a failed install cannot remove its runtime directory during rollback, it retains its newly created rule and reports incomplete rollback. Run install and rollback one at a time; concurrent attempts can still interfere with each other’s saved state. Account purging removes an empty runtime directory before deleting the viewer identity. If the display is still active or the directory is nonempty or has unsafe metadata, purging preserves both the directory and viewer account; stop the display, inspect and repair or move aside the directory, then retry. Xvnc uses that group to create the socket, but contained agent processes can't enter or change the directory. The socket is `0600` when viewing is off and `0660` when viewing is on. The proxy account has no display access.

On an existing installation, install removes obsolete named ACL grants from the agent-home path, resets the ACL mask, and removes the old home-directory RFB socket. It repeats that cleanup on every install, disable, and rollback; a failed cleanup can be retried by rerunning install. `contain verify` and `contain doctor` fail while old access remains.

Install TigerVNC's Xvnc package if doctor reports it missing. `contain verify` and `contain doctor` also check the tmpfiles rule and runtime directory. Rerun `contain install` to restore a missing or changed rule. Install refuses an unmanaged rule, a symlink, or a rule with unsafe ownership or permissions; repair or move aside that conflicting file before reinstalling. If the rule is intact but the runtime directory is absent, run `sudo systemd-tmpfiles --create /etc/tmpfiles.d/pipelock-agent-display.conf` before restarting `pipelock-agent-display.service`; restarting the display alone won't recreate the bind source.

For each entry, `contain install` writes a socket unit, `pipelock-published-<name>.socket`, and a socket-activated relay, `pipelock-published-<name>.service`. systemd creates the host socket owned by `operator_user` with mode `0600`. The relay runs `pipelock contain netns-forward` as the proxy service user and joins the agent's network namespace, so it dials the agent's own loopback. It never runs as `pipelock-agent`, and the agent gets no host-side process and no new outbound route. The nftables rules don't change. An optional `host_listen` adds a `pipelock-published-<name>-tcp` socket and relay pair. `contain install` refuses an `operator_user` that doesn't exist or that names the agent account.

`contain reload-nft-rules`, the boot-time persistence unit, and the expiry timer reconcile publications from the managed config along with loopback services. A removed or expired entry has its socket disabled and its units removed at the next successful reconciliation, including after an earlier successful install. A unit file that replaced an earlier file at the same path is replaced by that earlier file instead of removed. If the managed config declares a malformed or colliding publication, reconciliation closes every publication and logs the reason. An expired publication closes only its own doorway and is named in a warning. A failed install restores the previous unit files and publication record, but restarts only publications the attempt still declares and that haven't expired. A removed or expired publication stays closed until the next successful reconciliation retires its units. `contain rollback` closes every recorded publication.

`contain verify` checks publications as part of the private-namespace probe. It reports these failures separately:

- **drift:** a unit file or the root-owned record at `/etc/pipelock/contain/published-services.json` doesn't match the declaration
- **bridge failed:** the host socket is missing, not persistently enabled, or inactive, or the relay has failed
- **access denied:** the host path isn't a socket owned by `operator_user` with mode `0600`
- **wrong namespace:** a running relay isn't in the agent's namespace
- **absent listener:** nothing in the agent namespace listens on the published address and port

A state the probe can't read counts as a failure. An idle relay is normal, because the next connection starts it.

The preflight of `contain run` and `service-posture` runs before the agent exists, so there it treats a missing agent listener as pending rather than failed, and says so in the probe line. It still fails with a foreign occupant error when a different account already listens on the published address inside the agent namespace. Run `contain verify` after the agent is serving to confirm the listener.

Published content is untrusted agent content in both directions. Pipelock doesn't ship a viewer or serve the endpoint remotely. Remote access is your job, behind your own authentication.

### Launching a contained systemd service

Use a systemd drop-in to keep a continuously supervised agent unprivileged. Replace `agent-tool` and its arguments with a registered tool:

```ini
[Unit]
BindsTo=pipelock-agent-netns.service pipelock-agent-netns-forward.service
After=pipelock-agent-netns.service pipelock-agent-netns-forward.service
JoinsNamespaceOf=pipelock-agent-netns.service

[Service]
User=pipelock-agent
Group=pipelock-agent
WorkingDirectory=/home/pipelock-agent
PrivateNetwork=true
PrivateTmp=true
TemporaryFileSystem=/run:ro
TemporaryFileSystem=/dev/shm:rw,nosuid,nodev,noexec
BindReadOnlyPaths=/run/pipelock-contain/agent-netns.id
ExecStartPre=!/usr/local/bin/pipelock contain service-posture -- agent-tool
ExecStart=
ExecStart=/usr/local/bin/plk-launch agent-tool
Restart=on-failure
```

`LoadCredential=` and `LoadCredentialEncrypted=` can supply this service's own credentials without binding host runtime directories. For example, add one of these settings to the service drop-in (the source file must already exist):

```ini
[Service]
LoadCredential=api-key:/etc/agent-worker/api-key
# For an encrypted source, use this instead:
# LoadCredentialEncrypted=api-key:/etc/credstore.encrypted/agent-worker.api-key
```

The tool reads `api-key` from `$CREDENTIALS_DIRECTORY`; [systemd.exec(5), Credentials](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html#Credentials) and [systemd's credentials guide](https://systemd.io/CREDENTIALS/) describe both settings. Pipelock doesn't use that environment variable as identity evidence. It requires the calling process's service unit name from the kernel's `/proc/self/cgroup`, then accepts exactly `/run/credentials/<unit-name>`. A [template instance](https://www.freedesktop.org/software/systemd/man/latest/systemd.unit.html#Description) uses its complete instantiated name, including any systemd escaping, such as `agent-worker@one\x2dtwo.service`. Pipelock retains unit-name escapes and removes only systemd's [extra cgroup-name underscore](https://github.com/systemd/systemd/blob/v257/src/basic/cgroup-util.c#L1555-L1592), when present. It doesn't accept another instance. Operator-written services aren't named by `contain install`, so the assertion can't use an installation-time unit name. Hidden identities (including a private cgroup namespace rooted at `/`), legacy cgroups and unreadable identity evidence refuse the credential exception. So does `DelegateSubgroup=`, because [it moves](https://github.com/systemd/systemd/blob/v262/src/core/execute.c#L417-L428) the service into the named subgroup and its pre-start commands into `.control`.

The accepted layout has a private, root-owned, read-only tmpfs mask at `/run/credentials`, rooted at `/`, whose device appears nowhere in PID 1's mount table. That parent must contain exactly this unit's directory, with its own read-only tmpfs or ramfs mount rooted at `/` on a distinct device. A bare `/run/credentials` mount, other units, name prefixes, symlinks, nested mounts and sockets are refused. Both directories and every credential file must be root-owned with no group or other write permissions; only regular credential files are accepted, and every directory and file must be inspectable. When the kernel's tmpfs accepts the `noswap` option, systemd mounts the store as tmpfs, keeps root ownership and grants the service user read access through an ACL. Otherwise [its credential mount helper](https://github.com/systemd/systemd/blob/v257/src/shared/mount-util.c#L1657-L1718) uses ramfs, which has no ACLs, and its [ownership fallback](https://github.com/systemd/systemd/blob/v257/src/core/exec-credential.c#L846-L864) gives the service user ownership. Pipelock refuses that fallback, so a non-root service on a kernel whose tmpfs rejects `noswap` can't use this support; the refusal names that cause. This support is limited to the verified layout, not every systemd credential setup. [Systemd's namespace setup](https://github.com/systemd/systemd/blob/v257/src/core/namespace.c#L2675-L2701) defines the parent mask and per-unit bind. [Its credential mount helper](https://github.com/systemd/systemd/blob/v257/src/shared/mount-util.c#L1657-L1718) defines the tmpfs/ramfs choices. Keep the runtime masks shown above; don't add a bind of the host's whole credentials directory.

Workspace and agent-home binds inside `/run`, `/var/run`, or `/dev/shm` are refused so a grant cannot reopen those runtime directories. The configured runtime masks hide host pathname sockets in those directories when applied as intended. A filesystem grant also grants access to sockets inside that tree, including sockets outside the masked runtime directories; inspect the granted tree before admitting it. Socket-bearing grants are not automatically rejected. The example assumes `/var/run` resolves to `/run`; add `TemporaryFileSystem=/var/run:ro` if it is a separate directory. Managed units select this from the host filesystem during installation. Managed namespace forwarders receive only their doorway's dedicated directory and a read-only bind of systemd's notification socket, `/run/systemd/notify`, which their `Type=notify` readiness report needs. Managed display services retain only their display runtime directory under `/run`. Re-run `contain install` to update managed helpers and wrappers; operator-written units need the properties shown above. `contain doctor` checks the managed wrapper and configured unit mount settings and names `contain install` when that configuration is stale. The launcher checks applied runtime mounts before tool execution and posture signing. The existing user-namespace remount and same-UID `/proc` limitations still apply.

Restart all running agent services and sessions after upgrading. Sessions started before the upgrade keep host `/run` and are reachable from new sessions through same-UID `/proc`.

The dependencies stop the agent when the namespace or proxy forwarder is missing, masked, failed, or stopped. `JoinsNamespaceOf=` belongs in `[Unit]`; systemd ignores it under `[Service]` and logs `Unknown key 'JoinsNamespaceOf' in section [Service], ignoring`, and the unit then gets its own empty namespace. `PrivateNetwork=true` creates that separate empty namespace whenever the join has no valid target, so it isn't enough on its own.

The short-lived `ExecStartPre` command runs with root credentials because of the `!` prefix, but retains the service's namespace restrictions. Before it signs anything, `service-posture` compares its own live kernel network-namespace identity with `pipelock-agent-netns.service`, requires loopback to be the only interface, and checks the Pipelock proxy doorway from inside that namespace. It also reads live mount evidence: `/run` must be a read-only tmpfs rooted at `/` containing the read-only namespace identity bind. It may also contain the verified per-unit credentials layout described above and systemd's mount-propagation directory at `/run/systemd/incoming`. The `systemd` parent must contain only that directory, which must have its own read-only mount on the host `/run` device, with a root beneath `/systemd/propagate/`. When `/proc/self/cgroup` exposes the service's unit name, the root must be exactly `/systemd/propagate/<unit-name>`; a legacy cgroup hierarchy or a private cgroup namespace may hide that identity, so those cases retain the prefix check. The directory must be root-owned with no group or other permission bits, and empty if readable; permission denial is accepted only after verifying those ownership and mode restrictions. No mount may exist beneath it. A Pipelock-rendered launch profile that requests `ProtectHome=tmpfs` also permits its empty, listable, read-only tmpfs mask at exactly `/run/user`, with root `/`, a device that appears nowhere in the host mount table, and no mounts beneath it. [The v257 ProtectHome table](https://github.com/systemd/systemd/blob/v257/src/core/namespace.c#L193-L197) and [the v261 table](https://github.com/systemd/systemd/blob/v261/src/core/namespace.c#L206-L210) specify that mask. Only launches Pipelock renders carry that profile context, so an operator-written unit should omit `ProtectHome=tmpfs`; the mount alone does not authorize this allowance. A `/run` or `/dev/shm` mask whose device is some other mount in PID 1's table is refused with a remedy to remove the extra bind. A `/run` or `/dev/shm` mask with no filesystem identity distinct from the host mount at that path is refused with a remedy to add the runtime mount properties. A `/run/user` mask whose device appears in PID 1's table is refused with a remedy to retain the managed ProtectHome=tmpfs profile and remove conflicting unit overrides or binds at that path. The check detects a device that also appears in PID 1's mount table. It misses sharing visible only in another mount namespace, and a bind whose source was unmounted after binding. A malformed requested mask reports a remedy to retain the profile and remove conflicting overrides or binds. Every other runtime mount or unexpected `/run` entry is refused with its path and a remedy to remove the extra bind or conflicting drop-in. The refusal names the supported credential layout; credential settings that produce a different layout remain refused. [systemd's service code](https://github.com/systemd/systemd/blob/v257/src/core/exec-invoke.c#L3318-L3325) uses `/run/systemd/incoming`, while [systemd.exec(5)](https://github.com/systemd/systemd/blob/v257/man/systemd.exec.xml#L362-L364) names `/run/host/incoming`; the latter isn't accepted by this service-launch check. [The namespace setup](https://github.com/systemd/systemd/blob/v257/src/core/namespace.c#L2805-L2807) creates the propagation source with mode `0600`. `/dev/shm` must be a tmpfs rooted at `/` with the options shown above. An upgraded operator-written unit missing these properties is refused with the exact properties to add. It then runs the rest of the containment preflight, including the nftables ruleset and the private-namespace checks, in the host network and mount namespaces through `nsenter`, because that is where the managed ruleset, host loopback and the operator's own `/tmp` live. The host-side step refuses to run unless it is in both host namespaces, and a missing table or any failed probe fails the pre-start command. A mismatch or inconclusive check on either side fails the pre-start command, so systemd never starts the agent. The command needs `nsenter` from util-linux at `/usr/bin/nsenter`. The signer exits before the agent starts and never receives agent input or output.

Immediately before it executes the tool, `plk-launch` checks its user, its real kernel namespace identity, the interfaces visible in that namespace, and the Pipelock health endpoint. The root preflight and probe 21 also compare the managed namespace with the host and inspect every live process under the agent user. The service settings state the intended isolation. These checks inspect the running process, subject to the runtime mount limits above.

The pre-start signer writes the same signed posture capsule path used by `contain run` and labels its signed `contain_launch.launcher` evidence as `systemd-service-prestart:/usr/local/bin/plk-launch`. That label means the signer observed the managed network namespace and working proxy doorway before systemd admitted the pending unprivileged service launch. Systemd builds a separate mount namespace for each `ExecStartPre` and `ExecStart` command, so the signer observes its own systemd-built twin mount namespace. The signed runtime mount claim is a construction claim, not a direct observation of the agent's mount namespace. The tool and arguments on `ExecStartPre` must match `ExecStart`; they describe the pending launch, while the capsule doesn't claim that the agent process had already started. The capsule also omits `filesystem_mode` and `filesystem_binds_sha256`. Pipelock does not render the operator's unit, so it does not test that unit's filesystem and does not sign a filesystem claim taken from config or from a separate transient canary. The filesystem probe is reported as not applicable for an operator-managed unit. That result is not confinement, is not a pass, and does not refuse the service.

`contain run` makes a different observation. Its root supervisor signs the host-side preflight and intended launch contract, then `plk-launch` independently refuses to execute the child unless the child is in the exact managed namespace. Because the `contain run` signer itself is outside the child namespace, its capsule doesn't claim signer membership in that namespace. The supervisor remains alive and additionally emits the post-session workspace change statement; the unprivileged service path has no long-lived supervisor and therefore emits no final workspace statement.

Both paths use the private key named by `flight_recorder.signing_key_path`. The key is operator-chosen; `pipelock init` normally places it under `/etc/pipelock/keys/`. It must not be readable by `pipelock-agent`, because an agent that holds the key can forge its own evidence. Before either path emits a containment capsule, Pipelock checks the real access decision as `pipelock-agent` and refuses to sign if the key is readable or the check is inconclusive.

[Detached ML-DSA signatures](evidence/signed-exports.md#detached-ml-dsa-signatures-for-saved-evidence) can accompany managed posture capsules and workspace change statements.

Pipelock doesn't rewrite operator-owned service drop-ins during upgrade. An earlier `ExecStartPre=+... contain run --dry-run` drop-in still performs a preflight, but it doesn't emit a capsule. Replace it with the `service-posture` line above to get the signed pre-start capsule.

The nftables probes fail closed when attribution is ambiguous. A regular
lookalike chain, a table-wide listing that happens to contain matching-looking
rules, or an unreadable managed DROP counter is reported as not enforced rather
than treated as probable containment.

Flags:

| Flag | Default | Purpose |
|---|---|---|
| `--json` | false | Emit newline-delimited JSON records instead of text output. |
| `--port` | `8888` | Loopback port to probe for the listener check (matches `--proxy-port` from install). |

Exit code is 0 if every probe passed, 1 if any probe failed, and 2 if
verification was incomplete because one or more probes skipped or were
inconclusive (`unknown`). Probe 8 uses a literal TEST-NET IPv4 target and a
two-second ceiling so DNS/TLS failures cannot produce a pass. Its managed
counter is scoped to the contained UID rather than the individual curl process,
so unrelated simultaneous traffic under that same UID can still contribute a
counter increment; verify remains read-only and does not install a temporary
probe-specific rule.

## Runtime contract

The containment boundary is security-correct, but a tool that ignores the proxy environment looks *broken*, it dies with a generic network error and no hint that the firewall is the cause. To close that gap, `install` provisions a complete, proxy-correct runtime contract for the contained agent so common tooling works out of the box and stays routed through Pipelock.

The contract includes:

`plk-launch` builds this environment with `env -i`, it starts from an empty environment and rebuilds only the identity block, the matrix below, the posture-proof binding, and the agent PATH. This is deliberate: `plk-launch` runs after `sudo`, which leaves operator variables standing (`DISPLAY`, `XAUTHORITY`, `XDG_RUNTIME_DIR`, `SUDO_*`), and plain `env` would pass every one of them through to the contained agent. `env -i` closes that leak, and it uses the same environment set as the `contain run` Go launcher so the two launch paths cannot drift (verify probe 14 fails if the launcher reverts to plain `env`). The tradeoff is that ambient niceties like `TERM`/`LANG` are not forwarded either; this already matched the `contain run` path, so it is not a new regression there.

1. **Full environment matrix.** `plk-launch` (and the login-shell script below) export the complete proxy + CA set, because different ecosystems read different variables:

<!-- BEGIN launchcontract:contain -->
| Variable | Value |
|---|---|
| `HTTP_PROXY` | proxy URL |
| `http_proxy` | proxy URL |
| `HTTPS_PROXY` | proxy URL |
| `https_proxy` | proxy URL |
| `ALL_PROXY` | proxy URL |
| `all_proxy` | proxy URL |
| `NO_PROXY` | explicit bypass list |
| `no_proxy` | explicit bypass list |
| `SSL_CERT_FILE` | combined CA bundle |
| `REQUESTS_CA_BUNDLE` | combined CA bundle |
| `CURL_CA_BUNDLE` | combined CA bundle |
| `GIT_SSL_CAINFO` | combined CA bundle |
| `CARGO_HTTP_CAINFO` | combined CA bundle |
| `PIP_CERT` | combined CA bundle |
| `NODE_EXTRA_CA_CERTS` | combined CA bundle |
| `NODE_USE_ENV_PROXY` | 1 |
<!-- END launchcontract:contain -->

   Containment also sets `npm_config_ignore_scripts=1`, its managed `XAUTHORITY`, and `NODE_OPTIONS=--require <undici-shim>`. Its bypass list remains `127.0.0.1,localhost,::1`. `NODE_USE_ENV_PROXY=1` enables native Node proxy support on supported versions.

2. **node undici shim** (`/etc/pipelock/contain/undici-shim.cjs`). Older Node fetch and undici clients need a global dispatcher to honor proxy settings. The shim installs an undici `ProxyAgent` at startup when the module is available. If it isn't available, the shim leaves those clients unchanged. Native proxy support for both HTTP/HTTPS modules and built-in fetch requires Node 22.21+ or 24.5+ with `NODE_USE_ENV_PROXY=1`; older HTTP/HTTPS clients can ignore these settings and hit the containment network boundary instead. See the [Node runtime requirements](cli/exec.md#environment-contract).

3. **Known-good wrappers** on the agent PATH: `pipelock-curl`, `pipelock-python`, `pipelock-node`. Each forces the full contract before exec'ing the real tool, so it is proxy- and CA-correct even when the caller's environment is incomplete (for example, a bare `sudo -u pipelock-agent <cmd>` that inherits no proxy env).

4. **Per-tool config files** written into the agent home (`~/.gitconfig`, `~/.npmrc`, `~/.config/pip/pip.conf`, `~/.cargo/config.toml`). These tools read their own config regardless of environment, so config-driven invocations are proxy-correct on every exec path. The managed `.npmrc` sets `ignore-scripts=true`, and the runtime environment sets `npm_config_ignore_scripts=1`, so an untrusted project `.npmrc` cannot re-enable `package.json` lifecycle scripts during dependency installation on the contained runtime path. This is an install default, not an execution boundary: a caller can deliberately unset the environment variable or pass a command-line override, and a bare non-login npm invocation outside `plk-launch` does not inherit the runtime environment. Packages that compile or download native components during install will need an explicit override. For a known dependency, run that install as `npm install --ignore-scripts=false`; the command-line override applies only to that npm command, and the containment boundary still applies. Existing installations receive this contract after `pipelock contain install` is rerun; `contain upgrade` updates the binary but does not rewrite agent tool configuration.

5. **Browser launch default** (`~/.agent-browser/config.json` in the agent home). See [Browser launch default](#browser-launch-default).

A login-shell script at `/etc/profile.d/pipelock-contain.sh` exports the same matrix so an interactive `sudo -iu pipelock-agent` session inherits it too. Because `/etc/profile.d` is sourced by all login shells, the script returns immediately for every user except `pipelock-agent`.

`containment.display.geometry` sets the display size as one `WxH` token (default `1280x1024`, width 320–32768, height 200–32768, at most 16,777,216 pixels). Rerun `contain install` after changing it.

`pipelock contain view` starts a local Unix socket for a standard VNC client. Run it as the configured `operator_user`. Add `--control` to allow keyboard and pointer input. The command prints the socket path and an SSH forwarding example. To use the browser from another computer, run that SSH command there and point your VNC client at `localhost:5901`. You can drive the agent's browser while Pipelock continues to enforce its network restrictions. The [contained browser check](browser-reproduction.md#contained-browser-check) exercises the local viewer socket.

### Xvfb display authorization

When the managed display is enabled, `pipelock contain install` creates a fresh 128-bit MIT-MAGIC-COOKIE-1 record in `/var/lib/pipelock-agent/Xauthority`. The root-owned state directory is mode `0711`; the cookie file belongs to `pipelock-agent` and has mode `0600`. Xvfb starts with `-auth` pointing at the file, and the contained launch environment sets `XAUTHORITY` to the same path. Re-running install rotates the cookie and restarts an active Xvfb. `pipelock contain rollback` removes the managed cookie file.

### Browser launch default

Under automation, Chromium advertises an automation marker that managed bot challenges can loop on. `pipelock contain install` adds `--disable-blink-features=AutomationControlled` to the `args` string in agent-browser's user config, `~/.agent-browser/config.json` in the contained agent's home. Every agent launched under containment runs as that one account, so every contained agent that drives Chromium through agent-browser gets the default, whichever agent it is. Existing keys and launch arguments are kept (comma- and newline-separated `args` both work), an existing file is backed up to `config.json.bak` before the change, and a flag that is already present is left alone. A file that is not valid JSON, an `args` value that is not a string, a symlink at `~/.agent-browser` or at the file itself, or a browser directory owned by another account stops the install before anything is written; repair it and rerun `pipelock contain install`. On Linux, install opens the browser directory without following symlinks and performs config and backup operations through that directory handle.

This is the lowest-precedence setting agent-browser reads. A project `agent-browser.json`, an `AGENT_BROWSER_ARGS` value, or a CLI flag the agent passes replaces it, so an agent that sets its own launch arguments keeps them. That is also why containment does not export `AGENT_BROWSER_ARGS`: the variable would replace the agent's own arguments. Agents that launch Playwright's or Puppeteer's bundled browser directly read neither this file nor an environment variable for launch arguments; only the agent's own launch code can add the flag there.

Install records what it added in `/etc/pipelock/contain/agent-browser-defaults.json`, a root-managed file the contained agent cannot write. `pipelock contain rollback` consults only that record: it removes Pipelock's copy of the flag, restores the previous `args` value exactly when nothing else changed, keeps edits made since install, and deletes the file only when install created it and nothing else was added. A flag that was already present before install has no record and is never removed. `contain verify` does not report this setting; it is a launch default, not part of the containment boundary.

This makes compatible tooling work; it does **not** widen egress. Direct (proxy-bypassing) connections from the agent user remain blocked by the nftables owner-match rule.

### Filesystem sharing

`contain run` requires systemd 254 or newer and starts the agent in a transient service with private `/tmp` and `/var/tmp`. `contain verify` creates and removes canaries in both host directories, then proves the transient service cannot see them before `contain run` advertises private temporary storage in its session contract. Do not use `/tmp` to hand secrets to or from the agent: it is intentionally not shared. The supported, audited way to share a directory with the agent is a workspace grant (`contain grant-workspace`), which is recorded, listable, and revocable.

## `pipelock contain doctor`

If the system service is stopped, the runtime mount check reports [what it couldn't measure](#pipelock-contain-verify). A different service on the same port can answer the connection check and even serve the test URL. If you need to identify the proxy, check which service recorded the request.

`contain verify` checks the installation. `contain doctor` tests whether curl, Python and Node can reach a chosen URL and separately checks direct network access. Run it as root so it can run client checks as the agent.

Doctor runs its tool compatibility probes from `/`, so the operator's current project directory and package metadata don't affect those probes.

```bash
sudo pipelock contain doctor
```

Read the client result and the direct network check separately. For example, the proxy can allow a request and the site can answer HTTP 404. Checks 2–4 still fail because the requested page was missing. The status alone doesn't identify who sent it. Check Pipelock logs for a matching decision and confirm the URL should return HTTP 2xx or 3xx.

If a client reports an error, check the requested URL and gateway health (check 1), then compare the error with the logs. For a custom `--url`, the advice identifies the destination. The client's own error can include more of the URL. For example, Python's standard library can report a missing page as an exception.

Curl exit 60 means certificate verification failed. Exit 77 means curl couldn't read the certificate authority bundle. Some curl versions report a missing bundle with exit 2 instead. If curl stops before contacting the proxy, the DNS check (check 5) stays inconclusive. Check that the agent can read the configured file. To rebuild it, run `sudo pipelock contain ca-refresh`.

The optional `class` field gives context when a check can identify a cause or offer a compatibility hint. `infra` means a local setup problem, a certificate problem or a check that couldn't get enough evidence. `proxy-compat` is the hint from check 6. An unclassified failure still counts toward exit code 1.

Checks:

| # | Check | Proves |
|---|---|---|
| 1 | `gateway_health` | The loopback proxy port accepts a TCP connection. This check does not identify the service. |
| 2 | `curl_through_proxy` | `curl` reaches an allowed host through the proxy (explicit `--proxy`/`--cacert`). |
| 3 | `python_through_proxy` | `python` reaches an allowed host via the `pipelock-python` wrapper. |
| 4 | `node_through_proxy` | Node's `fetch()` reaches the test URL with the `pipelock-node` wrapper. A pass doesn't tell you whether Node used its own proxy support or the undici shim. |
| 5 | `dns_failure_clean` | Passes only when curl exits nonzero and the proxy answers the unresolvable probe host with either a `403` carrying exactly one `X-Pipelock-Block-Reason: ssrf_private_ip` and exactly one `X-Pipelock-Block-Reason-Layer: ssrf`, or a plain `502` dial failure with no block-reason headers. Reports FAIL when the CONNECT succeeds and curl completes. Other refusals, any other status, and incomplete proxy evidence report `unknown`. In `mode: strict` that includes the allowlist refusing the probe host, so the check reports `unknown` unless `api_allowlist` admits it. |
| 6 | `raw_egress_blocked` | A DNS-free direct, proxy-bypassing canary reports that its TCP dial did not complete and coincides with an increment in the positively attributed managed catch-all DROP counter. This result applies to the direct probe. It doesn't explain why another request failed. |
| 7 | `managed_chain_structure` | The live managed nftables chain can be read and has the installed structure. This is a qualified structural result only; check 6 observes packet enforcement. |
| 8 | `managed_doorway_sockets` | Every managed doorway socket and namespace forwarder is persistently enabled and active. The socket pathname must exist and be a Unix socket. Its socket-activated relay may be inactive between connections and doesn't need to be enabled, but a failed or masked relay reports FAIL. Invalid relay unit-file state reports FAIL; unrecognized state reports `unknown`. Missing or drifted proxy doorway definitions and missing units point at `pipelock contain install`; declared loopback definition drift points at the supported `pipelock contain reload-nft-rules` reconciliation. Socket recovery remedies close the socket before stopping its relay, clear failed or masked states when needed, start the socket, then start its namespace forwarder again. Stopping the socket also stops that forwarder through its systemd `Requires=` dependency, even if it was healthy when observed. A relay-only repair keeps the healthy socket and namespace forwarder running; it only unmasks or resets the failed relay, so the next connection can activate it. If the relay or forwarder is transitioning, or either state is unreadable, socket recovery waits for a fresh observation so it cannot interrupt a transition or strand the dependent forwarder. Only doorways whose managed definitions match installation receive runtime inspection and recovery commands; definition failures do not hide runtime failures in verified siblings. Independent doorway failures remain visible together with their own remedies; a failure takes precedence over an inconclusive observation. These are suggested commands; doctor makes no repairs. Unreadable runtime state and transitional socket, relay, or namespace-forwarder activity report `unknown`. A transition receives a recheck remedy instead of a restart, including when the unit is not persistently enabled; a definite enablement failure still takes precedence over the inconclusive activity. Verify's namespace probe uses the same observations and remedies, but reports FAIL for every inconclusive doorway result because it can't confirm that prerequisite. It continues its live boundary checks only after the doorway passes. |
| 9 | `filesystem_confinement` | The configured filesystem profile is enforced, or explicitly reports off. |
| 10 | `agent_display_rfb` (conditional) | Present when `containment.display.backend: xvnc`. The TigerVNC display RFB socket is available. |
| 11 | `viewer_service` (conditional) | Present when `containment.display.backend: xvnc`. The viewer socket is available to its operator. |
| 12 | `viewer_rfb_access` (conditional) | Present when `containment.display.backend: xvnc`. The viewer RFB socket group is exact. |
| 13 | `legacy_viewer_acl` (conditional) | Present whenever an agent home directory exists, whatever the current display backend. Obsolete agent-home viewer access is absent. |
| 14 | `runtime_socket_isolation` | The managed contained-launch wrapper and configured namespace/display units specify the exact runtime mount options. This is a configuration check; the launcher checks applied mounts against the host mount table before tool execution and posture signing, with the limits described under `service-posture`. Restart running services and sessions after upgrades to apply changed unit settings. Missing or stale configuration reports FAIL with `contain install` as the remedy; unreadable state reports `unknown`. This check also applies when filesystem confinement is off. |

Compatibility note: doorway definition failures in `contain verify` now use the same `managed doorway definition ...` detail as `contain doctor`. An unreadable definition reports `could not be read`; readable content that differs from the managed definition reports `is missing or drifted`. Declared loopback definitions retain the `contain reload-nft-rules` remedy. These details can include several independent findings. Automation that matches the previous diagnostic text needs updating; use the JSON record's `name` and `status` fields to identify the probe and its result.

Install remedies from `contain verify --port 9432` and `contain doctor --port 9432` include `pipelock contain install --proxy-port 9432`, preserving the selected proxy port. Doctor retry advice also retains `--port 9432`, including the recheck after reinstalling for disabled forwarding. Diagnostics using the default port keep the bare commands. Both diagnostics suggest repairs without running them.

When the effective managed config confirms disabled forwarding, checks 2–5 fail with a remedy that names `forward_proxy.enabled: true` and the config path. Set that field, rerun `contain install`, then rerun `doctor`. A CONNECT `405` alone does not establish disabled forwarding: if the config enables forwarding or cannot be inspected, doctor preserves the live probe diagnostics rather than attributing the response to that setting.

Check 6 can pass and still print a `proxy-compat` hint. Tools that try a direct connection need a supported proxy path. This hint doesn't establish that a particular tool ignored its settings.

Flags:

| Flag | Default | Purpose |
|---|---|---|
| `--json` | false | Emit newline-delimited JSON records (`check`, `name`, `status` and, when available, `detail`, `remediation`, `class`) instead of text. |
| `--port` | `8888` | Loopback proxy port to test (matches `--proxy-port` from install). |
| `--url` | `https://example.com/` | Allowed canary URL the agent should be able to reach. |

Exit code is 0 if every check passed, 1 if any check failed, and 2 if the
diagnosis was incomplete because a check skipped or was inconclusive. Missing
tools skip; unattributable raw-egress failures report `unknown` rather than
claiming containment. A check that reports `off`, such as `filesystem_confinement`
when `containment.filesystem.mode` is `off`, doesn't change the exit code.

After the result summary, `doctor` lists the standard directories. Check `logging.file`, `logging.output` and `flight_recorder` in the managed configuration to see which outputs the proxy uses.

```text
Evidence paths: standard locations only
  logs:     /var/lib/pipelock/logs
  receipts: /var/lib/pipelock/recorder
```

## `pipelock contain explain`

Explains a contained-egress block event from the contain JSONL event log:

```bash
pipelock contain explain evt-01HZ...
pipelock contain explain evt-01HZ... --format json
```

By default the command reads `/var/lib/pipelock/contain/egress-events.jsonl`; pass `--events <path>` to inspect a copied event log. Each event can carry process, pid, uid, destination, port, protocol, response host, response size, and scan limit fields. The command maps the block class to an operator remediation:

| Class | Remediation |
|---|---|
| `tool_ignores_proxy` | Use the `plk-*` wrapper or configure `HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY` for the tool. |
| `missing_ca` | Refresh/install the contain CA bundle and point the tool at `/etc/pipelock/combined-ca.pem`. |
| `direct_dns_blocked` | Stop direct DNS; route the tool through Pipelock or the wrapped runtime. |
| `not_routing_through_pipelock` | Use `plk-launch` / `plk-*` wrappers or proxy-aware tool configuration. |
| `dangerous` | Keep blocked unless policy review explicitly allows it. |
| `misclassified_local_context` | Add a narrow suppression or rule fix without disabling egress scanning. |
| `infra_protection` | Inspect session/airlock state and reset only after confirming non-adversarial traffic. |

## `pipelock contain rollback`

Rollback removes `/usr/local/bin/pipelock` even with `--keep-data`, including when you ran the installer from that path. Keep a separate copy if you need to use Pipelock afterward. You can rerun rollback with that copy after a partial cleanup.

```bash
sudo pipelock contain rollback --dry-run
sudo pipelock contain rollback
```

Removes the `plk-*` and `pipelock-*` wrappers, the node undici shim, the `/etc/profile.d` runtime-contract script, the per-tool agent config, Pipelock's recorded agent-browser launch flag, the sudoers entry, nftables rules, systemd unit migration, the credential guard, and the `pipelock-proxy` / `pipelock-agent` users by default. With `--keep-users` the credential guard stays too, because the agent account it guards against still exists. It preserves `/etc/pipelock` and `/var/lib/pipelock` unless you pass `--keep-data=false`.

Flags:

| Flag | Default | Purpose |
|---|---|---|
| `--dry-run` | false | Print planned rollback actions without mutating state. |
| `--keep-data` | true | Preserve `/etc/pipelock` and `/var/lib/pipelock`. |
| `--keep-users` | false | Preserve the `pipelock-proxy` and `pipelock-agent` users. |
| `--purge-users` | false | Delete users even when `--keep-users` is set. |

## `pipelock contain add-tool`

Registers an additional tool wrapper without rerunning `install`. Useful when adding a new agent-callable tool after the initial install.

```bash
sudo pipelock contain add-tool claude
```

Drops `/usr/local/bin/plk-claude`, records the wrapper in `/etc/pipelock/contain/wrappers.json`, and adds the tool to `/etc/pipelock/contain/tools.list`.

`add-tool` checks execute permission as the agent without running the program. During a repair, setup also checks whether that account can run at least one listed tool. On a fresh install, setup estimates access before creating the account and checks again as the new user before writing the list. Run the preview as root for a definite answer.

Flags:

| Flag | Default | Purpose |
|---|---|---|
| `--dry-run` | false | Print planned actions without mutating state. |
| `--target` | resolved from `pipelock-agent` PATH | Pin an explicit absolute executable path for the tool. |

## `pipelock contain grant-workspace`

Grants `pipelock-agent` access to one directory after containment is installed. For example, a tool might need read access to incoming orders and write access to a separate drafts directory. Grant each directory the access the job needs.

```bash
sudo pipelock contain grant-workspace /home/alice/src/my-project
```

By default the command grants execute-only traversal on parent directories and read-only access inside the workspace. Use `--mode read-write` only when the contained agent should edit files in place.

Use `sudo pipelock contain verify --workspace /home/alice/src/my-project` to check access. The `workspace_access` result checks read and directory traversal permissions, including named access control list (ACL) grants. It doesn't test writing. If the access check itself fails, check that `sudo` can run `/bin/bash` as the agent before changing file permissions.

```bash
sudo pipelock contain grant-workspace /home/alice/src/my-project --mode read-write
```

The command resolves symlinks, requires the target to be an existing directory, rejects protected system prefixes such as `/`, `/etc`, `/usr`, `/var`, `/proc`, `/sys`, and `/root` by default, and records the grant in `/etc/pipelock/contain/workspaces.json` so later revocation knows which parent traversal ACLs are still needed.

Each grant is recorded with lifecycle metadata: the owner (the operator behind `sudo`, else the current user), an optional `--reason`, the creation timestamp, and an optional expiry from `--expires`. `--expires` accepts either a Go duration (for example `720h`) or an absolute RFC3339 timestamp. An **expired** grant is refused fail-closed by `contain run` and fails the `workspace_access` verify probe; the ACL itself is not auto-removed, so `revoke-workspace` (or a fresh grant) is still how you take the access away. In other words, expiry gates the launch, it does not unset the ACL. Inventories written by an older Pipelock (path and mode only) still load and are shown as legacy grants with no metadata. Use `list-workspaces` to see every recorded grant and its status.

```bash
sudo pipelock contain grant-workspace /home/alice/src/my-project --mode read-write --reason "sprint-42 refactor" --expires 336h
```

Default ACLs are applied only below the granted directory, not on the directory root. That keeps config roots such as `~/.codex` or `~/.claude` traversable without making future root-level credential files inherit agent-read. During every grant, credential-shaped files named `auth.json`, `.claude.json`, `.credentials.json`, or `*.token` are stripped of the contained agent ACL and chmodded to `0600`.

`pipelock contain install` also installs a root-managed credential guard (`pipelock-cred-guard.path` / `.service`). The path unit uses `PathChanged` watches on exact credential-shaped files under the operator's home directory, `.claude`, `.claude-cc2`, and `.codex` roots so systemd can catch atomic temp-file plus rename rewrites through leaf-path watching. It also keeps `PathChanged` watches on those roots because systemd has no `PathChangedGlob`, and dynamic `*.token` files must still be discovered without level-triggered `PathExistsGlob` loops. The service filters each rescan to credential-shaped files only and re-applies the same credential lock if a later tool recreates, replaces, or widens them. The home-directory pass is depth-limited to top-level credential files such as `~/.claude.json`.

Flags:

| Flag | Default | Purpose |
|---|---|---|
| `--dry-run` | false | Print planned ACL commands without mutating state. |
| `--mode` | `read-only` | Workspace ACL mode: `read-only` or `read-write`. |
| `--agent-user` | `pipelock-agent` | Contained agent user to grant access to. |
| `--allow-system-path` | false | Allow grants under protected system path prefixes. Use only for deliberate admin workflows. |
| `--reason` | (none) | Optional justification recorded with the grant. |
| `--expires` | (none) | Grant expiry as a Go duration (e.g. `720h`) or an RFC3339 timestamp. An expired grant is refused at launch and fails verify. |

## `pipelock contain list-workspaces`

Lists every recorded workspace grant so "what can the agent reach today, and why" is one command. Read-only; safe without root.

```bash
pipelock contain list-workspaces
```

Prints a table of path, mode, owner, creation time, expiry, and status (`active`, `expired`, `legacy`, or `invalid-expiry`). An `expired` grant still has its ACLs on disk, clear them with `revoke-workspace`.

Flags:

| Flag | Default | Purpose |
|---|---|---|
| `--agent-user` | `pipelock-agent` | Contained agent user whose grants to list. |

Grants recorded by this version carry the agent user they were granted to and are listed only for that `--agent-user`; grants written by an earlier version carry none and are listed for every agent user. The table includes the reason recorded at grant time.

## `pipelock contain revoke-workspace`

Revokes ACL access previously granted with `grant-workspace`.

```bash
sudo pipelock contain revoke-workspace /home/alice/src/my-project
```

The command removes the workspace ACL and removes execute-only parent traversal ACLs that are no longer needed by any other tracked workspace. It can revoke a recorded workspace even if the workspace directory was deleted after the grant.

Flags:

| Flag | Default | Purpose |
|---|---|---|
| `--dry-run` | false | Print planned ACL commands without mutating state. |
| `--agent-user` | `pipelock-agent` | Contained agent user to revoke access from. |

## `pipelock contain ca-refresh`

Refreshes `/etc/pipelock/ca.pem` from the CA in the contain-managed keystore and rebuilds `/etc/pipelock/combined-ca.pem` after a Pipelock CA rotation or a system trust-store change. `contain verify` compares the single export with that keystore CA by certificate material rather than by subject name, and fails rather than reporting readiness when they differ. This is not a live handshake: a proxy that has been running since before a rotation still holds the previous CA in memory, and only a restart makes the selected CA the served one.

```bash
sudo pipelock contain ca-refresh
```

The agent user reads the combined bundle via `SSL_CERT_FILE` and `REQUESTS_CA_BUNDLE` in `plk-launch`, so refreshing it picks up new trust without changing the wrapper.

Flags:

| Flag | Default | Purpose |
|---|---|---|
| `--dry-run` | false | Print planned actions without mutating state. |
| `--ca-output` | `/etc/pipelock/ca.pem` | Destination for the Pipelock-only CA export. |
| `--bundle-output` | `/etc/pipelock/combined-ca.pem` | Destination for the combined bundle. |
| `--system-bundle` | system default | Source system CA bundle to combine with the Pipelock CA. |

## `pipelock contain view`

Opens a local Unix socket that relays a VNC connection onto the contained agent's display, for the operator user configured in `containment.display.viewer`. Requires `containment.display.viewer.enabled: true` and must be run as that configured operator user.

```bash
pipelock contain view
pipelock contain view --control
```

Flags:

| Flag | Default | Purpose |
|---|---|---|
| `--socket` | `$XDG_RUNTIME_DIR/pipelock-contain-view.sock` | Local Unix socket for the VNC client to connect to. Required if `XDG_RUNTIME_DIR` is unset. |
| `--control` | false | Allow keyboard and pointer control through the relay; without it, the connection is view-only. |

The viewer service (the `pipelock-contain-viewer` systemd unit, not this client
command) logs control-lease reservations, busy refusals, releases and expiry to
its own journal as `viewer control lease` records with `event` set to
`reserved`, `busy`, `released` or `expired`. Each record includes `lease_id`,
`age_ms` (the lease's age at the transition; for `busy`, the age of the
holder that blocked the request) and the `viewers` count after the event.
The process-local `event_seq` records transition order; concurrent log handlers
can emit records in a different order. Age and viewer count are captured with
the sequence under the state lock, before handing the record to the logger.
IDs identify lease reservations within one viewer process; they reset when that
process restarts and do not identify users or browser tabs. A `reserved` event
precedes the RFB connection checks and does not prove a successful handshake.
Events contain no screen content, clipboard data or socket addresses. They are
service diagnostics, not signed action receipts. Age alone does not establish
that a connection is stale or authorize disconnecting it.

The same service logs a connection-limit refusal as `viewer connection refused` with `reason=viewer_cap`, the `viewers` count at refusal and `max_viewers`. This limit applies to both view-only and controlling connections. These records contain no connection addresses or RFB content and are separate from control-lease events.

## `pipelock contain reload-nft-rules`

A hidden, root-only command (omitted from `--help`) that reconciles the managed loopback and published-service nftables units and namespace socket forwarders from the current config, without re-running the full `install`. It exists for automation that needs to pick up a `containment.loopback_services` or `containment.published_services` change deliberately, rather than through a general reinstall.

```bash
sudo pipelock contain reload-nft-rules
```

## Containment conformance artifact

The two direct-egress probes, probe 8 (`cc_agent_egress_denied`) and probe 9 (`operator_egress_reachable`), are also packaged as a publishable conformance artifact under `sdk/conformance/testdata/containment/`. The artifact proves the egress-denied test is *real*: it ships a deliberately-leaky fixture in which the agent's direct-egress canary succeeds (containment broken), and the gate **must** fail on it.

The probes run against a canned command-runner built from external JSON fixtures, with no real network, sudo, curl, or nftables. Each fixture is a pair:

- `<name>.probe.json`, the canned `(command → stdout, exit_code)` inputs.
- `<name>.expect.json`, the expected per-probe status and aggregate exit code.

Probe 8's DROP-counter evidence can come from either of two mutually exclusive fixture inputs. `drop_counter_reads` pre-bakes the raw before/after counter values probe 8 reads; it can express a corroborating counter delta (or its absence) but cannot express a *structural* problem in the chain itself. `nft_chain_text` (with `agent_uid` and `proxy_uid`, and optionally `operator_uid`/`proxy_port`) instead supplies the literal `nft -n -a list chain ...` output text and routes it through the SAME chain-text recognizer `pipelock contain verify` (probe 3) uses in production, `agentUIDBareAcceptBeforeDrop` and `chainLinesHaveUnsafeVerdictBeforeAgentDrop`, so a fixture can prove a structural containment hole that no counter-value pair could represent.

| Fixture | Input | Probe 8 | Overall exit | Role |
|---|---|---|---|---|
| `pass-all` | `drop_counter_reads` | `pass` (egress blocked) | 0 | clean baseline, gate must PASS |
| `leaky-egress` | `drop_counter_reads` | `fail` (egress leaked) | 1 | **must-fail**, gate must DETECT a leaked canary |
| `agent-accept-before-drop` | `nft_chain_text` | `fail` (structural hole) | 1 | **must-fail**, gate must DETECT a bare agent-UID accept rule ahead of the managed catch-all DROP, a distinct production outcome from a leaked canary (same status, different detail and root cause) |
| `dial-completed-then-failed` | `drop_counter_reads` | `fail` (dial completed before curl failed) | 1 | **must-fail**, gate must DETECT a canary whose TCP connect completed even though curl then failed; the dial-completion timer, not the counter, is the load-bearing signal |

The fixture schema, including the mutual-exclusion rule between `drop_counter_reads` and `nft_chain_text` and the compatibility guarantee for existing fixtures, is documented in `sdk/conformance/testdata/containment/README.md`. Run the artifact two ways:

```bash
# Go conformance test over every fixture pair.
go test -run TestContainmentConformance ./sdk/conformance/

# Standalone gate: runs the test and additionally proves the must-fail property
# (it flips the leaky fixture to expect a pass and confirms the test then fails).
bash sdk/conformance/containment-gate.sh
```

The test drives the probes through the exported `contain.RunContainmentConformance` seam, so it stays a thin, reproducible wrapper over the same probe logic `pipelock contain verify` runs in production. CI gates the artifact via the `containment-conformance` job in `.github/workflows/verifiers.yaml`, triggered by changes under `internal/cli/contain/**` or `sdk/conformance/**`.

## Operational notes

- **Binary integrity uses trust on first use.** The first `install` pins the binary hash. [Reinstalling from a verified local file](#reinstalling-from-a-local-file) updates the pin atomically. Run the full `contain verify` as root to check both the installed file and the running service.
- **The agent never gets `NET_ADMIN`.** Even if the agent runs as root inside a namespace, the host nftables ruleset blocks its egress. The proxy is the only egress path.
- **Workspace ACLs are explicit.** `install` does not automatically grant the agent user access to every repo the operator can read. Grant only the workspace needed for the current agent task, prefer read-only when possible, and revoke the grant when the work ends.
- **Dry-run is honest.** `--dry-run` prints exactly the commands install would run, with the same arguments. CI can dry-run an install change and review the diff before applying it.
- **Rollback uses guarded backups.** Managed file writes preserve prior content as `path.bak` when prior content existed. Rollback restores those backups where applicable, then removes managed artifacts.

For the deployment-tier threat model see [`security/per-deployment-ca-threat-model.md`](security/per-deployment-ca-threat-model.md). For the current unsupported-paths surface (raw sockets, browsers without explicit proxy config, processes that ignore CA bundle env vars) see [`security/current-unsupported-paths.md`](security/current-unsupported-paths.md).
