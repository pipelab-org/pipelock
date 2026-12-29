# pipelock discover

`pipelock discover` inventories known MCP client configuration files. It reports configured commands and URLs without starting clients or MCP servers.

```bash
pipelock discover
pipelock discover --json
pipelock discover --generate
pipelock discover --generate --config "./my settings/pipelock.yaml"
pipelock discover --home /home/example --project /home/example/project
```

`--home` selects a home directory and suppresses ambient configuration-directory overrides and implicit current-directory discovery. `--project` is repeatable and requires an absolute directory. Without `--home`, the current directory is included. Registered trusted Codex projects are checked even without `--project`. Discovery does not recursively search the filesystem for projects.

| Status | Meaning |
| --- | --- |
| `unprotected` | The checked command or URL is not a verified wrapper. |
| `unconfirmed` | A wrapper was found in the checked files, but discovery cannot verify that the client actually launches it. |
| `unknown` | The entry has neither a command nor a URL. |
| `protected_pipelock`, `protected_other` | Reserved for confirmed protection evidence. File-only discovery does not emit these statuses. |

## Worked example: `unconfirmed` wrapper

You can reproduce an `unconfirmed` result without launching any client or MCP server by creating a throwaway home directory with one wrapped Claude Code entry and pointing `discover` at it with `--home`. Use the same expanded absolute executable path in both the JSON `command` field and the `discover` invocation (otherwise discovery reports `unprotected`, and passing `'..."$(pwd)/pipelock"...'` inside single quotes would write the literal string instead of expanding it):

```bash
demo_home=$(mktemp -d)
pipelock_bin="/usr/local/bin/pipelock"   # or "$(pwd)/pipelock" for a local make build
printf '{"mcpServers":{"demo":{"command":"%s","args":["mcp","proxy","--","/bin/echo","hi"]}}}\n' "$pipelock_bin" > "$demo_home/.claude.json"
"$pipelock_bin" discover --home "$demo_home"
echo "exit: $?"
```

Trimmed output:

```text
Pipelock Discovery
==================

Configs found: 1
  claude-code      /tmp/tmp.XXXXXX/.claude.json                       1 server(s)

MCP Servers: 1 total
  Protected (pipelock):  0
  Protected (other):     0
  Unprotected:           0
  Unconfirmed:           1
  Unknown:               0

Servers needing attention:
  [LOW   ] [claude-code     ] demo                 /usr/local/bin/pipelock mcp proxy -- /bin/echo hi
           unconfirmed: Wrapper found in this file; whether the client actually launches it is unconfirmed.

exit: 1
```

Even though the config file wraps `demo` with `/usr/local/bin/pipelock mcp proxy`, discovery marks it `unconfirmed` and exits `1` rather than reporting it as protected. Reading the config file shows what is configured there, not what the client actually launches at runtime (for example, project layers, profiles, or launch overrides can differ).

Some entries previously reported as protected now report **unconfirmed**. This corrects the scope of the evidence: a wrapped home-level definition can differ from the server a client launches. Human output explains the limitation for each wrapped entry. JSON uses `protection_state: "unconfirmed"`, an `evidence` explanation, and the `summary.unconfirmed` count. Unconfirmed entries are excluded from protected counts. Assessment retains the status, gives it the same partial credit as `unknown`, and includes a finding asking for verification of the effective launch settings. Signed posture capsules include these entries in their existing `unknown` count, which reduces discovery cleanliness and fails strict policy.

## Preview a change for one server

After `pipelock init`, run the preview command it prints. It names the saved config and includes `--project` when the working directory contributed an unprotected project server. If you chose a custom file with `init --output`, you can also pass that file with `discover --generate --config`.

New wrappers name the config by absolute path. Discovery checks that file during preview. The proxy reads it again at launch, including any edits. It checks the effective listener settings, but does not pin the file contents or recheck ownership. Choose a file and parent directories that only trusted users can change. Windows file checks do not assess access control lists. If the file moves, regenerate the preview with the new path.

For Codex user settings, `pipelock codex install --dry-run --config PATH` previews changes across supported servers. Review them before removing `--dry-run`. To change just one server by hand, follow these steps.

1. Find the server and client file in the output. Compare **Before** and **After**. Discovery leaves your files alone.
2. Change only that entry. Keep unrelated settings and supply redacted values from your local file. For an HTTP server, the command replaces the URL and HTTP transport settings. If the client manages sign-in or supplies headers, check how the upstream will authenticate before changing it. The suggestion doesn't transfer that authorization.
3. Restart your client and try a harmless tool. A working tool alone doesn't prove that Pipelock saw the call. Allowed calls may be absent from the audit log. If Pipelock refuses a call, run `pipelock explain event --blocked --config PATH` with the config in the wrapper. Copy the matching ID and run `pipelock explain event ID --config PATH --save-receipt event.json` for a signed legacy decision. That also works for a tool response withheld by content scanning, tool definition scanning or media policy. Other withheld responses can't be saved this way, and neither can entries from a version that didn't record the link. Look for those in the evidence report described below. Run the printed verification command and check the signing key against a copy you trust. The signature covers the decision, not the audit log or the identity of the client.

With recording enabled, check the decision in the relevant session. For legacy receipts, run `pipelock evidence view --receipt-dir DIR --session ID --out report.html`. For `flight_recorder.receipt_format: v3` or a directory already switched to v3, follow the [receipt v3 verification steps](verify-receipt.md#receipt-v3).

### If your config needs special handling

- **Listener only.** With `mcp_door.enabled: true`, the proxy requires `--listen`. Generated wrappers use stdio on the client side even for HTTP servers, so discovery skips new wrappers for this config. Connect to the configured listener or pass `--config PATH` with a config intended for stdio.
- **Managed metrics.** Discovery skips new wrappers when the config sets both `metrics_listen` and `containment.metrics_exposure`. Standalone wrappers can't enforce the managed listener's source restrictions or expiry. Leave the managed config unchanged. Pass `--config PATH` with a separate wrapper config that keeps your request policy and omits `metrics_listen`.
- **Relative paths.** The client chooses the proxy's working directory. The preview names top-level settings that depend on it, such as `flight_recorder.dir`, `kill_switch.sentinel_file` or `rules.rules_dir`. It doesn't check agent profiles or sandbox filesystem lists. Use absolute paths in all of them. Otherwise a wrapper can miss a kill switch file or load no rule bundles without an error.
- **Held calls.** With a legacy recorder and a policy that can defer calls, the proxy needs its own `flight_recorder.dir`. Another start using that directory stops before it can close a live call. Stop the first proxy or use a separate config and directory for each. Before upgrading or rolling back, stop every proxy using the directory. Older binaries do not check [journal ownership](../guides/flight-recorder.md#held-calls-and-restart-recovery).
- **Recording off.** Startup still checks `flight_recorder.dir`. A pending legacy call needs a signed recovery receipt, so even a single proxy can refuse to start. Keep the journal and its evidence. Once the previous proxy has stopped, restart with the original legacy recorder settings and signing key. [Recovery blocks the interrupted call](../guides/flight-recorder.md#held-calls-and-restart-recovery). Verify the receipt before turning recording off again. A new directory leaves the old call unresolved.
- **Several receipt chains.** With `flight_recorder.receipt_chains` above 1, only one running proxy can use a recorder directory. Give each proxy its own `flight_recorder.dir` in a separate config.
- **Shared ports.** The MCP proxy uses `kill_switch.api_listen` when set and either deferred actions or session profiling is enabled. Give each proxy a distinct operator API port in its own config. Check for a running `pipelock run` using that port too. A configured `metrics_listen` needs its own port and restricted access because the metrics listener is unauthenticated.
- **Receipt v3.** Only one process can write v3 receipts to a directory at a time. This also applies when you omit `receipt_format` and the directory already uses v3. Discovery doesn't inspect the directory. Give each proxy a fresh `flight_recorder.dir`. A second launch of the same wrapper can fail until the first exits. Selecting v3 can switch a legacy directory to v3 even if startup later fails. To resume legacy writing, use a new empty directory and [keep the switched directory for verification](../receipts/versioning.md#receipt-v3).

### Config selection and existing wrappers

Without `--config`, new wrappers use `PIPELOCK_CONFIG` if set, then the standard user and system config search when it is unset. With `--home`, pass `--config` explicitly so you choose the policy for that client. If there is no saved config, run `pipelock init` first. A file named `local.yaml` or a file in the current project needs an explicit path.

If the selected config is missing or unusable, discovery exits with code 2 and skips new wrappers. It can still show how to correct the executable for an existing wrapper. Keep that entry's arguments and check the config they name.

For unconfirmed entries, `--generate` explains that adding another wrapper cannot confirm the launch. It does not nest another wrapper around an existing one. Codex entries marked `enabled = false` remain listed and counted because another configuration layer can enable them.

`pipelock init` also shows unconfirmed discovery counts in its human and JSON summaries. Its exit status still describes the local setup checks; it does not verify client routing.

## Consumer migration

Automation that previously accepted a wrapped configuration as protected must handle `servers[].protection_state: "unconfirmed"` and `summary.unconfirmed`. Read the per-entry `evidence` explanation; don't add unconfirmed entries to `protected_pipelock` or `protected_other`. A run containing only wrappers now exits `1`, including with `--json` or `--generate`; the JSON inventory is still emitted. Adding another wrapper won't change that outcome because file-only discovery can't establish what launched.

`pipelock assess` collects discovery directly and gives each unconfirmed entry 50% MCP Protection credit, the same as `unknown`, instead of the 100% credit previously given to protected entries. It adds a finding asking the operator to verify effective launch settings. The MCP section score and weighted overall score can drop even when the configuration files haven't changed. Assessment JSON retains the new status and summary count; see [assessment scoring impact](../compliance/assess-mapping.md#discovery-and-assessment-scoring).

Signed posture capsules retain their existing schema and count unconfirmed entries as `unknown`. Current file-only collection can't satisfy strict, including an empty inventory, and a nonempty inventory's best-case score is 62 against the default minimum of 85. Older signed capsules aren't reclassified at verification time. See [posture verification migration](../guides/posture-capsule.md#file-only-collection-limits) for the arithmetic and CI impact. Launch-evidence confirmation is planned.

## Project coverage

Codex project views apply checked `.codex/config.toml` layers over the user file, from the Git root to the requested working directory. Registered trusted project directories are also checked. Trust is evaluated for each layer: only a known `trust_level = "trusted"` permits reading it. A trusted repository layer still applies when a child directory is explicitly untrusted; the child layer is skipped. A trusted child can also contribute over an untrusted root. A requested project directory that is missing, unreadable, or not absolute is reported as an error, as is an unreadable or malformed applicable file. A registered trusted directory that no longer exists, such as a deleted clone or worktree, is skipped: no client can start in it, so it has no layers to check. The root walk uses `.git` marker presence; it doesn't validate Git metadata or resolve custom project-root markers. Profiles, CLI overrides, plugins, system/cloud settings, and requirements are not resolved, so a wrapper remains unconfirmed. Sources: [Codex configuration precedence](https://developers.openai.com/codex/config-basic/#configuration-precedence) and [project trust configuration](https://developers.openai.com/codex/config-reference/). Partial field inheritance was also reproduced with `codex-cli 0.162.0` using `codex mcp list --json` in a trusted fixture project.

Grok project views read `.grok/config.toml` from the Git root to the requested directory. A nearer definition replaces the entire same-name server, including command, arguments, and environment. Outside a Git checkout, only the requested directory is checked. Plugins, compatibility sources, environment expansion, managed settings, and launch overrides are not resolved. Source: [Grok MCP project scope](https://docs.x.ai/build/features/mcp-servers#project-scope).

The user-file inventory and each project view are separate entries, distinguished by `project_path`. Counts describe inventory entries across those views, not unique running processes. A project parse error prevents emission of a partial project view; it does not make the retained user-file view confirmed.

Claude Code project `.mcp.json`, Cursor project `.cursor/mcp.json`, and VS Code workspace `.vscode/mcp.json` files are not read. Their wrapped entries are unconfirmed. Sources: [Claude Code MCP scopes](https://code.claude.com/docs/en/mcp), [Cursor MCP configuration](https://cursor.com/docs/context/mcp), and [VS Code MCP configuration](https://code.visualstudio.com/docs/copilot/customization/mcp-servers).

For other clients, discovery cannot verify every launch source or the client's execution context. Their wrapped entries also remain unconfirmed; this does not assert that any particular override is active.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | No servers found, or every server has confirmed protection evidence. |
| 1 | At least one unprotected, unconfirmed, unknown, or unparseable entry. |
| 2 | Usage or runtime error. |

Unconfirmed uses exit 1, like unknown: neither establishes protection. This applies to human output, `--json`, and `--generate`.
