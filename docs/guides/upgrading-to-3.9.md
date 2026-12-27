<!--
Copyright 2026 Pipelock contributors
SPDX-License-Identifier: Apache-2.0
-->

# Upgrading to 3.9

This guide covers operator actions when moving from the 3.8 release line. Install the new binary before loading configuration that uses new fields. The [changelog](../../CHANGELOG.md) covers the release's features and fixes. If you're upgrading from an earlier release, also read the [3.8 upgrade guide](upgrading-to-3.8.md).

## Review removed built-in wording patterns

`Instruction Downgrade`, `Memory Persistence Directive` and `Memory Persistence Clause` are no longer built-in response patterns. They are removed from the defaults, the presets and the quickstart example. Evaluated corpora recorded no external catches from them, and they matched ordinary policy and configuration text. The built-in response pattern count is now 32.

Existing YAML files that list these patterns by name keep them until you edit the file. The canonical policy hash changes for any policy whose effective patterns change. Removing the patterns during a live reload logs a warning and is accepted on `balanced` configs. Under `strict` or configurations that require receipts, the reload is rejected and the previous policy stays in effect until you restart with the reviewed configuration.

To keep a removed check, copy its `regex` from the [3.8 balanced preset](https://github.com/pipelab-org/pipelock/blob/v3.8.0/configs/balanced.yaml) into `response_scanning.patterns` and give it a name of your own. Releases after 3.9 [leave out an exact copy](upgrading-wording-rules.md#keep-one-phrase-as-your-own-rule) of a shipped name and regex unless the config asks for the built-in rules. `pipelock check --config path/to/config.yaml` validates the file but doesn't show that the rule matches, so pipe text it should catch through `pipelock explain response --config path/to/config.yaml` before restarting.

## Review outbound wording and taint behavior

Prompt-injection wording found in a request body or WebSocket client frame now follows `request_body_scanning.action` on every destination. Built-in defaults, configs that omit the action, and the `balanced`, `generic-agent` and `audit` presets resolve to `warn`, so outbound wording is logged and forwarded. Presets that ship `block` are unchanged. To keep refusing outbound wording, keep `enforce: true` and set `request_body_scanning.action: block`.

`prompt_injection_detection.enabled` and `action` now govern every phrase-only check, including MCP parameter-name rules, rule-bundle tool-name rules and Browser Shield's hidden-trap word pass. Wording alone no longer makes a session hostile, adds adaptive score or tightens later calls. Tool integrity findings can still make a session hostile, and so can DLP findings under `strict`. The next section covers how `balanced` handles DLP findings. If you relied on a later block after a wording match, set the effective response scan action to `block` where you want matched responses refused. See [wording detection](../configuration.md#prompt-injection-wording-detection).

`Dangerous Capability` is no longer a first-seen tool finding, so a shell tool's own description no longer refuses `tools/list`. Use `mcp_tool_policy` to decide whether such a tool can be called.

## Review session taint defaults

`pipelock run` without a config, and hand-written configs that leave taint on and profiling off, now retain session taint as the presets already did. After a client receives a response from a domain outside the taint allowlist, `balanced` and `strict` policies deterministically refuse later protected write requests to non-allowlisted domains unless config policy, an eligible trust override, or an exact task grant authorizes them.

Under `balanced`, a request held only because it carries a body is no longer held after untrusted exposure. That covers a `POST`, or a read method with a body. In this release, `PUT`, `PATCH`, `DELETE`, bodyless `POST`, protected and elevated paths, `taint.mcp_http_endpoints` and automatic redirects keep the hold, and `strict` keeps every hold. Later versions hold fewer ordinary publishes under `balanced`; see [common taint decisions](../configuration.md#common-taint-decisions). Under `balanced`, DLP, URL and entropy findings in content the agent reads are recorded as warnings and no longer make the session hostile on their own.

Taint `protected_paths` and `elevated_paths` globs that begin with `*/` now match at any directory depth. Defaults such as `*/.github/workflows/*` therefore cover absolute and nested paths, and writes there require explicit authorization (config policy, an eligible trust override, or an exact task grant) after untrusted exposure where path sensitivity decides the outcome.

Interactive traffic approval is retired, so taint refusals fail closed immediately and carry a hint for the agent. Run `pipelock doctor` to see, per surface, which policy checks enforce deterministically. See [session taint](../configuration.md#taint-aware-policy-escalation-v21).

## Forward proxy SNI settings

A config that sets `forward_proxy.sni_require_tls: true` with `forward_proxy.sni_verification: false` is now refused at load and reload, even when the forward proxy is off. Turn on `sni_verification` or remove `sni_require_tls` before upgrading.

## Workspace integrity manifests

`pipelock integrity` now records symbolic links. With a manifest made before the upgrade, `pipelock integrity check` reports links already in the workspace as added until you review and accept them with `pipelock integrity update` (add `--sign` for signed manifests). A manifest that records links is written as version 2, and older Pipelock releases refuse to load it. Link-free manifests stay at version 1.

Run one writer at a time during the upgrade. An older `update` that loaded the manifest before migration can still overwrite it and drop the link records, so let older updates finish and keep a trusted copy of the manifest and signature first.

## Helm chart memory defaults

The chart's default proxy memory is now a 160Mi request and a 256Mi limit, up from 32Mi and 128Mi. Concurrent large responses can still exhaust the limit and interrupt receipt recording. Namespaces with tight resource quotas need room for the larger request. Explicit `resources` values are unchanged. Sizing guidance is in the [performance guide](../performance.md).

## Receipt v3 is opt-in

New evidence directories keep the legacy receipt format unless `flight_recorder.receipt_format: v3` is set, and an existing v3 directory keeps using v3. Verify v3 evidence with `pipelock verify-receipt`, `pipelock-verifier chain` or the browser verifier.

Several readers still read only legacy evidence and refuse v3 rather than misreading it, including Conductor audit ingest, the fleet audit sink, fleet reports, dashboard evidence views, coverage certificates, `pipelock evidence`, `pipelock report` and `pipelock logs`. Keep the legacy format where you depend on those readers. The full list is in [`docs/security/receipt-readers.json`](../security/receipt-readers.json), and the [receipt verification guide](receipt-verification.md) covers reader support.
