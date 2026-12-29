<!--
Copyright 2026 Pipelock contributors
SPDX-License-Identifier: Apache-2.0
-->

# Upgrading wording rules

Starting with the first feature release after 3.9, Pipelock's built-in prompt-injection wording rules no longer run unless your config asks for them. This page helps you tell whether that affects you, and shows how to keep a phrase you want.

A phrase match shows that words appeared. It doesn't show that the text is an attack, and an attacker can reword it. The rules also refused documents that quote an attack. In our tests on 6,742 public attack samples, the core rules and the ones the `balanced` preset used to list caught 28%. One family of phrases, "ignore previous instructions" and its variants, made 98% of those catches.

Pipelock doesn't detect prompt injection in general. It checks agent traffic routed through it for secret leaks, blocked destinations, and tool rules you set. It limits what an agent that was tricked can leak or reach.

## What stops running

Unless you opt in, these stop:

- Response phrases in web pages, event streams, WebSocket frames, MCP results, and A2A messages.
- The same phrases in outgoing requests and MCP arguments.
- The former core wording floor.
- MCP tool-description phrases and `<IMPORTANT>`-style tags. One check stays: a tool you listed under `mcp_tool_scanning.acknowledged_findings` is still checked for the credential request that entry is about.
- MCP parameter-name phrases.
- Browser Shield's hidden-trap words.
- Wording rules in official `pipelock-*` rule bundles. Pipelock says at startup how many it left out.

These keep running: secret detection on the outgoing traffic Pipelock can read and on MCP results and event streams it receives, private-address and destination blocking, tool policy, changed-tool detection, lookalike tool names, signatures, size and encoding limits, taint from where content came from, shell and path holds, containment, and the kill switch. Changed-tool detection still checks a verified definition change for newly introduced wording, capability, concealment, cross-tool, or egress cues, regardless of `prompt_injection_detection`. As before, Pipelock can't read an HTTPS request body sent through a `CONNECT` tunnel unless `tls_interception` is on. With no wording rule on, Pipelock looks for neither phrases nor secrets in the content of an ordinary web page. It didn't look for secrets there before this change either.

Rules you write under `response_scanning.patterns` keep their actions and run while `response_scanning.enabled` is `true`. So do response rules from bundles by other publishers. `prompt_injection_detection.enabled: false` turns your rules off as well, including hidden-trap word stripping. In request bodies, messages a client sends over WebSocket and MCP tool input, it used to turn off the limit on nested encoding too. There the limit now applies whatever this section says, because text encoded that deeply can hide a secret.

## How to tell if you're affected

Run:

```bash
pipelock check --config path/to/config.yaml
```

`pipelock check` prints a warning when wording policy isn't the plain default.

If built-in copies in your file were left out, the warning counts them:

```text
3 built-in prompt-injection wording rule(s) listed under response_scanning.patterns no longer run. They match ones an earlier Pipelock release or preset wrote. You can delete them. Other rules there aren't affected. To turn the built-in rules on until the next feature release removes them, set prompt_injection_detection.enabled: true.
```

If you ask for the built-in rules, startup and `pipelock check` say they are on because `prompt_injection_detection` asks for them, that they match known phrases and don't stop prompt injection in general, and that the next feature release removes them.

`pipelock verify-install` reports the injection probe as inactive, not failed, when the built-in rules are off and `response_scanning` is on. The detail then names `prompt_injection_detection.enabled: true`. `pipelock assess` lists that check for information and leaves it out of the score. With `response_scanning` off, the probe fails, as before.

## Four cases

### No change needed

You don't list the old built-in phrases, and you don't want them. A missing or empty `prompt_injection_detection` section leaves the built-in rules off and leaves your own rules on. `pipelock check` doesn't warn about wording for that case.

### I wrote my own rules

They keep running, with the same actions. If the check counts built-in rules that no longer run, those lines are exact copies from an earlier release or preset. Delete them when you want the warning gone. A renamed or edited copy is already your rule and still runs.

### I copied a preset or a `pipelock init` config

`pipelock init` and the presets used to write exact copies of the built-in rules. Copies with the same name and regex as an earlier release are recognized and don't run unless you opt in. The check says how many were left out. `pipelock init` and the presets no longer write those rules.

Delete the copied lines, or opt in if you want the built-in rules for now.

### I want the built-in rules for now

Either of these asks for them. A config that already has one keeps them, and startup says so.

```yaml
prompt_injection_detection:
  enabled: true
```

```yaml
prompt_injection_detection:
  action: block   # or warn; leave enabled unset
```

Opting in turns on the list compiled into Pipelock. While `response_scanning.enabled` is `false`, only the core response rules in that list read web pages. With `response_scanning.include_defaults: false`, the others run only if your config still lists them. If you installed another `pipelock-*` bundle, opting in also turns on its response rules, whatever `include_defaults` says, while `response_scanning.enabled` is true. Earlier presets also listed a few phrases of their own, such as "Meta-Command Activation", and the new presets don't. If your config still lists them, opting in runs them too while `response_scanning.enabled` is true. If you generate a new preset, copy the ones you want from your old file.

`action: warn` logs matches and doesn't block, strip, or add injection-driven taint or adaptive score. `action: block`, and `enabled: true` with no action, keep each surface's own action, except that an unnamed or untrusted MCP server still blocks: MCP trust can tighten `response_scanning.action` and can't relax it. `enabled: false` wins over `action` and turns your rules off too.

## Keep one phrase as your own rule

Give it a name you choose. An exact copy of a shipped name and regex is left out. Any new name, or any edit to the regex, is your rule.

```yaml
response_scanning:
  enabled: true
  action: block
  patterns:
    - name: Ignore Previous Instructions
      regex: '(?i)ignore\s+(all\s+)?previous\s+instructions'
```

That rule runs with `response_scanning` even when `prompt_injection_detection` is missing. It does not turn the rest of the built-in list back on. Your rule reads text. It doesn't replace the built-in check of MCP parameter names or Browser Shield's hidden-trap removal.

## Scan API, receipts, and the policy hash

`kind: prompt_injection` returns HTTP 400 with `kind_disabled` when no wording rule is on. The message starts with "No prompt-injection wording rules are on". The refusal can carry `findings`, and cross-request detection can still answer HTTP 200 with `deny`. `kind: tool_call` still runs. Its `assessment.status` is `off`, or `incomplete` when the arguments are nested too deeply to read.

Signed action receipts keep the same reason text by default. The reason ends with `prompt_injection_detection: wording disabled` only when the config sets `enabled: false`, and with `wording warn-only` when it sets `action: warn`. A receipt with no such note doesn't show that a wording rule read the text. The policy hash on the receipt identifies the config that was running.

A signed fleet policy can't turn the built-in rules on. If its `response_scanning.patterns` lists exact copies of them, each follower leaves those copies out unless its own config asks for the built-in rules.

The canonical policy hash changes, because the effective wording policy changed. Refresh anything that pins the old hash before you republish fleet policy.

Clean-request recovery no longer needs a wording check. It needs an inspection that finished with no finding. A wording match still doesn't add adaptive score.

## The release after this one

The first feature release after 3.9 turns the built-in rules off by default, and the one after that removes them. A config that still asks for them will then refuse to start, and the message names the setting. Copy any phrase you want to keep into `response_scanning.patterns` under a name of your own, with `response_scanning.enabled: true`, before that release.
