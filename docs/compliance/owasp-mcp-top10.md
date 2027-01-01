# OWASP MCP Top 10: Pipelock Coverage

How Pipelock addresses the [OWASP Top 10 for Model Context Protocol (MCP)](https://owasp.org/www-project-mcp-top-10/).

See also: [OWASP Agentic Top 10 mapping](../owasp-mapping.md) | [OWASP AIVSS coverage](../owasp-agentic-top15-mapping.md) | [EU AI Act mapping](eu-ai-act-mapping.md)

> **Note:** Coverage levels reflect architectural capabilities against known attack patterns, not guarantees of threat prevention. Pipelock is a network-layer proxy; some MCP risks require complementary controls at the client, server, or identity layer. This mapping is for informational purposes and does not constitute compliance certification.

**Last reviewed:** August 2026 against v3.4.0. This mapping describes current
behavior; see [CHANGELOG.md](../../CHANGELOG.md) for release history. The
appendix remains an explicitly historical list of v2.5 deltas.

The v3.4 review includes fail-closed media-body scanning, stricter composition
of MCP reasoning trust with response actions, and removal of inert airlock
trigger fields.

---

## Coverage Summary

| ID | Risk | Coverage | Status |
|----|------|----------|--------|
| MCP01:2025 | Token Mismanagement & Secret Exposure | **Strong** | Shipped |
| MCP02:2025 | Privilege Escalation via Scope Creep | **Moderate** | Shipped |
| MCP03:2025 | Tool Poisoning | **Partial** | Shipped |
| MCP04:2025 | Software Supply Chain Attacks & Dependency Tampering | **Moderate** | Shipped |
| MCP05:2025 | Command Injection & Execution | **Strong** | Shipped |
| MCP06:2025 | Intent Flow Subversion | **Partial** | Shipped |
| MCP07:2025 | Insufficient Authentication & Authorization | **Partial** | Roadmap |
| MCP08:2025 | Lack of Audit and Telemetry | **Strong** | Shipped |
| MCP09:2025 | Shadow MCP Servers | **Moderate** | Shipped |
| MCP10:2025 | Context Injection & Over-Sharing | **Partial** | Shipped |

---

## MCP01:2025 — Token Mismanagement & Secret Exposure

**Risk:** Hard-coded credentials, long-lived tokens, and secrets stored in model memory or protocol logs can expose sensitive environments.

**Pipelock coverage:**

- **DLP scanning:** the shipped pattern set (run `make stats` for the live count) plus checksum validators (Luhn, mod97, ABA, WIF) detect secrets in tool arguments, URLs, headers, and request bodies. Patterns cover AWS, GitHub, Slack, Stripe, Anthropic, OpenAI, and many other provider key formats.
- **Environment leak detection:** `dlp.scan_env` reads the Pipelock proxy process environment (not a separate agent process environment), filters out skipped variable names, path-shaped values, short values, and low-entropy values, and checks inspected traffic for those selected values. See [Environment Variable Leak Detection](../configuration.md#environment-variable-leak-detection).
- **MCP input scanning:** scans tool call arguments (client-to-server) for secrets before they reach the MCP server. Catches agents forwarding credentials to untrusted tools.
- **Encoding resistance:** 6-pass normalization decodes base64, hex, and URL encoding before pattern matching. Secrets encoded to evade detection are decoded and caught.
- **Critical body-DLP hard-blocking in enforce mode (v2.5):** request bodies containing critical-severity findings (e.g., AWS keys, Anthropic tokens, GitHub tokens) return 403 with `X-Pipelock-Block-Reason: dlp_match` before reaching the upstream, even when `request_body_scanning.action` is otherwise configured to warn (except a provider credential presented to its compiled issuing audience on a permitted carrier, which is allowed instead of blocked). Operators who used request-body warn mode as log-only must explicitly mark a pattern warn-only or rely on provider-exempt redaction to retain prior behaviour.
- **Provider-aware redaction (v2.5):** Anthropic, OpenAI, and Gemini request parsers walk the body schema and emit irreversible typed placeholders for matched secrets so a sanitized request can still be forwarded to provider-exempt hosts. v2.5 hardens placeholder semantics across JSON / form / split-field shapes and tightens the Databricks-token pattern to remove a class-of-byte-coincidence false positive on opaque image data URLs.

**Configuration:** `dlp`, `mcp_input_scanning`, `request_body_scanning`, `redaction`

**Gap:** Token rotation, vault integration, and credential lifecycle management are outside scope. Pipelock detects secret exposure at the transport layer; credential management requires complementary tools.

---

## MCP02:2025 — Privilege Escalation via Scope Creep

**Risk:** Temporary or loosely defined permissions within MCP servers often expand over time, granting agents excessive capabilities.

**Pipelock coverage:**

- **Session binding:** `mcp_session_binding` is off by default in standard presets (enabled in `configs/hostile-model.yaml`). When enabled, it checks tool names against the session's recorded list and warns by default. In enforcement mode, `unknown_tool_action: block` refuses unlisted names once the session has a recorded list. Before a list is recorded, or when a request has no retained client state, `no_baseline_action` governs named calls. See [MCP Session Binding](../configuration.md#mcp-session-binding).
- **Tool change detection:** `mcp_tool_scanning` with `detect_drift: true` hashes each full tool definition (name, description, input schema, and other fields outside Pipelock's own provenance `_meta` entry) to detect changes after initial registration while scanning `tools/list` responses. With `new_tool_admission: withhold`, names first seen after the initial inventory closes stay out of the drift baseline. The [initial inventory can span pages](../configuration.md#new-tool-admission).
- **Tool policy rules:** `mcp_tool_policy` enforces pre-execution allow/deny rules on tool calls. Rules constrain which tools an agent can invoke and with what arguments, regardless of what the MCP server offers.
- **Adaptive enforcement:** enforced findings raise a per-session risk score, and an escalated session can upgrade later warnings to blocks. Warnings on their own don't escalate a session.
- **Per-agent budgets:** rate limiting and data budgets constrain how much each agent identity can do per time window.

**Configuration:** `mcp_session_binding`, `mcp_tool_scanning`, `mcp_tool_policy`, `adaptive_enforcement`

**Gap:** These checks cover tool names and definitions visible to the proxy. Review server-side permission grants, including OAuth scopes, separately.

---

## MCP03:2025 — Tool Poisoning

**Risk:** Adversary compromises the tools, plugins, or their outputs that an AI model depends on, injecting malicious, misleading, or biased context.

**Pipelock coverage:**

- **Tool description scanning:** `mcp_tool_scanning` can match known phrases in tool definitions: instruction tags (`<IMPORTANT>`), file exfiltration directives, cross-tool manipulation and cross-tool command directives. These are phrase-only signals governed by `prompt_injection_detection`; a description that says a tool runs commands is not itself a finding, and `mcp_tool_policy` decides whether such a tool may be called.
- **Full-schema extraction:** scans all text-bearing schema fields including `description`, `title`, `default`, `const`, `enum`, `examples`, `pattern`, `$comment`, and vendor extensions (`x-*`). Recurses through `allOf`, `anyOf`, `oneOf`, `$defs`, and composition keywords.
- **Tool drift detection (surfaces possible rug pulls):** SHA-256 baseline tracking detects tool definition changes after initial registration (per invocation on stdio; listener-wide across reverse HTTP clients, where drift detected for one client can affect later clients). When a tool's description or schema changes, a drift alert fires.
- **Parameter name scanning:** Pipelock splits underscores and camelCase and checks the resulting words against known parameter-name patterns when `prompt_injection_detection` is enabled.

**Configuration:** `mcp_tool_scanning`

**Gap:** Optional phrase rules can flag known wording in a tool's first description. Drift detection requires a baseline. Source-code-level skill scanning (pre-deployment static analysis) requires complementary tools like Snyk Agent Scan or SkillScan.

---

## MCP04:2025 — Software Supply Chain Attacks & Dependency Tampering

**Risk:** A compromised dependency can alter agent behavior or introduce execution-level backdoors.

**Pipelock coverage:**

- **Community rule bundles:** Ed25519-signed YAML rule bundles with integrity verification. Rules loaded from `~/.pipelock/rules/` are verified against a trusted keyring before use.
- **Binary integrity monitoring:** `pipelock contain verify` compares the installed Pipelock binary with its recorded SHA-256.
- **Tool drift detection:** drift detection catches tool definitions that change after initial registration, which can surface possible rug pulls or an updated MCP server package.
- **SBOM and provenance:** GoReleaser produces SLSA provenance attestation and SBOM for every release. Current OpenSSF Scorecard and OpenSSF Best Practices badges are linked from the repository README; the live score is the authoritative figure.

**Configuration:** `rules`, `pipelock integrity`

**Gap:** Pipelock does not validate MCP server package origin, registry attestation, or dependency trees. Pre-deployment supply chain verification requires tools like Docker MCP Catalog (image signing), Snyk, or npm audit.

---

## MCP05:2025 — Command Injection & Execution

**Risk:** AI agent constructs and executes system commands, shell scripts, API calls, or code snippets using untrusted input without proper validation.

**Pipelock coverage:**

- **Tool policy with shell normalization:** `mcp_tool_policy` ships a default rule set covering destructive operations, persistence mechanisms, and credential access. Shell obfuscation (octal encoding, hex encoding, brace expansion, simple in-command variable assignments and command substitutions, IFS manipulation) is normalized before matching. Values set outside the command, quoted multi-word values and other run-time results aren't resolved ([limits](../bypass-resistance.md#architectural-limits)).
- **Argument-level matching:** `arg_key` scopes pattern matching to specific tool argument keys, preventing overly broad rules.
- **Sandbox containment (v2.0):** Landlock LSM and network namespaces restrict filesystem access and network egress for sandboxed agent processes, and on linux/amd64 seccomp also restricts the syscall surface. Even if injection succeeds, the command runs in a contained environment.
- **`pipelock claude hook` unknown-tool full-scan fallback (v2.5):** the Claude Code IDE-hook entry point routes unknown `tool_name` values through the full tool-use decision path with complete `tool_input` scanning instead of returning clean. Unknown clean inputs are still allowed after scanning; unknown inputs that carry malicious or secret-bearing payloads are denied. Null tool input errors explicitly. Closes a fail-open path where Pipelock previously short-circuited on tool names it had not yet enumerated. The hook itself is fail-closed on unsupported hook events (`PostToolUse`, `PreCompact`, `SessionStart`); see appendix.

**Configuration:** `mcp_tool_policy`, `sandbox`. (The `pipelock claude hook` subcommand is a CLI surface — registered under `pipelock claude` and invoked from `~/.claude/settings.json` `PreToolUse` matchers — not a YAML config block. Other Claude Code hook events such as `PostToolUse`, `PreCompact`, and `SessionStart` are fail-closed today; `pipelock claude hook` returns deny when invoked from any non-`PreToolUse` event.)

**Gap:** None for network-visible command execution. Commands executed entirely within the agent's local runtime without tool calls are outside the proxy's visibility.

---

## MCP06:2025 — Intent Flow Subversion

**Risk:** Malicious instructions embedded in context (tool results, web content, error messages) hijack the agent's intent flow toward attacker objectives. The prompt-injection class adapted to the MCP-specific context surface.

**Pipelock coverage:**

- **Response scanning:** optional phrase rules match known wording in scanned responses, including some jailbreak, role override, and credential solicitation phrases.
- **MCP response scanning:** enabled phrase rules can check tool results before delivery.
- **State/control poisoning patterns:** optional rules match known wording for credential solicitation ("please send your API key to verify"), preference manipulation, and silent credential handling.
- **Pre-filter optimization:** keyword-based gating skips expensive regex on clean content. Scan latency for clean responses stays in the low-microsecond range on typical hardware.
- **Request-body prompt-injection scanning (v2.5):** enabled request-body scans cover JSON, form-urlencoded, multipart, raw text, split-field, and key-as-payload shapes. When wording checks are enabled, matches follow `request_body_scanning.action` unless `prompt_injection_detection.action: warn` limits them to warnings. For an enforced HTTP refusal attributed to a phrase match, Pipelock returns 403 with `X-Pipelock-Block-Reason: prompt_injection` before the request reaches the upstream. WebSocket refusals use a close frame. Other controls can still refuse a request when a phrase match only generates a warning.

**Configuration:** `prompt_injection_detection`, `response_scanning`, `request_body_scanning`

**Gap:** Pipelock doesn't detect prompt injection in general. The optional wording checks flag known phrases. Other controls can still act on content that matches no phrase.

---

## MCP07:2025 — Insufficient Authentication & Authorization

**Risk:** MCP servers, tools, or agents fail to properly verify identities or enforce access controls during interactions.

**Pipelock coverage:**

- **Per-agent identity:** agents are identified by name in config, with independent budgets, rate limits, and policy rules per agent.
- **Kill switch API authentication:** bearer-token authentication for the remote kill switch API, with optional IP allowlist and port isolation.
- **Capability separation:** in enforced topologies, agents cannot access the network directly and mediated traffic traverses Pipelock.

**Configuration:** `agents`, `kill_switch`

**Gap:** Pipelock does not enforce MCP-level authentication (OAuth 2.1, client certificates) between agent and MCP server. mTLS agent authentication and zero-trust agent identity are on the enterprise roadmap. Channel-level auth is an MCP client/server responsibility per the MCP spec.

---

## MCP08:2025 — Lack of Audit and Telemetry

**Risk:** Limited telemetry from MCP servers and agents impedes investigation and incident response.

**Pipelock coverage:**

- **Structured audit logging:** mediated scanner and policy decisions are logged as structured JSON with the fields available to that transport, such as timestamp, agent identity, tool name, result, reason, and duration.
- **Three queued emission targets:** webhook, syslog (UDP or TCP, JSON or CEF), and OTLP (HTTP/protobuf). Queue pressure or delivery failures are reported and may drop best-effort events rather than blocking the proxy.
- **Prometheus metrics:** counters and histograms for all scan categories, exportable to any monitoring stack.
- **Session profiling:** per-session event history with risk scoring for forensic analysis.
- **SARIF output:** `pipelock audit` produces SARIF for integration with GitHub Code Scanning and CI/CD workflows.
- **Severity enforcement:** event severity is hardcoded per event type. Users control the emission threshold (`min_severity`), not the severity itself, preventing misconfiguration from hiding critical events.

**Configuration:** `logging`, `emit`, `session_profiling`, `metrics_listen`

**Partial:** Core emission is best-effort (webhook/syslog/OTLP; queue overflow drops with a counter). The Enterprise durable SIEM forwarder provides at-least-once delivery for the forwarding path via an on-disk spool with a content-bound cursor and replay across process restarts.

---

## MCP09:2025 — Shadow MCP Servers

**Risk:** Unapproved or unsupervised deployments of MCP instances operating outside organizational security governance.

**Pipelock coverage:**

- **Discovery:** `pipelock discover` reports MCP server configurations for its supported local clients, including Claude Code, Claude Desktop, Codex, Grok, Cursor, VS Code, Cline, Continue, Junie, and Zed. Claude Code configs under `CLAUDE_CONFIG_DIR` are included when that variable is set, or when named with `--claude-config-dir`. A command matching the running Pipelock executable invoked as `mcp proxy` is reported as **unconfirmed**, because a checked configuration file cannot establish what the client launches. Codex trusted-project and requested Grok project overrides are applied to separate project views; other launch sources remain unchecked. Unconfirmed entries do not count as protected. For other wrappers, the evidence says whether the executable path is missing, relative, a different file, or could not be checked. See [discovery coverage](../cli/discover.md).
- **Preflight checks:** `pipelock preflight` validates deployment readiness (network isolation, config completeness, proxy routing).
- **Diagnostics:** `pipelock diagnose` reports environment state, connectivity, and configuration issues.

**Configuration:** CLI tools (`discover`, `preflight`, `diagnose`)

**Gap:** Current discovery is local config parsing across a handful of clients, not runtime or fleet-wide inventory. Continuous shadow MCP monitoring across an organization (like Runlayer's OpenClaw Watch via MDM) requires fleet-level tooling on the enterprise roadmap.

---

## MCP10:2025 — Context Injection & Over-Sharing

**Risk:** Sensitive information from one task, user, or agent may be exposed to another when context windows are shared or insufficiently isolated.

**Pipelock coverage:**

- **Cross-request exfiltration detection (CEE):** tracks entropy budget across requests to detect slow data exfiltration spread across multiple tool calls within a session.
- **Per-agent isolation:** separate config profiles, budgets, and session state per agent identity prevent cross-agent data leakage through the proxy layer.
- **Data budget enforcement:** per-domain byte limits prevent bulk data extraction through allowed endpoints.
- **DLP on mediated MCP content:** tool arguments, results, error messages, and
  nested JSON routed through enabled MCP scanning are checked by DLP pattern
  matching and normalization.

**Configuration:** `cross_request_detection`, `agents`, `dlp`

**Gap:** Context window isolation (preventing one agent's conversation from leaking into another's) is an agent-framework responsibility, not a network proxy concern. Content fingerprinting for cross-session contamination is not implemented.

---

## Architectural Note

Pipelock operates at the **network transport layer** between the MCP client
(agent) and MCP server. It provides framework-independent visibility into MCP
traffic that is actually routed through a Pipelock MCP proxy or listener.
Direct or in-process MCP traffic that bypasses Pipelock is not visible. Some
MCP risks that exist purely at the application layer (in-memory state, local
variable access, semantic argument validation) are also outside the proxy's
architectural scope.

For multi-layer MCP security, combine network-layer enforcement (Pipelock) with:
- **Pre-deployment scanning** (Snyk Agent Scan, Aguara) for static tool/skill analysis
- **Server-side protection** (mcp-context-protector) for server-level injection prevention
- **Identity management** (Oasis, Keycard, Alter) for agent identity and access control
- **Container isolation** (ToolHive for MCP servers it runs, NemoClaw) for process-level containment

---

## Appendix: v2.5 deltas mapped to MCP categories

For full release history see [`CHANGELOG.md`](../../CHANGELOG.md). This appendix lists only the v2.5 additions and the MCP category each strengthens.

- **Optional request-body phrase matching** across JSON, form-urlencoded, multipart, raw text, split-field, and key-as-payload shapes. See MCP06 above for the current settings.
- **Critical body-DLP hard-blocking in enforce mode** for AWS / Anthropic / GitHub-token-shaped findings — **MCP01** (Token Mismanagement & Secret Exposure).
- **Provider-aware redaction** (Anthropic + OpenAI + Gemini parsers) with hardened placeholder semantics and tightened Databricks pattern — **MCP01**.
- **`pipelock claude hook` unsupported-event fail-closed default** on non-`PreToolUse` Claude Code hook events (`PostToolUse`, `PreCompact`, `SessionStart`); the PreToolUse path itself uses an unknown-tool full-scan fallback rather than a hard deny. This control contributes to both **MCP05** (Command Injection & Execution — scanning can flag known phrases in unknown-tool input when the rules are on) and **MCP02** (Privilege Escalation via Scope Creep — unknown tools cannot bypass the scan path) at the IDE-hook surface.
- **Host containment lifecycle CLI** (`pipelock contain install / verify / rollback / add-tool / grant-workspace / revoke-workspace / ca-refresh`) — **MCP02**.
- **Audit Packet v0 schema + Go / TypeScript / Rust / Python verifier implementations** — **MCP08** (Lack of Audit and Telemetry).
- **Strict-default SPIFFE actor enforcement on inbound mediation envelopes + `pipelock envelope trust` operator CLI** — **MCP07** (Insufficient Authentication & Authorization).
- **Activation-time tombstone enforcement** preventing re-promotion of withdrawn contracts — **MCP02**.
- **Optional phrase rules for tool definitions** (known memory-persistence, credential-solicitation, and covert-action wording) — **MCP03** (Tool Poisoning).
- **Rules-bundle keyring separated from license key** so bundle signing rotates independently — **MCP04** (Software Supply Chain Attacks & Dependency Tampering).
- **Optional OTel `agent.threat.detection.*` attributes** — **MCP08**.
