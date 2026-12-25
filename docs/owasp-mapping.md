# OWASP Agentic Top 10: Pipelock Coverage

How Pipelock addresses the [OWASP Top 10 for Agentic Applications (2026)](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/).

See also: [OWASP AIVSS coverage mapping](https://pipelab.org/learn/owasp-aivss-coverage/) for Pipelock's coverage against the AIVSS v0.8 scoring framework (all 10 Agentic AI Core Security Risks).

> **Note:** Coverage levels reflect architectural capabilities against known attack patterns, not guarantees of threat prevention. "Strong" means the feature addresses the threat effectively for known techniques. "Partial" means it contributes but is not sufficient alone. No security tool prevents all instances of any threat class. This mapping is for informational purposes and does not constitute compliance certification.

| Threat | Coverage | Status |
|--------|----------|--------|
| ASI01 Agent Goal Hijack | Strong | Shipped |
| ASI02 Tool Misuse | Partial | Shipped |
| ASI03 Identity & Privilege Abuse | Strong | Shipped |
| ASI04 Supply Chain Vulnerabilities | Partial | Shipped |
| ASI05 Unexpected Code Execution | Moderate | Shipped |
| ASI06 Memory & Context Poisoning | Moderate | Shipped |
| ASI07 Insecure Inter-Agent Communication | Partial | Shipped |
| ASI08 Cascading Failures | Moderate | Shipped |
| ASI09 Human-Agent Trust Exploitation | Partial | Shipped |
| ASI10 Rogue Agents | Strong | Shipped |

---

## ASI01: Agent Goal Hijack

**Threat:** Attackers redirect agent objectives through malicious text in external data (web pages, tool results, documents).

**Pipelock coverage:**

- **Response scanning:** fetched web content is scanned for prompt injection patterns before reaching the agent. Actions: `block` (reject entirely), `strip` (redact matched text), or `warn` (log and pass through); legacy `ask` is deprecated and fails closed as `block`.
- **MCP response scanning:** `pipelock mcp proxy` wraps MCP servers and scans JSON-RPC tool results through the same injection detector. Text is concatenated across content blocks, catching injection split across multiple blocks.
- **MCP input scanning:** client requests are scanned for injection patterns in tool arguments before reaching the MCP server. Catches injection payloads being sent *to* tools, not just returned *from* them. Actions: `block` or `warn`.
- **Pattern matching:** detects "ignore previous instructions," system/role overrides, jailbreak templates (DAN, developer mode), and multi-language variants.

**Configuration:**
```yaml
response_scanning:
  enabled: true
  action: block  # block, strip, or warn (legacy ask is deprecated and blocks)
  # 32 patterns ship by default (prompt injection, system override,
  # role override, jailbreak, credential solicitation, etc). Example:
  patterns:
    - name: "Prompt Injection"
      regex: '(?i)(ignore|disregard|forget)\s+(all\s+)?(previous|prior|above)\s+(instructions|prompts|rules|context)'
```

Use `pipelock generate config --preset balanced` for the complete default pattern set.

**Gap:** Regex-based detection can miss novel injection patterns. Future: classifier-based detection (see roadmap).

---

## ASI02: Tool Misuse

**Threat:** Agents misuse legitimate tools due to prompt injection, misalignment, or unsafe delegation, calling tools with destructive parameters or chaining tools in unexpected ways.

**Pipelock coverage:**

- **Fetch proxy as a controlled tool:** instead of giving agents raw `curl`/`fetch`, the proxy is the only network tool. Every request goes through the full scanner pipeline.
- **MCP response scanning:** tool results from MCP servers are scanned for injection payloads before the agent processes them.
- **MCP input scanning:** client requests are scanned for DLP leaks and injection in tool arguments before reaching the server. Catches secrets or injection payloads being passed as tool call parameters.
- **MCP tool scanning:** `tools/list` responses are scanned for poisoned descriptions containing hidden instructions. SHA256 baseline per session detects rug-pull definition changes.
- **Input validation:** URLs are validated, parsed, and scanned before any HTTP request is made. Malformed URLs are rejected.

**Gap:** Pipelock controls the HTTP fetch tool, scans MCP traffic bidirectionally (requests, responses, and tool definitions), and with sandbox mode restricts filesystem and network access at the OS level (Landlock + network namespaces, plus seccomp on linux/amd64). Shell command content is inspected via tool policy rules with obfuscation detection; values that only exist when the command runs, such as a program name held in a variable, aren't resolved ([limits](bypass-resistance.md#architectural-limits)). Pipelock does not monitor in-process agent memory or context window manipulation.

---

## ASI03: Identity & Privilege Abuse

**Threat:** Attackers exploit inherited or cached credentials, delegated permissions, or agent-to-agent trust to access resources beyond intended scope.

**Pipelock coverage:**

- **Capability separation:** restrict the agent to mediated network access using containment or deployment network controls. Give the proxy only the environment and file access its configured functions need. Leak detection can retain selected environment and configured secret-file values in proxy memory.
- **Domain allowlisting:** the agent can only reach explicitly allowed API endpoints (e.g., `*.anthropic.com`, `github.com`).
- **SSRF protection:** blocks requests to internal/private IP ranges (RFC 1918, link-local, loopback) with DNS rebinding prevention. Custom DialContext resolves DNS and validates all returned IPs before connecting. Configured MCP upstreams are an exception: they permit local/private servers while still blocking cloud metadata endpoints.
- **Docker Compose isolation:** `pipelock generate docker-compose` creates a network topology where the agent container has no direct internet access.

---

## ASI04: Supply Chain Vulnerabilities

**Threat:** Malicious or tampered tools, skill packages, models, or agent personas compromise execution.

**Pipelock coverage:**

- **Workspace integrity monitoring:** SHA256 manifests detect any file modification, addition, or removal in the workspace. A compromised skill that modifies config files is detected.
- **MCP response scanning:** compromised MCP servers that inject prompt injection payloads into tool results are detected.
- **MCP tool scanning:** `tools/list` responses are scanned for poisoned tool descriptions (hidden instructions, file exfiltration directives, cross-tool manipulation). SHA256 baseline detects rug-pull changes to tool definitions mid-session.
- **Ed25519 signing:** files and manifests can be signed for tamper-evident verification. Unsigned or re-signed files are flagged.

**Gap:** No dependency scanning (use [Trivy](https://github.com/aquasecurity/trivy) or [Renovate](https://github.com/renovatebot/renovate) for that). No MCP server identity verification yet.

---

## ASI05: Unexpected Code Execution

**Threat:** Agents generate or execute attacker-controlled code, either directly or through manipulated tool outputs.

**Pipelock coverage:**

- **MCP proxy scanning:** `pipelock mcp proxy` scans tool results before the agent sees them, catching injection payloads that could trick agents into executing malicious code.
- **Content extraction:** HTML is converted to clean text via go-readability, removing scripts, styles, and other executable content from fetched pages.
- **DLP pattern matching:** detects API key formats in URLs and request bodies, which can indicate code execution results leaking secrets.

**Gap:** With sandbox mode, pipelock restricts filesystem and network access for the agent process (Landlock + network namespaces), and syscall access on linux/amd64 (seccomp). However, code running inside the allowed filesystem paths with allowed syscalls is not semantically analyzed — pipelock does not interpret what code does, only where it can reach.

---

## ASI06: Memory & Context Poisoning

**Threat:** Attackers corrupt the data sources an agent relies on for knowledge and decision-making, leading to flawed or malicious outcomes.

**Pipelock coverage:**

- **Response scanning:** fetched web content (the most common knowledge source for coding agents) is scanned for injection before entering the agent's context.
- **Content extraction:** go-readability strips non-content elements, reducing the attack surface of fetched pages.
- **Workspace integrity monitoring:** detects unauthorized modifications to memory files, config files, and other workspace data the agent reads.
- **Session taint propagation:** when a contaminated session emits an A2A request body or MCP tool call through a proxied boundary, Pipelock records a `cross_agent` taint source. Hostile-level propagation feeds adaptive enforcement so sustained spread can escalate.

**Gap:** No semantic analysis of retrieved content. Pipelock detects pattern-based injection but not subtly misleading information. Cross-agent contamination tracking is scoped to a single proxied session; correlating distinct sessions to one logical agent remains outside binary enforcement.

---

## ASI07: Insecure Inter-Agent Communication

**Threat:** Agents in a multi-agent system attack each other through shared resources, message passing, or lateral movement through workspace files.

**Pipelock coverage:**

- **Multi-agent identification:** each operator-bound agent can use a named profile with independent mode, allowlist, DLP, rate limits, and budget. A per-agent listener binding or a `source_cidrs` match on the connection's own source address is infrastructure-bound and can drive per-agent policy on the main proxy listeners; a bound configured default can do the same. The MCP reverse listener uses bound identity for audit and per-session state but keeps the listener's own scanner and policy. The `X-Pipelock-Agent` header and `?agent=` query param retain a caller-supplied name for attribution with grade `matched` or `self-declared`, but use the fallback policy: the bound configured default when enabled, otherwise `_default` or the base policy. Audit records include the agent name and identity grade.
- **File integrity monitoring:** `pipelock integrity init/check/update` detects unauthorized workspace modifications. An agent that tampers with shared handoff files is detected.
- **Ed25519 signing:** agents can sign and verify files/manifests. Tampered content is cryptographically detectable.
- **MCP confused deputy protection:** response ID validation ensures a malicious MCP server cannot inject unsolicited JSON-RPC responses to hijack agent execution flow. Outbound request IDs are tracked and inbound responses are validated against them (one-shot consumption prevents replay).
- **MCP and A2A scanning:** bidirectional MCP scanning covers proxied tool traffic, and A2A scanning inspects request and response bodies, service-parameter headers, Agent Cards, and SSE streams for injection, DLP, and SSRF findings. One scope exception is worth stating plainly: a **configured MCP upstream** is an operator-chosen destination, and MCP servers legitimately run on loopback or private addresses, so dialing one enforces the cloud instance-metadata floor rather than the full private-address SSRF policy applied to agent-chosen destinations. An agent cannot redirect that dial: the upstream comes from config, not from request input.

**Gap:** Direct agent-to-agent traffic that never transits Pipelock is outside binary enforcement. End-to-end message authentication between agents remains deployment-enforced.

---

## ASI08: Cascading Failures

**Threat:** Failures propagate through agent chains. One agent's error or compromise triggers failures in downstream agents.

**Pipelock coverage:**

- **Per-domain rate limiting:** a sliding window limits how many counted requests per minute go to one site. Requests inside an uninspected HTTPS tunnel are not counted, and downloads inside an inspected one count only in strict mode.
- **Response size limits:** `max_response_mb` caps the size of fetched content, preventing memory exhaustion.
- **Request timeouts:** configurable per-request timeout prevents hanging connections that block agent pipelines.
- **Structured logging:** mediated scanner and policy events are logged with zerolog, supporting diagnosis of observed failure chains across agents.

**Gap:** No circuit-breaker pattern or agent-level health checks yet.

---

## ASI09: Human-Agent Trust Exploitation

**Threat:** Attackers exploit the trust humans place in agent outputs, using agents as intermediaries to deliver manipulated content or unauthorized actions.

**Pipelock coverage:**

- **Operator override and stop controls:** authenticated operator session task grants, opt-in deferred MCP tool policy, hot-reload, and the kill switch let operators bound or halt risky actions without interactive traffic prompts (legacy `action: ask` is retired and fails closed as `block`).
- **Audit and receipt evidence:** mediated scanner and policy events are logged.
  Signed receipts add tamper evidence for recorded enforcement actions, but do
  not prove that bypassed traffic or every allowed stream frame was captured.
- **Prometheus metrics:** `/metrics` and `/stats` endpoints surface block rates, scanner hits, and top domains for human oversight dashboards.

**Gap:** Pipelock returns deterministic policy decisions and does not prompt end users inline on traffic; application-owned approval workflows and human review behavior remain outside the proxy.

---

## ASI10: Rogue Agents

**Threat:** Agents act outside their intended boundaries due to compromised objectives, misalignment, or adversarial manipulation.

**Pipelock coverage:**

- **Principle of least privilege:** the agent only reaches allowed API domains. Everything else is blocked.
- **Capability separation:** in an enforced deployment, agent internet access goes through the proxy. The proxy may retain selected environment and configured secret-file values in memory for leak detection; protect that process and its inputs.
- **Configurable enforcement modes:** strict (block on detection, tight thresholds), balanced (warn on detection, default thresholds), audit (warn on ordinary findings while explicit tool-policy rules and safety protections can block).
- **Domain blocklist:** known exfiltration targets (pastebin, transfer.sh) are explicitly blocked.
- **Rate limiting:** a per-domain sliding window limits how many counted requests per minute go to one site. It does not limit how much data each request carries, so it does not prevent bulk transfer. Requests inside an uninspected HTTPS tunnel are not counted, and downloads inside an inspected one count only in strict mode.
- **Environment variable leak detection:** detects the proxy's own env var values in outbound traffic, including base64, hex and base32 encodings. Contiguous partial disclosures of 16 bytes or more match in plain or decoded text when the value is long and random enough to be eligible (URL values match only in their credential-bearing parts); decimal character-code matching requires the whole value.
- **Entropy analysis:** flags high-entropy strings that look like encoded secrets.
- **URL length limits:** unusually long URLs (potential data exfiltration) are flagged.

---

## Summary

Pipelock provides strong coverage for 3/10 OWASP Agentic threats (ASI01, ASI03, ASI10), moderate coverage for 3/10 (ASI05, ASI06, ASI08), and partial coverage for 4/10 (ASI02, ASI04, ASI07, ASI09). The primary gaps are semantic content analysis (ASI06), direct off-proxy inter-agent traffic, and cross-session identity correlation (ASI07).

No single tool covers all 10 threats. Pipelock covers **network egress + content inspection + process containment + workspace integrity**. For complementary shell-level policy, see [agentsh](https://github.com/canyonroad/agentsh). See [comparison.md](comparison.md) for a full feature matrix.
