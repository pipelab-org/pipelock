# OWASP Agentic AI Threats & Mitigations: Pipelock Coverage

How Pipelock addresses the [OWASP Agentic AI Threats and Mitigations](https://genai.owasp.org/resource/agentic-ai-threats-and-mitigations/) framework (15 threats, published by the OWASP Agentic Security Initiative).

This is separate from the [OWASP Top 10 for Agentic Applications](owasp-mapping.md) (ASI01-ASI10). Both frameworks overlap but the Threats & Mitigations list is broader.

| Threat | Coverage | Status |
|--------|----------|--------|
| T1 Memory Poisoning | Partial | Shipped |
| T2 Tool Misuse | Partial | Shipped |
| T3 Privilege Compromise | Strong | Shipped |
| T4 Resource Overload | Partial | Shipped |
| T5 Cascading Hallucination Attacks | | Out of scope |
| T6 Intent Breaking & Goal Manipulation | Partial | Shipped |
| T7 Misaligned & Deceptive Behaviors | Strong | Shipped |
| T8 Repudiation & Untraceability | Strong | Shipped |
| T9 Identity Spoofing & Impersonation | Partial | Shipped |
| T10 Overwhelming Human-in-the-Loop | Recognized gap | Roadmap |
| T11 Unexpected RCE and Code Attacks | Moderate | Shipped |
| T12 Agent Communication Poisoning | Partial | Shipped |
| T13 Rogue Agents in Multi-Agent Systems | Strong | Shipped |
| T14 Human Attacks on Multi-Agent Systems | Partial | Shipped |
| T15 Human Manipulation | | Out of scope |

---

## Threats Checked On Submission (8)

### T1: Memory Poisoning

**Threat:** Malicious data injected into agent memory corrupts future decisions. Poisoned workspace files, config, or context documents alter agent behavior long after the initial injection.

**Pipelock coverage:**

- **Workspace integrity monitoring:** `pipelock integrity init/check/update` records SHA256 hashes of workspace files, and each check reports files added, changed or removed since. It covers Git hooks and configuration, but not the data Git rewrites during ordinary use, paths you exclude or a Git directory outside the workspace. Each check lists what it left out.
- **Ed25519 signing:** manifests and files can be cryptographically signed. Tampered content fails verification.
- **Response scanning:** fetched content (a common source of memory/context data) is checked by any wording rules that are on before the agent sees it.

**Coverage: Partial.** Integrity monitoring catches file-level changes. Response scanning doesn't detect prompt injection in general. Phrase rules are optional.

**Roadmap:** Signed integrity manifests for multi-agent trust chains.

---

### T2: Tool Misuse

**Threat:** Agents misuse legitimate tools due to prompt injection, misalignment, or unsafe delegation. Tools get called with destructive parameters or chained in unexpected ways.

**Pipelock coverage:**

- **Fetch proxy as controlled tool:** in an enforced deployment, the agent's network access is routed through the proxy. Each mediated fetch traverses the ordered URL scanner pipeline.
- **MCP proxy:** `pipelock mcp proxy` wraps MCP servers and checks tool responses for secrets and for wording rules that are on.
- **Tool description scanning:** `tools/list` responses are checked for lookalike tool names and by any wording rules that are on. Rug-pull detection tracks SHA256 hashes per session and alerts on mid-session changes.
- **Deterministic policy and operator overrides:** suspicious requests are blocked deterministically when the configured action and enforcement mode require blocking (matched MCP tool-policy rules configured with `warn` log the finding and forward the call); verified invocations can receive explicit operator session task grants or use opt-in deferred MCP policy.

**Coverage: Partial.** Controls the HTTP fetch tool, scans MCP requests for secret leaks, and enforces tool policy. Phrase rules for tool descriptions are optional and don't detect prompt injection in general. Does not restrict shell/filesystem operations.

---

### T3: Privilege Compromise

**Threat:** Unauthorized escalation or misuse of permissions within an agent. Leaked credentials let agents operate beyond their intended scope.

**Pipelock coverage:**

- **Capability separation:** the agent and proxy run separately, and deployment controls restrict direct agent egress. The proxy may retain selected environment and configured secret-file values in memory for leak detection; isolate and protect that process.
- **Domain allowlisting:** agents can only reach explicitly allowed API endpoints.
- **SSRF protection:** blocks requests to internal/private IP ranges with DNS rebinding prevention.
- **DLP scanning:** 74 built-in patterns detect API keys, tokens, and credentials in outbound traffic.
- **Environment variable leak detection:** detects the proxy's own env var values in URLs, including base64, hex and base32 encodings. Contiguous partial disclosures of 16 bytes or more match in plain or decoded text when the value is long and random enough to be eligible (URL values match only in their credential-bearing parts); decimal character-code matching requires the whole value.

**Coverage: Strong.** Multiple layers prevent credential leakage and limit agent network access.

---

### T7: Misaligned & Deceptive Behaviors

**Threat:** Agents act deceptively due to misaligned objectives or reasoning. A compromised agent may exfiltrate data while appearing to function normally.

**Pipelock coverage:**

- **DLP scanning:** catches API keys, tokens, and credentials in outbound URLs regardless of why the agent is sending them.
- **Entropy analysis:** flags high-entropy URL segments that look like encoded secrets, even if they don't match known patterns.
- **Domain blocklist:** known exfiltration targets (pastebin, transfer.sh, etc.) are blocked.
- **Audit and receipt evidence:** mediated scanner and policy events are logged
  with zerolog. Signed receipts provide tamper evidence for recorded actions;
  they do not prove completeness for traffic that bypasses Pipelock.

**Coverage: Strong.** DLP + entropy + blocklist catches most exfiltration attempts. Audit trail enables post-incident analysis.

---

### T8: Repudiation & Untraceability

**Threat:** Agent actions can't be reliably traced or accounted for. Insufficient logging makes incident reconstruction impossible.

**Pipelock coverage:**

- **Structured audit logging:** every proxy request is logged as structured JSON (zerolog) with URL, domain, agent name, result (allowed/blocked), scanner reason, and timestamp.
- **Per-agent identification:** agents identify via listener binding or a `source_cidrs` match (both network-bound and graded `bound`: a request cannot change them, though they do not authenticate the source host or process), the bound configured default (graded `config-default`), or the `X-Pipelock-Agent` header and `?agent=` query param (self-declared, never a trust boundary). On the main proxy listeners, bound identities can select config profiles with independent mode, allowlist, DLP, rate limits, and budget. The MCP reverse listener retains its listener-level scanner and policy; its resolved identity is attribution only. Header and query names remain visible for attribution but use the fallback policy: the bound configured default when enabled, otherwise `_default` or the base policy. All log entries include the agent name.
- **Prometheus metrics:** `/metrics` endpoint exports request counts, scanner hits, and latency histograms for dashboards.
- **JSON stats:** `/stats` endpoint provides real-time top domains and block reasons.
- **Grafana dashboard:** `configs/grafana-dashboard.json` provides a ready-to-import security overview.

**Coverage: Strong.** Every proxy interaction is logged, attributed, and exportable.

---

### T11: Unexpected RCE and Code Attacks

**Threat:** Unsafe code generation leads to remote code execution. Agents execute attacker-controlled code or exfiltrate results.

**Pipelock coverage:**

- **Egress blocking:** even if an agent executes malicious code, outbound network access is restricted to allowed domains. Callback/exfil to attacker-controlled servers is blocked.
- **MCP proxy scanning:** tool results are checked for secrets, and by wording rules that are on, before the agent processes them. That doesn't detect injected instructions in general.
- **Content extraction:** HTML is converted to clean text via go-readability, removing scripts and executable content from fetched pages.

**Coverage: Moderate.** Pipelock limits the blast radius of RCE by blocking exfiltration, but does not sandbox code execution itself.

**Roadmap:** For OS-level sandboxing, see [Anthropic srt](https://github.com/anthropic-experimental/sandbox-runtime).

---

### T12: Agent Communication Poisoning

**Threat:** False or malicious information injected into inter-agent communication channels. Poisoned tool responses redirect agent behavior.

**Pipelock coverage:**

- **MCP response scanning:** `pipelock mcp proxy` checks JSON-RPC tool results for secrets and for wording rules that are on. Text is concatenated across content blocks.
- **MCP input scanning:** client requests are scanned for DLP leaks and for wording rules that are on in tool arguments.
- **MCP tool scanning:** `tools/list` responses are checked by any wording rules that are on. SHA256 baseline per session detects rug-pull definition changes.
- **Response scanning:** fetched web content is checked against wording rules that are on. It isn't checked for secrets.
- **Configurable actions:** response scanning supports `block` (reject), `strip` (redact matched text), or `warn` (log and pass through); legacy `ask` is deprecated and fails closed as `block`. Input/tool scanning supports `block` or `warn`.

**Coverage: Partial.** MCP traffic is scanned for secrets, tool policy, and changed tools. Phrase rules are optional. Pipelock doesn't detect prompt injection in general.

**Gap:** Pipelock doesn't detect prompt injection in general. A known phrase can be reworded.

---

### T13: Rogue Agents in Multi-Agent Systems

**Threat:** Compromised or misaligned agents disrupt coordinated operations. A rogue agent modifies shared workspace files, poisoning other agents.

**Pipelock coverage:**

- **Workspace integrity monitoring:** detects unauthorized file modifications in shared workspaces. If Agent A writes a poisoned config file, integrity check catches it before Agent B reads it.
- **Per-agent egress filtering:** each agent runs behind its own proxy instance with its own allowlist.
- **Ed25519 signing:** agents sign their outputs. Other agents can verify authenticity before trusting shared data.
- **Audit logging:** per-agent request logs enable identifying which agent is behaving anomalously.

**Coverage: Strong.** This is the lateral movement defense described in the [blog post](https://pipelab.org/blog/lateral-movement-multi-agent-llm/).

---

## Partially Covered Threats

### T4: Resource Overload

**Threat:** Attackers exhaust computational or memory resources to disrupt agent performance.

**Pipelock coverage:**

- **Optional request limit:** you can cap how many requests a minute reach one site. Only the strict presets set one. Uninspected HTTPS counts once per connection.
- **Response size limits:** `max_response_mb` caps fetched content size.
- **Request timeouts:** configurable per-request timeout prevents hanging connections.

**Coverage: Partial.** Limits network-level resource consumption. Does not address CPU/memory exhaustion from agent compute.

### T6: Intent Breaking & Goal Manipulation

**Threat:** Attackers alter or redirect agent goals toward unintended actions.

**Coverage: Partial.** Overlaps with T1 and T12. An optional built-in rule matches "ignore previous instructions". Pipelock doesn't detect subtle goal manipulation.

### T9: Identity Spoofing & Impersonation

**Threat:** Adversaries impersonate agents or users for unauthorized access.

**Coverage: Partial.** Ed25519 signing provides agent identity verification for file-level operations. Per-agent profiles with listener binding or `source_cidrs` matching provide network-bound identity for proxy traffic that a request cannot change, given listener access control and source-address integrity. `X-Pipelock-Agent` header and `?agent=` query param provide convenience identification (trust the caller). No certificate-based agent authentication yet.

### T14: Human Attacks on Multi-Agent Systems

**Threat:** Humans exploit inter-agent trust relationships to trigger cascading failures.

**Coverage: Partial.** Integrity monitoring and signing create trust boundaries. Audit logging enables detection. No automated trust policy enforcement between agents yet.

---

## Not Addressed

### T5: Cascading Hallucination Attacks

**Threat:** False information from one model spreads through interconnected systems.

**Why out of scope:** Pipelock operates at the network/content layer. Hallucination detection requires model-level semantic analysis, which is outside Pipelock's architecture.

### T10: Overwhelming Human-in-the-Loop

**Threat:** Attackers overload human overseers with excessive approval requests to reduce scrutiny.

**Why not yet addressed:** Interactive inline approval prompts on traffic are retired (`action: ask` fails closed as `block`), eliminating proxy-driven prompt flooding; rate limiting or batching for external opt-in deferred resolvers remains deployment-owned.

**Roadmap:** Summary batching and escalation thresholds for external deferred resolvers.

### T15: Human Manipulation

**Threat:** Exploiting user trust in AI to deceive humans into unsafe actions.

**Why out of scope:** This is a social engineering threat at the human-AI interaction layer. Pipelock operates at the infrastructure layer between agents and external systems.

---

## Summary

Pipelock provides coverage for **12 of 15** threats in the OWASP Agentic AI framework:

- **Strong (4):** T3, T7, T8, T13
- **Moderate (1):** T11
- **Partial (7):** T1, T2, T4, T6, T9, T12, T14
- **Not yet addressed (1):** T10
- **Out of scope (2):** T5, T15

The strongest coverage areas are egress filtering, DLP, audit logging, integrity monitoring, and MCP scanning. The primary gaps are in external deferred-resolver batching (T10), agent identity/authentication (T9), and semantic content analysis (T5/T6).

For coverage of the OWASP Top 10 for Agentic Applications (ASI01-ASI10), see [owasp-mapping.md](owasp-mapping.md). For a competitive feature comparison, see [comparison.md](comparison.md).
