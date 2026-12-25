# OWASP Agentic AI Threats & Mitigations: Pipelock Coverage

How Pipelock addresses the [OWASP Agentic AI Threats and Mitigations](https://genai.owasp.org/resource/agentic-ai-threats-and-mitigations/) framework (15 threats, published by the OWASP Agentic Security Initiative).

This is separate from the [OWASP Top 10 for Agentic Applications](owasp-mapping.md) (ASI01-ASI10). Both frameworks overlap but the Threats & Mitigations list is broader.

| Threat | Coverage | Status |
|--------|----------|--------|
| T1 Memory Poisoning | Strong | Shipped |
| T2 Tool Misuse | Strong | Shipped |
| T3 Privilege Compromise | Strong | Shipped |
| T4 Resource Overload | Partial | Shipped |
| T5 Cascading Hallucination Attacks | | Out of scope |
| T6 Intent Breaking & Goal Manipulation | Moderate | Shipped |
| T7 Misaligned & Deceptive Behaviors | Strong | Shipped |
| T8 Repudiation & Untraceability | Strong | Shipped |
| T9 Identity Spoofing & Impersonation | Partial | Shipped |
| T10 Overwhelming Human-in-the-Loop | Recognized gap | Roadmap |
| T11 Unexpected RCE and Code Attacks | Moderate | Shipped |
| T12 Agent Communication Poisoning | Strong | Shipped |
| T13 Rogue Agents in Multi-Agent Systems | Strong | Shipped |
| T14 Human Attacks on Multi-Agent Systems | Partial | Shipped |
| T15 Human Manipulation | | Out of scope |

---

## Covered Threats (8 checked on submission)

### T1: Memory Poisoning

**Threat:** Malicious data injected into agent memory corrupts future decisions. Poisoned workspace files, config, or context documents alter agent behavior long after the initial injection.

**Pipelock coverage:**

- **Workspace integrity monitoring:** `pipelock integrity init/check/update` tracks SHA256 hashes of all workspace files. Any modification, addition, or deletion is detected and reported.
- **Ed25519 signing:** manifests and files can be cryptographically signed. Tampered content fails verification.
- **Response scanning:** fetched content (a common source of memory/context data) is scanned for prompt injection before the agent sees it.

**Coverage: Strong.** Integrity monitoring catches file-level poisoning. Response scanning catches injection in fetched content.

**Roadmap:** Signed integrity manifests for multi-agent trust chains.

---

### T2: Tool Misuse

**Threat:** Agents misuse legitimate tools due to prompt injection, misalignment, or unsafe delegation. Tools get called with destructive parameters or chained in unexpected ways.

**Pipelock coverage:**

- **Fetch proxy as controlled tool:** in an enforced deployment, the agent's network access is routed through the proxy. Each mediated fetch traverses the ordered URL scanner pipeline.
- **MCP proxy:** `pipelock mcp proxy` wraps MCP servers and scans tool responses for injection payloads.
- **Tool description scanning:** `tools/list` responses are scanned for poisoned descriptions containing hidden instructions, file exfiltration directives, or cross-tool manipulation. Rug-pull detection tracks SHA256 hashes per session and alerts on mid-session changes.
- **Deterministic policy and operator overrides:** suspicious requests are blocked deterministically when the configured action and enforcement mode require blocking (matched MCP tool-policy rules configured with `warn` log the finding and forward the call); verified invocations can receive explicit operator session task grants or use opt-in deferred MCP policy.

**Coverage: Strong.** Controls the HTTP fetch tool, scans MCP responses for injection, scans MCP requests for DLP leaks and injection in tool arguments, and detects poisoned tool descriptions. Does not restrict shell/filesystem operations.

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
- **MCP proxy scanning:** tool results are scanned for injection payloads before the agent processes them, reducing the chance of code injection through tool responses.
- **Content extraction:** HTML is converted to clean text via go-readability, removing scripts and executable content from fetched pages.

**Coverage: Moderate.** Pipelock limits the blast radius of RCE by blocking exfiltration, but does not sandbox code execution itself.

**Roadmap:** For OS-level sandboxing, see [Anthropic srt](https://github.com/anthropic-experimental/sandbox-runtime).

---

### T12: Agent Communication Poisoning

**Threat:** False or malicious information injected into inter-agent communication channels. Poisoned tool responses redirect agent behavior.

**Pipelock coverage:**

- **MCP response scanning:** `pipelock mcp proxy` scans all JSON-RPC tool results for prompt injection patterns. Text is concatenated across content blocks, catching injection split across multiple blocks.
- **MCP input scanning:** client requests are also scanned for injection patterns and DLP leaks in tool arguments. Catches poisoned payloads being sent *to* tools, not just returned *from* them.
- **MCP tool scanning:** `tools/list` responses are scanned for poisoned descriptions. SHA256 baseline per session detects rug-pull definition changes.
- **Response scanning:** fetched web content is scanned with the same injection detector.
- **Configurable actions:** response scanning supports `block` (reject), `strip` (redact matched text), or `warn` (log and pass through); legacy `ask` is deprecated and fails closed as `block`. Input/tool scanning supports `block` or `warn`.

**Coverage: Strong.** MCP traffic is scanned bidirectionally (requests, responses, and tool definitions). HTTP channels are scanned for injection.

**Gap:** Regex-based detection can miss novel injection patterns. Future: classifier-based detection.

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

- **Per-domain rate limiting:** a sliding window limits how many counted requests per minute go to one site. Requests inside an uninspected HTTPS tunnel are not counted, and downloads inside an inspected one count only in strict mode.
- **Response size limits:** `max_response_mb` caps fetched content size.
- **Request timeouts:** configurable per-request timeout prevents hanging connections.

**Coverage: Partial.** Limits network-level resource consumption. Does not address CPU/memory exhaustion from agent compute.

### T6: Intent Breaking & Goal Manipulation

**Threat:** Attackers alter or redirect agent goals toward unintended actions.

**Coverage: Moderate.** Overlaps with T1/T12 (injection scanning). Response scanning catches explicit "ignore previous instructions" patterns. Does not detect subtle goal manipulation through carefully crafted context.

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

- **Strong (7):** T1, T2, T3, T7, T8, T12, T13
- **Moderate (2):** T6, T11
- **Partial (3):** T4, T9, T14
- **Not yet addressed (1):** T10
- **Out of scope (2):** T5, T15

The strongest coverage areas are egress filtering, DLP, audit logging, integrity monitoring, and MCP scanning. The primary gaps are in external deferred-resolver batching (T10), agent identity/authentication (T9), and semantic content analysis (T5/T6).

For coverage of the OWASP Top 10 for Agentic Applications (ASI01-ASI10), see [owasp-mapping.md](owasp-mapping.md). For a competitive feature comparison, see [comparison.md](comparison.md).
