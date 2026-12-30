# Pipelock Glossary Map

Start with the [connection and launch guide](../guides/transport-modes.md#which-process-makes-the-request) to see how setup, proxy placement and tool launches fit together. Each glossary defines the terms. The linked guides explain how to configure and check them.

## Contexts

| Context | When to read | Authoritative docs |
| --- | --- | --- |
| [Proxy and Scanner](proxy-and-scanner/GLOSSARY.md) | Mediated HTTP, WebSocket, DLP, SSRF, TLS interception, browser shield, or redaction. | [Transport modes](../guides/transport-modes.md), [Redaction](../guides/redaction.md), [Capability manifest](../security/capability-manifest.json) |
| [MCP and Tools](mcp-and-tools/GLOSSARY.md) | MCP servers, gateways, message checks, tool scanning, tool drift, taint, or authenticated MCP doors. | [Transport modes](../guides/transport-modes.md), [Configuration](../configuration.md), [OWASP MCP Top 10](../compliance/owasp-mcp-top10.md) |
| [Receipts and Evidence](receipts-and-evidence/GLOSSARY.md) | Action receipts, flight recorder, hash chains, anchors, verifiers, or AEL boundaries. | [Evidence overview](../evidence/README.md), [Receipt versioning](../receipts/versioning.md), [Receipt verification](../guides/receipt-verification.md), [Receipt v3 spec](../specs/receipt-v3.md) |
| [Containment and Enforcement](containment-and-enforcement/GLOSSARY.md) | Personal and system proxies, host containment, sandboxing, cooperative launch, file access, kill switch, or adaptive enforcement. | [Containment](../contain-cli.md), [Sandbox](../guides/sandbox.md), [Capability manifest](../security/capability-manifest.json), [Configuration](../configuration.md) |
| [Rules, Fleet and Bench](rules-fleet-and-bench/GLOSSARY.md) | Detection tiers, rule bundles, Conductor policy bundles, followers, or benchmark boundaries. | [Rules contract](../rules.md), [Conductor guide](../guides/conductor.md), [Agent Egress Bench glossary](https://github.com/pipelab-org/agent-egress-bench/blob/main/docs/GLOSSARY.md), [Agent Evidence Levels spec](https://github.com/pipelab-org/agent-evidence-levels/blob/main/SPEC.md) |

## Cross-cutting rules

- Specific contracts take precedence over glossary summaries. Agent Egress Bench owns its case, applicability, and scoring rules; Agent Evidence Levels owns its grading and independence requirements; [capability-manifest.json](../security/capability-manifest.json) owns capability and license qualifications.
- Never use bare "bundle" when the type is ambiguous. Pipelock docs distinguish seven senses: rule bundle (detection rules), policy bundle (fleet policy), support bundle (diagnostics), CA bundle (certificate authorities), evidence bundle, anchor bundle, and attestation bundle.
- Tool drift is an observed definition change; a rug pull is a malicious post-approval change.
- Separate attacks from heuristics: **Prompt Injection** names the attack, while **Prompt-Injection Wording Check** names the heuristic. A **Phrase-Only Signal**, **Possible Card Number**, or **Looks-Random (Entropy) Suspicion** reports what was observed, not proven malicious intent or confirmed secrets.
- Receipt integrity does not establish completeness, and a signature alone does not confer an AEL grade.
- [Receipt v3](../receipts/versioning.md#receipt-v3) is opt-in in Pipelock 3.9.0 and later. With no [format setting](../configuration.md#flight-recorder-v21), a new directory starts with ActionReceipt v1 and EvidenceReceipt v2 (`legacy`). A directory already using v3 keeps that format.
- Check which proxy handled the request. After [managed setup](../contain-cli.md#pipelock-contain-install), earlier downloads can have receipts in the personal recorder even when both proxies use the same signing key.
- Prose first mentions and headlines describing signed action receipts should qualify them as mediator-signed or agent-external (the shipped capability title "Signed action receipts" is retained as a stable label). The artifact name remains Action Receipt.
