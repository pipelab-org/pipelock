# MCP and Tools

**MCP Server**:
A program that provides tools, resources or prompts to a client over the Model Context Protocol. It can have its own file and network permissions.
_Avoid_: MCP proxy, client

**MCP Gateway**:
A service that routes a client's requests to one or more **MCP Servers**. When a gateway is the **MCP Upstream**, the client's connection and the gateway's outgoing connections are separate.
_Avoid_: host containment, forward proxy

**MCP Proxy**:
A mediator for messages between a client and an **MCP Upstream**. Its checks cover the messages that pass through it.
_Avoid_: MCP server, all tool activity

**MCP Upstream**:
The **MCP Server** or **MCP Gateway** that receives requests from an **MCP Proxy**.
_Avoid_: agent-selected web destination, MCP client

**Tool Definition**:
The description and interface by which a tool is presented to an agent.
_Avoid_: tool call, tool result

**Tool Call**:
An agent's request to invoke a tool with arguments.
_Avoid_: tool definition, tool result

**Tool Poisoning**:
Malicious content in a **Tool Definition** intended to influence an agent.
_Avoid_: every tool change, tool policy

**Dangerous Capability**:
A **Tool Definition** whose description says the tool runs local files, scripts, or shell commands. The description is prose about the tool, so it is a **Phrase-Only Signal** at most and no longer a finding when a definition is first seen; whether the tool may be called belongs to **Tool Policy** and containment. Only a **Tool Drift** that newly introduces such wording still counts, because the verified change is the evidence.
_Avoid_: tool poisoning, proven tampering, unauthorized execution

**Verified Integrity**:
A check backed by cryptographic digests, signatures, or structural comparison against a recorded reference, such as **Tool Drift** against a **Tool Baseline**, signed provenance, or Unicode confusable-name collision. Unlike a **Phrase-Only Signal**, **Verified Integrity** proves an observable structural or byte-level fact independently of prose wording.
_Avoid_: phrase match, heuristic suspicion, wording check

**Tool Baseline**:
A recorded **Tool Definition** used as a reference for later comparison.
_Avoid_: approval of every future change, tool result

**Tool Drift**:
An observed change in a **Tool Definition** relative to its **Tool Baseline**. Drift alone does not establish malicious intent.
_Avoid_: proven attack, rug pull

**Rug Pull**:
Malicious **Tool Drift** introduced after a tool has been approved or access granted.
_Avoid_: benign tool drift, any definition change

**Tool Policy**:
A set of rules governing permitted **Tool Calls**.
_Avoid_: tool poisoning detection, rule bundle

**Tool Chain**:
A sequence of tool activity considered together for a security decision.
_Avoid_: single tool call, receipt chain

**Taint**:
A session-level classification, derived from untrusted content the agent has observed, that can affect later protected-action decisions depending on policy.
_Avoid_: per-datum label, permanent data classification, proof of compromise

**Verified Caller**:
A caller identity established at an applicable authenticated boundary.
_Avoid_: self-declared identity, human identity

**Caller Enrollment**:
The admission of exact **Verified Caller** identities at an authenticated MCP door boundary.
_Avoid_: follower enrollment, tool approval
