# MCP and Tools

**MCP Proxy**:
A mediator of supported Model Context Protocol traffic between a client and an **MCP Upstream**.
_Avoid_: MCP server, all tool activity

**MCP Upstream**:
The configured server on the far side of an **MCP Proxy**.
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
