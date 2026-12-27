# Proxy and Scanner

**Agent Firewall**:
A security boundary that mediates supported agent traffic and applies security policy to it.
_Avoid_: universal agent protection, whole-host firewall

**Mediated Traffic**:
Agent traffic that crosses a supported **Agent Firewall** boundary.
_Avoid_: all agent traffic, guaranteed complete coverage

**Forward Proxy**:
A mediator between a client and destinations chosen by that client.
_Avoid_: reverse proxy, fetch mode

**Reverse Proxy**:
A mediator between a client and a configured upstream service.
_Avoid_: forward proxy, destination chosen by the agent

**Fetch Mode**:
A mediated retrieval path for requested web content.
_Avoid_: every proxied request, forward proxy

**Scanner**:
A set of security checks for supported requests, responses, or tool traffic.
_Avoid_: guaranteed detection, policy verdict

**Data Loss Prevention**:
Detection of sensitive data in inspected content, including secrets and credentials.
_Avoid_: proven exfiltration, redaction

**Secret Exfiltration**:
The unauthorized transfer of secrets across a trust boundary.
_Avoid_: detection alone, any outbound request

**Server-Side Request Forgery**:
An attempt to cause a service to request a destination the requester should not reach.
_Avoid_: every private upstream, ordinary browsing

**Prompt Injection**:
An attack in which untrusted content attempts to redirect an agent's instructions or behavior. It names the threat itself, not a pattern match or heuristic alert.
_Avoid_: prompt-injection wording check, wording match, authorized user instruction, proof of agent compliance

**Prompt-Injection Wording Check**:
A heuristic text check that looks for phrasing associated with **Prompt Injection** in inspected content. A match proves only that the configured wording appeared in the text, not that the content is an attack or that the agent will obey it. Pipelock's built-in ones run only when the config asks for them; an operator's own patterns run while response scanning is on, unless `prompt_injection_detection.enabled: false` turns all of them off.
_Avoid_: prompt injection (when referring to the check or its alert), guaranteed injection detection, proven attack

**Phrase-Only Signal**:
A finding produced solely by matching words or text patterns without independent structural, cryptographic, or policy proof. A **Phrase-Only Signal** is suspicion rather than a verified security fact and must not restrict unrelated later actions on its own.
_Avoid_: confirmed attack, tampering proof, tool poisoning proof

**Redaction**:
The replacement of sensitive material in supported content with a placeholder.
_Avoid_: blocking, detection alone

**Possible Card Number**:
A digit sequence that matches payment-card length and checksum rules without surrounding context proving it is a real payment card. It reports a plausible card-like pattern rather than a confirmed credential or cardholder record.
_Avoid_: confirmed credit card, stolen card, verified PAN (for bare digit-only matches)

**Looks-Random (Entropy) Suspicion**:
A statistical heuristic flagging a high-entropy string whose character distribution resembles a generated secret or opaque payload. It proves only that the characters appear statistically random, not that the value is a credential or sensitive data.
_Avoid_: confirmed secret, proven credential leak, high-entropy secret

**Canary Token**:
A deliberately placed value whose appearance in observed traffic signals possible exposure.
_Avoid_: signing key, ordinary credential

**Data Budget**:
A limit on the amount of data allowed through a monitored path.
_Avoid_: rate limit, billing budget

**Rate Limit**:
A limit on the frequency of requests within a defined scope.
_Avoid_: data budget, traffic completeness
