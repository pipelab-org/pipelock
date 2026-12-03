# Rules, Fleet and Bench

**Core Scanner**:
The immutable built-in security checks that run before **Rule Bundle** extensions.
_Avoid_: bare "floor", standard tier, community rules

**Rule Bundle**:
A distributable collection of detection rules for the rules stack.
_Avoid_: bare "bundle", policy bundle

**Standard Rule Tier**:
A rule classification associated with standard detection patterns and their selected source. A tier declaration alone does not establish signer identity.
_Avoid_: core scanner, paid license

**Pipelock Standard Rule Bundle**:
The officially signed, reserved standard **Rule Bundle** eligible to replace compiled standard patterns on a surface where it supplies active rules.
_Avoid_: every standard-tier bundle, core scanner

**Community Rule Bundle**:
A **Rule Bundle** classified as community, including the official community collection or another operator-trusted collection.
_Avoid_: necessarily official, core scanner

**Pro Rule Tier**:
A rule classification whose current bundle loading does not itself require a paid license or dedicated pro signing key.
_Avoid_: automatic paid entitlement, proof of signer identity

**Policy Bundle**:
A distributable fleet policy artifact for applying policy to enrolled followers.
_Avoid_: bare "bundle", rule bundle, support bundle

**Support Bundle**:
A diagnostic archive collected for troubleshooting an installation, separate from detection rules or fleet policy.
_Avoid_: bare "bundle", rule bundle, policy bundle

**Conductor**:
The fleet coordination service for distributing policy and coordinating enrolled followers.
_Avoid_: individual proxy, benchmark runner

**Follower**:
An enrolled fleet member that receives applicable policy from a **Conductor**.
_Avoid_: independent signer by default, benchmark runner

**Follower Enrollment**:
The process by which a fleet member becomes a recognized **Follower**.
_Avoid_: caller enrollment, tool approval, benchmark registration

**Agent Egress Benchmark**:
A corpus and evaluation framework for measuring security tools against agent traffic scenarios.
_Avoid_: product-wide security guarantee, model intelligence test

**Benchmark Case**:
A defined scenario with an expected result in the **Agent Egress Benchmark**.
_Avoid_: production incident, benchmark score

**Benchmark Runner**:
An adapter that delivers **Benchmark Cases** to a security tool and records observed results.
_Avoid_: conductor follower, tool profile

**Applicability**:
The determination that a **Benchmark Case** is scoreable because exact delivery and a correlated verdict are established.
_Avoid_: capability tag, unsupported means not applicable
