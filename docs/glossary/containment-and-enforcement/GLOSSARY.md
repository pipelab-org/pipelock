# Containment and Enforcement

**Host Containment**:
A managed host boundary that restricts an agent's network access under supported conditions.
_Avoid_: automatic whole-host protection, filesystem confinement

**Sandbox**:
A launch boundary for an individual agent process with operating-system restrictions where available.
_Avoid_: host containment, unconditional full isolation

**Cooperative Launch**:
An agent launch arrangement that directs cooperating programs through a proxy without itself enforcing that path against programs that ignore it.
_Avoid_: kernel-enforced containment, sandbox

**Network Namespace**:
An operating-system boundary with its own network view and connectivity.
_Avoid_: filesystem confinement, proxy setting

**Filesystem Confinement**:
Restrictions on an agent's filesystem visibility or access within an applicable boundary.
_Avoid_: network containment, automatic protection of every host file

**Launch Posture**:
The reported restrictions and conditions associated with an agent launch.
_Avoid_: guaranteed future behavior, preflight alone

**Security Policy**:
A set of decisions and constraints governing activity at a security boundary.
_Avoid_: detection finding, bare bundle

**Verdict**:
The result of applying a security decision to a particular activity.
_Avoid_: observed outcome, benchmark score

**Enforcement**:
The application of a decision at a supported boundary, such as allowing or blocking activity.
_Avoid_: observation alone, universal coverage

**Kill Switch**:
An emergency control that denies traffic at applicable enforcement boundaries when active.
_Avoid_: complete host isolation, deletion of policy

**Trust Boundary**:
The boundary separating actors or components with different authority or assumptions.
_Avoid_: network boundary alone, proof of organizational independence
