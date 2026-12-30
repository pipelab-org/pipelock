# Containment and Enforcement

**Host Containment**:
A managed environment for tools that run under a separate account with restricted network access. **Filesystem Confinement** is a separate choice.
_Avoid_: automatic whole-host protection, filesystem confinement

**Sandbox**:
A restricted environment for a command and the processes it starts. Its **Launch Posture** describes which network and file restrictions took effect.
_Avoid_: host containment, unconditional full isolation

**Cooperative Launch**:
A way to start a command with proxy settings that programs can choose to follow. A program that ignores those settings can still connect directly unless another control restricts it.
_Avoid_: kernel-enforced containment, sandbox

**Operator**:
The person or account authorized to start registered tools under **Host Containment**. The administrator who sets it up can be someone else.
_Avoid_: proxy service account, managed tool account

**User Service**:
A service that systemd manages for one Linux user. Use `systemctl --user status pipelock` to check it from that account. Running `pipelock run` in a terminal does not install a service.
_Avoid_: system service, foreground process

**System Service**:
A service that systemd manages for the Linux host. It can run without anyone signed in. Use `systemctl status pipelock` to check it. Starting the service alone does not force programs to use the proxy.
_Avoid_: user service, whole-host coverage

**Network Namespace**:
An operating-system boundary with its own network view and connectivity.
_Avoid_: filesystem confinement, proxy setting

**Filesystem Confinement**:
Limits on which files a process can see, read or change. A private **Network Namespace** alone doesn't set these limits.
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
