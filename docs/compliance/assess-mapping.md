# Assess Mapping: Pipelock vs Industry & Regulatory Frameworks

This document maps Pipelock's runtime security controls to the frameworks the `pipelock assess` command produces evidence against. It is intended for procurement, audit, and buyer-side review.

**Scope.** Pipelock is an open-source agent firewall. It mediates HTTP, WebSocket, MCP, and tool-execution traffic at the deployment boundary. It does not cover model training, organizational policy, workforce administration, or contractual instruments (BAAs, DPIAs). Where a control depends on those, the mapping says so.

**Disclaimer.** This document maps Pipelock's features against framework requirements for informational purposes. It does not constitute legal advice or guarantee regulatory compliance. Each organization must evaluate its own obligations with qualified counsel.

**Evidence source.** Run `pipelock assess` against your deployment to produce a signed, scored evidence bundle. The bundle's compliance annex reports the same control mappings documented here. The status of each control (`covered` / `partial` / `not_covered`) reflects what Pipelock as a product supports, not whether the specific feature is enabled in your `pipelock.yaml`; the surrounding `Config Posture` section grades the per-deployment configuration separately. Per-control runtime gating (downgrading a control's status when its underlying feature is disabled) is tracked as a follow-up.

## Framework set

`pipelock assess` produces evidence for these seven frameworks, in the order they render in the report:

| # | Framework | Purpose | Detailed mapping |
|---|-----------|---------|------------------|
| 1 | OWASP MCP Top 10 | MCP-specific attack patterns and mitigations | [owasp-mcp-top10.md](owasp-mcp-top10.md) |
| 2 | OWASP Agentic Top 10 | Agent-level attack patterns and mitigations | (mapping in source: `internal/report/compliance/owasp_agentic.go`) |
| 3 | MITRE ATLAS | Adversarial ML attack technique taxonomy | (mapping in source: `internal/report/compliance/atlas.go`) |
| 4 | EU AI Act | EU regulatory requirements for high-risk AI systems | [eu-ai-act-mapping.md](eu-ai-act-mapping.md) |
| 5 | NIST AI RMF | NIST AI Risk Management Framework 1.0 + GenAI Profile | (mapping in source: `internal/report/compliance/nist_ai_rmf.go`) |
| 6 | HIPAA Security Rule | 45 CFR 164 technical + administrative safeguards | (mapping in source: `internal/report/compliance/hipaa.go`) |
| 7 | SOC 2 Trust Services Criteria | AICPA TSC for security, availability, confidentiality, integrity, privacy | (mapping in source: `internal/report/compliance/soc2.go`) |

Mappings ship inside the binary. A `pipelock assess` run produces both a summary count per framework (`N/M covered`) and a per-control annex with the specific Pipelock features that supply the evidence.

## What "covered" means here

Each control in each framework maps to one of three statuses:

- **covered.** The Pipelock feature directly implements the requirement with binary-enforced behavior. The evidence appears in the proxy's audit log and (when enabled) the flight recorder.
- **partial.** The Pipelock feature contributes to the requirement but does not satisfy it alone. Other controls (deployment, policy, third-party tooling) are required to complete the safeguard.
- **not_covered.** The control is organizational, contractual, or outside the network/tool-execution boundary. The mapping documents the limitation rather than claim implicit coverage.

Statuses are static per mapping version and come from the source mapping files. Use the Config Posture section to review deployment settings.

## NIST AI RMF (added 2026-05)

The mapping covers five core functions (Govern, Map, Measure, Manage) plus a Generative AI overlay derived from NIST AI 600-1 (Data Privacy, Information Integrity, Provenance, Harmful Bias).

- **Covered:** Measure, Manage, GenAI Data Privacy
- **Partial:** Govern, Map, GenAI Information Integrity, GenAI Provenance
- **Not covered:** GenAI Harmful Bias (belongs upstream of network mediation)

The Govern and Map functions are partial by design: Pipelock supplies the operational artifacts (audit emissions, signed attestations, discovery output) that a risk-management program records against AI RMF outcomes, but the governance roles, RACI, and policy-approval workflow live with the operator.

## HIPAA Security Rule (added 2026-05)

The mapping covers the Technical Safeguards (164.312) that Pipelock can mediate plus selected Administrative Safeguards (164.308) it touches through evidence emission.

- **Covered:** Access Control (164.312(a)), Audit Controls (164.312(b)), Integrity (164.312(c))
- **Partial:** Person or Entity Authentication (164.312(d)), Transmission Security (164.312(e)), ePHI Disclosure Prevention, Contingency Plan (164.308(a)(7))
- **Not covered:** Business Associate Agreement, Workforce Security (164.308(a)(3))

The not-covered entries are intentional: BAA execution and workforce procedures are organizational instruments, not network controls. A buyer should treat them as honest scope, not unfilled stubs.

## Procurement use

For procurement and security questionnaires:

1. Run `pipelock assess init --config pipelock.yaml` against the deployment under review. Pass the directory it prints to `pipelock assess run <run-dir>`, then to `pipelock assess finalize <run-dir> --attestation --badge`.
2. Share the produced `assessment.json` (Assess license) or `summary.json` (without one) along with this document.
3. For per-framework `covered / partial / not_covered` counts, use the `compliance` array in `attestation.json` (Assess license) or `summary.json` (without one). They come from the shipped mappings. The array in `assessment.json` lists each control instead.
4. With the Assess feature, the detached attestation (`attestation.json` + `.sig`) supplies cryptographic provenance for the report, signed with the operator's Ed25519 key. Verify with `pipelock assess verify-attestation <run-dir>`.

## Discovery and assessment scoring

`pipelock assess run` collects MCP discovery directly; assessment scoring doesn't use the posture capsule's `strict` or `enterprise` policy. File-only discovery now reports wrappers as `unconfirmed`, because configuration files can't establish what a client launched. Previously protected entries receive 50% MCP Protection credit, the same as `unknown`, instead of 100%. Unprotected entries receive 0%. Each client parse error adds a zero-credit entry to the denominator. With only unconfirmed entries and no parse errors, the MCP Protection section scores 50 out of 100, which can also reduce the weighted overall score. The scoring weights and grade caps haven't changed.

Unconfirmed entries produce findings asking the operator to verify effective project, profile, plugin, and launch settings. Wrapping fixes unprotected configured commands but can't confirm a launch. Launch-evidence confirmation is planned.

Consumers of `assessment.json` must handle `sources.discover.servers[].protection_state: "unconfirmed"` and `sources.discover.summary.unconfirmed`. Free `summary.json` exposes the count as `server_counts.unconfirmed` without server names. These entries are excluded from protected counts. This inventory evidence doesn't verify runtime MCP coverage; see [discovery coverage and migration](../cli/discover.md#consumer-migration).

## Limitations to disclose

When sharing an assessment bundle as evidence:

- Pipelock attests its own mediation, not the model's training data lineage. Upstream model provenance is out of scope for every framework above.
- The `pipelock assess` evidence bundle is signed at finalize time. The manifest itself is unsigned at `assess run` time; under threat models where `assess run` and `assess finalize` run under different principals, sign the run directory out of band between the two steps.
- Free-tier summaries redact MCP server names and are signed on the same terms as the paid report. The paid-tier assessment includes full server identity for the operator's own consumption. If that detail should not leave the organization, redact a COPY and share that: `pipelock assess verify` hashes the artifacts the manifest lists, so editing any one of those makes the bundle fail its own verification.

## Updating mappings

Mappings are versioned per framework via `MappingVersion`. Increment when a control's status or feature list changes. Backward-compatible additions (a new control) keep the same `MappingVersion`; status downgrades or feature removals require a bump.

To add a framework: create `internal/report/compliance/<framework>.go` returning a `Framework` value, append it to `Catalog()` in `coverage.go` in topical order, add structural-invariant tests, and document the framework in this file.
