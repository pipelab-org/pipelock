# Receipts and Evidence

Pipelock emits mediator-signed action receipts from outside the agent trust boundary.

**Action Receipt**:
A mediator-signed record of a supported action or security decision. It is evidence of what its signer recorded, not proof that every action was recorded.
_Avoid_: complete audit trail, AEL grade

**ActionReceipt v1**:
The default **Action Receipt** format for a mediated decision, including its verdict and context. **Receipt v3** is its opt-in format, available in Pipelock 3.9.0 and later (note: the config selector for v1/v2 still uses the literal value `legacy`).
_Avoid_: deprecated format, receipt v3, evidence receipt v2

**EvidenceReceipt v2**:
A typed evidence format for contract lifecycle, shadow, drift, and contract-aware decisions.
_Avoid_: action receipt v1, receipt v3

**Receipt v3**:
An opt-in format, available in Pipelock 3.9.0 and later,  for signed statements about mediated decisions in a linked stream. Its records can represent stages of a decision and its outcome.
_Avoid_: default receipt format, released format

**Flight Recorder**:
The configured evidence recording facility for supported Pipelock activity.
_Avoid_: proof of complete activity, independent witness

**Hash Chain**:
An ordered sequence of records in which each record commits to its predecessor.
_Avoid_: proof of completeness, external anchor

**Checkpoint**:
A periodic record of **Hash Chain** state that can be signed.
_Avoid_: guarantee of a complete history, external anchor

**Transcript Root**:
The hash of the final receipt in a verified writer chain, identifying that chain's presented end. The **Flight Recorder** also writes this value as a sealing entry on clean shutdown; without that entry, the recorder seal is absent, though a legacy chain's end can still be proven against an independently supplied expected head.
_Avoid_: proof of all activity, automatically independent witness

**Anchor**:
A commitment to a chain head held by an anchor service or backend. Its evidentiary strength depends on the backend and trust arrangement.
_Avoid_: automatic proof of complete activity, independent witness by default

**Pinned Verification**:
Verification against an expected signer key or trusted roster supplied independently of the evidence.
_Avoid_: self-consistency alone, proof of signer honesty

**Evidence Integrity**:
The property that presented evidence has not been altered undetectably under the applicable verification assumptions.
_Avoid_: evidence completeness, proof of truthful recording

**Evidence Completeness**:
The extent to which an evidence set contains the relevant activity. A valid signature or **Hash Chain** alone does not establish it.
_Avoid_: signature validity, integrity alone

**Coverage Certificate**:
A signed summary over an observed evidence set with a limited completeness assessment.
_Avoid_: proof that all actions were observed, complete audit trail

**Agent Evidence Level**:
A standard for independently evaluating what a particular run's evidence establishes.
_Avoid_: product capability label, receipt format

**AEL Grade**:
A run-bound result of eligible independent verification under the **Agent Evidence Level** specification.
_Avoid_: producer self-assessment, product-wide grade
