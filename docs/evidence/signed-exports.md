# Detached ML-DSA signatures for saved evidence

Pipelock can sign the exact bytes of a saved evidence file with ML-DSA-87
as well as Ed25519. The original file keeps its Ed25519 signature and format.
The new signature lives beside it as `<file>.mldsa`. Archive both files
together and keep the public keys in a trusted location of your own.

Generate a separate ML-DSA-87 key for each artifact type. For example:

```sh
pipelock signing key generate-mldsa \
  --purpose posture-capsule-signing --out posture.mldsa.key
```

This writes an owner-only private key file and prints the public key in hex.
Give the private key path to the producer and the public key hex to the
verifier. The verifier requires both signatures when you pass
`--mldsa-public-key`. It rejects a missing companion, a different key,
or any change to the signed bytes, including reformatting JSON. Without
that flag it checks Ed25519 only, even if the companion is present.

| Artifact | Key purpose | Producer | Offline verifier |
| --- | --- | --- | --- |
| Coverage certificate | `coverage-certificate-signing` | `dashboard coverage-cert generate --out FILE --mldsa-key-file KEY` | `evidence verify-cert` or `dashboard coverage-cert verify` |
| Fleet Receipt Report | `fleet-report-signing` | `conductor fleet report --out FILE --mldsa-key-file KEY` | `verify-receipt FILE --fleet-report` |
| Posture capsule | `posture-capsule-signing` | `posture emit --mldsa-key-file KEY` or managed containment | `posture verify`, or legacy `verify-receipt --posture FILE` when verifying a chain |
| Workspace change statement | `workspace-statement-signing` | `contain run` with the setting below | `posture verify --workspace-statement FILE --workspace-mldsa-public-key HEX` |
| Installation report | `installation-report-signing` | `verify-install --sign ED25519_KEY --output FILE --mldsa-key-file KEY` | `verify-install report FILE --key ED25519_PIN` |

Use the verifier's normal Ed25519 pin and evidence options. The workspace
statement and capsule take independent ML-DSA pins. The statement verifier
still checks that the statement is bound to the supplied capsule. Coverage
certificates and fleet reports written with an ML-DSA key require a file
destination. The installation report verifier checks signatures offline.
Its exit status says whether the signatures verified. Read the saved report
for the original probe outcomes.

For managed containment, add absolute paths beside the current
`flight_recorder.signing_key_path`:

```yaml
containment:
  posture_mldsa_key_file: /etc/pipelock/keys/posture.mldsa.key
  workspace_mldsa_key_file: /etc/pipelock/keys/workspace.mldsa.key
```

Keep these keys root-owned and mode `0600` for the managed root signer. The
existing access probe runs as the agent user for each configured key. The
pre-launch signer stops if the capsule key fails to load or the agent can read
it. For manual `contain run` with workspace grants, Pipelock loads the workspace
key before launching the tool and uses it after the session. The unattended
`contain service-posture` command signs the pre-launch capsule.

Each file is replaced atomically on disk. A reader can see a mismatched pair
during an overwrite and will refuse it when a pin is supplied. Use a distinct
output path for each export you want to keep, or copy both files after the
producer returns successfully.

`pipelock conductor fleet compare` takes the same `--mldsa-public-key` for its
report. At startup, the receipt recorder checks its containment proof against
`flight_recorder.posture_signer_mldsa_public_key` when that is set. It needs
`require_containment_evidence: true`.

The companion check is available in the Pipelock commands above. The standalone `pipelock-verifier` and the Python, Rust, TypeScript
and WASM receipt readers do not check these export companions. A receipt's
signed reference to a posture capsule does not check the capsule's companion.
