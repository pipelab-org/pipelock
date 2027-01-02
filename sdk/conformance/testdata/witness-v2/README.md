# Detached receipt witness version 2 vectors

The packets cover a prefix, a closed stream, and an unsealed predecessor.
The v3 receipt files come from the synthetic v3 corpus. The `short` and
`changed` folders supply shortened and altered versions of one of those
files. The generator makes fresh ML-DSA-87 keys in memory and writes only
public pins and witness packets.

`request.json` gives the receipt pin and default witness pins. Each row in
`expect.json` gives the receipt paths in caller order, packet path, witness pin
paths, and expected exit code. Resolve paths relative to this directory.

Regenerate the vectors with `python generate.py` using the verifier's locked
Python dependencies. Add `--check-openssl` to check a valid signature and a
signature made with the wrong context against OpenSSL's ML-DSA-87 verifier.

See the [witness specification](../../../../docs/specs/receipt-v3-witness.md)
for the signed message and its context.
