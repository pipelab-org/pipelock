# Detached Receipt v3 Witness v1 vectors

These files use synthetic receipts from the v3 `g05-writer-rollover` vector. The first stream was split at its first record boundary to exercise shard rotation. The ML-DSA-87 witness key was generated for this fixture. Only its public pin is included.

`request.json` supplies the pinned trust inputs. Each row in `expect.json` gives the ordered receipt files, the witness packet, and the expected exit code. Resolve filenames relative to this directory. The receipt history verifies successfully in each case. The negatives exercise an unknown version, an unsupported algorithm, a duplicate field, an altered signature, and a changed file order.

The [witness specification](../../../../docs/specs/receipt-v3-witness.md) defines the exact message bytes.
