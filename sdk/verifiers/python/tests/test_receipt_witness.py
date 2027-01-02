# Copyright 2026 Pipelab
# SPDX-License-Identifier: Apache-2.0

import json
from pathlib import Path

from pipelock_aarp_verify.v3 import verify_witness

DATA = Path(__file__).resolve().parents[3] / "conformance" / "testdata"


def test_receipt_witness_corpus():
    for directory in sorted(DATA.glob("witness-v*")):
        request = json.loads((directory / "request.json").read_bytes())
        for case in json.loads((directory / "expect.json").read_bytes()):
            result = verify_witness(
                [directory / name for name in case["inputs"]],
                request["receipt_key"],
                directory / case["witness"],
                [
                    directory / name
                    for name in case.get("witness_keys", request["witness_keys"])
                ],
            )
            assert result["exit_code"] == case["exit_code"], (case, result)
            assert (result["witness"] == "verified") == (case["exit_code"] == 0)
