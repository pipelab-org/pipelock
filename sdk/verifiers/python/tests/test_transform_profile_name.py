# Copyright 2026 Pipelock contributors
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import pytest

from pipelock_aarp_verify.receipt import ReceiptError, _require_transform_profile


@pytest.mark.parametrize("name", ["pipelock-transform-v1", "pipelock-transform-v2", "pipelock-transform-v10"])
def test_versioned_profile_names_are_accepted(name: str) -> None:
    _require_transform_profile(name, "transform_profile")


@pytest.mark.parametrize(
    "name",
    ["pipelock-transform-v", "pipelock-transform-vX", "other-v1", "pipelock-transform-v\u0662", "pipelock-transform-v\uff12"],
)
def test_other_profile_names_are_refused(name: str) -> None:
    with pytest.raises(ReceiptError):
        _require_transform_profile(name, "transform_profile")
