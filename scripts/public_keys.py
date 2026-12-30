#!/usr/bin/env python3
# Copyright 2026 Pipelock contributors
# SPDX-License-Identifier: Apache-2.0
"""The public verification keys that ci.yaml's frozen build embeds, from scripts/public-keys.json.

They are public: every release binary carries them. ci.yaml also runs on pull requests, so it reads no
repository secrets, and this file is where it gets them. release.yaml and preview.yaml still take theirs
from the repository settings, and `match` stops them if the two ever differ. Change a key in both places.

  env    check the file and print NAME=value lines for the build
  match  check the file and require the same keys in the environment, as release.yaml and preview.yaml have them

One key never vouches for two kinds of thing, and the rules key compiled into every binary
(internal/rules/keyring.go) must be one of the rules keys here.
"""

import json
import os
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
NAMES = {"license": "LICENSE_PUBLIC_KEY", "rules": "RULES_KEYRING_HEX", "release": "RELEASE_KEYRING_HEX"}
KEY = re.compile(r"[0-9a-f]{64}")
BUILTIN = re.compile(r'^var DefaultKeyringHex = "([0-9a-f]{64})"$', re.MULTILINE)


def load(root=ROOT):
    with open(root / "scripts" / "public-keys.json", encoding="utf-8") as handle:
        keys = json.load(handle)
    if not isinstance(keys, dict) or set(keys) != set(NAMES):
        raise ValueError(f"public-keys.json must hold exactly {sorted(NAMES)}")
    owner = {}
    for kind, values in keys.items():
        if not isinstance(values, list) or not values or not all(isinstance(v, str) and KEY.fullmatch(v) for v in values):
            raise ValueError(f"{kind}: expected a list of 64-character lowercase hex Ed25519 public keys")
        for value in values:
            if value in owner:
                raise ValueError(f"a {kind} key is listed twice or is also a {owner[value]} key")
            owner[value] = kind
    if len(keys["license"]) != 1:
        raise ValueError("license: a binary embeds exactly one license key")
    builtin = BUILTIN.findall((root / "internal" / "rules" / "keyring.go").read_text(encoding="utf-8"))
    if len(builtin) != 1 or owner.get(builtin[0]) != "rules":
        raise ValueError("DefaultKeyringHex in internal/rules/keyring.go is not one of the rules keys")
    return {NAMES[kind]: ",".join(values) for kind, values in keys.items()}


def match(keys, environ):
    """A keyring is a set, so its order and letter case don't matter. A missing one never matches."""
    for name, value in keys.items():
        have = environ.get(name, "").lower().split(",")
        if sorted(have) != sorted(value.split(",")):
            raise ValueError(f"{name} in the repository settings is not the one in scripts/public-keys.json")


def main(args):
    if args not in (["env"], ["match"]):
        raise ValueError("usage: public_keys.py env|match")
    keys = load()
    if args == ["match"]:
        match(keys, os.environ)
        print("the configured public keys are the ones main builds embed")
    else:
        print("\n".join(f"{name}={value}" for name, value in keys.items()))


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except (OSError, ValueError) as err:
        sys.exit(f"public_keys: {err}")
