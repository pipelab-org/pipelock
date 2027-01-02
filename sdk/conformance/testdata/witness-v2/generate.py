# Copyright 2026 Pipelab
# SPDX-License-Identifier: Apache-2.0

"""Regenerate public witness vectors. The two private keys stay in memory."""

import argparse
import base64
import hashlib
import json
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory

from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA87PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

ROOT = Path(__file__).resolve().parent
CONTEXT = b"pipelock/receipt-head-witness/v2"
ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"


def compact(value):
    return json.dumps(value, separators=(",", ":")).encode("ascii")


def packet(head, key, context=CONTEXT):
    pin = key.public_key().public_bytes_raw()
    key_id = "ml-dsa-87:" + hashlib.sha256(pin).hexdigest()
    signature = base64.b64encode(key.sign(compact(head), context=context)).decode()
    return {
        "kind": "receipt-head-witness",
        "version": 2,
        "head": head,
        "signature": key_id + ":" + signature,
    }


def source(name):
    relative = Path("..") / "v3" / name
    request = json.loads((ROOT / relative / "request.json").read_bytes())
    projection = json.loads((ROOT / relative / "projection.json").read_bytes())
    return (
        [str(relative / path) for path in request["inputs"]],
        projection["histories"][0]["streams"][0],
        request["keys"][0],
    )


def head(stream, receipt, state, position):
    return {
        "format": "v3",
        "chain": stream,
        "sequence": position["seq"],
        "record": position["record"],
        "signer": "sha256:" + hashlib.sha256(bytes.fromhex(receipt)).hexdigest(),
        "state": state,
    }


def openssl_check(key, cases):
    with TemporaryDirectory() as source:
        directory = Path(source)
        pub, msg, sig = (directory / name for name in ("pub", "msg", "sig"))
        pub.write_bytes(
            key.public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
        )
        for value, expected in cases:
            msg.write_bytes(compact(value["head"]))
            sig.write_bytes(base64.b64decode(value["signature"].split(":")[2]))
            result = subprocess.run(
                [
                    "openssl",
                    "pkeyutl",
                    "-verify",
                    "-pubin",
                    "-inkey",
                    str(pub),
                    "-in",
                    str(msg),
                    "-sigfile",
                    str(sig),
                    "-pkeyopt",
                    "context-string:" + CONTEXT.decode(),
                ],
                check=False,
            )
            if result.returncode != expected:
                raise RuntimeError(
                    f"OpenSSL returned {result.returncode}, expected {expected}"
                )


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--check-openssl", action="store_true")
    args = parser.parse_args()
    first, second = MLDSA87PrivateKey.generate(), MLDSA87PrivateKey.generate()
    for name, key in (("first.pub", first), ("second.pub", second)):
        (ROOT / name).write_text(key.public_key().public_bytes_raw().hex() + "\n")
    (ROOT / "invalid.pub").write_text("invalid public pin\n")
    normal, closed, receipt = source("g05-writer-rollover")
    resumed, unsealed, _ = source("g04-accepted-gap-closed-successor")
    evidence = (ROOT / normal[0]).read_bytes().splitlines(keepends=True)
    envelope = json.loads(evidence[0])
    profile = envelope["payloadType"].encode()
    body = compact(envelope["payload"])
    pae = b"DSSEv1 %d %s %d %s" % (len(profile), profile, len(body), body)
    opening = "sha256:" + hashlib.sha256(pae).hexdigest()
    prefix = head(closed["stream"], receipt, "prefix", {"seq": 0, "record": opening})
    closed_head = head(closed["stream"], receipt, "closed", closed["tip"])
    unsealed_head = head(unsealed["stream"], receipt, "unsealed", unsealed["tip"])
    valid_prefix = packet(prefix, first)
    valid_closed = packet(closed_head, first)
    valid_unsealed = packet(unsealed_head, first)
    wrong_context = packet(prefix, first, b"other-context")
    if args.check_openssl:
        openssl_check(first.public_key(), [(valid_prefix, 0), (wrong_context, 1)])

    def receipt_variant(folder, content):
        path = Path(folder) / Path(normal[0]).name
        (ROOT / folder).mkdir(exist_ok=True)
        (ROOT / path).write_bytes(content)
        return [str(path)]

    short = receipt_variant("short", evidence[0])
    changed = bytearray(evidence[0])
    sig_start = changed.index(b'"sig":"') + len(b'"sig":"')
    changed[sig_start] = ord("B" if changed[sig_start] == ord("A") else "A")
    modified = receipt_variant("changed", changed + b"".join(evidence[1:]))

    signature = valid_prefix["signature"]
    noncanonical = signature[:-3] + ALPHABET[ALPHABET.index(signature[-3]) + 1] + "=="
    default_pins = ["first.pub"]
    cases = []

    def vector(name, value, paths, code, pins=default_pins):
        if isinstance(value, dict):
            value = compact(value)
        filename = name + ".json"
        (ROOT / filename).write_bytes(value + b"\n")
        cases.append(
            {
                "witness": filename,
                "inputs": paths,
                "witness_keys": pins,
                "exit_code": code,
            }
        )

    vector("prefix", valid_prefix, normal, 0)
    vector("closed", valid_closed, normal, 0)
    vector("unsealed", valid_unsealed, resumed, 0)
    vector("wrong-pin", valid_prefix, normal, 1, ["second.pub"])
    vector("second-pin", packet(prefix, second), normal, 0, ["first.pub", "second.pub"])
    vector("wrong-context", wrong_context, normal, 1)
    vector(
        "altered-head", dict(valid_prefix, head=dict(prefix, state="closed")), normal, 1
    )
    vector(
        "wrong-record",
        packet(dict(prefix, record=closed_head["record"]), first),
        normal,
        1,
    )
    vector("wrong-end", packet(dict(prefix, state="closed"), first), normal, 1)
    vector("shortened", valid_closed, short, 1)
    vector("changed-record", valid_prefix, modified, 1)
    vector("without-successor", valid_unsealed, resumed[:1], 1)
    vector("duplicate", b'{"version":2,' + compact(valid_prefix)[1:], normal, 1)
    vector("case-folded", dict(valid_prefix, head=dict(prefix, Sequence=0)), normal, 1)
    vector("extra-member", dict(valid_prefix, extra=0), normal, 1)
    missing_sequence = {
        key: value for key, value in prefix.items() if key != "sequence"
    }
    vector("missing-sequence", dict(valid_prefix, head=missing_sequence), normal, 1)
    vector(
        "null-sequence", dict(valid_prefix, head=dict(prefix, sequence=None)), normal, 1
    )
    sequence = b'"sequence":0'
    vector(
        "fractional-sequence",
        compact(valid_prefix).replace(sequence, sequence + b".0"),
        normal,
        1,
    )
    vector(
        "negative-zero-sequence",
        compact(valid_prefix).replace(sequence, b'"sequence":-0'),
        normal,
        1,
    )
    vector("padded-line", dict(valid_prefix, signature=signature + " "), normal, 1)
    vector(
        "extra-base64-padding", dict(valid_prefix, signature=signature + "="), normal, 1
    )
    vector("noncanonical-base64", dict(valid_prefix, signature=noncanonical), normal, 1)
    vector("unknown-version", dict(valid_prefix, version=4), normal, 3)
    vector("large-version", dict(valid_prefix, version=(1 << 63) - 1), normal, 3)
    vector("out-of-range-version", dict(valid_prefix, version=1 << 63), normal, 1)
    vector("unknown-kind", dict(valid_prefix, kind="other-witness"), normal, 1)
    vector(
        "unknown-format",
        dict(valid_prefix, head=dict(prefix, format="unknown")),
        normal,
        3,
    )
    vector("oversized", compact(valid_prefix).rjust(16384), normal, 1)
    vector("empty-pins", valid_prefix, normal, 2, [])
    vector("invalid-second-pin", valid_prefix, normal, 2, ["first.pub", "invalid.pub"])
    (ROOT / "expect.json").write_text(json.dumps(cases, indent=2) + "\n")
    request = {"receipt_key": receipt, "witness_keys": default_pins}
    (ROOT / "request.json").write_text(json.dumps(request, indent=2) + "\n")


if __name__ == "__main__":
    main()
