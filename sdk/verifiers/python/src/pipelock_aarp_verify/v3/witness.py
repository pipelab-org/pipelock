# Copyright 2026 Pipelab
# SPDX-License-Identifier: Apache-2.0

"""Offline verification of detached v3 receipt witnesses."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
from collections.abc import Iterable
from pathlib import Path
from tempfile import TemporaryDirectory

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA87PublicKey

from ..input_file import _open_regular_input
from ..line_space import trim_go_space
from .verify import _PREFIX, _PROFILE_NAME, Options, Verification, _verify_paths
from .wire import DIGEST, KEY_HEX, MAX_INTEGER, Document, digest

_ALGORITHM = "ml-dsa-87"
_KIND = "receipt-head-witness"
_MAX_PACKET = 16384
_SIGNATURE_BYTES = 4627
_PIN_HEX = re.compile(r"[0-9a-f]{5184}")
_HEAD = ("format", "chain", "sequence", "record", "signer", "state")
_GO_ESCAPE = str.maketrans({char: f"\\u{ord(char):04x}" for char in "<>&\u2028\u2029"})


class _UnsupportedError(ValueError):
    pass


def _pairs(items: list[tuple[str, object]]) -> Document:
    result = dict(items)
    if len(result) != len(items):
        raise ValueError("duplicate witness member")
    return result


def _members(value: object, fields: Iterable[str]) -> bool:
    return isinstance(value, dict) and value.keys() == set(fields)


def _small(path: Path) -> bytes:
    with _open_regular_input(path) as stream:
        return stream.read(_MAX_PACKET + 1)


def _pin(path: Path) -> tuple[str, MLDSA87PublicKey]:
    text = _small(path)
    if len(text) > _MAX_PACKET:
        raise ValueError("witness pin exceeds size limit")
    key = trim_go_space(text.decode("utf-8"))
    if not _PIN_HEX.fullmatch(key):
        raise ValueError("expected lowercase hexadecimal ML-DSA-87 pin")
    raw = bytes.fromhex(key)
    return digest(raw).replace(
        "sha256", _ALGORITHM, 1
    ), MLDSA87PublicKey.from_public_bytes(raw)


def _decode(data: bytes) -> tuple[Document | None, str, bytes]:
    if len(data) > _MAX_PACKET:
        raise ValueError("witness packet exceeds size limit")
    packet = json.loads(
        data.decode("utf-8"),
        object_pairs_hook=_pairs,
        parse_int=lambda text: -0.0 if text == "-0" else int(text),
    )
    if not isinstance(packet, dict) or type(packet.get("version")) is not int:
        raise ValueError("expected a witness object with integer version")
    version = packet["version"]
    if not -(1 << 63) <= version < 1 << 63:
        raise ValueError("witness version is out of range")
    key_id = ""
    if "kind" in packet:
        if not _members(packet, ("kind", "version", "head", "signature")):
            raise ValueError("unexpected witness packet members")
        if packet["kind"] != _KIND:
            raise ValueError("invalid witness kind")
        if version != 2:
            raise _UnsupportedError("unsupported witness version")
        head = packet["head"]
        if not _members(head, _HEAD):
            raise ValueError("unexpected witness head members")
        if not isinstance(head["format"], str):
            raise ValueError("invalid witness format")
        if head["format"] != "v3":
            raise _UnsupportedError("unsupported witness format: " + head["format"])
        if (
            not isinstance(head["chain"], str)
            or not head["chain"]
            or type(head["sequence"]) is not int
            or not 0 <= head["sequence"] < 1 << 64
            or any(
                not isinstance(head[key], str) or not DIGEST.fullmatch(head[key])
                for key in ("record", "signer")
            )
            or head["state"] not in ("prefix", "closed", "unsealed")
        ):
            raise ValueError("invalid witness head")
        line = packet["signature"]
        if not isinstance(line, str):
            raise ValueError("invalid witness signature line")
        algorithm, sep, tail = line.partition(":")
        fingerprint, separator, encoded = tail.partition(":")
        if (
            not sep
            or not separator
            or algorithm != _ALGORITHM
            or not KEY_HEX.fullmatch(fingerprint)
        ):
            raise ValueError("invalid witness signature line")
        key_id = f"{algorithm}:{fingerprint}"
        head = {name: head[name] for name in _HEAD}
    else:
        if not _members(packet, ("version", "algorithm", "signature")):
            raise ValueError("unexpected witness packet members")
        if (
            not isinstance(packet["algorithm"], str)
            or not packet["algorithm"]
            or not version
        ):
            raise ValueError("expected witness version and algorithm")
        if version != 1 or packet["algorithm"] != _ALGORITHM:
            raise _UnsupportedError("unsupported witness version or algorithm")
        head, encoded = None, packet["signature"]
    if not isinstance(encoded, str):
        raise ValueError("expected a base64 witness signature")
    signature = base64.b64decode(encoded, validate=True)
    if (
        len(signature) != _SIGNATURE_BYTES
        or base64.b64encode(signature).decode() != encoded
    ):
        raise ValueError("expected a canonical base64 ML-DSA-87 signature")
    return head, key_id, signature


def _matches(v: Verification, head: Document) -> bool:
    if v.result["verdict"] not in ("VALID", _PREFIX):
        return False
    stream = v.streams.get(head["chain"])
    if stream is None or stream.summary["signer"] != head["signer"]:
        return False
    tip = stream.summary.get("tip")
    sequence = head["sequence"]
    if tip is None or sequence > min(tip["seq"], MAX_INTEGER):
        return False
    required_end = {"closed": "closed", "unsealed": "superseded_unsealed"}.get(
        head["state"]
    )
    if required_end and (
        stream.summary["end"] != required_end or sequence != tip["seq"]
    ):
        return False
    return (
        v.db.execute(
            "SELECT 1 FROM records WHERE stream=? AND seq=? AND id=?",
            (head["chain"], sequence, head["record"]),
        ).fetchone()
        is not None
    )


def _closed_statement(result: Document, files: list[str], signer: str) -> Document:
    histories = result["histories"]
    if (
        result["verdict"] != "VALID"
        or result["integrity"] != "ok"
        or result["completeness"] != "complete"
        or result["trust_state"] != "pinned"
        or result["trust"] != {"mode": "pinned_keys", "keys": [signer]}
        or result["findings"]
        or result["accepted"]
        or result["counts"]["scope"] != "full_history"
        or not result["counts"].get("complete")
        or len(histories) != 1
        or result["legacy"]
        or result["ignored_files"]
    ):
        raise _UnsupportedError("witness requires one complete pinned v3 history")
    history = histories[0]
    successors = {row.get("previous", ""): row for row in history["streams"]}
    previous = ""
    streams = []
    while previous in successors:
        row = successors.pop(previous)
        tip = row.get("tip")
        if (
            row["end"] != "closed"
            or row["signer"] != signer
            or tip is None
            or row.get("last") != tip
            or row["records"] != tip["seq"] + 1
        ):
            break
        previous = row["stream"]
        streams.append(
            {"first": 0, "head": tip["record"], "last": tip["seq"], "stream": previous}
        )
    if not streams or len(streams) != len(history["streams"]):
        raise _UnsupportedError(
            "witness requires all streams closed from sequence zero"
        )
    return {
        "algorithm": _ALGORITHM,
        "files": files,
        "lineage": history["lineage"],
        "signer": signer,
        "streams": streams,
    }


def _snapshot(inputs: list[Path], directory: Path) -> tuple[list[Path], list[str]]:
    paths, digests = [], []
    for path in inputs:
        profile = _PROFILE_NAME.search(path.name)
        if len(inputs) > 1 and (not profile or profile[1] != "3"):
            raise OSError("multiple witness inputs require named v3 receipt shards")
        target = directory / path.name
        with _open_regular_input(path) as source, target.open("xb") as output:
            remaining = os.fstat(source.fileno()).st_size
            sha = hashlib.sha256()
            while remaining:
                block = source.read(min(remaining, 1 << 20))
                if not block:
                    raise OSError("receipt file shrank during snapshot")
                output.write(block)
                sha.update(block)
                remaining -= len(block)
            if source.read(1):
                raise OSError("receipt file grew during snapshot")
        paths.append(target)
        digests.append("sha256:" + sha.hexdigest())
    return paths, digests


def _compact(statement: Document) -> bytes:
    return (
        json.dumps(statement, ensure_ascii=False, separators=(",", ":"))
        .translate(_GO_ESCAPE)
        .encode("utf-8")
    )


def verify_witness(
    paths: Iterable[str | Path],
    receipt_key: str,
    witness: str | Path | None,
    witness_keys: Iterable[str | Path],
) -> Document:
    """Verify a v1 or v2 v3 receipt witness against external public pins."""
    report: Document = {
        "receipt": "not_verified",
        "witness": "not_checked",
        "exit_code": 0,
    }

    def failure(code: int, message: str) -> Document:
        if code == 3:
            report["witness"] = "unsupported"
        elif code == 1:
            report["witness"] = "failed"
        report.update(exit_code=code, error=message)
        return report

    inputs = [Path(path) for path in paths]
    try:
        if not inputs or not witness or not KEY_HEX.fullmatch(receipt_key):
            raise ValueError("expected receipt files, receipt pin, and witness packet")
        pins = [_pin(Path(path)) for path in witness_keys]
        if not pins:
            raise ValueError("expected at least one independently pinned witness key")
        packet = _small(Path(witness))
    except (OSError, ValueError) as exc:
        return failure(2, str(exc))
    except UnsupportedAlgorithm:
        return failure(3, "ML-DSA-87 is unsupported by the cryptographic backend")

    try:
        head, key_id, signature = _decode(packet)
        if any(path.is_dir() for path in inputs):
            raise _UnsupportedError(
                "whole-directory witness verification is unsupported"
            )
    except _UnsupportedError as exc:
        return failure(3, str(exc))
    except (ValueError, RecursionError) as exc:
        return failure(1, str(exc))

    try:
        options = Options(
            keys=(receipt_key,), explicit_v3=head is None and len(inputs) == 1
        )
        if head is None:
            with TemporaryDirectory(prefix="pipelock-witness-") as directory:
                snapshots, files = _snapshot(inputs, Path(directory))
                result, _ = _verify_paths(snapshots, options)
            report["receipt"] = result["verdict"]
            if result["exit_code"]:
                return failure(result["exit_code"], "receipt verification failed")
            statement = _closed_statement(
                result, files, digest(bytes.fromhex(receipt_key))
            )
            context = b""
        else:
            matched = False

            def inspect(verification: Verification) -> None:
                nonlocal matched
                matched = _matches(verification, head)

            result, _ = _verify_paths(inputs, options, inspect)
            report["receipt"] = result["verdict"]
            if not matched:
                code = 3 if result["verdict"] in ("UNSUPPORTED", "INCOMPLETE") else 1
                return failure(
                    code, "receipt does not establish the witnessed position"
                )
            statement = head
            context = b"pipelock/receipt-head-witness/v2"
        for pin_id, public in pins:
            if head is not None and key_id != pin_id:
                continue
            message = (
                b"pipelock/receipt-v3/witness/v1\0"
                + _compact(dict(statement, witness=pin_id))
                if head is None
                else _compact(statement)
            )
            try:
                public.verify(signature, message, context=context)
            except InvalidSignature:
                continue
            report["witness"] = "verified"
            return report
    except _UnsupportedError as exc:
        return failure(3, str(exc))
    except (OSError, ValueError) as exc:
        return failure(2, str(exc))
    return failure(1, "witness signature does not match any independently pinned key")
