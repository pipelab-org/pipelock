#!/usr/bin/env python3
# Copyright 2026 Pipelock contributors
# SPDX-License-Identifier: Apache-2.0

"""Run the same native Go fuzz targets as the pull-request workflow."""

import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ".github/fuzz-targets.json"
# Go's native fuzz declaration: https://go.dev/doc/security/fuzz/ (Writing a fuzz test).
# Limit discovery to Go test source; strings in policy-test fixtures aren't targets.
FUZZ_DECLARATION = re.compile(r"(?m)^func\s+(Fuzz\w+)\s*\(\s*\w+\s+\*testing\.F\s*\)")
# Go documents its execution counter at https://go.dev/doc/security/fuzz/.
FUZZ_EXECUTIONS = re.compile(r"(?m)^fuzz: elapsed: [^,\n]+, execs: [1-9][0-9]* ")


def _safe_is_file(path: Path) -> bool:
    try:
        return path.is_file()
    except PermissionError:
        return False


def _safe_is_dir(path: Path) -> bool:
    try:
        return path.is_dir()
    except PermissionError:
        return False


def _unquote_go_mod_token(token: str) -> str:
    if len(token) >= 2 and token[0] == token[-1] and token[0] in {'"', "`"}:
        return token[1:-1]
    return token


def _read_module_path(go_mod: Path) -> str:
    if not _safe_is_file(go_mod):
        return ""
    # Permission and I/O failures stay errors. An unreadable module path is
    # not an empty path, or a toolchain tree would be scanned as project source.
    text = go_mod.read_text(encoding="utf-8", errors="replace")
    in_module_block = False
    in_other_block = False
    for raw_line in text.splitlines():
        line = raw_line.split("//", 1)[0].strip()
        if not line:
            continue
        if in_other_block:
            if ")" in line:
                in_other_block = False
            continue
        if in_module_block:
            if line == ")":
                in_module_block = False
                continue
            token = line.removesuffix(")").strip()
            fields = token.split()
            if len(fields) == 1:
                return _unquote_go_mod_token(fields[0])
            if ")" in line:
                in_module_block = False
            continue
        fields = line.split()
        if fields[0] != "module":
            if "(" in line and ")" not in line:
                in_other_block = True
            continue
        rest = line[len("module"):].strip()
        if rest.startswith("("):
            after = rest[1:].strip()
            if after.endswith(")"):
                inner = after[:-1].strip().split()
                if len(inner) == 1:
                    return _unquote_go_mod_token(inner[0])
                continue
            in_module_block = True
            inner = after.split()
            if len(inner) == 1:
                return _unquote_go_mod_token(inner[0])
            continue
        if len(fields) == 2:
            return _unquote_go_mod_token(fields[1])
    return ""


def _toolchain_file_markers(path: Path) -> bool:
    """True when pkg/tool is paired with a readable toolchain marker.

    An unreadable VERSION is ignored when go.env or bin/go already identifies
    the tree. It is an error when it is the only marker.
    """
    if not _safe_is_dir(path / "pkg" / "tool"):
        return False
    version = path / "VERSION"
    version_error = None
    if _safe_is_file(version):
        try:
            lines = version.read_text(encoding="utf-8", errors="replace").splitlines()
            first = lines[0].strip() if lines else ""
            if first.startswith(("go1.", "devel ")):
                return True
        except OSError as err:
            version_error = err
    if (
        _safe_is_file(path / "go.env")
        or _safe_is_file(path / "bin" / "go")
        or _safe_is_file(path / "bin" / "go.exe")
    ):
        return True
    if version_error is not None:
        raise version_error
    return False


def _is_go_toolchain_root(path: Path) -> bool:
    go_mod = path / "src" / "go.mod"
    try:
        module = _read_module_path(go_mod)
    except OSError:
        module = None
    else:
        if module == "std":
            return True
    if _toolchain_file_markers(path):
        return True
    if module is None:
        raise OSError(f"cannot read {go_mod}")
    return False


def _go_env_skip_dirs() -> list[Path]:
    raw: list[str] = []
    for key in ("GOROOT", "GOMODCACHE", "GOCACHE", "GOTOOLDIR"):
        value = os.environ.get(key, "").strip()
        if value:
            raw.append(value)
    for entry in os.environ.get("GOPATH", "").split(os.pathsep):
        entry = entry.strip()
        if entry:
            raw.append(entry)
            raw.append(os.path.join(entry, "pkg", "mod"))
    dirs: list[Path] = []
    for item in raw:
        candidate = Path(item)
        if _safe_is_dir(candidate):
            dirs.append(candidate)
    return dirs


def _should_skip_dir(path: Path, env_skip_dirs: list[Path]) -> bool:
    name = path.name
    if name.startswith((".", "_")) or name in {"testdata", "vendor", "node_modules"}:
        return True
    if any(os.path.samefile(path, skip) for skip in env_skip_dirs):
        return True
    if _safe_is_file(path / "go.mod"):
        return True
    return _is_go_toolchain_root(path)


def _iter_main_module_test_files(root: Path):
    env_skip_dirs = _go_env_skip_dirs()
    for directory, subdirs, files in os.walk(root):
        dir_path = Path(directory)
        subdirs[:] = sorted(
            d for d in subdirs if not _should_skip_dir(dir_path / d, env_skip_dirs)
        )
        for filename in sorted(files):
            if filename.endswith("_test.go"):
                yield dir_path / filename


def check_targets(root, manifest):
    declared = {
        ("./" + path.parent.relative_to(root).as_posix(), target)
        for path in _iter_main_module_test_files(root)
        for target in FUZZ_DECLARATION.findall(path.read_text(encoding="utf-8"))
    }
    rows = manifest["include"]
    listed = {(row["package"], row["target"]) for row in rows}
    if not declared or not listed:
        raise AssertionError("empty fuzz inventory")
    if len(listed) != len(rows) or len({row["target"] for row in rows}) != len(rows):
        raise AssertionError("duplicate fuzz target or artifact name")
    if declared != listed:
        raise AssertionError(f"fuzz target drift: unlisted={declared - listed}, missing={listed - declared}")


def run_target(row, fuzztime):
    command = [
        "go", "test", "-json", "-run=^$", f"-fuzz=^{row['target']}$",
        f"-fuzztime={fuzztime}", row["package"],
    ]
    print(" ".join(command), flush=True)
    passed = executed = False
    valid = True
    # The test2json Test/Action fields distinguish a target pass from a package
    # pass or skip: https://pkg.go.dev/cmd/test2json. Missing and skipped fuzz
    # targets can exit zero, so process success alone is not execution evidence.
    with subprocess.Popen(command, cwd=ROOT, stdout=subprocess.PIPE, text=True) as process:
        for line in process.stdout:
            try:
                event = json.loads(line)
                if not isinstance(event, dict):
                    raise ValueError("non-object test event")
            except ValueError:
                print(line, end="", flush=True)
                valid = False
                continue
            output = event.get("Output", "")
            print(output, end="", flush=True)
            if event.get("Test") == row["target"]:
                passed = passed or event.get("Action") == "pass"
                executed = executed or (event.get("Action") == "output" and
                                        FUZZ_EXECUTIONS.search(output) is not None)
        result = process.wait()
    if result:
        return result
    if not valid or not passed or not executed:
        print(f"fuzz-targets: {row['target']} did not complete fuzzing with positive executions",
              file=sys.stderr)
        return 1
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fuzztime", default="30s", help="Go fuzz budget per target (default: 30s)")
    parser.add_argument("--package", help="Run only this manifest package and --target")
    parser.add_argument("--target", help="Run only this manifest target and --package")
    args = parser.parse_args()
    if bool(args.package) != bool(args.target):
        parser.error("--package and --target must be supplied together")
    manifest = json.loads((ROOT / MANIFEST).read_text())
    # go test exits 0 when -fuzz matches nothing, so an unknown row would pass silently.
    try:
        check_targets(ROOT, manifest)
    except AssertionError as err:
        print(f"fuzz-targets: {err}", file=sys.stderr)
        return 1
    rows = manifest["include"]
    if args.target:
        rows = [row for row in rows if (row["package"], row["target"]) == (args.package, args.target)]
        if not rows:
            parser.error("requested package and target are not in the fuzz manifest")
    for row in rows:
        result = run_target(row, args.fuzztime)
        if result:
            return result
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
