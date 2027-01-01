#!/usr/bin/env python3
# Copyright 2026 Pipelock contributors
# SPDX-License-Identifier: Apache-2.0

"""Print the package list, or the test selector, for a CI test shard.

Package shards
--------------
Five heavy package scopes run on their own shards and every other package is
spread round-robin over the rest shards. The union of all package shards is
exactly `go list ./...`.

Test sub-shards
---------------
The heavy scopes can be too slow for one runner, so their tests
are divided by top-level test name across sub-shards (`proxy-0`, `proxy-1`,
...). Every sub-shard of a tree runs the same packages with a different
selector:

A tree can have disjoint prefix bands and a final band for all other names.
Without configured bands, one band covers the tree. Within each band, the
planner packs measured tests longest first onto the least-loaded shard or
uses a stable name hash when measurements are unavailable.

Earlier shards in a band use exact-name `-run` lists. The band's last shard
runs its prefix and skips names assigned earlier in that band. The final
band skips the other prefixes as well. Each selector prints one flag per
line. A name missing from the inventory runs on its band's last shard, so
the inventory affects balance alone. Release verification compares race
selectors against `go test -list` under the real build tags.

A name the inventory lists that does not exist under the current build tags is
harmless: no test matches it. Benchmarks are not listed because these shards
never pass -bench.
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import itertools
import json
import math
import os
import re
import stat
import shlex
import signal
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]

HEAVY_TREES = {
    "proxy": "internal/proxy",
    "scanner": "internal/scanner",
    "mcp": "internal/mcp",
    "mcpsub": "internal/mcp",
    "runtime": "internal/cli/runtime",
}
TREE_SCOPE: dict[str, str] = {"mcp": "root", "mcpsub": "descendants"}
# Literal prefixes with an optional final ASCII range that divide a large split
# tree into prefix bands before time packing. The final band is always their
# complement, so every top-level test (including names missed by the source
# scan) still runs in exactly one sub-shard while each band's catch-all -skip=
# only excludes earlier buckets from its own band.
TREE_PREFIX_BANDS: dict[str, tuple[str, ...]] = {
    "proxy": ("Test[A-E]", "Test[F-L]"),
}

# Number of test-name sub-shards per heavy tree. A tree absent here runs as a
# single shard named after the tree.
TEST_SPLITS = {
    "proxy": 9,
    "scanner": 6,
    "mcp": 6,
    "mcpsub": 2,
    "runtime": 2,
}
REST_SHARDS = ("rest-0", "rest-1", "rest-2", "rest-3", "rest-4", "rest-5", "rest-6")
# Sub-shards per heavy tree in the no-race lane pull requests wait on. Without
# -race most trees run several times faster, so they need fewer splits than the
# race lane above; the race-measured weights still balance the buckets, since
# relative test cost survives dropping the race detector well enough to pack.
#
# Measured without -race on four pinned cores: internal/mcp took 694s and
# internal/proxy 552s alone; both require splits. Every rest package
# together came to about eight minutes of four-way work. Two rest shards left the
# enterprise pair the slowest jobs in the lane at about six minutes, so three.
# Proxy splits four ways: by 2026-11-05 the name-split enterprise proxy-1 shard
# took 494s on main against the 8-minute package timeout plus setup (about
# 540s), and two pull requests adding a few proxy tests timed it out.
# Scanner splits four ways: on 2026-12-24 its two shards took 481s and 431s on a
# slow runner in a green main run, and the next run hit the same 8-minute timeout
# and turned main red (run 51656233091). On 2027-01-01 OSS scanner-2 hit the
# 8-minute timeout (480.19s; scanner-0 358s, scanner-1 319s; enterprise
# scanner-2 413s) because race-skipped tests carry weight 0 in the race duration
# table and pile onto the last shard while total no-race scanner time exceeded
# 1,000s.
UNIT_SPLITS = {
    "proxy": 4,
    "scanner": 4,
    "mcp": 2,
    "mcpsub": 1,
    "runtime": 1,
}
UNIT_REST_SHARDS = ("rest-0", "rest-1", "rest-2")

# Temporary predicted-load ceiling pending proxy and rest-shard test-time cuts.
# Weights from main CI run 42120390716 (2026-11-05) predict at most 794.9s;
# ceil(794.9 * 1.10) = 875s leaves a 10% operating margin. That run's slowest
# package took 776.138s. Keep the 600s runtime warnings in ci.yaml as the
# recovery target, then lower this ceiling after re-measuring the test cuts.
# The race lane's package timeout is a separate hang detector (25m, 1860s attempt).
SHARD_BUDGET_SECONDS = 875
# Rest shards run their packages two at a time (-p=2), so summed package time
# overstates wall time by about that factor.
REST_PACKAGE_PARALLELISM = 2
# Least cost charged to a test with no measurement.
MIN_UNMEASURED_SECONDS = 1.0

# Measured race-test seconds per top-level test, used to balance sub-shards by
# time instead of by name count. Regenerate it from CI shard timings with
# scripts/ci_test_durations.py when shards drift past the CI time budget.
DURATIONS_FILE = ROOT / "scripts" / "ci_test_durations.json"


def _heavy_shard_names() -> tuple[str, ...]:
    names: list[str] = []
    for tree in HEAVY_TREES:
        count = TEST_SPLITS.get(tree, 1)
        if count == 1:
            names.append(tree)
        else:
            names.extend(f"{tree}-{index}" for index in range(count))
    return tuple(names)


HEAVY_SHARDS = _heavy_shard_names()
SHARDS = (*HEAVY_SHARDS, *REST_SHARDS)

# Go's test-result cache keys a result on the test binary's own inputs and the
# files and environment the test process reads. A test that runs the go tool in
# a subprocess (go build ./cmd/pipelock, then exercises that binary) depends on
# source the child compiles, which that key never sees, so a cached pass could
# outlive a change to it. A file that both calls exec.Command and names "go" is
# treated as doing that, and every package whose test binary includes such a
# file runs with -count=1 in the no-race lane.
GO_TOOL_EXEC_RE = re.compile(r"\bexec\.Command(?:Context)?\(")
GO_TOOL_NAME_RE = re.compile(r'"go"')
# The same key misses any file a test reads through another program: helm
# rendering charts/, a shell or python script from the repository. So a test
# file that starts any program makes its own package run fresh, unless the
# program cannot read repository files (a no-op builtin) or is the test binary
# itself, whose code is already in the key. A program the file names only
# through a variable is assumed to read files. Library files keep the go-tool
# rule above: library code that runs git or systemctl acts on the host, and
# widening that rule would run most packages fresh.
EXTERNAL_CALL_RE = re.compile(r"\bexec\.(Command|CommandContext)\(")
HARMLESS_PROGRAMS = frozenset({"true", "false", "sleep", "echo", "yes", "/proc/self/exe"})
SELF_EXEC_RE = re.compile(r"\b(\w+)(?:\s*,\s*\w+)?\s*:?=\s*(?:os\.Executable\(\)|os\.Args\[0\])")
# Go specification, Comments and String/Rune literals: comments may contain
# commas and brackets, while quoted text may contain comment delimiters.
GO_QUOTED_OR_COMMENT_RE = re.compile(
    r'//[^\n]*|/\*[\s\S]*?\*/|"(?:\\[\s\S]|[^"\\])*"|`[^`]*`|\'(?:\\[\s\S]|[^\'\\])*\''
)


def go_source_views(text: str) -> tuple[str, str]:
    """Return comment-free source and a code-only mask with identical offsets."""
    source, code = list(text), list(text)
    for match in GO_QUOTED_OR_COMMENT_RE.finditer(text):
        blank = re.sub(r"[^\n]", " ", match.group())
        code[match.start():match.end()] = blank
        if match.group().startswith(("//", "/*")):
            source[match.start():match.end()] = blank
    return "".join(source), "".join(code)


def call_arguments(text: str, start: int) -> list[str]:
    """Top-level arguments of the call whose "(" ends at start, as written."""
    args: list[str] = []
    depth, current, i = 0, [], start
    while i < len(text):
        c = text[i]
        if c in "\"`'":
            end = i + 1
            while end < len(text) and text[end] != c:
                end += 2 if c != "`" and text[end] == "\\" else 1
            current.append(text[i:end + 1])
            i = end + 1
            continue
        if c in "([{":
            depth += 1
        elif c in ")]}":
            if depth == 0:
                args.append("".join(current).strip())
                return args
            depth -= 1
        elif c == "," and depth == 0:
            args.append("".join(current).strip())
            current = []
            i += 1
            continue
        current.append(c)
        i += 1
    return []


def safe_go_env(args: list[str], index: int) -> bool:
    """Allow only literal, flag-free go env queries."""
    if len(args) < index + 2 or args[index:index + 2] != ['"go"', '"env"']:
        return False
    for arg in args[index + 2:]:
        if re.fullmatch(r'`[^`]*`', arg):
            value = arg[1:-1].replace("\r", "")
        elif re.fullmatch(r'"(?:\\.|[^"\\])*"', arg):
            try:
                value = ast.literal_eval(arg)
            except (ValueError, SyntaxError):
                return False
        else:
            return False
        if not isinstance(value, str) or value.startswith("-"):
            return False
    return True


def runs_go_tool(text: str) -> bool:
    if not GO_TOOL_EXEC_RE.search(text) or not GO_TOOL_NAME_RE.search(text):
        return False
    source, code = go_source_views(text)
    for match in EXTERNAL_CALL_RE.finditer(code):
        args = call_arguments(source, match.end())
        index = 1 if match.group(1) == "CommandContext" else 0
        if not args or not safe_go_env(args, index):
            return True
    return False


def runs_external_program(text: str) -> bool:
    """Whether a test file starts a program that may read repository files."""
    # Most test files start nothing; the raw search also finds calls written in
    # comments or strings, which the masked scan below discards.
    if not EXTERNAL_CALL_RE.search(text):
        return False
    source, code = go_source_views(text)
    self_names = {m.group(1) for m in SELF_EXEC_RE.finditer(code)}
    for match in EXTERNAL_CALL_RE.finditer(code):
        args = call_arguments(source, match.end())
        index = 1 if match.group(1) == "CommandContext" else 0
        if safe_go_env(args, index):
            continue
        if len(args) <= index:
            return True
        program = args[index]
        if program.startswith('"') and program.endswith('"') and len(program) >= 2:
            if program[1:-1] not in HARMLESS_PROGRAMS:
                return True
        elif program != "os.Args[0]" and program not in self_names:
            return True
    return False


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
    try:
        mode = go_mod.stat().st_mode
    except (FileNotFoundError, NotADirectoryError):
        return ""
    if not stat.S_ISREG(mode):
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
    if not os.access(path, os.X_OK):
        return False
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


def go_env_skip_dirs() -> list[Path]:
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
    return [Path(item) for item in raw if _safe_is_dir(Path(item))]


def should_skip_repo_dir(path: Path, env_skip_dirs: list[Path]) -> bool:
    name = path.name
    if name.startswith((".", "_")) or name in {"testdata", "vendor", "node_modules"}:
        return True
    # os.walk(..., followlinks=False) never descends into symlinked directories;
    # prune them before probing metadata so an external symlink cannot abort scans.
    if path.is_symlink():
        return True
    for skip in env_skip_dirs:
        try:
            if os.path.samefile(path, skip):
                return True
        except FileNotFoundError:
            continue
    if _safe_is_file(path / "go.mod"):
        return True
    return _is_go_toolchain_root(path)


def go_tool_dirs(root: Path = ROOT) -> tuple[set[str], set[str]]:
    """Repository-relative directories whose tests run fresh.

    A non-test file counts when it runs the go tool; a _test.go file when it
    runs the go tool or any program that may read repository files.

    Returns (library, test): a non-test file is compiled into every test binary
    that imports its package; a _test.go file only into its own package's.
    """
    library: set[str] = set()
    test: set[str] = set()
    env_skip_dirs = go_env_skip_dirs()
    for directory, subdirs, files in os.walk(root):
        dir_path = Path(directory)
        subdirs[:] = sorted(
            d for d in subdirs if not should_skip_repo_dir(dir_path / d, env_skip_dirs)
        )
        for filename in files:
            if not filename.endswith(".go"):
                continue
            text = (dir_path / filename).read_text(encoding="utf-8", errors="replace")
            rel = dir_path.relative_to(root).as_posix()
            if runs_go_tool(text):
                (test if filename.endswith("_test.go") else library).add(rel)
            elif filename.endswith("_test.go") and runs_external_program(text):
                test.add(rel)
    return library, test


def test_binary_deps(packages: list[str], tags: str) -> dict[str, set[str]]:
    """Import paths linked into each package's test binary.

    "pkg.test" is the test main. Its Deps cover the package, its internal and
    external test files, and everything they import. Packages with no test
    binary are absent.
    """
    if not packages:
        return {}
    cmd = ["go", "list", "-test"]
    if tags:
        cmd.extend(["-tags", tags])
    cmd.extend(["-f", '{{.ImportPath}}|{{join .Deps " "}}', *packages])
    result = subprocess.run(cmd, check=True, text=True, capture_output=True, cwd=ROOT)
    test_deps: dict[str, set[str]] = {}
    for line in result.stdout.splitlines():
        name, _, deps = line.partition("|")
        if name.endswith(".test"):
            test_deps[name[: -len(".test")]] = set(deps.split())
    return test_deps


def fresh_from_deps(packages: list[str], deps: dict[str, set[str]]) -> list[str]:
    """Packages whose linked test binary includes a go-tool-running file."""
    module = module_path()
    library_dirs, test_dirs = go_tool_dirs()
    as_package = lambda d: f"{module}/{d}" if d != "." else module  # noqa: E731
    tool_packages = {as_package(d) for d in library_dirs}
    self_fresh = {as_package(d) for d in test_dirs}
    fresh = []
    for pkg in packages:
        linked = deps.get(pkg, set()) | {pkg}
        if pkg in self_fresh or {d.split(" ")[0] for d in linked} & tool_packages:
            fresh.append(pkg)
    return fresh


def fresh_packages(packages: list[str], tags: str) -> list[str]:
    """The subset of packages whose test binary includes a go-tool-running file."""
    if not packages:
        return []
    return fresh_from_deps(packages, test_binary_deps(packages, tags))


def shared_signing_coverage_imports() -> tuple[str, ...]:
    """Shared signing helpers whose statements consumer tests execute."""
    module = module_path()
    return (
        f"{module}/internal/signedexport",
        f"{module}/internal/testsignedexport",
    )


def coverpkg_from_deps(packages: list[str], deps: dict[str, set[str]]) -> str:
    """Comma-separated -coverpkg patterns, or "" when no consumer imports a helper.

    -coverpkg replaces the default, which is the package being tested. The
    pattern list therefore names every selected package and only the shared
    helpers a different selected test binary actually links. A shard that does
    not import either helper gets no flag, so its coverage command and cache
    key stay unchanged. A helper's own test binary is not a consumer of itself.
    """
    if not packages:
        return ""
    shared = shared_signing_coverage_imports()
    shared_set = set(shared)
    used: set[str] = set()
    for pkg in packages:
        if pkg in shared_set:
            continue
        used |= deps.get(pkg, set()) & shared_set
    if not used:
        return ""
    ordered: list[str] = []
    seen: set[str] = set()
    for pkg in [*packages, *[name for name in shared if name in used]]:
        if pkg not in seen:
            seen.add(pkg)
            ordered.append(pkg)
    return ",".join(ordered)


_COVER_BLOCK_RE = re.compile(r"^(?P<loc>\S+\.go:\d+\.\d+,\d+\.\d+) (?P<stmts>\d+) (?P<count>\d+)$")


def merge_cover_profiles(paths: list[Path], output: Path) -> None:
    """Write one set-mode profile, keeping the highest count for each block.

    go test concatenates each package fragment. With -coverpkg the same block
    is repeated, and a package that linked a file without running it records
    a zero. The highest count matches the merge in
    scripts/coverage-with-subprocess.sh: a zero does not drop a hit, and two
    hits do not become two blocks. Missing paths are skipped, matching a
    package list that produced no profile.
    """
    merged: dict[str, tuple[str, int]] = {}
    for path in paths:
        if not path.is_file():
            continue
        lines = path.read_text(encoding="utf-8").splitlines()
        if not lines:
            continue
        if lines[0] != "mode: set":
            raise ValueError(f"{path} does not start with mode: set")
        for line in lines[1:]:
            if not line:
                continue
            match = _COVER_BLOCK_RE.fullmatch(line)
            if not match:
                raise ValueError(f"{path} has a malformed coverage block")
            loc, stmts, count_text = match.group("loc"), match.group("stmts"), match.group("count")
            count = int(count_text)
            previous = merged.get(loc)
            if previous is None:
                merged[loc] = (stmts, count)
                continue
            if previous[0] != stmts:
                raise ValueError(f"{path} changes the statement count for {loc}")
            if count > previous[1]:
                merged[loc] = (stmts, count)
    body = [f"{loc} {stmts} {count}" for loc, (stmts, count) in sorted(merged.items())]
    text = "mode: set\n"
    if body:
        text += "\n".join(body) + "\n"
    output.write_text(text, encoding="utf-8")


def module_path() -> str:
    for line in (ROOT / "go.mod").read_text(encoding="utf-8").splitlines():
        if line.startswith("module "):
            return line.split()[1]
    raise ValueError("go.mod has no module line")


# Linux's include/uapi/linux/binfmts.h sets MAX_ARG_STRLEN to PAGE_SIZE * 32
# (128 KiB with 4 KiB pages), including the terminating NUL,
# and `go test` forwards the selector to the test binary as one argument. Keep
# clear of that with room for the flag prefix; fail here instead of at exec if
# even the compact selector outgrows the limit.
MAX_SELECTOR_BYTES = 120_000
MIN_MEASURED_RATIO = 0.9
SELECTOR_WARN_RATIO = 0.80

# Top-level functions `go test` runs under -run/-skip. Matching is deliberately
# loose (a helper such as `func TestHelper(x int)` is also listed): an extra
# name only shifts balance, while a missed name still runs in the last
# sub-shard. Receivers (`func (r T) TestX`) are methods, never tests.
TEST_FUNC_RE = re.compile(r"^func[ \t]+((?:Test|Fuzz|Example)\w*)[ \t]*[\[(]", re.MULTILINE)
TEST_KIND_PREFIXES = ("Test", "Fuzz", "Example")


def list_packages(
    tags: str, root: Path | None = None, tests_only: bool = False, timeout: float | None = None,
) -> list[str]:
    cmd = ["go", "list"]
    if tags:
        cmd.extend(["-tags", tags])
    if tests_only:
        cmd.extend(["-f", "{{if or .TestGoFiles .XTestGoFiles}}{{.ImportPath}}{{end}}"])
    cmd.append("./...")
    try:
        result = subprocess.run(cmd, check=True, text=True, capture_output=True, cwd=root or ROOT, timeout=timeout)
    except subprocess.TimeoutExpired:
        raise ValueError("changed-test measurement timeout: package discovery") from None
    return [line for line in result.stdout.splitlines() if line]


def package_suffix(package: str) -> str:
    marker = "/internal/"
    if marker not in package:
        return ""
    # Classify from the first internal/ directory. Using the last occurrence
    # would incorrectly move internal/foo/internal/proxy into the proxy shard.
    return "internal/" + package.split(marker, 1)[1]


def package_in_tree(package: str, root: str) -> bool:
    suffix = package_suffix(package)
    return suffix == root or suffix.startswith(root + "/")


def package_in_heavy_tree(package: str, tree: str) -> bool:
    root = HEAVY_TREES[tree]
    scope = TREE_SCOPE.get(tree, "tree")
    suffix = package_suffix(package)
    if scope == "root":
        return suffix == root
    if scope == "descendants":
        return suffix.startswith(root + "/")
    return package_in_tree(package, root)


def shard_tree(shard: str) -> tuple[str, int, int] | None:
    """Return (tree, sub-shard index, sub-shard count) for a heavy shard."""
    if shard in HEAVY_TREES and TEST_SPLITS.get(shard, 1) == 1:
        return shard, 0, 1
    tree, sep, index = shard.rpartition("-")
    if sep and tree in TEST_SPLITS and index.isdigit():
        count = TEST_SPLITS[tree]
        position = int(index)
        if 0 <= position < count and shard == f"{tree}-{position}":
            return tree, position, count
    return None


# One shard per distinct package list: the first sub-shard of each split tree
# stands for all of its sub-shards, which select the same packages.
PACKAGE_SHARDS = tuple(
    shard for shard in SHARDS if shard in REST_SHARDS or shard_tree(shard)[1] == 0
)


def select_packages(
    packages: list[str], shard: str, package_weights: dict[str, float] | None = None
) -> list[str]:
    """Return the packages a shard runs.

    Rest packages are dealt round-robin by name, or, with measured package
    seconds, packed longest first onto the least-loaded rest shard. Either way
    every rest package lands in exactly one rest shard.
    """
    heavy_trees = tuple(HEAVY_TREES)
    if shard in REST_SHARDS:
        rest_packages = sorted(
            pkg for pkg in packages if not any(package_in_heavy_tree(pkg, tree) for tree in heavy_trees)
        )
        shard_index = REST_SHARDS.index(shard)
        if package_weights:
            buckets = partition_names(rest_packages, len(REST_SHARDS), package_weights)
            return buckets[shard_index]
        return [pkg for index, pkg in enumerate(rest_packages) if index % len(REST_SHARDS) == shard_index]

    located = shard_tree(shard)
    if located is None:
        raise ValueError(f"unknown shard {shard!r}")
    selected = [pkg for pkg in packages if package_in_heavy_tree(pkg, located[0])]
    if not selected:
        raise ValueError(f"no packages matched shard {shard!r}")
    return selected


def tree_test_names(root: Path, scope: str = "tree") -> list[str]:
    """Inventory top-level test, fuzz and example names under a package tree."""
    names: set[str] = set()
    for directory, subdirs, files in os.walk(root):
        # testdata holds fixtures the go tool never compiles as package tests.
        subdirs[:] = sorted(d for d in subdirs if d != "testdata")
        if scope == "root":
            subdirs[:] = []
        if scope == "descendants" and Path(directory) == root:
            continue
        for filename in files:
            if filename.endswith("_test.go"):
                text = (Path(directory) / filename).read_text(encoding="utf-8", errors="replace")
                names.update(TEST_FUNC_RE.findall(text))
    return sorted(names)


def name_bucket(name: str, count: int) -> int:
    """Stable bucket for a test name: independent of order, run, and hash seed."""
    digest = hashlib.sha256(name.encode("utf-8")).digest()
    return int.from_bytes(digest[:8], "big") % count


def exact_names_regex(names: list[str]) -> str:
    """Return a Go regexp that matches exactly the given top-level names.

    Both anchors sit outside one group, so `TestScan` cannot match
    `TestScanTextForDLP` and nothing can match a longer or shorter name. Names
    share literal prefixes in a radix tree to keep the argument short.
    The pattern contains no `/`, so go test applies it to top-level names and
    leaves every subtest of a selected test to run.
    """
    if not names:
        raise ValueError("refusing to build a selector for an empty name set")

    def compact(values: list[str]) -> str:
        # Sorted endpoints determine the common prefix of the whole group.
        # Consume it at once so long names do not add one stack frame per char.
        prefix = os.path.commonprefix((values[0], values[-1]))
        branches: dict[str, list[str]] = {}
        for value in values:
            rest = value[len(prefix):]
            branches.setdefault(rest[:1], []).append(rest)
        alternatives = [compact(rests) if char else "" for char, rests in branches.items()]
        suffix = alternatives[0] if len(alternatives) == 1 else "(?:" + "|".join(alternatives) + ")"
        # An empty alternative preserves a name that is also another's prefix.
        return re.escape(prefix) + suffix

    return "^(?:" + compact(sorted(set(names))) + ")$"


def load_durations(path: Path = DURATIONS_FILE) -> dict[str, dict[str, float]]:
    """Read measured top-level test seconds per tree; a missing file means none."""
    if not path.exists():
        return {}
    data = json.loads(path.read_text(encoding="utf-8"))
    trees = data.get("trees") if isinstance(data, dict) else None
    if not isinstance(trees, dict):
        raise ValueError(f"{path.name}: expected a 'trees' object")
    return {tree: _seconds_map(path, tree, tests) for tree, tests in trees.items()}


def load_package_durations(path: Path = DURATIONS_FILE) -> dict[str, float]:
    """Read measured seconds per rest-shard package; absent means round-robin."""
    if not path.exists():
        return {}
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or "packages" not in data:
        return {}
    return _seconds_map(path, "packages", data["packages"])


def _seconds_map(path: Path, label: str, values: object) -> dict[str, float]:
    if not isinstance(values, dict):
        raise ValueError(f"{path.name}: {label!r} must map names to seconds")
    clean: dict[str, float] = {}
    for name, seconds in values.items():
        if not isinstance(seconds, (int, float)) or isinstance(seconds, bool) or not math.isfinite(seconds) or seconds < 0:
            raise ValueError(f"{path.name}: {label}.{name} must be non-negative seconds")
        clean[name] = float(seconds)
    return clean


def partition_names(
    names: list[str], count: int, weights: dict[str, float] | None = None
) -> list[list[str]]:
    """Split names into count buckets.

    Without weights a name's bucket is a stable hash, which balances counts but
    not time. With measured weights, names are packed longest first onto the
    least-loaded bucket so a few slow tests cannot pile onto one shard. A name
    with no measurement is charged the median measured time. Ties break on the
    bucket index and names are visited in a fixed order, so the result depends
    only on the inputs.
    """
    unique = sorted(set(names))
    buckets: list[list[str]] = [[] for _ in range(count)]
    if not weights:
        for name in unique:
            buckets[name_bucket(name, count)].append(name)
        return buckets
    known = sorted(weights[name] for name in unique if name in weights)
    default = max(known[len(known) // 2] if known else 1.0, MIN_UNMEASURED_SECONDS)
    loads = [0.0] * count
    for name in sorted((n for n in unique if weights.get(n, default) > 0), key=lambda n: (-weights.get(n, default), n)):
        # Equal loads (including all-zero measurements) fall back to the
        # bucket with the fewest names, so no bucket is left empty.
        target = min(range(count), key=lambda i: (loads[i], len(buckets[i]), i))
        buckets[target].append(name)
        loads[target] += weights.get(name, default)
    for name in (n for n in unique if weights.get(n, default) == 0):
        target = min(range(count), key=lambda i: (len(buckets[i]), loads[i], i))
        buckets[target].append(name)
    for bucket in buckets:
        bucket.sort()
    return buckets


def shard_selector(
    shard: str, names: list[str] | None = None, weights: dict[str, float] | None = None
) -> str:
    """Return newline-separated go test flags for a shard, or "" when it runs all tests.

    With names omitted, the real inventory and the checked-in durations are
    used. Passing names without weights keeps the unweighted hash split.
    """
    located = shard_tree(shard)
    if located is None or located[2] == 1:
        if located is None and shard not in REST_SHARDS:
            raise ValueError(f"unknown shard {shard!r}")
        return ""
    tree, index, count = located
    return tree_selector(tree, index, count, names, weights, "TEST_SPLITS")


def _unanchor_exact_names_regex(pattern: str) -> str:
    if pattern.startswith("^(?:") and pattern.endswith(")$"):
        return pattern[4:-2]
    raise ValueError(f"unexpected exact_names_regex shape: {pattern[:32]!r}")


def _validate_prefix_bands(tree: str, prefixes: tuple[str, ...]) -> None:
    # Prove disjointness even for names the source inventory missed. Keep
    # the grammar small enough to expand each band to literal prefixes.
    seen: list[str] = []
    for prefix in prefixes:
        match = re.fullmatch(r"([A-Za-z0-9_]+)(?:\[([A-Za-z0-9])-([A-Za-z0-9])\])?", prefix)
        if not match:
            raise ValueError(f"invalid prefix band {prefix!r} for {tree!r}")
        stem, first, last = match.groups()
        literals = [stem]
        if first:
            if first > last or not re.fullmatch(r"[A-Z]{2}|[a-z]{2}|[0-9]{2}", first + last):
                raise ValueError(f"invalid prefix band {prefix!r} for {tree!r}")
            literals = [stem + chr(code) for code in range(ord(first), ord(last) + 1)]
        for literal in literals:
            if any(literal.startswith(old) or old.startswith(literal) for old in seen):
                raise ValueError(f"prefix bands for {tree!r} overlap on {literal!r}")
        seen.extend(literals)


def _band_groups(tree: str, names: list[str], prefixes: tuple[str, ...]) -> list[list[str]]:
    """Group unique names into len(prefixes) + 1 disjoint prefix bands."""
    _validate_prefix_bands(tree, prefixes)
    compiled = [re.compile(f"^(?:{prefix})") for prefix in prefixes]
    groups: list[list[str]] = [[] for _ in range(len(prefixes) + 1)]
    for name in sorted(set(names)):
        band = next((i for i, rx in enumerate(compiled) if rx.match(name)), len(prefixes))
        groups[band].append(name)
    return groups


def _allocate_band_counts(
    groups: list[list[str]], count: int, weights: dict[str, float] | None
) -> list[int]:
    """Distribute count shards across non-empty bands proportionally to load."""
    band_count = len(groups)
    shard_counts = [1] * band_count
    if weights:
        all_names = [name for group in groups for name in group]
        known = sorted(weights[name] for name in all_names if name in weights)
        default = max(known[len(known) // 2] if known else 1.0, MIN_UNMEASURED_SECONDS)
        band_loads = [sum(weights.get(name, default) for name in group) for group in groups]
    else:
        band_loads = [float(len(group)) for group in groups]
    for _ in range(count - band_count):
        eligible = [b for b in range(band_count) if shard_counts[b] < len(groups[b])]
        if not eligible:
            # More shards than names overall; assign deterministically so the
            # downstream empty-bucket guard fails closed cleanly.
            eligible = list(range(band_count))
        target = max(
            eligible,
            key=lambda b: (
                band_loads[b] / shard_counts[b],
                len(groups[b]) / shard_counts[b],
                b,
            ),
        )
        shard_counts[target] += 1
    return shard_counts


def tree_shard_buckets(
    tree: str,
    count: int,
    names: list[str],
    weights: dict[str, float] | None = None,
) -> tuple[list[list[str]], tuple[str, ...], list[int]]:
    """Partition tree's names into count buckets, respecting TREE_PREFIX_BANDS.

    Unlike tree_shard_plan, this does not reject empty buckets so synthetic
    budget fixtures with sparse inventories can still be priced.
    """
    prefixes = TREE_PREFIX_BANDS.get(tree, ())
    groups = _band_groups(tree, names, prefixes) if prefixes else [sorted(set(names))]
    use_bands = bool(prefixes) and count >= len(groups) and all(groups)
    if not use_bands:
        prefixes = ()
        groups = [sorted(set(names))]
        shard_counts = [count]
    else:
        shard_counts = _allocate_band_counts(groups, count, weights)

    buckets: list[list[str]] = []
    for group, band_shards in zip(groups, shard_counts):
        buckets.extend(partition_names(group, band_shards, weights))
    return buckets, prefixes, shard_counts


def tree_shard_plan(
    tree: str,
    count: int,
    names: list[str],
    weights: dict[str, float] | None = None,
) -> list[tuple[list[str], tuple[str, ...], bool]]:
    """Return per-shard (bucket_names, selector_args, is_catchall) for a split tree.

    When TREE_PREFIX_BANDS defines bands for tree and every band has at least
    one test (with count >= len(bands)), each band gets its own sub-shards so
    its catch-all -skip= only excludes earlier buckets from that band instead
    of the entire tree. Otherwise falls back to a single unbanded split.
    """
    all_buckets, prefixes, shard_counts = tree_shard_buckets(tree, count, names, weights)
    plan: list[tuple[list[str], tuple[str, ...], bool]] = []
    position = 0
    band_count = len(shard_counts)
    for band_idx, band_shards in enumerate(shard_counts):
        band_buckets = all_buckets[position : position + band_shards]
        for local_idx, bucket in enumerate(band_buckets):
            if not bucket:
                raise ValueError(f"sub-shard {tree}-{position} would select no tests")
            is_last_in_band = local_idx == band_shards - 1
            is_final_band = band_idx == band_count - 1
            if not is_last_in_band:
                args: tuple[str, ...] = ("-run=" + exact_names_regex(bucket),)
            elif not is_final_band:
                prefix = prefixes[band_idx]
                if band_shards == 1:
                    args = (f"-run=^{prefix}",)
                else:
                    earlier = [name for prev in band_buckets[:-1] for name in prev]
                    args = (f"-run=^{prefix}", "-skip=" + exact_names_regex(earlier))
            else:
                earlier = [name for prev in band_buckets[:-1] for name in prev]
                skip_branches = [f"{prefix}[\\s\\S]*" for prefix in prefixes]
                if earlier:
                    skip_branches.append(_unanchor_exact_names_regex(exact_names_regex(earlier)))
                args = ("-skip=^(?:" + "|".join(skip_branches) + ")$",)
            plan.append((bucket, args, is_last_in_band))
            position += 1
    return plan


def selector_args(selector: str) -> list[str]:
    """Split a shard selector string (one go test flag per line) into arguments."""
    return [line for line in selector.splitlines() if line]


def tree_selector(
    tree: str,
    index: int,
    count: int,
    names: list[str] | None = None,
    weights: dict[str, float] | None = None,
    splits_name: str = "TEST_SPLITS",
) -> str:
    """Return sub-shard index's selector when tree's tests split count ways."""
    if names is None:
        names = tree_test_names(ROOT / HEAVY_TREES[tree], TREE_SCOPE.get(tree, "tree"))
        if weights is None:
            weights = load_durations().get(tree)
    _, args, is_catchall = tree_shard_plan(tree, count, names, weights)[index]
    for arg in args:
        arg_bytes = len(arg.encode("utf-8"))
        if arg_bytes > MAX_SELECTOR_BYTES:
            if not is_catchall or arg.startswith("-run="):
                remedy = f"raise {splits_name}[{tree!r}]"
            else:
                # A band catch-all skips every earlier bucket in its band, so
                # raising splits inside the band makes its selector longer.
                remedy = (
                    f"the band's final sub-shard skips every earlier bucket in that band; lower {splits_name}[{tree!r}], "
                    "add TREE_PREFIX_BANDS, or split the tree's packages into separate heavy trees"
                )
            raise ValueError(
                f"selector for {tree}-{index} is {arg_bytes} bytes, over {MAX_SELECTOR_BYTES}; {remedy}"
            )
    return "\n".join(args)


def unit_shard_names() -> tuple[str, ...]:
    """Shard names of the no-race lane, heavy trees first, then rest shards."""
    names: list[str] = []
    for tree in HEAVY_TREES:
        count = UNIT_SPLITS.get(tree, 1)
        names.extend([tree] if count == 1 else [f"{tree}-{index}" for index in range(count)])
    return (*names, *UNIT_REST_SHARDS)


def unit_shard_tree(shard: str) -> tuple[str, int, int] | None:
    """Return (tree, index, count) for a no-race heavy shard, or None for rest."""
    if shard in UNIT_REST_SHARDS:
        return None
    if shard in HEAVY_TREES and UNIT_SPLITS.get(shard, 1) == 1:
        return shard, 0, 1
    tree, sep, index = shard.rpartition("-")
    count = UNIT_SPLITS.get(tree, 1)
    if sep and tree in HEAVY_TREES and count > 1 and index.isdigit() and shard == f"{tree}-{int(index)}":
        if int(index) < count:
            return tree, int(index), count
    raise ValueError(f"unknown no-race shard {shard!r}")


def unit_shard_packages(packages: list[str], shard: str) -> list[str]:
    """Packages a no-race shard runs; rest packages pack into UNIT_REST_SHARDS."""
    located = unit_shard_tree(shard)
    if located is None:
        heavy_trees = tuple(HEAVY_TREES)
        rest_packages = sorted(
            pkg for pkg in packages if not any(package_in_heavy_tree(pkg, tree) for tree in heavy_trees)
        )
        buckets = partition_names(rest_packages, len(UNIT_REST_SHARDS), load_package_durations())
        return buckets[UNIT_REST_SHARDS.index(shard)]
    selected = [pkg for pkg in packages if package_in_heavy_tree(pkg, located[0])]
    if not selected:
        raise ValueError(f"no packages matched no-race shard {shard!r}")
    return selected


def unit_shard_selector(shard: str, names: list[str] | None = None) -> str:
    """The no-race shard's newline-separated -run/-skip flags, or "" when it runs every test."""
    located = unit_shard_tree(shard)
    if located is None or located[2] == 1:
        return ""
    tree, index, count = located
    return tree_selector(tree, index, count, names, None, "UNIT_SPLITS")


def check_measured(durations: dict | None = None) -> int:
    """Fail when too few tests have a checked-in measurement.

    An unmeasured test is charged the median, so new tests still balance, but
    most names must be measured for the budget prediction to mean anything.
    """
    durations = load_durations() if durations is None else durations
    status = 0
    for tree, root in HEAVY_TREES.items():
        if tree not in TEST_SPLITS:
            continue
        names = set(tree_test_names(ROOT / root, TREE_SCOPE.get(tree, "tree")))
        measured = len(names & set(durations.get(tree, {})))
        print(f"{tree}: {measured} of {len(names)} tests measured")
        if not names or measured < MIN_MEASURED_RATIO * len(names):
            print(f"::error title=Shard measurements are stale::{tree} has measurements for {measured} of "
                  f"{len(names)} tests; commit a refreshed scripts/ci_test_durations.json")
            status = 1
    return status


def check_selectors(warn_ratio=SELECTOR_WARN_RATIO, verbose=False, names_by_tree=None, weights_by_tree=None) -> int:
    warnings = []
    try:
        for lane, shards, locate, selector_for in (
            ("race", SHARDS, shard_tree, shard_selector),
            ("unit", unit_shard_names(), unit_shard_tree, unit_shard_selector),
        ):
            for shard in shards:
                location = locate(shard) if names_by_tree is not None or weights_by_tree is not None else None
                names = names_by_tree.get(location[0]) if location and names_by_tree is not None else None
                weights = weights_by_tree.get(location[0]) if location and weights_by_tree is not None else None
                selector = selector_for(shard, names, weights) if lane == "race" else selector_for(shard, names)
                if not selector:
                    continue
                size = max(len(arg.encode("utf-8")) for arg in selector_args(selector))
                percent = size * 100 / MAX_SELECTOR_BYTES
                if verbose:
                    print(f"{lane} {shard}: {size} bytes ({percent:.1f}%)")
                if size >= int(MAX_SELECTOR_BYTES * warn_ratio):
                    warnings.append(f"{lane} {shard}: {size} bytes ({percent:.1f}%)")
    except ValueError as err:
        print(f"ci_test_packages.py: {err}", file=sys.stderr)
        return 1
    if warnings:
        print(
            "::warning title=CI selector nearing MAX_ARG_STRLEN::"
            + "; ".join(warnings)
            + ". Raise TEST_SPLITS/UNIT_SPLITS for large exact -run lists. For large -skip lists, split the band or the package tree."
        )
    return 0


def selector_selects(selector: str, name: str) -> bool:
    """Evaluate a selector (one or more -run/-skip flags) against a top-level name."""
    if not selector:
        return True
    for arg in selector_args(selector):
        flag, _, pattern = arg.partition("=")
        # Go's $ is strict. Python's $ also matches before a final newline.
        if name.endswith("\n") and pattern.endswith("$"):
            pattern = pattern[:-1] + r"\Z"
        matched = re.search(pattern, name) is not None
        if flag == "-run":
            if not matched:
                return False
        elif flag == "-skip":
            if matched:
                return False
        else:
            raise ValueError(f"unknown selector flag {flag!r}")
    return True


def go_test_list(packages: list[str], tags: str) -> list[str]:
    """Top-level names `go test -list` reports, one entry per (package, name)."""
    cmd = ["go", "test"]
    if tags:
        cmd.extend(["-tags", tags])
    cmd.extend(["-list", ".*", *packages])
    result = subprocess.run(cmd, check=True, text=True, capture_output=True, cwd=ROOT)
    names = []
    for line in result.stdout.splitlines():
        # Package status lines ("ok", "?") are not names. Benchmarks never run
        # in these shards (no -bench), so they are not part of the partition.
        if line.startswith(TEST_KIND_PREFIXES):
            names.append(line)
    return names


def partition_errors(listed: list[str], selectors: dict[str, str]) -> list[str]:
    """Return every listed name not selected by exactly one sub-shard."""
    errors = []
    for name in listed:
        picked = [shard for shard, selector in selectors.items() if selector_selects(selector, name)]
        if len(picked) != 1:
            errors.append(f"{name}: selected by {picked or 'no sub-shard'}")
    return errors


def check_partition(tags: str, only_tree: str | None = None) -> int:
    packages = list_packages(tags)
    status = 0
    for tree, count in TEST_SPLITS.items():
        if only_tree is not None and tree != only_tree:
            continue
        shards = [f"{tree}-{index}" for index in range(count)]
        tree_packages = select_packages(packages, shards[0])
        listed = go_test_list(tree_packages, tags)
        selectors = {shard: shard_selector(shard) for shard in shards}
        counts = {
            shard: sum(1 for name in listed if selector_selects(selectors[shard], name))
            for shard in shards
        }
        errors = partition_errors(listed, selectors)
        summary = " + ".join(f"{shard}={counts[shard]}" for shard in shards)
        print(f"{tree} (tags={tags or 'none'}): listed={len(listed)} {summary}")
        if errors or sum(counts.values()) != len(listed):
            status = 1
            for error in errors:
                print(f"  PARTITION ERROR {error}", file=sys.stderr)
    return status


def prediction_plan(tags: str) -> dict:
    """Freeze the inventory and packing weights used on both sides of a pair."""
    return {"trees": load_durations(), "packages": load_package_durations(),
            "names": {tree: tree_test_names(ROOT / root, TREE_SCOPE.get(tree, "tree")) for tree, root in HEAVY_TREES.items()},
            "inventory": list_packages(tags)}


def predicted_loads(
    tags: str, overrides: dict | None = None, plan: dict | None = None,
) -> dict[str, float]:
    """Predict each shard's test seconds from the checked-in measurements.

    A sub-shard's load is the summed time of its top-level tests; a name with
    no measurement is charged its tree's median. A rest shard's load is its
    summed package time divided by the packages it runs at once, bounded
    below by the longest indivisible package.
    """
    plan = prediction_plan(tags) if plan is None else plan
    baseline = plan["trees"]
    durations = {tree: dict(tests) for tree, tests in baseline.items()}
    for tree, tests in (overrides or {}).get("trees", {}).items():
        durations.setdefault(tree, {}).update(tests)
    loads: dict[str, float] = {}
    for tree, count in TEST_SPLITS.items():
        names = plan["names"][tree]
        weights = durations.get(tree, {})
        known = sorted(baseline.get(tree, {})[name] for name in set(names) if name in baseline.get(tree, {}))
        # Most tests round to 0.0s, so the median can be zero; an unmeasured
        # test must still cost something or a new slow test predicts free.
        default = max(known[len(known) // 2] if known else 1.0, MIN_UNMEASURED_SECONDS)
        # Cost the buckets CI really selects from the checked-in weights. An
        # in-memory repack would claim a balance no runner actually uses yet.
        raw_buckets, prefixes, shard_counts = tree_shard_buckets(tree, count, names, baseline.get(tree) or None)
        buckets = [list(bucket) for bucket in raw_buckets]
        # Names missed by the cheap source inventory run in whichever band's
        # catch-all selects them. AST-selected multiline declarations must still
        # be charged to that exact shard.
        compiled_prefixes = [re.compile(f"^(?:{prefix})") for prefix in prefixes]
        band_catchalls: list[int] = []
        offset = 0
        for band_shards in shard_counts:
            offset += band_shards
            band_catchalls.append(offset - 1)
        for extra in sorted(set((overrides or {}).get("trees", {}).get(tree, {})) - set(names)):
            band_idx = next(
                (idx for idx, rx in enumerate(compiled_prefixes) if rx.search(extra) is not None),
                len(band_catchalls) - 1,
            )
            buckets[band_catchalls[band_idx]].append(extra)
        for index, bucket in enumerate(buckets):
            loads[f"{tree}-{index}"] = sum(weights.get(name, default) for name in bucket)
    package_baseline = plan["packages"]
    package_weights = dict(package_baseline)
    package_weights.update((overrides or {}).get("packages", {}))
    packages = plan["inventory"]
    known = sorted(package_baseline.values())
    default = max(known[len(known) // 2] if known else 1.0, MIN_UNMEASURED_SECONDS)
    for shard in REST_SHARDS:
        selected = select_packages(packages, shard, package_baseline)
        seconds = [package_weights.get(pkg, default) for pkg in selected]
        loads[shard] = package_makespan(seconds, REST_PACKAGE_PARALLELISM)
    return loads


def package_makespan(seconds: list[float], slots: int) -> float:
    """Worst-case finish time of whole packages run on a fixed number of slots.

    go test -p starts packages in build-graph order, not longest first, so any
    estimate that assumes a good order can come in under the real shard time.
    For any order in which a free slot never sits idle while a package waits,
    the finish time is at most total/slots + (1 - 1/slots) * longest. That
    bound is what the budget is checked against. Three 350s packages on two
    slots therefore predict 700s, and a single package can never be divided.
    """
    if not seconds:
        return 0.0
    slots = max(slots, 1)
    return sum(seconds) / slots + (1 - 1 / slots) * max(seconds)


def _without_introduced(overrides: dict | None, base_overrides: dict | None, introduced: dict) -> dict:
    """Head weights with zero-base names and packages put back at their base cost.

    New tests and packages are stored as 0 on the base and their measured time
    on the head. Restoring that base cost shows the predicted time they add,
    without comparing a re-measured existing test to itself.
    """
    mixed: dict = {"trees": {}, "packages": {}}
    if overrides:
        mixed["trees"] = {tree: dict(tests) for tree, tests in overrides.get("trees", {}).items()}
        mixed["packages"] = dict(overrides.get("packages", {}))
    base_trees = (base_overrides or {}).get("trees", {})
    base_packages = (base_overrides or {}).get("packages", {})
    for tree, names in introduced.get("trees", {}).items():
        weights = mixed["trees"].setdefault(tree, {})
        known = base_trees.get(tree, {})
        for name in names:
            weights[name] = float(known.get(name, 0.0))
    for package in introduced.get("packages", ()):
        mixed["packages"][package] = float(base_packages.get(package, 0.0))
    return mixed


def check_budget(
    tags: str, budget: float, overrides: dict | None = None, base_overrides: dict | None = None,
    plan: dict | None = None, *, introduced: dict | None = None,
) -> int:
    # NaN compares false with everything, so it would pass every shard.
    if not math.isfinite(budget) or budget <= 0:
        print(f"ci_test_packages.py: budget must be a positive finite number of seconds, got {budget}", file=sys.stderr)
        return 2
    plan = prediction_plan(tags) if plan is None else plan
    loads = predicted_loads(tags, overrides, plan)
    base = predicted_loads(tags, base_overrides, plan) if base_overrides is not None else None
    # A name or package with no base weight contributes its full head measurement.
    # That charge is not run-to-run noise. Re-measured existing tests are: with
    # no sourced noise band, failing any increase there would fail unchanged
    # tests, so that increase is reported when the shard was already over.
    new_work: set[str] = set()
    if base is not None and introduced and (introduced.get("trees") or introduced.get("packages")):
        without = predicted_loads(tags, _without_introduced(overrides, base_overrides, introduced), plan)
        for shard, load in loads.items():
            if load > without[shard]:
                new_work.add(shard)
    over = {shard: load for shard, load in loads.items()
            if load > budget and (base is None or base[shard] <= budget or shard in new_work)}
    if base is not None:
        for shard, load in loads.items():
            if shard not in over and base[shard] > budget and load > base[shard]:
                print(f"::warning title=Shard already over budget::{shard} base={base[shard]:.0f}s "
                      f"head={load:.0f}s against the {budget:.0f}s budget; the debt predates this change")
    for shard in SHARDS:
        mark = "  OVER" if shard in over else ""
        comparison = ""
        if base is not None:
            comparison = f" base={base[shard]:.3f}s delta={loads[shard] - base[shard]:+.3f}s"
            debt = max(0.0, base[shard] - budget)
            if debt:
                comparison += f" inherited-debt={debt:.3f}s"
        print(f"{shard:12s} {loads[shard]:9.3f}s{comparison}{mark}")
    if base is not None:
        print(f"Paired predicted shard time: base={sum(base.values()):.3f}s "
              f"head={sum(loads.values()):.3f}s delta={sum(loads.values()) - sum(base.values()):+.3f}s")
    if over:
        if base is not None and any(base[shard] > budget for shard in over):
            why = " because this change added measured tests to a shard already over budget"
        elif base is not None:
            why = " and pushed over by this change"
        else:
            why = ""
        print(
            f"ci_test_packages.py: {len(over)} shard(s) predicted over the {budget:.0f}s budget "
            f"(tags={tags or 'none'}){why}; reduce test cost or review the shard allocation",
            file=sys.stderr,
        )
        return 1
    return 0


def changed_tests(base: str, head: str, tags: str = "") -> list[dict[str, str]]:
    """Compare parsed declarations at Git refs, independent of the working tree."""
    result = subprocess.run(
        ["go", "run", str(ROOT / "scripts/ci_changed_tests.go"), "--base", base, "--head", head, "--tags", tags],
        check=True, capture_output=True, text=True, cwd=ROOT,
    )
    return json.loads(result.stdout)


def changed_tests_with_impacted(
    base: str,
    head: str,
    tags: str = "",
    *,
    durations_file: Path | None = DURATIONS_FILE,
    near_ceiling_seconds: float = 180.0,
) -> dict:
    """Return direct changed tests plus bounded impacted and near-ceiling consumer tests."""
    command = [
        "go", "run", str(ROOT / "scripts/ci_changed_tests.go"),
        "--base", base, "--head", head, "--tags", tags, "--include-impacted",
    ]
    if durations_file is not None:
        command.extend([
            "--durations-file", str(durations_file),
            "--near-ceiling-seconds", f"{near_ceiling_seconds:g}",
        ])
    result = subprocess.run(
        command,
        check=True, capture_output=True, text=True, cwd=ROOT,
    )
    payload = json.loads(result.stdout)
    if (
        not isinstance(payload, dict)
        or not isinstance(payload.get("direct"), list)
        or not isinstance(payload.get("impacted"), list)
        or not isinstance(payload.get("truncated"), list)
    ):
        raise ValueError(f"unexpected --include-impacted payload shape: {type(payload).__name__}")
    return payload


def runnable_changed_tests(
    tests: list[dict[str, str]], tags: str, import_paths: dict[str, str] | None = None,
) -> dict[str, list[str]]:
    """Use Go's real build constraints, including race, OS and architecture.

    import_paths, when given, receives each selected source directory's import path.
    """
    selected: dict[str, list[str]] = {}
    for package in sorted({test["package"] for test in tests}):
        command = ["go", "list", "-e", "-json", "-tags", ",".join(filter(None, ["race", tags])), package]
        result = subprocess.run(command, check=True, capture_output=True, text=True, cwd=ROOT)
        info = json.loads(result.stdout)
        if not isinstance(info, dict):
            raise ValueError(f"unknown go list classification for {package}")
        # Build-constrained packages have no applicable files. Other errors
        # (such as an invalid package) must not silently become a no-op.
        if info.get("Error"):
            error = info["Error"].get("Err", "")
            # Nested modules are outside the main module's ./... race lane.
            if "main module" in error and "does not contain package" in error:
                continue
            if "build constraints exclude all Go files" in error:
                continue
            raise ValueError(info["Error"])
        if not isinstance(info.get("ImportPath"), str) or not info["ImportPath"]:
            raise ValueError(f"go list returned no import path for {package}")
        files = set(info.get("TestGoFiles", []) + info.get("XTestGoFiles", []))
        # A file this build's constraints exclude (an enterprise-only test in
        # an OSS run) is go list's IgnoredGoFiles; the other edition measures
        # it. A file in neither list is unclassified and fails closed.
        ignored = set(info.get("IgnoredGoFiles", []))
        names: set[str] = set()
        for test in tests:
            if test["package"] != package:
                continue
            name = Path(test["file"]).name
            if name in files:
                names.add(test["name"])
            elif name not in ignored:
                raise ValueError(f"go list did not classify {test['file']} for {package}")
        if not names:
            continue
        selected[info["ImportPath"]] = sorted(names)
        if import_paths is not None:
            import_paths[package] = info["ImportPath"]
    return selected


# Measurement deadline inside the job's 48-minute ceiling, leaving room for
# checkout, module download and compilation before measuring starts.
MEASURE_DEADLINE_SECONDS = 40 * 60
# go test's own -timeout for changed-test measurement. The full race lane allows
# 25 minutes as a hang detector; this pass keeps 15 so it fits its 48-minute job.
MEASURE_PACKAGE_TIMEOUT_SECONDS = 15 * 60
# Don't start a package with less time than this left.
MEASURE_MIN_START_SECONDS = 60
# Reserve time for impacted tests before measuring edited-only heads.
# Paired bases run after the impacted pass. Sized above
# IMPACTED_PACKAGE_TIMEOUT_SECONDS so at least one impacted package can run.
IMPACTED_RESERVE_SECONDS = 10 * 60
# Per-package timeout for bounded intra-package impacted race checks.
IMPACTED_PACKAGE_TIMEOUT_SECONDS = 8 * 60


@contextmanager
def measurement_base(base: str):
    """Check out the resolved base on this runner without moving the head."""
    revision = subprocess.run(
        ["git", "rev-parse", "--verify", base + "^{commit}"],
        check=True, capture_output=True, text=True, cwd=ROOT,
    ).stdout.strip()
    with tempfile.TemporaryDirectory(prefix="ci-changed-base-") as directory:
        root = Path(directory) / "base"
        subprocess.run(["git", "worktree", "add", "--detach", str(root), revision], check=True, cwd=ROOT)
        try:
            yield root
        finally:
            # Tests can write files into the base checkout. A plain remove
            # refuses that dirt and would replace a successful measurement,
            # or a measurement error, with a cleanup failure.
            removed = subprocess.run(
                ["git", "worktree", "remove", "--force", str(root)], cwd=ROOT,
            )
            if removed.returncode != 0 and sys.exc_info()[0] is None:
                raise subprocess.CalledProcessError(removed.returncode, removed.args)


class MeasurementDeadline(ValueError):
    """A package's measurement was still running when the shared deadline hit."""

    def __init__(self, message: str, *, elapsed: float | None = None) -> None:
        super().__init__(message)
        self.elapsed = elapsed


def measurement_recorded_failure(path: Path) -> bool:
    """Whether a deadline-killed run already recorded a test or package failure.

    The kill leaves no process exit code. A flushed fail event is the same
    failed measurement as a nonzero exit; ignoring it would keep the recorded
    weight and let that failure pass the gate.
    """
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue
        # go test -json reports a compile failure as build-fail (go help buildjson).
        if isinstance(event, dict) and event.get("Action") in ("fail", "build-fail"):
            return True
    return False


def run_measurement(command: list[str], stream, root: Path, remaining: float) -> int:
    """Bound compilation as well as tests, and reap descendants on timeout."""
    started = time.monotonic()
    with subprocess.Popen(command, stdout=stream, cwd=root, start_new_session=True) as process:
        try:
            return process.wait(timeout=remaining)
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, signal.SIGKILL)
            elapsed = max(0.0, time.monotonic() - started)
            process.wait()
            raise MeasurementDeadline(
                "changed-test measurement timeout",
                elapsed=elapsed,
            ) from None
        except BaseException:
            os.killpg(process.pid, signal.SIGKILL)
            process.wait()
            raise


def measured_selection(
    selected: dict[str, list[str]], whole: list[str], tags: str, path: Path,
    root: Path, remaining_seconds, *, clock=time.monotonic,
) -> dict:
    if __package__:
        from .ci_test_durations import load_durations, partial_overrides, selection_path, tree_for_package
    else:
        from ci_test_durations import load_durations, partial_overrides, selection_path, tree_for_package
    if not selected:
        return {"trees": {}, "packages": {}}
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as stream:
        for package, names in selected.items():
            remaining = remaining_seconds()
            if remaining < MEASURE_MIN_START_SECONDS:
                raise MeasurementDeadline(f"measurement deadline reached before {package}: {names}")
            # Use one common test timeout on both sides. The outer deadline
            # bounds the pair, including compilation; exhaustion never passes.
            command = ["go", "test", "-race", "-p=1", "-parallel=2",
                       f"-timeout={MEASURE_PACKAGE_TIMEOUT_SECONDS}s", "-count=1", "-json"]
            if tags:
                command.extend(["-tags", tags])
            if package not in whole:
                command.append("-run=" + exact_names_regex(names))
            command.append(package)
            print(f"Measuring {root}: " + shlex.join(command), flush=True)
            proc_started = clock()
            try:
                exit_code = run_measurement(command, stream, root, remaining)
            except MeasurementDeadline as exc:
                if exc.elapsed is None:
                    exc.elapsed = max(0.0, clock() - proc_started)
                raise
            if exit_code:
                raise ValueError(f"changed-test race run failed: {package}; inspect {path}")
    selection_path(path).write_text(
        json.dumps({"selected": selected, "whole": whole, "skipped": []}, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    # A successful process with no selected test result is not measurement.
    # Skipped tests, including new ones, provide no usable timing evidence.
    completed: set[tuple[str, str]] = set()
    pending: set[tuple[str, str]] = set()
    packages: set[str] = set()
    for line in path.read_text(encoding="utf-8").splitlines():
        event = json.loads(line)
        # Build events carry ImportPath, not Package (go help buildjson). Output
        # from a successful build, such as a compiler warning, is not a result;
        # a failed build also fails the go test process, which raises above.
        if isinstance(event, dict) and event.get("Action") == "build-output" and "Package" not in event:
            continue
        if not isinstance(event, dict) or event.get("Package") not in selected:
            raise ValueError(f"unexpected measurement event: {event}")
        package, name, action = event["Package"], event.get("Test"), event.get("Action")
        if action == "skip" and isinstance(name, str):
            # Whole rest packages can contain unrelated platform skips, and a
            # selected test can skip some of its subtests. Neither invalidates
            # the measured total. A selected top-level test may skip, such as
            # an environment-gated profiling test. It completes here when the
            # duration reader can keep its recorded weight; a skip is not a
            # full measurement.
            if name in selected[package]:
                tree = tree_for_package(package)
                # Rest packages have a measured whole-package total. Split
                # trees need a recorded test weight: collect() otherwise emits
                # a zero that bypasses the unmeasured-test budget floor.
                if tree is not None and name not in load_durations().get(tree, {}):
                    raise ValueError(f"selected test skipped without a recorded weight: {package}: {name}; "
                                     "record its weight from a full race run")
                completed.add((package, name))
            pending.discard((package, name))
            continue
        if action in ("pass", "fail", "skip"):
            elapsed = event.get("Elapsed")
            if action != "pass" or isinstance(elapsed, bool) or not isinstance(elapsed, (int, float)) or not math.isfinite(elapsed) or elapsed < 0:
                raise ValueError(f"unusable terminal measurement: {event}")
            if name is None:
                packages.add(package)
            else:
                completed.add((package, name))
                pending.discard((package, name))
        elif action == "run" and isinstance(name, str):
            pending.add((package, name))
    missing = {(pkg, name) for pkg, names in selected.items() for name in names} - completed
    if missing or pending or packages != set(selected):
        raise ValueError(f"selected tests produced no terminal result: {sorted(missing | pending)}; "
                         f"missing packages: {sorted(set(selected) - packages)}")
    return partial_overrides([path])


def merge_overrides(into: dict, more: dict) -> None:
    """Fold one package's measured weights into the run's overrides."""
    for tree, tests in more.get("trees", {}).items():
        weights = into["trees"].setdefault(tree, {})
        for name, seconds in tests.items():
            weights[name] = max(weights.get(name, 0.0), seconds)
    into["packages"].update(more.get("packages", {}))


def base_pair_needed(tags: str, head: dict, plan: dict) -> bool:
    """Whether any shard's head load is over the budget.

    check_budget fails only a shard whose head load exceeds the budget; the
    base decides whether such a shard's excess is this change's or inherited.
    When every shard fits at head, no base measurement can change the verdict.
    """
    return any(load > SHARD_BUDGET_SECONDS for load in predicted_loads(tags, head, plan).values())


def _escape_gh_command(text: str) -> str:
    return text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def _escape_md_cell(text: str) -> str:
    return text.replace("\r", " ").replace("\n", " ").replace("|", "\\|").replace("`", "'")


def _resolve_summary_path(summary_path: Path | None) -> Path | None:
    if summary_path is not None:
        return summary_path
    raw = os.environ.get("GITHUB_STEP_SUMMARY", "").strip()
    return Path(raw) if raw else None


def write_changed_race_summary(
    summary_path: Path | None,
    *,
    tags: str,
    direct_selected: dict[str, list[str]],
    direct_status: str = "measured",
    impacted_ran: list[tuple[str, int, float]],
    impacted_failed: list[str],
    impacted_incomplete: list[str],
    truncated: list[dict],
) -> None:
    """Append a concise Markdown summary to GITHUB_STEP_SUMMARY when configured."""
    target = _resolve_summary_path(summary_path)
    if target is None:
        return
    variant = tags or "oss"
    direct_count = sum(len(names) for names in direct_selected.values())
    impacted_count = sum(count for _, count, _ in impacted_ran)
    lines = [
        f"### Changed-test race summary ({_escape_md_cell(variant)})",
        "",
        "| Category | Packages | Tests | Status |",
        "| --- | ---: | ---: | --- |",
        f"| Direct changed tests | {len(direct_selected)} | {direct_count} | {_escape_md_cell(direct_status)} |",
        f"| Intra-package impacted race | {len(impacted_ran)} | {impacted_count} | "
        f"{'incomplete' if impacted_incomplete else ('failed' if impacted_failed else ('capped (0 runnable)' if not impacted_ran and truncated else ('none' if not impacted_ran else 'passed')))} |",
    ]
    if truncated:
        lines.extend([
            "",
            "#### Impacted selection cap truncations",
            "",
            "| Package | Reason | Selected | Candidates |",
            "| --- | --- | ---: | ---: |",
        ])
        for item in truncated:
            pkg = _escape_md_cell(str(item.get("package", "")))
            reason = _escape_md_cell(str(item.get("reason", "")))
            lines.append(
                f"| `{pkg}` | `{reason}` | "
                f"{item.get('selected', 0)} | {item.get('total_candidates', 0)} |"
            )
    if impacted_failed:
        lines.extend(["", "**Impacted race failures:** " + ", ".join(f"`{_escape_md_cell(pkg)}`" for pkg in impacted_failed)])
    if impacted_incomplete:
        lines.extend([
            "",
            "**Impacted race pass incomplete (deadline exhausted):** "
            + ", ".join(f"`{_escape_md_cell(pkg)}`" for pkg in impacted_incomplete),
        ])
    lines.append("")
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("a", encoding="utf-8") as stream:
        stream.write("\n".join(lines) + "\n")


def _check_race_test_ceilings(
    lines,
    *,
    max_test_seconds: float = 0.0,
    warn_test_seconds: float = 0.0,
    interrupted_elapsed: float | None = None,
) -> int:
    """Check go test -json lines against per-test early-warning and hard ceilings."""
    if max_test_seconds <= 0 and warn_test_seconds <= 0:
        return 0
    if __package__:
        from .summarize_go_test_json import (
            OVER_CEILING_STATUS,
            _escape_gh_command as _escape_summary_gh_command,
            format_duration,
            parse_events,
            report_tests_nearing_ceiling,
            report_tests_over_ceiling,
            tests_nearing_ceiling,
            tests_over_ceiling,
        )
    else:
        from summarize_go_test_json import (
            OVER_CEILING_STATUS,
            _escape_gh_command as _escape_summary_gh_command,
            format_duration,
            parse_events,
            report_tests_nearing_ceiling,
            report_tests_over_ceiling,
            tests_nearing_ceiling,
            tests_over_ceiling,
        )
    results = parse_events(lines)
    if warn_test_seconds > 0:
        nearing = tests_nearing_ceiling(results, warn_test_seconds, max_test_seconds)
        if nearing:
            report_tests_nearing_ceiling(nearing, warn_test_seconds, max_test_seconds)
    status = 0
    if max_test_seconds > 0:
        over = tests_over_ceiling(results, max_test_seconds)
        if over:
            report_tests_over_ceiling(over, max_test_seconds)
            status = OVER_CEILING_STATUS
    if interrupted_elapsed is not None:
        unfinished = sorted(
            (package, test)
            for package, result in results.items()
            for test, test_result in result.tests.items()
            if "/" not in test and test_result.action == "run"
        )
        # A paused parallel test may just be waiting for a sequential test.
        # Keep the fail-closed diagnostic when none of the tests is active.
        active = [(pkg, test) for pkg, test in unfinished if not results[pkg].tests[test].paused]
        unfinished = active or unfinished
        if unfinished:
            if max_test_seconds > 0 and interrupted_elapsed > max_test_seconds:
                for package, test in unfinished:
                    print(
                        "::error title=Unfinished test killed after package deadline::"
                        f"{_escape_summary_gh_command(package)} {_escape_summary_gh_command(test)} "
                        f"was still unfinished when the package hit the measurement deadline after "
                        f"{format_duration(interrupted_elapsed)}. Its individual test duration was not recorded, "
                        f"so compliance with the {format_duration(max_test_seconds)} ceiling could not be verified."
                    )
                    status = OVER_CEILING_STATUS
            elif warn_test_seconds > 0 and interrupted_elapsed > warn_test_seconds:
                ceiling_note = (
                    f" ({format_duration(max_test_seconds)} hard ceiling)"
                    if max_test_seconds > 0
                    else ""
                )
                for package, test in unfinished:
                    print(
                        "::warning title=Unfinished test killed after package early warning::"
                        f"{_escape_summary_gh_command(package)} {_escape_summary_gh_command(test)} "
                        f"was still unfinished when the package hit the measurement deadline after "
                        f"{format_duration(interrupted_elapsed)}, past the "
                        f"{format_duration(warn_test_seconds)} early warning{ceiling_note}; "
                        "its individual test duration was not recorded."
                    )
    return status


def run_impacted_race_tests(
    impacted_selected: dict[str, list[str]],
    truncated: list[dict],
    tags: str,
    remaining_seconds,
    *,
    clock=time.monotonic,
    summary_path: Path | None = None,
    direct_selected: dict[str, list[str]] | None = None,
    direct_status: str = "none",
    max_test_seconds: float = 0.0,
    warn_test_seconds: float = 0.0,
) -> int:
    """Run bounded impacted tests under -race without altering budget weights."""
    ran, failed, incomplete = _measure_impacted(
        impacted_selected, truncated, tags, remaining_seconds, clock, max_test_seconds, warn_test_seconds,
    )
    write_changed_race_summary(
        summary_path,
        tags=tags,
        direct_selected=direct_selected or {},
        direct_status=direct_status,
        impacted_ran=ran,
        impacted_failed=failed,
        impacted_incomplete=incomplete,
        truncated=truncated,
    )
    return 1 if (failed or incomplete) else 0


def _measure_impacted(
    impacted_selected: dict[str, list[str]], truncated: list[dict], tags: str,
    remaining_seconds, clock, max_test_seconds: float, warn_test_seconds: float,
) -> tuple[list[tuple[str, int, float]], list[str], list[str]]:
    if truncated:
        parts = [
            f"{item.get('package', '')} ({item.get('selected', 0)}/{item.get('total_candidates', 0)}, {item.get('reason', '')})"
            for item in truncated
        ]
        print("::notice title=Impacted race selection capped::" + _escape_gh_command("; ".join(parts)))

    ran: list[tuple[str, int, float]] = []
    failed: list[str] = []
    incomplete: list[str] = []
    ordered_packages = sorted(impacted_selected)

    for index, package in enumerate(ordered_packages):
        names = impacted_selected[package]
        remaining = remaining_seconds()
        if remaining < MEASURE_MIN_START_SECONDS:
            incomplete.extend(ordered_packages[index:])
            msg = (
                f"measurement deadline reached before {package}; remaining impacted packages were not "
                f"race-checked: {', '.join(incomplete)}. Split the pull request, narrow touched packages, "
                "or rerun if hosted runners were slow."
            )
            print("::error title=Impacted race pass incomplete::" + _escape_gh_command(msg), file=sys.stderr)
            break
        command = [
            "go", "test", "-race", "-p=1", "-parallel=2",
            f"-timeout={IMPACTED_PACKAGE_TIMEOUT_SECONDS}s", "-count=1", "-json",
        ]
        if tags:
            command.extend(["-tags", tags])
        command.append("-run=" + exact_names_regex(names))
        command.append(package)
        print(f"Race-checking impacted tests: {shlex.join(command)}", flush=True)
        deadline_hit = False
        exit_code = 0
        interrupted_elapsed: float | None = None
        with tempfile.TemporaryFile(mode="w+", encoding="utf-8", errors="replace") as log_stream:
            pkg_started = clock()
            try:
                exit_code = run_measurement(command, log_stream, ROOT, remaining)
            except MeasurementDeadline as exc:
                deadline_hit = True
                interrupted_elapsed = exc.elapsed if exc.elapsed is not None else max(0.0, clock() - pkg_started)
            elapsed = clock() - pkg_started
            log_stream.seek(0)
            output = log_stream.read()
        if output:
            sys.stdout.write(output)
            sys.stdout.flush()
        out_lines = output.splitlines() if output else []
        ceiling_status = (
            _check_race_test_ceilings(
                out_lines,
                max_test_seconds=max_test_seconds,
                warn_test_seconds=warn_test_seconds,
                interrupted_elapsed=interrupted_elapsed,
            )
            if out_lines
            else 0
        )
        if deadline_hit:
            incomplete.extend(ordered_packages[index:])
            msg = (
                f"measurement deadline hit while race-checking {package}; remaining impacted packages: "
                f"{', '.join(incomplete)}. Split the pull request, narrow touched packages, "
                "or rerun if hosted runners were slow."
            )
            print("::error title=Impacted race pass incomplete::" + _escape_gh_command(msg), file=sys.stderr)
            break
        if exit_code != 0:
            failed.append(package)
            msg = f"{package} failed under -race (exit {exit_code})"
            print("::error title=Impacted race test failed::" + _escape_gh_command(msg), file=sys.stderr)
            break
        # Verify every selected top-level test produced a terminal go test -json
        # event so a TestMain that exits 0 without calling m.Run() cannot pass.
        completed: set[str] = set()
        pkg_terminal = False
        for raw_line in out_lines:
            raw_line = raw_line.strip()
            if not raw_line:
                continue
            try:
                event = json.loads(raw_line)
            except json.JSONDecodeError:
                continue
            if not isinstance(event, dict) or event.get("Package") != package:
                continue
            action = event.get("Action")
            test_name = event.get("Test")
            if isinstance(test_name, str) and action in ("pass", "skip"):
                completed.add(test_name)
            elif test_name is None and action in ("pass", "skip"):
                pkg_terminal = True
        missing = sorted(set(names) - completed)
        if missing or not pkg_terminal:
            incomplete.append(package)
            msg = (
                f"{package} exited 0 without terminal test results for selected impacted tests: "
                f"{', '.join(missing) if missing else 'package pass event missing'}"
            )
            print("::error title=Impacted race pass incomplete::" + _escape_gh_command(msg), file=sys.stderr)
            break
        if ceiling_status != 0:
            failed.append(package)
            break
        ran.append((package, len(names), elapsed))

    return ran, failed, incomplete


def measure_changed_tests(
    tests: list[dict[str, str]], tags: str, json_out: Path, base: str,
    deadline_seconds: float = MEASURE_DEADLINE_SECONDS, clock=time.monotonic,
    *,
    impacted: list[dict[str, str]] | None = None,
    truncated: list[dict] | None = None,
    summary_path: Path | None = None,
    max_test_seconds: float = 0.0,
    warn_test_seconds: float = 0.0,
) -> int:
    if __package__:
        from .ci_test_durations import selection_path, tree_for_package
    else:
        from ci_test_durations import selection_path, tree_for_package
    # Resolve even an empty selection: an unknown base must never become a
    # successful "no changed tests" result.
    started = clock()
    remaining_seconds = lambda: deadline_seconds - (clock() - started)  # noqa: E731
    with measurement_base(base) as base_root:
        for test in tests:
            if not isinstance(test, dict) or not all(isinstance(test.get(key), str) and test[key]
                                                    for key in ("package", "file", "name")) or type(test.get("new")) is not bool:
                raise ValueError(f"unknown changed-test classification: {test}")
        if impacted:
            for item in impacted:
                if not isinstance(item, dict) or not all(isinstance(item.get(key), str) and item[key]
                                                         for key in ("package", "file", "name", "reason")):
                    raise ValueError(f"unknown impacted-test classification: {item}")
        import_paths: dict[str, str] = {}
        selected = runnable_changed_tests(tests, tags, import_paths) if tests else {}
        impacted_selected = runnable_changed_tests(impacted, tags) if impacted else {}
        for pkg, names in list(impacted_selected.items()):
            remaining_names = sorted(set(names) - set(selected.get(pkg, ())))
            if remaining_names:
                impacted_selected[pkg] = remaining_names
            else:
                del impacted_selected[pkg]
        if not selected:
            if impacted_selected or truncated:
                return run_impacted_race_tests(
                    impacted_selected,
                    truncated or [],
                    tags,
                    remaining_seconds,
                    clock=clock,
                    summary_path=summary_path,
                    direct_selected={},
                    max_test_seconds=max_test_seconds,
                    warn_test_seconds=warn_test_seconds,
                )
            print(f"No added or changed runnable tests (tags={tags or 'none'}); race measurement is a no-op")
            return 0
        plan = prediction_plan(tags)
        new: dict[str, set[str]] = {}
        for test in tests:
            package = import_paths.get(test["package"])
            if package and test["new"] and test["name"] in selected.get(package, []):
                new.setdefault(package, set()).add(test["name"])
        whole = sorted(pkg for pkg in selected if tree_for_package(pkg) is None)
        impacted_reserve = IMPACTED_RESERVE_SECONDS if impacted_selected else 0.0
        reserved_remaining = lambda: remaining_seconds() - impacted_reserve  # noqa: E731
        # Base discovery can fetch modules the head doesn't share; keep it
        # inside the pair's deadline (and ahead of the impacted reserve when
        # impacted tests are selected) instead of the job's.
        unrecorded_new_rest = [pkg for pkg in whole if pkg in new and pkg not in plan.get("packages", {})]

        def discover_base(remaining, allow_fallback):
            if remaining() > 0:
                try:
                    return set(list_packages(",".join(filter(None, ["race", tags])), root=base_root,
                                             tests_only=True, timeout=remaining()))
                except ValueError as err:
                    if not allow_fallback or "package discovery" not in str(err):
                        raise
            elif not allow_fallback:
                raise ValueError("measurement deadline reached before base package discovery")
            return None

        def select_base(packages):
            chosen = {}
            for package, names in selected.items():
                existing = sorted(set(names) - new.get(package, set()))
                if packages is not None and package not in packages:
                    if existing:
                        raise ValueError(f"existing changed tests have no base package: {package}: {existing}")
                elif package in whole or existing:
                    chosen[package] = existing
            return chosen

        discovered = discover_base(reserved_remaining, bool(impacted_selected) and not unrecorded_new_rest)
        base_selected = select_base(discovered)
        base_path = json_out.with_suffix(".base.json")
        # A new test has no recorded weight, so its head run is the one
        # measurement the gate can't do without. Measure every head first,
        # packages with new tests before edited-only ones. The gate fails only a
        # shard whose head load is over the budget, so when every shard fits at
        # head the bases cannot change the verdict and are not run. Otherwise
        # measure the bases while time remains, new-test packages first. A
        # new-test base that misses the deadline keeps its recorded weight, the
        # comparator the gate used before paired runs. An edited-only package
        # whose head misses the deadline keeps its recorded weight on both
        # sides. One whose head ran but whose base misses the deadline keeps
        # that head and the recorded base: the base is what excuses an
        # over-budget head, and dropping the head would let the recorded
        # weight pass in its place. Pairing every new-test package first
        # spent the deadline on whole rest packages' bases before the last new
        # test was reached.
        new_order = sorted(pkg for pkg in selected if pkg in new)
        edited_order = sorted(pkg for pkg in selected if pkg not in new)
        overrides: dict = {"trees": {}, "packages": {}}
        base_overrides: dict = {"trees": {}, "packages": {}}
        head_results: dict[str, dict] = {}
        head_stream_of: dict[str, Path] = {}
        head_ceiling_status = 0
        base_streams: list[Path] = []
        measured: list[str] = []
        base_measured: set[str] = set()
        base_skipped: list[str] = []
        base_seconds = head_seconds = 0.0
        stream_indices = itertools.count()
        over_ceiling: set[str] = set()

        def check_head_stream(package: str, stream: Path, *, interrupted_elapsed: float | None = None) -> None:
            nonlocal head_ceiling_status
            if not stream.exists():
                return
            stream_lines = stream.read_text(encoding="utf-8", errors="replace").splitlines()
            if not stream_lines:
                return
            status = _check_race_test_ceilings(
                stream_lines,
                max_test_seconds=max_test_seconds,
                warn_test_seconds=warn_test_seconds,
                interrupted_elapsed=interrupted_elapsed,
            )
            if status:
                over_ceiling.add(package)
            head_ceiling_status = max(head_ceiling_status, status)

        def measure(package: str, base_side: bool, budget_remaining=None) -> dict:
            nonlocal base_seconds, head_seconds
            index = next(stream_indices)
            stream = json_out.with_suffix(f".{'base' if base_side else 'head'}.{index}.json")
            names = base_selected[package] if base_side else selected[package]
            pair_started = clock()
            try:
                result = measured_selection(
                    {package: names}, [package] if package in whole else [], tags, stream,
                    base_root if base_side else ROOT, budget_remaining or remaining_seconds,
                    clock=clock,
                )
            except MeasurementDeadline as exc:
                if not base_side:
                    check_head_stream(package, stream, interrupted_elapsed=exc.elapsed)
                # A fail event already flushed has no exit code after the kill.
                # That is a failed measurement on either side, not an unmeasured
                # package that keeps its recorded weight.
                if measurement_recorded_failure(stream):
                    raise ValueError(f"changed-test race run failed: {package}; inspect {stream}") from None
                raise
            except ValueError:
                if not base_side:
                    check_head_stream(package, stream)
                raise
            if base_side:
                base_seconds += clock() - pair_started
                base_streams.append(stream)
                base_measured.add(package)
            else:
                head_seconds += clock() - pair_started
                head_stream_of[package] = stream
                measured.append(package)
                check_head_stream(package, stream)
            return result

        def keep_skipped_records(sides: tuple[dict, ...], unmeasured: dict[str, list[str]]) -> None:
            # Tree weights are keyed by test name. If a measured package, or a
            # new test's zero base, shares a name with a skipped package, it
            # must not lower that skipped test's recorded weight on any side.
            for package, names in unmeasured.items():
                tree = tree_for_package(package)
                if tree is None:
                    continue
                recorded = plan.get("trees", {}).get(tree, {})
                for name in names:
                    for side in sides:
                        weights = side["trees"].get(tree, {})
                        if name in weights:
                            weights[name] = max(weights[name], float(recorded.get(name, 0.0)))
                        elif name in recorded:
                            # The cheap declaration inventory can miss a name; an
                            # explicit override keeps its recorded load counted.
                            side["trees"].setdefault(tree, {})[name] = float(recorded[name])

        for package in new_order:
            if remaining_seconds() < MEASURE_MIN_START_SECONDS:
                raise ValueError(
                    f"measurement deadline reached before {package}; new tests have no recorded "
                    f"weight, so they can't be left unmeasured: {sorted(new[package])}. Split the "
                    "pull request or record their weights from a full race run.")
            head_results[package] = measure(package, base_side=False)

        def measure_edited(packages, remaining):
            deferred = []
            for package in packages:
                if package in over_ceiling or remaining() < MEASURE_MIN_START_SECONDS:
                    deferred.append(package)
                    continue
                try:
                    head_results[package] = measure(package, base_side=False, budget_remaining=remaining)
                except MeasurementDeadline:
                    deferred.append(package)
            return deferred

        skipped = measure_edited(edited_order, reserved_remaining)
        ran, failed, incomplete = [], [], []
        if impacted_selected or truncated:
            ran, failed, incomplete = _measure_impacted(
                impacted_selected, truncated or [], tags, remaining_seconds, clock,
                max_test_seconds, warn_test_seconds,
            )
        try:
            if impacted_selected and skipped:
                skipped = measure_edited(skipped, remaining_seconds)
            impacted_status = int(bool(failed or incomplete))
            head_only: dict = {"trees": {}, "packages": {}}
            for result in head_results.values():
                merge_overrides(head_only, result)
            skipped_heads = {pkg: selected[pkg] for pkg in skipped}
            keep_skipped_records((head_only,), skipped_heads)
            paired = base_pair_needed(tags, head_only, plan)
            if paired:
                # Impacted tests have finished. Reclaim their unused time for
                # discovery and comparisons, preserving new-test priority.
                if discovered is None and remaining_seconds() > 0:
                    discovered = discover_base(remaining_seconds, True)
                    base_selected = select_base(discovered)
                for package in new_order + edited_order:
                    if package not in head_results or package not in base_selected:
                        continue
                    if discovered is None or remaining_seconds() < MEASURE_MIN_START_SECONDS:
                        base_skipped.append(package)
                        continue
                    try:
                        merge_overrides(base_overrides, measure(package, base_side=True))
                    except MeasurementDeadline:
                        base_skipped.append(package)
            else:
                print("Every shard fits the budget at head; base measurement cannot change the verdict and was not run")
            for result in head_results.values():
                merge_overrides(overrides, result)
            head_streams = [head_stream_of[pkg] for pkg in measured]
            for target, streams in ((json_out, head_streams), (base_path, base_streams)):
                target.parent.mkdir(parents=True, exist_ok=True)
                with target.open("w", encoding="utf-8") as stream:
                    for part in streams:
                        stream.write(part.read_text(encoding="utf-8"))
            for package in skipped:
                print(f"::warning title=Changed test not re-measured::{package} kept its recorded weight on "
                      f"both sides; the {deadline_seconds:.0f}s measurement deadline was reached")
            for package in base_skipped:
                print(f"::warning title=Changed test base not re-measured::{package} was measured at head; "
                      f"its base kept its recorded weight because the {deadline_seconds:.0f}s measurement "
                      "deadline was reached")
            selection_path(json_out).write_text(json.dumps({
                "new": {pkg: sorted(names) for pkg, names in new.items()},
                "selected": selected, "whole": [pkg for pkg in whole if pkg in measured],
                "skipped": skipped,
            }, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            selection_path(base_path).write_text(json.dumps({
                "selected": {pkg: base_selected[pkg] for pkg in sorted(base_measured | set(skipped) | set(base_skipped))
                             if pkg in base_selected},
                "whole": [pkg for pkg in whole if pkg in base_measured],
                "skipped": sorted(pkg for pkg in [*skipped, *base_skipped] if pkg in base_selected),
            }, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            introduced: dict[str, dict | list] = {"trees": {}, "packages": []}
            base_packages = discovered if discovered is not None else set(plan.get("packages", {}))
            for package, names in new.items():
                tree = tree_for_package(package)
                if tree is not None:
                    # Full head measurement against an explicit zero base weight.
                    base_overrides["trees"].setdefault(tree, {}).update(dict.fromkeys(names, 0.0))
                    introduced["trees"].setdefault(tree, []).extend(names)
                elif package not in base_packages:
                    # No base package total exists to subtract. An existing rest
                    # package is measured whole on both sides, so a new test inside
                    # it stays on the re-measured path.
                    base_overrides["packages"][package] = 0.0
                    introduced["packages"].append(package)
            for package in base_skipped:
                # Edited-only packages stay on the ordinary comparison: measured
                # head against the recorded base. Only a package that added tests
                # charges a whole-package increase as new work, because that
                # increase includes tests the record does not know.
                if package not in whole or package not in new:
                    continue
                # Without a paired base, a whole-package increase cannot be
                # dismissed as timing noise: it includes newly added tests. Charge
                # any increase over the recorded total through the new-work check.
                recorded = plan.get("packages", {}).get(package)
                if recorded is None:
                    raise ValueError(f"unmeasured base has no recorded package weight: {package}; "
                                     "split the pull request or record its weight from a full race run")
                base_overrides["packages"][package] = recorded
                introduced["packages"].append(package)
            for tree in introduced["trees"]:
                introduced["trees"][tree] = sorted(set(introduced["trees"][tree]))
            introduced["packages"] = sorted(set(introduced["packages"]))
            # Applied after the zero-base charge so a shared name keeps its recorded base.
            keep_skipped_records((overrides, base_overrides), skipped_heads)
            # A missed base keeps only its existing names; newly added names still
            # have a zero base. Its measured head must not be raised to the record.
            keep_skipped_records((base_overrides,), {pkg: base_selected[pkg] for pkg in base_skipped})
            print(f"Paired measurement wall time: {clock() - started:.3f}s "
                  f"(shared deadline {deadline_seconds:.0f}s; base={base_seconds:.3f}s/{len(base_selected)} packages, "
                  f"head={head_seconds:.3f}s/{len(selected)} packages)")
            if not paired:
                budget_status = check_budget(tags, SHARD_BUDGET_SECONDS, overrides, None, plan)
            else:
                budget_status = check_budget(
                    tags, SHARD_BUDGET_SECONDS, overrides, base_overrides, plan, introduced=introduced,
                )
        except (subprocess.CalledProcessError, ValueError, OSError):
            if impacted is not None or truncated or summary_path is not None:
                write_changed_race_summary(
                    summary_path,
                    tags=tags,
                    direct_selected=selected,
                    direct_status="failed",
                    impacted_ran=ran,
                    impacted_failed=failed,
                    impacted_incomplete=incomplete,
                    truncated=truncated or [],
                )
            raise
        direct_issues: list[str] = []
        if budget_status != 0:
            direct_issues.append("over budget")
        if head_ceiling_status != 0:
            direct_issues.append("over test ceiling")
        if direct_issues:
            direct_status = "; ".join(direct_issues)
        elif skipped:
            direct_status = "partial (deadline)"
        else:
            direct_status = "passed"
        if impacted is not None or truncated or summary_path is not None:
            write_changed_race_summary(
                summary_path,
                tags=tags,
                direct_selected=selected,
                direct_status=direct_status,
                impacted_ran=ran,
                impacted_failed=failed,
                impacted_incomplete=incomplete,
                truncated=truncated or [],
            )
        return max(budget_status, head_ceiling_status, impacted_status)


def main() -> int:
    parser = argparse.ArgumentParser(description="Select CI package shard")
    parser.add_argument("--shard", choices=SHARDS, help="shard to print")
    parser.add_argument(
        "--unit-shard",
        choices=unit_shard_names(),
        help="no-race lane shard to print (packages, or its selector with --selector)",
    )
    parser.add_argument(
        "--fresh",
        choices=("only", "exclude"),
        help="with --unit-shard: print only the packages that must run with -count=1, or all the others",
    )
    parser.add_argument(
        "--list-unit-shards",
        action="store_true",
        help="print the no-race lane's shard names as a JSON list",
    )
    parser.add_argument("--tags", default="", help="go build tags for go list")
    parser.add_argument(
        "--selector",
        action="store_true",
        help="print go test -run/-skip flags for the shard, one per line",
    )
    parser.add_argument(
        "--check-partition",
        action="store_true",
        help="verify sub-shard selectors against go test -list (scoped to --shard's tree if given)",
    )
    parser.add_argument(
        "--check-budget",
        action="store_true",
        help="fail when the checked-in measurements predict any shard over the budget",
    )
    parser.add_argument("--check-measured", action="store_true", help="fail when too few tests have a checked-in measurement")
    parser.add_argument("--check-selectors", action="store_true", help="check selector byte headroom")
    parser.add_argument("--verbose", action="store_true", help="print selector sizes")
    parser.add_argument(
        "--budget-seconds",
        type=float,
        default=SHARD_BUDGET_SECONDS,
        help=f"predicted-load budget per shard (default {SHARD_BUDGET_SECONDS})",
    )
    parser.add_argument("--measurement-json", nargs="+", type=Path,
                        help="override weights with partial changed-test race JSON streams")
    parser.add_argument("--changed-tests-base", help="base revision for AST test selection")
    parser.add_argument("--changed-tests-head", default="HEAD", help="head revision for AST test selection")
    parser.add_argument("--include-impacted", action="store_true", help="also select and race-check bounded impacted and near-ceiling consumer tests")
    parser.add_argument("--measure-changed-tests", action="store_true", help="race-test the changed selection and check budget")
    parser.add_argument(
        "--max-test-seconds",
        type=float,
        default=0.0,
        help="fail --measure-changed-tests when any executed top-level test exceeds this many seconds (0 disables)",
    )
    parser.add_argument(
        "--warn-test-seconds",
        type=float,
        default=0.0,
        help="warn during --measure-changed-tests when any executed top-level test exceeds this many seconds (0 disables)",
    )
    parser.add_argument("--json-out", type=Path, default=Path("changed-tests.json"), help="changed-test race JSON output")
    parser.add_argument(
        "--write-coverpkg",
        type=Path,
        help="with --unit-shard, write -coverpkg patterns for the packages that would be printed",
    )
    parser.add_argument(
        "--merge-cover-profiles",
        type=Path,
        metavar="OUTPUT",
        help="merge set-mode coverage profiles named with --profile into OUTPUT",
    )
    parser.add_argument(
        "--profile",
        action="append",
        default=[],
        help="coverage profile to merge; missing paths are skipped",
    )
    args = parser.parse_args()

    if args.max_test_seconds < 0 or not math.isfinite(args.max_test_seconds):
        parser.error("--max-test-seconds must be a finite number of seconds, 0 or more")
    if args.warn_test_seconds < 0 or not math.isfinite(args.warn_test_seconds):
        parser.error("--warn-test-seconds must be a finite number of seconds, 0 or more")
    if args.merge_cover_profiles is not None and (
        args.write_coverpkg or args.unit_shard or args.shard or args.selector
        or args.fresh or args.list_unit_shards or args.check_partition or args.check_budget
        or args.check_measured or args.check_selectors or args.changed_tests_base
    ):
        parser.error("--merge-cover-profiles only accepts --profile")
    if args.write_coverpkg and not args.unit_shard:
        parser.error("--write-coverpkg requires --unit-shard")
    if args.write_coverpkg and args.selector:
        parser.error("--write-coverpkg cannot be combined with --selector")

    if args.merge_cover_profiles is not None:
        try:
            merge_cover_profiles([Path(profile) for profile in args.profile], args.merge_cover_profiles)
        except (OSError, ValueError) as err:
            print(f"ci_test_packages.py: {err}", file=sys.stderr)
            return 1
        return 0

    try:
        if args.changed_tests_base:
            if args.include_impacted:
                near_ceiling = args.warn_test_seconds if args.warn_test_seconds > 0 else 180.0
                payload = changed_tests_with_impacted(
                    args.changed_tests_base,
                    args.changed_tests_head,
                    args.tags,
                    near_ceiling_seconds=near_ceiling,
                )
                if args.measure_changed_tests:
                    return measure_changed_tests(
                        payload["direct"], args.tags, args.json_out, args.changed_tests_base,
                        impacted=payload["impacted"], truncated=payload["truncated"],
                        max_test_seconds=args.max_test_seconds,
                        warn_test_seconds=args.warn_test_seconds,
                    )
                print(json.dumps(payload, indent=2))
                return 0
            tests = changed_tests(args.changed_tests_base, args.changed_tests_head, args.tags)
            if args.measure_changed_tests:
                return measure_changed_tests(
                    tests, args.tags, args.json_out, args.changed_tests_base,
                    max_test_seconds=args.max_test_seconds,
                    warn_test_seconds=args.warn_test_seconds,
                )
            print(json.dumps(tests, indent=2))
            return 0
        if args.measure_changed_tests:
            parser.error("--measure-changed-tests needs --changed-tests-base")
        if args.include_impacted:
            parser.error("--include-impacted needs --changed-tests-base")
        if args.list_unit_shards:
            print(json.dumps(list(unit_shard_names())))
            return 0
        if args.unit_shard:
            if args.selector:
                print(unit_shard_selector(args.unit_shard))
                return 0
            packages = unit_shard_packages(list_packages(args.tags), args.unit_shard)
            deps: dict[str, set[str]] = {}
            if packages and (args.fresh or args.write_coverpkg):
                deps = test_binary_deps(packages, args.tags)
            if args.fresh and packages:
                fresh = set(fresh_from_deps(packages, deps))
                packages = [p for p in packages if (p in fresh) == (args.fresh == "only")]
            if args.write_coverpkg:
                visible = {pkg: deps.get(pkg, set()) for pkg in packages}
                patterns = coverpkg_from_deps(packages, visible)
                # A trailing newline lets `read` succeed. An empty plan stays
                # an empty file so the shell does not pass -coverpkg=.
                if patterns:
                    patterns += "\n"
                args.write_coverpkg.write_text(patterns, encoding="utf-8")
            print(" ".join(packages))
            return 0
        if args.check_budget:
            overrides = None
            if args.measurement_json:
                if __package__:
                    from .ci_test_durations import partial_overrides
                else:
                    from ci_test_durations import partial_overrides
                overrides = partial_overrides(args.measurement_json)
            budget_status = check_budget(args.tags, args.budget_seconds, overrides)
            return max(budget_status, check_selectors())
        if args.check_measured:
            return check_measured()
        if args.check_selectors:
            return check_selectors(verbose=args.verbose)
        if args.check_partition:
            tree = None
            if args.shard:
                located = shard_tree(args.shard)
                if located is None or located[2] == 1:
                    print(f"{args.shard} runs every test of its packages; no partition to check")
                    return 0
                tree = located[0]
            return check_partition(args.tags, tree)
        if not args.shard:
            parser.error("--shard is required")
        if args.selector:
            print(shard_selector(args.shard))
            return 0
        packages = select_packages(list_packages(args.tags), args.shard, load_package_durations())
    except (subprocess.CalledProcessError, ValueError, OSError) as err:
        print(f"ci_test_packages.py: {err}", file=sys.stderr)
        return 1

    print(" ".join(packages))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
