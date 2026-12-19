#!/usr/bin/env python3
# Copyright 2026 Pipelock contributors
# SPDX-License-Identifier: Apache-2.0
"""Diff-aware local preflight matching Pipelock's PR CI checks."""

from __future__ import annotations

import argparse
import ast
import contextlib
import fnmatch
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.ci_test_packages import HEAVY_TREES

# Must stay aligned with .github/workflows/ci.yaml's test-cross-target matrix.
CROSS_TARGETS: tuple[tuple[str, str], ...] = (
    ("linux", "arm64"),
    ("darwin", "amd64"),
    ("darwin", "arm64"),
    ("windows", "amd64"),
    ("windows", "arm64"),
)

SOURCE_EXTENSIONS = frozenset({".go", ".py", ".sh", ".rs", ".ts", ".js"})
MODULE_FILES = frozenset({"go.mod", "go.sum", "go.work"})
SKIP_RACE_SCRIPT_TESTS_ENV = "PIPELOCK_SKIP_SCRIPT_RACE_TESTS"
INDIRECT_RACE_SCRIPT_TESTS = frozenset({"scripts/test_ci_changed_tests.py", "scripts/test_ci_flake_hunter.py"})
GO_BUILD_LINE_RE = re.compile(r"^\s*//go:build(?:\s|$)")
PLUS_BUILD_LINE_RE = re.compile(r"^\s*//\s*\+build(?:\s|$)")
GIT_REPO_ENV_VARS = (
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_COMMON_DIR",
    "GIT_PREFIX",
)


def _clean_git_env(extra_env: dict[str, str] | None = None) -> dict[str, str]:
    env = os.environ.copy()
    for var in GIT_REPO_ENV_VARS:
        env.pop(var, None)
    if extra_env:
        env.update(extra_env)
    return env


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        check=True,
        capture_output=True,
        text=True,
        env=_clean_git_env(),
    ).stdout


def base_error(base_ref: str) -> str:
    return (f"cannot resolve base {base_ref!r}; run 'git fetch origin main' "
            "(or 'git fetch upstream main'), pass --base <ref>, or set PIPELOCK_PREFLIGHT_BASE=<ref>")


def _is_zero_oid(ref: str) -> bool:
    return len(ref) in (40, 64) and set(ref) == {"0"}


def resolve_base_commit(repo: Path, base_ref: str) -> str:
    """Resolve base_ref to an immutable commit SHA before entering detached snapshots."""
    try:
        return _git(repo, "rev-parse", "--verify", f"{base_ref}^{{commit}}").strip()
    except subprocess.CalledProcessError as exc:
        raise ValueError(base_error(base_ref)) from exc


@contextlib.contextmanager
def commit_snapshot(repo: Path, commit_sha: str):
    """Check out commit_sha in a clean temporary detached worktree and remove it on exit."""
    with tempfile.TemporaryDirectory(prefix="pipelock-preflight-") as tmpdir:
        snap = Path(tmpdir) / "worktree"
        no_hooks = Path(tmpdir) / "no-hooks"
        no_hooks.mkdir()
        try:
            _git(
                repo,
                "-c",
                f"core.hooksPath={no_hooks}",
                "-c",
                "core.sparseCheckout=false",
                "worktree",
                "add",
                "--detach",
                "--quiet",
                str(snap),
                commit_sha,
            )
            yield snap
        finally:
            remove = subprocess.run(
                ["git", "-C", str(repo), "worktree", "remove", "--force", str(snap)],
                capture_output=True,
                text=True,
                env=_clean_git_env(),
            )
            if remove.returncode != 0:
                shutil.rmtree(snap, ignore_errors=True)
                subprocess.run(
                    ["git", "-C", str(repo), "worktree", "prune"],
                    capture_output=True,
                    text=True,
                    env=_clean_git_env(),
                )


def parse_pre_push_stdin(text: str) -> list[tuple[str, str]]:
    """Parse Git pre-push hook stdin lines into (local_ref, local_sha) pairs."""
    refs: list[tuple[str, str]] = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) < 4:
            raise ValueError(f"malformed pre-push stdin line: {raw!r}")
        refs.append((parts[0], parts[1]))
    return refs


def check_pushed_refs(
    repo: Path, base_ref: str, pushed_entries: list[tuple[str, str]]
) -> tuple[str | None, list[tuple[str, list[str]]]]:
    """Resolve every pushed ref and return (base_sha, [(commit_sha, [labels]), ...]).

    Skips remote deletes (40/64-zero OIDs) and refs already contained in base_ref.
    Deduplicates identical ahead-of-base commit SHAs while preserving push order.
    """
    if not pushed_entries:
        print("ci_preflight: no refs being pushed; nothing to check")
        return None, []

    non_deletes = [(label, ref) for label, ref in pushed_entries if not _is_zero_oid(ref)]
    if not non_deletes:
        print("ci_preflight: remote delete push; nothing to check")
        return None, []

    base_sha: str | None = None
    relevant_by_sha: dict[str, list[str]] = {}
    contained_labels: list[str] = []

    for label, ref in non_deletes:
        try:
            pushed = _git(repo, "rev-parse", "--verify", f"{ref}^{{commit}}").strip()
        except subprocess.CalledProcessError as exc:
            raise ValueError(f"cannot resolve pushed ref {label!r}") from exc
        if base_sha is None:
            base_sha = resolve_base_commit(repo, base_ref)
        result = subprocess.run(
            ["git", "-C", str(repo), "merge-base", "--is-ancestor", pushed, base_sha],
            capture_output=True,
            env=_clean_git_env(),
        )
        if result.returncode == 0:
            contained_labels.append(f"{label} ({pushed[:10]})")
            continue
        if result.returncode != 1:
            raise ValueError(f"cannot determine whether pushed ref {label!r} is contained in {base_ref!r}")
        relevant_by_sha.setdefault(pushed, []).append(label)

    if not relevant_by_sha:
        summary = ", ".join(contained_labels)
        print(f"ci_preflight: pushed ref(s) {summary} already contained in {base_ref}; nothing to check")
        return base_sha, []

    return base_sha, list(relevant_by_sha.items())


def changed_files(repo: Path, base_ref: str) -> tuple[str, list[str]]:
    """Return (merge_base_sha, sorted changed repo-relative paths)."""
    try:
        merge_base = _git(repo, "merge-base", base_ref, "HEAD").strip()
    except subprocess.CalledProcessError as exc:
        raise ValueError(base_error(base_ref)) from exc
    if not merge_base:
        raise ValueError(f"cannot resolve merge-base against {base_ref!r}")
    committed = _git(repo, "diff", "--name-only", "--no-renames", "-z", f"{merge_base}..HEAD").split("\0")
    status_lines = _git(repo, "status", "--porcelain", "-z", "--untracked-files=all").split("\0")
    paths: set[str] = {p for p in committed if p}
    i = 0
    while i < len(status_lines):
        entry = status_lines[i]
        i += 1
        if not entry:
            continue
        code = entry[:2]
        path = entry[3:]
        if path:
            paths.add(path)
        if any(c in code for c in "RC") and i < len(status_lines):
            # In -z porcelain format, renames emit the source path as the next NUL entry.
            source_path = status_lines[i]
            if source_path:
                paths.add(source_path)
            i += 1
    return merge_base, sorted(paths)


def change_details(repo: Path, merge_base: str) -> tuple[list[str], list[str]]:
    """Return added/deleted and untracked paths without touching the index."""
    added_deleted = set(filter(None, _git(repo, "diff", "--name-only", "--diff-filter=AD", "--no-renames", "-z", f"{merge_base}..HEAD").split("\0")))
    entries = _git(repo, "status", "--porcelain", "-z", "--untracked-files=all").split("\0")
    untracked = []
    i = 0
    while i < len(entries):
        entry = entries[i]
        i += 1
        if not entry:
            continue
        code, path = entry[:2], entry[3:]
        if code == "??":
            untracked.append(path)
            added_deleted.add(path)
        elif any(c in code for c in "AD"):
            added_deleted.add(path)
        if any(c in code for c in "RC"):
            added_deleted.add(path)
            if i < len(entries):
                if entries[i]:
                    added_deleted.add(entries[i])
                i += 1
    return sorted(added_deleted), sorted(untracked)


def _python_pin(p: str) -> bool:
    return Path(p).name == "requirements.txt" or fnmatch.fnmatchcase(Path(p).name, "requirements-*.txt")


def _clock_file(p: str) -> bool:
    parts = Path(p).parts
    return (
        p.endswith(".go")
        or (len(parts) >= 2 and parts[0] == "configs" and p.endswith(".yaml"))
        or (len(parts) >= 2 and parts[0] == "examples" and p.endswith((".yaml", ".yml")))
        or (len(parts) >= 2 and parts[0] == "charts" and p.endswith(".yaml"))
    )


def _is_heavy_path(p: str) -> bool:
    for prefix in HEAVY_TREES.values():
        if p == prefix or p.startswith(prefix + "/"):
            return True
    return False


def _go_build_header(text: str) -> tuple[str, ...]:
    """Extract effective active Go build constraint directives before the package clause.

    Follows Go's go/build rules: //go:build applies anywhere before `package`, while
    legacy // +build directives only apply before the first /* ... */ block comment
    and only when separated from that block comment or `package` by at least one
    blank line.
    """
    active: list[str] = []
    pending_plus: list[str] = []
    in_plus_build_region = True
    in_block_comment = False
    for raw in text.lstrip("\ufeff").split("\n"):
        line = raw.rstrip("\r")
        if in_block_comment:
            end = line.find("*/")
            if end == -1:
                continue
            line = line[end + 2 :]
            in_block_comment = False
        while True:
            stripped = line.lstrip()
            if not stripped:
                if pending_plus:
                    active.extend(pending_plus)
                    pending_plus.clear()
                break
            if stripped.startswith("/*"):
                # In Go's go/build, any /* ... */ block comment ends the legacy
                # // +build header region and discards unflushed // +build lines.
                pending_plus.clear()
                in_plus_build_region = False
                end = stripped.find("*/", 2)
                if end == -1:
                    in_block_comment = True
                    break
                line = stripped[end + 2 :]
                continue
            if stripped.startswith("//"):
                if GO_BUILD_LINE_RE.match(stripped):
                    active.append(stripped.rstrip())
                elif in_plus_build_region and PLUS_BUILD_LINE_RE.match(stripped):
                    pending_plus.append(stripped.rstrip())
                break
            # Reached the package clause or other non-comment code; any pending // +build
            # comment without an intervening blank line is not an active build constraint.
            return tuple(active)
    return tuple(active)


def _git_show_optional(repo: Path, spec: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(repo), "show", spec],
        capture_output=True,
        text=True,
        errors="replace",
        env=_clean_git_env(),
    )
    return proc.stdout if proc.returncode == 0 else ""


def build_constraint_changed(repo: Path, merge_base: str, paths: list[str] | None = None) -> bool:
    """Return True if any changed Go file alters its active build-constraint header."""
    if paths is None:
        go_paths = [p for p in _git(repo, "diff", "--name-only", "-z", merge_base, "--", "*.go").split("\0") if p]
    else:
        go_paths = [p for p in paths if p.endswith(".go")]
    for rel in go_paths:
        old_text = _git_show_optional(repo, f"{merge_base}:{rel}")
        current = repo / rel
        new_text = current.read_text(encoding="utf-8", errors="replace") if current.is_file() else ""
        if _go_build_header(old_text) != _go_build_header(new_text):
            return True
    return False


def policy_steps(
    paths: list[str],
    added_or_deleted_paths: list[str],
    untracked_paths: list[str],
    *,
    build_tag_changed: bool = False,
):
    checks = [
        ("test deadline scaling policy", "check-test-deadline-scaling.sh", lambda p: p.endswith("_test.go") or p.startswith(("scripts/deadlinescaling/", "internal/testwait/"))),
        ("python pin policy", "check-python-pins.sh", lambda p: _python_pin(p)),
        ("test stability policy", "check-test-stability.sh", lambda p: p.endswith("_test.go") or p.startswith("scripts/teststability/") or p == "scripts/test-stability-allowlist.txt"),
        ("config consumption policy", "check-config-consumption.sh", lambda p: (p.endswith(".go") and not p.endswith("_test.go")) or (p.startswith("scripts/config-consumption-") and p.endswith(".txt"))),
        ("codecov upload count policy", "check-codecov-upload-count.sh", lambda p: p in {".github/workflows/ci.yaml", "codecov.yml", "scripts/check_codecov_upload_count.py"}),
        ("Go matrix policy", "check-go-matrix.sh", lambda p: p in {".github/workflows/ci.yaml", ".github/workflows/release.yaml"}),
        ("clock literals policy", "check-clock-literals.sh", lambda p: _clock_file(p) or p == "scripts/clock-literals-baseline.txt"),
    ]
    steps = []
    notes = []
    tracked_only = {"check-python-pins.sh": _python_pin, "check-clock-literals.sh": _clock_file,
                    "check-test-deadline-scaling.sh": lambda p: p.endswith("_test.go")}
    for label, script, predicate in checks:
        if any(predicate(p) or p == f"scripts/{script}" for p in paths):
            steps.append((label, ["bash", f"scripts/{script}"], {}))
            matching = [p for p in untracked_paths if script in tracked_only and tracked_only[script](p)]
            if matching:
                notes.append(f"{script} checks tracked files only (git ls-files); stage with git add before relying on a local pass: {', '.join(matching)}")
    if (
        any(p == "scripts/ci_test_packages.py" or p.startswith("scripts/ci_test_durations.") for p in paths)
        or any(p.endswith("_test.go") and _is_heavy_path(p) for p in paths)
        or any(p.endswith(".go") or Path(p).name == "go.mod" for p in added_or_deleted_paths)
        or build_tag_changed
    ):
        steps.extend([
            ("shard load budget (OSS)", [sys.executable, "scripts/ci_test_packages.py", "--check-budget"], {}),
            ("shard load budget (enterprise)", [sys.executable, "scripts/ci_test_packages.py", "--tags", "enterprise", "--check-budget"], {}),
        ])
    return steps, notes


def _python_files_import_yaml(file_paths: list[Path], scripts_root: Path | None) -> bool:
    """Return True if any given Python file (or local scripts/ module it imports) imports yaml."""
    visited: set[Path] = set()
    queue = list(file_paths)
    while queue:
        path = queue.pop()
        try:
            resolved = path.resolve()
        except OSError:
            continue
        if resolved in visited or not resolved.is_file():
            continue
        visited.add(resolved)
        try:
            tree = ast.parse(resolved.read_text(encoding="utf-8", errors="replace"), filename=str(resolved))
        except (OSError, SyntaxError):
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".", 1)[0]
                    if top == "yaml":
                        return True
                    if scripts_root is not None:
                        mod_name = alias.name.removeprefix("scripts.").split(".", 1)[0]
                        cand = scripts_root / f"{mod_name}.py"
                        if cand.is_file():
                            queue.append(cand)
            elif isinstance(node, ast.ImportFrom):
                mod = node.module or ""
                top = mod.split(".", 1)[0]
                if top == "yaml":
                    return True
                if scripts_root is not None:
                    if mod == "scripts":
                        for alias in node.names:
                            cand = scripts_root / f"{alias.name.split('.', 1)[0]}.py"
                            if cand.is_file():
                                queue.append(cand)
                    elif mod:
                        mod_name = mod.removeprefix("scripts.").split(".", 1)[0]
                        cand = scripts_root / f"{mod_name}.py"
                        if cand.is_file():
                            queue.append(cand)
    return False


def check_required_tools(
    steps: list[tuple[str, list[str], dict[str, str]]],
    *,
    repo: Path | None = None,
) -> list[str]:
    extra_tools: dict[str, tuple[str, ...]] = {
        "docs check": ("rg",),
        "config consumption policy": ("grep", "awk"),
        "test stability policy": ("go",),
        "test deadline scaling policy": ("go",),
        "shard load budget (OSS)": ("go",),
        "shard load budget (enterprise)": ("go",),
        "Go matrix policy": ("python3",),
        "codecov upload count policy": ("python3",),
    }
    pyyaml_interpreter: dict[str, str] = {
        "Go matrix policy": "python3",
        "codecov upload count policy": "python3",
        "script unit tests": sys.executable,
    }
    needed: dict[str, list[str]] = {}
    pyyaml_by_interp: dict[str, list[str]] = {}
    for label, cmd, _ in steps:
        needed.setdefault(cmd[0], []).append(label)
        for extra in extra_tools.get(label, ()):
            needed.setdefault(extra, []).append(label)
        if label in pyyaml_interpreter:
            interp = cmd[0] if label == "script unit tests" else pyyaml_interpreter[label]
            pyyaml_by_interp.setdefault(interp, []).append(label)
        elif label == "changed script unit tests":
            base_dir = repo if repo is not None else Path.cwd()
            targets = [base_dir / arg for arg in cmd[3:] if arg.endswith(".py")]
            scripts_root = base_dir / "scripts"
            if _python_files_import_yaml(targets, scripts_root if scripts_root.is_dir() else None):
                pyyaml_by_interp.setdefault(cmd[0], []).append(label)
    errors = []
    for tool, labels in needed.items():
        unique_labels = list(dict.fromkeys(labels))
        if not shutil.which(tool):
            errors.append(f"missing required tool {tool} for {', '.join(unique_labels)}")
    for py_cmd, labels in pyyaml_by_interp.items():
        if not shutil.which(py_cmd):
            continue
        try:
            probe = subprocess.run([py_cmd, "-c", "import yaml"], capture_output=True, text=True, timeout=10)
            if probe.returncode != 0:
                raise ValueError("PyYAML missing")
        except (OSError, subprocess.TimeoutExpired, ValueError):
            unique_pyyaml = list(dict.fromkeys(labels))
            errors.append(
                f"missing required Python module PyYAML in {py_cmd} "
                f"(pip install -r .github/requirements-scripts-test.txt) for {', '.join(unique_pyyaml)}"
            )
    return errors


def _is_heavy_package(pkg: str) -> bool:
    rel = pkg.removeprefix("./")
    for prefix in HEAVY_TREES.values():
        if rel == prefix or rel.startswith(prefix + "/"):
            return True
    return False


def _owning_dir(rel: str) -> Path | None:
    """Directory of the Go package a changed path belongs to, if it names one.

    A testdata file belongs to the package above its testdata directory, since
    that package's tests read it; a .go file elsewhere belongs to its own dir.
    """
    path = Path(rel)
    if "testdata" in path.parts:
        return Path(*path.parts[: path.parts.index("testdata")])
    return path.parent if rel.endswith(".go") else None


def _existing_go_packages(repo: Path, paths: list[str]) -> list[str]:
    dirs: set[str] = set()
    for rel in paths:
        parent = _owning_dir(rel)
        if parent is None:
            continue
        abs_dir = repo / parent
        if abs_dir.is_dir() and any(abs_dir.glob("*.go")):
            pkg = "." if parent == Path() else f"./{parent.as_posix()}"
            dirs.add(pkg)
    return sorted(dirs)


def _filter_packages_for_context(
    repo: Path,
    pkgs: list[str],
    *,
    tags: str | None = None,
    extra_env: dict[str, str] | None = None,
) -> list[str]:
    """Omit only packages excluded by build constraints in this build context.

    Keeps packages on any other go list error so real compile or syntax errors
    fail loudly when go vet or go test runs.
    """
    if not pkgs or not (repo / "go.mod").is_file():
        return list(pkgs)
    cmd = ["go", "list", "-e", "-json"]
    if tags:
        cmd.extend(["-tags", tags])
    cmd.extend(pkgs)
    env = _clean_git_env(extra_env)
    try:
        proc = subprocess.run(cmd, cwd=repo, env=env, capture_output=True, text=True)
    except OSError:
        return list(pkgs)
    if not proc.stdout.strip():
        return list(pkgs)
    decoder = json.JSONDecoder()
    idx = 0
    text = proc.stdout
    excluded_dirs: set[Path] = set()
    try:
        while idx < len(text):
            while idx < len(text) and text[idx].isspace():
                idx += 1
            if idx >= len(text):
                break
            obj, idx = decoder.raw_decode(text, idx)
            err = obj.get("Error") or {}
            err_msg = err.get("Err", "") if isinstance(err, dict) else ""
            pkg_dir = obj.get("Dir")
            if pkg_dir and "build constraints exclude all Go files" in err_msg:
                excluded_dirs.add(Path(pkg_dir).resolve())
    except json.JSONDecodeError:
        return list(pkgs)
    return [pkg for pkg in pkgs if (repo / pkg).resolve() not in excluded_dirs]


def _unguarded_indirect_race_script_tests(repo: Path) -> set[str]:
    """Return indirect go-test-race script modules in repo that predate SKIP_RACE_SCRIPT_TESTS_ENV."""
    unguarded: set[str] = set()
    for rel in INDIRECT_RACE_SCRIPT_TESTS:
        path = repo / rel
        if path.is_file() and SKIP_RACE_SCRIPT_TESTS_ENV not in path.read_text(encoding="utf-8", errors="replace"):
            unguarded.add(rel)
    return unguarded


def _has_unittest_definitions(path: Path) -> bool:
    """Return True if a Python file defines a TestCase subclass or load_tests."""
    try:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    except (OSError, SyntaxError, UnicodeError):
        return True
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name == "load_tests":
            return True
        if isinstance(node, ast.ClassDef):
            for base in node.bases:
                if isinstance(base, ast.Name) and base.id.endswith("TestCase"):
                    return True
                if isinstance(base, ast.Attribute) and base.attr.endswith("TestCase"):
                    return True
    return False


def _discover_script_test_paths(repo: Path) -> list[str]:
    """Discover script unittest files matching scripts/run_script_tests.py discovery rules."""
    scripts_dir = repo / "scripts"
    if not scripts_dir.is_dir():
        return []
    found: list[str] = []
    for root, dirs, files in os.walk(scripts_dir):
        dirs[:] = sorted(d for d in dirs if (Path(root) / d / "__init__.py").is_file())
        for name in sorted(files):
            if not (fnmatch.fnmatch(name, "*test*.py") and re.match(r"^[a-zA-Z_]\w*\.py$", name)):
                continue
            path = Path(root) / name
            is_named_test = name.startswith("test_") or name.endswith("_test.py")
            if not is_named_test and not _has_unittest_definitions(path):
                continue
            found.append(path.relative_to(repo).as_posix())
    return sorted(found)


def build_plan(
    repo: Path,
    merge_base: str,
    paths: list[str],
    *,
    skip_race: bool = False,
    policy_only: bool = False,
    added_or_deleted_paths: list[str] | None = None,
    untracked_paths: list[str] | None = None,
    build_tag_changed: bool | None = None,
) -> tuple[list[tuple[str, list[str], dict[str, str]]], list[str]]:
    """Return (steps, notes) for the given changed file list."""
    steps: list[tuple[str, list[str], dict[str, str]]] = []
    notes: list[str] = []

    if build_tag_changed is None:
        build_tag_changed = any(p.endswith(".go") for p in paths) and build_constraint_changed(repo, merge_base, paths)

    policy, policy_notes = policy_steps(
        paths,
        added_or_deleted_paths or [],
        untracked_paths or [],
        build_tag_changed=build_tag_changed,
    )
    steps.extend(policy)
    notes.extend(policy_notes)

    go_pkgs = [] if policy_only else _existing_go_packages(repo, paths)

    if go_pkgs:
        oss_pkgs = _filter_packages_for_context(repo, go_pkgs)
        ent_pkgs = _filter_packages_for_context(repo, go_pkgs, tags="enterprise")
        if oss_pkgs:
            steps.append(("go vet (OSS)", ["go", "vet", *oss_pkgs], {}))
        if ent_pkgs:
            steps.append(("go vet (enterprise)", ["go", "vet", "-tags", "enterprise", *ent_pkgs], {}))
        for goos, goarch in CROSS_TARGETS:
            env = {"GOOS": goos, "GOARCH": goarch, "CGO_ENABLED": "0"}
            target_oss = _filter_packages_for_context(repo, go_pkgs, extra_env=env)
            target_ent = _filter_packages_for_context(repo, go_pkgs, tags="enterprise", extra_env=env)
            if target_oss:
                steps.append((f"go vet (OSS, {goos}/{goarch})", ["go", "vet", *target_oss], env))
            if target_ent:
                steps.append(
                    (f"go vet (enterprise, {goos}/{goarch})", ["go", "vet", "-tags", "enterprise", *target_ent], env)
                )
        if oss_pkgs:
            steps.append(
                (
                    "golangci-lint (OSS)",
                    ["golangci-lint", "run", f"--new-from-rev={merge_base}", *oss_pkgs],
                    {},
                )
            )
        if ent_pkgs:
            steps.append(
                (
                    "golangci-lint (enterprise)",
                    ["golangci-lint", "run", "--build-tags", "enterprise", f"--new-from-rev={merge_base}", *ent_pkgs],
                    {},
                )
            )
        if not skip_race:
            oss_small = [p for p in oss_pkgs if not _is_heavy_package(p)]
            ent_small = [p for p in ent_pkgs if not _is_heavy_package(p)]
            oss_heavy = [p for p in oss_pkgs if _is_heavy_package(p)]
            ent_heavy = [p for p in ent_pkgs if _is_heavy_package(p)]
            if oss_small:
                steps.append(("go test -race (OSS)", ["go", "test", "-race", "-count=1", *oss_small], {}))
            if ent_small:
                steps.append(
                    (
                        "go test -race (enterprise)",
                        ["go", "test", "-race", "-count=1", "-tags", "enterprise", *ent_small],
                        {},
                    )
                )
            if oss_heavy:
                steps.append(("go test compile (OSS, heavy)", ["go", "test", "-run=^$", *oss_heavy], {}))
            if ent_heavy:
                steps.append(
                    (
                        "go test compile (enterprise, heavy)",
                        ["go", "test", "-tags", "enterprise", "-run=^$", *ent_heavy],
                        {},
                    )
                )
            all_heavy = sorted(set(oss_heavy) | set(ent_heavy))
            if all_heavy:
                joined = " ".join(all_heavy)
                notes.append(
                    f"Heavy tree package(s) changed ({joined}): run targeted "
                    f"`go test -race -count=1 -run '<TestPattern>' {joined}` (and with `-tags enterprise`) "
                    "instead of racing the whole heavy tree."
                )

    module_files = [] if policy_only else sorted(p for p in paths if p in MODULE_FILES)
    if module_files:
        notes.append(
            f"Module file(s) changed ({', '.join(module_files)}): no local check maps to them; "
            "run the affected packages' tests and `go mod tidy` yourself, as CI builds every package."
        )

    shared_ci_changed = any(
        p.startswith(".github/workflows/")
        or p == ".github/requirements-scripts-test.txt"
        or p == "Makefile"
        or (p.startswith("scripts/") and p.endswith(".sh"))
        or (
            p.startswith("scripts/")
            and p.endswith(".py")
            and not (Path(p).name.startswith("test_") or Path(p).name.endswith("_test.py"))
        )
        for p in paths
    )
    script_tests = sorted(
        p
        for p in paths
        if p.startswith("scripts/")
        and p.endswith(".py")
        and (Path(p).name.startswith("test_") or Path(p).name.endswith("_test.py"))
        and (repo / p).is_file()
    )
    unguarded_race_scripts = _unguarded_indirect_race_script_tests(repo) if (policy_only or skip_race) else set()
    if shared_ci_changed:
        script_env: dict[str, str] = {}
        if policy_only or skip_race:
            script_env[SKIP_RACE_SCRIPT_TESTS_ENV] = "1"
        if unguarded_race_scripts and (repo / "scripts").is_dir():
            scripts_path = str(repo / "scripts")
            py_path = os.pathsep.join(filter(None, [scripts_path, os.environ.get("PYTHONPATH", "")]))
            script_env["PYTHONPATH"] = py_path
            safe_tests = [p for p in _discover_script_test_paths(repo) if p not in unguarded_race_scripts]
            if safe_tests:
                steps.append(("script unit tests", [sys.executable, "-m", "unittest", *safe_tests], script_env))
            notes.append(
                "Older snapshot predates script race-test exclusion; skipped indirect race test module(s): "
                + ", ".join(sorted(unguarded_race_scripts))
            )
        elif (repo / "scripts/run_script_tests.py").is_file():
            steps.append(("script unit tests", [sys.executable, "scripts/run_script_tests.py"], script_env))
        elif _discover_script_test_paths(repo):
            scripts_path = str(repo / "scripts")
            py_path = os.pathsep.join(filter(None, [scripts_path, os.environ.get("PYTHONPATH", "")]))
            script_env["PYTHONPATH"] = py_path
            steps.append(
                (
                    "script unit tests",
                    [sys.executable, "-m", "unittest", "discover", "-s", "scripts", "-p", "*test*.py"],
                    script_env,
                )
            )
    elif script_tests:
        filtered_tests = [p for p in script_tests if p not in unguarded_race_scripts]
        skipped_tests = [p for p in script_tests if p in unguarded_race_scripts]
        if filtered_tests:
            scripts_path = str(repo / "scripts")
            py_path = os.pathsep.join(filter(None, [scripts_path, os.environ.get("PYTHONPATH", "")]))
            script_env = {"PYTHONPATH": py_path}
            if policy_only or skip_race:
                script_env[SKIP_RACE_SCRIPT_TESTS_ENV] = "1"
            steps.append(
                (
                    "changed script unit tests",
                    [sys.executable, "-m", "unittest", *filtered_tests],
                    script_env,
                )
            )
        if skipped_tests:
            notes.append(
                "Older snapshot predates script race-test exclusion; skipped indirect race test module(s): "
                + ", ".join(sorted(skipped_tests))
            )

    if any(p.endswith(".md") for p in paths):
        steps.append(("docs check", ["make", "docs-check"], {}))

    if any(Path(p).suffix in SOURCE_EXTENSIONS for p in paths):
        steps.append(("source header check", ["make", "source-header-check"], {}))

    return steps, notes


def _run_preflight_in(
    repo: Path,
    base_sha: str,
    *,
    base_label: str,
    dry_run: bool,
    skip_race: bool,
    policy_only: bool = False,
) -> int:
    try:
        merge_base, paths = changed_files(repo, base_sha)
    except (ValueError, OSError, subprocess.CalledProcessError) as exc:
        print(f"ci_preflight: {exc}", file=sys.stderr)
        return 1

    if not paths:
        print(f"ci_preflight: no changes relative to {base_label} ({merge_base[:10]})")
        return 0

    try:
        added_deleted, untracked = change_details(repo, merge_base)
        build_tag_changed = any(p.endswith(".go") for p in paths) and build_constraint_changed(repo, merge_base, paths)
    except (OSError, subprocess.CalledProcessError) as exc:
        print(f"ci_preflight: {exc}", file=sys.stderr)
        return 1
    steps, notes = build_plan(
        repo,
        merge_base,
        paths,
        skip_race=skip_race,
        policy_only=policy_only,
        added_or_deleted_paths=added_deleted,
        untracked_paths=untracked,
        build_tag_changed=build_tag_changed,
    )
    print(f"ci_preflight: {len(paths)} changed file(s) vs {base_label} ({merge_base[:10]}), {len(steps)} step(s)")
    for label, cmd, extra_env in steps:
        env_prefix = " ".join(f"{k}={v}" for k, v in sorted(extra_env.items()))
        rendered = f"{env_prefix} {' '.join(cmd)}".strip()
        print(f"  - {label}: {rendered}")
    for note in notes:
        print(f"note: {note}")

    if dry_run:
        return 0

    errors = check_required_tools(steps, repo=repo)
    if errors:
        for error in errors:
            print(f"ci_preflight: {error}", file=sys.stderr)
        return 1

    for label, cmd, extra_env in steps:
        print(f"\n==> {label}", flush=True)
        env = _clean_git_env(extra_env)
        result = subprocess.run(cmd, cwd=repo, env=env)
        if result.returncode != 0:
            print(f"ci_preflight: FAILED at step {label!r} (exit {result.returncode})", file=sys.stderr)
            return result.returncode

    print("\nci_preflight: all planned checks passed")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", default=os.environ.get("PIPELOCK_PREFLIGHT_BASE") or "origin/main", help="base ref for diff calculation (default: PIPELOCK_PREFLIGHT_BASE or origin/main)")
    parser.add_argument("--repo", type=Path, default=ROOT, help="repository root")
    parser.add_argument("--dry-run", action="store_true", help="print planned checks without running them")
    parser.add_argument("--skip-race", action="store_true", help="skip targeted -race test runs")
    parser.add_argument("--policy-only", action="store_true", help="run only diff-triggered lint-policy, script, docs, and header checks without Go vet, lint, or race tests")
    parser.add_argument("--pre-push", action="store_true", help="read Git pre-push ref lines from stdin and validate every distinct pushed commit tip")
    args = parser.parse_args(argv)

    repo = args.repo.resolve()
    if args.pre_push:
        try:
            entries = parse_pre_push_stdin(sys.stdin.read())
            base_sha, tips = check_pushed_refs(repo, args.base, entries)
        except (ValueError, OSError, subprocess.CalledProcessError) as exc:
            print(f"ci_preflight: {exc}", file=sys.stderr)
            return 1
        if not tips:
            return 0
        assert base_sha is not None
        for tip_sha, labels in tips:
            print(f"ci_preflight: validating pushed commit {'/'.join(labels)} ({tip_sha[:10]})")
            try:
                with commit_snapshot(repo, tip_sha) as snap:
                    rc = _run_preflight_in(
                        snap,
                        base_sha,
                        base_label=args.base,
                        dry_run=args.dry_run,
                        skip_race=args.skip_race,
                        policy_only=args.policy_only,
                    )
            except (OSError, subprocess.CalledProcessError) as exc:
                print(f"ci_preflight: failed to create snapshot for {tip_sha[:10]}: {exc}", file=sys.stderr)
                return 1
            if rc != 0:
                return rc
        return 0

    try:
        base_sha = resolve_base_commit(repo, args.base)
    except (ValueError, OSError, subprocess.CalledProcessError) as exc:
        print(f"ci_preflight: {exc}", file=sys.stderr)
        return 1
    return _run_preflight_in(
        repo,
        base_sha,
        base_label=args.base,
        dry_run=args.dry_run,
        skip_race=args.skip_race,
        policy_only=args.policy_only,
    )


if __name__ == "__main__":
    raise SystemExit(main())
