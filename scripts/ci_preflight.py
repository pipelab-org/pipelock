#!/usr/bin/env python3
# Copyright 2026 Pipelock contributors
# SPDX-License-Identifier: Apache-2.0
"""Diff-aware local preflight matching Pipelock's PR CI checks."""

from __future__ import annotations

import argparse
import contextlib
import fnmatch
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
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


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        check=True,
        capture_output=True,
        text=True,
    ).stdout


def base_error(base_ref: str) -> str:
    return (f"cannot resolve base {base_ref!r}; run 'git fetch origin main' "
            "(or 'git fetch upstream main'), pass --base <ref>, or set PIPELOCK_PREFLIGHT_BASE=<ref>")


def _is_zero_oid(ref: str) -> bool:
    return len(ref) in (40, 64) and set(ref) == {"0"}


def _git_path(repo: Path, rel: str) -> Path:
    raw = _git(repo, "rev-parse", "--git-path", rel).strip()
    path = Path(raw)
    return path if path.is_absolute() else (repo / path)


def _legacy_handoff_path(repo: Path, ppid: int) -> Path:
    return _git_path(repo, f"ci-preflight-legacy-{ppid}.json")


def _write_legacy_handoff(repo: Path, rc: int) -> None:
    """Record pre-push.legacy's result for the current pre-commit parent PID."""
    try:
        target = _legacy_handoff_path(repo, os.getppid())
        now = time.time()
        for stale in target.parent.glob("ci-preflight-legacy-*.json"):
            try:
                if now - stale.stat().st_mtime > 3600:
                    stale.unlink(missing_ok=True)
            except OSError:
                pass
        payload = json.dumps({"ppid": os.getppid(), "rc": rc})
        fd, tmp_name = tempfile.mkstemp(prefix=".ci-preflight-legacy-", dir=target.parent)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(payload)
            os.chmod(tmp_name, 0o600)
            os.replace(tmp_name, target)
        except OSError:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
    except (OSError, subprocess.CalledProcessError):
        pass


def _consume_legacy_handoff(repo: Path) -> int | None:
    """Return and remove pre-push.legacy's exit code if it already ran under this parent PID."""
    try:
        target = _legacy_handoff_path(repo, os.getppid())
        if not target.is_file():
            return None
        raw = target.read_text(encoding="utf-8")
        target.unlink(missing_ok=True)
        data = json.loads(raw)
    except (OSError, ValueError, subprocess.CalledProcessError):
        return None
    rc = data.get("rc") if isinstance(data, dict) else None
    if data.get("ppid") == os.getppid() and isinstance(rc, int) and not isinstance(rc, bool):
        return rc
    return None


@contextlib.contextmanager
def commit_snapshot(repo: Path, commit_sha: str):
    """Check out commit_sha in a clean temporary detached worktree and remove it on exit."""
    with tempfile.TemporaryDirectory(prefix="pipelock-preflight-") as tmpdir:
        snap = Path(tmpdir) / "worktree"
        _git(repo, "worktree", "add", "--detach", "--quiet", str(snap), commit_sha)
        try:
            yield snap
        finally:
            remove = subprocess.run(
                ["git", "-C", str(repo), "worktree", "remove", "--force", str(snap)],
                capture_output=True,
                text=True,
            )
            if remove.returncode != 0:
                shutil.rmtree(snap, ignore_errors=True)
                subprocess.run(
                    ["git", "-C", str(repo), "worktree", "prune"],
                    capture_output=True,
                    text=True,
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


def check_pushed_refs(repo: Path, base_ref: str, pushed_entries: list[tuple[str, str]]) -> str | None:
    """Validate every ref being pushed.

    Return None if there is nothing ahead of base_ref to check (all deletes or
    already contained in base_ref); return HEAD's commit SHA if exactly HEAD's
    commit is being pushed; raise ValueError otherwise.
    """
    if not pushed_entries:
        print("ci_preflight: no refs being pushed; nothing to check")
        return None

    non_deletes = [(label, ref) for label, ref in pushed_entries if not _is_zero_oid(ref)]
    if not non_deletes:
        print("ci_preflight: remote delete push; nothing to check")
        return None

    head = _git(repo, "rev-parse", "--verify", "HEAD^{commit}").strip()
    base: str | None = None
    relevant_by_sha: dict[str, list[str]] = {}
    contained_labels: list[str] = []

    for label, ref in non_deletes:
        try:
            pushed = _git(repo, "rev-parse", "--verify", f"{ref}^{{commit}}").strip()
        except subprocess.CalledProcessError as exc:
            raise ValueError(f"cannot resolve pushed ref {label!r}") from exc
        if base is None:
            try:
                base = _git(repo, "rev-parse", "--verify", f"{base_ref}^{{commit}}").strip()
            except subprocess.CalledProcessError as exc:
                raise ValueError(base_error(base_ref)) from exc
        result = subprocess.run(
            ["git", "-C", str(repo), "merge-base", "--is-ancestor", pushed, base],
            capture_output=True,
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
        return None

    if len(relevant_by_sha) == 1 and head in relevant_by_sha:
        return head

    if len(relevant_by_sha) > 1:
        described = ", ".join(f"{'/'.join(labels)} ({sha[:10]})" for sha, labels in relevant_by_sha.items())
        raise ValueError(
            f"multi-ref push includes {len(relevant_by_sha)} commits ahead of {base_ref} ({described}); "
            "check out and push one ref at a time so preflight validates every pushed commit"
        )

    (pushed_sha, labels), = relevant_by_sha.items()
    ref_desc = "/".join(labels)
    raise ValueError(
        f"pushed ref {ref_desc} ({pushed_sha[:10]}) does not match checked-out HEAD ({head[:10]}); "
        "check out the ref being pushed so preflight validates the pushed commits"
    )


def check_pushed_ref(repo: Path, base_ref: str, pushed_ref: str) -> str | None:
    """Single-ref wrapper for pre-commit PRE_COMMIT_TO_REF/PRE_COMMIT_LOCAL_BRANCH."""
    return check_pushed_refs(repo, base_ref, [(pushed_ref, pushed_ref)])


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


def policy_steps(paths: list[str], added_or_deleted_paths: list[str], untracked_paths: list[str]):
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
        or any(p.endswith(".go") for p in added_or_deleted_paths)
    ):
        steps.extend([
            ("shard load budget (OSS)", [sys.executable, "scripts/ci_test_packages.py", "--check-budget"], {}),
            ("shard load budget (enterprise)", [sys.executable, "scripts/ci_test_packages.py", "--tags", "enterprise", "--check-budget"], {}),
        ])
    return steps, notes


def check_required_tools(steps: list[tuple[str, list[str], dict[str, str]]]) -> list[str]:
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
        "changed script unit tests": sys.executable,
    }
    needed: dict[str, list[str]] = {}
    pyyaml_by_interp: dict[str, list[str]] = {}
    for label, cmd, _ in steps:
        needed.setdefault(cmd[0], []).append(label)
        for extra in extra_tools.get(label, ()):
            needed.setdefault(extra, []).append(label)
        if label in pyyaml_interpreter:
            interp = cmd[0] if label in ("script unit tests", "changed script unit tests") else pyyaml_interpreter[label]
            pyyaml_by_interp.setdefault(interp, []).append(label)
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
    env = os.environ.copy()
    if extra_env:
        env.update(extra_env)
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


def build_plan(
    repo: Path,
    merge_base: str,
    paths: list[str],
    *,
    skip_race: bool = False,
    added_or_deleted_paths: list[str] | None = None,
    untracked_paths: list[str] | None = None,
) -> tuple[list[tuple[str, list[str], dict[str, str]]], list[str]]:
    """Return (steps, notes) for the given changed file list."""
    steps: list[tuple[str, list[str], dict[str, str]]] = []
    notes: list[str] = []

    policy, policy_notes = policy_steps(paths, added_or_deleted_paths or [], untracked_paths or [])
    steps.extend(policy)
    notes.extend(policy_notes)

    go_pkgs = _existing_go_packages(repo, paths)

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

    module_files = sorted(p for p in paths if p in MODULE_FILES)
    if module_files:
        notes.append(
            f"Module file(s) changed ({', '.join(module_files)}): no local check maps to them; "
            "run the affected packages' tests and `go mod tidy` yourself, as CI builds every package."
        )

    shared_ci_changed = any(
        p.startswith(".github/workflows/")
        or p == "Makefile"
        or (p.startswith("scripts/") and p.endswith(".py") and not (Path(p).name.startswith("test_") or Path(p).name.endswith("_test.py")))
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
    if shared_ci_changed:
        steps.append(("script unit tests", [sys.executable, "scripts/run_script_tests.py"], {}))
    elif script_tests:
        scripts_path = str(repo / "scripts")
        py_path = os.pathsep.join(filter(None, [scripts_path, os.environ.get("PYTHONPATH", "")]))
        steps.append(
            (
                "changed script unit tests",
                [sys.executable, "-m", "unittest", *script_tests],
                {"PYTHONPATH": py_path},
            )
        )

    if any(p.endswith(".md") for p in paths):
        steps.append(("docs check", ["make", "docs-check"], {}))

    if any(Path(p).suffix in SOURCE_EXTENSIONS for p in paths):
        steps.append(("source header check", ["make", "source-header-check"], {}))

    return steps, notes


def _run_preflight_in(repo: Path, base_ref: str, *, dry_run: bool, skip_race: bool) -> int:
    try:
        merge_base, paths = changed_files(repo, base_ref)
    except (ValueError, OSError, subprocess.CalledProcessError) as exc:
        print(f"ci_preflight: {exc}", file=sys.stderr)
        return 1

    if not paths:
        print(f"ci_preflight: no changes relative to {base_ref} ({merge_base[:10]})")
        return 0

    try:
        added_deleted, untracked = change_details(repo, merge_base)
    except (OSError, subprocess.CalledProcessError) as exc:
        print(f"ci_preflight: {exc}", file=sys.stderr)
        return 1
    steps, notes = build_plan(
        repo,
        merge_base,
        paths,
        skip_race=skip_race,
        added_or_deleted_paths=added_deleted,
        untracked_paths=untracked,
    )
    print(f"ci_preflight: {len(paths)} changed file(s) vs {base_ref} ({merge_base[:10]}), {len(steps)} step(s)")
    for label, cmd, extra_env in steps:
        env_prefix = " ".join(f"{k}={v}" for k, v in sorted(extra_env.items()))
        rendered = f"{env_prefix} {' '.join(cmd)}".strip()
        print(f"  - {label}: {rendered}")
    for note in notes:
        print(f"note: {note}")

    if dry_run:
        return 0

    errors = check_required_tools(steps)
    if errors:
        for error in errors:
            print(f"ci_preflight: {error}", file=sys.stderr)
        return 1

    for label, cmd, extra_env in steps:
        print(f"\n==> {label}", flush=True)
        env = os.environ.copy()
        env.pop("PRE_COMMIT_TO_REF", None)
        env.pop("PRE_COMMIT_LOCAL_BRANCH", None)
        env.pop("PRE_COMMIT_RUNNING_LEGACY", None)
        env.update(extra_env)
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
    parser.add_argument("--pre-push", action="store_true", help="read Git pre-push ref lines from stdin and validate every pushed ref")
    args = parser.parse_args(argv)

    repo = args.repo.resolve()
    legacy_mode = args.pre_push and os.environ.get("PRE_COMMIT_RUNNING_LEGACY") == "1"

    def finish(rc: int) -> int:
        if legacy_mode:
            _write_legacy_handoff(repo, rc)
        return rc

    snapshot_commit: str | None = None
    try:
        if args.pre_push:
            entries = parse_pre_push_stdin(sys.stdin.read())
            snapshot_commit = check_pushed_refs(repo, args.base, entries)
            if snapshot_commit is None:
                return finish(0)
        else:
            pushed_ref = os.environ.get("PRE_COMMIT_TO_REF") or os.environ.get("PRE_COMMIT_LOCAL_BRANCH")
            if pushed_ref:
                legacy_rc = _consume_legacy_handoff(repo)
                if legacy_rc is not None:
                    if legacy_rc == 0:
                        print("ci_preflight: already verified by pre-push.legacy; skipping duplicate run")
                    else:
                        print("ci_preflight: pre-push.legacy already failed; skipping duplicate run", file=sys.stderr)
                    return legacy_rc
                snapshot_commit = check_pushed_ref(repo, args.base, pushed_ref)
                if snapshot_commit is None:
                    return 0
    except (ValueError, OSError, subprocess.CalledProcessError) as exc:
        print(f"ci_preflight: {exc}", file=sys.stderr)
        return finish(1)

    if snapshot_commit is not None:
        try:
            with commit_snapshot(repo, snapshot_commit) as snap:
                return finish(_run_preflight_in(snap, args.base, dry_run=args.dry_run, skip_race=args.skip_race))
        except (OSError, subprocess.CalledProcessError) as exc:
            print(f"ci_preflight: failed to create snapshot for {snapshot_commit[:10]}: {exc}", file=sys.stderr)
            return finish(1)

    return _run_preflight_in(repo, args.base, dry_run=args.dry_run, skip_race=args.skip_race)


if __name__ == "__main__":
    raise SystemExit(main())
