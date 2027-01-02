#!/usr/bin/env bash
# Copyright 2026 Pipelock contributors
# SPDX-License-Identifier: Apache-2.0
#
# Floating major-tag preflight, post-publish verification, and narrow idempotent
# reconciliation for stable GitHub Action major aliases (for example v3 -> v3.10.0).
#
# Usage:
#   scripts/release-floating-tag.sh --preflight TAG [--base-ref REF] [--repo OWNER/REPO]
#   scripts/release-floating-tag.sh --check TAG [--repo OWNER/REPO]
#       [--summary-file PATH] [--homebrew-outcome STATE] [--floating-outcome STATE]
#   scripts/release-floating-tag.sh --apply TAG [--repo OWNER/REPO]
#       [--remote NAME] [--expected-oid OID]
#
# Design boundaries:
# - Never modifies the immutable signed release tag (TAG).
# - Only advances a floating major tag (refs/tags/v<major>) for exact stable
#   product tags (vX.Y.Z) whose GitHub Release is public (not draft/prerelease),
#   carries signed release manifest assets (release.json + release.json.sig),
#   and is newest in that major line (via scripts/release-is-newest.sh).
# - Exact commit-target check: --check verifies the remote annotated tag
#   dereferences directly to TAG^{commit}, because both old and new @v<major>
#   Action wrappers default the downloaded CLI to GitHub latest.
# - Single atomic write path: --apply always binds TAG^{commit} across the
#   GitHub API, the target Git remote's refs/tags/TAG, and any local
#   refs/tags/TAG, then updates refs/tags/v<major> using Git's server-enforced
#   `--force-with-lease` CAS (never a non-atomic REST force-PATCH).
# - Idempotent: if refs/tags/v<major> already exists as a flat annotated tag
#   pointing directly to TAG^{commit}, --apply exits 0 without pushing or writing.
# - Bash 3.2 compatible (runs locally on stock macOS Bash as well as Linux CI).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

STABLE_TAG_RE='^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$'
RELEASE_TAG_RE='^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-((0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)(\.(0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*))*))?$'
HEX40_RE='^[0-9a-f]{40}$'
REPO_RE='^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$'

CLEANUP_FILES=""
CLEANUP_REFS=""

cleanup() {
  local item
  if [ -n "$CLEANUP_FILES" ]; then
    while IFS= read -r item; do
      [ -n "$item" ] && rm -f "$item" >/dev/null 2>&1 || true
    done <<EOF
$CLEANUP_FILES
EOF
  fi
  if [ -n "$CLEANUP_REFS" ]; then
    while IFS= read -r item; do
      [ -n "$item" ] && git update-ref -d "$item" >/dev/null 2>&1 || true
    done <<EOF
$CLEANUP_REFS
EOF
  fi
}
trap cleanup EXIT

register_temp_file() {
  CLEANUP_FILES="${CLEANUP_FILES}${CLEANUP_FILES:+$'\n'}$1"
}

register_temp_ref() {
  CLEANUP_REFS="${CLEANUP_REFS}${CLEANUP_REFS:+$'\n'}$1"
}

usage() {
  cat >&2 <<'EOF'
usage:
  release-floating-tag.sh --preflight TAG [--base-ref REF] [--repo OWNER/REPO]
  release-floating-tag.sh --check TAG [--repo OWNER/REPO] [--summary-file PATH] [--homebrew-outcome STATE] [--floating-outcome STATE]
  release-floating-tag.sh --apply TAG [--repo OWNER/REPO] [--remote NAME] [--expected-oid OID]
EOF
  exit 2
}

die() {
  printf 'release-floating-tag: %s\n' "$1" >&2
  exit 1
}

require_python3() {
  command -v python3 >/dev/null 2>&1 || die "python3 is required"
}

mode=""
tag=""
base_ref="${PIPELOCK_RELEASE_BASE_REF:-}"
repo="${GITHUB_REPOSITORY:-}"
remote="origin"
expected_oid=""
summary_file=""
homebrew_outcome=""
floating_outcome=""

while [ $# -gt 0 ]; do
  case "$1" in
    --preflight|--check|--apply)
      [ -z "$mode" ] || die "only one mode (--preflight, --check, --apply) may be set"
      mode="${1#--}"
      shift
      ;;
    --base-ref)
      [ $# -ge 2 ] || usage
      base_ref="$2"
      shift 2
      ;;
    --repo)
      [ $# -ge 2 ] || usage
      repo="$2"
      shift 2
      ;;
    --remote)
      [ $# -ge 2 ] || usage
      remote="$2"
      shift 2
      ;;
    --expected-oid)
      [ $# -ge 2 ] || usage
      expected_oid="$2"
      shift 2
      ;;
    --summary-file)
      [ $# -ge 2 ] || usage
      summary_file="$2"
      shift 2
      ;;
    --homebrew-outcome)
      [ $# -ge 2 ] || usage
      homebrew_outcome="$2"
      shift 2
      ;;
    --floating-outcome)
      [ $# -ge 2 ] || usage
      floating_outcome="$2"
      shift 2
      ;;
    -h|--help)
      usage
      ;;
    --)
      shift
      break
      ;;
    -*)
      die "unknown option: $1"
      ;;
    *)
      [ -z "$tag" ] || die "unexpected extra argument: $1"
      tag="$1"
      shift
      ;;
  esac
done

if [ $# -gt 0 ]; then
  [ -z "$tag" ] || die "unexpected extra argument: $1"
  tag="$1"
  shift
  [ $# -eq 0 ] || die "unexpected extra argument: $1"
fi

[ -n "$mode" ] && [ -n "$tag" ] || usage

if ! printf '%s\n' "$tag" | grep -qE "$RELEASE_TAG_RE"; then
  printf 'release-floating-tag: tag %q must be vMAJOR.MINOR.PATCH[-prerelease] with no build metadata\n' "$tag" >&2
  exit 2
fi

major=""
if printf '%s\n' "$tag" | grep -qE "$STABLE_TAG_RE"; then
  major="${tag#v}"
  major="${major%%.*}"
fi

run_preflight() {
  if [ -z "$major" ]; then
    echo "  [ok]   floating tag workflow gate: skipped (${tag} is a prerelease; does not move a floating major tag)"
    return 0
  fi

  local resolved_base=""
  if [ -n "$base_ref" ]; then
    if ! git -C "$REPO_ROOT" rev-parse --verify "${base_ref}^{commit}" >/dev/null 2>&1; then
      printf '  [FAIL] floating tag workflow gate: base ref %q does not resolve to a commit\n' "$base_ref" >&2
      return 1
    fi
    resolved_base="$base_ref"
  elif git -C "$REPO_ROOT" rev-parse --verify "refs/remotes/origin/main^{commit}" >/dev/null 2>&1; then
    resolved_base="refs/remotes/origin/main"
  elif git -C "$REPO_ROOT" rev-parse --verify "refs/heads/main^{commit}" >/dev/null 2>&1; then
    resolved_base="refs/heads/main"
  else
    echo "  [FAIL] floating tag workflow gate: cannot resolve default branch (refs/remotes/origin/main or refs/heads/main); run 'git fetch origin main' or set PIPELOCK_RELEASE_BASE_REF" >&2
    return 1
  fi

  if git -C "$REPO_ROOT" merge-base --is-ancestor HEAD "$resolved_base" 2>/dev/null; then
    echo "  [ok]   floating tag workflow gate: HEAD is on ${resolved_base}; GITHUB_TOKEN can update v${major}"
    return 0
  fi

  local is_shallow
  if ! is_shallow="$(git -C "$REPO_ROOT" rev-parse --is-shallow-repository 2>/dev/null)"; then
    echo "  [FAIL] floating tag workflow gate: cannot determine whether repository is shallow" >&2
    return 1
  fi
  if [ "$is_shallow" != "false" ]; then
    echo "  [FAIL] floating tag workflow gate: repository is a shallow clone; run 'git fetch --unshallow' before running release preflight" >&2
    return 1
  fi

  local merge_base
  if ! merge_base="$(git -C "$REPO_ROOT" merge-base "$resolved_base" HEAD 2>/dev/null)" || [ -z "$merge_base" ]; then
    echo "  [FAIL] floating tag workflow gate: HEAD has no common ancestor with ${resolved_base}; cannot verify off-main .github/workflows/* safety for v${major}" >&2
    return 1
  fi

  require_python3

  # Inspect every commit in resolved_base..HEAD using NUL-delimited Git paths
  # so non-ASCII or quoted filenames cannot bypass the prefix check, and compare
  # merges against their base-branch parent so a clean merge of main into a
  # code-only release branch does not trip on workflows inherited from main.
  local inspect_out
  if ! inspect_out="$(python3 - "$REPO_ROOT" "$resolved_base" "$merge_base" <<'PY'
import subprocess
import sys

repo_root, resolved_base, merge_base = sys.argv[1:4]


def git_bytes(*args: str) -> bytes:
    return subprocess.check_output(["git", "-C", repo_root, "-c", "core.quotePath=false", *args])


def is_ancestor(older: str, newer: str) -> bool:
    res = subprocess.run(
        ["git", "-C", repo_root, "merge-base", "--is-ancestor", older, newer],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    return res.returncode == 0


def is_workflow_path(raw: bytes) -> bool:
    lower = raw.lower()
    return lower == b".github/workflows" or lower.startswith(b".github/workflows/")


def fmt_path(raw: bytes) -> str:
    text = raw.decode("utf-8", "backslashreplace")
    return text.replace("\n", "\\n").replace("\r", "\\r")


def collect_wf(nul_output: bytes, dest: set[bytes]) -> None:
    for item in nul_output.split(b"\0"):
        if item and is_workflow_path(item):
            dest.add(item)


off_main_wf: set[bytes] = set()
rev_lines = git_bytes("rev-list", "--parents", f"{resolved_base}..HEAD").decode("ascii").splitlines()
for line in rev_lines:
    parts = line.split()
    if not parts:
        continue
    commit = parts[0]
    parents = parts[1:]
    if not parents:
        collect_wf(git_bytes("ls-tree", "-r", "--name-only", "-z", commit), off_main_wf)
    elif len(parents) == 1:
        collect_wf(
            git_bytes("diff-tree", "--no-commit-id", "--name-only", "-r", "--no-renames", "-z", parents[0], commit),
            off_main_wf,
        )
    else:
        base_parents = [p for p in parents if is_ancestor(p, resolved_base)]
        if base_parents:
            # Keep only maximal base parents so an octopus merge of two base
            # commits does not falsely flag workflow changes between them.
            maximal = [
                p for p in base_parents
                if not any(other != p and is_ancestor(p, other) for other in base_parents)
            ]
            for bp in maximal:
                collect_wf(
                    git_bytes("diff-tree", "--no-commit-id", "--name-only", "-r", "--no-renames", "-z", bp, commit),
                    off_main_wf,
                )
        else:
            # Merge of off-main branches: individual commits on all branches are
            # inspected above; diff against the first parent to catch evil-merge edits.
            collect_wf(
                git_bytes("diff-tree", "--no-commit-id", "--name-only", "-r", "--no-renames", "-z", parents[0], commit),
                off_main_wf,
            )

base_drift_wf: set[bytes] = set()
collect_wf(
    git_bytes("diff", "--name-only", "--no-renames", "-z", f"{merge_base}..{resolved_base}"),
    base_drift_wf,
)

print("OFF_MAIN=" + ", ".join(fmt_path(p) for p in sorted(off_main_wf)))
print("BASE_DRIFT=" + ", ".join(fmt_path(p) for p in sorted(base_drift_wf)))
PY
)"; then
    echo "  [FAIL] floating tag workflow gate: failed to inspect off-main workflow diffs against ${resolved_base}" >&2
    return 1
  fi

  local off_main_csv base_drift_csv short_base
  off_main_csv="$(printf '%s\n' "$inspect_out" | sed -n 's/^OFF_MAIN=//p' | head -n 1)"
  base_drift_csv="$(printf '%s\n' "$inspect_out" | sed -n 's/^BASE_DRIFT=//p' | head -n 1)"
  short_base="$(printf '%s' "$merge_base" | cut -c1-10)"

  if [ -n "$off_main_csv" ]; then
    # An older-line patch release (for example v3.9.2 after v3.10.0 is public)
    # never moves v<major> in release-publish. Skip only when public GitHub
    # Releases prove a newer stable release exists in this major line; stay
    # fail-closed offline or when the release listing is unreadable.
    if [ -n "$repo" ] && printf '%s\n' "$repo" | grep -qE "$REPO_RE" && command -v gh >/dev/null 2>&1; then
      local newest_public=""
      if newest_public="$(GITHUB_REPOSITORY="$repo" "$SCRIPT_DIR/release-is-newest.sh" "$tag" --same-major 2>/dev/null)" && [ "$newest_public" = "false" ]; then
        echo "  [warn] floating tag workflow gate: off-main commits (${short_base}..HEAD) touch .github/workflows/* (${off_main_csv}), but a newer public stable release already exists in v${major}; ${tag} will not move v${major}" >&2
        return 0
      fi
    fi
    echo "  [FAIL] floating tag workflow gate: off-main commits (${short_base}..HEAD) touch .github/workflows/* (${off_main_csv}); GitHub rejects GITHUB_TOKEN moving floating tag v${major} without workflows permission. Land non-secret workflow and Action-pin updates on main before freezing the release base." >&2
    return 1
  fi

  if [ -n "$base_drift_csv" ]; then
    echo "  [warn] floating tag workflow gate: ${resolved_base} modified .github/workflows/* (${base_drift_csv}) after freeze base ${short_base}; monitor v${major} in release-publish." >&2
  fi

  echo "  [ok]   floating tag workflow gate: off-main commits (${short_base}..HEAD) do not modify .github/workflows/*"
  return 0
}

require_repo() {
  if ! printf '%s\n' "$repo" | grep -qE "$REPO_RE"; then
    die "--repo or GITHUB_REPOSITORY must be owner/repo (got '${repo}')"
  fi
}

GH_API_STATUS=""
GH_API_BODY=""
GH_API_ERR=""

gh_api_get() {
  local endpoint="$1"
  require_python3
  local out_file err_file body_file rc=0
  out_file="$(mktemp)"
  err_file="$(mktemp)"
  body_file="$(mktemp)"
  register_temp_file "$out_file"
  register_temp_file "$err_file"
  register_temp_file "$body_file"
  GH_API_STATUS=""
  GH_API_BODY=""
  GH_API_ERR=""

  if gh api -i "$endpoint" >"$out_file" 2>"$err_file"; then
    rc=0
  else
    rc=$?
  fi

  GH_API_STATUS="$(python3 - "$out_file" "$err_file" "$body_file" "$rc" <<'PY'
import re
import sys

out_path, err_path, body_path, rc_str = sys.argv[1:5]
rc = int(rc_str)
raw_out = open(out_path, "rb").read().decode("utf-8", "replace")
raw_err = open(err_path, "rb").read().decode("utf-8", "replace")

status = ""
body = raw_out

if re.match(r"^HTTP/[0-9.]+\s+[0-9]{3}\b", raw_out):
    rest = raw_out
    while re.match(r"^HTTP/[0-9.]+\s+[0-9]{3}\b", rest):
        m = re.match(r"^HTTP/[0-9.]+\s+([0-9]{3})\b", rest)
        status = m.group(1)
        sep = re.search(r"\r?\n\r?\n", rest)
        if not sep:
            rest = ""
            break
        rest = rest[sep.end():]
    body = rest
else:
    # Fallback when a test stub omits HTTP headers: parse only an explicit HTTP
    # status code from stderr (`... (HTTP NNN)` or leading `HTTP[/x] NNN`).
    # Never classify a bare "Not Found" substring as 404.
    err_lines = [line.strip() for line in raw_err.splitlines() if line.strip()]
    for line in reversed(err_lines):
        m = re.search(r"\(HTTP\s+([0-9]{3})\)\s*$", line)
        if not m:
            m = re.match(r"^HTTP(?:/[0-9.]+)?\s+([0-9]{3})\b", line)
        if m:
            status = m.group(1)
            break
    if not status and rc == 0:
        status = "200"

with open(body_path, "w", encoding="utf-8") as fh:
    fh.write(body)
print(status)
PY
)"
  GH_API_BODY="$(cat "$body_file")"
  GH_API_ERR="$(cat "$err_file")"
  rm -f "$out_file" "$err_file" "$body_file"
  return "$rc"
}

RELEASE_FOUND=""
RELEASE_ID=""
RELEASE_DRAFT=""
RELEASE_PRERELEASE=""
RELEASE_ASSET_COUNT=""
RELEASE_HAS_SIGNED_MANIFEST=""
TARGET_COMMIT=""
ALIAS_STATE=""
ALIAS_REF_OID=""
ALIAS_REF_TYPE=""
ALIAS_COMMIT=""

parse_release_payload() {
  local payload="$1"
  local parsed
  parsed="$(jq -r --arg t "$tag" '
    if (.tag_name // "") != $t then error("release tag_name mismatch")
    elif (.id | type) != "number" then error("missing release id")
    elif (.draft | type) != "boolean" or (.prerelease | type) != "boolean" then error("missing draft/prerelease flags")
    elif (.assets | type) != "array" then error("missing assets array")
    else
      ((any(.assets[]; (.name // "") == "release.json")) and
       (any(.assets[]; (.name // "") == "release.json.sig"))) as $has_manifest |
      "\(.id)\t\(.draft)\t\(.prerelease)\t\(.assets | length)\t\($has_manifest)"
    end
  ' <<<"$payload")" || die "malformed GitHub Release payload for ${tag}"
  IFS=$'\t' read -r RELEASE_ID RELEASE_DRAFT RELEASE_PRERELEASE RELEASE_ASSET_COUNT RELEASE_HAS_SIGNED_MANIFEST <<<"$parsed"
  RELEASE_FOUND="true"
}

resolve_release_state() {
  RELEASE_FOUND=""
  RELEASE_ID=""
  RELEASE_DRAFT=""
  RELEASE_PRERELEASE=""
  RELEASE_ASSET_COUNT="0"
  RELEASE_HAS_SIGNED_MANIFEST="false"

  local rc=0
  if gh_api_get "repos/${repo}/releases/tags/${tag}"; then
    rc=0
  else
    rc=$?
  fi

  if [ "$GH_API_STATUS" = "404" ]; then
    # GitHub's GET /releases/tags/{tag} endpoint returns published releases only
    # and returns 404 for drafts. Check the paginated releases listing (which
    # includes drafts when the token has push access) before reporting MISSING.
    local list_json list_err match_json
    list_err="$(mktemp)"
    register_temp_file "$list_err"
    if ! list_json="$(gh api --paginate "repos/${repo}/releases?per_page=100" 2>"$list_err")"; then
      local err_msg
      err_msg="$(cat "$list_err")"
      rm -f "$list_err"
      die "could not list GitHub Releases for ${tag} in ${repo}: ${err_msg}"
    fi
    rm -f "$list_err"
    match_json="$(jq -cs --arg t "$tag" '
      if all(.[]; type == "array") and length > 0 then
        ([add[] | select((.tag_name // "") == $t)] | .[0] // null)
      else
        error("not a release listing")
      end
    ' <<<"$list_json")" || die "malformed GitHub Releases listing for ${repo}"
    if [ "$match_json" = "null" ]; then
      RELEASE_FOUND="false"
      return 0
    fi
    parse_release_payload "$match_json"
    return 0
  fi

  if [ "$rc" -ne 0 ] || [ "$GH_API_STATUS" != "200" ]; then
    die "could not read GitHub Release for ${tag} in ${repo} (HTTP ${GH_API_STATUS:-unknown}): ${GH_API_ERR:-$GH_API_BODY}"
  fi

  parse_release_payload "$GH_API_BODY"
}

resolve_tag_commit_api() {
  local rc=0 ref_type ref_sha obj_type obj_sha
  if gh_api_get "repos/${repo}/git/ref/tags/${tag}"; then
    rc=0
  else
    rc=$?
  fi
  if [ "$rc" -ne 0 ] || [ "$GH_API_STATUS" != "200" ]; then
    die "could not read refs/tags/${tag} in ${repo} (HTTP ${GH_API_STATUS:-unknown}): ${GH_API_ERR:-$GH_API_BODY}"
  fi
  ref_type="$(jq -r '.object.type // ""' <<<"$GH_API_BODY")"
  ref_sha="$(jq -r '.object.sha // ""' <<<"$GH_API_BODY")"
  if ! printf '%s\n' "$ref_sha" | grep -qE "$HEX40_RE"; then
    die "refs/tags/${tag} returned invalid object sha '${ref_sha}'"
  fi
  case "$ref_type" in
    commit)
      TARGET_COMMIT="$ref_sha"
      ;;
    tag)
      if gh_api_get "repos/${repo}/git/tags/${ref_sha}"; then
        rc=0
      else
        rc=$?
      fi
      if [ "$rc" -ne 0 ] || [ "$GH_API_STATUS" != "200" ]; then
        die "could not read annotated tag object ${ref_sha} for ${tag} (HTTP ${GH_API_STATUS:-unknown}): ${GH_API_ERR:-$GH_API_BODY}"
      fi
      obj_type="$(jq -r '.object.type // ""' <<<"$GH_API_BODY")"
      obj_sha="$(jq -r '.object.sha // ""' <<<"$GH_API_BODY")"
      [ "$obj_type" = "commit" ] || die "refs/tags/${tag} points to ${obj_type}, expected commit"
      printf '%s\n' "$obj_sha" | grep -qE "$HEX40_RE" || die "annotated tag ${tag} returned invalid commit sha '${obj_sha}'"
      TARGET_COMMIT="$obj_sha"
      ;;
    *)
      die "refs/tags/${tag} has unexpected object type '${ref_type}'"
      ;;
  esac
}

inspect_floating_alias_api() {
  ALIAS_STATE=""
  ALIAS_REF_OID=""
  ALIAS_REF_TYPE=""
  ALIAS_COMMIT=""

  local rc=0 obj_type obj_sha
  if gh_api_get "repos/${repo}/git/ref/tags/v${major}"; then
    rc=0
  else
    rc=$?
  fi
  if [ "$GH_API_STATUS" = "404" ]; then
    ALIAS_STATE="MISSING"
    return 0
  fi
  if [ "$rc" -ne 0 ] || [ "$GH_API_STATUS" != "200" ]; then
    die "could not read refs/tags/v${major} in ${repo} (HTTP ${GH_API_STATUS:-unknown}): ${GH_API_ERR:-$GH_API_BODY}"
  fi

  ALIAS_REF_TYPE="$(jq -r '.object.type // ""' <<<"$GH_API_BODY")"
  ALIAS_REF_OID="$(jq -r '.object.sha // ""' <<<"$GH_API_BODY")"
  printf '%s\n' "$ALIAS_REF_OID" | grep -qE "$HEX40_RE" || die "refs/tags/v${major} returned invalid object sha '${ALIAS_REF_OID}'"

  if [ "$ALIAS_REF_TYPE" != "tag" ]; then
    ALIAS_STATE="INVALID_TYPE"
    return 0
  fi

  if gh_api_get "repos/${repo}/git/tags/${ALIAS_REF_OID}"; then
    rc=0
  else
    rc=$?
  fi
  if [ "$rc" -ne 0 ] || [ "$GH_API_STATUS" != "200" ]; then
    die "could not read annotated tag object ${ALIAS_REF_OID} for v${major} (HTTP ${GH_API_STATUS:-unknown}): ${GH_API_ERR:-$GH_API_BODY}"
  fi
  obj_type="$(jq -r '.object.type // ""' <<<"$GH_API_BODY")"
  obj_sha="$(jq -r '.object.sha // ""' <<<"$GH_API_BODY")"
  if [ "$obj_type" != "commit" ]; then
    ALIAS_STATE="NESTED"
    ALIAS_COMMIT="$obj_sha"
    return 0
  fi
  printf '%s\n' "$obj_sha" | grep -qE "$HEX40_RE" || die "annotated tag v${major} returned invalid commit sha '${obj_sha}'"
  ALIAS_COMMIT="$obj_sha"
  if [ "$ALIAS_COMMIT" = "$TARGET_COMMIT" ]; then
    ALIAS_STATE="CURRENT"
  else
    ALIAS_STATE="STALE"
  fi
}

verify_remote_matches_repo() {
  require_python3
  local fetch_urls push_urls raw_fetch_urls raw_push_urls
  if ! fetch_urls="$(git remote get-url --all "$remote" 2>/dev/null)" || [ -z "$fetch_urls" ]; then
    die "git remote '${remote}' is not configured"
  fi
  push_urls="$(git remote get-url --all --push "$remote" 2>/dev/null)" || \
    die "git remote '${remote}' push URL is not configured"
  raw_fetch_urls="$(git config --get-all "remote.${remote}.url" 2>/dev/null || true)"
  raw_push_urls="$(git config --get-all "remote.${remote}.pushurl" 2>/dev/null || true)"
  python3 - "$repo" "$remote" "$fetch_urls" "$push_urls" "$raw_fetch_urls" "$raw_push_urls" <<'PY'
import re
import sys

repo, remote, fetch_urls, push_urls, raw_fetch_urls, raw_push_urls = sys.argv[1:7]
expected = repo.lower()


def check_urls(label: str, raw: str, *, require_single: bool = False) -> None:
    urls = [line.strip() for line in raw.splitlines() if line.strip()]
    if require_single and len(urls) != 1:
        sys.stderr.write(
            f"release-floating-tag: remote '{remote}' must have exactly one {label} URL (got {len(urls)})\n"
        )
        sys.exit(1)
    for url in urls:
        m = re.match(r"^(?:https|ssh)://(?:[^@/]+@)?([^/:]+)(?::[0-9]+)?/(.+)$", url)
        if not m:
            m = re.match(r"^[^@:/]+@([^:]+):(.+)$", url)
        if not m:
            sys.stderr.write(
                f"release-floating-tag: remote '{remote}' {label} URL is not a bound GitHub URL for --repo '{repo}'\n"
            )
            sys.exit(1)
        host = m.group(1).lower()
        path = m.group(2).rstrip("/")
        if path.endswith(".git"):
            path = path[:-4]
        if host != "github.com" or path.lower() != expected:
            sys.stderr.write(
                f"release-floating-tag: remote '{remote}' {label} URL does not match --repo '{repo}'\n"
            )
            sys.exit(1)


check_urls("fetch", fetch_urls, require_single=True)
check_urls("push", push_urls, require_single=True)
if raw_fetch_urls.strip():
    check_urls("configured fetch", raw_fetch_urls, require_single=True)
if raw_push_urls.strip():
    check_urls("configured push", raw_push_urls, require_single=True)
PY
}

verify_remote_target_tag() {
  local tmp_ref="refs/tags/__pipelock_target_probe_$$"
  register_temp_ref "$tmp_ref"
  if ! git fetch --no-tags --quiet "$remote" "+refs/tags/${tag}:${tmp_ref}" 2>/dev/null; then
    die "could not fetch refs/tags/${tag} from remote '${remote}'"
  fi
  local remote_commit
  if ! remote_commit="$(git rev-parse --verify "${tmp_ref}^{commit}" 2>/dev/null)"; then
    git update-ref -d "$tmp_ref" >/dev/null 2>&1 || true
    die "remote '${remote}' refs/tags/${tag} does not resolve to a commit"
  fi
  git update-ref -d "$tmp_ref" >/dev/null 2>&1 || true
  if [ "$remote_commit" != "$TARGET_COMMIT" ]; then
    die "remote '${remote}' refs/tags/${tag} points to ${remote_commit}, but ${repo} API reports ${TARGET_COMMIT}"
  fi
  if git show-ref --verify --quiet "refs/tags/${tag}"; then
    local local_commit
    local_commit="$(git rev-parse --verify "refs/tags/${tag}^{commit}")"
    if [ "$local_commit" != "$TARGET_COMMIT" ]; then
      die "local refs/tags/${tag} points to ${local_commit}, expected ${TARGET_COMMIT} from ${repo}"
    fi
  fi
}

inspect_floating_alias_git() {
  ALIAS_STATE=""
  ALIAS_REF_OID=""
  ALIAS_REF_TYPE=""
  ALIAS_COMMIT=""

  local ls_out
  ls_out="$(git ls-remote "$remote" "refs/tags/v${major}" "refs/tags/v${major}^{}")"
  ALIAS_REF_OID="$(printf '%s\n' "$ls_out" | awk -v r="refs/tags/v${major}" '$2 == r { print $1; exit }')"
  if [ -z "$ALIAS_REF_OID" ]; then
    ALIAS_STATE="MISSING"
    return 0
  fi

  local tmp_ref="refs/tags/__pipelock_floating_probe_$$"
  register_temp_ref "$tmp_ref"
  if ! git fetch --no-tags --quiet "$remote" "+refs/tags/v${major}:${tmp_ref}"; then
    die "could not fetch refs/tags/v${major} from remote '${remote}'"
  fi
  ALIAS_REF_OID="$(git rev-parse --verify "$tmp_ref")"
  ALIAS_REF_TYPE="$(git cat-file -t "$ALIAS_REF_OID")"
  if [ "$ALIAS_REF_TYPE" != "tag" ]; then
    git update-ref -d "$tmp_ref" >/dev/null 2>&1 || true
    ALIAS_STATE="INVALID_TYPE"
    return 0
  fi
  local target_type target_oid
  target_type="$(git cat-file tag "$ALIAS_REF_OID" | awk '$1 == "type" { print $2; exit }')"
  target_oid="$(git cat-file tag "$ALIAS_REF_OID" | awk '$1 == "object" { print $2; exit }')"
  git update-ref -d "$tmp_ref" >/dev/null 2>&1 || true
  if [ "$target_type" != "commit" ]; then
    ALIAS_STATE="NESTED"
    ALIAS_COMMIT="$target_oid"
    return 0
  fi
  ALIAS_COMMIT="$target_oid"
  if [ "$ALIAS_COMMIT" = "$TARGET_COMMIT" ]; then
    ALIAS_STATE="CURRENT"
  else
    ALIAS_STATE="STALE"
  fi
}

write_summary() {
  [ -n "$summary_file" ] || return 0
  local artifact_status="$1"
  local alias_status="$2"
  local recovery_note="$3"
  {
    echo "### Post-publish pointer verification (${tag})"
    echo
    echo "| Surface | Status |"
    echo "|---|---|"
    echo "| Release artifacts (\`${tag}\`) | ${artifact_status} |"
    if [ -n "$homebrew_outcome" ]; then
      echo "| Homebrew formula step | \`${homebrew_outcome}\` |"
    fi
    if [ -n "$floating_outcome" ]; then
      echo "| Floating tag update step | \`${floating_outcome}\` |"
    fi
    echo "| Floating Action alias (\`v${major:-n/a}\`) | ${alias_status} |"
    if [ -n "$recovery_note" ]; then
      echo
      echo "$recovery_note"
    fi
  } >>"$summary_file"
}

run_check() {
  require_repo
  resolve_release_state

  if [ "$RELEASE_FOUND" != "true" ]; then
    echo "release_artifacts: MISSING (${tag}, no published GitHub Release found in ${repo}; release is absent or still a draft)"
    echo "::error::GitHub Release ${tag} was not found in ${repo} (missing or still a draft)" >&2
    write_summary "MISSING (no published GitHub Release found for \`${tag}\`; missing or still a draft)" "BLOCKED (release is missing or draft)" "Publish \`${tag}\` through the Release workflow before reconciling floating pointers."
    return 1
  fi

  if [ "$RELEASE_DRAFT" != "false" ]; then
    echo "release_artifacts: UNPUBLISHED (${tag}, release_id=${RELEASE_ID}, draft=${RELEASE_DRAFT})"
    write_summary "UNPUBLISHED (\`draft=true\`, release_id=${RELEASE_ID})" "BLOCKED (release is not public)" "Finish publishing \`${tag}\` through the Release workflow before moving floating pointers."
    return 1
  fi

  if [ "$RELEASE_ASSET_COUNT" -eq 0 ] || [ "$RELEASE_HAS_SIGNED_MANIFEST" != "true" ]; then
    echo "release_artifacts: INCOMPLETE (${tag}, release_id=${RELEASE_ID}, assets=${RELEASE_ASSET_COUNT}, signed_manifest=${RELEASE_HAS_SIGNED_MANIFEST})"
    echo "::error::${tag} GitHub Release (release_id=${RELEASE_ID}) is public but incomplete (assets=${RELEASE_ASSET_COUNT}, signed_manifest=${RELEASE_HAS_SIGNED_MANIFEST})" >&2
    write_summary "INCOMPLETE (release_id=${RELEASE_ID}, assets=${RELEASE_ASSET_COUNT}, signed_manifest=\`${RELEASE_HAS_SIGNED_MANIFEST}\`)" "BLOCKED (release artifacts incomplete)" "Inspect attached release assets for \`${tag}\` before advancing floating pointers."
    return 1
  fi

  resolve_tag_commit_api

  echo "release_artifacts: PUBLIC (${tag}, release_id=${RELEASE_ID}, assets=${RELEASE_ASSET_COUNT}, commit=${TARGET_COMMIT})"

  if [ -z "$major" ] || [ "$RELEASE_PRERELEASE" = "true" ]; then
    echo "floating_alias: NOT_APPLICABLE (${tag} is a prerelease)"
    write_summary "PUBLIC (release_id=${RELEASE_ID}, assets=${RELEASE_ASSET_COUNT}, commit \`${TARGET_COMMIT}\`)" "NOT APPLICABLE (prerelease)" ""
    return 0
  fi

  local newest
  newest="$(GITHUB_REPOSITORY="$repo" "$SCRIPT_DIR/release-is-newest.sh" "$tag" --same-major)"
  if [ "$newest" != "true" ]; then
    echo "floating_alias: NOT_MOVED (${tag} is not the newest public stable release in v${major})"
    write_summary "PUBLIC (release_id=${RELEASE_ID}, assets=${RELEASE_ASSET_COUNT}, commit \`${TARGET_COMMIT}\`)" "NOT MOVED (not newest public stable in \`v${major}\`)" ""
    return 0
  fi

  inspect_floating_alias_api
  if [ "$ALIAS_STATE" = "CURRENT" ]; then
    echo "floating_alias: CURRENT (refs/tags/v${major} -> ${TARGET_COMMIT} via annotated tag ${ALIAS_REF_OID})"
    write_summary "PUBLIC (release_id=${RELEASE_ID}, assets=${RELEASE_ASSET_COUNT}, commit \`${TARGET_COMMIT}\`)" "CURRENT (\`v${major}\` -> \`${TARGET_COMMIT}\`)" ""
    return 0
  fi

  local detail
  detail="refs/tags/v${major} is ${ALIAS_STATE} (ref=${ALIAS_REF_TYPE:-missing}:${ALIAS_REF_OID:-none}, commit=${ALIAS_COMMIT:-none}, expected flat annotated tag -> ${TARGET_COMMIT})"
  echo "floating_alias: ${ALIAS_STATE} (${detail})"
  echo "::error::${tag} release artifacts are PUBLIC (release_id=${RELEASE_ID}, assets=${RELEASE_ASSET_COUNT}), but floating Action alias v${major} is ${ALIAS_STATE}: ${detail}" >&2
  echo "Recovery (transient failure): gh run rerun <run-id> --failed" >&2
  echo "Recovery (workflow-permission rejection on an immutable off-main tag): scripts/release-floating-tag.sh --apply --repo ${repo} ${tag}" >&2

  local recovery_md
  recovery_md="**Recovery:** \`${tag}\` release artifacts are already **PUBLIC** (${RELEASE_ASSET_COUNT} assets); only the floating alias \`v${major}\` needs reconciliation. For transient failures, rerun failed jobs (\`gh run rerun <run-id> --failed\`). If GitHub rejected \`GITHUB_TOKEN\` due to an off-main \`.github/workflows/*\` diff on an immutable signed tag, reconcile from a clean checkout with authorized \`workflow\`-scoped Git credentials: \`scripts/release-floating-tag.sh --apply --repo ${repo} ${tag}\`"
  write_summary "PUBLIC (release_id=${RELEASE_ID}, assets=${RELEASE_ASSET_COUNT}, commit \`${TARGET_COMMIT}\`)" "**${ALIAS_STATE}** (${detail})" "$recovery_md"
  return 1
}

run_apply() {
  [ -n "$remote" ] || die "--remote must not be empty"

  if [ -n "$expected_oid" ] && ! printf '%s\n' "$expected_oid" | grep -qE "$HEX40_RE"; then
    die "--expected-oid must be a 40-char hex SHA (got '${expected_oid}')"
  fi

  if [ -z "$major" ]; then
    echo "Not moving any floating tag: ${tag} is not an exact vX.Y.Z product tag"
    return 0
  fi

  require_repo

  resolve_release_state
  [ "$RELEASE_FOUND" = "true" ] || \
    die "refusing to move v${major}: GitHub Release ${tag} was not found or is still a draft in ${repo}"
  [ "$RELEASE_DRAFT" = "false" ] && [ "$RELEASE_PRERELEASE" = "false" ] || \
    die "refusing to move v${major}: GitHub Release ${tag} is not a public stable release (draft=${RELEASE_DRAFT}, prerelease=${RELEASE_PRERELEASE})"
  [ "$RELEASE_ASSET_COUNT" -gt 0 ] && [ "$RELEASE_HAS_SIGNED_MANIFEST" = "true" ] || \
    die "refusing to move v${major}: GitHub Release ${tag} has incomplete assets (assets=${RELEASE_ASSET_COUNT}, signed_manifest=${RELEASE_HAS_SIGNED_MANIFEST})"

  verify_remote_matches_repo
  resolve_tag_commit_api
  verify_remote_target_tag
  # Snapshot the remote floating alias BEFORE checking release-is-newest.sh so
  # any competing update that lands during the newest-release check causes the
  # server-side --force-with-lease push (or the CURRENT fast path) to abort.
  inspect_floating_alias_git
  local initial_alias_oid="$ALIAS_REF_OID"

  if [ -n "$expected_oid" ] && [ "$initial_alias_oid" != "$expected_oid" ]; then
    die "refusing to move v${major}: remote OID '${initial_alias_oid:-missing}' does not match --expected-oid '${expected_oid}'"
  fi

  local newest
  newest="$(GITHUB_REPOSITORY="$repo" "$SCRIPT_DIR/release-is-newest.sh" "$tag" --same-major)"
  if [ "$newest" != "true" ]; then
    echo "Not moving v${major}: ${tag} is not the newest stable release in the v${major} line"
    return 0
  fi

  if [ "$ALIAS_STATE" = "CURRENT" ]; then
    inspect_floating_alias_git
    if [ "$ALIAS_STATE" != "CURRENT" ] || [ "$ALIAS_REF_OID" != "$initial_alias_oid" ]; then
      die "refusing to report v${major} current: remote OID changed from '${initial_alias_oid}' to '${ALIAS_REF_OID:-missing}' (state=${ALIAS_STATE}) during newest-release check"
    fi
    echo "Floating tag v${major} already points to ${tag} (${TARGET_COMMIT}); no change needed."
    return 0
  fi

  local floating_ref="refs/tags/v${major}"
  # Create a flat annotated tag pointing directly to the verified commit SHA
  # (never bare "${tag}", which could collide with a local branch or produce a
  # nested tag object). Use transient -c identity only in CI or when no local
  # Git identity is configured so operator repositories are never modified.
  if [ "${GITHUB_ACTIONS:-}" = "true" ] || ! git var GIT_COMMITTER_IDENT >/dev/null 2>&1; then
    git -c user.name="github-actions[bot]" \
        -c user.email="41898282+github-actions[bot]@users.noreply.github.com" \
        tag -fa "v${major}" "$TARGET_COMMIT" -m "Update v${major} to ${tag}"
  else
    git tag -fa "v${major}" "$TARGET_COMMIT" -m "Update v${major} to ${tag}"
  fi
  # Disable tag following explicitly so a caller's push.followTags=true cannot
  # publish unrelated local annotated tags alongside refs/tags/v<major>, and push
  # the verified annotated tag object OID instead of the mutable local ref name.
  local floating_oid
  floating_oid="$(git rev-parse --verify "$floating_ref")" || die "cannot read ${floating_ref} after tagging"
  [ "$(git cat-file -t "$floating_oid")" = "tag" ] || die "${floating_ref} must be an annotated tag"
  [ "$(git rev-parse --verify "${floating_oid}^{commit}")" = "$TARGET_COMMIT" ] || \
    die "${floating_ref} changed before push (expected ${TARGET_COMMIT})"
  git -c push.followTags=false push --no-follow-tags "$remote" "${floating_oid}:${floating_ref}" --force-with-lease="${floating_ref}:${initial_alias_oid}"
  echo "Moved floating tag v${major} to ${tag} (${TARGET_COMMIT})"
}

case "$mode" in
  preflight) run_preflight ;;
  check) run_check ;;
  apply) run_apply ;;
  *) usage ;;
esac
