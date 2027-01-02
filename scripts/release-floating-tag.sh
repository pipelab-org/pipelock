#!/usr/bin/env bash
# Copyright 2026 Pipelock contributors
# SPDX-License-Identifier: Apache-2.0
#
# Floating major-tag preflight, post-publish verification, and narrow idempotent
# reconciliation for stable GitHub Action major aliases (for example v3 -> v3.10.0).
#
# Usage:
#   scripts/release-floating-tag.sh --preflight TAG [--base-ref REF]
#   scripts/release-floating-tag.sh --check TAG [--repo OWNER/REPO]
#       [--summary-file PATH] [--homebrew-outcome STATE] [--floating-outcome STATE]
#   scripts/release-floating-tag.sh --apply TAG [--transport git|api]
#       [--repo OWNER/REPO] [--expected-oid OID]
#
# Design boundaries:
# - Never modifies the immutable signed release tag (TAG).
# - Only advances a floating major tag (refs/tags/v<major>) for exact stable
#   product tags (vX.Y.Z) whose GitHub Release is public (not draft/prerelease)
#   and newest in that major line (via scripts/release-is-newest.sh).
# - Exact commit-target check: --check verifies the remote annotated tag
#   dereferences directly to TAG^{commit}, because both old and new @v<major>
#   Action wrappers default the downloaded CLI to GitHub latest.
# - Official GitHub APIs only: --transport api uses GitHub's Git Data API with
#   the caller's normal authorized credentials and enforces the same server-side
#   workflows permissions and rulesets as git push (never a permission bypass).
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

usage() {
  cat >&2 <<'EOF'
usage:
  release-floating-tag.sh --preflight TAG [--base-ref REF]
  release-floating-tag.sh --check TAG [--repo OWNER/REPO] [--summary-file PATH] [--homebrew-outcome STATE] [--floating-outcome STATE]
  release-floating-tag.sh --apply TAG [--transport git|api] [--repo OWNER/REPO] [--expected-oid OID]
EOF
  exit 2
}

die() {
  printf 'release-floating-tag: %s\n' "$1" >&2
  exit 1
}

mode=""
tag=""
base_ref="${PIPELOCK_RELEASE_BASE_REF:-}"
repo="${GITHUB_REPOSITORY:-}"
transport="git"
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
    --transport)
      [ $# -ge 2 ] || usage
      transport="$2"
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

filter_workflow_paths() {
  awk '{
    l = tolower($0)
    if (l == ".github/workflows" || index(l, ".github/workflows/") == 1) {
      print $0
    }
  }' | sort -u
}

join_csv() {
  awk 'BEGIN { first = 1 } { if (!first) printf ", "; printf "%s", $0; first = 0 }'
}

run_preflight() {
  if [ -z "$major" ]; then
    echo "  [ok]   floating tag workflow gate: skipped (${tag} is a prerelease; does not move a floating major tag)"
    return 0
  fi

  local newest_local
  newest_local="$( (git -C "$REPO_ROOT" tag -l "v${major}.*" | grep -E "^v${major}\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$" || true; printf '%s\n' "$tag") | sort -V | tail -n 1 )"
  if [ "$newest_local" != "$tag" ]; then
    echo "  [ok]   floating tag workflow gate: skipped (${tag} is older than ${newest_local}; does not move v${major})"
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

  local merge_base
  if ! merge_base="$(git -C "$REPO_ROOT" merge-base "$resolved_base" HEAD 2>/dev/null)" || [ -z "$merge_base" ]; then
    echo "  [FAIL] floating tag workflow gate: HEAD has no common ancestor with ${resolved_base}; cannot verify off-main .github/workflows/* safety for v${major}" >&2
    return 1
  fi

  # Inspect every commit in merge_base..HEAD (including merge commits, renames,
  # and add-then-revert commits): GitHub's receive-pack rejects GITHUB_TOKEN
  # tag pushes that introduce off-branch commits touching .github/workflows/*.
  local off_main_wf
  off_main_wf="$(git -C "$REPO_ROOT" log --format='' --name-only --no-renames -m "${merge_base}..HEAD" | filter_workflow_paths)"
  if [ -n "$off_main_wf" ]; then
    local wf_csv short_base
    wf_csv="$(printf '%s\n' "$off_main_wf" | join_csv)"
    short_base="$(printf '%s' "$merge_base" | cut -c1-10)"
    echo "  [FAIL] floating tag workflow gate: off-main commits (${short_base}..HEAD) touch .github/workflows/* (${wf_csv}); GitHub rejects GITHUB_TOKEN moving floating tag v${major} without workflows permission. Land non-secret workflow and Action-pin updates on main before freezing the release base." >&2
    return 1
  fi

  # Warn if the default branch itself changed workflows after the freeze base.
  local base_drift_wf
  base_drift_wf="$(git -C "$REPO_ROOT" diff --name-only "${merge_base}..${resolved_base}" | filter_workflow_paths)"
  if [ -n "$base_drift_wf" ]; then
    local drift_csv short_base
    drift_csv="$(printf '%s\n' "$base_drift_wf" | join_csv)"
    short_base="$(printf '%s' "$merge_base" | cut -c1-10)"
    echo "  [warn] floating tag workflow gate: ${resolved_base} modified .github/workflows/* (${drift_csv}) after freeze base ${short_base}; monitor v${major} in release-publish." >&2
  fi

  local short_base
  short_base="$(printf '%s' "$merge_base" | cut -c1-10)"
  echo "  [ok]   floating tag workflow gate: off-main commits (${short_base}..HEAD) do not modify .github/workflows/*"
  return 0
}

require_repo() {
  if ! printf '%s\n' "$repo" | grep -qE "$REPO_RE"; then
    die "--repo or GITHUB_REPOSITORY must be owner/repo (got '${repo}')"
  fi
}

RELEASE_ID=""
RELEASE_DRAFT=""
RELEASE_PRERELEASE=""
TARGET_COMMIT=""
ALIAS_STATE=""
ALIAS_REF_OID=""
ALIAS_REF_TYPE=""
ALIAS_COMMIT=""

resolve_release_state() {
  local json parsed
  if ! json="$(gh api "repos/${repo}/releases/tags/${tag}" 2>&1)"; then
    die "could not read GitHub Release for ${tag} in ${repo}: ${json}"
  fi
  parsed="$(jq -r --arg t "$tag" '
    if (.tag_name // "") != $t then error("release tag_name mismatch")
    elif (.id | type) != "number" then error("missing release id")
    elif (.draft | type) != "boolean" or (.prerelease | type) != "boolean" then error("missing draft/prerelease flags")
    else "\(.id)\t\(.draft)\t\(.prerelease)"
    end
  ' <<<"$json")" || die "malformed GitHub Release payload for ${tag}"
  IFS=$'\t' read -r RELEASE_ID RELEASE_DRAFT RELEASE_PRERELEASE <<<"$parsed"
}

resolve_tag_commit_api() {
  local ref_json ref_type ref_sha tag_json obj_type obj_sha
  if ! ref_json="$(gh api "repos/${repo}/git/ref/tags/${tag}" 2>&1)"; then
    die "could not read refs/tags/${tag} in ${repo}: ${ref_json}"
  fi
  ref_type="$(jq -r '.object.type // ""' <<<"$ref_json")"
  ref_sha="$(jq -r '.object.sha // ""' <<<"$ref_json")"
  if ! printf '%s\n' "$ref_sha" | grep -qE "$HEX40_RE"; then
    die "refs/tags/${tag} returned invalid object sha '${ref_sha}'"
  fi
  case "$ref_type" in
    commit)
      TARGET_COMMIT="$ref_sha"
      ;;
    tag)
      if ! tag_json="$(gh api "repos/${repo}/git/tags/${ref_sha}" 2>&1)"; then
        die "could not read annotated tag object ${ref_sha} for ${tag}: ${tag_json}"
      fi
      obj_type="$(jq -r '.object.type // ""' <<<"$tag_json")"
      obj_sha="$(jq -r '.object.sha // ""' <<<"$tag_json")"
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

  local err_file ref_json tag_json obj_type obj_sha
  err_file="$(mktemp)"
  if ! ref_json="$(gh api "repos/${repo}/git/ref/tags/v${major}" 2>"$err_file")"; then
    if grep -qE 'HTTP 404|Not Found|"status":[[:space:]]*"404"' "$err_file"; then
      rm -f "$err_file"
      ALIAS_STATE="MISSING"
      return 0
    fi
    local err_msg
    err_msg="$(cat "$err_file")"
    rm -f "$err_file"
    die "could not read refs/tags/v${major} in ${repo}: ${err_msg}"
  fi
  rm -f "$err_file"

  ALIAS_REF_TYPE="$(jq -r '.object.type // ""' <<<"$ref_json")"
  ALIAS_REF_OID="$(jq -r '.object.sha // ""' <<<"$ref_json")"
  printf '%s\n' "$ALIAS_REF_OID" | grep -qE "$HEX40_RE" || die "refs/tags/v${major} returned invalid object sha '${ALIAS_REF_OID}'"

  if [ "$ALIAS_REF_TYPE" != "tag" ]; then
    ALIAS_STATE="INVALID_TYPE"
    return 0
  fi

  if ! tag_json="$(gh api "repos/${repo}/git/tags/${ALIAS_REF_OID}" 2>&1)"; then
    die "could not read annotated tag object ${ALIAS_REF_OID} for v${major}: ${tag_json}"
  fi
  obj_type="$(jq -r '.object.type // ""' <<<"$tag_json")"
  obj_sha="$(jq -r '.object.sha // ""' <<<"$tag_json")"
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

inspect_floating_alias_git() {
  ALIAS_STATE=""
  ALIAS_REF_OID=""
  ALIAS_REF_TYPE=""
  ALIAS_COMMIT=""

  local ls_out
  ls_out="$(git ls-remote origin "refs/tags/v${major}" "refs/tags/v${major}^{}")"
  ALIAS_REF_OID="$(printf '%s\n' "$ls_out" | awk -v r="refs/tags/v${major}" '$2 == r { print $1; exit }')"
  if [ -z "$ALIAS_REF_OID" ]; then
    ALIAS_STATE="MISSING"
    return 0
  fi

  local tmp_ref="refs/tags/__pipelock_floating_probe_$$"
  if ! git fetch --no-tags --quiet origin "+refs/tags/v${major}:${tmp_ref}"; then
    die "could not fetch refs/tags/v${major} from origin"
  fi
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
  resolve_tag_commit_api

  if [ "$RELEASE_DRAFT" != "false" ]; then
    echo "release_artifacts: UNPUBLISHED (${tag}, release_id=${RELEASE_ID}, draft=${RELEASE_DRAFT})"
    write_summary "UNPUBLISHED (\`draft=true\`, release_id=${RELEASE_ID})" "BLOCKED (release is not public)" ""
    return 1
  fi

  echo "release_artifacts: PUBLIC (${tag}, release_id=${RELEASE_ID}, commit=${TARGET_COMMIT})"

  if [ -z "$major" ] || [ "$RELEASE_PRERELEASE" = "true" ]; then
    echo "floating_alias: NOT_APPLICABLE (${tag} is a prerelease)"
    write_summary "PUBLIC (release_id=${RELEASE_ID}, commit \`${TARGET_COMMIT}\`)" "NOT APPLICABLE (prerelease)" ""
    return 0
  fi

  local newest
  newest="$(GITHUB_REPOSITORY="$repo" "$SCRIPT_DIR/release-is-newest.sh" "$tag" --same-major)"
  if [ "$newest" != "true" ]; then
    echo "floating_alias: NOT_MOVED (${tag} is not the newest public stable release in v${major})"
    write_summary "PUBLIC (release_id=${RELEASE_ID}, commit \`${TARGET_COMMIT}\`)" "NOT MOVED (not newest public stable in \`v${major}\`)" ""
    return 0
  fi

  inspect_floating_alias_api
  if [ "$ALIAS_STATE" = "CURRENT" ]; then
    echo "floating_alias: CURRENT (refs/tags/v${major} -> ${TARGET_COMMIT} via annotated tag ${ALIAS_REF_OID})"
    write_summary "PUBLIC (release_id=${RELEASE_ID}, commit \`${TARGET_COMMIT}\`)" "CURRENT (\`v${major}\` -> \`${TARGET_COMMIT}\`)" ""
    return 0
  fi

  local detail
  detail="refs/tags/v${major} is ${ALIAS_STATE} (ref=${ALIAS_REF_TYPE:-missing}:${ALIAS_REF_OID:-none}, commit=${ALIAS_COMMIT:-none}, expected flat annotated tag -> ${TARGET_COMMIT})"
  echo "floating_alias: ${ALIAS_STATE} (${detail})"
  echo "::error::${tag} release artifacts are PUBLIC (release_id=${RELEASE_ID}), but floating Action alias v${major} is ${ALIAS_STATE}: ${detail}" >&2
  echo "Recovery (transient failure): gh run rerun <run-id> --failed" >&2
  echo "Recovery (workflow-permission rejection on an immutable off-main tag): scripts/release-floating-tag.sh --apply --transport api --repo ${repo} ${tag}" >&2

  local recovery_md
  recovery_md="**Recovery:** \`${tag}\` release artifacts are already **PUBLIC**; only the floating alias \`v${major}\` needs reconciliation. For transient failures, rerun failed jobs (\`gh run rerun <run-id> --failed\`). If GitHub rejected \`GITHUB_TOKEN\` due to an off-main \`.github/workflows/*\` diff on an immutable signed tag, reconcile with an authorized \`workflow\`-scoped \`gh\` session: \`scripts/release-floating-tag.sh --apply --transport api --repo ${repo} ${tag}\`"
  write_summary "PUBLIC (release_id=${RELEASE_ID}, commit \`${TARGET_COMMIT}\`)" "**${ALIAS_STATE}** (${detail})" "$recovery_md"
  return 1
}

run_apply() {
  case "$transport" in
    git|api) ;;
    *) die "--transport must be 'git' or 'api' (got '${transport}')" ;;
  esac

  if [ -n "$expected_oid" ] && ! printf '%s\n' "$expected_oid" | grep -qE "$HEX40_RE"; then
    die "--expected-oid must be a 40-char hex SHA (got '${expected_oid}')"
  fi

  if [ -z "$major" ]; then
    echo "Not moving any floating tag: ${tag} is not an exact vX.Y.Z product tag"
    return 0
  fi

  require_repo

  resolve_release_state
  [ "$RELEASE_DRAFT" = "false" ] && [ "$RELEASE_PRERELEASE" = "false" ] || \
    die "refusing to move v${major}: GitHub Release ${tag} is not a public stable release (draft=${RELEASE_DRAFT}, prerelease=${RELEASE_PRERELEASE})"

  local newest
  newest="$(GITHUB_REPOSITORY="$repo" "$SCRIPT_DIR/release-is-newest.sh" "$tag" --same-major)"
  if [ "$newest" != "true" ]; then
    echo "Not moving v${major}: ${tag} is not the newest stable release in the v${major} line"
    return 0
  fi

  if [ "$transport" = "api" ]; then
    resolve_tag_commit_api
    inspect_floating_alias_api
    if [ -n "$expected_oid" ] && [ "$ALIAS_REF_OID" != "$expected_oid" ]; then
      die "refusing to move v${major}: remote OID '${ALIAS_REF_OID:-missing}' does not match --expected-oid '${expected_oid}'"
    fi
    if [ "$ALIAS_STATE" = "CURRENT" ]; then
      echo "Floating tag v${major} already points to ${tag} (${TARGET_COMMIT}); no change needed."
      return 0
    fi
    local new_tag_sha
    if ! new_tag_sha="$(gh api -X POST "repos/${repo}/git/tags" \
      -f tag="v${major}" \
      -f message="Update v${major} to ${tag}" \
      -f object="${TARGET_COMMIT}" \
      -f type=commit --jq '.sha' 2>&1)"; then
      die "failed to create annotated tag object for v${major}: ${new_tag_sha}"
    fi
    printf '%s\n' "$new_tag_sha" | grep -qE "$HEX40_RE" || die "GitHub returned invalid tag sha '${new_tag_sha}'"
    if [ "$ALIAS_STATE" = "MISSING" ]; then
      gh api -X POST "repos/${repo}/git/refs" -f ref="refs/tags/v${major}" -f sha="${new_tag_sha}" >/dev/null
    else
      gh api -X PATCH "repos/${repo}/git/refs/tags/v${major}" -f sha="${new_tag_sha}" -F force=true >/dev/null
    fi
    inspect_floating_alias_api
    [ "$ALIAS_STATE" = "CURRENT" ] && [ "$ALIAS_REF_OID" = "$new_tag_sha" ] || \
      die "post-update verification failed for v${major} (state=${ALIAS_STATE}, ref=${ALIAS_REF_OID}, expected=${new_tag_sha})"
    echo "Moved floating tag v${major} to ${tag} (${TARGET_COMMIT}) via GitHub Git Data API (annotated tag ${new_tag_sha})"
    return 0
  fi

  # --transport git (default in release-publish with GITHUB_TOKEN):
  # Resolves TAG^{commit} locally, skips push when origin already points flatly
  # to that commit, and updates with --force-with-lease otherwise.
  TARGET_COMMIT="$(git rev-parse --verify "${tag}^{commit}")"
  inspect_floating_alias_git
  if [ -n "$expected_oid" ] && [ "$ALIAS_REF_OID" != "$expected_oid" ]; then
    die "refusing to move v${major}: remote OID '${ALIAS_REF_OID:-missing}' does not match --expected-oid '${expected_oid}'"
  fi
  if [ "$ALIAS_STATE" = "CURRENT" ]; then
    echo "Floating tag v${major} already points to ${tag} (${TARGET_COMMIT}); no change needed."
    return 0
  fi

  git config user.name "github-actions[bot]"
  git config user.email "41898282+github-actions[bot]@users.noreply.github.com"
  local floating_ref="refs/tags/v${major}"
  # The ^{} suffix dereferences TAG (annotated tag) to its commit.
  # Without it, git tag -fa "v${major}" "${tag}" creates a nested tag
  # (v3 -> v3.4.0 -> commit) which clutters ls-remote and some tooling rejects it.
  git tag -fa "v${major}" "${tag}^{}" -m "Update v${major} to ${tag}"
  git push origin "$floating_ref" --force-with-lease="${floating_ref}:${ALIAS_REF_OID}"
  echo "Moved floating tag v${major} to ${tag}"
}

case "$mode" in
  preflight) run_preflight ;;
  check) run_check ;;
  apply) run_apply ;;
  *) usage ;;
esac
